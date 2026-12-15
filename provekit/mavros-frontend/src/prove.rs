use {
    crate::{MavrosProofField, MavrosProverKey},
    anyhow::{anyhow, ensure, Context, Result},
    ark_std::rand::distributions::{Distribution, Standard},
    mavros_artifacts::{ConstraintsLayout, WitnessLayout},
    mavros_vm::{
        bytecode::ProgramHeader,
        interpreter::{run_ad, run_phase1, run_phase2},
    },
    provekit_common::{
        log_commit_input, prefix_covector::expand_powers,
        utils::sumcheck::calculate_evaluations_over_boolean_hypercube_for_eq, Base, Ext,
        ProvekitProof, PublicInputs, PublicInputsHash,
    },
    provekit_prover::{
        prove_from_alphas_ctx, run_zk_sumcheck_prover, ProveFromAlphasCtx, WhirR1CSProver,
    },
    rayon::prelude::*,
    std::mem::take,
    tracing::{info, info_span, instrument, warn},
    whir::transcript::VerifierMessage,
};

fn lift<P: MavrosProofField>(values: &[P::Vm]) -> Vec<Base<P>> {
    values.iter().map(|value| P::base_from_vm(*value)).collect()
}

/// Prove the circuit of `key` on the entry blob `params`. When the inputs
/// declare a return, `declared_return`, it must be the one the circuit
/// computes.
#[instrument(skip_all)]
pub fn prove<P: MavrosProofField>(
    key: MavrosProverKey<P>,
    params: &[P::Vm],
    declared_return: Option<&[P::Vm]>,
) -> Result<ProvekitProof<P>>
where
    Standard: Distribution<Ext<P>> + Distribution<Base<P>>,
{
    P::register();
    let scheme = &key.whir_for_witness;
    let witness_layout = key.witness_layout;
    let constraints_layout = key.constraints_layout;

    // The VM panics on a binary it cannot run, such as one in a key prepared by
    // a build that uses another Mavros revision.
    let expected = ProgramHeader::parse(&key.binary)
        .map_err(|err| anyhow!("{err}; rerun `prepare` with this build"))
        .context("while reading the Mavros program in the prover key")?
        .entry_blob_field_count;
    ensure!(
        params.len() == expected,
        "Mavros inputs flatten to {} field elements but the program entry expects {expected}",
        params.len()
    );

    let phase1 = {
        let _span = info_span!("mavros_witgen_phase1").entered();
        run_phase1(
            &key.binary,
            witness_layout,
            constraints_layout,
            params,
            None,
        )
        .context("While running Mavros witness phase 1")?
    };

    let column_map = &key.column_map;
    let num_public_inputs = column_map.num_public_inputs();
    let w1 = column_map.permute(lift::<P>(&phase1.out_wit_pre_comm));
    let public_inputs = PublicInputs::from_vec(w1[1..=num_public_inputs].to_vec());

    if let Some(declared) = declared_return {
        if key.public_return_len == 0 {
            warn!(
                "the inputs declare a `return` but the circuit's return is not public; it is not \
                 checked"
            );
        } else {
            ensure!(
                declared.len() == key.public_return_len,
                "the declared `return` flattens to {} field elements but the circuit returns {}",
                declared.len(),
                key.public_return_len
            );
            let computed = &w1[1 + num_public_inputs - declared.len()..=num_public_inputs];
            ensure!(
                computed == lift::<P>(declared).as_slice(),
                "the declared `return` does not match the value the circuit computed {computed:?}"
            );
        }
    }

    // Set up the transcript with the public inputs bound to the instance.
    let instance = public_inputs.hash_bytes::<P>(key.hash_config);
    let mut ds = scheme.create_domain_separator();
    ds.session_id = key.mavros_digest;
    let ds = ds.instance(&instance);
    let mut merlin = P::prover_state(key.hash_config, &ds);

    info!(
        ?witness_layout,
        ?constraints_layout,
        scheme_domain_len = scheme.domain_size(),
        "Mavros witness layout"
    );

    log_commit_input("mavros_w1_pre_commitment", &w1, scheme.domain_size());
    let mut commitment_1 = scheme
        .commit(
            &mut merlin,
            witness_layout.size(),
            constraints_layout.size(),
            w1,
            None,
        )
        .context("While committing to w1")?;

    // The challenges are base-field elements: they sit in witness columns, and
    // the witness is committed over the base field.
    let challenges: Vec<Base<P>> = merlin.verifier_message_vec(witness_layout.challenges_size);
    let vm_challenges: Vec<P::Vm> = challenges
        .iter()
        .map(|challenge| P::vm_from_base(*challenge))
        .collect();
    let mut witgen = {
        let _span = info_span!("mavros_witgen_phase2").entered();
        run_phase2(phase1, &vm_challenges, witness_layout, constraints_layout)
    };

    let commitment_2 = if scheme.num_challenges > 0 {
        let w2 = lift::<P>(&take(&mut witgen.out_wit_post_comm));
        log_commit_input("mavros_w2_post_commitment", &w2, scheme.domain_size());
        Some(
            scheme
                .commit(
                    &mut merlin,
                    witness_layout.size(),
                    constraints_layout.size(),
                    w2,
                    Some(&mut commitment_1),
                )
                .context("While committing to w2")?,
        )
    } else {
        None
    };
    let mut commitments = vec![commitment_1];
    commitments.extend(commitment_2);

    let blinding = commitments[0]
        .blinding
        .as_ref()
        .ok_or_else(|| anyhow!("c1 must carry blinding state"))?;
    let embedding = <P::Embedding>::default();
    let (alpha, blinding_eval) = run_zk_sumcheck_prover(
        &embedding,
        [
            lift::<P>(&witgen.out_a),
            lift::<P>(&witgen.out_b),
            lift::<P>(&witgen.out_c),
        ],
        &mut merlin,
        scheme.m_0,
        &blinding.polynomial,
        &blinding.vector,
    );
    drop(witgen);

    let eq_alpha = calculate_evaluations_over_boolean_hypercube_for_eq(&alpha, 1 << alpha.len());
    let alphas = run_ad_over_extension::<P>(
        &key.binary,
        &eq_alpha[..constraints_layout.size()],
        witness_layout,
        constraints_layout,
    )?
    .map(|derivatives| column_map.permute(derivatives));

    let blinding_weights = expand_powers::<4, _>(&alpha);
    let (whir_r1cs_proof, _) = prove_from_alphas_ctx(
        scheme,
        merlin,
        ProveFromAlphasCtx {
            alphas,
            blinding_eval,
            blinding_weights,
            commitments,
            spark_row: None,
        },
        &public_inputs,
    )
    .context("While proving R1CS instance")?;

    Ok(ProvekitProof {
        public_inputs,
        whir_r1cs_proof,
    })
}

/// The products of the transposed constraint matrices with `coeffs`, one
/// extension element per witness column for each of A, B and C.
///
/// The VM differentiates over the base field, and the products are base-linear
/// in `coeffs`, so each coordinate of `coeffs` is one VM run.
///
/// The runs go one after another. A run makes millions of small allocations,
/// and runs on separate threads spend far longer contending in the allocator
/// than a run takes on its own.
#[instrument(skip_all)]
fn run_ad_over_extension<P: MavrosProofField>(
    binary: &[u64],
    coeffs: &[Ext<P>],
    witness_layout: WitnessLayout,
    constraints_layout: ConstraintsLayout,
) -> Result<[Vec<Ext<P>>; 3]> {
    let runs = (0..P::EXT_DEGREE)
        .map(|index| {
            let coordinates: Vec<P::Vm> = coeffs
                .par_iter()
                .map(|coeff| P::ext_coordinate(coeff, index))
                .collect();
            let (a, b, c, _) = run_ad(
                binary,
                &coordinates,
                witness_layout,
                constraints_layout,
                None,
            )
            .context("While running Mavros AD")?;
            Ok([a, b, c])
        })
        .collect::<Result<Vec<[Vec<P::Vm>; 3]>>>()?;

    Ok(std::array::from_fn(|matrix| {
        let len = runs[0][matrix].len();
        (0..len)
            .into_par_iter()
            .map(|column| P::ext_from_coordinates(|index| runs[index][matrix][column]))
            .collect()
    }))
}
