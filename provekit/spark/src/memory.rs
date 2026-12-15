use {
    crate::{
        gpa::{calculate_adr, gpa_sumcheck_verifier2, run_gpa2},
        types::{Challenges, WhirWitness},
        utils::{batch_forms, form_refs, read_hint},
    },
    anyhow::{ensure, Result},
    ark_ff::AdditiveGroup,
    ark_std::One,
    provekit_backend_bn254::{FieldElement, TranscriptSponge, WhirConfig},
    rayon::prelude::*,
    tracing::instrument,
    whir::{
        algebra::multilinear_extend,
        transcript::{ProverState, VerifierState},
        Commitment,
    },
};

pub struct AxisConfig<'a> {
    pub eq_memory:       &'a [FieldElement],
    pub final_timestamp: Vec<FieldElement>,
    pub whir_config:     &'a WhirConfig,
}

#[instrument(skip_all)]
pub fn prove_axis_init_final_product(
    merlin: &mut ProverState<TranscriptSponge>,
    config: AxisConfig<'_>,
    final_ts_witness: WhirWitness,
    challenges: &Challenges,
) -> Result<()> {
    let gamma = &challenges.gamma;
    let tau = &challenges.tau;
    let gamma_sq = *gamma * *gamma;

    let n = config.eq_memory.len();
    debug_assert_eq!(
        config.final_timestamp.len(),
        n,
        "eq_memory and final_timestamp must have equal length"
    );

    // Per element:
    //   init[i]  = i*gamma_sq + eq[i]*gamma - tau
    //   final[i] = init[i] + final_ts[i]
    let gpa_leaves = tracing::info_span!("build_init_final_vecs").in_scope(|| {
        let mut buf = vec![FieldElement::ZERO; 2 * n];
        let (init_section, final_section) = buf.split_at_mut(n);

        init_section
            .par_iter_mut()
            .zip(final_section.par_iter_mut())
            .enumerate()
            .for_each(|(i, (init_slot, final_slot))| {
                let base =
                    FieldElement::from(i as u64) * gamma_sq + config.eq_memory[i] * gamma - tau;
                *init_slot = base;
                *final_slot = base + config.final_timestamp[i];
            });
        buf
    });

    let gpa_randomness = run_gpa2(merlin, gpa_leaves)?;
    let (_combination_randomness, evaluation_randomness) = gpa_randomness.split_at(1);

    let final_ts_eval = multilinear_extend(&config.final_timestamp, evaluation_randomness);
    merlin.prover_hint(&final_ts_eval);

    let forms = batch_forms(config.whir_config, 1, &[evaluation_randomness]);
    let _ = config
        .whir_config
        .prove(merlin, final_ts_witness, &form_refs(&forms), &[
            final_ts_eval,
        ]);

    Ok(())
}

#[instrument(skip_all)]
pub fn verify_axis(
    arthur: &mut VerifierState<'_, TranscriptSponge>,
    num_axis_items: usize,
    whir_config: &WhirConfig,
    finalts_commitment: Commitment<FieldElement>,
    init_mem_fn: impl Fn(&[FieldElement]) -> FieldElement,
    tau: &FieldElement,
    gamma: &FieldElement,
    claimed_rs: &FieldElement,
    claimed_ws: &FieldElement,
) -> Result<()> {
    let gpa_result = gpa_sumcheck_verifier2(
        arthur,
        provekit_common::utils::next_power_of_two(num_axis_items) + 2,
    )?;

    let claimed_init = gpa_result.claimed_values[0];
    let claimed_final = gpa_result.claimed_values[1];
    let (last_randomness, evaluation_randomness) = gpa_result.randomness.split_at(1);

    let gamma_sq = *gamma * *gamma;

    let init_adr = calculate_adr(evaluation_randomness);
    let init_mem = init_mem_fn(evaluation_randomness);
    let init_opening = init_adr * gamma_sq + init_mem * gamma - tau;

    let final_cntr: FieldElement = read_hint(arthur, "final counter")?;

    let forms = batch_forms(whir_config, 1, &[evaluation_randomness]);
    let forms = form_refs(&forms);
    let finalts_claim = whir_config
        .verify(arthur, finalts_commitment, &forms, &[final_cntr])
        .map_err(|e| anyhow::anyhow!("WHIR verify failed: {e}"))?;
    finalts_claim
        .verify(&forms)
        .map_err(|e| anyhow::anyhow!("FinalClaim check failed for final timestamps: {e}"))?;

    let final_opening = init_adr * gamma_sq + init_mem * gamma + final_cntr - tau;

    let evaluated_value = init_opening * (FieldElement::one() - last_randomness[0])
        + final_opening * last_randomness[0];

    ensure!(
        evaluated_value == gpa_result.last_sumcheck_value,
        "init/final GPA sumcheck final value inconsistent with evaluated multilinear extension"
    );

    ensure!(
        claimed_init * claimed_ws == claimed_final * claimed_rs,
        "memory-checking product mismatch: init * ws != final * rs"
    );

    Ok(())
}
