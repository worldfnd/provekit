use {
    anyhow::{ensure, Context, Result},
    ark_std::{One, Zero},
    provekit_common::{
        prefix_covector::{
            build_prefix_covectors, expand_powers, make_challenge_weight, make_public_weight,
            OffsetCovector,
        },
        utils::sumcheck::{
            calculate_eq, eval_cubic_poly, multiply_transposed_by_eq_alpha, transpose_r1cs_matrices,
        },
        FieldElement, PublicInputs, TranscriptSponge, WhirR1CSProof, WhirR1CSScheme, WhirZkConfig,
        R1CS,
    },
    tracing::instrument,
    whir::{
        algebra::linear_form::LinearForm,
        transcript::{Proof, VerifierMessage, VerifierState},
        Commitment,
    },
};

pub struct DataFromSumcheckVerifier {
    r:             Vec<FieldElement>,
    alpha:         Vec<FieldElement>,
    blinding_eval: FieldElement,
    f_at_alpha:    FieldElement,
}

pub trait WhirR1CSVerifier {
    fn verify(
        &self,
        proof: &WhirR1CSProof,
        public_inputs: &PublicInputs,
        r1cs: &R1CS,
    ) -> Result<()>;
}

impl WhirR1CSVerifier for WhirR1CSScheme {
    #[instrument(skip_all)]
    fn verify(
        &self,
        proof: &WhirR1CSProof,
        public_inputs: &PublicInputs,
        r1cs: &R1CS,
    ) -> Result<()> {
        ensure!(r1cs.hash() == self.r1cs_hash, "R1CS hash mismatch");
        ensure!(
            self.has_public_inputs == (r1cs.num_public_inputs > 0),
            "WHIR scheme public-input declaration does not match R1CS"
        );
        ensure!(
            public_inputs.len() == r1cs.num_public_inputs,
            "Public input count mismatch: expected {}, got {}",
            r1cs.num_public_inputs,
            public_inputs.len()
        );
        ensure!(
            r1cs.num_public_inputs < self.w1_size,
            "Constant and public inputs exceed w1_size: {} public inputs, w1_size = {}",
            r1cs.num_public_inputs,
            self.w1_size
        );

        let instance = public_inputs.hash_bytes();
        let ds = self.create_domain_separator().instance(&instance);
        let whir_proof = Proof {
            narg_string: proof.narg_string.clone(),
            hints: proof.hints.clone(),
            #[cfg(debug_assertions)]
            pattern: proof.pattern.clone(),
        };
        let mut arthur = VerifierState::<TranscriptSponge>::new(&ds, &whir_proof);

        let commitment_1 = self
            .whir_witness
            .receive_commitment(&mut arthur)
            .map_err(|_| anyhow::anyhow!("Failed to parse commitment 1"))?;

        let (commitment_2, logup_challenges) = if self.num_challenges > 0 {
            let logup_challenges: Vec<FieldElement> =
                arthur.verifier_message_vec(self.num_challenges);
            (
                Some(
                    self.whir_witness
                        .receive_commitment(&mut arthur)
                        .map_err(|_| anyhow::anyhow!("Failed to parse commitment 2"))?,
                ),
                logup_challenges,
            )
        } else {
            (None, Vec::new())
        };

        let (transposed, sumcheck_result) = rayon::join(
            || transpose_r1cs_matrices(r1cs),
            || run_sumcheck_verifier(&mut arthur, self.m_0),
        );
        let data_from_sumcheck_verifier = sumcheck_result.context("while verifying sumcheck")?;
        let (at, bt, ct) = transposed;

        let x: FieldElement = arthur.verifier_message();

        let alphas = multiply_transposed_by_eq_alpha(
            &at,
            &bt,
            &ct,
            &data_from_sumcheck_verifier.alpha,
            r1cs,
        );

        let blinding_eval = data_from_sumcheck_verifier.blinding_eval;
        let blinding_weights = expand_powers::<4>(&data_from_sumcheck_verifier.alpha);
        let domain_size = 1usize << self.m;
        let blinding_covector = OffsetCovector::new(blinding_weights, self.w1_size, domain_size);

        let (az_at_alpha, bz_at_alpha, cz_at_alpha) = if let Some(commitment_2) = commitment_2 {
            let (alphas_1, alphas_2): (Vec<_>, Vec<_>) = alphas
                .into_iter()
                .map(|mut v| {
                    let v2 = v.split_off(self.w1_size);
                    (v, v2)
                })
                .unzip();
            let alphas_1: [Vec<FieldElement>; 3] = alphas_1
                .try_into()
                .map_err(|_| anyhow::anyhow!("Expected 3 alpha vectors for commitment 1"))?;
            let alphas_2: [Vec<FieldElement>; 3] = alphas_2
                .try_into()
                .map_err(|_| anyhow::anyhow!("Expected 3 alpha vectors for commitment 2"))?;

            let evals_1: [FieldElement; 3] = [
                arthur
                    .prover_hint()
                    .map_err(|_| anyhow::anyhow!("Failed to read evals_1[0]"))?,
                arthur
                    .prover_hint()
                    .map_err(|_| anyhow::anyhow!("Failed to read evals_1[1]"))?,
                arthur
                    .prover_hint()
                    .map_err(|_| anyhow::anyhow!("Failed to read evals_1[2]"))?,
            ];
            let evals_2: [FieldElement; 3] = [
                arthur
                    .prover_hint()
                    .map_err(|_| anyhow::anyhow!("Failed to read evals_2[0]"))?,
                arthur
                    .prover_hint()
                    .map_err(|_| anyhow::anyhow!("Failed to read evals_2[1]"))?,
                arthur
                    .prover_hint()
                    .map_err(|_| anyhow::anyhow!("Failed to read evals_2[2]"))?,
            ];

            let mut weights_1 = build_prefix_covectors(self.m, alphas_1);
            let weights_2 = build_prefix_covectors(self.m, alphas_2);

            let public_1 = expected_public_input_eval(x, public_inputs);
            weights_1.insert(0, make_public_weight(x, public_inputs.len(), self.m));
            let evaluations_1 = vec![public_1, evals_1[0], evals_1[1], evals_1[2], blinding_eval];
            let mut evaluations_2 = evals_2.to_vec();

            // Challenge binding: compute the expected inner product of the
            // Fiat-Shamir challenges directly and pass it to WHIR, which binds
            // the form and evaluation before sampling its RLC challenge.
            let challenge_weight = if !self.challenge_offsets.is_empty() {
                let challenge_eval = expected_challenge_eval(x, &logup_challenges);
                evaluations_2.push(challenge_eval);
                Some(make_challenge_weight(x, &self.challenge_offsets, self.m))
            } else {
                None
            };

            let mut weight_refs_1: Vec<&dyn LinearForm<FieldElement>> = weights_1
                .iter()
                .map(|w| w as &dyn LinearForm<FieldElement>)
                .collect();
            weight_refs_1.push(&blinding_covector as &dyn LinearForm<FieldElement>);

            verify_whir(
                &self.whir_witness,
                &mut arthur,
                commitment_1,
                &weight_refs_1,
                &evaluations_1,
                "WHIR verification failed for c1",
            )?;

            let mut weight_refs_2: Vec<&dyn LinearForm<FieldElement>> = weights_2
                .iter()
                .map(|w| w as &dyn LinearForm<FieldElement>)
                .collect();
            if let Some(ref cw) = challenge_weight {
                weight_refs_2.push(cw as &dyn LinearForm<FieldElement>);
            }
            verify_whir(
                &self.whir_witness,
                &mut arthur,
                commitment_2,
                &weight_refs_2,
                &evaluations_2,
                "WHIR verification failed for c2",
            )?;

            (
                evals_1[0] + evals_2[0],
                evals_1[1] + evals_2[1],
                evals_1[2] + evals_2[2],
            )
        } else {
            let evals: [FieldElement; 3] = [
                arthur
                    .prover_hint()
                    .map_err(|_| anyhow::anyhow!("Failed to read evals[0]"))?,
                arthur
                    .prover_hint()
                    .map_err(|_| anyhow::anyhow!("Failed to read evals[1]"))?,
                arthur
                    .prover_hint()
                    .map_err(|_| anyhow::anyhow!("Failed to read evals[2]"))?,
            ];

            let mut weights = build_prefix_covectors(self.m, alphas);

            let public_eval = expected_public_input_eval(x, public_inputs);
            weights.insert(0, make_public_weight(x, public_inputs.len(), self.m));
            let evaluations = vec![public_eval, evals[0], evals[1], evals[2], blinding_eval];

            let mut weight_refs: Vec<&dyn LinearForm<FieldElement>> = weights
                .iter()
                .map(|w| w as &dyn LinearForm<FieldElement>)
                .collect();
            weight_refs.push(&blinding_covector as &dyn LinearForm<FieldElement>);

            verify_whir(
                &self.whir_witness,
                &mut arthur,
                commitment_1,
                &weight_refs,
                &evaluations,
                "WHIR verification failed",
            )?;

            (evals[0], evals[1], evals[2])
        };

        ensure!(
            data_from_sumcheck_verifier.f_at_alpha
                == (az_at_alpha * bz_at_alpha - cz_at_alpha)
                    * calculate_eq(
                        &data_from_sumcheck_verifier.r,
                        &data_from_sumcheck_verifier.alpha
                    ),
            "last sumcheck value does not match"
        );

        arthur
            .check_eof()
            .map_err(|_| anyhow::anyhow!("Proof contains unparsed trailing bytes"))
    }
}

/// Run `whir_witness.verify`, translating WHIR's debug-only transcript pattern
/// mismatch panic into a normal verification error.
///
/// In debug builds, WHIR's `VerifierState` asserts that every transcript
/// interaction matches the prover-recorded `pattern`. When a forged proof
/// diverges in the transcript before STIR query sampling, the verifier can
/// sample query indices whose Merkle multiproof needs a different number of
/// hints than recorded in `pattern`, triggering a debug-only `Transcript
/// error:` panic before the Merkle root check. Converting that panic to an
/// error ensures debug builds match release builds and never panic on invalid
/// proofs.
fn verify_whir(
    whir_witness: &WhirZkConfig,
    arthur: &mut VerifierState<'_, TranscriptSponge>,
    commitment: Commitment<FieldElement>,
    weight_refs: &[&dyn LinearForm<FieldElement>],
    evaluations: &[FieldElement],
    err_msg: &str,
) -> Result<()> {
    #[cfg(debug_assertions)]
    {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            whir_witness.verify(arthur, commitment, weight_refs, evaluations)
        })) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(anyhow::anyhow!("{err_msg}")),
            Err(payload) => {
                let is_transcript_mismatch = payload
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| payload.downcast_ref::<&str>().copied())
                    .is_some_and(|msg| msg.contains("Transcript error:"));
                if is_transcript_mismatch {
                    Err(anyhow::anyhow!("{err_msg}"))
                } else {
                    std::panic::resume_unwind(payload);
                }
            }
        }
    }
    #[cfg(not(debug_assertions))]
    {
        whir_witness
            .verify(arthur, commitment, weight_refs, evaluations)
            .map_err(|_| anyhow::anyhow!("{err_msg}"))
    }
}

#[instrument(skip_all)]
pub fn run_sumcheck_verifier(
    arthur: &mut VerifierState<'_, TranscriptSponge>,
    m_0: usize,
) -> Result<DataFromSumcheckVerifier> {
    let r: Vec<FieldElement> = arthur.verifier_message_vec(m_0);

    let sum_g: FieldElement = arthur
        .prover_message()
        .map_err(|_| anyhow::anyhow!("Failed to read sum_g"))?;

    let rho: FieldElement = arthur.verifier_message();

    let mut saved_val_for_sumcheck_equality_assertion = rho * sum_g;

    let mut alpha = vec![FieldElement::zero(); m_0];

    for item in &mut alpha {
        let hhat_i: [FieldElement; 4] = [
            arthur
                .prover_message()
                .map_err(|_| anyhow::anyhow!("Failed to read hhat coeff"))?,
            arthur
                .prover_message()
                .map_err(|_| anyhow::anyhow!("Failed to read hhat coeff"))?,
            arthur
                .prover_message()
                .map_err(|_| anyhow::anyhow!("Failed to read hhat coeff"))?,
            arthur
                .prover_message()
                .map_err(|_| anyhow::anyhow!("Failed to read hhat coeff"))?,
        ];
        let alpha_i: FieldElement = arthur.verifier_message();
        *item = alpha_i;
        let hhat_i_at_zero = eval_cubic_poly(hhat_i, FieldElement::zero());
        let hhat_i_at_one = eval_cubic_poly(hhat_i, FieldElement::one());
        ensure!(
            saved_val_for_sumcheck_equality_assertion == hhat_i_at_zero + hhat_i_at_one,
            "Sumcheck equality assertion failed"
        );
        saved_val_for_sumcheck_equality_assertion = eval_cubic_poly(hhat_i, alpha_i);
    }

    let blinding_eval: FieldElement = arthur
        .prover_hint()
        .map_err(|_| anyhow::anyhow!("Failed to read blinding eval"))?;

    let f_at_alpha = saved_val_for_sumcheck_equality_assertion - rho * blinding_eval;

    Ok(DataFromSumcheckVerifier {
        r,
        alpha,
        blinding_eval,
        f_at_alpha,
    })
}

/// Compute `Σ xⁱ · challenges[i]`, the expected inner product of
/// `make_challenge_weight(x, …)` with the committed w2 polynomial.
///
/// WHIR absorbs this value together with the challenge linear form before
/// sampling its RLC challenge, ensuring the committed w2 polynomial stores the
/// correct Fiat-Shamir challenge values at the declared offsets.
fn expected_challenge_eval(x: FieldElement, challenges: &[FieldElement]) -> FieldElement {
    let mut expected = FieldElement::zero();
    let mut x_pow = FieldElement::one();
    for &ch in challenges {
        expected += x_pow * ch;
        x_pow *= x;
    }
    expected
}

/// Compute `1 + Σ x^{i+1} · public_inputs[i]`, the expected inner product of
/// `make_public_weight(x, …)` with the committed w1 polynomial covering the
/// R1CS constant `1` at position 0 and public inputs at positions `1..=N`.
fn expected_public_input_eval(x: FieldElement, public_inputs: &PublicInputs) -> FieldElement {
    let mut expected = FieldElement::one();
    let mut x_pow = x;
    for &pi in &public_inputs.0 {
        expected += x_pow * pi;
        x_pow *= x;
    }
    expected
}
