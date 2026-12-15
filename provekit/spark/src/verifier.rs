use {
    crate::{
        gpa::gpa_sumcheck_verifier4,
        memory::verify_axis,
        setup::{extract_commitments, PrecomputedCommitments},
        sumcheck::{run_parallel_sumchecks_verifier, run_sumcheck_verifier_spark},
        types::{MatrixDimensions, SparkProof, SparkSetup, SparkWhirConfigs},
        utils::{batch_forms, form_refs, read_hint, read_hints},
    },
    anyhow::{ensure, Context, Result},
    ark_ff::{AdditiveGroup, Field, Zero},
    provekit_backend_bn254::{
        spark::{SparkColQuery, SparkQueryBatch},
        Bn254Field, FieldElement, TranscriptSponge,
    },
    provekit_common::{
        utils::{next_power_of_two, sumcheck::calculate_eq},
        FieldHash,
    },
    tracing::instrument,
    whir::transcript::{DomainSeparator, Proof, VerifierMessage, VerifierState},
};

pub struct SparkVerifierScheme;

impl SparkVerifierScheme {
    #[instrument(skip_all)]
    pub fn verify(
        &self,
        proof: SparkProof,
        setup: &SparkSetup,
        batch: &SparkQueryBatch,
    ) -> Result<()> {
        ensure!(
            !batch.queries.is_empty(),
            "SPARK verifier needs at least one query"
        );

        let precomputed_commitments = extract_commitments(setup)?;

        let whir_proof = Proof {
            narg_string: proof.0.narg_string,
            hints: proof.0.hints,
            #[cfg(debug_assertions)]
            pattern: proof.0.pattern,
        };
        let mut arthur = Bn254Field::verifier_state(
            setup.hash_config,
            &DomainSeparator::protocol(&setup.whir_configs)
                .session(&setup.transcript.narg_string)
                .instance(&batch.hash_bytes()?),
            &whir_proof,
        );

        let request: SparkColQuery = if batch.queries.len() == 1 {
            batch.queries[0].clone()
        } else {
            let beta: FieldElement = arthur.verifier_message();

            let mut claimed_evals = [FieldElement::ZERO; 3];
            let mut beta_pow = FieldElement::ONE;
            for query in &batch.queries {
                claimed_evals[0] += beta_pow * query.claimed_a;
                claimed_evals[1] += beta_pow * query.claimed_b;
                claimed_evals[2] += beta_pow * query.claimed_c;
                beta_pow *= beta;
            }

            let domain_size = setup.matrix_dimensions.num_cols / 2;
            ensure!(
                domain_size.is_power_of_two(),
                "SPARK domain_size must be a power of two (got {domain_size})"
            );
            let variable_count = domain_size.ilog2() as usize;
            let (final_claims, folded, folding_randomness) =
                run_parallel_sumchecks_verifier(&mut arthur, variable_count, claimed_evals)
                    .context("verifying parallel sumchecks")?;

            let mut h_at_fr = FieldElement::ZERO;
            let mut beta_pow = FieldElement::ONE;
            for query in &batch.queries {
                h_at_fr += beta_pow * calculate_eq(&query.col, &folding_randomness);
                beta_pow *= beta;
            }
            ensure!(
                final_claims[0] == h_at_fr * folded[0],
                "parallel sumcheck final-equation check failed (a)"
            );
            ensure!(
                final_claims[1] == h_at_fr * folded[1],
                "parallel sumcheck final-equation check failed (b)"
            );
            ensure!(
                final_claims[2] == h_at_fr * folded[2],
                "parallel sumcheck final-equation check failed (c)"
            );

            SparkColQuery {
                col:       folding_randomness,
                claimed_a: folded[0],
                claimed_b: folded[1],
                claimed_c: folded[2],
            }
        };

        let r: FieldElement = arthur.verifier_message();
        ensure!(
            !(FieldElement::ONE + r).is_zero(),
            "SPARK RLC randomness must not equal -1 (would zero the denominator)"
        );

        let b1 = r / (FieldElement::ONE + r);
        let combined = request.claimed_a + r * request.claimed_b + r * r * request.claimed_c;
        let claimed_value = combined / (FieldElement::ONE + r) / (FieldElement::ONE + r);

        let extended_row: Vec<FieldElement> = std::iter::once(b1)
            .chain(batch.row.iter().copied())
            .collect();
        let extended_col: Vec<FieldElement> = std::iter::once(b1)
            .chain(request.col.iter().copied())
            .collect();

        verify_spark_single_matrix(
            &setup.whir_configs,
            setup.matrix_dimensions.clone(),
            &mut arthur,
            precomputed_commitments,
            &extended_row,
            &extended_col,
            &claimed_value,
        )
    }
}

#[instrument(skip_all)]
pub(crate) fn verify_spark_single_matrix(
    whir_configs: &SparkWhirConfigs,
    matrix_dimensions: MatrixDimensions,
    arthur: &mut VerifierState<'_, TranscriptSponge>,
    precomputed_commitments: PrecomputedCommitments,
    row: &[FieldElement],
    col: &[FieldElement],
    claimed_value: &FieldElement,
) -> Result<()> {
    let e_values_commitment = whir_configs
        .num_terms_2batched
        .receive_commitment(arthur)
        .map_err(|e| anyhow::anyhow!("Failed to receive e_values commitment: {e}"))?;

    let (randomness, last_sumcheck_value) = run_sumcheck_verifier_spark(
        arthur,
        next_power_of_two(matrix_dimensions.nonzero_terms),
        *claimed_value,
    )
    .context("While verifying SPARK sumcheck")?;
    let folding_randomness = randomness;

    let sumcheck_hints: [FieldElement; 3] = read_hints(arthur, "SPARK sumcheck final folds")?;

    ensure!(
        last_sumcheck_value == sumcheck_hints[0] * sumcheck_hints[1] * sumcheck_hints[2],
        "SPARK sumcheck final folds inconsistent with claimed last value"
    );

    let tau: FieldElement = arthur.verifier_message();
    let gamma: FieldElement = arthur.verifier_message();

    let gpa_result = gpa_sumcheck_verifier4(
        arthur,
        provekit_common::utils::next_power_of_two(matrix_dimensions.nonzero_terms) + 3,
    )?;

    let (combination_randomness, evaluation_randomness) = gpa_result.randomness.split_at(2);

    let claimed_row_rs = gpa_result.claimed_values[0];
    let claimed_row_ws = gpa_result.claimed_values[1];
    let claimed_col_rs = gpa_result.claimed_values[2];
    let claimed_col_ws = gpa_result.claimed_values[3];

    let row_adr: FieldElement = read_hint(arthur, "row_adr")?;
    let row_timestamp: FieldElement = read_hint(arthur, "row_timestamp")?;
    let col_adr: FieldElement = read_hint(arthur, "col_adr")?;
    let col_timestamp: FieldElement = read_hint(arthur, "col_timestamp")?;

    let row_field_at_fold: FieldElement = read_hint(arthur, "row_field_at_fold")?;
    let read_row_at_fold: FieldElement = read_hint(arthur, "read_row_at_fold")?;
    let col_field_at_fold: FieldElement = read_hint(arthur, "col_field_at_fold")?;
    let read_col_at_fold: FieldElement = read_hint(arthur, "read_col_at_fold")?;
    let vals_at_eval: FieldElement = read_hint(arthur, "vals_at_eval")?;

    // Layout: point-major, then poly. Polys: [vals, row_field, read_row,
    // col_field, read_col].
    let vals_rs_ws_forms = batch_forms(&whir_configs.num_terms_5batched, 5, &[
        &folding_randomness,
        evaluation_randomness,
    ]);
    let vals_rs_ws_forms = form_refs(&vals_rs_ws_forms);
    let vals_rs_ws_claim = whir_configs
        .num_terms_5batched
        .verify(
            arthur,
            precomputed_commitments.vals_rsws,
            &vals_rs_ws_forms,
            &[
                // folding point
                sumcheck_hints[0],
                row_field_at_fold,
                read_row_at_fold,
                col_field_at_fold,
                read_col_at_fold,
                // evaluation point
                vals_at_eval,
                row_adr,
                row_timestamp,
                col_adr,
                col_timestamp,
            ],
        )
        .map_err(|e| anyhow::anyhow!("WHIR verify failed for vals_rs_ws: {e}"))?;
    vals_rs_ws_claim
        .verify(&vals_rs_ws_forms)
        .map_err(|e| anyhow::anyhow!("FinalClaim check failed for vals_rs_ws: {e}"))?;

    let row_mem: FieldElement = read_hint(arthur, "row_mem")?;
    let col_mem: FieldElement = read_hint(arthur, "col_mem")?;

    let e_values_forms = batch_forms(&whir_configs.num_terms_2batched, 2, &[
        &folding_randomness,
        evaluation_randomness,
    ]);
    let e_values_forms = form_refs(&e_values_forms);
    let e_values_combined_claim = whir_configs
        .num_terms_2batched
        .verify(arthur, e_values_commitment, &e_values_forms, &[
            sumcheck_hints[1],
            sumcheck_hints[2],
            row_mem,
            col_mem,
        ])
        .map_err(|e| anyhow::anyhow!("WHIR verify failed for e_values (combined): {e}"))?;
    e_values_combined_claim
        .verify(&e_values_forms)
        .map_err(|e| anyhow::anyhow!("FinalClaim check failed for e_values (combined): {e}"))?;

    let gamma_sq = gamma * gamma;

    let row_rs_opening = row_adr * gamma_sq + row_mem * gamma + row_timestamp - tau;
    let row_ws_opening =
        row_adr * gamma_sq + row_mem * gamma + row_timestamp + FieldElement::ONE - tau;
    let col_rs_opening = col_adr * gamma_sq + col_mem * gamma + col_timestamp - tau;
    let col_ws_opening =
        col_adr * gamma_sq + col_mem * gamma + col_timestamp + FieldElement::ONE - tau;

    let evaluated_value = row_rs_opening
        * (FieldElement::ONE - combination_randomness[0])
        * (FieldElement::ONE - combination_randomness[1])
        + row_ws_opening
            * (FieldElement::ONE - combination_randomness[0])
            * combination_randomness[1]
        + col_rs_opening
            * combination_randomness[0]
            * (FieldElement::ONE - combination_randomness[1])
        + col_ws_opening * combination_randomness[0] * combination_randomness[1];

    ensure!(
        evaluated_value == gpa_result.last_sumcheck_value,
        "rs/ws GPA sumcheck final value inconsistent with evaluated multilinear extension"
    );

    verify_axis(
        arthur,
        matrix_dimensions.num_rows,
        &whir_configs.row,
        precomputed_commitments.a_row_finalts,
        |eval_rand| calculate_eq(row, eval_rand),
        &tau,
        &gamma,
        &claimed_row_rs,
        &claimed_row_ws,
    )?;

    verify_axis(
        arthur,
        matrix_dimensions.num_cols,
        &whir_configs.col,
        precomputed_commitments.a_col_finalts,
        |eval_rand| calculate_eq(col, eval_rand),
        &tau,
        &gamma,
        &claimed_col_rs,
        &claimed_col_ws,
    )?;

    Ok(())
}
