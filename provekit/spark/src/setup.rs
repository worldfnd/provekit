use {
    crate::{
        prover::SparkProverScheme,
        types::{SparkMatrix, SparkSetup, SparkWitnesses},
        utils::batch_vector,
    },
    anyhow::Result,
    provekit_backend_bn254::{Bn254Field, FieldElement, SparkWhirConfigs},
    provekit_common::{FieldHash, HashConfig, WhirR1CSProof},
    tracing::instrument,
    whir::{
        transcript::{codecs::Empty, DomainSeparator, Proof},
        Commitment,
    },
};

pub(crate) struct PrecomputedCommitments {
    pub vals_rsws:     Commitment<FieldElement>,
    pub a_row_finalts: Commitment<FieldElement>,
    pub a_col_finalts: Commitment<FieldElement>,
}

#[instrument(skip_all)]
pub fn preprocess_spark(matrix: &SparkMatrix, hash_config: HashConfig) -> SparkSetup {
    let num_rows = matrix.timestamps.final_row.len();
    let num_cols = matrix.timestamps.final_col.len();
    let nonzero_terms = matrix.coo.val.len();
    let scheme = SparkProverScheme::new(num_rows, num_cols, nonzero_terms, hash_config);

    let (transcript, _witnesses) = commit_matrix(&scheme.whir_configs, matrix, hash_config);
    SparkSetup {
        whir_configs: scheme.whir_configs,
        matrix_dimensions: scheme.matrix_dimensions,
        transcript,
        hash_config,
    }
}

/// Commit to the matrix: its values with the row and column addresses and read
/// timestamps in one batch, then the final row and column timestamps. Returns
/// the commitment transcript and the prover state of each commitment.
///
/// The commitments are not hiding, so the transcript is a function of the
/// matrix alone.
#[instrument(skip_all)]
pub(crate) fn commit_matrix(
    whir_configs: &SparkWhirConfigs,
    matrix: &SparkMatrix,
    hash_config: HashConfig,
) -> (WhirR1CSProof, SparkWitnesses) {
    let ds = DomainSeparator::protocol(whir_configs).instance(&Empty);
    let mut merlin = Bn254Field::prover_state(hash_config, &ds);

    let vals_rs_ws_witness = whir_configs.num_terms_5batched.commit(
        &mut merlin,
        batch_vector(&whir_configs.num_terms_5batched, &[
            &matrix.coo.val,
            &matrix.coo.row_field(),
            &matrix.timestamps.read_row_field(),
            &matrix.coo.col_field(),
            &matrix.timestamps.read_col_field(),
        ]),
    );
    let final_row_ts_witness = whir_configs.row.commit(
        &mut merlin,
        batch_vector(&whir_configs.row, &[&matrix.timestamps.final_row_field()]),
    );
    let final_col_ts_witness = whir_configs.col.commit(
        &mut merlin,
        batch_vector(&whir_configs.col, &[&matrix.timestamps.final_col_field()]),
    );
    let proof = merlin.proof();
    let transcript = WhirR1CSProof {
        narg_string: proof.narg_string,
        hints: proof.hints,
        #[cfg(debug_assertions)]
        pattern: proof.pattern,
    };
    let witnesses = SparkWitnesses {
        vals_rs_ws_witness,
        final_row_ts_witness,
        final_col_ts_witness,
    };
    (transcript, witnesses)
}

pub(crate) fn extract_commitments(setup: &SparkSetup) -> Result<PrecomputedCommitments> {
    let setup_ds = DomainSeparator::protocol(&setup.whir_configs).instance(&Empty);
    let setup_proof = Proof {
        narg_string: setup.transcript.narg_string.clone(),
        hints: setup.transcript.hints.clone(),
        #[cfg(debug_assertions)]
        pattern: setup.transcript.pattern.clone(),
    };
    let mut side = Bn254Field::verifier_state(setup.hash_config, &setup_ds, &setup_proof);

    let vals_rsws = setup
        .whir_configs
        .num_terms_5batched
        .receive_commitment(&mut side)
        .map_err(|e| anyhow::anyhow!("Failed to reconstruct vals_rsws commitment: {e}"))?;
    let a_row_finalts = setup
        .whir_configs
        .row
        .receive_commitment(&mut side)
        .map_err(|e| anyhow::anyhow!("Failed to reconstruct row finalts commitment: {e}"))?;
    let a_col_finalts = setup
        .whir_configs
        .col
        .receive_commitment(&mut side)
        .map_err(|e| anyhow::anyhow!("Failed to reconstruct col finalts commitment: {e}"))?;

    Ok(PrecomputedCommitments {
        vals_rsws,
        a_row_finalts,
        a_col_finalts,
    })
}
