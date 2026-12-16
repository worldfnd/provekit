use {
    anyhow::{bail, Result},
    provekit_common::{PublicInputs, WhirConfig, WhirR1CSProof},
    serde::{Deserialize, Serialize},
    std::{fs::File, io::Write},
    tracing::instrument,
};

#[derive(Debug, Serialize, Deserialize)]
pub struct GnarkConfig {
    pub whir_config_witness: WHIRConfigGnark,
    pub log_num_constraints: usize,
    pub log_num_variables:   usize,
    pub log_a_num_terms:     usize,
    pub narg_string:         Vec<u8>,
    pub narg_string_len:     usize,
    pub hints:               Vec<u8>,
    pub hints_len:           usize,
    pub num_challenges:      usize,
    pub w1_size:             usize,
    pub public_inputs:       PublicInputs,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WHIRConfigGnark {
    /// Number of WHIR rounds.
    pub n_rounds:               usize,
    /// Reed-Solomon rate (log₂ of inverse rate).
    pub rate:                   usize,
    /// Number of variables in the multilinear polynomial.
    pub n_vars:                 usize,
    /// Folding factor per round.
    pub folding_factor:         Vec<usize>,
    /// Out-of-domain samples per round.
    pub ood_samples:            Vec<usize>,
    /// Number of queries per round.
    pub num_queries:            Vec<usize>,
    /// Proof-of-work bits per round.
    pub pow_bits:               Vec<i32>,
    /// Final round query count.
    pub final_queries:          usize,
    /// Final round proof-of-work bits.
    pub final_pow_bits:         i32,
    /// Final folding proof-of-work bits.
    pub final_folding_pow_bits: i32,
    /// Domain generator as a string.
    pub domain_generator:       String,
    /// Batch size (number of polynomials committed together).
    pub batch_size:             usize,
}

impl WHIRConfigGnark {
    /// Deprecated: gnark parameter export is not supported with ZOOK.
    pub fn new(_whir_params: &WhirConfig) -> Result<Self> {
        bail!("gnark parameter export is deprecated and not supported with zook")
    }
}

/// Deprecated: gnark parameter export is not supported with ZOOK.
#[instrument(skip_all)]
pub fn gnark_parameters(
    whir_params_witness: &WhirConfig,
    proof: &WhirR1CSProof,
    m_0: usize,
    m: usize,
    a_num_terms: usize,
    num_challenges: usize,
    w1_size: usize,
    public_inputs: &PublicInputs,
) -> Result<GnarkConfig> {
    Ok(GnarkConfig {
        whir_config_witness: WHIRConfigGnark::new(whir_params_witness)?,
        log_num_constraints: m_0,
        log_num_variables: m,
        log_a_num_terms: a_num_terms,
        narg_string: proof.narg_string.clone(),
        narg_string_len: proof.narg_string.len(),
        hints: proof.hints.clone(),
        hints_len: proof.hints.len(),
        num_challenges,
        w1_size,
        public_inputs: public_inputs.clone(),
    })
}

/// Deprecated: gnark parameter export is not supported with ZOOK.
#[instrument(skip_all)]
pub fn write_gnark_parameters_to_file(
    whir_params_witness: &WhirConfig,
    proof: &WhirR1CSProof,
    m_0: usize,
    m: usize,
    a_num_terms: usize,
    num_challenges: usize,
    w1_size: usize,
    public_inputs: &PublicInputs,
    file_path: &str,
) -> Result<()> {
    let gnark_config = gnark_parameters(
        whir_params_witness,
        proof,
        m_0,
        m,
        a_num_terms,
        num_challenges,
        w1_size,
        public_inputs,
    )?;
    let mut file_params = File::create(file_path)?;
    file_params.write_all(serde_json::to_string(&gnark_config)?.as_bytes())?;
    Ok(())
}
