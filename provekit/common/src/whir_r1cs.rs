#[cfg(debug_assertions)]
use whir::transcript::Interaction;
use {
    crate::{utils::serde_hex, FieldElement},
    serde::{Deserialize, Deserializer, Serialize},
    whir::{algebra::embedding::Identity, transcript, ProtocolConfig},
};

pub type WhirConfig = ProtocolConfig<Identity<FieldElement>>;
pub type WhirZkConfig = ProtocolConfig<Identity<FieldElement>>;

/// Type alias for the whir domain separator used in provekit's outer protocol.
pub type WhirDomainSeparator = transcript::DomainSeparator<'static, ()>;

/// Type alias for the whir prover transcript state.
pub type WhirProverState = transcript::ProverState<crate::TranscriptSponge>;

/// Type alias for the whir proof.
pub type WhirProof = transcript::Proof;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WhirR1CSScheme {
    pub m:                 usize,
    pub w1_size:           usize,
    pub m_0:               usize,
    pub a_num_terms:       usize,
    pub num_challenges:    usize,
    pub challenge_offsets: Vec<usize>,
    pub has_public_inputs: bool,
    #[serde(deserialize_with = "deserialize_whir_witness")]
    pub whir_witness:      WhirZkConfig,
    pub r1cs_hash:         [u8; 32],
}

fn deserialize_whir_witness<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<WhirZkConfig, D::Error> {
    crate::register_ntt();
    WhirZkConfig::deserialize(deserializer)
}

impl WhirR1CSScheme {
    /// Create a domain separator for the provekit outer protocol.
    pub fn create_domain_separator(&self) -> WhirDomainSeparator {
        transcript::DomainSeparator::protocol(self)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WhirR1CSProof {
    #[serde(with = "serde_hex")]
    pub narg_string: Vec<u8>,
    #[serde(with = "serde_hex")]
    pub hints:       Vec<u8>,

    /// Transcript interaction pattern for debug-mode validation.
    /// Populated by the prover; absent from serialized proofs on disk.
    #[cfg(debug_assertions)]
    #[serde(default, skip_serializing)]
    pub pattern: Vec<Interaction>,
}
