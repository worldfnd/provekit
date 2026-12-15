// The on-disk file-format glue lives behind the `io` module, which is not
// compiled for wasm (no filesystem). wasm serializes proofs via serde/postcard
// instead, so gate these impls out there.
#[cfg(not(target_arch = "wasm32"))]
use crate::{
    binary_format,
    file::{Compression, FileFormat, MaybeHashAware},
};
#[cfg(debug_assertions)]
use std::fmt::Debug;
#[cfg(debug_assertions)]
use whir::transcript::Interaction;
use {
    crate::{
        field::{Base, Ext, FieldHash, ProofField},
        utils::{next_power_of_two, serde_hex},
        HashConfig, PublicInputs, R1CS,
    },
    serde::{Deserialize, Deserializer, Serialize},
    std::sync::OnceLock,
    whir::{
        algebra::embedding::{Embedding, Identity},
        engines::EngineId,
        transcript, DecodingRegime, DeriveError, JointOpeningConfig, KneeWeight, Mode, Params,
        ProtocolConfig, RateSchedule,
    },
};

/// Hiding property of the witness commitment. Chosen when the scheme is
/// built (`prepare --witness-mode`) and recorded in `whir_witness`, so proving
/// and verifying follow it without further configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WitnessCommitmentMode {
    Standard,
    #[default]
    ZeroKnowledge,
}

impl From<WitnessCommitmentMode> for Mode {
    fn from(mode: WitnessCommitmentMode) -> Self {
        match mode {
            WitnessCommitmentMode::Standard => Self::Standard,
            WitnessCommitmentMode::ZeroKnowledge => Self::ZeroKnowledge,
        }
    }
}

impl std::str::FromStr for WitnessCommitmentMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "standard" => Ok(Self::Standard),
            "zk" => Ok(Self::ZeroKnowledge),
            _ => Err(format!(
                "Invalid witness commitment mode: '{s}'. Valid options: standard, zk"
            )),
        }
    }
}

/// Knee weight of the witness commitment's adaptive per-round rate schedule:
/// the balanced point between prover time and proof size.
const WITNESS_KNEE_WEIGHT: f64 = 0.5;

/// Log inverse rate at which the witness commitment's capped schedule stops
/// growing.
const WITNESS_RATE_CAP: u32 = 4;

/// Rate schedules of the witness commitment, in order of preference. Over a
/// 192-bit challenge field the adaptive planner finds no zero-knowledge
/// schedule at some witness sizes where a capped schedule exists.
fn witness_rate_schedules() -> [RateSchedule; 2] {
    [
        RateSchedule::Adaptive(KneeWeight::from(WITNESS_KNEE_WEIGHT)),
        RateSchedule::Capped(WITNESS_RATE_CAP),
    ]
}

/// Target security level for the witness and blinding commitments, in bits.
const WHIR_SECURITY_BITS: u32 = 128;

/// Per-slot proof-of-work budget for both commitments, in bits.
const WHIR_POW_BITS: u32 = 10;

/// Starting log inverse rate shared by both commitments.
const WHIR_STARTING_LOG_INV_RATE: u32 = 2;

/// WHIR witness-domain floor: prover work is flat at or below `2^13` variables,
/// so smaller commitments are padded up to this many variables.
pub const MIN_WHIR_NUM_VARIABLES: usize = 13;

/// WHIR folding factors, shared by the witness and blinding commitments.
const WHIR_INITIAL_FOLDING_FACTOR: usize = 3;
const WHIR_FOLDING_FACTOR: usize = 3;

/// Domain floor for the ext blinding commitment: smallest WHIR domain valid for
/// the folding factors (not the witness floor — `g` is only `4 * m_0` coeffs).
const MIN_BLINDING_NUM_VARIABLES: usize = WHIR_INITIAL_FOLDING_FACTOR + WHIR_FOLDING_FACTOR;

/// Minimum sumcheck rounds, keeping the constraint-domain polynomial
/// non-trivial.
const MIN_SUMCHECK_NUM_VARIABLES: usize = 1;

/// Shared WHIR security profile for ProveKit commitments to a vector of `size`
/// elements.
///
/// Uses 128-bit security under the Johnson bound, rate 2, folding factor 3,
/// and 10 proof-of-work bits.
pub const fn whir_protocol_params(
    hash_id: EngineId,
    size: usize,
    mode: Mode,
    schedule: RateSchedule,
) -> Params {
    Params {
        mode,
        regime: DecodingRegime::Johnson,
        bits: WHIR_SECURITY_BITS,
        pow: WHIR_POW_BITS,
        hash: hash_id,
        size,
        rate: WHIR_STARTING_LOG_INV_RATE,
        folds: [WHIR_INITIAL_FOLDING_FACTOR, WHIR_FOLDING_FACTOR],
        schedule,
    }
}

/// Joint-opening parameters of a two-stage witness, derived on first use from
/// the witness parameters. Not part of the scheme's identity: it is skipped by
/// serialization and equal to every other cache.
pub struct JointOpeningCache<P: ProofField>(OnceLock<JointOpeningConfig<P::Embedding>>);

impl<P: ProofField> Default for JointOpeningCache<P> {
    fn default() -> Self {
        Self(OnceLock::new())
    }
}

impl<P: ProofField> Clone for JointOpeningCache<P> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<P: ProofField> std::fmt::Debug for JointOpeningCache<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("JointOpeningCache")
            .field(&self.0.get().is_some())
            .finish()
    }
}

impl<P: ProofField> PartialEq for JointOpeningCache<P> {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

/// Type alias for the whir domain separator used in provekit's outer protocol.
type WhirDomainSeparator = transcript::DomainSeparator<'static, ()>;

/// Deserialize a WHIR config with `P`'s engines registered. WHIR rebuilds a
/// config from its serialized parameters, which looks up the field's NTT and
/// the hash engine in the global registries.
fn deserialize_config<'de, P, M, D>(deserializer: D) -> Result<ProtocolConfig<M>, D::Error>
where
    P: FieldHash,
    M: Embedding + Default,
    D: Deserializer<'de>,
{
    P::register();
    ProtocolConfig::deserialize(deserializer)
}

/// SHA3-256 hash of a serialized R1CS instance, used to bind the Fiat-Shamir
/// transcript to a concrete circuit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct R1csHash([u8; 32]);

impl R1csHash {
    /// Sentinel value for paths that don't have an R1CS at construction time
    /// (e.g. `new_from_dimensions`). Will trigger a debug assertion if used
    /// in `create_domain_separator`.
    pub const UNSET: Self = Self([0u8; 32]);

    /// Wrap a raw 32-byte digest.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// WHIR proving/verifying parameters for one R1CS instance, generic over the
/// proof field `P`.
///
/// # Zero-knowledge
///
/// - Sumcheck ZK is always on: the Spartan sumcheck rounds are masked by a
///   blinding polynomial `g`, committed separately in `whir_blinding`.
/// - Witness ZK follows the [`WitnessCommitmentMode`] the scheme was built
///   with, recorded in `whir_witness`: [`Mode::ZeroKnowledge`] (the default) is
///   hiding, [`Mode::Standard`] non-hiding. A hiding commitment alone is not
///   full proof ZK — the alpha, public-input, and challenge evaluations are
///   still sent in the clear.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(bound(serialize = "", deserialize = "P: FieldHash"))]
pub struct WhirR1CSScheme<P: ProofField> {
    pub m:                 usize,
    pub w1_size:           usize,
    pub m_0:               usize,
    pub a_num_terms:       usize,
    pub num_challenges:    usize,
    pub challenge_offsets: Vec<usize>,
    pub has_public_inputs: bool,
    /// Base-field witness commitment. Two-stage witnesses commit each stage
    /// with these per-stage parameters and open jointly (see
    /// [`Self::joint_opening`]).
    #[serde(deserialize_with = "deserialize_config::<P, _, _>")]
    pub whir_witness:      ProtocolConfig<P::Embedding>,
    /// Separate ext-field commitment to the Spartan blinding polynomial `g`;
    /// masking the ext-valued sumcheck rounds needs ext randomness, so `g`
    /// cannot ride on the base witness commitment.
    #[serde(deserialize_with = "deserialize_config::<P, _, _>")]
    pub whir_blinding:     ProtocolConfig<Identity<Ext<P>>>,
    #[serde(skip)]
    pub joint_opening:     JointOpeningCache<P>,
    pub r1cs_hash:         R1csHash,
    /// Hash configuration for Merkle commitments, Fiat-Shamir sponge, and
    /// public-input instance binding. Source of truth; the WHIR engine ID
    /// stored inside `whir_witness` is derived from this at construction.
    pub hash_config:       HashConfig,
}

impl<P: ProofField> WhirR1CSScheme<P> {
    /// Return the witness commitment domain size.
    pub const fn domain_size(&self) -> usize {
        1usize << self.m
    }

    /// Return the Spartan-blinding commitment domain size.
    pub const fn blinding_domain_size(&self) -> usize {
        self.whir_blinding.params().size
    }

    /// Parameters for committing the two witness stages separately and opening
    /// them together. Each stage has the size of `whir_witness`.
    pub fn joint_opening(&self) -> anyhow::Result<&JointOpeningConfig<P::Embedding>> {
        if let Some(config) = self.joint_opening.0.get() {
            return Ok(config);
        }
        let config = JointOpeningConfig::derive(*self.whir_witness.params())
            .map_err(|e| anyhow::anyhow!("Invalid joint opening parameters: {e}"))?;
        Ok(self.joint_opening.0.get_or_init(|| config))
    }

    /// Reject a missing or extra witness commitment before indexing
    /// commitments.
    pub fn validate_witness_commitment_count(&self, count: usize) -> anyhow::Result<()> {
        let expected = if self.num_challenges > 0 { 2 } else { 1 };
        anyhow::ensure!(
            count == expected,
            "Expected {expected} witness commitments, received {count}"
        );
        Ok(())
    }

    /// Create a domain separator for the provekit outer protocol.
    ///
    /// The domain separator serializes the entire scheme (including
    /// `r1cs_hash`) into the protocol ID, binding the Fiat-Shamir
    /// transcript to the concrete R1CS instance.
    pub fn create_domain_separator(&self) -> WhirDomainSeparator {
        debug_assert_ne!(
            self.r1cs_hash,
            R1csHash::UNSET,
            "R1CS hash is uninitialized — transcript will not be bound to a concrete circuit"
        );
        transcript::DomainSeparator::protocol(self)
    }
}

impl<P: FieldHash> WhirR1CSScheme<P> {
    /// Validate joint opening parameters before proving or verifying.
    pub fn validate_joint_opening(&self) -> anyhow::Result<()> {
        if self.num_challenges > 0 {
            anyhow::ensure!(
                self.num_challenges == self.challenge_offsets.len(),
                "Challenge count does not match challenge offsets"
            );
            let block_size = 1usize
                .checked_shl(u32::try_from(self.m)?)
                .ok_or_else(|| anyhow::anyhow!("Invalid witness block dimension"))?;
            anyhow::ensure!(
                self.w1_size <= block_size,
                "First witness size exceeds its commitment block"
            );
            anyhow::ensure!(
                self.challenge_offsets
                    .iter()
                    .all(|offset| *offset < block_size),
                "Challenge offset exceeds the second commitment block"
            );
            anyhow::ensure!(
                self.whir_witness.params().size == block_size,
                "Joint opening source size does not match the witness block"
            );
            self.joint_opening()?;
        }
        Ok(())
    }

    /// Build a scheme for a concrete R1CS instance, recording its hash so the
    /// transcript can later be bound to this instance (in
    /// [`Self::create_domain_separator`]).
    ///
    /// The witness commitment domain size, sumcheck rounds, and blinding
    /// commitment size are derived purely from R1CS dimensions.
    pub fn new_for_r1cs(
        r1cs: &R1CS<Base<P>>,
        w1_size: usize,
        num_challenges: usize,
        challenge_offsets: Vec<usize>,
        has_public_inputs: bool,
        hash_config: HashConfig,
        witness_mode: WitnessCommitmentMode,
    ) -> anyhow::Result<Self> {
        let mut scheme = Self::new_from_dimensions(
            r1cs.num_witnesses(),
            r1cs.num_constraints(),
            r1cs.a().iter().count(),
            w1_size,
            num_challenges,
            challenge_offsets,
            has_public_inputs,
            hash_config,
            witness_mode,
        )?;
        scheme.r1cs_hash = r1cs.hash();
        Ok(scheme)
    }

    /// Build a scheme from raw dimensions, leaving `r1cs_hash` unset (the
    /// caller must populate it before creating a domain separator).
    #[allow(clippy::too_many_arguments)]
    pub fn new_from_dimensions(
        num_witnesses: usize,
        num_constraints: usize,
        a_num_entries: usize,
        w1_size: usize,
        num_challenges: usize,
        challenge_offsets: Vec<usize>,
        has_public_inputs: bool,
        hash_config: HashConfig,
        witness_mode: WitnessCommitmentMode,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            num_challenges == challenge_offsets.len(),
            "num_challenges ({num_challenges}) != challenge_offsets.len() ({})",
            challenge_offsets.len()
        );
        anyhow::ensure!(w1_size <= num_witnesses, "w1_size exceeds total witnesses");
        let w2_size = num_witnesses - w1_size;

        let m1_raw = next_power_of_two(w1_size);
        let m2_raw = next_power_of_two(w2_size);
        let m0_raw = next_power_of_two(num_constraints);

        let m = m1_raw.max(m2_raw).max(MIN_WHIR_NUM_VARIABLES);
        let m_0 = m0_raw.max(MIN_SUMCHECK_NUM_VARIABLES);

        let scheme = Self {
            m,
            m_0,
            a_num_terms: next_power_of_two(a_num_entries),
            whir_witness: Self::witness_config(
                m,
                hash_config.engine_id(),
                witness_mode,
                num_challenges > 0,
            )?,
            whir_blinding: Self::new_blinding_config_for_size(m_0, hash_config.engine_id())?,
            joint_opening: JointOpeningCache::default(),
            w1_size,
            num_challenges,
            challenge_offsets,
            has_public_inputs,
            r1cs_hash: R1csHash::UNSET,
            hash_config,
        };
        scheme.validate_joint_opening()?;
        Ok(scheme)
    }

    /// Build the witness config: commits in `P`'s base field, opens at
    /// extension-field points.
    pub fn new_witness_config_for_size(
        num_variables: usize,
        hash_id: EngineId,
        witness_mode: WitnessCommitmentMode,
    ) -> anyhow::Result<ProtocolConfig<P::Embedding>> {
        Self::witness_config(num_variables, hash_id, witness_mode, false)
    }

    /// Derive the witness config under the first rate schedule that supports
    /// it and, for a two-stage witness, the joint opening of both stages.
    fn witness_config(
        num_variables: usize,
        hash_id: EngineId,
        witness_mode: WitnessCommitmentMode,
        two_stage: bool,
    ) -> anyhow::Result<ProtocolConfig<P::Embedding>> {
        P::register();
        let nv = num_variables.max(MIN_WHIR_NUM_VARIABLES);
        let derive = |schedule| {
            let params = whir_protocol_params(hash_id, 1 << nv, witness_mode.into(), schedule);
            let config = ProtocolConfig::<P::Embedding>::derive(params)?;
            if two_stage {
                JointOpeningConfig::<P::Embedding>::derive(params)?;
            }
            Ok::<_, DeriveError>(config)
        };
        let [preferred, fallback] = witness_rate_schedules();
        derive(preferred)
            .or_else(|error| derive(fallback).map_err(|_| error))
            .map_err(|e| {
                anyhow::anyhow!("WHIR witness config derivation failed at {nv} variables: {e}")
            })
    }

    /// Build the WHIR config for the blinding polynomial `g`: its `4 * m_0`
    /// cubic coefficients committed in the ext field via `Identity`. The
    /// commitment is non-hiding and steps its rate by the folding factor each
    /// round.
    pub fn new_blinding_config_for_size(
        m_0: usize,
        hash_id: EngineId,
    ) -> anyhow::Result<ProtocolConfig<Identity<Ext<P>>>> {
        P::register();
        let nv_blind = next_power_of_two(4 * m_0).max(MIN_BLINDING_NUM_VARIABLES);
        let params = whir_protocol_params(
            hash_id,
            1 << nv_blind,
            Mode::Standard,
            RateSchedule::Stepping,
        );
        ProtocolConfig::<Identity<Ext<P>>>::derive(params).map_err(|e| {
            anyhow::anyhow!("WHIR blinding config derivation failed at {nv_blind} variables: {e}")
        })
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
    #[serde(skip)]
    pub pattern: Vec<Interaction>,
}

/// A ProveKit proof: the public inputs bound to the instance plus the WHIR
/// proof payload. Produced by any frontend (Noir, Mavros), generic over the
/// proof field — the payload is field-agnostic bytes and the public inputs
/// live in the base field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct ProvekitProof<P: ProofField> {
    pub public_inputs:   PublicInputs<Base<P>>,
    pub whir_r1cs_proof: WhirR1CSProof,
}

/// Formats whose magic `.np` must never alias.
#[cfg(not(target_arch = "wasm32"))]
const NON_NP_FORMATS: [[u8; 8]; 3] = [
    binary_format::PROVER_FORMAT,
    binary_format::VERIFIER_FORMAT,
    binary_format::NOIR_PROOF_SCHEME_FORMAT,
];

#[cfg(not(target_arch = "wasm32"))]
const fn formats_eq(a: [u8; 8], b: [u8; 8]) -> bool {
    let mut i = 0;
    while i < 8 {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Derive the `.np` format magic from [`ProofField::FIELD_ID`] by offsetting
/// the final magic byte: bn254 (id 0) keeps the historical magic, other fields
/// a distinct one.
///
/// The offset is a bijection on `u8`, so distinct ids always yield distinct
/// magics — at the cost of reserving all 256 values of the final byte.
#[cfg(not(target_arch = "wasm32"))]
const fn np_format(field_id: u8) -> [u8; 8] {
    let mut f = binary_format::NOIR_PROOF_FORMAT;
    f[7] = f[7].wrapping_add(field_id);

    let mut i = 0;
    while i < NON_NP_FORMATS.len() {
        assert!(
            !formats_eq(f, NON_NP_FORMATS[i]),
            "FIELD_ID makes the `.np` magic collide with another ProveKit file format"
        );
        i += 1;
    }
    f
}

#[cfg(not(target_arch = "wasm32"))]
impl<P: ProofField> FileFormat for ProvekitProof<P> {
    const FORMAT: [u8; 8] = np_format(<P as ProofField>::FIELD_ID);
    const EXTENSION: &'static str = "np";
    const VERSION: (u16, u16) = binary_format::NOIR_PROOF_VERSION;
    const COMPRESSION: Compression = Compression::Zstd;
}

#[cfg(not(target_arch = "wasm32"))]
impl<P: ProofField> MaybeHashAware for ProvekitProof<P> {
    fn maybe_hash_config(&self) -> Option<HashConfig> {
        None
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use {
        super::{binary_format, np_format, NON_NP_FORMATS},
        std::collections::HashSet,
    };

    #[test]
    fn np_format_preserves_bn254() {
        assert_eq!(np_format(0), binary_format::NOIR_PROOF_FORMAT);
    }

    #[test]
    fn np_format_is_collision_free_over_every_field_id() {
        let magics: HashSet<[u8; 8]> = (0..=u8::MAX).map(np_format).collect();
        assert_eq!(magics.len(), 256, "FIELD_ID -> magic must be injective");
        for other in NON_NP_FORMATS {
            assert!(
                !magics.contains(&other),
                "`.np` magic space collides with {:?}",
                std::str::from_utf8(&other)
            );
        }
    }
}
