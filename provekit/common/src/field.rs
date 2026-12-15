//! Field abstraction for the generic proof-system spine.

use {
    crate::{transcript_sponge::with_hash_config, HashConfig},
    ark_ff::FftField,
    std::fmt::Debug,
    whir::{
        algebra::embedding::Embedding,
        transcript::{
            Codec, DomainSeparator, DuplexSpongeInit, Encoding, Proof, ProverState, VerifierState,
        },
    },
};

/// Algebra carrier for a proof field: `Embedding::Source` is the base
/// (committed) field, `Embedding::Target` the extension (challenge) field.
///
/// bn254 uses `Identity<Fr>` (base == ext); a field with a genuine
/// extension uses an embedding whose source and target differ (e.g.
/// `Basefield<Field64_3>`).
pub trait ProofField: Copy + Debug + Eq + Send + Sync {
    /// `Default` lets the spine construct the embedding instance for mixed
    /// base×ext products (`Identity`/`Basefield` both derive it). The extension
    /// (`Target`) must be FFT-friendly and transcript-codec-able — WHIR's
    /// requirement for any challenge/commitment field. The base (`Source`) goes
    /// through the transcript both ways: WHIR opens committed rows as
    /// base-field hints, and the challenges a witness holds are drawn in
    /// the field the witness is committed over.
    type Embedding: Embedding<Source: Codec, Target: FftField + Codec> + Default;

    /// Per-field tag folded into the `.np` proof magic so one field's proof is
    /// rejected by another field's verifier. Must be unique per field; bn254
    /// reserves `0` to keep its legacy magic byte-identical.
    const FIELD_ID: u8;
}

/// Base (committed) field of a [`ProofField`].
pub type Base<P> = <<P as ProofField>::Embedding as Embedding>::Source;

/// Extension (challenge) field of a [`ProofField`].
pub type Ext<P> = <<P as ProofField>::Embedding as Embedding>::Target;

/// Hash and byte-bridge glue, kept out of [`ProofField`]'s algebra surface and
/// composed as a supertrait so [`Ext<Self>`] is nameable.
pub trait FieldHash: ProofField {
    /// Register this field's engines in WHIR's global registries.
    ///
    /// Implementations must be idempotent.
    fn register();

    /// Instance-binding hash of base-field public inputs to an extension
    /// transcript element.
    fn hash_public_inputs(config: HashConfig, inputs: &[Base<Self>]) -> Ext<Self>;

    /// Little-endian bytes of an extension element (32B for `Fr`, 24B for
    /// `Field64_3`).
    fn ext_to_bytes_le(x: &Ext<Self>) -> Vec<u8>;

    /// Fiat-Shamir transcript sponge for this field, selected at runtime by
    /// [`crate::HashConfig`]. Byte-oriented (`U = u8`) so the spine names it
    /// generically without depending on any concrete field's hash.
    ///
    /// WHIR initializes the sponge from its type alone, so
    /// [`DuplexSpongeInit::init`] reads the configuration to build from
    /// [`crate::transcript_sponge::selected_hash_config`].
    type Sponge: DuplexSpongeInit<U = u8> + Send;

    /// Start a prover transcript whose sponge matches `config`.
    fn prover_state<I: Encoding>(
        config: HashConfig,
        ds: &DomainSeparator<'_, I>,
    ) -> ProverState<Self::Sponge> {
        with_hash_config(config, || ProverState::new(ds))
    }

    /// Start a verifier transcript whose sponge matches `config`.
    fn verifier_state<'a, I: Encoding>(
        config: HashConfig,
        ds: &DomainSeparator<'_, I>,
        proof: &'a Proof,
    ) -> VerifierState<'a, Self::Sponge> {
        with_hash_config(config, || VerifierState::new(ds, proof))
    }

    // TODO: add a base-field (`Source`) byte bridge when one is needed.
}
