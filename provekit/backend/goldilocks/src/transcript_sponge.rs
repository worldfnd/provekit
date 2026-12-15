//! Runtime-selectable Fiat-Shamir transcript sponge.
//!
//! A single enum delegates to the concrete sponge at runtime, so the spine need
//! not be generic over a sponge type parameter. The branch cost is negligible
//! next to the hashing itself.

use {
    provekit_common::{
        transcript_sponge::{selected_hash_config, Blake3Sponge},
        HashConfig,
    },
    spongefish::{instantiations, DuplexSpongeInit, DuplexSpongeInterface},
    std::fmt,
};

/// SHA-256 as a duplex sponge, through spongefish's digest bridge.
type Sha256Sponge = instantiations::Hash<sha2_digest011::Sha256>;

/// Fiat-Shamir transcript sponge, selected at runtime by [`HashConfig`].
///
/// Delegates all [`DuplexSpongeInterface`] calls to the active variant.
#[derive(Clone)]
// Sponge states are kept inline to avoid heap indirection in the Fiat-Shamir path.
#[allow(clippy::large_enum_variant)]
pub enum TranscriptSponge {
    Sha256(Sha256Sponge),
    Blake3(Blake3Sponge),
    Keccak(instantiations::Keccak),
}

impl fmt::Debug for TranscriptSponge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sha256(_) => f.debug_tuple("Sha256").finish(),
            Self::Blake3(_) => f.debug_tuple("Blake3").finish(),
            Self::Keccak(_) => f.debug_tuple("Keccak").finish(),
        }
    }
}

impl TranscriptSponge {
    /// Create the sponge matching `config`, seeded by `session_id`.
    ///
    /// # Panics
    /// Panics for [`HashConfig::Skyscraper`] and [`HashConfig::Poseidon2`],
    /// which operate on 256-bit field elements and are not defined over this
    /// field.
    pub fn from_config(config: HashConfig, session_id: &[u8; 32]) -> Self {
        match config {
            HashConfig::Sha256 => Self::Sha256(DuplexSpongeInit::init(session_id)),
            HashConfig::Blake3 => Self::Blake3(DuplexSpongeInit::init(session_id)),
            HashConfig::Keccak => Self::Keccak(DuplexSpongeInit::init(session_id)),
            HashConfig::Skyscraper | HashConfig::Poseidon2 => {
                panic!(
                    "HashConfig::{config:?} operates on 256-bit elements and is unsupported here"
                )
            }
        }
    }
}

impl DuplexSpongeInit for TranscriptSponge {
    /// Builds the variant selected by the enclosing
    /// [`provekit_common::transcript_sponge::with_hash_config`].
    ///
    /// # Panics
    ///
    /// Panics outside such a scope: start transcripts with
    /// `FieldHash::prover_state` / `FieldHash::verifier_state`.
    fn init(session_id: &[u8; 32]) -> Self {
        let config = selected_hash_config()
            .expect("the transcript sponge is built inside `with_hash_config`");
        Self::from_config(config, session_id)
    }
}

impl DuplexSpongeInterface for TranscriptSponge {
    type U = u8;

    fn absorb(&mut self, input: &[u8]) -> &mut Self {
        match self {
            Self::Sha256(s) => {
                s.absorb(input);
            }
            Self::Blake3(s) => {
                s.absorb(input);
            }
            Self::Keccak(s) => {
                s.absorb(input);
            }
        }
        self
    }

    fn squeeze(&mut self, output: &mut [u8]) -> &mut Self {
        match self {
            Self::Sha256(s) => {
                s.squeeze(output);
            }
            Self::Blake3(s) => {
                s.squeeze(output);
            }
            Self::Keccak(s) => {
                s.squeeze(output);
            }
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use {super::*, provekit_common::transcript_sponge::with_hash_config};

    const CONFIGS: [HashConfig; 3] = [HashConfig::Sha256, HashConfig::Blake3, HashConfig::Keccak];

    fn challenge(config: HashConfig, session: u8, input: &[u8]) -> [u8; 32] {
        let mut sponge = with_hash_config(config, || TranscriptSponge::init(&[session; 32]));
        sponge.absorb(input);
        let mut out = [0u8; 32];
        sponge.squeeze(&mut out);
        out
    }

    #[test]
    fn init_builds_the_selected_variant() {
        for config in CONFIGS {
            let sponge = with_hash_config(config, || TranscriptSponge::init(&[0; 32]));
            assert_eq!(format!("{sponge:?}"), format!("{config:?}"));
        }
    }

    #[test]
    fn challenges_depend_on_hash_session_and_input() {
        for config in CONFIGS {
            let base = challenge(config, 1, b"message");
            assert_eq!(base, challenge(config, 1, b"message"));
            assert_ne!(base, challenge(config, 2, b"message"));
            assert_ne!(base, challenge(config, 1, b"other"));
        }
        assert_ne!(
            challenge(HashConfig::Sha256, 1, b"message"),
            challenge(HashConfig::Keccak, 1, b"message")
        );
        assert_ne!(
            challenge(HashConfig::Sha256, 1, b"message"),
            challenge(HashConfig::Blake3, 1, b"message")
        );
    }

    #[test]
    #[should_panic(expected = "unsupported here")]
    fn field_native_hashes_are_refused() {
        let _ = with_hash_config(HashConfig::Skyscraper, || TranscriptSponge::init(&[0; 32]));
    }

    #[test]
    #[should_panic(expected = "inside `with_hash_config`")]
    fn init_outside_a_selection_panics() {
        let _ = TranscriptSponge::init(&[0; 32]);
    }
}
