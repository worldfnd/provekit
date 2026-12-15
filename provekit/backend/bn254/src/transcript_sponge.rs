//! Runtime-selectable Fiat-Shamir transcript sponge.
//!
//! Instead of making every function generic over a sponge type parameter,
//! we use a single enum that delegates to the concrete sponge at runtime.
//! The branch cost is negligible next to the hashing itself.

use {
    crate::{poseidon2::Poseidon2Sponge, skyscraper::SkyscraperSponge},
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
pub enum TranscriptSponge {
    Sha256(Sha256Sponge),
    Blake3(Blake3Sponge),
    Keccak(instantiations::Keccak),
    Skyscraper(SkyscraperSponge),
    Poseidon2(Poseidon2Sponge),
}

impl fmt::Debug for TranscriptSponge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sha256(_) => f.debug_tuple("Sha256").finish(),
            Self::Blake3(_) => f.debug_tuple("Blake3").finish(),
            Self::Keccak(_) => f.debug_tuple("Keccak").finish(),
            Self::Skyscraper(_) => f.debug_tuple("Skyscraper").finish(),
            Self::Poseidon2(_) => f.debug_tuple("Poseidon2").finish(),
        }
    }
}

impl TranscriptSponge {
    /// Create the sponge matching `config`, seeded by `session_id`.
    pub fn from_config(config: HashConfig, session_id: &[u8; 32]) -> Self {
        match config {
            HashConfig::Sha256 => Self::Sha256(DuplexSpongeInit::init(session_id)),
            HashConfig::Blake3 => Self::Blake3(DuplexSpongeInit::init(session_id)),
            HashConfig::Keccak => Self::Keccak(DuplexSpongeInit::init(session_id)),
            HashConfig::Skyscraper => Self::Skyscraper(DuplexSpongeInit::init(session_id)),
            HashConfig::Poseidon2 => Self::Poseidon2(DuplexSpongeInit::init(session_id)),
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
            Self::Skyscraper(s) => {
                s.absorb(input);
            }
            Self::Poseidon2(s) => {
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
            Self::Skyscraper(s) => {
                s.squeeze(output);
            }
            Self::Poseidon2(s) => {
                s.squeeze(output);
            }
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use {super::*, provekit_common::transcript_sponge::with_hash_config};

    const CONFIGS: [HashConfig; 5] = [
        HashConfig::Sha256,
        HashConfig::Blake3,
        HashConfig::Keccak,
        HashConfig::Skyscraper,
        HashConfig::Poseidon2,
    ];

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
            let expected = format!("{config:?}");
            assert_eq!(format!("{sponge:?}"), expected);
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
        let all: Vec<_> = CONFIGS
            .iter()
            .map(|config| challenge(*config, 1, b"message"))
            .collect();
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    #[should_panic(expected = "inside `with_hash_config`")]
    fn init_outside_a_selection_panics() {
        let _ = TranscriptSponge::init(&[0; 32]);
    }
}
