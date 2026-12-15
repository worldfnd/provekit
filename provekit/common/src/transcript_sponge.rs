//! Shared pieces of the runtime-selected Fiat-Shamir transcript sponge.
//!
//! WHIR builds the transcript sponge from its type alone
//! ([`DuplexSpongeInit::init`] takes only the session identifier), while
//! ProveKit picks the hash at runtime from a [`HashConfig`]. Each backend's
//! sponge is one enum over its supported hashes; [`with_hash_config`] tells
//! that enum which variant to build while a transcript is being constructed.

use {
    crate::HashConfig,
    std::cell::Cell,
    whir::transcript::{DuplexSpongeInit, DuplexSpongeInterface, Encoding},
};

thread_local! {
    /// Hash configuration the transcript being constructed on this thread uses.
    static SELECTED: Cell<Option<HashConfig>> = const { Cell::new(None) };
}

/// Run `f` with `config` as the hash a runtime-selected sponge initializes to.
///
/// Scoped to the calling thread and restored on exit, including on unwind, so
/// nested and concurrent transcripts with different configurations do not
/// interfere.
pub fn with_hash_config<T>(config: HashConfig, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<HashConfig>);

    impl Drop for Restore {
        fn drop(&mut self) {
            SELECTED.set(self.0);
        }
    }

    let _restore = Restore(SELECTED.replace(Some(config)));
    f()
}

/// The hash configuration set by the enclosing [`with_hash_config`], if any.
#[must_use]
pub fn selected_hash_config() -> Option<HashConfig> {
    SELECTED.get()
}

/// Instance bytes bound to the transcript when it is constructed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceBytes(pub Vec<u8>);

impl Encoding for InstanceBytes {
    type Encoded = Vec<u8>;

    fn encode(&self) -> Self::Encoded {
        self.0.clone()
    }
}

/// BLAKE3 in extendable-output mode as a duplex sponge.
///
/// Squeezing reads from a copy of the absorbing state, consecutive squeezes
/// continue one output stream, and a non-empty absorb ends that stream. Uses
/// BLAKE3's own API because the `blake3` version the workspace pins implements
/// the `digest` 0.10 traits, not the 0.11 ones spongefish bridges.
#[derive(Clone, Default)]
pub struct Blake3Sponge {
    hasher: blake3::Hasher,
    reader: Option<blake3::OutputReader>,
}

impl Blake3Sponge {
    /// BLAKE3 compression block length in bytes.
    const BLOCK_LEN: usize = 64;
}

impl DuplexSpongeInterface for Blake3Sponge {
    type U = u8;

    fn absorb(&mut self, input: &[u8]) -> &mut Self {
        if !input.is_empty() {
            self.reader = None;
            self.hasher.update(input);
        }
        self
    }

    fn squeeze(&mut self, output: &mut [u8]) -> &mut Self {
        self.reader
            .get_or_insert_with(|| self.hasher.finalize_xof())
            .fill(output);
        self
    }
}

impl DuplexSpongeInit for Blake3Sponge {
    /// Absorbs the session identifier zero-padded to one full block, so the
    /// input that follows starts on a block boundary.
    fn init(session_id: &[u8; 32]) -> Self {
        let mut block = [0u8; Self::BLOCK_LEN];
        block[..session_id.len()].copy_from_slice(session_id);
        let mut sponge = Self::default();
        sponge.absorb(&block);
        sponge
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_is_scoped_and_restored() {
        assert_eq!(selected_hash_config(), None);
        with_hash_config(HashConfig::Sha256, || {
            assert_eq!(selected_hash_config(), Some(HashConfig::Sha256));
            with_hash_config(HashConfig::Blake3, || {
                assert_eq!(selected_hash_config(), Some(HashConfig::Blake3));
            });
            assert_eq!(selected_hash_config(), Some(HashConfig::Sha256));
        });
        assert_eq!(selected_hash_config(), None);
    }

    #[test]
    fn selection_is_restored_after_a_panic() {
        let result = std::panic::catch_unwind(|| {
            with_hash_config(HashConfig::Keccak, || panic!("inside the scope"));
        });
        assert!(result.is_err());
        assert_eq!(selected_hash_config(), None);
    }

    #[test]
    fn blake3_squeezes_one_stream_until_the_next_absorb() {
        let mut split = Blake3Sponge::init(&[7; 32]);
        split.absorb(b"message");
        let (mut low, mut high) = ([0u8; 20], [0u8; 44]);
        split.squeeze(&mut low);
        split.absorb(&[]);
        split.squeeze(&mut high);

        let mut whole = Blake3Sponge::init(&[7; 32]);
        whole.absorb(b"message");
        let mut all = [0u8; 64];
        whole.squeeze(&mut all);
        assert_eq!([&low[..], &high[..]].concat(), all);

        let mut restarted = whole.clone();
        restarted.absorb(b"more");
        let mut next = [0u8; 64];
        restarted.squeeze(&mut next);
        assert_ne!(next, all);
    }

    #[test]
    fn blake3_output_depends_on_the_session_and_the_input() {
        let squeeze = |session: u8, input: &[u8]| {
            let mut sponge = Blake3Sponge::init(&[session; 32]);
            sponge.absorb(input);
            let mut out = [0u8; 32];
            sponge.squeeze(&mut out);
            out
        };
        assert_eq!(squeeze(1, b"a"), squeeze(1, b"a"));
        assert_ne!(squeeze(1, b"a"), squeeze(2, b"a"));
        assert_ne!(squeeze(1, b"a"), squeeze(1, b"b"));
    }
}
