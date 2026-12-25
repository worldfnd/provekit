//! Goldilocks instantiation of the ProveKit spine: the `Field64_3` proof field,
//! its hash glue, and the engine registration needed to prove and verify.

mod bytes;
mod field;
mod field_hash;
mod transcript_sponge;

pub use {
    field::{GoldilocksEfField, GoldilocksField},
    transcript_sponge::TranscriptSponge,
};

/// Register the Goldilocks engines in whir's global registries.
///
/// Must be called once before any prove/verify operation. Idempotent — safe to
/// call multiple times.
pub fn register() {
    use std::sync::{Arc, Once};
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        // `GoldilocksField` commits in `Field64`, `GoldilocksEfField` in
        // `Field64_3`. `Field64_2` is registered so that all three use the same
        // engine.
        let ntt: Arc<dyn whir::algebra::ntt::ReedSolomon<whir::algebra::fields::Field64>> =
            Arc::new(reed_solomon::goldilocks::reed_solomon::RSGoldilocks);
        whir::algebra::ntt::NTT.insert(ntt);
        let ntt: Arc<dyn whir::algebra::ntt::ReedSolomon<whir::algebra::fields::Field64_2>> =
            Arc::new(reed_solomon::goldilocks::reed_solomon::RSGoldilocks);
        whir::algebra::ntt::NTT.insert(ntt);
        let ntt: Arc<dyn whir::algebra::ntt::ReedSolomon<whir::algebra::fields::Field64_3>> =
            Arc::new(reed_solomon::goldilocks::reed_solomon::RSGoldilocks);
        whir::algebra::ntt::NTT.insert(ntt);
    });
}
