pub mod ark_interleaved;
// b51 uses the RNE multiplier, which on wasm needs relaxed-simd.
#[cfg(any(not(target_arch = "wasm32"), target_feature = "relaxed-simd"))]
pub mod b51_interleaved;
#[cfg(target_arch = "aarch64")]
pub mod b64_interleaved;
pub mod r29_interleaved;

use {
    crate::{NTTEngine, Twiddle},
    ark_bn254::Fr,
    std::sync::{LazyLock, RwLock},
};

impl Twiddle for Fr {
    const LANES: usize = 1;

    fn from_root(root: Fr) -> Self {
        root
    }

    fn mul(twiddles: &[Self], factor: Self) -> impl IntoIterator<Item = Self> {
        twiddles.iter().map(move |&twiddle| twiddle * factor)
    }
}

/// The `Fr` roots table, shared by the ark, b51 and b64 kernels.
pub(crate) static ENGINE: LazyLock<RwLock<NTTEngine<Fr>>> =
    LazyLock::new(|| RwLock::new(NTTEngine::new()));
