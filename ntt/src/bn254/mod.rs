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
    ark_ff::{FftField, Field},
    std::sync::{LazyLock, RwLock},
};

/// The b51, b64 and r29 kernels work directly on the underlying representation
/// of Fr. The underlying representation isn't part of the API therefore
/// compile time checks are performed to validate that Fr is of the shape needed
/// in the unsafe calls.
const _: () = {
    use {ark_bn254::Fr, ark_ff::Field, bn254_multiplier_constants::U64_R};
    let one = Fr::ONE.0 .0;
    let mut i = 0;
    while i < 4 {
        assert!(
            one[i] == U64_R[i],
            "ark's Fr representation changed: expected Montgomery form, R = 2^256, least \
             significant limb first"
        );
        i += 1;
    }

    assert!(size_of::<Fr>() == size_of::<[u64; 4]>());
    assert!(align_of::<Fr>() == align_of::<[u64; 4]>());
};

impl Twiddle for Fr {
    const LANES: usize = 1;

    fn root_of_unity(order: usize, exponent: usize) -> Self {
        Fr::get_root_of_unity(order as u64)
            .unwrap()
            .pow([exponent as u64])
    }

    fn mul(twiddles: &[Self], factor: Self) -> impl IntoIterator<Item = Self> {
        twiddles.iter().map(move |&twiddle| twiddle * factor)
    }
}

/// The `Fr` roots table, shared by the ark, b51 and b64 kernels.
pub(crate) static ENGINE: LazyLock<RwLock<NTTEngine<Fr>>> =
    LazyLock::new(|| RwLock::new(NTTEngine::new()));
