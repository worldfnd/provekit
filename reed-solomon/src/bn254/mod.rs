pub mod ark_interleaved;
// b51 uses the RNE multiplier, which on wasm needs relaxed-simd.
#[cfg(any(not(target_arch = "wasm32"), target_feature = "relaxed-simd"))]
pub mod b51_interleaved;
#[cfg(target_arch = "aarch64")]
pub mod b64_interleaved;
pub mod r29_interleaved;
pub mod reed_solomon;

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

#[cfg(test)]
pub(crate) mod tests {
    use {
        super::ark_interleaved::ntt_nr_ark,
        crate::ntt::tests::{
            interleaved_matches_separate, interleaving_strategy, roots_direct_vs_extended,
            HiddenNTT,
        },
        ark_bn254::Fr,
        ark_ff::BigInt,
        proptest::{collection, prelude::*},
    };

    fn fr() -> impl Strategy<Value = Fr> + Clone {
        proptest::array::uniform4(0u64..).prop_map(|val| Fr::new(BigInt(val)))
    }

    /// The inputs of an interleaved NTT, shared by the kernel tests, as
    /// `(values, codeword_size, num_groups)`: `interleave` polynomials of
    /// `codeword_size` coefficients, interleaved, transformed in `num_groups`
    /// cosets.
    ///
    /// Up to 2^16 values and 64 groups, so both outer loops of `define_ntt`
    /// run: the second needs at least 32 groups of more than `workload_size`
    /// values.
    pub(crate) fn interleaved_ntt(
        interleave: impl Strategy<Value = usize>,
    ) -> impl Strategy<Value = (HiddenNTT<Fr>, usize, usize)> {
        interleave.prop_flat_map(|interleave| {
            let max_log_codeword = 16 - interleave.next_power_of_two().ilog2() as usize;
            (1..=max_log_codeword, 0_usize..=6).prop_flat_map(move |(log_codeword, log_groups)| {
                let codeword_size = 1 << log_codeword;
                // At least one layer: fewer groups than codeword elements.
                let num_groups = 1 << log_groups.min(log_codeword - 1);
                let len = interleave * codeword_size;
                (
                    collection::vec(fr(), len..=len).prop_map(HiddenNTT),
                    Just(codeword_size),
                    Just(num_groups),
                )
            })
        })
    }

    proptest! {
        #[test]
        fn ark_interleaved(
            (rows, columns, values) in interleaving_strategy(0_usize..20, fr()),
        ) {
            interleaved_matches_separate(values.0, rows.get(), columns.get(), ntt_nr_ark);
        }
    }

    #[test]
    // The interleaved test doesn't test size 0.
    fn ark_empty() {
        ntt_nr_ark(&mut [], 0, 1);
    }

    #[test]
    fn fr_roots_direct_vs_extended() {
        roots_direct_vs_extended::<Fr>();
    }
}
