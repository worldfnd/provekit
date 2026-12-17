#![feature(vec_split_at_spare)]
pub mod ntt;
use ark_bn254::Fr;
pub use ntt::*;
pub mod ark_interleaved;
// b51 uses the RNE multiplier, which on wasm needs relaxed-simd.
#[cfg(any(not(target_arch = "wasm32"), target_feature = "relaxed-simd"))]
pub mod b51_interleaved;
#[cfg(target_arch = "aarch64")]
pub mod b64_interleaved;
pub mod r29_interleaved;

/// The b51, b64 and r29 kernels work directly on the underlying representation
/// of Fr. The underlying representation isn't part of the API therefore
/// compile time checks are performed to validate that Fr is of the shape needed
/// in the unsafe calls.
const _: () = {
    use {ark_ff::Field, bn254_multiplier_constants::U64_R};
    let one = ark_bn254::Fr::ONE.0 .0;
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

/// Generates an NTT for a given element type, twiddle type and butterfly
/// kernels.
///
/// Usage:
/// ```ignore
/// define_ntt!(interleaved_ntt_nr, Fr, Fr, kernel, last_layer_kernel);
/// ```
///
/// The kernels are called as `kernel(&mut even, &mut odd, &omega)` with
/// `even, odd: $T` and `omega: $W`. Kernels whose twiddles are values of the
/// element type pass that type twice.
///
/// The fifth argument is the kernel for the last layer, for kernels that
/// keep values in a relaxed range between layers and return canonical values
/// only at the end. Kernels without such a range pass the same kernel twice.
///
/// Expanding a macro rather than using a generic function avoids the ~2–3%
/// regression caused by generic boundaries inhibiting LLVM's loop/vectorisation
/// optimisations even when the kernel is monomorphised.
#[macro_export]
macro_rules! define_ntt {
    ($ntt_fn:ident, $T:ty, $W:ty, $kernel:ident, $last_kernel:ident) => {
        /// In-place Number Theoretic Transform (NTT) from normal order to
        /// reverse bit order.
        ///
        /// Use when multiple polynomials are stored interleaved:
        /// `[a0, b0, a1, b1, ...]`. Operates on all polynomials in-place
        /// without a prior transpose.
        ///
        /// * `reversed_ordered_roots` — precomputed roots of unity in reverse bit
        ///   order.
        /// * `values` — coefficients transformed in place.
        pub(crate) fn $ntt_fn(
            reversed_ordered_roots: &[$W],
            values: &mut [$T],
            codeword_size: usize,
            mut num_groups: usize,
        ) {
            use rayon::{
                iter::{IndexedParallelIterator, IntoParallelRefMutIterator, ParallelIterator},
                slice::ParallelSliceMut,
            };

            fn dit_nr_cache(
                reverse_ordered_roots: &[$W],
                segment: usize,
                input: &mut [$T],
                size: usize,
            ) {
                let mut elements_in_group = input.len();
                let mut num_of_groups = 1;

                debug_assert!(size.is_power_of_two());

                while 2 * num_of_groups < size {
                    let twiddle_base = segment * num_of_groups;
                    for (k, group) in input.chunks_exact_mut(elements_in_group).enumerate() {
                        let twiddle = twiddle_base + k;
                        let omega = reverse_ordered_roots[twiddle];
                        let (evens, odds) = group.split_at_mut(elements_in_group / 2);
                        evens
                            .iter_mut()
                            .zip(odds)
                            .for_each(|(even, odd)| $kernel(even, odd, &omega));
                    }
                    elements_in_group /= 2;
                    num_of_groups *= 2;
                }

                // The last layer of the transform: the outer loops stop before it.
                let twiddle_base = segment * num_of_groups;
                for (k, group) in input.chunks_exact_mut(elements_in_group).enumerate() {
                    let twiddle = twiddle_base + k;
                    let omega = reverse_ordered_roots[twiddle];
                    let (evens, odds) = group.split_at_mut(elements_in_group / 2);
                    evens
                        .iter_mut()
                        .zip(odds)
                        .for_each(|(even, odd)| $last_kernel(even, odd, &omega));
                }
            }

            // No layers left: each group already holds one evaluation point.
            if num_groups >= codeword_size {
                return;
            }

            assert!(codeword_size.is_power_of_two());

            let mut elements_in_group = values.len() / num_groups;

            while num_groups < 32
                && 2 * num_groups < codeword_size
                && elements_in_group > $crate::workload_size::<$T>()
            {
                values
                    .chunks_exact_mut(elements_in_group)
                    .enumerate()
                    .for_each(|(k, group)| {
                        let omega = reversed_ordered_roots[k];
                        let (evens, odds) = group.split_at_mut(elements_in_group / 2);
                        evens
                            .par_iter_mut()
                            .zip(odds)
                            .for_each(|(even, odd)| $kernel(even, odd, &omega));
                    });
                elements_in_group /= 2;
                num_groups *= 2;
            }

            while 2 * num_groups < codeword_size
                && elements_in_group > $crate::workload_size::<$T>()
            {
                values
                    .par_chunks_exact_mut(elements_in_group)
                    .enumerate()
                    .for_each(|(k, group)| {
                        let omega = reversed_ordered_roots[k];
                        let (evens, odds) = group.split_at_mut(elements_in_group / 2);
                        evens
                            .iter_mut()
                            .zip(odds)
                            .for_each(|(even, odd)| $kernel(even, odd, &omega));
                    });
                elements_in_group /= 2;
                num_groups *= 2;
            }

            values
                .par_chunks_exact_mut(elements_in_group)
                .enumerate()
                .for_each(|(k, group)| {
                    dit_nr_cache(reversed_ordered_roots, k, group, codeword_size / num_groups);
                });
        }
    };
}
