use {
    crate::{define_ntt, extend_roots_table, ENGINE},
    ark_bn254::Fr,
    bn254_multiplier::{montgomery_butterfly, montgomery_butterfly_canonical},
};

define_ntt!(
    interleaved_ntt_nr,
    [u64; 4],
    Fr,
    b64_kernel,
    b64_last_kernel
);

/// [`crate::ark_interleaved::ntt_nr_ark`] with the whole butterfly, including
/// the modular addition and subtraction, in one HLA assembly block. Inside the
/// transform values stay in [0, 2p), so the kernels take them as Montgomery
/// limbs rather than `Fr`s; the last layer's butterfly returns canonical
/// values.
pub fn ntt_nr_b64(values: &mut [Fr], codeword_size: usize, num_groups: usize) {
    let new_root = extend_roots_table(&ENGINE, codeword_size);
    // SAFETY: `Fr` is transparent over `BigInt<4>` over `[u64; 4]` (size and
    // alignment checked below), and any `[u64; 4]` is a valid `BigInt<4>`, so
    // the `Fr`s are valid again however the transform leaves them; the last
    // layer leaves them canonical.
    let limbs = unsafe { &mut *(core::ptr::from_mut(values) as *mut [[u64; 4]]) };
    interleaved_ntt_nr(new_root.roots(), limbs, codeword_size, num_groups)
}

const _: () = {
    assert!(size_of::<Fr>() == size_of::<[u64; 4]>());
    assert!(align_of::<Fr>() == align_of::<[u64; 4]>());
};

/// Inputs and outputs below 2p; the twiddles are canonical.
#[inline(always)]
fn b64_kernel(even: &mut [u64; 4], odd: &mut [u64; 4], omega: &Fr) {
    (*even, *odd) = montgomery_butterfly(*even, *odd, omega.0 .0);
}

/// Inputs below 2p, canonical outputs.
#[inline(always)]
fn b64_last_kernel(even: &mut [u64; 4], odd: &mut [u64; 4], omega: &Fr) {
    (*even, *odd) = montgomery_butterfly_canonical(*even, *odd, omega.0 .0);
}

#[cfg(test)]
mod tests {
    use {
        super::ntt_nr_b64,
        crate::{ark_interleaved::ntt_nr_ark, ntt::tests::interleaved_ntt},
        proptest::prelude::*,
    };

    proptest! {
        #[test]
        fn b64_matches_ark(
            (values, codeword_size, num_groups) in interleaved_ntt(1_usize..=8),
        ) {
            let mut b64_out = values.0.clone();
            ntt_nr_b64(&mut b64_out, codeword_size, num_groups);

            let mut ark_out = values.0;
            ntt_nr_ark(&mut ark_out, codeword_size, num_groups);

            prop_assert!(b64_out == ark_out);
        }
    }
}
