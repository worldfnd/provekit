use {
    crate::{define_ntt, extend_roots_table, ENGINE},
    ark_bn254::Fr,
    ark_ff::BigInt,
    bn254_multiplier::{montgomery_butterfly, montgomery_butterfly_canonical},
};

define_ntt!(interleaved_ntt_nr, Fr, Fr, b64_kernel, b64_last_kernel);

/// [`crate::ark_interleaved::ntt_nr_ark`] with the whole butterfly, including
/// the modular addition and subtraction, in one HLA assembly block. Inside the
/// transform values stay in [0, 2p); the last layer's butterfly returns
/// canonical values.
pub fn ntt_nr_b64(values: &mut [Fr], codeword_size: usize, num_groups: usize) {
    let new_root = extend_roots_table(&ENGINE, codeword_size);
    interleaved_ntt_nr(new_root.roots(), values, codeword_size, num_groups)
}

#[inline(always)]
fn b64_kernel(even: &mut Fr, odd: &mut Fr, omega: &Fr) {
    // Inputs and outputs are below 2p, so the outputs are not valid `Fr`
    // values until the last layer; the twiddles are canonical.
    let (sum, difference) = montgomery_butterfly(even.0 .0, odd.0 .0, omega.0 .0);
    (*even, *odd) = (
        Fr::new_unchecked(BigInt(sum)),
        Fr::new_unchecked(BigInt(difference)),
    );
}

#[inline(always)]
fn b64_last_kernel(even: &mut Fr, odd: &mut Fr, omega: &Fr) {
    // Inputs below 2p, canonical outputs: valid `Fr` values again.
    let (sum, difference) = montgomery_butterfly_canonical(even.0 .0, odd.0 .0, omega.0 .0);
    (*even, *odd) = (
        Fr::new_unchecked(BigInt(sum)),
        Fr::new_unchecked(BigInt(difference)),
    );
}

#[cfg(test)]
mod tests {
    use {
        super::ntt_nr_b64,
        crate::ark_interleaved::ntt_nr_ark,
        ark_bn254::Fr,
        ark_ff::BigInt,
        proptest::{collection, prelude::*},
    };

    proptest! {
        #[test]
        fn b64_matches_ark(
            values in (1_usize..=15).prop_flat_map(|k| {
                let len = 1 << k;
                collection::vec(
                    proptest::array::uniform4(0u64..).prop_map(|val| Fr::new(BigInt(val))),
                    len..=len,
                )
            }),
            num_groups_log2 in 0_usize..=2,
        ) {
            // The NTT needs at least as many values per codeword as groups.
            let k = values.len().trailing_zeros() as usize;
            let num_groups = 1 << num_groups_log2.min(k / 2);
            let codeword_size = values.len() / num_groups;

            let mut b64_out = values.clone();
            ntt_nr_b64(&mut b64_out, codeword_size, num_groups);

            let mut ark_out = values;
            ntt_nr_ark(&mut ark_out, codeword_size, num_groups);

            prop_assert_eq!(b64_out, ark_out);
        }
    }
}
