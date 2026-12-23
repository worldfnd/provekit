use {
    crate::{define_ntt, extend_roots_table, ENGINE},
    ark_bn254::Fr,
    bn254_multiplier::{
        rne,
        utils::{self, add, div_p_2b, subtraction_reduce},
    },
    bn254_multiplier_constants::U64_P_MULTIPLES,
    rayon::iter::{IntoParallelRefMutIterator, ParallelIterator},
};

define_ntt!(
    interleaved_ntt_nr,
    [u64; 4],
    [u64; 4],
    b51_kernel,
    b51_kernel
);

pub fn ntt_nr_b51(values: &mut [Fr], codeword_size: usize, num_groups: usize) {
    let new_root = extend_roots_table(&ENGINE, codeword_size);
    // SAFETY: const checks in lib on layout, representation, and alignment ensures
    // this conversion is safe.
    let (roots, raw) = unsafe {
        (
            &*(core::ptr::from_ref(new_root.roots()) as *const [[u64; 4]]),
            &mut *(core::ptr::from_mut(values) as *mut [[u64; 4]]),
        )
    };
    interleaved_ntt_nr(roots, raw, codeword_size, num_groups);
    canonicalize_b51(raw);
}

#[inline(always)]
fn b51_kernel(even: &mut [u64; 4], odd: &mut [u64; 4], omega: &[u64; 4]) {
    // rne multiplier will takes any value times <p to a value less than 3p.
    // to not overflow in addition even needs to be less than ~2.3p (2**256-1 - 3*p)
    //
    // subtraction_reduce here reduces any value in [0,2**256) value to [0,2.3p)
    // creating our invariant
    let f = rne::mono::mul(*odd, *omega);
    let l = subtraction_reduce(div_p_2b, add(*even, f).0);
    let r = subtraction_reduce(div_p_2b, add(*even, utils::sub(U64_P_MULTIPLES[3], f)).0);
    (*even, *odd) = (l, r);
}

/// Fit values within [0,p). Necessary to be compatible with Ark
fn canonicalize_b51(values: &mut [[u64; 4]]) {
    // After the kernel the values are within [0,2.3p]. We use subtraction reduce to
    // get the value within 2p such that we can use a conditional subtract.
    values.par_iter_mut().for_each(|elem| {
        let reduced = subtraction_reduce(div_p_2b, *elem);
        let tentative = utils::sub(reduced, U64_P_MULTIPLES[1]);
        *elem = if tentative[3] >> 63 == 1 {
            reduced
        } else {
            tentative
        };
    });
}

#[cfg(test)]
mod tests {
    use {
        crate::{
            ark_interleaved::ntt_nr_ark, b51_interleaved::ntt_nr_b51, bn254::tests::interleaved_ntt,
        },
        proptest::prelude::*,
    };

    proptest! {
        #[test]
        fn b51_matches_ark(
            (values, codeword_size, num_groups) in interleaved_ntt(1_usize..=8),
        ) {
            let mut b51_out = values.0.clone();
            ntt_nr_b51(&mut b51_out, codeword_size, num_groups);

            let mut ark_out = values.0;
            ntt_nr_ark(&mut ark_out, codeword_size, num_groups);

            prop_assert_eq!(b51_out, ark_out);
        }
    }
}
