use {
    crate::{define_ntt, extend_roots_table, ENGINE},
    ark_bn254::Fr,
    ark_ff::{BigInt, PrimeField},
    bn254_multiplier::utils::add,
};

define_ntt!(interleaved_ntt_nr, Fr, Fr, ark_kernel, ark_kernel);

pub fn ntt_nr_ark(values: &mut [Fr], codeword_size: usize, num_groups: usize) {
    let new_root = extend_roots_table(&ENGINE, codeword_size);
    interleaved_ntt_nr(new_root.roots(), values, codeword_size, num_groups)
}

/// p, and 2^256 - p. Read through `opaque`: LLVM turns an add of a known
/// constant into an add and a compare against it, which breaks the carry chain.
static P: [u64; 4] = Fr::MODULUS.0;
static MINUS_P: [u64; 4] = {
    let mut minus_p = [0; 4];
    let mut carry = true;
    let mut i = 0;
    while i < 4 {
        (minus_p[i], carry) = (!P[i]).overflowing_add(carry as u64);
        i += 1;
    }
    minus_p
};

#[inline(always)]
fn ark_kernel(even: &mut Fr, odd: &mut Fr, omega: &Fr) {
    let (e, t) = (even.0 .0, (*omega * *odd).0 .0);

    // A performant kernel kernel requires add/adcs/adds sub/sbcs chains. The code
    // below lets LLVM emit those. It required hiding compile-time constants and
    // rewriting substruction as addition.
    let (sum, _) = add(e, t);
    // conditional reduction sum
    let (reduced, at_least_p) = add(sum, opaque(&MINUS_P));
    let sum = select(u64::from(at_least_p).wrapping_neg(), reduced, sum);
    // a - b as !(!a + b), whose carry is the borrow; then add p back if it
    // borrowed.
    let (not_difference, borrow) = add(e.map(|x| !x), t);
    let p_if_borrow = opaque(&P).map(|x| x & u64::from(borrow).wrapping_neg());
    let (difference, _) = add(not_difference.map(|x| !x), p_if_borrow);
    *even = Fr::new_unchecked(BigInt(sum));
    *odd = Fr::new_unchecked(BigInt(difference));
}

/// `x`, hidden from LLVM's constant folding.
#[inline(always)]
fn opaque(x: &'static [u64; 4]) -> [u64; 4] {
    // SAFETY: `x` is a reference to a static, so valid and aligned for reads.
    unsafe { core::ptr::read_volatile(x) }
}

/// `a` where `mask` is all ones, `b` where it is zero.
#[inline(always)]
fn select(mask: u64, a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    core::array::from_fn(|i| (a[i] & mask) | (b[i] & !mask))
}

#[cfg(test)]
mod tests {
    use {super::ark_kernel, ark_bn254::Fr, ark_ff::BigInt, proptest::prelude::*};

    /// ark's own butterfly: `(a + ωb, a - ωb)`.
    fn reference(a: Fr, b: Fr, omega: Fr) -> (Fr, Fr) {
        (a + omega * b, a - omega * b)
    }

    fn kernel(a: Fr, b: Fr, omega: Fr) -> (Fr, Fr) {
        let (mut even, mut odd) = (a, b);
        ark_kernel(&mut even, &mut odd, &omega);
        (even, odd)
    }

    fn fr() -> impl Strategy<Value = Fr> {
        proptest::array::uniform4(0u64..).prop_map(|val| Fr::new(BigInt(val)))
    }

    proptest! {
        #[test]
        fn kernel_matches_ark(a in fr(), b in fr(), omega in fr()) {
            prop_assert_eq!(kernel(a, b, omega), reference(a, b, omega));
        }
    }
}
