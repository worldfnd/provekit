use {
    crate::{define_ntt, extend_roots_table},
    ark_bn254::Fr,
    ark_ff::BigInt,
    bn254_multiplier::utils::addv,
    bn254_multiplier_constants::U64_P,
};

define_ntt!(interleaved_ntt_nr, Fr, ark_kernel, ark_kernel);

pub fn ntt_nr_ark(values: &mut [Fr], codeword_size: usize, num_groups: usize) {
    let new_root = extend_roots_table(codeword_size);
    interleaved_ntt_nr(new_root.roots(), values, codeword_size, num_groups)
}

/// ark's butterfly with a branch-free add and sub. ark's `Fr` add and sub
/// branch on `a + b >= p` and on `a < b`: on random data a coin flip per
/// butterfly.
#[inline(always)]
fn ark_kernel(even: &mut Fr, odd: &mut Fr, omega: &Fr) {
    let (a, b) = (even.0 .0, (*omega * *odd).0 .0);
    // a, b < p: a + b < 2p needs at most one subtraction of p, and a - b gets
    // p added back when it borrows.
    let sum = addv(a, b);
    let (reduced, below_p) = sub_borrow(sum, U64_P);
    let sum = select(below_p.wrapping_neg(), sum, reduced);
    let (difference, borrow) = sub_borrow(a, b);
    let difference = select(borrow.wrapping_neg(), addv(difference, U64_P), difference);
    *even = Fr::new_unchecked(BigInt(sum));
    *odd = Fr::new_unchecked(BigInt(difference));
}

/// `a - b` and the borrow out (0 or 1).
#[inline(always)]
fn sub_borrow(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], u64) {
    let mut difference = [0; 4];
    let mut borrow = 0;
    for i in 0..4 {
        let (d, o1) = a[i].overflowing_sub(b[i]);
        let (d, o2) = d.overflowing_sub(borrow);
        difference[i] = d;
        borrow = u64::from(o1 | o2);
    }
    (difference, borrow)
}

/// `a` where `mask` is all ones, `b` where it is zero.
#[inline(always)]
fn select(mask: u64, a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    core::array::from_fn(|i| (a[i] & mask) | (b[i] & !mask))
}
