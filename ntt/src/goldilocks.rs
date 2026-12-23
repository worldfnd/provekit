use {
    crate::{define_ntt, Twiddle},
    whir::algebra::fields::Goldilocks,
};

//> export interleaved_ntt_nr
//? `define_ntt!` makes it `pub(crate)`, so it can't be `pub use`d. Which?
//? (a) a `pub fn` wrapper with its own roots table, like `ntt_nr_ark`; its
//? name? (b) a `pub fn` wrapper that takes the roots from the caller; its name?
//? (c) `define_ntt!` generates `pub fn`, for every kernel

define_ntt!(
    interleaved_ntt_nr,
    Goldilocks<u64>,
    Goldilocks<u64>,
    butterfly,
    last_butterfly
);

fn butterfly(even: &mut Goldilocks<u64>, odd: &mut Goldilocks<u64>, omega: &Goldilocks<u64>) {
    let t = (*odd * *omega).reduce_u64();
    (*even, *odd) = (*even + t, *even - t);
}

fn last_butterfly(even: &mut Goldilocks<u64>, odd: &mut Goldilocks<u64>, omega: &Goldilocks<u64>) {
    let t = (*odd * *omega).reduce_u64();
    (*even, *odd) = (
        Goldilocks::new((*even + t).reduce_fully()),
        Goldilocks::new((*even - t).reduce_fully()),
    );
}

impl Twiddle for Goldilocks<u64> {
    const LANES: usize = 1;

    fn root_of_unity(order: usize, exponent: usize) -> Self {
        Goldilocks::root_of_unity(order.ilog2())
            .pow(exponent as u64)
            .reduce_u64()
    }

    fn mul(twiddles: &[Self], factor: Self) -> impl IntoIterator<Item = Self> {
        twiddles
            .iter()
            .map(move |&twiddle| (twiddle * factor).reduce_u64())
    }
}

// Test interleaved_ntt_nr against
// requires having twiddles
