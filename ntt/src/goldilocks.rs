pub use whir::algebra::fields::Goldilocks;
use {
    crate::{define_ntt, extend_roots_table, NTTEngine, Twiddle},
    std::sync::{LazyLock, RwLock},
};

static TWIDDLES: LazyLock<RwLock<NTTEngine<Goldilocks<u64>>>> =
    LazyLock::new(|| RwLock::new(NTTEngine::new()));

pub fn ntt_nr_goldilocks(values: &mut [Goldilocks<u64>], codeword_size: usize, num_groups: usize) {
    let twiddles = extend_roots_table(&TWIDDLES, codeword_size);
    interleaved_ntt_nr(twiddles.roots(), values, codeword_size, num_groups)
}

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
