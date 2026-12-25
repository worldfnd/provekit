pub use whir_goldilocks::algebra::fields::Goldilocks;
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

#[cfg(test)]
mod tests {
    use {
        super::{ntt_nr_goldilocks, Goldilocks},
        crate::ntt::tests::{
            interleaved_matches_separate, interleaving_strategy, roots_direct_vs_extended,
        },
        proptest::prelude::*,
    };

    /// Every `u64` is an element, also those that are not canonical.
    fn goldilocks() -> impl Strategy<Value = Goldilocks<u64>> + Clone {
        any::<u64>().prop_map(Goldilocks::new)
    }

    proptest! {
        #[test]
        fn goldilocks_interleaved(
            (rows, columns, values) in interleaving_strategy(0_usize..20, goldilocks()),
        ) {
            interleaved_matches_separate(values.0, rows.get(), columns.get(), ntt_nr_goldilocks);
        }
    }

    #[test]
    // The interleaved test doesn't test size 0.
    fn goldilocks_empty() {
        ntt_nr_goldilocks(&mut [], 0, 1);
    }

    #[test]
    fn goldilocks_roots_direct_vs_extended() {
        roots_direct_vs_extended::<Goldilocks<u64>>();
    }
}
