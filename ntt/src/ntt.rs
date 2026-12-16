use {
    crate::ark_interleaved::ntt_nr_ark,
    ark_bn254::Fr,
    ark_ff::{FftField, Field},
    rayon::{
        iter::{IndexedParallelIterator, ParallelIterator},
        slice::{ParallelSlice, ParallelSliceMut},
    },
    std::{
        mem::size_of,
        sync::{LazyLock, RwLock, RwLockReadGuard},
    },
};

// Taken from utils in noir-r1cs crate
/// Target single-thread workload size for `T`.
/// Should ideally be a multiple of a cache line (64 bytes)
/// and close to the L1 cache size (32 KB).
pub const fn workload_size<T: Sized>() -> usize {
    const CACHE_SIZE: usize = 1 << 15;
    CACHE_SIZE / size_of::<T>()
}

/// A root of unity in the form an NTT kernel takes it as its twiddle: an
/// entry of an [`NTTEngine`]'s roots table. [`Twiddle::mul`] takes
/// [`Twiddle::LANES`] entries at once.
pub trait Twiddle: Copy + Send + Sync {
    /// How many entries [`Twiddle::mul`] takes at once.
    const LANES: usize;

    /// The twiddle of `root`.
    fn from_root(root: Fr) -> Self;

    /// The twiddles of the roots of `twiddles`, [`Twiddle::LANES`] entries,
    /// each times the root of `factor`.
    fn mul(twiddles: &[Self], factor: Self) -> impl IntoIterator<Item = Self>;
}

impl Twiddle for Fr {
    const LANES: usize = 1;

    fn from_root(root: Fr) -> Self {
        root
    }

    fn mul(twiddles: &[Self], factor: Self) -> impl IntoIterator<Item = Self> {
        twiddles.iter().map(move |&twiddle| twiddle * factor)
    }
}

/// NTTEngine allows for reusing twiddle factors between computations
pub struct NTTEngine<W>(Vec<W>);

impl<W> NTTEngine<W> {
    /// Initialize an NTT Engine
    ///
    /// Note: new will initialize half a L1 cache size worth of twiddle factors
    pub fn new() -> Self
    where
        W: Twiddle,
    {
        let init = init_roots_reverse_ordered(workload_size::<Fr>().next_power_of_two(), None);
        NTTEngine(init)
    }

    /// Initialize an NTT Engine of the given order
    ///
    /// Note: with_order will initialise at least half a L1 cache size worth of
    /// twiddle factors.
    pub fn with_order(order: usize) -> Self
    where
        W: Twiddle,
    {
        let init =
            init_roots_reverse_ordered(workload_size::<Fr>().next_power_of_two(), Some(order / 2));
        let mut engine = NTTEngine(init);
        engine.extend_roots_table(order);
        engine
    }

    /// extend_roots_table extends the current roots table if it's smaller than
    /// the required order.
    ///
    /// When there is not enough space available in the underlying vector the
    /// old roots will be copied over and they do not have to be recomputed.
    ///
    /// The new roots are computed in parallel based on the old roots thus
    /// ensure a large enough initial root table for proper parallelization.
    fn extend_roots_table(&mut self, order: usize)
    where
        W: Twiddle,
    {
        assert!(order.is_power_of_two());
        let table = &mut self.0;

        // The size of the twiddle factor table is half that of the order due to
        // symmetry under multiplication by -1.
        let old_half_order = table.len();
        let new_half_order = order / 2;

        if new_half_order > old_half_order {
            // Rows are `old_half_order` long and taken `LANES` entries at a
            // time: a remainder would be left uninitialised. The base table
            // makes this a power of two of at least 512.
            assert!(old_half_order % W::LANES == 0);
            let col_len = new_half_order / old_half_order;
            let unity = Fr::get_root_of_unity(order as u64).unwrap();
            table.reserve_exact(new_half_order - old_half_order);
            let (init, uninit) = table.split_at_spare_mut();

            // When viewing the roots as a matrix every row is a multiple of the first row
            // row[j] = row[0] * unity^(reverse order j)

            uninit
                .par_chunks_mut(old_half_order)
                .enumerate()
                .for_each(|(i, row)| {
                    // start counting from one as 0 is init above
                    let pow = reverse_bits(1 + i, col_len.trailing_zeros());
                    let root = W::from_root(unity.pow([pow as u64]));
                    row.par_chunks_exact_mut(W::LANES)
                        .zip(init.par_chunks_exact(W::LANES))
                        .for_each(|(out, twiddles)| {
                            for (out, product) in out.iter_mut().zip(W::mul(twiddles, root)) {
                                out.write(product);
                            }
                        })
                });

            unsafe {
                table.set_len(new_half_order);
            }
        }
    }

    // Returns the maximum order that it supports without extension
    fn order(&self) -> usize {
        self.0.len() * 2
    }

    /// Returns the precomputed roots of unity as a slice.
    pub fn roots(&self) -> &[W] {
        &self.0
    }
}

/// The `Fr` roots table, shared by the ark, b51 and b64 kernels.
pub(crate) static ENGINE: LazyLock<RwLock<NTTEngine<Fr>>> =
    LazyLock::new(|| RwLock::new(NTTEngine::new()));

/// `engine`, first extended to the roots of `codeword_size` if it is
/// smaller.
pub fn extend_roots_table<W: Twiddle>(
    engine: &'static RwLock<NTTEngine<W>>,
    codeword_size: usize,
) -> RwLockReadGuard<'static, NTTEngine<W>> {
    let roots = engine.read().unwrap();
    let new_root = if roots.order() >= codeword_size {
        roots
    } else {
        // Drop read lock
        drop(roots);
        let mut roots = engine.write().unwrap();
        roots.extend_roots_table(codeword_size);
        // Drop write lock
        drop(roots);
        engine.read().unwrap()
    };

    new_root
}

impl Default for NTTEngine<Fr> {
    fn default() -> Self {
        Self::new()
    }
}

/// Bit reverses val for a given bit size
///
/// Requires:
/// - bits > 0
/// - val < 2^bits
fn reverse_bits(val: usize, bits: u32) -> usize {
    debug_assert!(val < 2_usize.pow(bits));
    debug_assert!(bits > 0);
    // shift will overflow if bits = 0
    val.reverse_bits() >> (usize::BITS - bits)
}

/// Precomputes the NTT roots of unity and stores them in bit-reversed order.
///
/// # Arguments
/// * `len` - The size of the NTT
///
/// # Returns
/// A vector of length `len / 2` containing the precomputed roots in
/// bit-reversed order.
///
/// # Parameters
/// * `order` - The order of the NTT (must be a power of 2 or zero)
/// * `capacity` - Optional capacity hint for the vector. If `None`, defaults to
///   `n`. If provided, will use `max(capacity, n)` to ensure sufficient space.
pub(crate) fn init_roots_reverse_ordered<W: Twiddle>(
    order: usize,
    capacity: Option<usize>,
) -> Vec<W> {
    assert!(order.is_power_of_two());

    match order / 2 {
        0 => vec![],
        // 1 is a separate case due to `1.trailing_zeros = 0` which reverse_bit requires >0
        1 => vec![W::from_root(Fr::ONE)],
        n => {
            // Use provided capacity or default to n, ensuring it's at least n
            let actual_capacity = capacity.map_or(n, |cap| cap.max(n));

            let root = Fr::get_root_of_unity(order as u64).unwrap();

            let mut roots = Vec::with_capacity(actual_capacity);
            let uninit = roots.spare_capacity_mut();

            let mut omega_k = Fr::ONE;

            for index in 0..n {
                let rev = reverse_bits(index, n.trailing_zeros());
                uninit[rev].write(W::from_root(omega_k));
                omega_k *= root;
            }

            unsafe {
                roots.set_len(n);
            }

            roots
        }
    }
}

// Reorder the input in reverse bit order, allows to convert from normal order
// to reverse order or vice versa
fn reverse_order<T>(values: &mut [T], codeword_size: usize) {
    assert!(codeword_size.is_power_of_two());
    match codeword_size {
        0 | 1 => (),
        n => {
            for index in 0..n {
                let rev = reverse_bits(index, n.trailing_zeros());
                if index < rev {
                    values.swap(index, rev);
                }
            }
        }
    }
}

/// Note: not specifically optimized
pub fn intt_rn(input: &mut [Fr]) {
    reverse_order(input, input.len());
    intt_nr(input);
    reverse_order(input, input.len());
}

// Inverse NTT
fn intt_nr(values: &mut [Fr]) {
    match values.len() {
        0 => (),
        n => {
            // Reverse the input such that the roots act as inverse roots
            values[1..].reverse();
            ntt_nr_ark(values, n, 1);

            let factor = Fr::ONE / Fr::from(n as u64);

            for i in values.iter_mut() {
                *i *= factor;
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use {
        super::{init_roots_reverse_ordered, reverse_order},
        crate::{
            ark_interleaved::ntt_nr_ark,
            ntt::{intt_rn, NTTEngine, Twiddle},
            r29_interleaved::{ntt_nr_r29x4, to_r29x4},
        },
        ark_bn254::Fr,
        ark_ff::BigInt,
        proptest::{collection, prelude::*},
        std::{
            fmt,
            num::{NonZero, NonZeroUsize},
        },
    };

    fn fr() -> impl Strategy<Value = Fr> + Clone {
        proptest::array::uniform4(0u64..).prop_map(|val| Fr::new(BigInt(val)))
    }

    /// Generates a strategy for creating `NTT<T>` instances of length 2^k,
    /// where `k` is sampled from the provided `sizes` strategy.
    ///
    /// # Arguments
    /// * `sizes` - A strategy yielding the exponent `k` such that the NTT
    ///   length is 2^k.
    /// * `elem` - A strategy for generating elements of type `T` to fill the
    ///   NTT.
    ///
    /// # Returns
    /// A strategy that produces valid `NTT<T>` instances of the specified
    /// length.
    fn ntt<T: fmt::Debug>(
        sizes: impl Strategy<Value = usize>,
        elem: impl Strategy<Value = T> + Clone,
    ) -> impl Strategy<Value = Vec<T>> {
        sizes
            .prop_map(|k| 1 << k)
            .prop_flat_map(move |len| collection::vec(elem.clone(), len..=len))
    }

    /// Newtype wrapper to prevent proptest from writing the contents of an NTT
    /// to stdout. This is useful for when a test fails with a large NTTs.
    ///
    /// If the contents does have to be viewed replace [`hidden_ntt`] with
    /// [`ntt`] as the test strategy
    #[derive(Clone, PartialEq)]
    pub(crate) struct HiddenNTT<T>(pub(crate) Vec<T>);

    impl<T> fmt::Debug for HiddenNTT<T> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "HiddenNTT(len={})", self.0.len())
        }
    }

    fn hidden_ntt<T: fmt::Debug>(
        sizes: impl Strategy<Value = usize>,
        elem: impl Strategy<Value = T> + Clone,
    ) -> impl Strategy<Value = HiddenNTT<T>> {
        ntt(sizes, elem).prop_map(HiddenNTT)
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
        fn round_trip_ntt(original in hidden_ntt(0_usize..15, fr()))
        {
            let mut s = original.clone();

            // Forward NTT
            let codeword_size = s.0.len();
            ntt_nr_ark(&mut s.0, codeword_size,1);

            // Inverse NTT
            intt_rn(&mut s.0);

            prop_assert_eq!(original,s);
        }
    }

    // TODO Replace by parallel alternative to speed up tests
    fn transpose<T: Copy>(matrix: &[T], rows: usize, columns: usize) -> Vec<T> {
        assert_eq!(matrix.len(), rows * columns);
        let mut v = Vec::with_capacity(matrix.len());
        for j in 0..columns {
            for i in 0..rows {
                v.push(matrix[i * columns + j]);
            }
        }
        v
    }

    proptest! {
        #[test]
        fn test_transpose((rows, columns, mat) in (0_usize..10, 0_usize..10)
            .prop_flat_map(|(rows, columns)| {
                // If either rows or columns is zero, the matrix is empty
                let len = rows * columns;
                (Just(rows), Just(columns), collection::vec(any::<u32>(), len..=len))
            })
        ) {
            let transposed = transpose(&mat, rows, columns);
            let double_transposed = transpose(&transposed, columns, rows);
            assert_eq!(mat, double_transposed);
        }
    }

    /// Note: because this generator is build monadicly it doesn't easily find
    /// the smallest case. it helps to manually reduce max_k to get a
    /// smaller test case
    fn interleaving_strategy(
        k: impl Strategy<Value = usize>,
    ) -> impl Strategy<
        Value = (
            // rows
            NonZero<usize>,
            // columns
            NonZero<usize>,
            HiddenNTT<Fr>,
        ),
    > {
        fn constr(exp: usize) -> NonZero<usize> {
            NonZeroUsize::new(2_usize.pow(exp as u32)).unwrap()
        }

        k.prop_flat_map(|len| {
            (0..=len).prop_flat_map(move |column| {
                (
                    Just(constr(len - column)),
                    Just(constr(column)),
                    hidden_ntt(len..=len, fr()),
                )
            })
        })
    }

    proptest! {
        #[test]
        fn test_interleaved((rows, columns, ntt) in interleaving_strategy(0_usize..20)) {
            let mut ntt = ntt.0;
            let mut transposed = transpose(&ntt, rows.get(), columns.get());

            for chunk in transposed.chunks_exact_mut(rows.get()){
                let codeword_size = chunk.len();
                ntt_nr_ark(chunk, codeword_size,1);
            }

            let double_transposed = transpose(&transposed, columns.get(), rows.get());

            ntt_nr_ark(&mut ntt, rows.get(),1);
            prop_assert!(double_transposed == ntt);

        }
    }

    proptest! {
        #[test]
        fn r29_matches_ark(
            // R29 needs an interleave that is a power of two of at least 4.
            (values, codeword_size, num_groups) in
                interleaved_ntt((2_usize..=4).prop_map(|log| 1 << log)),
        ) {
            let blocks = values.0.chunks_exact(4)
                .map(|c| to_r29x4(core::array::from_fn(|lane| c[lane].0 .0)))
                .collect();
            let packed = ntt_nr_r29x4(blocks, codeword_size, num_groups);
            let mut ark = values.0;
            ntt_nr_ark(&mut ark, codeword_size, num_groups);
            prop_assert!(packed == ark);
        }
    }

    #[test]
    // The roundtrip test doesn't test size 0.
    fn ntt_empty() {
        let mut v = vec![];
        ntt_nr_ark(&mut v, 0, 1);
    }

    // Compare direct generation of the roots vs. extending from a base set of roots
    fn roots_direct_vs_extended<W: Twiddle + PartialEq + fmt::Debug>() {
        let order = 2_usize.pow(20);
        let roots: Vec<W> = init_roots_reverse_ordered(order, None);
        let engine = NTTEngine::<W>::with_order(order);
        assert_eq!(engine.0.len(), roots.len());
        assert_eq!(engine.0, roots)
    }

    #[test]
    fn fr_roots_direct_vs_extended() {
        roots_direct_vs_extended::<Fr>();
    }

    #[test]
    fn r29_roots_direct_vs_extended() {
        roots_direct_vs_extended::<[u32; 9]>();
    }

    proptest! {
        #[test]
        fn round_trip_reverse_order(original in ntt(0_usize..10, any::<u32>())){
            let mut v = original.clone();
            let codeword_size = v.len();
            reverse_order(&mut v,codeword_size);
            reverse_order(&mut v,codeword_size);
            prop_assert_eq!(original, v)
        }
    }

    proptest! {
        #[test]
        fn reverse_order_noop(original in ntt(0_usize..=1, any::<u32>())) {
            let mut v = original.clone();
            let codeword_size = v.len();
            reverse_order(&mut v, codeword_size);
            assert_eq!(original, v)
        }

    }
}
