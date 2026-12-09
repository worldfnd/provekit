//! The interleaved NTT on [`R29x4`]s: four field elements per value, in
//! 29-bit limbs ([`bn254_multiplier::r29`]).
//!
//! The values stay in limb form between layers: they are converted once
//! before the first layer, and the last layer's butterfly reduces its outputs
//! to canonical field elements (see `last_butterfly`).
//!
//! Only for an interleave factor `m = len / codeword_size` that is a power of
//! two of at least 4 (see [`supported`]). Every butterfly then pairs whole
//! `R29x4`s, since partners are a multiple of `m` elements apart, and the
//! four lanes of an `R29x4` share its twiddle.
//!
//! [`ntt_nr_r29`] takes and returns `Fr`s. [`ntt_nr_r29x4`] takes `R29x4`s
//! that the caller converted while gathering them, and returns the elements
//! as `Fr`s in the caller's allocation.

pub use bn254_multiplier::r29::{to_r29x4, R29x4};
use {
    crate::{define_ntt, extend_roots_table},
    ark_bn254::Fr,
    ark_ff::{AdditiveGroup, BigInt},
    bn254_multiplier::r29::{self, butterfly},
    rayon::{
        iter::{
            IndexedParallelIterator, IntoParallelRefIterator, ParallelExtend, ParallelIterator,
        },
        slice::{ParallelSlice, ParallelSliceMut},
    },
    std::{
        array,
        sync::{PoisonError, RwLock, RwLockReadGuard},
    },
};

define_ntt!(
    interleaved_ntt_nr,
    R29x4,
    [u32; 9],
    butterfly,
    last_butterfly
);

/// The last layer's butterfly: [`butterfly`], then each output's four
/// canonical field elements written over the front of its own `R29x4` (128
/// of its 144 bytes). The last layer reads every `R29x4` once, in this
/// butterfly, so nothing reads the overwritten limbs; [`ntt_nr_r29`] and
/// [`ntt_nr_r29x4`] pick the field elements up from there.
#[inline(always)]
fn last_butterfly(even: &mut R29x4, odd: &mut R29x4, omega: &[u32; 9]) {
    butterfly(even, odd, omega);
    write_canonical(even);
    write_canonical(odd);
}

/// Writes the canonical field elements of `x`, in Montgomery form as
/// `[u64; 4]`, over its first 128 bytes.
#[inline(always)]
fn write_canonical(x: &mut R29x4) {
    let out = r29::canonical(x);
    // SAFETY: `[[u64; 4]; 4]` (128 bytes, 8-aligned) fits in the 144 bytes of
    // the 8-aligned `x`. Any bytes are a valid `R29x4`, so `x` stays valid.
    unsafe { core::ptr::from_mut(x).cast::<[[u64; 4]; 4]>().write(out) };
}

/// The roots of [`extend_roots_table`], each as the `omega` of [`butterfly`]
/// (see [`twiddle`]). Grown on demand like the roots table, whose prefixes
/// serve smaller orders.
static TWIDDLES: RwLock<Vec<[u32; 9]>> = RwLock::new(Vec::new());

/// [`TWIDDLES`] with at least `codeword_size / 2` entries.
fn twiddles(codeword_size: usize) -> RwLockReadGuard<'static, Vec<[u32; 9]>> {
    let half = codeword_size / 2;
    let table = TWIDDLES.read().unwrap_or_else(PoisonError::into_inner);
    if table.len() >= half {
        return table;
    }
    drop(table);
    let mut table = TWIDDLES.write().unwrap_or_else(PoisonError::into_inner);
    // Another thread may have grown the table meanwhile.
    let start = table.len();
    if start < half {
        let roots = extend_roots_table(codeword_size);
        table.par_extend(
            roots.roots()[start..half]
                .par_iter()
                .map(|&root| twiddle(root)),
        );
    }
    drop(table);
    TWIDDLES.read().unwrap_or_else(PoisonError::into_inner)
}

/// `root * 2^5` in 29-bit limbs. The Montgomery product of [`butterfly`]
/// divides by `2^261`, ark's by `2^256`; the factor `2^5` makes up the
/// difference.
fn twiddle(root: Fr) -> [u32; 9] {
    let mut x = root;
    // Multiply by 2^5 by doubling (a constant factor, not a field
    // multiplication).
    for _ in 0..5 {
        x.double_in_place();
    }
    r29::limbs(x.0 .0)
}

/// Whether [`ntt_nr_r29`] and [`ntt_nr_r29x4`] handle `len` values with this
/// `codeword_size` and `num_groups`: both powers of two, at least one layer
/// (`num_groups < codeword_size`, since the last layer leaves the output in
/// canonical form), and an interleave factor `len / codeword_size` that is a
/// power of two of at least 4.
pub fn supported(len: usize, codeword_size: usize, num_groups: usize) -> bool {
    codeword_size.is_power_of_two()
        && num_groups.is_power_of_two()
        && num_groups < codeword_size
        && len % codeword_size == 0
        && (len / codeword_size).is_power_of_two()
        && len / codeword_size >= 4
}

/// [`crate::ark_interleaved::ntt_nr_ark`] on [`R29x4`]s, with the same
/// output.
///
/// # Panics
///
/// When the shape is not `supported`.
pub fn ntt_nr_r29(values: &mut [Fr], codeword_size: usize, num_groups: usize) {
    assert!(
        supported(values.len(), codeword_size, num_groups),
        "r29 NTT needs an interleave factor that is a power of two of at least 4: len {}, \
         codeword_size {codeword_size}, num_groups {num_groups}",
        values.len()
    );
    let twiddles = twiddles(codeword_size);
    let mut blocks: Vec<R29x4> = values
        .par_chunks_exact(4)
        .map(|c| r29::to_r29x4(array::from_fn(|lane| c[lane].0 .0)))
        .collect();
    interleaved_ntt_nr(&twiddles, &mut blocks, codeword_size, num_groups);
    values
        .par_chunks_exact_mut(4)
        .zip(blocks.par_iter())
        .for_each(|(out, x)| {
            // SAFETY: the last layer left four `[u64; 4]` at the front of
            // every `R29x4` (see `last_butterfly`); `x` is 8-aligned.
            let elements = unsafe { &*core::ptr::from_ref(x).cast::<[[u64; 4]; 4]>() };
            for (out, &v) in out.iter_mut().zip(elements) {
                *out = Fr::new_unchecked(BigInt(v));
            }
        });
}

/// [`ntt_nr_r29`] on four field elements per block, returning canonical
/// `Fr`s in the input allocation.
///
/// Both representations are 8-aligned. The last layer leaves each
/// `R29x4`'s elements at its front, and one serial move closes the 16-byte
/// gaps after them. Excess input capacity is discarded before the NTT;
/// the compacted output is shrunk to fit afterwards.
///
/// # Panics
///
/// When the shape is not [`supported`].
pub fn ntt_nr_r29x4(blocks: Vec<R29x4>, codeword_size: usize, num_groups: usize) -> Vec<Fr> {
    let len = blocks.len() * 4;
    assert!(
        supported(len, codeword_size, num_groups),
        "r29 NTT needs an interleave factor that is a power of two of at least 4: len {len}, \
         codeword_size {codeword_size}, num_groups {num_groups}"
    );
    // A boxed slice fixes the allocation size even if the input Vec had
    // spare capacity that wasn't a whole number of `Fr`s.
    let mut blocks = blocks.into_boxed_slice();
    let twiddles = twiddles(codeword_size);
    interleaved_ntt_nr(&twiddles, &mut blocks, codeword_size, num_groups);

    // SAFETY: the blocks are 8-aligned and the last layer left four
    // canonical field elements at the front of each.
    unsafe { close_gaps(blocks.as_mut_ptr().cast(), blocks.len()) };

    // Supported shapes have an even number of blocks. Each block is 144
    // bytes, so their allocation holds exactly `blocks.len() / 2 * 9` Frs.
    let capacity = blocks.len() / 2 * 9;
    let ptr = Box::into_raw(blocks).cast::<Fr>();
    // SAFETY: `Fr` is transparent over `BigInt<4>` over `[u64; 4]`.
    // Compaction initialized the first `len` canonical Montgomery values.
    // The allocation's size and alignment match `capacity` Frs exactly.
    let mut values = unsafe { Vec::from_raw_parts(ptr, len, capacity) };
    values.shrink_to_fit();
    values
}

const _: () = {
    assert!(align_of::<R29x4>() == align_of::<Fr>());
    assert!(size_of::<R29x4>() * 2 == size_of::<Fr>() * 9);
};

/// Moves the four field elements at the front of each `R29x4` (see
/// [`last_butterfly`]) to the start of the buffer: those of `R29x4` `b` from
/// byte `144 b` to `128 b`.
///
/// # Safety
///
/// `base` must be 8-aligned and valid for reads and writes of
/// `144 * num_blocks` bytes, holding `num_blocks` `R29x4`s, each with four
/// `[u64; 4]` at its front.
unsafe fn close_gaps(base: *mut u8, num_blocks: usize) {
    let (src, dst) = (size_of::<R29x4>(), size_of::<[[u64; 4]; 4]>());
    for b in 0..num_blocks {
        // SAFETY: both addresses are 8-aligned and inside the buffer. The
        // elements are read whole before they are written. In increasing `b`
        // a write covers only its own source and elements already moved: it
        // ends at `dst (b + 1) <= src (b + 1)`, where `R29x4` `b + 1`
        // starts.
        unsafe {
            let elements = base.add(b * src).cast::<[[u64; 4]; 4]>().read();
            base.add(b * dst).cast::<[[u64; 4]; 4]>().write(elements);
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::ark_interleaved::ntt_nr_ark,
        ark_ff::Field,
        ark_std::{test_rng, UniformRand},
    };

    fn check(values: Vec<Fr>, codeword_size: usize, num_groups: usize) {
        let mut got = values.clone();
        ntt_nr_r29(&mut got, codeword_size, num_groups);
        let mut want = values;
        ntt_nr_ark(&mut want, codeword_size, num_groups);
        assert!(
            got == want,
            "mismatch: len {}, codeword_size {codeword_size}, num_groups {num_groups}",
            want.len()
        );
    }

    fn random(len: usize) -> Vec<Fr> {
        let mut rng = test_rng();
        (0..len).map(|_| Fr::rand(&mut rng)).collect()
    }

    /// Codeword sizes 2^1..2^14 against every group count and supported
    /// interleave factor.
    #[test]
    fn matches_ark_random() {
        for log_n in 1..=14 {
            let n = 1usize << log_n;
            // 1 to 8 groups, fewer than `n`; interleave factors 4 to 16, up
            // to 2^16 values.
            for log_groups in 0..log_n.min(4) {
                for log_m in 2..=(16 - log_n).min(4) {
                    check(random(n << log_m), n, 1 << log_groups);
                }
            }
        }
    }

    /// Sizes past the cache-sized chunks, so that all three loops of
    /// `define_ntt!` run, with several initial groups.
    #[test]
    fn matches_ark_parallel_phases() {
        for (log_n, num_groups, m) in [(16, 1, 4), (16, 4, 4), (15, 2, 8), (14, 8, 4), (13, 1, 16)]
        {
            let n = 1usize << log_n;
            check(random(n * m), n, num_groups);
        }
    }

    /// Worst-case input: every value `p - 1`, 18 layers of accumulated slack.
    #[test]
    fn all_p_minus_one() {
        let n = 1 << 18;
        check(vec![-Fr::ONE; 4 * n], n, 1);
    }

    #[test]
    fn zeros_and_ones() {
        for log_n in [1, 8, 12] {
            let n = 1usize << log_n;
            check(vec![Fr::ZERO; 4 * n], n, 1);
            check(vec![Fr::ONE; 4 * n], n, 1);
        }
    }

    #[test]
    fn supported_shapes() {
        assert!(supported(16, 4, 1));
        assert!(supported(16, 4, 2));
        assert!(!supported(16, 4, 4), "no layers");
        assert!(!supported(8, 4, 1), "interleave factor 2");
        assert!(!supported(12, 4, 1), "interleave factor 3");
        assert!(!supported(16, 4, 8), "more groups than the codeword size");
        assert!(!supported(0, 0, 1));
    }

    /// [`ntt_nr_r29x4`] against [`ntt_nr_ark`], with coefficients converted
    /// to blocks as an encode would.
    fn check_r29x4(values: Vec<Fr>, codeword_size: usize, num_groups: usize) {
        let len = values.len();
        let blocks = values
            .chunks_exact(4)
            .map(|chunk| to_r29x4(array::from_fn(|lane| chunk[lane].0 .0)))
            .collect();
        let got = ntt_nr_r29x4(blocks, codeword_size, num_groups);
        let mut want = values;
        ntt_nr_ark(&mut want, codeword_size, num_groups);
        assert!(
            got == want,
            "mismatch: len {len}, codeword_size {codeword_size}, num_groups {num_groups}"
        );
    }

    /// Interleave factors with adjacent `R29x4` partners in the last layer
    /// (m = 4) and partners further apart (m >= 8); a single layer (coset
    /// size 2); sizes with one cache-sized chunk, many chunks and the
    /// parallel phases of the NTT.
    #[test]
    fn r29x4_matches_ark() {
        for (m, codeword_size, num_groups) in [
            (4, 8, 2),
            (4, 8, 1),
            (8, 64, 4),
            (16, 32, 2),
            (8, 16, 8),
            (4, 1 << 16, 4),
            (4, 1 << 14, 2),
            (16, 1 << 12, 2),
            (32, 1 << 11, 4),
        ] {
            check_r29x4(random(m * codeword_size), codeword_size, num_groups);
        }
    }

    #[test]
    #[should_panic(expected = "r29 NTT needs")]
    fn r29x4_unsupported_shape() {
        ntt_nr_r29x4(vec![to_r29x4([[0; 4]; 4]); 8], 16, 1);
    }

    /// Input capacity need not be a whole number of output field elements.
    #[test]
    fn r29x4_with_spare_capacity() {
        let mut want = random(32);
        let mut blocks = Vec::with_capacity(9);
        blocks.extend(
            want.chunks_exact(4)
                .map(|chunk| to_r29x4(array::from_fn(|lane| chunk[lane].0 .0))),
        );
        let got = ntt_nr_r29x4(blocks, 8, 2);
        ntt_nr_ark(&mut want, 8, 2);
        assert_eq!(got, want);
    }

    /// Exercise the butterflies, canonical writes and compaction at an
    /// address that is 8-aligned but not 16-aligned.
    #[test]
    fn r29x4_at_eight_byte_alignment() {
        #[repr(C, align(16))]
        struct Storage {
            padding: u64,
            blocks:  [R29x4; 8],
        }

        let mut want = random(32);
        let mut storage = Storage {
            padding: 0,
            blocks:  array::from_fn(|b| to_r29x4(array::from_fn(|lane| want[4 * b + lane].0 .0))),
        };
        assert_eq!(storage.blocks.as_ptr().addr() % 16, 8);
        interleaved_ntt_nr(&twiddles(8), &mut storage.blocks, 8, 2);
        let base = storage.blocks.as_mut_ptr().cast::<u8>();
        // SAFETY: all eight blocks hold canonical elements after the NTT,
        // and their storage is 8-aligned and large enough for compaction.
        let got = unsafe {
            close_gaps(base, 8);
            core::slice::from_raw_parts(base.cast::<[u64; 4]>(), 32)
        };
        ntt_nr_ark(&mut want, 8, 2);
        assert!(got.iter().zip(want).all(|(&got, want)| got == want.0 .0));
    }

    #[test]
    fn close_gaps_preserves_elements() {
        let num_blocks = 10;
        let (src, dst) = (size_of::<R29x4>(), size_of::<[[u64; 4]; 4]>());
        let mut buf = vec![0u64; src * num_blocks / 8];
        let base = buf.as_mut_ptr().cast::<u8>();
        for b in 0..num_blocks {
            for i in 0..dst {
                // SAFETY: inside `buf`.
                unsafe { *base.add(b * src + i) = (b * dst + i) as u8 };
            }
        }
        // SAFETY: `buf` spans the `R29x4`s and is 8-aligned.
        unsafe { close_gaps(base, num_blocks) };
        for i in 0..dst * num_blocks {
            // SAFETY: inside `buf`.
            assert_eq!(unsafe { *base.add(i) }, i as u8, "byte {i}");
        }
    }
}
