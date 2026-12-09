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
//! as `[u64; 4]` in the caller's allocation.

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
    // the 16-aligned `x`. Any bytes are a valid `R29x4`, so `x` stays valid.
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
            // every `R29x4` (see `last_butterfly`); `x` is 16-aligned.
            let elements = unsafe { &*core::ptr::from_ref(x).cast::<[[u64; 4]; 4]>() };
            for (out, &v) in out.iter_mut().zip(elements) {
                *out = Fr::new_unchecked(BigInt(v));
            }
        });
}

/// [`ntt_nr_r29`] on `R29x4`s the caller wrote into `buffer`, with the
/// output left in `buffer`: its `len` field elements, canonical and in
/// Montgomery form (as [`Fr::new_unchecked`] takes them), as `[u64; 4]`.
///
/// The `len / 4` `R29x4`s start at the first 16-aligned address of
/// `buffer`'s allocation (`buffer` itself is empty). They take 9/8 of the
/// output's bytes, so `buffer` needs a capacity of `len / 8 * 9 + 1`: the
/// spare element covers the move up to the 16-byte alignment of `R29x4`,
/// since `Vec<[u64; 4]>` only guarantees 8. The last layer leaves each
/// `R29x4`'s elements at its front, and one serial move closes the 16-byte
/// gaps after them.
///
/// # Safety
///
/// Every one of the `len / 4` `R29x4`s must have been written.
///
/// # Panics
///
/// When the shape is not [`supported`], `buffer` is not empty or its
/// capacity is too small.
pub unsafe fn ntt_nr_r29x4(
    mut buffer: Vec<[u64; 4]>,
    len: usize,
    codeword_size: usize,
    num_groups: usize,
) -> Vec<[u64; 4]> {
    assert!(
        supported(len, codeword_size, num_groups),
        "r29 NTT needs an interleave factor that is a power of two of at least 4: len {len}, \
         codeword_size {codeword_size}, num_groups {num_groups}"
    );
    assert!(buffer.is_empty(), "the `R29x4`s are in the spare capacity");
    let num_blocks = len / 4;
    let base = buffer.as_mut_ptr().cast::<u8>();
    let offset = base.align_offset(align_of::<R29x4>());
    assert!(
        offset + num_blocks * size_of::<R29x4>() <= buffer.capacity() * size_of::<[u64; 4]>(),
        "capacity {} too small for {num_blocks} `R29x4`s",
        buffer.capacity()
    );
    // SAFETY: the range is inside the allocation (checked above) and aligned
    // for `R29x4`, and the caller wrote every `R29x4` in it.
    let blocks: &mut [R29x4] =
        unsafe { core::slice::from_raw_parts_mut(base.add(offset).cast(), num_blocks) };

    let twiddles = twiddles(codeword_size);
    interleaved_ntt_nr(&twiddles, blocks, codeword_size, num_groups);

    // SAFETY: the `R29x4`s span `offset + num_blocks * 144` bytes of the
    // allocation from `base`, which is 8-aligned, and the last layer left four
    // `[u64; 4]` at the front of each.
    unsafe { close_gaps(base, offset, num_blocks) };
    // SAFETY: the first `len` elements now hold the output.
    unsafe { buffer.set_len(len) };
    buffer.shrink_to_fit();
    buffer
}

/// Moves the four field elements at the front of each `R29x4` (see
/// [`last_butterfly`]) to the start of the buffer: those of `R29x4` `b` from
/// byte `offset + 144 b` to `128 b`.
///
/// # Safety
///
/// `base` must be 8-aligned and valid for reads and writes of `offset + 144
/// num_blocks` bytes, holding `num_blocks` `R29x4`s from `offset` on, each
/// with four `[u64; 4]` at its front.
unsafe fn close_gaps(base: *mut u8, offset: usize, num_blocks: usize) {
    let (src, dst) = (size_of::<R29x4>(), size_of::<[[u64; 4]; 4]>());
    for b in 0..num_blocks {
        // SAFETY: both addresses are 8-aligned and inside the buffer. The
        // elements are read whole before they are written. In increasing `b`
        // a write covers only its own source and elements already moved: it
        // ends at `dst (b + 1) <= offset + src (b + 1)`, where `R29x4` `b + 1`
        // starts.
        unsafe {
            let elements = base.add(offset + b * src).cast::<[[u64; 4]; 4]>().read();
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

    /// [`ntt_nr_r29x4`] against [`ntt_nr_ark`], with the `R29x4`s written
    /// into the buffer as an encode would.
    fn check_r29x4(values: Vec<Fr>, codeword_size: usize, num_groups: usize) {
        let len = values.len();
        let mut buffer: Vec<[u64; 4]> = Vec::with_capacity(len / 8 * 9 + 1);
        let base = buffer.as_mut_ptr().cast::<u8>();
        let offset = base.align_offset(align_of::<R29x4>());
        for (b, chunk) in values.chunks_exact(4).enumerate() {
            let block = to_r29x4(array::from_fn(|lane| chunk[lane].0 .0));
            // SAFETY: inside the capacity and aligned for `R29x4`.
            unsafe {
                base.add(offset + b * size_of::<R29x4>())
                    .cast::<R29x4>()
                    .write(block)
            };
        }
        // SAFETY: every `R29x4` was written above.
        let got: Vec<Fr> = unsafe { ntt_nr_r29x4(buffer, len, codeword_size, num_groups) }
            .into_iter()
            .map(|v| Fr::new_unchecked(BigInt(v)))
            .collect();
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
        // SAFETY: panics before reading any `R29x4`.
        unsafe { ntt_nr_r29x4(Vec::with_capacity(64), 32, 16, 1) };
    }

    /// Both offsets an 8-aligned allocation can need. Native allocators
    /// return 16-aligned buffers, so `ntt_nr_r29x4` alone would only
    /// exercise offset 0.
    #[test]
    fn close_gaps_offsets() {
        let num_blocks = 10;
        let (src, dst) = (size_of::<R29x4>(), size_of::<[[u64; 4]; 4]>());
        for offset in [0, 8] {
            let mut buf = vec![0u64; (offset + src * num_blocks) / 8];
            let base = buf.as_mut_ptr().cast::<u8>();
            for b in 0..num_blocks {
                for i in 0..dst {
                    // SAFETY: inside `buf`.
                    unsafe { *base.add(offset + b * src + i) = (b * dst + i) as u8 };
                }
            }
            // SAFETY: `buf` spans the `R29x4`s and is 8-aligned.
            unsafe { close_gaps(base, offset, num_blocks) };
            for i in 0..dst * num_blocks {
                // SAFETY: inside `buf`.
                assert_eq!(
                    unsafe { *base.add(i) },
                    i as u8,
                    "offset {offset}, byte {i}"
                );
            }
        }
    }
}
