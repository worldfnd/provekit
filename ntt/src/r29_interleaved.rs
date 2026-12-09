//! The interleaved NTT on [`R29x4`]s: four field elements per value, in
//! 29-bit limbs ([`bn254_multiplier::r29`]).
//!
//! The values stay in limb form between layers: they are converted once
//! before the first layer, and the last layer's butterfly reduces its outputs
//! to canonical field elements (see `last_butterfly`).
//!
//! Only for an interleave factor `m = len / codeword_size` that is a power of
//! two of at least 4 (see `supported`). Every butterfly then pairs whole
//! `R29x4`s, since partners are a multiple of `m` elements apart, and the
//! four lanes of an `R29x4` share its twiddle.

use {
    crate::{define_ntt, extend_roots_table},
    ark_bn254::Fr,
    ark_ff::{AdditiveGroup, BigInt},
    bn254_multiplier::r29::{self, butterfly, R29x4},
    rayon::{
        iter::{
            IndexedParallelIterator, IntoParallelRefIterator, IntoParallelRefMutIterator,
            ParallelExtend, ParallelIterator,
        },
        slice::{ParallelSlice, ParallelSliceMut},
    },
    std::{
        array,
        mem::MaybeUninit,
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
/// [`interleaved_encode_r29`] pick the field elements up from there.
#[inline(always)]
fn last_butterfly(even: &mut R29x4, odd: &mut R29x4, omega: &[u32; 9]) {
    butterfly(even, odd, omega);
    write_canonical(even);
    write_canonical(odd);
}

/// Writes the canonical field elements of `x` over its first 128 bytes.
#[inline(always)]
fn write_canonical(x: &mut R29x4) {
    let out = r29::canonical(x).map(|v| Fr::new_unchecked(BigInt(v)));
    // SAFETY: `[Fr; 4]` (128 bytes, 8-aligned) fits in the 144 bytes of the
    // 16-aligned `x`. Any bytes are a valid `R29x4`, so `x` stays valid.
    unsafe { core::ptr::from_mut(x).cast::<[Fr; 4]>().write(out) };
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

/// Whether [`ntt_nr_r29`] handles `len` values with this `codeword_size` and
/// `num_groups`: both powers of two, at least one layer (`num_groups <
/// codeword_size`, since the last layer leaves the output in canonical form),
/// and an interleave factor `len / codeword_size` that is a power of two of
/// at least 4.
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
            // SAFETY: the last layer left four `Fr` at the front of every
            // `R29x4` (see `last_butterfly`); `x` is 16-aligned.
            out.copy_from_slice(unsafe { &*core::ptr::from_ref(x).cast::<[Fr; 4]>() });
        });
}

/// Interleaved Reed-Solomon encoding of `num_polynomials` polynomials of
/// `polynomial_length` coefficients each into codewords of `codeword_length`,
/// in a single buffer.
///
/// The result of filling `values[column * num_polynomials + polynomial] =
/// coefficient(polynomial, column)` for `column < polynomial_length` (zero up
/// to the coset size `codeword_length / num_cosets`), copying the first coset
/// into the other `num_cosets - 1`, and running [`crate::ntt_nr`] on that.
///
/// One buffer serves the whole encode, sized for the limb form (9/8 of the
/// codeword). The coefficients are converted to limbs as they are gathered
/// and the NTT runs on the `R29x4`s; its last layer leaves each `R29x4`'s
/// canonical elements at its front. One serial move closes the 16-byte gaps
/// after them, and the buffer is shrunk to the codeword and returned.
///
/// # Panics
///
/// When the shape is not `supported`.
pub fn interleaved_encode_r29(
    num_polynomials: usize,
    polynomial_length: usize,
    codeword_length: usize,
    num_cosets: usize,
    coefficient: impl Fn(usize, usize) -> Fr + Sync,
) -> Vec<Fr> {
    let m = num_polynomials;
    let len = m * codeword_length;
    assert!(
        supported(len, codeword_length, num_cosets),
        "r29 encode needs a number of polynomials that is a power of two of at least 4: \
         num_polynomials {m}, codeword_length {codeword_length}, num_cosets {num_cosets}"
    );
    let coset_size = codeword_length / num_cosets;
    debug_assert!(polynomial_length <= coset_size);
    let num_blocks = len / 4;
    let coset_blocks = coset_size * m / 4;

    // The `R29x4`s take 9/8 of the codeword's bytes. `Vec<Fr>` only
    // guarantees 8-byte alignment, so one spare element covers moving their
    // start up to the 16-byte alignment of `R29x4`.
    let mut out: Vec<Fr> = Vec::with_capacity(len / 8 * 9 + 1);
    let base = out.as_mut_ptr().cast::<u8>();
    let offset = base.align_offset(align_of::<R29x4>());
    debug_assert!(offset + num_blocks * size_of::<R29x4>() <= out.capacity() * size_of::<Fr>());
    // SAFETY: the range is inside the allocation (checked above) and aligned
    // for `R29x4`; `MaybeUninit` needs no initialised contents.
    let blocks: &mut [MaybeUninit<R29x4>] =
        unsafe { core::slice::from_raw_parts_mut(base.add(offset).cast(), num_blocks) };

    // The first coset: `polynomial_length` columns of coefficients, then
    // zeros. `m` is a multiple of 4, so the four lanes of an `R29x4` are
    // four polynomials of one column.
    let (coefficients, padding) = blocks[..coset_blocks].split_at_mut(polynomial_length * m / 4);
    coefficients
        .par_iter_mut()
        .enumerate()
        .for_each(|(b, slot)| {
            let (column, polynomial) = (4 * b / m, 4 * b % m);
            slot.write(r29::to_r29x4(array::from_fn(|lane| {
                coefficient(polynomial + lane, column).0 .0
            })));
        });
    let zero = r29::to_r29x4([Fr::ZERO.0 .0; 4]);
    padding.par_iter_mut().for_each(|slot| {
        slot.write(zero);
    });
    for k in 1..num_cosets {
        blocks.copy_within(0..coset_blocks, k * coset_blocks);
    }
    // SAFETY: every `R29x4` was written: the first coset above, the others
    // by the copies.
    let blocks = unsafe { &mut *(blocks as *mut [MaybeUninit<R29x4>] as *mut [R29x4]) };

    let twiddles = twiddles(codeword_length);
    interleaved_ntt_nr(&twiddles, blocks, codeword_length, num_cosets);

    // SAFETY: the `R29x4`s span `offset + num_blocks * 144` bytes of the
    // allocation from `base`, which is 8-aligned, and the last layer left four
    // `Fr` at the front of each.
    unsafe { close_gaps(base, offset, num_blocks) };
    // SAFETY: the first `len` elements now hold the codeword.
    unsafe { out.set_len(len) };
    out.shrink_to_fit();
    out
}

/// Moves the four field elements at the front of each `R29x4` (see
/// [`last_butterfly`]) to the start of the buffer: those of `R29x4` `b` from
/// byte `offset + 144 b` to `128 b`.
///
/// # Safety
///
/// `base` must be 8-aligned and valid for reads and writes of `offset + 144
/// num_blocks` bytes, holding `num_blocks` `R29x4`s from `offset` on, each
/// with four `Fr` at its front.
unsafe fn close_gaps(base: *mut u8, offset: usize, num_blocks: usize) {
    let (src, dst) = (size_of::<R29x4>(), size_of::<[Fr; 4]>());
    for b in 0..num_blocks {
        // SAFETY: both addresses are 8-aligned and inside the buffer. The
        // elements are read whole before they are written. In increasing `b`
        // a write covers only its own source and elements already moved: it
        // ends at `dst (b + 1) <= offset + src (b + 1)`, where `R29x4` `b + 1`
        // starts.
        unsafe {
            let elements = base.add(offset + b * src).cast::<[Fr; 4]>().read();
            base.add(b * dst).cast::<[Fr; 4]>().write(elements);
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

    /// `interleaved_encode_r29` against the transpose, coset copy and
    /// `ntt_nr_ark` it replaces.
    fn check_encode(m: usize, polynomial_length: usize, codeword_length: usize, num_cosets: usize) {
        let coefficients: Vec<Vec<Fr>> = (0..m).map(|_| random(polynomial_length)).collect();
        let coset_size = codeword_length / num_cosets;
        let mut want = vec![Fr::ZERO; m * codeword_length];
        for (polynomial, row) in coefficients.iter().enumerate() {
            for (column, &c) in row.iter().enumerate() {
                want[column * m + polynomial] = c;
            }
        }
        for k in 1..num_cosets {
            want.copy_within(0..coset_size * m, k * coset_size * m);
        }
        ntt_nr_ark(&mut want, codeword_length, num_cosets);

        let got = interleaved_encode_r29(
            m,
            polynomial_length,
            codeword_length,
            num_cosets,
            |polynomial, column| coefficients[polynomial][column],
        );
        assert!(
            got == want,
            "mismatch: m {m}, polynomial_length {polynomial_length}, codeword_length \
             {codeword_length}, num_cosets {num_cosets}"
        );
    }

    /// Interleave factors with adjacent `R29x4` partners in the last layer
    /// (m = 4) and partners further apart (m >= 8); full and partial cosets;
    /// a single layer (coset size 2); sizes with one cache-sized chunk, many
    /// chunks and the parallel phases of the NTT.
    #[test]
    fn encode_matches_reference() {
        for (m, polynomial_length, codeword_length, num_cosets) in [
            (4, 3, 8, 2),
            (4, 8, 8, 1),
            (8, 16, 64, 4),
            (16, 7, 32, 2),
            (8, 1, 16, 8),
            (4, 1 << 14, 1 << 16, 4),
            (4, 1 << 13, 1 << 14, 2),
            (16, 1 << 11, 1 << 12, 2),
            (32, 300, 1 << 11, 4),
        ] {
            check_encode(m, polynomial_length, codeword_length, num_cosets);
        }
    }

    #[test]
    #[should_panic(expected = "r29 encode needs")]
    fn encode_unsupported_shape() {
        interleaved_encode_r29(2, 8, 16, 1, |_, _| Fr::ZERO);
    }

    /// Both offsets an 8-aligned allocation can need. Native allocators
    /// return 16-aligned buffers, so `interleaved_encode_r29` alone would
    /// only exercise offset 0.
    #[test]
    fn close_gaps_offsets() {
        let num_blocks = 10;
        let (src, dst) = (size_of::<R29x4>(), size_of::<[Fr; 4]>());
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
