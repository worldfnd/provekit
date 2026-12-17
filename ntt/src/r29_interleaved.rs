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
//! [`ntt_nr_r29x4`] takes `R29x4`s that the caller converted while gathering
//! them, and returns the elements as `Fr`s in the caller's allocation.

pub use bn254_multiplier::r29::{to_r29x4, R29x4};
use {
    crate::{define_ntt, extend_roots_table, NTTEngine, Twiddle},
    ark_bn254::Fr,
    ark_ff::AdditiveGroup,
    bn254_multiplier::r29::{self, butterfly},
    std::sync::{LazyLock, RwLock},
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
/// butterfly, so nothing reads the overwritten limbs; [`ntt_nr_r29x4`]
/// picks the field elements up from there.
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

/// The roots table of [`butterfly`]: each root as its `omega`. Grown by
/// [`extend_roots_table`] from its own entries, without the `Fr` table.
static TWIDDLES: LazyLock<RwLock<NTTEngine<[u32; 9]>>> =
    LazyLock::new(|| RwLock::new(NTTEngine::new()));

/// A root as the `omega` of [`butterfly`]: `root * 2^5` in 29-bit limbs. The
/// Montgomery product of [`butterfly`] divides by `2^261`, ark's by `2^256`;
/// the factor `2^5` makes up the difference.
impl Twiddle for [u32; 9] {
    const LANES: usize = 4;

    fn from_root(root: Fr) -> Self {
        let mut x = root;
        // Multiply by 2^5 by doubling (a constant factor, not a field
        // multiplication).
        for _ in 0..5 {
            x.double_in_place();
        }
        r29::limbs(x.0 .0)
    }

    /// The twiddle of a root `x` is `x 2^261` (`x 2^5` in ark's Montgomery
    /// form), and the Montgomery product of `x 2^261` and `y 2^261` is
    /// `x y 2^261`: the twiddle of `x y`. Twiddles are below `p`, as
    /// [`r29::mul_reduced`] needs.
    fn mul(twiddles: &[Self], factor: Self) -> impl IntoIterator<Item = Self> {
        r29::mul_reduced(core::array::from_fn(|k| twiddles[k]), &factor)
    }
}

/// Whether [`ntt_nr_r29x4`] handles `len` values with this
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

/// [`crate::ark_interleaved::ntt_nr_ark`] on four field elements per
/// [`R29x4`] block, returning canonical `Fr`s in the input allocation.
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
    let twiddles = extend_roots_table(&TWIDDLES, codeword_size);
    ntt_nr_r29x4_with_roots(twiddles.roots(), blocks, codeword_size, num_groups)
}

/// [`ntt_nr_r29x4`] with the roots table passed in: at least
/// `codeword_size / 2` entries, as `extend_roots_table` builds it.
fn ntt_nr_r29x4_with_roots(
    roots: &[[u32; 9]],
    blocks: Vec<R29x4>,
    codeword_size: usize,
    num_groups: usize,
) -> Vec<Fr> {
    let len = blocks.len() * 4;
    assert!(
        supported(len, codeword_size, num_groups),
        "r29 NTT needs an interleave factor that is a power of two of at least 4: len {len}, \
         codeword_size {codeword_size}, num_groups {num_groups}"
    );
    // A boxed slice fixes the allocation size even if the input Vec had
    // spare capacity that wasn't a whole number of `Fr`s.
    let mut blocks = blocks.into_boxed_slice();
    interleaved_ntt_nr(roots, &mut blocks, codeword_size, num_groups);

    // These unsafe calls are covered by the const checks in this module for
    // alignment and size. and the endianness and montgomery representation check
    // in lib.
    unsafe { close_gaps(blocks.as_mut_ptr().cast(), blocks.len()) };
    let capacity = blocks.len() * size_of::<R29x4>() / size_of::<Fr>();
    let ptr = Box::into_raw(blocks).cast::<Fr>();
    let mut values = unsafe { Vec::from_raw_parts(ptr, len, capacity) };
    // TODO: shrink reallocates on FFI backend.
    values.shrink_to_fit();
    values
}

const _: () = {
    assert!(align_of::<R29x4>() == align_of::<Fr>());
    // least common multiple to pin the size relationship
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

/// Tests sized for Miri. CI runs every test in a module named `miri` under
/// Miri (`.github/workflows/ci.yml`).
#[cfg(test)]
mod miri {
    use {
        super::*,
        crate::{ark_interleaved, init_roots_reverse_ordered},
    };

    /// The unsafe code of [`ntt_nr_r29x4`] on its smallest shape, sized for
    /// Miri: two blocks, one layer, and three spare blocks of input capacity
    /// (not a whole number of `Fr`s). A codeword of 2 needs only the root 1,
    /// so the roots tables have one entry instead of the 512 of [`TWIDDLES`],
    /// which take Miri seconds to build.
    #[test]
    fn r29_small() {
        let (codeword_size, num_groups) = (2, 1);
        let values: Vec<Fr> = (0..8).map(|i| Fr::from(i * 7 + 1)).collect();
        let mut blocks = Vec::with_capacity(2 + 3);
        blocks.extend(
            values
                .chunks_exact(4)
                .map(|c| to_r29x4(core::array::from_fn(|lane| c[lane].0 .0))),
        );
        let roots: Vec<[u32; 9]> = init_roots_reverse_ordered(codeword_size, None);
        let packed = ntt_nr_r29x4_with_roots(&roots, blocks, codeword_size, num_groups);

        let mut ark = values;
        let ark_roots: Vec<Fr> = init_roots_reverse_ordered(codeword_size, None);
        ark_interleaved::interleaved_ntt_nr(&ark_roots, &mut ark, codeword_size, num_groups);
        assert_eq!(packed, ark);
    }
}
