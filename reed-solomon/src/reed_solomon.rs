use whir::{
    algebra::ntt::{PolynomialSegment, Polynomials},
    buffer::{Buffer, BufferOps},
};

/// Coefficients of one logical polynomial within a segment.
pub fn polynomial_row<'a, F: Copy>(
    segment: &PolynomialSegment<'a, F>,
    polynomial: usize,
) -> &'a [F] {
    let rows_per_buffer = segment.rows_per_buffer();
    let buffer = segment.buffer(polynomial / rows_per_buffer).to_slice();
    let start = (polynomial % rows_per_buffer) * segment.row_width();
    &buffer[start..start + segment.row_width()]
}

/// The number of cosets in a codeword: each coset holds the polynomial,
/// zero-padded to a power of two.
pub fn num_cosets(polynomial_length: usize, codeword_length: usize) -> usize {
    codeword_length / polynomial_length.next_power_of_two()
}

/// The encode for `ReedSolomon::interleaved_encode`: transposes the
/// coefficients into the first coset, copies it into the others and runs
/// `ntt_nr`, an in-place NTT over `F`.
pub fn interleaved_encode<F: Copy + From<u64>>(
    polynomials: Polynomials<'_, F>,
    codeword_length: usize,
    num_cosets: usize,
    ntt_nr: fn(&mut [F], usize, usize),
) -> Buffer<F> {
    let num_polynomials = polynomials.len();
    if num_polynomials == 0 {
        return Buffer::from(vec![]);
    }
    let coset_size = codeword_length / num_cosets;
    let total_size = num_polynomials * codeword_length;

    let mut result = vec![F::from(0); total_size];
    let mut column_offset = 0;
    for segment in polynomials.segments() {
        let row_width = segment.row_width();
        for polynomial in 0..num_polynomials {
            let row = polynomial_row(segment, polynomial);
            for column in 0..row_width {
                result[(column_offset + column) * num_polynomials + polynomial] = row[column];
            }
        }
        column_offset += row_width;
    }

    let (first_coset, remaining_cosets) = result.split_at_mut(coset_size * num_polynomials);
    for coset in remaining_cosets.chunks_exact_mut(first_coset.len()) {
        coset.copy_from_slice(first_coset);
    }

    ntt_nr(&mut result, codeword_length, num_cosets);

    Buffer::from(result)
}

/// The evaluation points of the codeword positions `indices` of
/// [`interleaved_encode`]: position `i` holds the evaluation at `w^k`, with
/// `k` the bit reversal of `i` and `w` of order `codeword_length`. `root(k)`
/// is `w^k`.
///
/// Panics when index >= codeword_length
pub fn evaluation_points<F>(
    codeword_length: usize,
    indices: &[usize],
    root: impl Fn(usize) -> F,
) -> Vec<F> {
    assert!(codeword_length.is_power_of_two());
    let bits = codeword_length.ilog2();
    indices
        .iter()
        .map(|i| {
            assert!(*i < codeword_length);
            let k = i.reverse_bits().wrapping_shr(usize::BITS - bits);
            root(k)
        })
        .collect()
}
