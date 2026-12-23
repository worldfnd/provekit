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
