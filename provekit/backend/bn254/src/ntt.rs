use {
    ark_bn254::Fr,
    ark_ff::{AdditiveGroup, FftField, Field},
    ntt::{
        ntt_nr,
        r29_interleaved::{ntt_nr_r29x4, supported, to_r29x4},
    },
    std::array,
    tracing::instrument,
    whir::{
        algebra::ntt::{PolynomialSegment, Polynomials, ReedSolomon},
        buffer::{Buffer, BufferOps},
    },
};

#[derive(Debug)]
pub struct RSFr;

impl ReedSolomon<Fr> for RSFr {
    fn next_order(&self, size: usize) -> Option<usize> {
        let order = size.next_power_of_two();
        if order <= 1 << 28 {
            Some(order)
        } else {
            None
        }
    }

    fn evaluation_points(
        &self,
        _masked_message_length: usize,
        codeword_length: usize,
        indices: &[usize],
    ) -> Vec<Fr> {
        indices
            .into_iter()
            .map(|i| {
                let bits = usize::BITS - (codeword_length - 1).leading_zeros();
                let k = if bits == 0 {
                    *i
                } else {
                    i.reverse_bits() >> (usize::BITS - bits)
                };

                let generator = self.generator(codeword_length);
                generator.pow([k as u64])
            })
            .collect()
    }

    #[instrument(skip(self, polynomials), fields(
        num_polynomials = polynomials.len(),
        polynomial_len = polynomials.polynomial_length(),
        codeword_length = codeword_length,
    ))]
    fn interleaved_encode(
        &self,
        polynomials: Polynomials<'_, Fr>,
        codeword_length: usize,
    ) -> Buffer<Fr> {
        let num_polynomials = polynomials.len();
        if num_polynomials == 0 {
            return Buffer::from(vec![]);
        }

        let polynomial_length = polynomials.polynomial_length();
        assert!(polynomial_length <= codeword_length);

        let mut coset_size = self.next_order(polynomial_length).unwrap();
        while codeword_length % coset_size != 0 {
            coset_size = self.next_order(coset_size + 1).unwrap();
        }
        let num_cosets = codeword_length / coset_size;

        // The single-buffer r29 encode on targets with 128-bit integer SIMD
        // other than arm64. arm64 uses arkworks until its own kernel lands;
        // targets without SIMD use arkworks, since `std::simd` falls back to
        // scalar code there.
        // REVIEW: is simd128 now enabled by default on all major browsers. What
        // is the cutoff point?
        #[cfg(any(
            all(target_arch = "wasm32", target_feature = "simd128"),
            all(
                any(target_arch = "x86", target_arch = "x86_64"),
                target_feature = "sse2"
            ),
            all(target_arch = "arm", target_feature = "neon"),
        ))]
        if supported(
            num_polynomials * codeword_length,
            codeword_length,
            num_cosets,
        ) {
            return interleaved_encode_r29(polynomials, codeword_length, num_cosets);
        }

        interleaved_encode_ark(polynomials, codeword_length, num_cosets)
    }

    fn generator(&self, codeword_length: usize) -> Fr {
        Fr::get_root_of_unity(codeword_length as u64).unwrap()
    }
}

/// The r29 encode for [`RSFr::interleaved_encode`], in one buffer: the
/// transpose copy converts the coefficients to `R29x4`s as it gathers them,
/// the first coset is copied into the others, and [`ntt_nr_r29x4`] runs the
/// NTT and leaves the codeword in the same buffer.
///
/// Built on every target; [`RSFr::interleaved_encode`] selects it only on
/// targets with 128-bit integer SIMD other than arm64.
///
/// # Panics
///
/// When the shape is not [`supported`] or the polynomials exceed the coset
/// size. `polynomials.len()` must be a power of two of at least 4.
pub fn interleaved_encode_r29(
    polynomials: Polynomials<'_, Fr>,
    codeword_length: usize,
    num_cosets: usize,
) -> Buffer<Fr> {
    let num_polynomials = polynomials.len();
    let len = num_polynomials * codeword_length;
    assert!(
        supported(len, codeword_length, num_cosets),
        "r29 encode needs a number of polynomials that is a power of two of at least 4: \
         num_polynomials {num_polynomials}, codeword_length {codeword_length}, num_cosets \
         {num_cosets}"
    );
    let coset_size = codeword_length / num_cosets;
    assert!(polynomials.polynomial_length() <= coset_size);
    // Each `R29x4` holds four polynomials of one column.
    let blocks_per_column = num_polynomials / 4;

    let mut blocks = vec![to_r29x4([[0; 4]; 4]); len / 4];

    let mut column_offset = 0;
    for segment in polynomials.segments() {
        let row_width = segment.row_width();
        for group in 0..blocks_per_column {
            // The rows of the group's four polynomials, which can sit in
            // different buffers.
            let rows: [&[Fr]; 4] = array::from_fn(|lane| polynomial_row(segment, 4 * group + lane));
            for column in 0..row_width {
                blocks[(column_offset + column) * blocks_per_column + group] =
                    to_r29x4(rows.map(|row| row[column].0 .0));
            }
        }
        column_offset += row_width;
    }
    let (first_coset, remaining_cosets) = blocks.split_at_mut(coset_size * blocks_per_column);
    for coset in remaining_cosets.chunks_exact_mut(first_coset.len()) {
        coset.copy_from_slice(first_coset);
    }

    Buffer::from(ntt_nr_r29x4(blocks, codeword_length, num_cosets))
}

/// Coefficients of one logical polynomial within a segment.
fn polynomial_row<'a>(segment: &PolynomialSegment<'a, Fr>, polynomial: usize) -> &'a [Fr] {
    let rows_per_buffer = segment.rows_per_buffer();
    let buffer = segment.buffer(polynomial / rows_per_buffer).to_slice();
    let start = (polynomial % rows_per_buffer) * segment.row_width();
    &buffer[start..start + segment.row_width()]
}

/// The arkworks encode for [`RSFr::interleaved_encode`]: transposes the
/// coefficients into the first coset, copies it into the others and runs
/// [`ntt_nr`].
pub fn interleaved_encode_ark(
    polynomials: Polynomials<'_, Fr>,
    codeword_length: usize,
    num_cosets: usize,
) -> Buffer<Fr> {
    let num_polynomials = polynomials.len();
    if num_polynomials == 0 {
        return Buffer::from(vec![]);
    }
    let coset_size = codeword_length / num_cosets;
    let total_size = num_polynomials * codeword_length;

    let mut result = vec![Fr::ZERO; total_size];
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

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use {
        super::*,
        ark_ff::{BigInt, PrimeField, UniformRand},
        ntt::workload_size,
        proptest::{collection, prelude::*},
        whir::algebra::ntt::{NttEngine, PolynomialSegment},
    };

    fn fr() -> impl Strategy<Value = Fr> + Clone {
        proptest::array::uniform4(0u64..).prop_map(|val| Fr::new(BigInt(val)))
    }

    /// [`interleaved_encode_r29`] against [`interleaved_encode_ark`], on
    /// every target, whether or not [`RSFr`] selects it there. Interleave
    /// factors 4 to 32 with the rows of a group of four in one buffer or
    /// split across buffers (`rows_per_buffer` 1, 2, 4, all), full and
    /// partial cosets, a single layer (coset size 2), and sizes up to the
    /// parallel phases of the NTT. Like the prover's input: messages, then a
    /// mask segment with every polynomial's row in one buffer.
    #[test]
    fn r29_matches_ark() {
        let mut rng = ark_std::test_rng();
        for (m, rows_per_buffer, message_length, mask_length, codeword_length, num_cosets) in [
            (4, 1, 2, 1, 8, 2),
            (4, 2, 6, 2, 8, 1),
            (8, 4, 12, 4, 64, 4),
            (16, 1, 5, 2, 32, 2),
            (8, 2, 1, 1, 16, 8),
            (4, 1, (1 << 14) - 8, 8, 1 << 16, 4),
            (16, 2, (1 << 11) - 4, 4, 1 << 12, 2),
            (32, 32, 290, 10, 1 << 11, 4),
        ] {
            let mut random =
                |len: usize| Buffer::from((0..len).map(|_| Fr::rand(&mut rng)).collect::<Vec<_>>());
            let messages: Vec<Buffer<Fr>> = (0..m / rows_per_buffer)
                .map(|_| random(rows_per_buffer * message_length))
                .collect();
            let mask = random(m * mask_length);
            let message_refs: Vec<&Buffer<Fr>> = messages.iter().collect();
            let mask_refs = [&mask];
            let segments = [
                PolynomialSegment::from_rows(&message_refs, rows_per_buffer),
                PolynomialSegment::from_rows(&mask_refs, m),
            ];
            let polynomials = || Polynomials::from_segments(&segments);
            let got = interleaved_encode_r29(polynomials(), codeword_length, num_cosets);
            let want = interleaved_encode_ark(polynomials(), codeword_length, num_cosets);
            assert!(
                got.to_slice() == want.to_slice(),
                "mismatch: m {m}, rows_per_buffer {rows_per_buffer}, message_length \
                 {message_length}, codeword_length {codeword_length}, num_cosets {num_cosets}"
            );
        }
    }

    proptest! {
        #[test]
        fn interleaved_encode_matches_whir_reference(
            // Messages up to a quarter of a workload: with the mask a coset
            // holds up to half a workload, so four interleaved messages make
            // groups of two workloads and the NTT's outer loops run as well.
            log_msg in 0..=(workload_size::<Fr>() / 4).ilog2() as usize,
            // Up to 32 cosets: the NTT's second outer loop starts at 32 groups.
            log_extra in 0_usize..=5,
            num_messages in 1_usize..=4,
            log_mask in 0_usize..=3,
            messages_flat in collection::vec(fr(), 0..=workload_size::<Fr>()),
            masks_flat in collection::vec(fr(), 0..=64),
        ) {
            let message_length = 1 << log_msg;
            let mask_length: usize = 1 << log_mask;
            let masked_message_length = message_length + mask_length;
            let codeword_length = masked_message_length.next_power_of_two() << log_extra;

            let total = num_messages * message_length;
            let mut data = messages_flat;
            data.resize(total, Fr::ZERO);

            let messages: Vec<Buffer<Fr>> = data
                .chunks(message_length)
                .map(Buffer::from)
                .collect();
            let messages_refs: Vec<&Buffer<Fr>> = messages.iter().collect();

            let mask_total = num_messages * mask_length;
            let mut masks = masks_flat;
            masks.resize(mask_total, Fr::ZERO);

            let masks = Buffer::from(masks);
            let mask_refs = [&masks];
            let segments = [
                whir::algebra::ntt::PolynomialSegment::from_rows(&messages_refs, 1),
                whir::algebra::ntt::PolynomialSegment::from_rows(&mask_refs, num_messages),
            ];

            let indices: Vec<usize> = (0..codeword_length).collect();

            let reference = NttEngine::<Fr>::new_from_fftfield();
            let our_codeword = RSFr.interleaved_encode(
                Polynomials::from_segments(&segments),
                codeword_length,
            );
            let ref_codeword = reference.interleaved_encode(
                Polynomials::from_segments(&segments),
                codeword_length,
            );

            let our_points =
                RSFr.evaluation_points(masked_message_length, codeword_length, &indices);
            let ref_points =
                reference.evaluation_points(masked_message_length, codeword_length, &indices);

            // Pair each evaluation point with its num_messages-wide slice, then sort
            // by point so that ordering differences between implementations don't matter.
            let mut our_rows: Vec<_> = our_points.iter().enumerate()
                .map(|(i, pt)| (pt.into_bigint(), &our_codeword.to_slice()[i * num_messages..(i + 1) * num_messages]))
                .collect();
            our_rows.sort_by_key(|(k, _)| *k);

            let mut ref_rows: Vec<_> = ref_points.iter().enumerate()
                .map(|(i, pt)| (pt.into_bigint(), &ref_codeword.to_slice()[i * num_messages..(i + 1) * num_messages]))
                .collect();
            ref_rows.sort_by_key(|(k, _)| *k);

            prop_assert_eq!(our_rows, ref_rows);
        }
    }
}
