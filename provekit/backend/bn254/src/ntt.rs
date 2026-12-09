use {
    ark_bn254::Fr,
    ark_ff::{AdditiveGroup, FftField, Field},
    ntt::ntt_nr,
    tracing::instrument,
    whir::{
        algebra::ntt::{Polynomials, ReedSolomon},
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
        if ntt::r29_interleaved::supported(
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

/// The r29 encode for [`RSFr::interleaved_encode`]: the single-buffer
/// [`ntt::r29_interleaved::interleaved_encode_r29`], reading each coefficient
/// from the segments. Built on the targets where that method calls it.
#[cfg(any(
    all(target_arch = "wasm32", target_feature = "simd128"),
    all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "sse2"
    ),
    all(target_arch = "arm", target_feature = "neon"),
))]
fn interleaved_encode_r29(
    polynomials: Polynomials<'_, Fr>,
    codeword_length: usize,
    num_cosets: usize,
) -> Buffer<Fr> {
    let segments = polynomials.segments();
    let coefficient = |polynomial: usize, mut column: usize| {
        for segment in segments {
            let row_width = segment.row_width();
            if column < row_width {
                let rows_per_buffer = segment.rows_per_buffer();
                let row = polynomial % rows_per_buffer;
                let buffer = segment.buffer(polynomial / rows_per_buffer).to_slice();
                return buffer[row * row_width + column];
            }
            column -= row_width;
        }
        // Past the last segment: the zero padding up to the coset size.
        Fr::ZERO
    };
    Buffer::from(ntt::r29_interleaved::interleaved_encode_r29(
        polynomials.len(),
        polynomials.polynomial_length(),
        codeword_length,
        num_cosets,
        coefficient,
    ))
}

/// The arkworks encode for [`RSFr::interleaved_encode`]: transposes the
/// coefficients into the first coset, copies it into the others and runs
/// [`ntt_nr`].
fn interleaved_encode_ark(
    polynomials: Polynomials<'_, Fr>,
    codeword_length: usize,
    num_cosets: usize,
) -> Buffer<Fr> {
    let num_polynomials = polynomials.len();
    let coset_size = codeword_length / num_cosets;
    let total_size = num_polynomials * codeword_length;

    let mut result = vec![Fr::ZERO; total_size];
    let mut column_offset = 0;
    for segment in polynomials.segments() {
        let row_width = segment.row_width();
        let rows_per_buffer = segment.rows_per_buffer();
        for polynomial in 0..num_polynomials {
            let buffer = segment.buffer(polynomial / rows_per_buffer).to_slice();
            let row = polynomial % rows_per_buffer;
            let start = row * row_width;
            for column in 0..row_width {
                result[(column_offset + column) * num_polynomials + polynomial] =
                    buffer[start + column];
            }
        }
        column_offset += row_width;
    }

    let chunk_size = coset_size * num_polynomials;
    for k in 1..num_cosets {
        result.copy_within(0..chunk_size, k * chunk_size);
    }

    ntt_nr(&mut result, codeword_length, num_cosets);

    Buffer::from(result)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use {
        super::*,
        ark_ff::{BigInt, PrimeField},
        ntt::workload_size,
        proptest::{collection, prelude::*},
        whir::algebra::ntt::NttEngine,
    };

    fn fr() -> impl Strategy<Value = Fr> + Clone {
        proptest::array::uniform4(0u64..).prop_map(|val| Fr::new(BigInt(val)))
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
