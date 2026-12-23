use {
    ntt::goldilocks::{ntt_nr_goldilocks, Goldilocks},
    provekit_common::ntt::interleaved_encode,
    std::slice,
    whir::{
        algebra::{
            fields::{Field64, Field64_2, Field64_3},
            ntt::{Polynomials, ReedSolomon},
        },
        buffer::Buffer,
    },
};

/// The fields [`RSGoldilocks`] encodes: an element is `DEGREE` [`Field64`]
/// coordinates and nothing else.
///
/// Private, so only the types below can be in the family.
trait GoldilocksFamily: Copy + From<u64> {
    const DEGREE: usize;
}

impl GoldilocksFamily for Field64 {
    const DEGREE: usize = 1;
}

impl GoldilocksFamily for Field64_2 {
    const DEGREE: usize = 2;
}

impl GoldilocksFamily for Field64_3 {
    const DEGREE: usize = 3;
}

#[derive(Debug)]
pub struct RSGoldilocks;

impl<F: GoldilocksFamily> ReedSolomon<F> for RSGoldilocks {
    fn next_order(&self, size: usize) -> Option<usize> {
        let order = size.next_power_of_two();
        // The field has roots of unity up to order 2^32.
        if order.ilog2() <= 32 {
            Some(order)
        } else {
            None
        }
    }

    fn generator(&self, codeword_length: usize) -> F {
        assert!(codeword_length.is_power_of_two());
        F::from(Goldilocks::root_of_unity(codeword_length.ilog2()).reduce_fully())
    }

    fn evaluation_points(
        &self,
        _poly_length: usize,
        codeword_length: usize,
        indices: &[usize],
    ) -> Vec<F> {
        assert!(codeword_length.is_power_of_two());
        let bits = codeword_length.ilog2();
        let generator = Goldilocks::root_of_unity(bits);
        indices
            .iter()
            .map(|i| {
                let k = if bits == 0 {
                    *i
                } else {
                    i.reverse_bits() >> (usize::BITS - bits)
                };
                F::from(generator.pow(k as u64).reduce_fully())
            })
            .collect()
    }

    fn interleaved_encode(
        &self,
        polynomials: Polynomials<'_, F>,
        codeword_length: usize,
    ) -> Buffer<F> {
        let polynomial_length = polynomials.polynomial_length();
        assert!(polynomial_length <= codeword_length);

        // `codeword_length` is a power of two, so every smaller power of
        // two divides it.
        let coset_size = polynomial_length.next_power_of_two();
        let num_cosets = codeword_length / coset_size;

        interleaved_encode(
            polynomials,
            codeword_length,
            num_cosets,
            |values, codeword_size, num_groups| {
                const {
                    assert!(size_of::<F>() == F::DEGREE * size_of::<Goldilocks<u64>>());
                    assert!(align_of::<F>() == align_of::<Goldilocks<u64>>());
                }
                // The limbs are in Montgomery form, `x 2^64`, and the twiddles
                // are not. The NTT is linear, so its output is in Montgomery
                // form again.
                //
                // SAFETY: `F` is `DEGREE` `Field64`s, and the const asserts
                // leave no room in it for anything else, so `values` is a whole
                // number of aligned `u64`s without padding. `Goldilocks<u64>`
                // is a transparent `u64`. The NTT leaves canonical limbs, as
                // the field requires.
                let limbs = unsafe {
                    slice::from_raw_parts_mut(
                        values.as_mut_ptr().cast::<Goldilocks<u64>>(),
                        size_of_val(values) / size_of::<Goldilocks<u64>>(),
                    )
                };
                ntt_nr_goldilocks(limbs, codeword_size, num_groups)
            },
        )
    }
}
