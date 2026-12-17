//! The domain and range of Montgomery multiplication vary based on the
//! algorithm used. This table shows the output range (in multiples of bn254
//! prime) for different input sizes. The bracketed numbers indicate the maximum
//! number of prime multiples that can be added before a U256 overflow occurs.
//!
//! Input Size | single_step | single_step_simd | log_jump
//! -----------|-------------|------------------|---------
//! p          | 3.24 [2.05] |    2.43 [2.8639] | 2.35 [2.94]
//! 2p         | 3.80 [1.49] |    2.99 [2.2968] | 2.91 [2.38]
//! 3p         | 4.75 [0.54] |    3.94 [1.3517] | 3.86 [1.43]
//! 2ˆ256-2p   | 5.09 [0.20] |    4.28 [1.0067] | 4.20 [1.09]
use {
    bn254_multiplier_constants::REDUCTION_TABLE,
    core::{arch::asm, simd::Simd},
    fp_rounding::{RoundingGuard, Zero},
};

/// Montgomery multiplication `a * b * 2^-256 mod p` without interleaving:
/// Karatsuba product (one level on the 128-bit halves), balanced single-step
/// reduction and split final step, with the reduction constants loaded from
/// `REDUCTION_TABLE`. Inputs up to `OUTPUT_MAX`; the output is loose, as for
/// the other single-step kernels.
#[inline]
pub fn montgomery_mul(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0; 4];
    let table = REDUCTION_TABLE.as_ptr();
    // SAFETY: the generated block only reads the immutable `REDUCTION_TABLE`;
    // every register it writes is declared as an output or clobber.
    unsafe {
        asm!(include_str!("montgomery_mul.s"),
        in("x0") a[0], in("x1") a[1], in("x2") a[2], in("x3") a[3],
        in("x4") b[0], in("x5") b[1], in("x6") b[2], in("x7") b[3],
        in("x8") table,
        lateout("x0") out[0], lateout("x1") out[1], lateout("x2") out[2], lateout("x3") out[3],
        lateout("x4") _, lateout("x5") _, lateout("x6") _, lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _, lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _, lateout("x15") _, lateout("x16") _, lateout("x17") _, lateout("x20") _, lateout("x21") _, lateout("x22") _,
        options(readonly, nostack)
        )
    };
    out
}

/// NTT butterfly `(even + omega * odd, even - omega * odd) mod p` on
/// Montgomery limbs. Inputs: `even` and `odd` in [0, 2p), `omega` canonical.
/// Outputs in [0, 2p), so layers can be chained.
///
/// The product is the row-tree widening product followed by
/// [`montgomery_mul`]'s reduction; the modular addition and subtraction are
/// branch-free and part of the same assembly block.
#[inline]
pub fn montgomery_butterfly(
    even: [u64; 4],
    odd: [u64; 4],
    omega: [u64; 4],
) -> ([u64; 4], [u64; 4]) {
    let mut out = [0; 8];
    let table = REDUCTION_TABLE.as_ptr();
    // SAFETY: the generated block only reads the immutable `REDUCTION_TABLE`;
    // every register it writes is declared as an output or clobber.
    unsafe {
        asm!(include_str!("montgomery_butterfly.s"),
        in("x0") even[0], in("x1") even[1], in("x2") even[2], in("x3") even[3],
        in("x4") odd[0], in("x5") odd[1], in("x6") odd[2], in("x7") odd[3],
        in("x8") omega[0], in("x9") omega[1], in("x10") omega[2], in("x11") omega[3],
        in("x12") table,
        lateout("x12") out[0], lateout("x13") out[1], lateout("x14") out[2], lateout("x15") out[3], lateout("x4") out[4], lateout("x5") out[5], lateout("x6") out[6], lateout("x7") out[7],
        lateout("x0") _, lateout("x1") _, lateout("x2") _, lateout("x3") _, lateout("x8") _, lateout("x9") _, lateout("x10") _, lateout("x11") _, lateout("x16") _, lateout("x17") _, lateout("x20") _, lateout("x21") _, lateout("x22") _, lateout("x23") _, lateout("x24") _, lateout("x25") _, lateout("x26") _,
        options(readonly, nostack)
        )
    };
    let [s0, s1, s2, s3, d0, d1, d2, d3] = out;
    ([s0, s1, s2, s3], [d0, d1, d2, d3])
}

/// [`montgomery_butterfly`] for the last layer. Inputs as
/// [`montgomery_butterfly`]: `even` and `odd` in [0, 2p), `omega` canonical.
/// Outputs canonical, in [0, p).
#[inline]
pub fn montgomery_butterfly_canonical(
    even: [u64; 4],
    odd: [u64; 4],
    omega: [u64; 4],
) -> ([u64; 4], [u64; 4]) {
    let mut out = [0; 8];
    let table = REDUCTION_TABLE.as_ptr();
    // SAFETY: the generated block only reads the immutable `REDUCTION_TABLE`;
    // every register it writes is declared as an output or clobber.
    unsafe {
        asm!(include_str!("montgomery_butterfly_canonical.s"),
        in("x0") even[0], in("x1") even[1], in("x2") even[2], in("x3") even[3],
        in("x4") odd[0], in("x5") odd[1], in("x6") odd[2], in("x7") odd[3],
        in("x8") omega[0], in("x9") omega[1], in("x10") omega[2], in("x11") omega[3],
        in("x12") table,
        lateout("x0") out[0], lateout("x1") out[1], lateout("x2") out[2], lateout("x3") out[3], lateout("x4") out[4], lateout("x5") out[5], lateout("x6") out[6], lateout("x7") out[7],
        lateout("x8") _, lateout("x9") _, lateout("x10") _, lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _, lateout("x15") _, lateout("x16") _, lateout("x17") _, lateout("x20") _, lateout("x21") _, lateout("x22") _, lateout("x23") _, lateout("x24") _, lateout("x25") _, lateout("x26") _,
        options(readonly, nostack)
        )
    };
    let [s0, s1, s2, s3, d0, d1, d2, d3] = out;
    ([s0, s1, s2, s3], [d0, d1, d2, d3])
}

/// A block multiplier with 3 concurrent multiplications.
///
/// The scalar input uses the kernel of [`montgomery_mul`] (constants from
/// `REDUCTION_TABLE`) and the SIMD input uses `single_step_simd`. See the
/// module documentation for the implications of this.
#[inline]
pub fn montgomery_interleaved_3(
    _rtz: &RoundingGuard<Zero>,
    a: [u64; 4],
    b: [u64; 4],
    av: [Simd<u64, 2>; 4],
    bv: [Simd<u64, 2>; 4],
) -> ([u64; 4], [Simd<u64, 2>; 4]) {
    let mut out = [0; 4];
    let mut outv = [Simd::splat(0); 4];
    let table = REDUCTION_TABLE.as_ptr();
    // SAFETY: the generated block only reads the immutable `REDUCTION_TABLE`;
    // every register it writes is declared as an output or clobber.
    unsafe {
        asm!(include_str!("montgomery_interleaved_3.s"),
        in("x0") a[0], in("x1") a[1], in("x2") a[2], in("x3") a[3],
        in("x4") b[0], in("x5") b[1], in("x6") b[2], in("x7") b[3],
        in("x8") table,
        in("v0") av[0], in("v1") av[1], in("v2") av[2], in("v3") av[3],
        in("v4") bv[0], in("v5") bv[1], in("v6") bv[2], in("v7") bv[3],
        lateout("x0") out[0], lateout("x1") out[1], lateout("x2") out[2], lateout("x3") out[3],
        lateout("v0") outv[0], lateout("v1") outv[1], lateout("v2") outv[2], lateout("v3") outv[3],
        lateout("x4") _, lateout("x5") _, lateout("x6") _, lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _, lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _, lateout("x15") _, lateout("x16") _, lateout("x17") _, lateout("x20") _, lateout("x21") _, lateout("x22") _, lateout("x23") _, lateout("x24") _, lateout("v4") _, lateout("v5") _, lateout("v6") _, lateout("v7") _, lateout("v8") _, lateout("v9") _, lateout("v10") _, lateout("v11") _, lateout("v12") _, lateout("v13") _, lateout("v14") _, lateout("v15") _, lateout("v16") _, lateout("v17") _, lateout("v18") _, lateout("v19") _, lateout("v20") _, lateout("v21") _, lateout("v22") _, lateout("v23") _, lateout("v24") _,
        options(readonly, nostack)
        )
    };
    (out, outv)
}

#[inline]
/// A block squarer with 3 concurrent multiplications
///
/// The scalar input uses `single_step` and the SIMD input uses
/// `single_step_simd`. See the module documentation for the implications of
/// this.
pub fn montgomery_square_interleaved_3(
    _rtz: &RoundingGuard<Zero>,
    a: [u64; 4],
    av: [Simd<u64, 2>; 4],
) -> ([u64; 4], [Simd<u64, 2>; 4]) {
    let mut out = [0; 4];
    let mut outv = [Simd::splat(0); 4];
    unsafe {
        asm!(include_str!("montgomery_square_interleaved_3.s"),
        in("x0") a[0], in("x1") a[1], in("x2") a[2], in("x3") a[3],
        in("v0") av[0], in("v1") av[1], in("v2") av[2], in("v3") av[3],
        lateout("x0") out[0], lateout("x1") out[1], lateout("x2") out[2], lateout("x3") out[3],
        lateout("v0") outv[0], lateout("v1") outv[1], lateout("v2") outv[2], lateout("v3") outv[3],
        lateout("x4") _, lateout("x5") _, lateout("x6") _, lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _, lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _, lateout("x15") _, lateout("x16") _, lateout("x17") _, lateout("v4") _, lateout("v5") _, lateout("v6") _, lateout("v7") _, lateout("v8") _, lateout("v9") _, lateout("v10") _, lateout("v11") _, lateout("v12") _, lateout("v13") _, lateout("v14") _, lateout("v15") _, lateout("v16") _, lateout("v17") _, lateout("v18") _, lateout("v19") _,
        options(nomem, nostack)
        )
    };
    (out, outv)
}

#[inline]
/// A block squarer with 3 concurrent multiplications
///
/// The scalar input uses `log_jump` and the SIMD input uses
/// `single_step_simd`. See the module documentation for the implications of
/// this.
pub fn montgomery_square_log_interleaved_3(
    _rtz: &RoundingGuard<Zero>,
    a: [u64; 4],
    av: [Simd<u64, 2>; 4],
) -> ([u64; 4], [Simd<u64, 2>; 4]) {
    let mut out = [0; 4];
    let mut outv = [Simd::splat(0); 4];
    unsafe {
        asm!(
            include_str!("montgomery_square_log_interleaved_3.s"),
            in("x0") a[0], in("x1") a[1], in("x2") a[2], in("x3") a[3],
            in("v0") av[0], in("v1") av[1], in("v2") av[2], in("v3") av[3],
            lateout("x0") out[0], lateout("x1") out[1], lateout("x2") out[2], lateout("x3")
            out[3], lateout("v0") outv[0], lateout("v1") outv[1], lateout("v2")
            outv[2], lateout("v3") outv[3], lateout("x4") _, lateout("x5") _,
            lateout("x6") _, lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _, lateout("v4") _, lateout("v5") _,
            lateout("v6") _, lateout("v7") _, lateout("v8") _, lateout("v9") _,
            lateout("v10") _, lateout("v11") _, lateout("v12") _, lateout("v13") _,
            lateout("v14") _, lateout("v15") _, lateout("v16") _, lateout("v17") _,
            lateout("v18") _, lateout("v19") _,
            options(nomem, nostack)
        )
    };
    (out, outv)
}

/// A block multiplier with 4 concurrent multiplications.
///
/// The scalar inputs uses `single_step` and the SIMD input uses
/// `single_step_simd`. See the module documentation for the implications of
/// this.
#[inline]
pub fn montgomery_interleaved_4(
    _rtz: &RoundingGuard<Zero>,
    a: [u64; 4],
    b: [u64; 4],
    a1: [u64; 4],
    b1: [u64; 4],
    av: [Simd<u64, 2>; 4],
    bv: [Simd<u64, 2>; 4],
) -> ([u64; 4], [u64; 4], [Simd<u64, 2>; 4]) {
    let mut out = [0; 4];
    let mut out1 = [0; 4];
    let mut outv = [Simd::splat(0); 4];
    unsafe {
        asm!(include_str!("montgomery_interleaved_4.s"),
            in("x0") a[0], in("x1") a[1], in("x2") a[2], in("x3") a[3],
            in("x4") b[0], in("x5") b[1], in("x6") b[2], in("x7") b[3],
            in("x8") a1[0], in("x9") a1[1], in("x10") a1[2], in("x11") a1[3],
            in("x12") b1[0], in("x13") b1[1], in("x14") b1[2], in("x15") b1[3],
            in("v0") av[0], in("v1") av[1], in("v2") av[2], in("v3") av[3],
            in("v4") bv[0], in("v5") bv[1], in("v6") bv[2], in("v7") bv[3],
            lateout("x0") out[0], lateout("x1") out[1], lateout("x2") out[2], lateout("x3") out[3],
            lateout("x4") out1[0], lateout("x5") out1[1], lateout("x6") out1[2], lateout("x7") out1[3],
            lateout("v0") outv[0], lateout("v1") outv[1], lateout("v2") outv[2], lateout("v3") outv[3],
            lateout("x8") _, lateout("x9") _, lateout("x10") _, lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _, lateout("x15") _, lateout("x16") _, lateout("x17") _, lateout("x20") _, lateout("x21") _, lateout("x22") _, lateout("x23") _, lateout("x24") _, lateout("x25") _, lateout("x26") _, lateout("v4") _, lateout("v5") _, lateout("v6") _, lateout("v7") _, lateout("v8") _, lateout("v9") _, lateout("v10") _, lateout("v11") _, lateout("v12") _, lateout("v13") _, lateout("v14") _, lateout("v15") _, lateout("v16") _, lateout("v17") _, lateout("v18") _, lateout("v19") _, lateout("v20") _, lateout("v21") _, lateout("v22") _, lateout("v23") _, lateout("v24") _,
                options(nomem, nostack)
        )
    };
    (out, out1, outv)
}

#[inline]
/// A block multiplier with 4 concurrent multiplications.
///
/// The scalar inputs use `single_step` and the SIMD input uses
/// `single_step_simd`. See the module documentation for the implications of
/// this.
pub fn montgomery_square_interleaved_4(
    _rtz: &RoundingGuard<Zero>,
    a: [u64; 4],
    a1: [u64; 4],
    av: [Simd<u64, 2>; 4],
) -> ([u64; 4], [u64; 4], [Simd<u64, 2>; 4]) {
    let mut out = [0; 4];
    let mut out1 = [0; 4];
    let mut outv = [Simd::splat(0); 4];
    unsafe {
        asm!(
            include_str!("montgomery_square_interleaved_4.s"),
            in("x0") a[0], in("x1") a[1], in("x2") a[2], in("x3") a[3],
            in("x4") a1[0], in("x5") a1[1], in("x6") a1[2], in("x7") a1[3],
            in("v0") av[0], in("v1") av[1], in("v2") av[2], in("v3") av[3],
            lateout("x0") out[0], lateout("x1") out[1], lateout("x2") out[2], lateout("x3")
            out[3], lateout("x4") out1[0], lateout("x5") out1[1], lateout("x6")
            out1[2], lateout("x7") out1[3], lateout("v0") outv[0], lateout("v1")
            outv[1], lateout("v2") outv[2], lateout("v3") outv[3], lateout("x8") _,
            lateout("x9") _, lateout("x10") _, lateout("x11") _, lateout("x12") _,
            lateout("x13") _, lateout("x14") _, lateout("x15") _, lateout("x16") _,
            lateout("x17") _, lateout("x20") _, lateout("x21") _, lateout("x22") _,
            lateout("x23") _, lateout("x24") _, lateout("v4") _, lateout("v5") _, lateout("v6") _,
            lateout("v7") _, lateout("v8") _, lateout("v9") _, lateout("v10") _,
            lateout("v11") _, lateout("v12") _, lateout("v13") _, lateout("v14") _,
            lateout("v15") _, lateout("v16") _, lateout("v17") _, lateout("v18") _,
            lateout("v19") _,
            options(nomem, nostack)
        )
    };
    (out, out1, outv)
}

#[inline]
/// A block multiplier with 4 concurrent multiplications.
///
/// The scalar inputs use `log_jump` and the SIMD input uses
/// `single_step_simd`. See the module documentation for the implications of
/// this.
pub fn montgomery_square_log_interleaved_4(
    _rtz: &RoundingGuard<Zero>,
    a: [u64; 4],
    a1: [u64; 4],
    av: [Simd<u64, 2>; 4],
) -> ([u64; 4], [u64; 4], [Simd<u64, 2>; 4]) {
    let mut out = [0; 4];
    let mut out1 = [0; 4];
    let mut outv = [Simd::splat(0); 4];
    unsafe {
        asm!(
            include_str!("montgomery_square_log_interleaved_4.s"),
            in("x0") a[0], in("x1") a[1], in("x2") a[2], in("x3") a[3],
            in("x4") a1[0], in("x5") a1[1], in("x6") a1[2], in("x7") a1[3],
            in("v0") av[0], in("v1") av[1], in("v2") av[2], in("v3") av[3],
            lateout("x0") out[0], lateout("x1") out[1], lateout("x2") out[2], lateout("x3")
            out[3], lateout("x4") out1[0], lateout("x5") out1[1], lateout("x6")
            out1[2], lateout("x7") out1[3], lateout("v0") outv[0], lateout("v1")
            outv[1], lateout("v2") outv[2], lateout("v3") outv[3], lateout("x8") _,
            lateout("x9") _, lateout("x10") _, lateout("x11") _, lateout("x12") _,
            lateout("x13") _, lateout("x14") _, lateout("x15") _, lateout("x16") _,
            lateout("x17") _, lateout("x20") _, lateout("x21") _, lateout("x22") _,
            lateout("x23") _, lateout("x24") _, lateout("v4") _, lateout("v5") _, lateout("v6") _,
            lateout("v7") _, lateout("v8") _, lateout("v9") _, lateout("v10") _,
            lateout("v11") _, lateout("v12") _, lateout("v13") _, lateout("v14") _,
            lateout("v15") _, lateout("v16") _, lateout("v17") _, lateout("v18") _,
            lateout("v19") _,
            options(nomem, nostack)
        )
    };
    (out, out1, outv)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            scalar_mul,
            test_utils::{ark_ff_reference, safe_bn254_montgomery_input},
            utils::{add, reduce_ct, sub},
        },
        ark_bn254::Fr,
        ark_ff::BigInt,
        bn254_multiplier_constants::{OUTPUT_MAX, U64_2P, U64_P},
        fp_rounding::with_rounding_mode,
        proptest::proptest,
        std::array,
    };

    /// test that compares square interleaved with ark_ff
    #[test]
    fn test_montgomery_square() {
        proptest!(|(
            a in safe_bn254_montgomery_input(),
            b in safe_bn254_montgomery_input(),
            c in safe_bn254_montgomery_input(),
        )| {
            let av = array::from_fn(|i| Simd::from_array([b[i],c[i]]));
            unsafe {
                with_rounding_mode((), |rtz, _| {
                    let (result_sqr, result_sqr_v) = montgomery_square_interleaved_3(rtz, a, av);
                    let a_squared = ark_ff_reference(a, a);
                    let b_squared = ark_ff_reference(b, b);
                    let c_squared = ark_ff_reference(c, c);
                    let a_squared_interleaved = Fr::new(BigInt(result_sqr));
                    let b_squared_interleaved = Fr::new(BigInt(result_sqr_v.map(|e| e[0])));
                    let c_squared_interleaved = Fr::new(BigInt(result_sqr_v.map(|e| e[1])));
                    assert_eq!(a_squared, a_squared_interleaved);
                    assert_eq!(b_squared, b_squared_interleaved);
                    assert_eq!(c_squared, c_squared_interleaved);
                });
            }
        });
    }

    /// test that compares square interleaved with ark_ff
    #[test]
    fn test_montgomery_square_log() {
        proptest!(|(
            a in safe_bn254_montgomery_input(),
            b in safe_bn254_montgomery_input(),
            c in safe_bn254_montgomery_input(),
        )| {
            let av = array::from_fn(|i| Simd::from_array([b[i],c[i]]));
            unsafe {
                with_rounding_mode((), |rtz, _| {
                    let (result_sqr, result_sqr_v) = montgomery_square_log_interleaved_3(rtz, a, av);
                    let a_squared = ark_ff_reference(a, a);
                    let b_squared = ark_ff_reference(b, b);
                    let c_squared = ark_ff_reference(c, c);
                    let a_squared_interleaved = Fr::new(BigInt(result_sqr));
                    let b_squared_interleaved = Fr::new(BigInt(result_sqr_v.map(|e| e[0])));
                    let c_squared_interleaved = Fr::new(BigInt(result_sqr_v.map(|e| e[1])));
                    assert_eq!(a_squared, a_squared_interleaved);
                    assert_eq!(b_squared, b_squared_interleaved);
                    assert_eq!(c_squared, c_squared_interleaved);
                });
            }
        });
    }

    /// The multiplication kernel computes the same residue as `scalar_mul`,
    /// which applies `reduce_ct` to the single-step result.
    #[test]
    fn test_montgomery_mul() {
        proptest!(|(
            a in safe_bn254_montgomery_input(),
            b in safe_bn254_montgomery_input(),
        )| {
            let result = montgomery_mul(a, b);
            assert_eq!(reduce_ct(result), scalar_mul(a, b));
            assert_eq!(ark_ff_reference(a, b), Fr::new(BigInt(result)));
        });
    }

    /// `x mod p` for `x < 2p`.
    fn reduce_below_2p(x: [u64; 4]) -> [u64; 4] {
        let reduced = sub(x, U64_P);
        // `x - p` wraps above 2^255 exactly when `x < p` (p < 2^254).
        if reduced[3] >> 63 == 1 {
            x
        } else {
            reduced
        }
    }

    /// One butterfly agrees with ark modulo p, and both outputs are below 2p;
    /// the canonical-output butterfly returns exactly ark's limbs.
    fn check_butterfly(even: [u64; 4], odd: [u64; 4], omega: [u64; 4]) {
        let field = |x: [u64; 4]| Fr::new_unchecked(BigInt(reduce_below_2p(x)));
        let [e, o, w] = [even, odd, omega].map(field);
        let (sum, difference) = montgomery_butterfly(even, odd, omega);
        for out in [sum, difference] {
            assert!(out.iter().rev().lt(U64_2P.iter().rev()), "output >= 2p");
        }
        assert_eq!(field(sum), e + w * o);
        assert_eq!(field(difference), e - w * o);
        let (sum, difference) = montgomery_butterfly_canonical(even, odd, omega);
        assert_eq!(sum, (e + w * o).0 .0);
        assert_eq!(difference, (e - w * o).0 .0);
    }

    /// The butterflies on `even, odd < 2p` (canonical values with p added or
    /// not) and a canonical `omega`.
    #[test]
    fn test_montgomery_butterfly() {
        proptest!(|(
            even in safe_bn254_montgomery_input(),
            odd in safe_bn254_montgomery_input(),
            omega in safe_bn254_montgomery_input(),
            lift in 0_u8..4,
        )| {
            // Canonical inputs: reduce through ark, keeping the Montgomery limbs.
            let [even, odd, omega] = [even, odd, omega].map(|x| Fr::new(BigInt(x)).0 .0);
            let even = if lift & 1 != 0 { add(even, U64_P).0 } else { even };
            let odd = if lift & 2 != 0 { add(odd, U64_P).0 } else { odd };
            check_butterfly(even, odd, omega);
        });
    }

    /// Extreme inputs, exhaustively: the loose product of `odd < 2p` must
    /// stay below 4p and the outputs below 2p (canonical for
    /// `montgomery_butterfly_canonical`).
    #[test]
    fn test_montgomery_butterfly_edges() {
        let offset = |x: [u64; 4], k: i64| [x[0].wrapping_add_signed(k), x[1], x[2], x[3]];
        let canonical = [
            [0, 0, 0, 0],
            [1, 0, 0, 0],
            offset(U64_P, -1),
            offset(U64_P, -2),
            offset(U64_P, -(1 << 32)),
        ];
        let mut values = canonical.to_vec();
        values.extend([
            U64_P,
            offset(U64_P, 1),
            offset(U64_2P, -1),
            offset(U64_2P, -2),
        ]);
        for &even in &values {
            for &odd in &values {
                for &omega in &canonical {
                    check_butterfly(even, odd, omega);
                }
            }
        }
    }

    /// The scalar lane (the `MUL` kernel with its constants table) and both
    /// SIMD lanes of the 3-way block agree with arkworks.
    #[test]
    fn test_montgomery_interleaved_3() {
        proptest!(|(
            a in safe_bn254_montgomery_input(),
            b in safe_bn254_montgomery_input(),
            c in safe_bn254_montgomery_input(),
            d in safe_bn254_montgomery_input(),
            e in safe_bn254_montgomery_input(),
            f in safe_bn254_montgomery_input(),
        )| {
            let av = array::from_fn(|i| Simd::from_array([c[i], d[i]]));
            let bv = array::from_fn(|i| Simd::from_array([e[i], f[i]]));
            unsafe {
                with_rounding_mode((), |rtz, _| {
                    let (out, outv) = montgomery_interleaved_3(rtz, a, b, av, bv);
                    assert_eq!(ark_ff_reference(a, b), Fr::new(BigInt(out)));
                    assert_eq!(
                        ark_ff_reference(c, e),
                        Fr::new(BigInt(outv.map(|x| x[0])))
                    );
                    assert_eq!(
                        ark_ff_reference(d, f),
                        Fr::new(BigInt(outv.map(|x| x[1])))
                    );
                });
            }
        });
    }

    /// Inputs that random sampling does not reach: the final step's `s0 == 0`
    /// branch, zero operands and the input bound. In the first four pairs `a`
    /// and `b0..b2` are random and `b3` is solved so that the low limb of the
    /// fold, `s0 = t3 + t0·I3[0] + t1·I2[0] + t2·I1[0] mod 2^64`, is zero.
    const EDGE_CASES: [([u64; 4], [u64; 4]); 7] = [
        (
            [
                0x2dd5327e7795ff6d,
                0xd2770e1fb531ffc5,
                0x7691d0c65d6eb263,
                0x37d606802a983ae5,
            ],
            [
                0xb8f8288ef7c5e220,
                0xaa7f9368206d2ca0,
                0x06338ca37565c506,
                0x89c38f40aef52a9e,
            ],
        ),
        (
            [
                0x140a5dc018c2fd21,
                0xd239ad66fb40f1b0,
                0x54ceebc85345fae7,
                0x8d3ac527cf0e2b10,
            ],
            [
                0x9e123b7f3421e063,
                0xa08fdfe137bfb1eb,
                0x5936b5e0a6595e01,
                0x849aa7d48f01e2e6,
            ],
        ),
        (
            [
                0x50be8980c25eddab,
                0x55eff08da6a98396,
                0x12d19652c1c8e80b,
                0x44b12266bed427f1,
            ],
            [
                0xc11361f62c175cde,
                0xccf96057dee7149c,
                0x961c8be53c7789cb,
                0x4c2a6b2027743506,
            ],
        ),
        (
            [
                0x89ceec6db4b04145,
                0xfe29f3c025a0f823,
                0xe3eba1339c6c0804,
                0x7827a11051e6e2b0,
            ],
            [
                0x9b5b518e7c5e97bb,
                0x0e755e2002b4c3f4,
                0x6df798b88a1db922,
                0x340b574ca3d32493,
            ],
        ),
        ([0; 4], OUTPUT_MAX),
        (OUTPUT_MAX, [0; 4]),
        (OUTPUT_MAX, OUTPUT_MAX),
    ];

    /// `montgomery_mul` on [`EDGE_CASES`].
    #[test]
    fn test_montgomery_mul_edges() {
        for (i, (a, b)) in EDGE_CASES.into_iter().enumerate() {
            let result = montgomery_mul(a, b);
            assert_eq!(reduce_ct(result), scalar_mul(a, b), "case {i}");
            assert_eq!(ark_ff_reference(a, b), Fr::new(BigInt(result)), "case {i}");
        }
    }

    /// The 3-way block on [`EDGE_CASES`], with the same pair in every lane.
    #[test]
    fn test_montgomery_interleaved_3_edges() {
        for (i, (a, b)) in EDGE_CASES.into_iter().enumerate() {
            let (av, bv) = (a.map(Simd::splat), b.map(Simd::splat));
            let (out, outv) = unsafe {
                with_rounding_mode((a, b, av, bv), |rtz, (a, b, av, bv)| {
                    montgomery_interleaved_3(rtz, a, b, av, bv)
                })
            };
            let expected = ark_ff_reference(a, b);
            assert_eq!(expected, Fr::new(BigInt(out)), "case {i}, scalar lane");
            for lane in 0..2 {
                let simd = Fr::new(BigInt(outv.map(|x| x[lane])));
                assert_eq!(expected, simd, "case {i}, SIMD lane {lane}");
            }
        }
    }
}
