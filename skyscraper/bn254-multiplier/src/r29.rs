//! Montgomery arithmetic on four BN254 field elements at once, each in nine
//! 29-bit limbs (portable SIMD, every target).
//!
//! An [`R29x4`] holds limb `k` of four elements in the four lanes of its
//! `k`-th vector. Limbs are kept normalised (below `2^29`); values are not
//! reduced and may reach `2^261`. The Montgomery product divides by `2^261`,
//! so an operand that carries an extra factor `2^5` keeps the other operand
//! in ark's Montgomery form (`x * 2^256`), as the NTT twiddles do.
//!
//! # Opaque operands
//!
//! The products of the Montgomery product take two lanes of each operand at
//! a time, as 64-bit values. On wasm they compile to
//! `i64x2.extmul_{low,high}_i32x4_u` only if both operands' lanes come from
//! the same half (low or high) of a 4-lane vector whose lanes LLVM cannot
//! see. Otherwise LLVM zero-extends the lanes itself and emits `i64x2.mul`,
//! which has no NEON instruction and made the NTT about 3x slower. Two kinds
//! of operand cause that:
//!
//! - Lanes LLVM knows, as in a splat or the constant `P`: LLVM zero-extends
//!   them once and hoists that out of the NTT's loops.
//! - Lanes built from scalars: lanes 2 and 3 are a 2-lane vector of their own,
//!   not the high half of a 4-lane one, so they cannot pair with the other
//!   operand's high half.
//!
//! Such operands are read through `core::ptr::read_volatile`, which LLVM
//! cannot look through: `P`, the splatted twiddle of [`butterfly`], and both
//! operands of [`mul_reduced`]. Operands loaded from memory as vectors, such
//! as `butterfly`'s `odd`, need no volatile read. `read_volatile` rather than
//! `std::hint::black_box`, which is only a best-effort hint.

use {
    bn254_multiplier_constants::U64_P,
    seq_macro::seq,
    std::simd::{
        i32x4,
        num::{SimdInt, SimdUint},
        simd_swizzle, u32x4, u64x2,
    },
};

/// Four field elements in 29-bit limbs: lane `l` of the `k`-th SIMD limb
/// holds limb `k` of element `l`.
///
/// Matches the 8-byte alignment of the canonical `[u64; 4]` output so both
/// representations can share an allocation. SIMD limbs are loaded by value;
/// references to the packed field would require 16-byte alignment.
#[derive(Clone, Copy, Debug)]
#[repr(C, packed(8))]
pub struct R29x4([u32x4; 9]);

const _: () = {
    assert!(align_of::<R29x4>() == align_of::<[u64; 4]>());
    assert!(size_of::<R29x4>() == 144);
};

const MASK: u64 = (1 << 29) - 1;

/// Little-endian 29-bit limbs of a 256-bit value (9 limbs, 261 bits).
// REVIEW: why is this [u64;9] and not [u32;9]?
const fn to_limbs(x: [u64; 4]) -> [u64; 9] {
    let mut out = [0u64; 9];
    let mut k = 0;
    while k < 9 {
        let bit = 29 * k;
        let w = bit / 64;
        let s = bit % 64;
        let mut v = x[w] >> s;
        if s + 29 > 64 && w + 1 < 4 {
            v |= x[w + 1] << (64 - s);
        }
        out[k] = v & MASK;
        k += 1;
    }
    out
}

const P29: [u64; 9] = to_limbs(U64_P);
const _: () = assert!(P29[0] == 1 + (1 << 28));

const fn splat_limbs(l: [u64; 9]) -> [u32x4; 9] {
    let mut v = [u32x4::from_array([0; 4]); 9];
    let mut j = 0;
    while j < 9 {
        v[j] = u32x4::from_array([l[j] as u32; 4]);
        j += 1;
    }
    v
}

/// 2p in normalised 29-bit limbs.
const fn p2_limbs() -> [u64; 9] {
    let mut r = [0u64; 9];
    let mut c = 0u64;
    let mut k = 0;
    while k < 9 {
        let v = 2 * P29[k] + c;
        r[k] = v & MASK;
        c = v >> 29;
        k += 1;
    }
    r
}

static P: [u32x4; 9] = splat_limbs(P29);
static TWO_P: [u32x4; 9] = splat_limbs(p2_limbs());

/// Full 64-bit products of lanes 0 and 1.
#[inline(always)]
fn mul_lanes01(a: u32x4, b: u32x4) -> u64x2 {
    simd_swizzle!(a, [0, 1]).cast::<u64>() * simd_swizzle!(b, [0, 1]).cast::<u64>()
}

/// Full 64-bit products of lanes 2 and 3.
#[inline(always)]
fn mul_lanes23(a: u32x4, b: u32x4) -> u64x2 {
    simd_swizzle!(a, [2, 3]).cast::<u64>() * simd_swizzle!(b, [2, 3]).cast::<u64>()
}

/// Low 32 bits of the four 64-bit lanes, `lanes01`'s first.
#[inline(always)]
fn narrow(lanes01: u64x2, lanes23: u64x2) -> u32x4 {
    simd_swizzle!(lanes01.cast::<u32>(), lanes23.cast::<u32>(), [0, 1, 2, 3])
}

/// Four-lane Montgomery product `a * b * 2^-261` (product scanning). The
/// output has normalised 29-bit limbs and is `< 2p` when `a < 2^261` and
/// `b < p`.
#[inline(always)]
fn montgomery_mul(a: &[u32x4; 9], b: &[u32x4; 9]) -> [u32x4; 9] {
    // `P` is a constant: read through `read_volatile` (see "Opaque operands"
    // in the module docs).
    //
    // SAFETY: `P` is a valid, aligned static that is only read.
    let p = unsafe { core::ptr::read_volatile(&P) };
    let mask = u32x4::splat(MASK as u32);
    let mmul = u32x4::splat((1u32 << 28) - 1);
    let mut m = [u32x4::splat(0); 9];
    let mut out = [u32x4::splat(0); 9];
    // One column of `a b + m p` plus what the column below carries: lanes 0
    // and 1, then lanes 2 and 3. Each `zip` pairs limbs from either end, so
    // that every pair lands in the column.
    let mut acc = [u64x2::splat(0); 2];
    // Column `k` takes limbs 0 to `k` of either operand. `m[k]` is not
    // chosen yet: the second `zip` stops before `p[0]`.
    // FIPS approach
    //
    seq!(k in 0..9 {
        for (&x, &y) in a[..=k].iter().zip(b[..=k].iter().rev()) {
            acc[0] += mul_lanes01(x, y);
            acc[1] += mul_lanes23(x, y);
        }
        for (&x, &y) in m[..k].iter().zip(p[..=k].iter().rev()) {
            acc[0] += mul_lanes01(x, y);
            acc[1] += mul_lanes23(x, y);
        }
        // m = -t * p^-1 mod 2^29 with -p^-1 = -(1 + 2^28) = 2^28 - 1 mod
        // 2^29 (`p[0]` is its own inverse), i.e. m = t * (2^28 - 1), on the
        // narrowed low halves: it clears the column's low 29 bits.
        m[k] = (narrow(acc[0], acc[1]) * mmul) & mask;
        acc[0] += mul_lanes01(m[k], p[0]);
        acc[1] += mul_lanes23(m[k], p[0]);
        acc = [acc[0] >> 29, acc[1] >> 29];
    });
    // Column `9 + j` takes limbs `j + 1` to 8 of either operand; its low 29
    // bits are limb `j` of the result.
    seq!(J in 0..8 {
        // A variable, not `seq!`'s literal: clippy reads `0 + 1` as a no-op.
        let j = J;
        for (&x, &y) in a[j + 1..].iter().zip(b[j + 1..].iter().rev()) {
            acc[0] += mul_lanes01(x, y);
            acc[1] += mul_lanes23(x, y);
        }
        for (&x, &y) in m[j + 1..].iter().zip(p[j + 1..].iter().rev()) {
            acc[0] += mul_lanes01(x, y);
            acc[1] += mul_lanes23(x, y);
        }
        out[j] = narrow(acc[0], acc[1]) & mask;
        acc = [acc[0] >> 29, acc[1] >> 29];
    });
    // What column 16 carries out is limb 8.
    out[8] = narrow(acc[0], acc[1]);
    out
}

/// NTT butterfly on four lanes: `(even, odd) <- (even + f, even + 2p - f)`
/// with `f = odd * omega * 2^-261`, all four lanes with the same `omega`.
///
/// `omega` is a canonical value times `2^5` in 29-bit limbs (see [`limbs`]),
/// so `f` is ark's Montgomery product of `odd` and `omega / 2^5`. No modular
/// reduction: each output exceeds `even` by less than `2p`, so values stay
/// below `2^261` for up to 84 layers from canonical inputs.
#[inline(always)]
pub fn butterfly(even: &mut R29x4, odd: &mut R29x4, omega: &[u32; 9]) {
    let e = even.0;
    let o = odd.0;
    // The twiddle is a splat: read through `read_volatile` (see "Opaque
    // operands" in the module docs).
    let w: [u32x4; 9] = core::array::from_fn(|k| u32x4::splat(omega[k]));
    // SAFETY: `w` is a live local, valid and aligned for reads.
    let w = unsafe { core::ptr::read_volatile(&w) };
    let f = montgomery_mul(&o, &w);
    let mask = u32x4::splat(MASK as u32);
    let mut s = [u32x4::splat(0); 9];
    let mut d = [u32x4::splat(0); 9];
    let mut carry = u32x4::splat(0);
    let mut borrow = u32x4::splat(0);
    seq!(k in 0..8 {
        s[k] = e[k] + f[k] + carry;
        carry = s[k] >> 29;
        s[k] &= mask;
        d[k] = e[k] + TWO_P[k] - f[k] + borrow;
        // `d` limbs may be negative: an arithmetic shift carries the borrow.
        borrow = (d[k].cast::<i32>() >> 29).cast::<u32>();
        d[k] &= mask;
    });
    // The top limb keeps what it is carried: values stay below `2^261`.
    s[8] = e[8] + f[8] + carry;
    d[8] = e[8] + TWO_P[8] - f[8] + borrow;
    *even = R29x4(s);
    *odd = R29x4(d);
}

/// One 256-bit value in 29-bit limbs, for the `omega` of [`butterfly`].
pub const fn limbs(x: [u64; 4]) -> [u32; 9] {
    let l = to_limbs(x);
    let mut out = [0u32; 9];
    let mut k = 0;
    while k < 9 {
        out[k] = l[k] as u32;
        k += 1;
    }
    out
}

/// Each of the four values of `a` times `b`: the Montgomery product
/// `a b 2^-261`, reduced to `[0, p)`. All values in normalised 29-bit limbs
/// (see [`limbs`]), with `a < 2^261` and `b < p`.
pub fn mul_reduced(a: [[u32; 9]; 4], b: &[u32; 9]) -> [[u32; 9]; 4] {
    // `a` is built from scalars and `b` is a splat: both are read through
    // `read_volatile` (see "Opaque operands" in the module docs).
    let a: [u32x4; 9] = core::array::from_fn(|k| u32x4::from_array(a.map(|l| l[k])));
    let b: [u32x4; 9] = core::array::from_fn(|k| u32x4::splat(b[k]));
    // SAFETY: `a` and `b` are live locals, valid and aligned for reads.
    let (a, b) = unsafe { (core::ptr::read_volatile(&a), core::ptr::read_volatile(&b)) };
    let c = reduce(montgomery_mul(&a, &b));
    core::array::from_fn(|lane| core::array::from_fn(|k| c[k][lane]))
}

/// Four 256-bit values (lane `l` from `values[l]`) in 29-bit limbs.
#[inline(always)]
pub fn to_r29x4(values: [[u64; 4]; 4]) -> R29x4 {
    let l = values.map(to_limbs);
    R29x4(core::array::from_fn(|k| {
        u32x4::from_array([
            l[0][k] as u32,
            l[1][k] as u32,
            l[2][k] as u32,
            l[3][k] as u32,
        ])
    }))
}

/// The four lanes of `x` reduced to canonical `[0, p)` values, as four
/// 64-bit limbs each. `x` has normalised limbs and is `< 2^261`, as
/// [`butterfly`] leaves it.
///
/// All four lanes at once and in 32-bit lanes throughout: no 64-bit products
/// and no division.
#[inline(always)]
pub fn canonical(x: &R29x4) -> [[u64; 4]; 4] {
    let c = reduce(x.0);

    // 64-bit limbs, lanes 0 and 1 then lanes 2 and 3: limb `w` takes the
    // 29-bit limbs that overlap its bits. `c < p < 2^254`, so nothing is
    // lost above bit 256.
    let pack = |lanes: [u64x2; 9]| {
        let mut out = [u64x2::splat(0); 4];
        for (k, limb) in lanes.into_iter().enumerate() {
            let (w, s) = (29 * k / 64, (29 * k % 64) as u64);
            out[w] |= limb << s;
            if s + 29 > 64 && w + 1 < 4 {
                out[w + 1] |= limb >> (64 - s);
            }
        }
        out
    };
    let lo = pack(core::array::from_fn(|k| {
        simd_swizzle!(c[k], [0, 1]).cast::<u64>()
    }));
    let hi = pack(core::array::from_fn(|k| {
        simd_swizzle!(c[k], [2, 3]).cast::<u64>()
    }));

    // Limb-sliced to element order: `[first, second]` lane of each limb.
    let elements = |l: [u64x2; 4]| {
        let first = [
            simd_swizzle!(l[0], l[1], [0, 2]),
            simd_swizzle!(l[2], l[3], [0, 2]),
        ];
        let second = [
            simd_swizzle!(l[0], l[1], [1, 3]),
            simd_swizzle!(l[2], l[3], [1, 3]),
        ];
        [first, second].map(|[a, b]| {
            let ([a0, a1], [b0, b1]) = (a.to_array(), b.to_array());
            [a0, a1, b0, b1]
        })
    };
    let ([e0, e1], [e2, e3]) = (elements(lo), elements(hi));
    [e0, e1, e2, e3]
}

/// The four lanes of `x` reduced to `[0, p)`, in normalised 29-bit limbs.
/// `x` has normalised limbs and is `< 2^261`.
#[inline(always)]
fn reduce(x: [u32x4; 9]) -> [u32x4; 9] {
    let mask = u32x4::splat(MASK as u32);

    // r = x - q p, in [0, 2p) (see `quotient_estimate`), in one signed carry
    // sweep. Limb `k` of `q p` is `q * P29[k] < 2^37`; it is formed from the
    // 15-bit halves of `P29[k]` so that every product fits 32 bits: with
    // `a = q (P29[k] >> 15)` and `b = q (P29[k] mod 2^15)`, `q * P29[k] =
    // (a mod 2^14) 2^15 + b + (a >> 14) 2^29`. The last term belongs to limb
    // `k + 1`.
    let q = quotient_estimate(x[8]);
    let mut r = [u32x4::splat(0); 9];
    let mut borrow = i32x4::splat(0);
    let mut above = u32x4::splat(0);
    seq!(k in 0..8 {
        let a = q * u32x4::splat((P29[k] >> 15) as u32);
        let b = q * u32x4::splat((P29[k] & 0x7fff) as u32);
        let qp = ((a & u32x4::splat(0x3fff)) << 15) + b + above;
        let v = x[k].cast::<i32>() - qp.cast::<i32>() + borrow;
        r[k] = v.cast::<u32>() & mask;
        borrow = v >> 29;
        above = a >> 14;
    });
    // Limb 8 is kept mod 2^29: `r < 2^261`, so the bits above cancel, and
    // `q * P29[8]` may wrap in 32 bits.
    let qp = q * u32x4::splat(P29[8] as u32) + above;
    r[8] = (x[8].cast::<i32>() - qp.cast::<i32>() + borrow).cast::<u32>() & mask;

    // t = r - p; where that borrows out of the top limb (r < p), keep r.
    let mut t = [u32x4::splat(0); 9];
    let mut borrow = i32x4::splat(0);
    seq!(k in 0..9 {
        let v = r[k].cast::<i32>() - i32x4::splat(P29[k] as i32) + borrow;
        t[k] = v.cast::<u32>() & mask;
        borrow = v >> 29;
    });
    let keep_r = borrow.cast::<u32>();
    core::array::from_fn(|k| t[k] ^ ((r[k] ^ t[k]) & keep_r))
}

/// `floor(top / 2^13) * Q_MUL / 2^24`: a `q` with `q p <= V` and `V - q p <
/// 2p` for every value `V < 2^261` whose top limb is `top`. `Q_MUL <=
/// 2^37 / (P29[8] + 1)` gives the first bound (`p < (P29[8] + 1) 2^232`);
/// the second holds with a margin of more than `p` (checked for every top
/// limb by `quotient_estimate_bounds`). `top >> 13 < 2^16` and `Q_MUL <
/// 2^16`, so the product fits 32 bits.
#[inline(always)]
fn quotient_estimate(top: u32x4) -> u32x4 {
    ((top >> 13) * u32x4::splat(Q_MUL)) >> 24
}

const Q_MUL: u32 = ((1 << 37) / (P29[8] + 1)) as u32;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use {
        super::*,
        ark_bn254::Fr,
        ark_ff::{AdditiveGroup, BigInt, Field},
        primitive_types::U512,
        proptest::prelude::*,
    };

    fn integer(limbs: [u32; 9]) -> U512 {
        limbs
            .iter()
            .rev()
            .fold(U512::zero(), |acc, &x| (acc << 29) + U512::from(x))
    }

    fn modulus() -> U512 {
        let [a, b, c, d] = U64_P;
        U512([a, b, c, d, 0, 0, 0, 0])
    }

    fn raw_limbs(x: U512) -> [u32; 9] {
        core::array::from_fn(|k| (x >> (29 * k)).low_u32() & MASK as u32)
    }

    fn packed(lanes: [[u32; 9]; 4]) -> R29x4 {
        R29x4(core::array::from_fn(|k| {
            u32x4::from_array(lanes.map(|l| l[k]))
        }))
    }

    fn values(x: &R29x4) -> [U512; 4] {
        let limbs = x.0;
        core::array::from_fn(|lane| {
            let l = core::array::from_fn(|k| limbs[k][lane]);
            assert!(
                l.iter().all(|&v| u64::from(v) <= MASK),
                "unnormalised limbs: {l:?}"
            );
            integer(l)
        })
    }

    fn reduce(limbs: [u32; 9]) -> [u64; 4] {
        let reduced = integer(limbs) % modulus();
        reduced.0[..4].try_into().unwrap()
    }

    fn fr() -> impl Strategy<Value = Fr> {
        prop_oneof![
            Just(Fr::ZERO),
            Just(Fr::ONE),
            Just(-Fr::ONE),
            proptest::array::uniform4(any::<u64>()).prop_map(|x| Fr::new(BigInt(x))),
        ]
    }

    fn limbs_case() -> impl Strategy<Value = [u32; 9]> {
        proptest::array::uniform9(0u32..1 << 29)
    }

    fn check_butterflies(even: [[u32; 9]; 4], odd: [[u32; 9]; 4], omegas: &[Fr]) {
        let (mut e, mut o) = (packed(even), packed(odd));
        let mut bound = values(&e);
        let [mut want_e, mut want_o] =
            [even, odd].map(|lanes| lanes.map(|l| Fr::new_unchecked(BigInt(reduce(l)))));
        let two_p = modulus() * 2;
        let radix = U512::one() << 261;
        for &omega in omegas {
            let before = values(&e);
            butterfly(&mut e, &mut o, &limbs((omega * Fr::from(32u64)).0 .0));
            let (raw_e, raw_o) = (values(&e), values(&o));
            for lane in 0..4 {
                let f = omega * want_o[lane];
                (want_e[lane], want_o[lane]) = (want_e[lane] + f, want_e[lane] - f);
                bound[lane] += two_p;
                assert!(bound[lane] < radix);
                assert!(raw_e[lane] >= before[lane] && raw_e[lane] < before[lane] + two_p);
                assert_eq!(raw_e[lane] + raw_o[lane], before[lane] * 2 + two_p);
                assert!(raw_e[lane] <= bound[lane] && raw_o[lane] <= bound[lane]);
            }
            assert_eq!(canonical(&e).map(|v| Fr::new_unchecked(BigInt(v))), want_e);
            assert_eq!(canonical(&o).map(|v| Fr::new_unchecked(BigInt(v))), want_o);
        }
    }

    #[test]
    fn butterfly_matches_ark() {
        let p = modulus();
        // Each layer adds at most 2p to the even input. Leave room for 28
        // layers, including when starting with unreduced representatives.
        let limit = (U512::one() << 261) - p * 56;
        for layers in [1, 28] {
            let max_input = (U512::one() << 261) - p * (2 * layers) - 1;
            let boundaries = [
                U512::zero(),
                U512::one(),
                p - 1,
                p,
                p + 1,
                p * 2 - 1,
                p * 2,
                U512::from(MASK),
                U512::from(MASK + 1),
                max_input,
            ];
            for i in 0..boundaries.len() {
                let even = core::array::from_fn(|lane| {
                    raw_limbs(boundaries[(i + lane) % boundaries.len()])
                });
                let odd = core::array::from_fn(|lane| {
                    raw_limbs(boundaries[(i + 3 - lane) % boundaries.len()])
                });
                for omega in [Fr::ZERO, Fr::ONE, -Fr::ONE] {
                    check_butterflies(even, odd, &vec![omega; layers]);
                }
            }
        }
        let input = || limbs_case().prop_map(move |l| raw_limbs(integer(l) % limit));
        proptest!(|(
            even in proptest::array::uniform4(input()),
            odd in proptest::array::uniform4(input()),
            omegas in proptest::collection::vec(fr(), 1..=28),
        )| {
            check_butterflies(even, odd, &omegas);
        });
    }

    /// `x` in limbs is `x 2^256` (ark's Montgomery form), `y 2^5` in limbs is
    /// `y 2^261`, so their Montgomery product is `x y 2^256`: `x * y` in limbs.
    #[test]
    fn mul_reduced_matches_ark() {
        proptest!(|(x in proptest::array::uniform4(fr()), y in fr())| {
            let got = mul_reduced(x.map(|x| limbs(x.0 .0)), &limbs((y * Fr::from(32u64)).0 .0));
            prop_assert_eq!(got, x.map(|x| limbs((x * y).0 .0)));
        });
    }

    /// Exhaust every bucket seen by the estimate, at its lower and upper
    /// endpoints. These inequalities give q p <= x and x - q p < 2p.
    #[test]
    fn quotient_estimate_bounds() {
        for h in 0..1u32 << 16 {
            let (low, high) = (h << 13, (h << 13) + (1 << 13) - 1);
            let q = u64::from(quotient_estimate(u32x4::splat(low))[0]);
            assert_eq!(u64::from(quotient_estimate(u32x4::splat(high))[0]), q);
            assert!(q * (P29[8] + 1) <= u64::from(low), "top {low}");
            assert!(u64::from(high) < (q + 2) * P29[8], "top {high}");
        }
    }

    #[test]
    fn canonical_matches_reference() {
        let check = |lanes: [[u32; 9]; 4]| {
            assert_eq!(canonical(&packed(lanes)), lanes.map(reduce));
        };
        let limit = U512::one() << 261;
        let p = modulus();
        let mut cases = vec![[0; 9], [MASK as u32; 9]];
        for k in 0..=(limit / p).low_u64() {
            let multiple = p * k;
            if !multiple.is_zero() {
                cases.push(raw_limbs(multiple - 1));
            }
            cases.push(raw_limbs(multiple));
            if multiple + 1 < limit {
                cases.push(raw_limbs(multiple + 1));
            }
        }
        // Carry and borrow boundaries between limbs, in addition to kp +/- 1.
        for bit in (29..261).step_by(29) {
            let power = U512::one() << bit;
            cases.extend([power - 1, power, power + 1].map(raw_limbs));
        }
        for chunk in cases.chunks(4) {
            check(core::array::from_fn(|lane| chunk[lane % chunk.len()]));
        }
        proptest!(|(lanes in proptest::array::uniform4(limbs_case()))| {
            check(lanes);
        });
    }
}
