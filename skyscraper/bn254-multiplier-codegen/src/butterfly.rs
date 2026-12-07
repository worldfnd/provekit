//! The NTT butterfly kernels: [`BUTTERFLY`] for every layer but the last,
//! where values stay in `[0, 2p)`, and [`BUTTERFLY_CANONICAL`] for the last
//! layer, which returns canonical values.
//!
//! The product `omega * odd` is the row-tree widening product followed by the
//! same reduction as [`crate::karatsuba::MUL`].
//!
//! The modular addition and subtraction are
//! branch-free and part of the same kernel.

use {
    crate::{
        constants::{P_LIMB, TWO_P_LIMB},
        karatsuba, schoolbook,
    },
    bn254_multiplier_constants::ReductionTable,
    hla::{builder::Setup, *},
    std::{array, slice},
};

/// NTT butterfly `(even + omega*odd, even - omega*odd) mod p`. Inputs: `even`
/// and `odd` in [0, 2p), `omega` canonical. Outputs in [0, 2p).
pub const BUTTERFLY: Setup = |alloc, asm| {
    let table = alloc.fresh();
    let mut p = karatsuba::lazy_constant(&table, P_LIMB);
    let (inputs, sum, difference) = butterfly(alloc, asm, &table, &mut p);
    let out: Vec<_> = sum.into_iter().chain(difference).collect();
    (inputs, FreshVariable::new("out", &out))
};

/// NTT butterfly for the last layer. Inputs as [`BUTTERFLY`]: `even` and `odd`
/// in [0, 2p), `omega` canonical. Outputs canonical, in [0, p).
pub const BUTTERFLY_CANONICAL: Setup = |alloc, asm| {
    let table = alloc.fresh();
    let mut p = karatsuba::lazy_constant(&table, P_LIMB);
    let (inputs, sum, difference) = butterfly(alloc, asm, &table, &mut p);
    let p = p.into_(alloc, asm);
    let sum = sub_if_at_least(alloc, asm, &sum, &p);
    let difference = sub_if_at_least(alloc, asm, &difference, &p);
    let out: Vec<_> = sum.into_iter().chain(difference).collect();
    (inputs, FreshVariable::new("out", &out))
};

/// The butterfly with both outputs below 2p. `table` is its last input.
fn butterfly(
    alloc: &mut FreshAllocator,
    asm: &mut Assembler,
    table: &Reg<*const ReductionTable>,
    p: &mut Lazy<'_, [Reg<u64>; 4]>,
) -> (Vec<FreshVariable>, [Reg<u64>; 4], [Reg<u64>; 4]) {
    let even = alloc.fresh_array();
    let odd = alloc.fresh_array();
    let omega = alloc.fresh_array();
    let inputs = vec![
        FreshVariable::new("even", &even),
        FreshVariable::new("odd", &odd),
        FreshVariable::new("omega", &omega),
        FreshVariable::new("table", slice::from_ref(table)),
    ];

    let product = widening_row_tree(alloc, asm, &odd, &omega);
    let s = karatsuba::fold_balanced(alloc, asm, product, table);
    let t = karatsuba::finish(alloc, asm, s, p, table);
    let (q0, q1) = ldp(alloc, asm, &table.get(TWO_P_LIMB));
    let (q2, q3) = ldp(alloc, asm, &table.get(TWO_P_LIMB + 2));
    let two_p = [q0, q1, q2, q3];

    let t = sub_if_at_least(alloc, asm, &t, &two_p);
    let sum = add_u256(alloc, asm, &even, &t);
    let sum = sub_if_at_least(alloc, asm, &sum, &two_p);

    // `even - t`, then 2p added when it borrowed: 2p `and` the borrow as an
    // all-ones mask, which keeps the select port free.
    let raw: [Reg<u64>; 4] = array::from_fn(|_| alloc.fresh());
    let mask = alloc.fresh();
    let mut instructions = vec![subs_inst(&raw[0], &even[0], &t[0])];
    instructions.extend((1..4).map(|i| sbcs_inst(&raw[i], &even[i], &t[i])));
    instructions.push(csetm_inst(&mask, "lo"));
    asm.append_instruction(instructions);
    let addend: [Reg<u64>; 4] = array::from_fn(|i| and(alloc, asm, &two_p[i], &mask));
    let difference = add_u256(alloc, asm, &raw, &addend);

    (inputs, sum, difference)
}

/// Widening product as rows `a * b[j]` (each one carry chain), then
/// `(r0 + r1 << 64) + ((r2 + r3 << 64) << 128)`. Each sum is one carry chain;
/// the chains are short and the two pairs are independent.
fn widening_row_tree(
    alloc: &mut FreshAllocator,
    asm: &mut Assembler,
    a: &[Reg<u64>; 4],
    b: &[Reg<u64>; 4],
) -> [Reg<u64>; 8] {
    // Each pair is summed as soon as both rows exist, so at most one finished
    // pair and the rows of the next are live at once.
    let row = |alloc: &mut FreshAllocator, asm: &mut Assembler, j: usize| {
        let products = array::from_fn(|i| schoolbook::widening_mul(alloc, asm, &a[i], &b[j]));
        karatsuba::add_rows(alloc, asm, products)
    };
    let (r0, r1) = (row(alloc, asm, 0), row(alloc, asm, 1));
    let low = add_shifted_row(alloc, asm, r0, r1);
    let (r2, r3) = (row(alloc, asm, 2), row(alloc, asm, 3));
    let high = add_shifted_row(alloc, asm, r2, r3);
    // low + high << 128: limbs 0..2 of low pass through; the top two limbs of
    // high absorb the carry, against an explicit zero.
    let [l0, l1, l2, l3, l4, l5] = low;
    let [h0, h1, h2, h3, h4, h5] = high;
    let zero = mov(alloc, asm, 0);
    let out: [Reg<u64>; 6] = array::from_fn(|_| alloc.fresh());
    asm.append_instruction(vec![
        adds_inst(&out[0], &l2, &h0),
        adcs_inst(&out[1], &l3, &h1),
        adcs_inst(&out[2], &l4, &h2),
        adcs_inst(&out[3], &l5, &h3),
        adcs_inst(&out[4], &h4, &zero),
        adc_inst(&out[5], &h5, &zero),
    ]);
    let [o2, o3, o4, o5, o6, o7] = out;
    [l0, l1, o2, o3, o4, o5, o6, o7]
}

/// `r + s << 64` for five-limb rows of `a * b[j]` and `a * b[j + 1]`: six
/// limbs, below 2^384, so the top limb of `s` (at most 2^64 - 2) cannot wrap.
fn add_shifted_row(
    alloc: &mut FreshAllocator,
    asm: &mut Assembler,
    r: [Reg<u64>; 5],
    s: [Reg<u64>; 5],
) -> [Reg<u64>; 6] {
    let out: [Reg<u64>; 4] = array::from_fn(|_| alloc.fresh());
    let top = alloc.fresh();
    let [r0, r1, r2, r3, r4] = r;
    let [s0, s1, s2, s3, s4] = s;
    asm.append_instruction(vec![
        adds_inst(&out[0], &r1, &s0),
        adcs_inst(&out[1], &r2, &s1),
        adcs_inst(&out[2], &r3, &s2),
        adcs_inst(&out[3], &r4, &s3),
        cinc_inst(&top, &s4, "hs".to_owned()),
    ]);
    let [o1, o2, o3, o4] = out;
    [r0, o1, o2, o3, o4, top]
}

/// Always computes `x - c`, then selects on its borrow: `x - c` when it did not
/// borrow (`x >= c`), otherwise `x`. The four `csel`s read the borrow flag of
/// the subtraction directly.
fn sub_if_at_least(
    alloc: &mut FreshAllocator,
    asm: &mut Assembler,
    x: &[Reg<u64>; 4],
    c: &[Reg<u64>; 4],
) -> [Reg<u64>; 4] {
    let difference: [Reg<u64>; 4] = array::from_fn(|_| alloc.fresh());
    let out: [Reg<u64>; 4] = array::from_fn(|_| alloc.fresh());
    let mut instructions = vec![subs_inst(&difference[0], &x[0], &c[0])];
    instructions.extend((1..4).map(|i| sbcs_inst(&difference[i], &x[i], &c[i])));
    instructions.extend((0..4).map(|i| csel_inst(&out[i], &difference[i], &x[i], "hs")));
    asm.append_instruction(instructions);
    out
}

/// `a + b` for four-limb values whose sum fits in four limbs.
fn add_u256(
    alloc: &mut FreshAllocator,
    asm: &mut Assembler,
    a: &[Reg<u64>; 4],
    b: &[Reg<u64>; 4],
) -> [Reg<u64>; 4] {
    let out = array::from_fn(|_| alloc.fresh());
    asm.append_instruction(vec![
        adds_inst(&out[0], &a[0], &b[0]),
        adcs_inst(&out[1], &a[1], &b[1]),
        adcs_inst(&out[2], &a[2], &b[2]),
        adc_inst(&out[3], &a[3], &b[3]),
    ]);
    out
}
