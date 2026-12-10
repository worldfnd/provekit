//! BN254 scalar-field constants shared by the multiplier and its assembly
//! generator.
#![no_std]

pub const U64_P: [u64; 4] = U64_P_MULTIPLES[1];

pub const U64_2P: [u64; 4] = U64_P_MULTIPLES[2];

/// Lookup table: `U64_P_MULTIPLES[k]` = `k * P` for k in 0..=5.
/// Index 0 is all-zeros; use as `x - U64_P_MULTIPLES[k]` to subtract k copies
/// of P.
pub const U64_P_MULTIPLES: [[u64; 4]; 6] = [
    [
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
    ], // 0P
    [
        0x43e1f593f0000001,
        0x2833e84879b97091,
        0xb85045b68181585d,
        0x30644e72e131a029,
    ], // 1P
    [
        0x87c3eb27e0000002,
        0x5067d090f372e122,
        0x70a08b6d0302b0ba,
        0x60c89ce5c2634053,
    ], // 2P
    [
        0xcba5e0bbd0000003,
        0x789bb8d96d2c51b3,
        0x28f0d12384840917,
        0x912ceb58a394e07d,
    ], // 3P
    [
        0x0f87d64fc0000004,
        0xa0cfa121e6e5c245,
        0xe14116da06056174,
        0xc19139cb84c680a6,
    ], // 4P
    [
        0x5369cbe3b0000005,
        0xc903896a609f32d6,
        0x99915c908786b9d1,
        0xf1f5883e65f820d0,
    ], // 5P
];

// R mod P
pub const U64_R: [u64; 4] = [
    0xac96341c4ffffffb,
    0x36fc76959f60cd29,
    0x666ea36f7879462e,
    0x0e0a77c19a07df2f,
];

// R^2 mod P
pub const U64_R2: [u64; 4] = [
    0x1bb8e645ae216da7,
    0x53fe3ab1e35c59e3,
    0x8c49833d53bb8085,
    0x0216d0b17f4e44a5,
];

// R^-1 mod P
pub const U64_R_INV: [u64; 4] = [
    0xdc5ba0056db1194e,
    0x090ef5a9e111ec87,
    0xc8260de4aeb85d5d,
    0x15ebf95182c5551c,
];

pub const U64_I1: [u64; 4] = [
    0x2d3e8053e396ee4d,
    0xca478dbeab3c92cd,
    0xb2d8f06f77f52a93,
    0x24d6ba07f7aa8f04,
];
pub const U64_I2: [u64; 4] = [
    0x18ee753c76f9dc6f,
    0x54ad7e14a329e70f,
    0x2b16366f4f7684df,
    0x133100d71fdf3579,
];

pub const U64_I3: [u64; 4] = [
    0x9bacb016127cbe4e,
    0x0b2051fa31944124,
    0xb064eea46091c76c,
    0x2b062aaa49f80c7d,
];
pub const U64_MU0: u64 = 0xc2e1f593efffffff;

// Limb positions in `REDUCTION_TABLE`.
pub const I3_LIMB: usize = 0;
pub const I2_LIMB: usize = 4;
pub const I1_LIMB: usize = 8;
pub const P_LIMB: usize = 12;
pub const TWO_P_LIMB: usize = 16;
pub const MU0_LIMB: usize = 20;

/// Limb array addressed by the scalar Montgomery and NTT butterfly kernels.
pub type ReductionTable = [u64; 21];

/// Four limbs each for I3, I2, I1, the modulus and 2p, followed by the
/// Montgomery factor.
pub static REDUCTION_TABLE: ReductionTable = {
    let mut table = [0; 21];
    let mut i = 0;
    while i < 4 {
        table[I3_LIMB + i] = U64_I3[i];
        table[I2_LIMB + i] = U64_I2[i];
        table[I1_LIMB + i] = U64_I1[i];
        table[P_LIMB + i] = U64_P[i];
        table[TWO_P_LIMB + i] = U64_2P[i];
        i += 1;
    }
    table[MU0_LIMB] = U64_MU0;
    table
};

// BOUNDS
/// Upper bound of 2**256-2p
pub const OUTPUT_MAX: [u64; 4] = [
    0x783c14d81ffffffe,
    0xaf982f6f0c8d1edd,
    0x8f5f7492fcfd4f45,
    0x9f37631a3d9cbfac,
];
