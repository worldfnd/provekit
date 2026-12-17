#![feature(portable_simd)]
//#![no_std] This crate can technically be no_std. However this requires
// replacing StdFloat.mul_add with intrinsics.

#[cfg(target_arch = "aarch64")]
mod aarch64;

// These can be made to work on x86,
// but for now it uses an ARM NEON intrinsic.
#[cfg(target_arch = "aarch64")]
pub mod rtz;

pub mod r29;
// RNE needs a fused multiply-add, which wasm only has with relaxed-simd.
#[cfg(any(not(target_arch = "wasm32"), target_feature = "relaxed-simd"))]
pub mod rne;
mod scalar;
pub mod utils;

mod test_utils;

#[cfg(target_arch = "aarch64")]
pub use crate::aarch64::{
    montgomery_butterfly, montgomery_butterfly_canonical, montgomery_interleaved_3,
    montgomery_interleaved_4, montgomery_mul, montgomery_square_interleaved_3,
    montgomery_square_interleaved_4, montgomery_square_log_interleaved_3,
    montgomery_square_log_interleaved_4,
};
pub use crate::scalar::{scalar_mul, scalar_sqr};

const fn pow_2(n: u32) -> f64 {
    assert!(n <= 1023);
    // Unfortunately we can't use f64::powi in const fn yet
    // This is a workaround that creates the bit pattern directly
    let exp = (n as u64 + 1023) << 52;
    f64::from_bits(exp)
}
