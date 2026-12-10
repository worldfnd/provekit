//! The assembly checked in under `bn254-multiplier/src/aarch64` is what the
//! generator produces. `build.rs` only writes a file that is missing, so
//! nothing else notices when the generator and a checked-in file drift apart.

use {
    bn254_multiplier_codegen::{butterfly, karatsuba, schoolbook, simd},
    hla::{
        builder::{generate, Interleaving},
        codegen::generate_rust_includable_asm,
    },
};

#[test]
fn checked_in_asm_matches_generator() {
    let files = [
        (
            "montgomery_mul.s",
            Interleaving::single(karatsuba::MUL),
            include_str!("../../bn254-multiplier/src/aarch64/montgomery_mul.s"),
        ),
        (
            "montgomery_interleaved_3.s",
            Interleaving::par(
                Interleaving::single(karatsuba::MUL),
                Interleaving::single(simd::setup_single_step),
            ),
            include_str!("../../bn254-multiplier/src/aarch64/montgomery_interleaved_3.s"),
        ),
        (
            "montgomery_square_interleaved_3.s",
            Interleaving::par(
                Interleaving::single(schoolbook::setup_square_single_step),
                Interleaving::single(simd::setup_square_single_step),
            ),
            include_str!("../../bn254-multiplier/src/aarch64/montgomery_square_interleaved_3.s"),
        ),
        (
            "montgomery_square_log_interleaved_3.s",
            Interleaving::par(
                Interleaving::single(schoolbook::setup_square_log_jump),
                Interleaving::single(simd::setup_square_single_step),
            ),
            include_str!(
                "../../bn254-multiplier/src/aarch64/montgomery_square_log_interleaved_3.s"
            ),
        ),
        (
            "montgomery_interleaved_4.s",
            Interleaving::par(
                Interleaving::seq(vec![
                    schoolbook::setup_single_step,
                    schoolbook::setup_single_step,
                ]),
                Interleaving::single(simd::setup_single_step),
            ),
            include_str!("../../bn254-multiplier/src/aarch64/montgomery_interleaved_4.s"),
        ),
        (
            "montgomery_square_interleaved_4.s",
            Interleaving::par(
                Interleaving::seq(vec![
                    schoolbook::setup_square_single_step,
                    schoolbook::setup_square_single_step,
                ]),
                Interleaving::single(simd::setup_square_single_step),
            ),
            include_str!("../../bn254-multiplier/src/aarch64/montgomery_square_interleaved_4.s"),
        ),
        (
            "montgomery_square_log_interleaved_4.s",
            Interleaving::par(
                Interleaving::seq(vec![
                    schoolbook::setup_square_log_jump,
                    schoolbook::setup_square_log_jump,
                ]),
                Interleaving::single(simd::setup_square_single_step),
            ),
            include_str!(
                "../../bn254-multiplier/src/aarch64/montgomery_square_log_interleaved_4.s"
            ),
        ),
        (
            "montgomery_butterfly.s",
            Interleaving::single(butterfly::BUTTERFLY),
            include_str!("../../bn254-multiplier/src/aarch64/montgomery_butterfly.s"),
        ),
        (
            "montgomery_butterfly_canonical.s",
            Interleaving::single(butterfly::BUTTERFLY_CANONICAL),
            include_str!("../../bn254-multiplier/src/aarch64/montgomery_butterfly_canonical.s"),
        ),
    ];
    for (name, algos, checked_in) in files {
        assert!(
            generate(algos, generate_rust_includable_asm) == checked_in,
            "{name} differs from the generator's output; regenerate it with \
             bn254-multiplier-codegen"
        );
    }
}
