use {
    provekit_backend_bn254::{Bn254Field, FieldElement},
    provekit_backend_goldilocks::{GoldilocksEfField, GoldilocksField},
    provekit_common::{
        FieldHash, HashConfig, WhirR1CSScheme, WitnessCommitmentMode, MIN_WHIR_NUM_VARIABLES, R1CS,
    },
};

#[test]
fn commitment_dimensions_follow_witness_layers() {
    for (witnesses, constraints, w1_size, challenges, m, m_0) in [
        (64, 8, 64, 0, MIN_WHIR_NUM_VARIABLES, 3),
        (64, 8, 0, 0, MIN_WHIR_NUM_VARIABLES, 3),
        (12_288, 2_048, 8_192, 0, 13, 11),
        (600_000, 8, 300_000, 2, 19, 3),
    ] {
        let mut r1cs = R1CS::<FieldElement>::new();
        r1cs.grow_matrices(constraints, witnesses);
        let scheme = WhirR1CSScheme::<Bn254Field>::new_for_r1cs(
            &r1cs,
            w1_size,
            challenges,
            (0..challenges).collect(),
            false,
            HashConfig::Sha256,
            WitnessCommitmentMode::default(),
        )
        .unwrap();
        assert_eq!((scheme.m, scheme.m_0, scheme.w1_size), (m, m_0, w1_size));
    }
}

/// Derivation refuses parameters under which a protocol step misses the
/// requested bits within the grinding budget, so a derived config meets its
/// target.
fn assert_configs_secure<P: FieldHash>(size: usize) {
    let witness = WhirR1CSScheme::<P>::new_witness_config_for_size(
        size,
        whir::hash::SHA2,
        WitnessCommitmentMode::default(),
    )
    .expect("valid witness security parameters");
    let blinding = WhirR1CSScheme::<P>::new_blinding_config_for_size(size, whir::hash::SHA2)
        .expect("valid blinding security parameters");
    assert_eq!(witness.params().bits, 128);
    assert_eq!(blinding.params().bits, 128);
}

#[test]
fn commitment_configs_meet_security_target() {
    for size in [MIN_WHIR_NUM_VARIABLES, 20] {
        assert_configs_secure::<Bn254Field>(size);
        assert_configs_secure::<GoldilocksField>(size);
    }
}

/// Every witness size gets a commitment config in both modes, with and
/// without a second witness stage.
#[test]
fn witness_configs_derive_at_every_size() {
    fn check<P: FieldHash>() {
        for mode in [
            WitnessCommitmentMode::Standard,
            WitnessCommitmentMode::ZeroKnowledge,
        ] {
            for m in MIN_WHIR_NUM_VARIABLES..=25 {
                for challenges in [0, 1] {
                    let scheme = WhirR1CSScheme::<P>::new_from_dimensions(
                        (1 << m) + 1,
                        8,
                        8,
                        1 << m,
                        challenges,
                        (0..challenges).collect(),
                        false,
                        HashConfig::Sha256,
                        mode,
                    )
                    .unwrap_or_else(|e| {
                        panic!("{mode:?}, 2^{m} witnesses, {challenges} challenges: {e}")
                    });
                    assert_eq!(scheme.m, m);
                }
            }
        }
    }
    check::<Bn254Field>();
    check::<GoldilocksField>();
    check::<GoldilocksEfField>();
}
