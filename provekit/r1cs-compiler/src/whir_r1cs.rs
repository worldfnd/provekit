use {
    provekit_common::{utils::next_power_of_two, WhirR1CSScheme, WhirZkConfig, R1CS},
    whir::{DecodingRegime, KneeWeight, Mode, Params, RateSchedule},
};

const MIN_WHIR_NUM_VARIABLES: usize = 14;
const MIN_SUMCHECK_NUM_VARIABLES: usize = 1;

pub trait WhirR1CSSchemeBuilder {
    fn new_for_r1cs(
        r1cs: &R1CS,
        w1_size: usize,
        num_challenges: usize,
        challenge_offsets: Vec<usize>,
        has_public_inputs: bool,
    ) -> Self;

    fn new_whir_zk_config_for_size(num_variables: usize) -> WhirZkConfig;
}

impl WhirR1CSSchemeBuilder for WhirR1CSScheme {
    fn new_for_r1cs(
        r1cs: &R1CS,
        w1_size: usize,
        num_challenges: usize,
        challenge_offsets: Vec<usize>,
        has_public_inputs: bool,
    ) -> Self {
        assert_eq!(
            num_challenges,
            challenge_offsets.len(),
            "num_challenges ({num_challenges}) must equal challenge_offsets.len() ({})",
            challenge_offsets.len()
        );
        let total_witnesses = r1cs.num_witnesses();
        assert!(
            w1_size <= total_witnesses,
            "w1_size exceeds total witnesses"
        );
        assert!(
            r1cs.num_public_inputs < w1_size,
            "constant and public inputs ({} + 1) exceed w1_size ({w1_size})",
            r1cs.num_public_inputs
        );
        let w2_size = total_witnesses - w1_size;

        let m1_raw = next_power_of_two(w1_size);
        let m2_raw = next_power_of_two(w2_size);
        let m0_raw = next_power_of_two(r1cs.num_constraints());

        let mut m_raw = m1_raw.max(m2_raw).max(MIN_WHIR_NUM_VARIABLES);
        let m_0 = m0_raw.max(MIN_SUMCHECK_NUM_VARIABLES);

        // Ensure w1's zero-padding has room for the blinding polynomial coefficients.
        if (1usize << m_raw) - w1_size < 4 * m_0 {
            m_raw += 1;
        }

        Self {
            m: m_raw,
            w1_size,
            m_0,
            a_num_terms: next_power_of_two(r1cs.a().iter().count()),
            num_challenges,
            challenge_offsets,
            whir_witness: Self::new_whir_zk_config_for_size(m_raw),
            has_public_inputs,
            r1cs_hash: r1cs.hash(),
        }
    }

    fn new_whir_zk_config_for_size(num_variables: usize) -> WhirZkConfig {
        provekit_common::register_ntt();
        let nv = num_variables.max(MIN_WHIR_NUM_VARIABLES);

        WhirZkConfig::derive(Params {
            mode:     Mode::ZeroKnowledge,
            regime:   DecodingRegime::Johnson,
            bits:     128,
            pow:      0,
            hash:     whir::hash::SHA2,
            size:     1usize << nv,
            rate:     2,
            folds:    [3, 3],
            schedule: RateSchedule::Adaptive(KneeWeight::from(0.5)),
        })
        .expect("valid WHIR parameters")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_derived_zk_config(
        config: &WhirZkConfig,
        expected_nv: usize,
        expected_rounds: usize,
        expected_final_codeword_len: usize,
        expected_final_samples: usize,
    ) {
        let expected_size = 1usize << expected_nv;
        assert_eq!(config.params().bits, 128);
        assert_eq!(config.params().pow, 0);
        assert_eq!(config.params().mode, Mode::ZeroKnowledge);
        assert_eq!(config.params().regime, DecodingRegime::Johnson);
        assert_eq!(config.params().hash, whir::hash::SHA2);
        assert_eq!(config.params().size, expected_size);
        assert_eq!(config.params().rate, 2);
        assert_eq!(config.params().folds, [3, 3]);

        // Verify the derived layout produced by `WhirZkConfig::derive`.
        assert_eq!(config.padded_vector_size(), expected_size);
        assert!(config.has_rounds());
        assert_eq!(config.num_rounds(), expected_rounds);

        let final_commit = config.final_commit();
        let expected_final_size = expected_size >> (3 * expected_rounds);
        assert_eq!(final_commit.num_vectors(), 1);
        assert_eq!(final_commit.interleaving_depth(), 1);
        assert_eq!(final_commit.regime(), DecodingRegime::Johnson);
        assert_eq!(final_commit.vector_size(), expected_final_size);
        assert_eq!(final_commit.codeword_length(), expected_final_codeword_len);
        assert_eq!(final_commit.in_domain_samples(), expected_final_samples);
        assert!(
            final_commit.rbr_queries() >= 129.0,
            "final commit query soundness {:.2} < 129 bits (128 + 1 ZK budget)",
            final_commit.rbr_queries()
        );
        assert!(
            final_commit.rbr_soundness_fold_prox_gaps() >= 128.0,
            "final commit proximity-gaps soundness {:.2} < 128 bits",
            final_commit.rbr_soundness_fold_prox_gaps()
        );

        // Verify per-round and joint-mask details derived inside `whir`.
        let rendered = config.to_string();
        assert!(rendered.contains("ZeroKnowledge mode, Johnson decoding, 128 bits"));
        for round in 0..expected_rounds {
            assert!(
                rendered.contains(&format!("Round {round}:")),
                "missing derived Round {round} in:\n{rendered}"
            );
        }
        assert!(
            !rendered.contains(&format!("Round {expected_rounds}:")),
            "unexpected extra round in:\n{rendered}"
        );
        let expected_pow_steps = 2 * expected_rounds + 1;
        assert_eq!(
            rendered.matches("pow ").count(),
            expected_pow_steps,
            "unexpected number of pow entries in:\n{rendered}"
        );
        assert_eq!(
            rendered.matches("pow 0.00").count(),
            expected_pow_steps,
            "ZK mode with pow=0 must not derive non-zero PoW in:\n{rendered}"
        );
        assert_eq!(
            rendered.matches("zk ℓ_zk=3").count(),
            expected_rounds,
            "every folding round must use ZK sumcheck masking in:\n{rendered}"
        );
        assert_eq!(
            rendered.matches("ood 1 pow 0.00").count(),
            expected_rounds,
            "every folding round must use 1 OOD sample with zero PoW in:\n{rendered}"
        );
        assert!(
            rendered.contains("Masks:\n  commit   size 2×"),
            "missing derived joint mask commitment in:\n{rendered}"
        );

        // Verify deserialization re-derives the exact same configuration.
        let encoded = postcard::to_stdvec(config).expect("serialize WhirZkConfig");
        let decoded: WhirZkConfig =
            postcard::from_bytes(&encoded).expect("deserialize WhirZkConfig");
        assert_eq!(&decoded, config);
    }

    #[test]
    fn verify_security_level() {
        let config = WhirR1CSScheme::new_whir_zk_config_for_size(20);
        assert_derived_zk_config(&config, 20, 5, 16_384, 30);
    }

    #[test]
    fn verify_security_level_min_variables() {
        let config = WhirR1CSScheme::new_whir_zk_config_for_size(MIN_WHIR_NUM_VARIABLES);
        assert_derived_zk_config(&config, MIN_WHIR_NUM_VARIABLES, 2, 4_096, 67);
        assert_eq!(
            WhirR1CSScheme::new_whir_zk_config_for_size(1),
            config,
            "sizes below MIN_WHIR_NUM_VARIABLES should clamp"
        );
    }
}
