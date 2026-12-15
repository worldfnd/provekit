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

    #[test]
    fn verify_security_level() {
        let config = WhirR1CSScheme::new_whir_zk_config_for_size(20);
        assert_eq!(config.params().bits, 128);
        assert_eq!(config.params().mode, Mode::ZeroKnowledge);
        assert_eq!(config.params().size, 1usize << 20);
    }

    #[test]
    fn verify_security_level_min_variables() {
        let config = WhirR1CSScheme::new_whir_zk_config_for_size(MIN_WHIR_NUM_VARIABLES);
        assert_eq!(config.params().bits, 128);
        assert_eq!(config.params().mode, Mode::ZeroKnowledge);
        assert_eq!(config.params().size, 1usize << MIN_WHIR_NUM_VARIABLES);
    }
}
