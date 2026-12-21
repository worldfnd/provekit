use {
    crate::{
        utils::{next_power_of_two, serde_hex},
        FieldElement, R1CS,
    },
    anyhow::{ensure, Context as _},
    serde::{Deserialize, Deserializer, Serialize},
    whir::{
        algebra::embedding::Identity, transcript, DecodingRegime, KneeWeight, Mode, Params,
        ProtocolConfig, RateSchedule,
    },
};

pub type WhirConfig = ProtocolConfig<Identity<FieldElement>>;
pub type WhirZkConfig = ProtocolConfig<Identity<FieldElement>>;

/// Type alias for the whir domain separator used in provekit's outer protocol.
pub type WhirDomainSeparator = transcript::DomainSeparator<'static, ()>;

/// Type alias for the whir prover transcript state.
pub type WhirProverState = transcript::ProverState<crate::TranscriptSponge>;

/// Type alias for the whir proof.
pub type WhirProof = transcript::Proof;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WhirR1CSScheme {
    pub m:                 usize,
    pub w1_size:           usize,
    pub m_0:               usize,
    pub a_num_terms:       usize,
    pub num_challenges:    usize,
    pub challenge_offsets: Vec<usize>,
    pub has_public_inputs: bool,
    #[serde(deserialize_with = "deserialize_whir_witness")]
    pub whir_witness:      WhirZkConfig,
    pub r1cs_hash:         [u8; 32],
}

fn deserialize_whir_witness<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<WhirZkConfig, D::Error> {
    crate::register_ntt();
    WhirZkConfig::deserialize(deserializer)
}

impl WhirR1CSScheme {
    /// Create a domain separator for the provekit outer protocol.
    pub fn create_domain_separator(&self) -> WhirDomainSeparator {
        transcript::DomainSeparator::protocol(self)
    }

    /// Check that this scheme is the one `new_for_r1cs` derives for `r1cs`.
    /// Run on every artifact loaded through `file::read`, `file::deserialize`,
    /// or the WASM bindings. `r1cs_hash` is checked in `verify`, which takes
    /// the R1CS as a separate argument.
    pub fn validate(&self, r1cs: &R1CS) -> anyhow::Result<()> {
        let (a, b, c) = (&r1cs.a, &r1cs.b, &r1cs.c);
        ensure!(
            [b, c]
                .iter()
                .all(|m| (m.num_rows, m.num_cols) == (a.num_rows, a.num_cols)),
            "R1CS matrix dimensions do not match"
        );
        for m in [a, b, c] {
            m.validate(&r1cs.interner)?;
        }
        let w2_size = r1cs
            .num_witnesses()
            .checked_sub(self.w1_size)
            .context("w1_size exceeds R1CS witness count")?;
        ensure!(
            r1cs.num_public_inputs < self.w1_size
                && self.has_public_inputs == (r1cs.num_public_inputs > 0),
            "Invalid WHIR public input configuration"
        );
        ensure!(
            self.num_challenges == self.challenge_offsets.len()
                && self.challenge_offsets.iter().all(|&o| o < w2_size),
            "Invalid WHIR challenge offsets"
        );

        // Recompute what `new_for_r1cs` derives, including the WHIR parameters.
        let m_0 = next_power_of_two(r1cs.num_constraints()).max(1);
        let mut m = next_power_of_two(self.w1_size)
            .max(next_power_of_two(w2_size))
            .max(14);
        let padded_size = u32::try_from(m)
            .ok()
            .and_then(|shift| 1usize.checked_shl(shift))
            .context("R1CS witness count exceeds supported WHIR size")?;
        if padded_size - self.w1_size < 4 * m_0 {
            m += 1;
        }
        let expected_size = u32::try_from(m)
            .ok()
            .and_then(|shift| 1usize.checked_shl(shift))
            .context("R1CS witness count exceeds supported WHIR size")?;
        let params = self.whir_witness.params();
        let expected = Params {
            mode:     Mode::ZeroKnowledge,
            regime:   DecodingRegime::Johnson,
            bits:     128,
            pow:      0,
            hash:     whir::hash::SHA2,
            size:     expected_size,
            rate:     2,
            folds:    [3, 3],
            schedule: RateSchedule::Adaptive(KneeWeight::from(0.5)),
        };
        ensure!(
            (self.m, self.m_0, self.a_num_terms) == (m, m_0, next_power_of_two(a.num_entries()))
                && *params == expected,
            "WHIR scheme does not match R1CS"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WhirR1CSProof {
    #[serde(with = "serde_hex")]
    pub narg_string: Vec<u8>,
    #[serde(with = "serde_hex")]
    pub hints:       Vec<u8>,
}
