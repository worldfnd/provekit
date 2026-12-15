use {
    crate::{MavrosProofField, MavrosVerifierKey},
    anyhow::Result,
    ark_std::rand::distributions::{Distribution, Standard},
    provekit_common::{Ext, ProvekitProof},
    provekit_verifier::WhirR1CSVerifier,
    tracing::instrument,
};

/// Verify `proof` against the circuit of `key`.
#[instrument(skip_all)]
pub fn verify<P: MavrosProofField>(
    key: &MavrosVerifierKey<P>,
    proof: &ProvekitProof<P>,
) -> Result<()>
where
    Standard: Distribution<Ext<P>>,
{
    P::register();
    key.whir_for_witness.verify_with_session(
        &proof.whir_r1cs_proof,
        &proof.public_inputs,
        &key.r1cs,
        Some(&key.mavros_digest),
    )
}
