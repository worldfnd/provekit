//! The field-generic Mavros path: keys, proofs and verification over any proof
//! field Mavros compiles for.

use {
    anyhow::{bail, Context, Result},
    ark_std::rand::distributions::{Distribution, Standard},
    provekit_backend_bn254::Bn254Field,
    provekit_backend_goldilocks::GoldilocksField,
    provekit_common::{
        file::{binary_format::MAGIC_BYTES, read, write, FileFormat},
        Base, Ext, HashConfig, ProvekitProof, WitnessCommitmentMode,
    },
    provekit_mavros::{MavrosProofField, MavrosProverKey, MavrosVerifierKey},
    std::{fs::File, io::Read, path::Path},
    tracing::info,
};

/// A field Mavros compiles for and ProveKit proves over.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Field {
    Bn254,
    Goldilocks,
}

impl argh::FromArgValue for Field {
    fn from_arg_value(value: &str) -> std::result::Result<Self, String> {
        match value {
            "bn254" => Ok(Field::Bn254),
            "goldilocks" => Ok(Field::Goldilocks),
            other => Err(format!(
                "Unknown field: {other}. Use \"bn254\" or \"goldilocks\"."
            )),
        }
    }
}

/// The format tag of the binary file at `path`, or `None` for a file without
/// the ProveKit header, such as a JSON artifact.
fn format_tag(path: &Path) -> Result<Option<[u8; 8]>> {
    let mut header = [0u8; 16];
    let mut file = File::open(path).with_context(|| format!("while opening {path:?}"))?;
    if file.read_exact(&mut header).is_err() || header[..8] != *MAGIC_BYTES {
        return Ok(None);
    }
    Ok(header[8..].try_into().ok())
}

/// The field of the generic Mavros prover key at `path`, or `None` when the
/// file is another kind of prover key.
pub fn prover_key_field(path: &Path) -> Result<Option<Field>> {
    Ok(format_tag(path)?.and_then(|tag| {
        if tag == <MavrosProverKey<Bn254Field> as FileFormat>::FORMAT {
            Some(Field::Bn254)
        } else if tag == <MavrosProverKey<GoldilocksField> as FileFormat>::FORMAT {
            Some(Field::Goldilocks)
        } else {
            None
        }
    }))
}

/// The field of the generic Mavros verifier key at `path`, or `None` when the
/// file is another kind of verifier key.
pub fn verifier_key_field(path: &Path) -> Result<Option<Field>> {
    Ok(format_tag(path)?.and_then(|tag| {
        if tag == <MavrosVerifierKey<Bn254Field> as FileFormat>::FORMAT {
            Some(Field::Bn254)
        } else if tag == <MavrosVerifierKey<GoldilocksField> as FileFormat>::FORMAT {
            Some(Field::Goldilocks)
        } else {
            None
        }
    }))
}

pub fn prepare(
    field: Field,
    artifact_path: &Path,
    hash_config: HashConfig,
    witness_mode: WitnessCommitmentMode,
    pkp_path: &Path,
    pkv_path: &Path,
) -> Result<()> {
    match field {
        Field::Bn254 => {
            prepare_over::<Bn254Field>(artifact_path, hash_config, witness_mode, pkp_path, pkv_path)
        }
        Field::Goldilocks => {
            if hash_config == HashConfig::Skyscraper || hash_config == HashConfig::Poseidon2 {
                bail!("{hash_config} hashes BN254 elements; pick sha256, keccak or blake3");
            }
            prepare_over::<GoldilocksField>(
                artifact_path,
                hash_config,
                witness_mode,
                pkp_path,
                pkv_path,
            )
        }
    }
}

fn prepare_over<P: MavrosProofField>(
    artifact_path: &Path,
    hash_config: HashConfig,
    witness_mode: WitnessCommitmentMode,
    pkp_path: &Path,
    pkv_path: &Path,
) -> Result<()> {
    let (prover_key, verifier_key) =
        provekit_mavros::compile::<P>(artifact_path, hash_config, witness_mode)
            .context("while compiling with Mavros")?;
    write(&prover_key, pkp_path).context("while writing prover key")?;
    write(&verifier_key, pkv_path).context("while writing verifier key")?;
    Ok(())
}

pub fn prove(field: Field, prover_path: &Path, input_path: &Path, proof_path: &Path) -> Result<()> {
    match field {
        Field::Bn254 => prove_over::<Bn254Field>(prover_path, input_path, proof_path),
        Field::Goldilocks => prove_over::<GoldilocksField>(prover_path, input_path, proof_path),
    }
}

fn prove_over<P: MavrosProofField>(
    prover_path: &Path,
    input_path: &Path,
    proof_path: &Path,
) -> Result<()>
where
    Standard: Distribution<Ext<P>> + Distribution<Base<P>>,
{
    let key: MavrosProverKey<P> = read(prover_path).context("while reading the prover key")?;
    info!(
        constraints = key.constraints_layout.size(),
        witnesses = key.witness_layout.size(),
        "Read Mavros prover key"
    );
    let (params, declared_return) = provekit_mavros::read_inputs::<P>(&key.abi_json, input_path)?;
    let proof = provekit_mavros::prove(key, &params, declared_return.as_deref())
        .context("While proving Mavros program statement")?;
    write(&proof, proof_path).context("while writing proof")
}

pub fn verify(field: Field, verifier_path: &Path, proof_path: &Path) -> Result<()> {
    match field {
        Field::Bn254 => verify_over::<Bn254Field>(verifier_path, proof_path),
        Field::Goldilocks => verify_over::<GoldilocksField>(verifier_path, proof_path),
    }
}

fn verify_over<P: MavrosProofField>(verifier_path: &Path, proof_path: &Path) -> Result<()>
where
    Standard: Distribution<Ext<P>>,
{
    let (key, proof) = rayon::join(
        || read::<MavrosVerifierKey<P>>(verifier_path).context("while reading the verifier key"),
        || read::<ProvekitProof<P>>(proof_path).context("while reading proof"),
    );
    provekit_mavros::verify(&key?, &proof?).context("While verifying Mavros proof")
}
