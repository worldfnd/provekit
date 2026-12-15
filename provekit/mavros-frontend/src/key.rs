use {
    crate::MavrosProofField,
    anyhow::{anyhow, Context, Result},
    ark_ff::Zero,
    mavros_artifacts::{
        Artifact, ArtifactError, ArtifactParts, ConstraintsLayout, ParamVisibility, WitnessLayout,
        WitnessManifest, R1CS as MavrosR1CS,
    },
    provekit_backend_bn254::MavrosColumnMap,
    provekit_common::{
        file::{Compression, FileFormat, MaybeHashAware},
        Base, HashConfig, InternedFieldElement, WhirR1CSScheme, WitnessCommitmentMode, R1CS,
    },
    serde::{Deserialize, Serialize},
    std::path::Path,
    tracing::{info, instrument},
};

/// What `prove` needs for one Mavros circuit over the proof field `P`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct MavrosProverKey<P: MavrosProofField> {
    /// The circuit's ABI as the Mavros artifact carries it: JSON written by the
    /// Noir fork's `noirc_abi`.
    pub abi_json:           String,
    pub whir_for_witness:   WhirR1CSScheme<P>,
    pub binary:             Vec<u64>,
    pub constraints_layout: ConstraintsLayout,
    pub witness_layout:     WitnessLayout,
    pub hash_config:        HashConfig,
    pub column_map:         MavrosColumnMap,
    /// How many of the public columns hold `main`'s return; they come last.
    pub public_return_len:  usize,
    pub mavros_digest:      [u8; 32],
}

/// What `verify` needs for one Mavros circuit over the proof field `P`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct MavrosVerifierKey<P: MavrosProofField> {
    pub abi_json:         String,
    pub hash_config:      HashConfig,
    pub r1cs:             R1CS<Base<P>>,
    pub whir_for_witness: WhirR1CSScheme<P>,
    pub mavros_digest:    [u8; 32],
}

/// The key magic for a field: the last byte is offset by the field's id, so a
/// key prepared for one field is refused by another field's reader.
const fn key_format(mut format: [u8; 8], field_id: u8) -> [u8; 8] {
    format[7] = format[7].wrapping_add(field_id);
    format
}

impl<P: MavrosProofField> FileFormat for MavrosProverKey<P> {
    const FORMAT: [u8; 8] = key_format(*b"PkMvrsP0", P::FIELD_ID);
    const EXTENSION: &'static str = "pkp";
    const VERSION: (u16, u16) = (1, 0);
    const COMPRESSION: Compression = Compression::Xz;
}

impl<P: MavrosProofField> MaybeHashAware for MavrosProverKey<P> {
    fn maybe_hash_config(&self) -> Option<HashConfig> {
        Some(self.hash_config)
    }
}

impl<P: MavrosProofField> FileFormat for MavrosVerifierKey<P> {
    const FORMAT: [u8; 8] = key_format(*b"PkMvrsV0", P::FIELD_ID);
    const EXTENSION: &'static str = "pkv";
    const VERSION: (u16, u16) = (1, 0);
    const COMPRESSION: Compression = Compression::Zstd;
}

impl<P: MavrosProofField> MaybeHashAware for MavrosVerifierKey<P> {
    fn maybe_hash_config(&self) -> Option<HashConfig> {
        Some(self.hash_config)
    }
}

/// Build the prover and verifier keys for the Mavros artifact at
/// `artifact_path`, which must have been compiled for `P`'s base field.
#[instrument(skip_all)]
pub fn compile<P: MavrosProofField>(
    artifact_path: &Path,
    hash_config: HashConfig,
    witness_mode: WitnessCommitmentMode,
) -> Result<(MavrosProverKey<P>, MavrosVerifierKey<P>)> {
    P::register();
    let bytes = std::fs::read(artifact_path)
        .with_context(|| format!("while reading the Mavros artifact {artifact_path:?}"))?;
    let artifact = Artifact::<P::Vm>::from_bytes(&bytes)
        .map_err(|err| {
            let hint = match err {
                ArtifactError::WrongField { .. } => {
                    "pass the `--field` the circuit was compiled with"
                }
                _ => "recompile the circuit with the Mavros revision this build uses",
            };
            anyhow!("{err}; {hint}")
        })
        .with_context(|| format!("while reading the Mavros artifact {artifact_path:?}"))?;
    let abi_json = String::from_utf8(artifact.abi().to_vec())
        .context("while decoding the ABI in the Mavros artifact")?;
    let mavros_digest = artifact.circuit_digest();
    let ArtifactParts {
        manifest,
        r1cs: mavros_r1cs,
        bytecode: binary,
        ..
    } = artifact.into_parts();
    let witness_layout = mavros_r1cs.witness_layout;
    let constraints_layout = mavros_r1cs.constraints_layout;

    let (public_columns, public_return_len) = public_columns(&manifest)?;
    let column_map = MavrosColumnMap::build(witness_layout.size(), public_columns)
        .context("while mapping Mavros columns onto ProveKit public inputs")?;
    let num_public_inputs = column_map.num_public_inputs();

    let mut r1cs = convert_r1cs::<P>(&mavros_r1cs, &column_map);
    r1cs.num_public_inputs = num_public_inputs;
    info!(
        constraints = r1cs.num_constraints(),
        witnesses = r1cs.num_witnesses(),
        nonzero_a = r1cs.a().iter().count(),
        nonzero_b = r1cs.b().iter().count(),
        nonzero_c = r1cs.c().iter().count(),
        algebraic = witness_layout.algebraic_size,
        multiplicities = witness_layout.multiplicities_size,
        challenges = witness_layout.challenges_size,
        logup_repetitions = witness_layout.logup_repetitions,
        public_inputs = num_public_inputs,
        "Mavros R1CS"
    );

    let challenges_size = witness_layout.challenges_size;
    let whir_for_witness = WhirR1CSScheme::<P>::new_for_r1cs(
        &r1cs,
        witness_layout.pre_commitment_size(),
        challenges_size,
        (0..challenges_size).collect(),
        num_public_inputs > 0,
        hash_config,
        witness_mode,
    )?;

    Ok((
        MavrosProverKey {
            abi_json: abi_json.clone(),
            whir_for_witness: whir_for_witness.clone(),
            binary,
            constraints_layout,
            witness_layout,
            hash_config,
            column_map,
            public_return_len,
            mavros_digest,
        },
        MavrosVerifierKey {
            abi_json,
            hash_config,
            r1cs,
            whir_for_witness,
            mavros_digest,
        },
    ))
}

/// The witness columns of the public parameters, then of the public return,
/// and how many of them the return takes.
fn public_columns(manifest: &WitnessManifest) -> Result<(Vec<usize>, usize)> {
    let mut columns = Vec::new();
    for param in &manifest.parameters {
        if param.visibility == ParamVisibility::Public && param.width > 0 {
            let start = param.column_start.with_context(|| {
                format!("public parameter `{}` has no witness columns", param.name)
            })?;
            columns.extend(start..start + param.width);
        }
    }
    let mut return_len = 0;
    if let Some(ret) = &manifest.returns {
        if ret.visibility == ParamVisibility::Public && ret.len > 0 {
            let start = ret
                .column_start
                .context("the public return has no witness columns")?;
            columns.extend(start..start + ret.len);
            return_len = ret.len;
        }
    }
    Ok((columns, return_len))
}

fn convert_r1cs<P: MavrosProofField>(
    mavros_r1cs: &MavrosR1CS<P::Vm>,
    column_map: &MavrosColumnMap,
) -> R1CS<Base<P>> {
    let num_constraints = mavros_r1cs.constraints.len();
    let total_entries: usize = mavros_r1cs
        .constraints
        .iter()
        .map(|c| c.a.len() + c.b.len() + c.c.len())
        .sum();

    let mut r1cs = R1CS::<Base<P>>::new();
    r1cs.add_witnesses(mavros_r1cs.witness_layout.size());
    r1cs.reserve_constraints(num_constraints, total_entries);

    let mut terms: Vec<(usize, Base<P>)> = Vec::with_capacity(64);
    let mut rows: [Vec<(u32, InternedFieldElement)>; 3] =
        std::array::from_fn(|_| Vec::with_capacity(64));

    for constraint in &mavros_r1cs.constraints {
        for (src, dst) in [&constraint.a, &constraint.b, &constraint.c]
            .into_iter()
            .zip(&mut rows)
        {
            terms.clear();
            terms.extend(src.iter().map(|(column, coeff)| {
                (
                    column_map.constraint_column(*column),
                    P::base_from_vm(*coeff),
                )
            }));
            canonicalize_row(&mut terms);
            dst.clear();
            dst.extend(
                terms
                    .iter()
                    .map(|(column, coeff)| (*column as u32, r1cs.intern(*coeff))),
            );
        }
        let [a, b, c] = &rows;
        r1cs.push_constraint(a.iter().copied(), b.iter().copied(), c.iter().copied());
    }

    r1cs
}

/// Sparse rows need sorted, unique columns.
fn canonicalize_row<F: Zero + Copy + std::ops::AddAssign>(terms: &mut Vec<(usize, F)>) {
    terms.sort_by_key(|&(column, _)| column);
    let mut write = 0;
    for read in 0..terms.len() {
        if write > 0 && terms[write - 1].0 == terms[read].0 {
            let coeff = terms[read].1;
            terms[write - 1].1 += coeff;
        } else {
            terms[write] = terms[read];
            write += 1;
        }
    }
    terms.truncate(write);
    terms.retain(|(_, coeff)| !coeff.is_zero());
}
