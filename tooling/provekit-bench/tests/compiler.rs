use {
    anyhow::Result,
    ark_ff::{Field, Zero},
    nargo::{
        insert_all_files_for_workspace_into_file_manager,
        ops::{check_program, collect_errors, compile_program, report_errors},
        parse_all,
        workspace::Workspace,
    },
    nargo_toml::{resolve_workspace_from_toml, PackageSelection},
    noir_artifact_cli::fs::artifact::save_program_to_file,
    noirc_driver::{CompilationResult, CompileOptions},
    provekit_common::{
        utils::sumcheck::calculate_external_row_of_r1cs_matrices, witness::WitnessBuilder,
        FieldElement, Format, NoirProofScheme, Prover, Verifier,
    },
    provekit_prover::Prove,
    provekit_r1cs_compiler::NoirProofSchemeBuilder,
    provekit_verifier::Verify,
    rayon::prelude::*,
    serde::Deserialize,
    std::{
        path::{Path, PathBuf},
        sync::Arc,
    },
    test_case::test_case,
};

#[derive(Debug, Deserialize)]
struct NargoToml {
    package: NargoTomlPackage,
}

#[derive(Debug, Deserialize)]
struct NargoTomlPackage {
    name: String,
}

/// Ensures each workspace is compiled at most once across parallel test
/// threads. Multiple test cases may share the same Noir workspace.
fn compile_workspace_once(workspace_path: &Path) {
    use std::{
        collections::HashMap,
        sync::{Mutex, OnceLock},
    };

    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<bool>>>>> = OnceLock::new();
    let locks = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));

    let canonical = workspace_path
        .canonicalize()
        .expect("Canonicalizing workspace path");

    let path_lock = {
        let mut map = locks.lock().unwrap();
        map.entry(canonical).or_default().clone()
    };

    let mut compiled = path_lock.lock().unwrap();
    if !*compiled {
        compile_workspace(workspace_path).expect("Compiling workspace");
        *compiled = true;
    }
}

/// Compiles the Noir workspace at `test_case_path` once and loads its proof
/// scheme.
fn load_proof_scheme(test_case_path: &Path) -> NoirProofScheme {
    compile_workspace_once(test_case_path);

    let nargo_toml_path = test_case_path.join("Nargo.toml");

    let nargo_toml = std::fs::read_to_string(&nargo_toml_path).expect("Reading Nargo.toml");
    let nargo_toml: NargoToml = toml::from_str(&nargo_toml).expect("Deserializing Nargo.toml");

    let package_name = nargo_toml.package.name;

    let circuit_path = test_case_path.join(format!("target/{package_name}.json"));
    NoirProofScheme::from_file(&circuit_path).expect("Reading proof scheme")
}

fn test_compiler(test_case_path: impl AsRef<Path>) {
    let test_case_path = test_case_path.as_ref();

    let schema = load_proof_scheme(test_case_path);
    let witness_file_path = test_case_path.join("Prover.toml");
    let prover = Prover::from_noir_proof_scheme(schema.clone());
    let mut verifier = Verifier::from_noir_proof_scheme(schema.clone());

    let proof = prover
        .prove_with_toml(&witness_file_path)
        .expect("While proving Noir program statement");

    verifier.verify(&proof).expect("Verifying proof");
}

pub fn compile_workspace(workspace_path: impl AsRef<Path>) -> Result<Workspace> {
    let workspace_path = workspace_path.as_ref();
    let workspace_path = if workspace_path.ends_with("Nargo.toml") {
        workspace_path.to_owned()
    } else {
        workspace_path.join("Nargo.toml")
    };

    // `resolve_workspace_from_toml` calls .normalize() under the hood which messes
    // up path resolution
    let workspace_path = workspace_path.canonicalize()?;

    let workspace =
        resolve_workspace_from_toml(&workspace_path, PackageSelection::DefaultOrAll, None)?;
    let compile_options = CompileOptions::default();

    let mut file_manager = workspace.new_file_manager();
    insert_all_files_for_workspace_into_file_manager(&workspace, &mut file_manager);
    let file_manager = Arc::new(file_manager);
    let parsed_files = Arc::new(parse_all(&file_manager));
    let target_dir = workspace.target_directory_path();
    let binary_packages: Vec<_> = workspace.into_iter().filter(|p| p.is_binary()).collect();

    // Large programs overflow the default 2 MB thread stack while compiling.
    let pool = rayon::ThreadPoolBuilder::new()
        .stack_size(4 * 1024 * 1024)
        .build()?;
    let results: Vec<CompilationResult<()>> = pool.install(|| {
        binary_packages
            .par_iter()
            .map(|package| {
                let (program, warnings) = compile_program(
                    &file_manager,
                    &parsed_files,
                    &workspace,
                    package,
                    &compile_options,
                    None,
                )?;
                check_program(&program)?;
                save_program_to_file(&program.into(), &package.name, &target_dir)
                    .expect("saving program artifact");
                Ok(((), warnings))
            })
            .collect()
    });

    report_errors(
        collect_errors(results),
        &file_manager,
        &parsed_files,
        compile_options.deny_warnings,
        compile_options.silence_warnings,
    )?;

    Ok(workspace)
}

#[test_case("../../noir-examples/noir-r1cs-test-programs/acir_assert_zero")]
#[test_case("../../noir-examples/noir-r1cs-test-programs/simplest-read-only-memory")]
#[test_case("../../noir-examples/noir-r1cs-test-programs/read-only-memory")]
#[test_case("../../noir-examples/noir-r1cs-test-programs/range-check-u8")]
#[test_case("../../noir-examples/noir-r1cs-test-programs/range-check-u16")]
#[test_case("../../noir-examples/noir-r1cs-test-programs/range-check-mixed-bases")]
#[test_case("../../noir-examples/noir-r1cs-test-programs/read-write-memory")]
#[test_case("../../noir-examples/noir-r1cs-test-programs/conditional-write")]
#[test_case("../../noir-examples/noir-r1cs-test-programs/struct-array-memory")]
#[test_case("../../noir-examples/noir-r1cs-test-programs/bin-opcode")]
#[test_case("../../noir-examples/noir-r1cs-test-programs/small-sha")]
#[test_case("../../noir-examples/noir-r1cs-test-programs/bounded-vec")]
#[test_case("../../noir-examples/noir-r1cs-test-programs/brillig-unconstrained")]
#[test_case("../../noir-examples/noir-passport-monolithic/complete_age_check"; "complete_age_check")]
fn case(path: &str) {
    test_compiler(path);
}

/// The `w_M(α)` openings of each witness commitment must depend on the
/// `Random` mask witnesses through a full-rank matrix, so that they are
/// uniform and reveal nothing about the witness.
#[test_case("../../noir-examples/noir-r1cs-test-programs/acir_assert_zero", 3; "single commitment")]
#[test_case("../../noir-examples/noir-r1cs-test-programs/simplest-read-only-memory", 6; "dual commitment")]
fn opening_masks_have_full_rank(test_case_path: &str, num_openings: usize) {
    let prover = Prover::from_noir_proof_scheme(load_proof_scheme(Path::new(test_case_path)));

    let split = &prover.split_witness_builders;
    let masks: Vec<usize> = [&split.w1_layers, &split.w2_layers]
        .into_iter()
        .flat_map(|layered| &layered.layers)
        .flat_map(|layer| &layer.witness_builders)
        .filter_map(|builder| match builder {
            WitnessBuilder::Random(idx, _) => Some(*idx),
            _ => None,
        })
        .collect();
    assert_eq!(masks.len(), num_openings);

    // Fixed α with no coordinate in {0, 1}.
    let alpha: Vec<FieldElement> = (0..prover.whir_for_witness.m_0)
        .map(|i| FieldElement::from(7 * i as u64 + 3))
        .collect();
    let rows = calculate_external_row_of_r1cs_matrices(&alpha, &prover.r1cs);

    // Row (commitment, M): change of that commitment's `w_M(α)` per unit
    // change of each mask.
    let masks = &masks;
    let commitments: &[bool] = if prover.whir_for_witness.num_challenges > 0 {
        &[true, false]
    } else {
        &[true]
    };
    let matrix: Vec<Vec<FieldElement>> = commitments
        .iter()
        .flat_map(|&in_w1| {
            rows.iter().map(move |row| {
                masks
                    .iter()
                    .map(|&j| {
                        if (j < split.w1_size) == in_w1 {
                            row[j]
                        } else {
                            FieldElement::zero()
                        }
                    })
                    .collect()
            })
        })
        .collect();
    assert_eq!(rank(matrix), num_openings);
}

fn rank(mut matrix: Vec<Vec<FieldElement>>) -> usize {
    let num_cols = matrix[0].len();
    let mut rank = 0;
    for col in 0..num_cols {
        let Some(pivot) = (rank..matrix.len()).find(|&r| !matrix[r][col].is_zero()) else {
            continue;
        };
        matrix.swap(rank, pivot);
        let pivot_row = matrix[rank].clone();
        let pivot_inv = pivot_row[col].inverse().expect("pivot is non-zero");
        for (r, row) in matrix.iter_mut().enumerate() {
            if r != rank {
                let factor = row[col] * pivot_inv;
                for (entry, pivot_entry) in row.iter_mut().zip(&pivot_row) {
                    *entry -= factor * pivot_entry;
                }
            }
        }
        rank += 1;
    }
    rank
}

/// Verify that `prove_with_inputs` produces a valid proof for both explicit
/// `Format::Json` and `Format::Toml` variants.
#[test]
fn test_prove_with_inputs_json_and_toml() {
    let test_case_path = Path::new("../../noir-examples/basic-4");

    compile_workspace_once(test_case_path);

    let nargo_toml_path = test_case_path.join("Nargo.toml");
    let nargo_toml = std::fs::read_to_string(&nargo_toml_path).expect("Reading Nargo.toml");
    let nargo_toml: NargoToml = toml::from_str(&nargo_toml).expect("Deserializing Nargo.toml");
    let package_name = nargo_toml.package.name;

    let circuit_path = test_case_path.join(format!("target/{package_name}.json"));
    let schema = NoirProofScheme::from_file(&circuit_path).expect("Reading proof scheme");

    let json_inputs = r#"{"a": "5", "b": "3"}"#;
    let json_proof = Prover::from_noir_proof_scheme(schema.clone())
        .prove_with_inputs(json_inputs, Format::Json)
        .expect("Proving from JSON inputs");
    Verifier::from_noir_proof_scheme(schema.clone())
        .verify(&json_proof)
        .expect("Verifying JSON-sourced proof");

    let toml_inputs = "a = \"5\"\nb = \"3\"\n";
    let toml_proof = Prover::from_noir_proof_scheme(schema.clone())
        .prove_with_inputs(toml_inputs, Format::Toml)
        .expect("Proving from TOML inputs");
    Verifier::from_noir_proof_scheme(schema)
        .verify(&toml_proof)
        .expect("Verifying TOML-sourced proof");
}

/// Verify that `NoirProof::encode` / `decode` roundtrips losslessly.
#[test]
fn test_noir_proof_encode_decode_roundtrip() {
    let test_case_path = Path::new("../../noir-examples/basic-4");

    compile_workspace_once(test_case_path);

    let nargo_toml_path = test_case_path.join("Nargo.toml");
    let nargo_toml = std::fs::read_to_string(&nargo_toml_path).expect("Reading Nargo.toml");
    let nargo_toml: NargoToml = toml::from_str(&nargo_toml).expect("Deserializing Nargo.toml");
    let package_name = nargo_toml.package.name;

    let circuit_path = test_case_path.join(format!("target/{package_name}.json"));
    let schema = NoirProofScheme::from_file(&circuit_path).expect("Reading proof scheme");

    let proof = Prover::from_noir_proof_scheme(schema.clone())
        .prove_with_inputs(r#"{"a": "5", "b": "3"}"#, Format::Json)
        .expect("Proving");

    let encoded = proof.encode().expect("encode");
    let decoded = provekit_common::NoirProof::decode(&encoded).expect("decode");
    assert_eq!(proof, decoded, "decoded proof must equal original");

    Verifier::from_noir_proof_scheme(schema)
        .verify(&decoded)
        .expect("decoded proof must verify");

    let reencoded = decoded.encode().expect("re-encode");
    assert_eq!(
        encoded, reencoded,
        "encoded form must be stable under roundtrip"
    );
}

/// Verify that the verifier rejects a proof whose public inputs have been
/// tampered with.
#[test]
fn test_public_input_binding_exploit() {
    use provekit_common::{witness::PublicInputs, FieldElement};

    let test_case_path = Path::new("../../noir-examples/basic-4");

    compile_workspace_once(test_case_path);

    let nargo_toml_path = test_case_path.join("Nargo.toml");
    let nargo_toml = std::fs::read_to_string(&nargo_toml_path).expect("Reading Nargo.toml");
    let nargo_toml: NargoToml = toml::from_str(&nargo_toml).expect("Deserializing Nargo.toml");
    let package_name = nargo_toml.package.name;

    let circuit_path = test_case_path.join(format!("target/{package_name}.json"));
    let witness_file_path = test_case_path.join("Prover.toml");

    let schema = NoirProofScheme::from_file(&circuit_path).expect("Reading proof scheme");
    assert_eq!(schema.r1cs.num_public_inputs, 1);
    let prover = Prover::from_noir_proof_scheme(schema.clone());
    let mut verifier = Verifier::from_noir_proof_scheme(schema.clone());

    // Prove honestly (a=5, b=3 -> result = (5+3)*(5-3) = 16)
    let mut proof = prover
        .prove_with_toml(&witness_file_path)
        .expect("While proving Noir program statement");

    // Sanity: honest proof should verify
    {
        let mut honest_verifier = Verifier::from_noir_proof_scheme(schema.clone());
        honest_verifier
            .verify(&proof)
            .expect("Honest proof should verify");
    }

    for values in [vec![], vec![
        FieldElement::from(16u64),
        FieldElement::from(42u64),
    ]] {
        let mut wrong_count = proof.clone();
        wrong_count.public_inputs = PublicInputs::from_vec(values);
        let error = Verifier::from_noir_proof_scheme(schema.clone())
            .verify(&wrong_count)
            .expect_err("Wrong public-input count should fail");
        assert!(error.to_string().contains("Public input count mismatch"));
    }

    let mut legacy_schema = schema.clone();
    legacy_schema.r1cs.num_public_inputs = 0;
    legacy_schema.whir_for_witness.r1cs_hash = legacy_schema.r1cs.hash();
    let error = Verifier::from_noir_proof_scheme(legacy_schema)
        .verify(&proof)
        .expect_err("Legacy public-input declaration should fail");
    assert!(error.to_string().contains("public-input declaration"));

    let mut mismatched_schema = schema.clone();
    mismatched_schema.r1cs.num_public_inputs = 2;
    let error = Verifier::from_noir_proof_scheme(mismatched_schema)
        .verify(&proof)
        .expect_err("Unauthenticated public-input count should fail");
    assert!(error.to_string().contains("R1CS hash mismatch"));

    // Tamper: the committed polynomial encodes result=16 at position 1, but we
    // claim result=42. The verifier should reject this.
    let forged_inputs = PublicInputs::from_vec(vec![FieldElement::from(42u64)]);

    proof.public_inputs = forged_inputs.clone();
    verifier
        .verify(&proof)
        .expect_err("Relabelled public inputs should fail");

    let inputs = std::fs::read_to_string(&witness_file_path).expect("Reading Prover.toml");
    let mut dishonest_prover = Prover::from_noir_proof_scheme(schema.clone());
    let input_map = Format::Toml
        .parse(&inputs, dishonest_prover.witness_generator.abi())
        .expect("Parsing inputs");
    let witness = dishonest_prover
        .generate_witness(input_map)
        .expect("Solving the witness");
    let forged_proof = dishonest_prover
        .prove_dishonestly(witness, Some(forged_inputs))
        .expect("Proving with forged public inputs");
    let error = Verifier::from_noir_proof_scheme(schema)
        .verify(&forged_proof)
        .expect_err("Forged public inputs should fail");
    assert!(
        error
            .to_string()
            .contains("Public input binding check failed"),
        "rejected for another reason: {error:#}"
    );
}

/// A public input that no constraint references must still get its own
/// witness, so the proof carries the ABI's public inputs and verifies.
#[test]
fn test_unused_public_input_verifies() {
    use provekit_common::witness::PublicInputs;

    let test_case_path =
        Path::new("../../noir-examples/noir-r1cs-test-programs/unused-public-input");
    let schema = load_proof_scheme(test_case_path);
    assert_eq!(schema.r1cs.num_public_inputs, 2);

    // nonce = 7, x = 3 -> (nonce, return) = (7, 10)
    let proof = Prover::from_noir_proof_scheme(schema.clone())
        .prove_with_toml(test_case_path.join("Prover.toml"))
        .expect("Proving");
    assert_eq!(
        proof.public_inputs,
        PublicInputs::from_vec(vec![FieldElement::from(7u64), FieldElement::from(10u64)])
    );
    Verifier::from_noir_proof_scheme(schema)
        .verify(&proof)
        .expect("Verifying proof");
}

/// Noir bounds an index into an array of multi-field elements with the memory
/// opcode alone, so an out-of-range address must not yield an accepted proof.
#[test]
fn test_out_of_bounds_memory_address_is_rejected() {
    use acir::circuit::Opcode;

    let test_case_path =
        Path::new("../../noir-examples/noir-r1cs-test-programs/struct-array-memory");

    compile_workspace_once(test_case_path);

    let circuit_path = test_case_path.join("target/main.json");
    let schema = NoirProofScheme::from_file(&circuit_path).expect("Reading proof scheme");

    // Widen every memory block by one element so the solver accepts index 4
    // and returns a witness that satisfies everything except the memory checks
    // of the unmodified circuit.
    let mut widened = Prover::from_noir_proof_scheme(schema.clone());
    let mut blocks = 0;
    for opcode in &mut widened.program.functions[0].opcodes {
        if let Opcode::MemoryInit { init, .. } = opcode {
            assert_eq!(init.len(), 8, "four elements of two fields each");
            init.extend_from_within(..2);
            blocks += 1;
        }
    }
    assert_eq!(blocks, 2, "one read-only and one read-write block");

    let elements: String = (1..=4)
        .map(|i| format!("[[pairs]]\na = {i}\nb = {i}\n\n[[scratch]]\na = {i}\nb = {i}\n\n"))
        .collect();

    let prove_both_ways = |rom_read: u32, ram_write: u32, ram_read: u32| {
        let inputs = format!(
            "rom_read = {rom_read}\nram_write = {ram_write}\nram_read = {ram_read}\n\n{elements}"
        );
        let input_map = Format::Toml
            .parse(&inputs, widened.witness_generator.abi())
            .expect("Parsing inputs");
        let forged = widened
            .clone()
            .generate_witness(input_map)
            .expect("an explicit bounds check is back: forge the witness another way");
        let honest_proof =
            Prover::from_noir_proof_scheme(schema.clone()).prove_with_witness(forged.clone());
        let dishonest_proof = Prover::from_noir_proof_scheme(schema.clone())
            .prove_dishonestly(forged, None)
            .expect("Proving the forged witness");
        let verdict = Verifier::from_noir_proof_scheme(schema.clone()).verify(&dishonest_proof);
        (honest_proof, verdict)
    };

    let (honest_proof, verdict) = prove_both_ways(2, 1, 1);
    honest_proof.expect("In-range addresses should prove");
    verdict.expect("In-range addresses should verify");

    for (rom_read, ram_write, ram_read) in [(4, 1, 1), (2, 4, 1), (2, 1, 4)] {
        let case = format!("rom_read={rom_read} ram_write={ram_write} ram_read={ram_read}");
        let (honest_proof, verdict) = prove_both_ways(rom_read, ram_write, ram_read);

        let Err(error) = honest_proof else {
            panic!("honest prover proved {case}");
        };
        assert!(
            format!("{error:#}").contains("out of bounds"),
            "{case} refused for another reason: {error:#}"
        );

        let Err(error) = verdict else {
            panic!("verifier accepted {case}");
        };
        assert!(
            error
                .to_string()
                .contains("last sumcheck value does not match"),
            "{case} rejected for another reason: {error:#}"
        );
    }
}
