//! The CLI's commands run as separate processes, so each one reads the keys
//! from disk before anything has registered the field's engines.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

fn cli(dir: &Path, args: &[&str]) {
    let output = Command::new(env!("CARGO_BIN_EXE_provekit-cli"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("running provekit-cli");
    assert!(
        output.status.success(),
        "provekit-cli {args:?} failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn keys_are_read_by_fresh_processes() {
    let example = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../noir-examples/power");
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("key_files");
    std::fs::create_dir_all(&dir).unwrap();
    let program = example.to_str().unwrap();
    let inputs = example.join("Prover.toml");
    let target = dir.join("target");

    cli(&dir, &[
        "prepare",
        program,
        "--target-dir",
        target.to_str().unwrap(),
        "--pkp",
        "power.pkp",
        "--pkv",
        "power.pkv",
    ]);
    cli(&dir, &[
        "prove",
        "--prover",
        "power.pkp",
        "--input",
        inputs.to_str().unwrap(),
        "--out",
        "proof.np",
    ]);
    // A debug build of `verify` checks the transcript's interaction pattern,
    // which proof files do not carry, so the verifier key is read by
    // `show-inputs`.
    cli(&dir, &["show-inputs", "power.pkv", "proof.np"]);
}
