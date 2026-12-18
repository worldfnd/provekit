mod bin;
mod buf_ext;
mod counting_writer;
mod json;

use {
    self::{
        bin::{deserialize_from_bytes, read_bin, serialize_to_bytes, write_bin, Compression},
        buf_ext::BufExt,
        counting_writer::CountingWriter,
        json::{read_json, write_json},
    },
    crate::{
        witness::SplitWitnessBuilders, NoirElement, NoirProof, NoirProofScheme, Prover, Verifier,
        WhirR1CSScheme, R1CS,
    },
    acir::circuit::Program,
    anyhow::{ensure, Context as _, Result},
    serde::{Deserialize, Serialize},
    std::{ffi::OsStr, path::Path},
    tracing::instrument,
};

/// Trait for structures that can be serialized to and deserialized from files.
pub trait FileFormat: Serialize + for<'a> Deserialize<'a> {
    const FORMAT: [u8; 8];
    const EXTENSION: &'static str;
    const VERSION: (u16, u16);
    const COMPRESSION: Compression;
    /// Largest decompressed payload, in bytes, accepted when reading.
    const MAX_DECOMPRESSED_SIZE: u64 = 1 << 32;

    /// Semantic checks run on every value loaded by [`read`] or
    /// [`deserialize`].
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

fn validate_prover_artifact(
    program: &Program<NoirElement>,
    split_witness_builders: &SplitWitnessBuilders,
    whir_for_witness: &WhirR1CSScheme,
    r1cs: &R1CS,
) -> Result<()> {
    ensure!(
        program.functions.len() == 1,
        "Program must have one entry point"
    );
    ensure!(
        split_witness_builders.w1_size == whir_for_witness.w1_size,
        "SplitWitnessBuilders w1_size does not match WHIR scheme"
    );
    whir_for_witness.validate(r1cs)
}

impl FileFormat for NoirProofScheme {
    const FORMAT: [u8; 8] = *b"NrProScm";
    const EXTENSION: &'static str = "nps";
    const VERSION: (u16, u16) = (1, 2);
    const COMPRESSION: Compression = Compression::Zstd;

    fn validate(&self) -> Result<()> {
        validate_prover_artifact(
            &self.program,
            &self.split_witness_builders,
            &self.whir_for_witness,
            &self.r1cs,
        )
    }
}

impl FileFormat for Prover {
    const FORMAT: [u8; 8] = *b"PrvKitPr";
    const EXTENSION: &'static str = "pkp";
    const VERSION: (u16, u16) = (1, 2);
    const COMPRESSION: Compression = Compression::Xz;

    fn validate(&self) -> Result<()> {
        validate_prover_artifact(
            &self.program,
            &self.split_witness_builders,
            &self.whir_for_witness,
            &self.r1cs,
        )
    }
}

impl FileFormat for Verifier {
    const FORMAT: [u8; 8] = *b"PrvKitVr";
    const EXTENSION: &'static str = "pkv";
    const VERSION: (u16, u16) = (1, 3);
    const COMPRESSION: Compression = Compression::Zstd;

    fn validate(&self) -> Result<()> {
        self.whir_for_witness
            .as_ref()
            .context("Verifier is missing WHIR scheme")?
            .validate(&self.r1cs)
    }
}

impl FileFormat for NoirProof {
    const FORMAT: [u8; 8] = *b"NPSProof";
    const EXTENSION: &'static str = "np";
    const VERSION: (u16, u16) = (1, 1);
    const COMPRESSION: Compression = Compression::Zstd;
    const MAX_DECOMPRESSED_SIZE: u64 = 16 << 20;
}

/// Write a file with format determined from extension.
#[instrument(skip(value))]
pub fn write<T: FileFormat>(value: &T, path: &Path) -> Result<()> {
    match path.extension().and_then(OsStr::to_str) {
        Some("json") => write_json(value, path),
        Some(ext) if ext == T::EXTENSION => {
            write_bin(value, path, T::FORMAT, T::VERSION, T::COMPRESSION)
        }
        _ => Err(anyhow::anyhow!(
            "Unsupported file extension, please specify .{} or .json",
            T::EXTENSION
        )),
    }
}

/// Read a file with format determined from extension.
#[instrument()]
pub fn read<T: FileFormat>(path: &Path) -> Result<T> {
    let value: T = match path.extension().and_then(OsStr::to_str) {
        Some("json") => read_json(path)?,
        Some(ext) if ext == T::EXTENSION => {
            read_bin(path, T::FORMAT, T::VERSION, T::MAX_DECOMPRESSED_SIZE)?
        }
        _ => anyhow::bail!(
            "Unsupported file extension, please specify .{} or .json",
            T::EXTENSION
        ),
    };
    value.validate()?;
    Ok(value)
}

/// Serialize a value to bytes using the binary format.
pub fn serialize<T: FileFormat>(value: &T) -> Result<Vec<u8>> {
    serialize_to_bytes(value, T::FORMAT, T::VERSION, T::COMPRESSION)
}

/// Deserialize a value from bytes in the binary format.
pub fn deserialize<T: FileFormat>(data: &[u8]) -> Result<T> {
    let value: T = deserialize_from_bytes(data, T::FORMAT, T::VERSION, T::MAX_DECOMPRESSED_SIZE)?;
    value.validate()?;
    Ok(value)
}
