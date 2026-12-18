mod binops;
mod digits;
mod memory;
mod noir_proof_scheme;
mod noir_to_r1cs;
mod poseidon2;
mod range_check;
mod sha256_compression;
mod spread;
mod uints;
mod whir_r1cs;
mod witness_generator;

// A scheme for an arbitrary R1CS is zero-knowledge only if the R1CS carries
// the opening masks that `noir_to_r1cs` adds, so this builder is opt-in.
#[cfg(feature = "unmasked-r1cs")]
pub use whir_r1cs::WhirR1CSSchemeBuilder;
pub use {
    noir_proof_scheme::NoirProofSchemeBuilder,
    noir_to_r1cs::{noir_to_r1cs, noir_to_r1cs_with_breakdown, R1CSBreakdown},
};
