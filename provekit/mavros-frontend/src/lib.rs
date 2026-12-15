//! The Mavros front end over any proof field: build prover and verifier keys
//! from a Mavros artifact, then prove and verify with the generic spine.
//!
//! The Mavros VM runs over the proof's base field, so [`MavrosProofField`] ties
//! a [`provekit_common::ProofField`] to the VM's own type for that field.

mod field;
mod input;
mod key;
mod prove;
mod verify;

pub use {
    field::MavrosProofField,
    input::read_inputs,
    key::{compile, MavrosProverKey, MavrosVerifierKey},
    prove::prove,
    verify::verify,
};
