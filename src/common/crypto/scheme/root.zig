//! Commonware-style composable cryptography abstractions for needlefish.
//!
//! Provides comptime-checked, zero-overhead swappable traits (`signature`, `kem`,
//! `commitment`, `suite`) alongside wire-agile tagged registries so execution, consensus,
//! batching, snapshots, proofs, and networking can swap algorithms without rewriting
//! protocol state machines.

const std = @import("std");

pub const signature = @import("signature.zig");
pub const kem = @import("kem.zig");
pub const commitment = @import("commitment.zig");
pub const suite = @import("suite.zig");

pub const AlgorithmId = signature.AlgorithmId;
pub const DynamicVerifier = signature.DynamicVerifier;
pub const BatchVerifier = signature.BatchVerifier;
pub const HybridSignature = signature.Hybrid;

pub const KemId = kem.KemId;
pub const DynamicKem = kem.DynamicKem;

pub const CommitmentId = commitment.CommitmentId;
pub const Sha3MerkleCommitment = commitment.Sha3MerkleCommitment;

pub const CryptoSuite = suite.CryptoSuite;
pub const Cnsa2Suite = suite.Cnsa2Suite;
pub const HybridCnsa2Suite = suite.HybridCnsa2Suite;
pub const FastPqSuite = suite.FastPqSuite;
pub const TransitionSuite = suite.TransitionSuite;

test {
    std.testing.refAllDecls(@This());
}
