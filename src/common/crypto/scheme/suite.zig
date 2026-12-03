//! Commonware-style Composable Crypto Suites: swap an entire node's cryptography
//! (tx/block signing, P2P identity, KEM key exchange, DA commitment) by changing one type.

const std = @import("std");
const assert = std.debug.assert;
const signature = @import("signature.zig");
const kem = @import("kem.zig");
const commitment = @import("commitment.zig");

pub const SuiteConfig = struct {
    name: []const u8,
    TxSigner: type,
    BlockSigner: type,
    IdentitySigner: type,
    Kem: type,
    Commitment: type,
};

/// Validates all suite components at comptime and exposes a unified zero-overhead suite type.
pub fn CryptoSuite(comptime config: SuiteConfig) type {
    comptime {
        assert(config.name.len > 0);
        signature.validate(config.TxSigner);
        signature.validate(config.BlockSigner);
        signature.validate(config.IdentitySigner);
        kem.validate(config.Kem);
        commitment.validate(config.Commitment);
    }

    return struct {
        pub const name: []const u8 = config.name;
        pub const TxSigner = config.TxSigner;
        pub const BlockSigner = config.BlockSigner;
        pub const IdentitySigner = config.IdentitySigner;
        pub const Kem = config.Kem;
        pub const Commitment = config.Commitment;

        pub const is_fully_post_quantum: bool =
            TxSigner.is_post_quantum and
            BlockSigner.is_post_quantum and
            IdentitySigner.is_post_quantum and
            Kem.is_post_quantum and
            Commitment.is_post_quantum;
    };
}

/// Pure CNSA 2.0 NIST Category 5 suite (ML-DSA-87 + ML-KEM-1024 + SHA3-256 Merkle DA).
pub const Cnsa2Suite = CryptoSuite(.{
    .name = "cnsa-2.0",
    .TxSigner = signature.MlDsa87,
    .BlockSigner = signature.MlDsa87,
    .IdentitySigner = signature.MlDsa87,
    .Kem = kem.MlKem1024,
    .Commitment = commitment.Sha3MerkleCommitment,
});

/// Hybrid CNSA 2.0 defense-in-depth suite (Secp256k1+ML-DSA-87, X25519+ML-KEM-1024, SHA3 DA).
pub const HybridCnsa2Suite = CryptoSuite(.{
    .name = "hybrid-cnsa-2.0",
    .TxSigner = signature.HybridSecp256k1MlDsa87,
    .BlockSigner = signature.HybridSecp256k1MlDsa87,
    .IdentitySigner = signature.HybridSecp256k1MlDsa87,
    .Kem = kem.X25519MlKem1024,
    .Commitment = commitment.Sha3MerkleCommitment,
});

/// Low-bandwidth / low-latency PQ suite (ML-DSA-44 + ML-KEM-768 + SHA3-256 Merkle DA).
pub const FastPqSuite = CryptoSuite(.{
    .name = "fast-pq",
    .TxSigner = signature.MlDsa44,
    .BlockSigner = signature.MlDsa44,
    .IdentitySigner = signature.MlDsa44,
    .Kem = kem.MlKem768,
    .Commitment = commitment.Sha3MerkleCommitment,
});

/// Transition suite keeping classical secp256k1 tx/block signing with PQ transport & DA.
pub const TransitionSuite = CryptoSuite(.{
    .name = "transition",
    .TxSigner = signature.Secp256k1,
    .BlockSigner = signature.HybridSecp256k1MlDsa87,
    .IdentitySigner = signature.HybridSecp256k1MlDsa87,
    .Kem = kem.X25519MlKem1024,
    .Commitment = commitment.Sha3MerkleCommitment,
});

comptime {
    assert(Cnsa2Suite.is_fully_post_quantum);
    assert(HybridCnsa2Suite.is_fully_post_quantum);
    assert(FastPqSuite.is_fully_post_quantum);
    assert(!TransitionSuite.is_fully_post_quantum);
}

const testing = std.testing;

fn exercise_suite(comptime S: type) !void {
    const tx_seed: [S.TxSigner.seed_length]u8 = @splat(0x11);
    const tx_kp = S.TxSigner.keygen_deterministic(&tx_seed);
    const sig = try S.TxSigner.sign_namespaced(&tx_kp.secret_key, "tx", "transfer", null);
    try testing.expect(S.TxSigner.verify_namespaced(&tx_kp.public_key, "tx", "transfer", &sig));

    const kem_seed: [S.Kem.seed_length]u8 = @splat(0x22);
    const enc_seed: [S.Kem.encaps_seed_length]u8 = @splat(0x33);
    const kem_kp = S.Kem.keygen_deterministic(&kem_seed);
    const enc = try S.Kem.encaps_deterministic(&kem_kp.public_key, &enc_seed);
    const dec = try S.Kem.decaps(&kem_kp.secret_key, &enc.ciphertext);
    try testing.expectEqual(enc.shared_secret, dec);

    const comm = try S.Commitment.commit("batcher-channel-payload");
    try testing.expect(S.Commitment.verify_full(comm, "batcher-channel-payload"));
}

test "scheme/suite: swapping Cnsa2Suite, HybridCnsa2Suite, FastPqSuite, TransitionSuite" {
    try exercise_suite(Cnsa2Suite);
    try exercise_suite(HybridCnsa2Suite);
    try exercise_suite(FastPqSuite);
    try exercise_suite(TransitionSuite);
}
