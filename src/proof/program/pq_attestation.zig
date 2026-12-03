//! Post-quantum fault-proof output-root and preimage witness attestations.
//!
//! Replaces classical secp256k1/ECDSA proposer/TEE output attestations with Commonware-style
//! algorithm-swappable PQ attestations + hash-based SHA3-256 Merkle preimage commitments
//! (`Sha3MerkleCommitment`, zero pairings / zero KZG trusted setup).
//!
//! `ThresholdVerifier` verifies k-of-n distinct authorized PQ attesters across heterogeneous
//! algorithms in the same quorum (for example: ML-DSA-87 + HybridSecp256k1MlDsa87 + CNSA 2.0
//! LMS SHA-256/192), rejecting duplicates, unauthorized signers, classical downgrades,
//! cross-chain replays, and mismatched preimage commitments.

const std = @import("std");
const assert = std.debug.assert;

const scheme = @import("../../common/crypto/scheme/root.zig");
const signature = scheme.signature;
const commitment = scheme.commitment;
const AlgorithmId = signature.AlgorithmId;
const DynamicVerifier = signature.DynamicVerifier;
const Sha3MerkleCommitment = commitment.Sha3MerkleCommitment;
const pq = @import("../../common/crypto/pq/root.zig");
const shake = pq.shake;
const keccak = @import("../../common/crypto/keccak.zig");

pub const magic: [4]u8 = .{ 'N', 'F', 'P', 'A' };
pub const version: u8 = 1;
pub const attestation_namespace = "needlefish-pq-proof-attestation-v1";

pub const max_public_key_length: usize = signature.HybridSecp256k1MlDsa87.public_key_length;
pub const max_signature_length: usize = signature.HybridSecp256k1MlDsa87.signature_length;

/// Encoded length of `OutputClaim`:
/// l2_chain_id(8) | l2_block_number(8) | l1_head_hash(32) | l2_output_root(32) |
/// preimage_commitment(38).
pub const claim_encoded_length: usize = 8 + 8 + 32 + 32 +
    Sha3MerkleCommitment.Commitment.encoded_length;

/// Signed payload length: `OutputClaim` (118) || `alg_id` (1).
pub const signed_payload_length: usize = claim_encoded_length + 1;

/// Wire header before `public_key` and `signature`:
/// magic(4) | version(1) | claim(118) | alg_id(1) | pk_len(2 BE) | sig_len(2 BE).
pub const wire_header_length: usize = 4 + 1 + signed_payload_length + 2 + 2;

pub const max_encoded_length: usize = wire_header_length +
    max_public_key_length + max_signature_length;

comptime {
    assert(claim_encoded_length == 118);
    assert(signed_payload_length == 119);
    assert(wire_header_length == 128);
    assert(attestation_namespace.len <= signature.namespace_length_max);
    assert(max_encoded_length < 16 * 1024);
}

pub const Error = error{
    DataTooLarge,
    InvalidEncoding,
    UnsupportedAlgorithm,
    NonPostQuantumAlgorithm,
    ClaimMismatch,
    UnauthorizedSigner,
    DuplicateSigner,
    InvalidSignature,
    ThresholdNotMet,
    InvalidThreshold,
    TooManySigners,
    BufferTooSmall,
    SigningFailed,
    KeyExhausted,
};

/// Canonical fault-proof output claim binding L2 output root and hash-based preimage DA.
pub const OutputClaim = struct {
    l2_chain_id: u64,
    l2_block_number: u64,
    l1_head_hash: [32]u8,
    l2_output_root: [32]u8,
    preimage_commitment: Sha3MerkleCommitment.Commitment,

    pub fn from_preimage(
        l2_chain_id: u64,
        l2_block_number: u64,
        l1_head_hash: [32]u8,
        l2_output_root: [32]u8,
        preimage_witness: []const u8,
    ) Error!OutputClaim {
        const comm = Sha3MerkleCommitment.commit(preimage_witness) catch {
            return error.DataTooLarge;
        };
        assert(comm.data_length == preimage_witness.len);
        assert(comm.chunk_count >= 1);
        return .{
            .l2_chain_id = l2_chain_id,
            .l2_block_number = l2_block_number,
            .l1_head_hash = l1_head_hash,
            .l2_output_root = l2_output_root,
            .preimage_commitment = comm,
        };
    }

    pub fn encode(self: *const OutputClaim) [claim_encoded_length]u8 {
        var out: [claim_encoded_length]u8 = undefined;
        std.mem.writeInt(u64, out[0..8], self.l2_chain_id, .big);
        std.mem.writeInt(u64, out[8..16], self.l2_block_number, .big);
        out[16..48].* = self.l1_head_hash;
        out[48..80].* = self.l2_output_root;
        out[80..118].* = self.preimage_commitment.encode();
        assert(out.len == claim_encoded_length);
        return out;
    }

    pub fn decode(bytes: *const [claim_encoded_length]u8) OutputClaim {
        const comm = Sha3MerkleCommitment.Commitment.decode(bytes[80..118]);
        return .{
            .l2_chain_id = std.mem.readInt(u64, bytes[0..8], .big),
            .l2_block_number = std.mem.readInt(u64, bytes[8..16], .big),
            .l1_head_hash = bytes[16..48].*,
            .l2_output_root = bytes[48..80].*,
            .preimage_commitment = comm,
        };
    }

    pub fn eql(a: OutputClaim, b: OutputClaim) bool {
        return a.l2_chain_id == b.l2_chain_id and
            a.l2_block_number == b.l2_block_number and
            std.crypto.timing_safe.eql([32]u8, a.l1_head_hash, b.l1_head_hash) and
            std.crypto.timing_safe.eql([32]u8, a.l2_output_root, b.l2_output_root) and
            a.preimage_commitment.eql(b.preimage_commitment);
    }
};

fn build_signed_payload(claim: *const OutputClaim, alg_id: AlgorithmId) [signed_payload_length]u8 {
    var payload: [signed_payload_length]u8 = undefined;
    payload[0..claim_encoded_length].* = claim.encode();
    payload[claim_encoded_length] = @backingInt(alg_id);
    assert(payload.len == signed_payload_length);
    return payload;
}

fn lms_namespaced_digest(namespace: []const u8, message: []const u8) [32]u8 {
    assert(namespace.len <= signature.namespace_length_max);
    var len_be: [2]u8 = undefined;
    std.mem.writeInt(u16, &len_be, @intCast(namespace.len), .big);
    var hasher = keccak.Hasher.init();
    hasher.update("needlefish-ns-v1:");
    hasher.update(&len_be);
    hasher.update(namespace);
    hasher.update(message);
    const out = hasher.final();
    assert(out.len == 32);
    return out;
}

fn lms_algorithm_id(comptime Lms: type) AlgorithmId {
    return comptime if (Lms == pq.lms.LmsSha256M24H5W4)
        .lms_sha256_m24_h5_w4
    else if (Lms == pq.lms.LmsSha256M24H10W4)
        .lms_sha256_m24_h10_w4
    else
        @compileError("unsupported LMS parameter set for pq_attestation");
}

/// Computes the algorithm-bound SHA3-256 fingerprint of an attester public key:
/// `SHA3-256("needlefish-pk-fp-v1:" || alg_id || public_key_bytes)`.
pub fn signer_fingerprint(alg_id: AlgorithmId, public_key_bytes: []const u8) [32]u8 {
    assert(public_key_bytes.len > 0);
    var h = shake.Sha3_256.Hasher.init();
    h.update("needlefish-pk-fp-v1:");
    h.update(&[_]u8{@backingInt(alg_id)});
    h.update(public_key_bytes);
    const digest = h.final();
    assert(digest.len == 32);
    return digest;
}

/// Static-memory post-quantum output-root attestation.
pub const OutputAttestation = struct {
    claim: OutputClaim,
    alg_id: AlgorithmId,
    public_key: [max_public_key_length]u8 = @splat(0),
    public_key_len: u16 = 0,
    signature: [max_signature_length]u8 = @splat(0),
    signature_len: u16 = 0,

    pub fn public_key_slice(self: *const OutputAttestation) []const u8 {
        assert(self.public_key_len <= max_public_key_length);
        return self.public_key[0..self.public_key_len];
    }

    pub fn signature_slice(self: *const OutputAttestation) []const u8 {
        assert(self.signature_len <= max_signature_length);
        return self.signature[0..self.signature_len];
    }

    pub fn fingerprint(self: *const OutputAttestation) [32]u8 {
        assert(self.public_key_len > 0);
        assert(self.public_key_len <= max_public_key_length);
        return signer_fingerprint(self.alg_id, self.public_key_slice());
    }

    /// Verifies the PQ signature over `claim` and `alg_id` under `attestation_namespace`.
    pub fn verify(self: *const OutputAttestation) Error!bool {
        if (!self.alg_id.is_post_quantum()) return error.NonPostQuantumAlgorithm;
        if (self.public_key_len != self.alg_id.public_key_length()) return error.InvalidEncoding;
        if (self.signature_len != self.alg_id.signature_length()) return error.InvalidEncoding;
        const payload = build_signed_payload(&self.claim, self.alg_id);
        return DynamicVerifier.verify(
            self.alg_id,
            self.public_key_slice(),
            attestation_namespace,
            &payload,
            self.signature_slice(),
        ) catch return error.InvalidSignature;
    }

    pub fn verify_preimage_full(self: *const OutputAttestation, preimage_witness: []const u8) bool {
        return Sha3MerkleCommitment.verify_full(self.claim.preimage_commitment, preimage_witness);
    }

    pub fn verify_preimage_chunk(
        self: *const OutputAttestation,
        chunk_index: u16,
        chunk_data: []const u8,
        proof: *const Sha3MerkleCommitment.Proof,
    ) bool {
        return Sha3MerkleCommitment.verify_chunk(
            self.claim.preimage_commitment,
            chunk_index,
            chunk_data,
            proof,
        );
    }

    pub fn encode(self: *const OutputAttestation, out: []u8) Error![]const u8 {
        assert(self.public_key_len <= max_public_key_length);
        assert(self.signature_len <= max_signature_length);
        const total = wire_header_length + self.public_key_len + self.signature_len;
        if (out.len < total) return error.BufferTooSmall;
        out[0..4].* = magic;
        out[4] = version;
        out[5..][0..signed_payload_length].* = build_signed_payload(&self.claim, self.alg_id);
        std.mem.writeInt(u16, out[5 + signed_payload_length ..][0..2], self.public_key_len, .big);
        std.mem.writeInt(u16, out[7 + signed_payload_length ..][0..2], self.signature_len, .big);
        @memcpy(out[wire_header_length..][0..self.public_key_len], self.public_key_slice());
        @memcpy(
            out[wire_header_length + self.public_key_len ..][0..self.signature_len],
            self.signature_slice(),
        );
        return out[0..total];
    }

    pub fn decode(bytes: []const u8) Error!OutputAttestation {
        if (bytes.len < wire_header_length) return error.InvalidEncoding;
        if (!std.mem.eql(u8, bytes[0..4], &magic) or bytes[4] != version) {
            return error.InvalidEncoding;
        }
        const claim = OutputClaim.decode(bytes[5..][0..claim_encoded_length]);
        const alg_id = AlgorithmId.from_byte(bytes[5 + claim_encoded_length]) orelse {
            return error.UnsupportedAlgorithm;
        };
        if (!alg_id.is_post_quantum()) return error.NonPostQuantumAlgorithm;
        const pk_len: usize = std.mem.readInt(
            u16,
            bytes[5 + signed_payload_length ..][0..2],
            .big,
        );
        const sig_len: usize = std.mem.readInt(
            u16,
            bytes[7 + signed_payload_length ..][0..2],
            .big,
        );
        if (pk_len != alg_id.public_key_length() or sig_len != alg_id.signature_length()) {
            return error.InvalidEncoding;
        }
        if (bytes.len != wire_header_length + pk_len + sig_len) return error.InvalidEncoding;
        var att: OutputAttestation = .{
            .claim = claim,
            .alg_id = alg_id,
            .public_key_len = @intCast(pk_len),
            .signature_len = @intCast(sig_len),
        };
        @memcpy(att.public_key[0..pk_len], bytes[wire_header_length..][0..pk_len]);
        @memcpy(att.signature[0..sig_len], bytes[wire_header_length + pk_len ..][0..sig_len]);
        assert(att.public_key_len == pk_len and att.signature_len == sig_len);
        return att;
    }
};

/// Signs an `OutputClaim` with any stateless post-quantum `SignatureScheme`.
pub fn attest(
    comptime S: type,
    secret_key: *const S.SecretKey,
    public_key: *const S.PublicKey,
    claim: OutputClaim,
    noise: ?*const [32]u8,
) Error!OutputAttestation {
    comptime {
        signature.validate(S);
        assert(S.is_post_quantum);
        assert(!S.algorithm_id.is_stateful());
        assert(S.public_key_length <= max_public_key_length);
        assert(S.signature_length <= max_signature_length);
    }
    const payload = build_signed_payload(&claim, S.algorithm_id);
    const sig = S.sign_namespaced(secret_key, attestation_namespace, &payload, noise) catch {
        return error.SigningFailed;
    };
    var out: OutputAttestation = .{
        .claim = claim,
        .alg_id = S.algorithm_id,
        .public_key_len = @intCast(S.public_key_length),
        .signature_len = @intCast(S.signature_length),
    };
    @memcpy(out.public_key[0..S.public_key_length], public_key);
    @memcpy(out.signature[0..S.signature_length], &sig);
    assert(out.public_key_len == S.public_key_length);
    assert(out.signature_len == S.signature_length);
    return out;
}

/// Signs an `OutputClaim` with stateful CNSA 2.0 NIST SP 800-208 LMS SHA-256/192.
/// Consumes one single-use LMS leaf atomically.
pub fn attest_lms(
    comptime Lms: type,
    lms_state: *Lms.State,
    claim: OutputClaim,
    random_c: *const [Lms.randomizer_length]u8,
) Error!OutputAttestation {
    const alg_id = comptime lms_algorithm_id(Lms);
    comptime {
        assert(alg_id.is_post_quantum() and alg_id.is_stateful());
        assert(Lms.public_key_length <= max_public_key_length);
        assert(Lms.signature_length <= max_signature_length);
    }
    const payload = build_signed_payload(&claim, alg_id);
    const digest = lms_namespaced_digest(attestation_namespace, &payload);
    const pk = Lms.public_key(lms_state);
    const sig = Lms.sign(lms_state, &digest, random_c) catch |err| {
        return if (err == error.KeyExhausted) error.KeyExhausted else error.SigningFailed;
    };
    var out: OutputAttestation = .{
        .claim = claim,
        .alg_id = alg_id,
        .public_key_len = @intCast(Lms.public_key_length),
        .signature_len = @intCast(Lms.signature_length),
    };
    @memcpy(out.public_key[0..Lms.public_key_length], &pk);
    @memcpy(out.signature[0..Lms.signature_length], &sig);
    assert(out.public_key_len == Lms.public_key_length);
    assert(out.signature_len == Lms.signature_length);
    return out;
}

pub const QuorumResult = struct {
    valid_count: u16,
    distinct_algorithms: u16,
    threshold: u16,
};

/// Static-memory k-of-n threshold verifier over heterogeneous post-quantum attesters.
pub fn ThresholdVerifier(comptime max_signers: usize) type {
    comptime {
        assert(max_signers >= 1 and max_signers <= 128);
    }

    return struct {
        const Self = @This();

        authorized: [max_signers][32]u8 = @splat(@splat(0)),
        signer_count: u16 = 0,
        threshold: u16 = 0,

        pub fn init(authorized_fingerprints: []const [32]u8, threshold: u16) Error!Self {
            if (authorized_fingerprints.len > max_signers) return error.TooManySigners;
            if (threshold == 0 or threshold > authorized_fingerprints.len) {
                return error.InvalidThreshold;
            }
            var self: Self = .{
                .signer_count = @intCast(authorized_fingerprints.len),
                .threshold = threshold,
            };
            for (authorized_fingerprints, 0..) |fp, idx| {
                for (authorized_fingerprints[0..idx]) |prev| {
                    if (std.crypto.timing_safe.eql([32]u8, fp, prev)) {
                        return error.DuplicateSigner;
                    }
                }
                self.authorized[idx] = fp;
            }
            assert(self.threshold >= 1 and self.threshold <= self.signer_count);
            return self;
        }

        fn find_authorized(self: *const Self, fp: [32]u8) ?usize {
            assert(self.signer_count <= max_signers);
            var matched: ?usize = null;
            for (0..self.signer_count) |idx| {
                if (std.crypto.timing_safe.eql([32]u8, self.authorized[idx], fp)) {
                    matched = idx;
                }
            }
            return matched;
        }

        /// Verifies that `attestations` reach `threshold` distinct authorized PQ signers
        /// for `expected_claim`, rejecting any unauthorized, duplicate, classical, or
        /// mismatched attestation.
        pub fn verify_quorum(
            self: *const Self,
            expected_claim: OutputClaim,
            attestations: []const OutputAttestation,
        ) Error!QuorumResult {
            assert(self.threshold >= 1 and self.threshold <= self.signer_count);
            var seen: [max_signers]bool = @splat(false);
            var seen_algs: [max_signers]AlgorithmId = undefined;
            var distinct_algs: u16 = 0;
            var valid_count: u16 = 0;

            for (attestations) |*att| {
                if (!att.alg_id.is_post_quantum()) return error.NonPostQuantumAlgorithm;
                if (!att.claim.eql(expected_claim)) return error.ClaimMismatch;
                const signer_idx = self.find_authorized(att.fingerprint()) orelse {
                    return error.UnauthorizedSigner;
                };
                if (seen[signer_idx]) return error.DuplicateSigner;
                const ok = try att.verify();
                if (!ok) return error.InvalidSignature;
                seen[signer_idx] = true;
                valid_count += 1;
                if (!contains_algorithm(seen_algs[0..distinct_algs], att.alg_id)) {
                    seen_algs[distinct_algs] = att.alg_id;
                    distinct_algs += 1;
                }
            }
            if (valid_count < self.threshold) return error.ThresholdNotMet;
            assert(valid_count >= self.threshold and distinct_algs >= 1);
            return .{
                .valid_count = valid_count,
                .distinct_algorithms = distinct_algs,
                .threshold = self.threshold,
            };
        }
    };
}

fn contains_algorithm(slice: []const AlgorithmId, needle: AlgorithmId) bool {
    for (slice) |item| {
        if (item == needle) return true;
    }
    return false;
}

const testing = std.testing;
const Prng = @import("../../testing/prng.zig").Prng;
const fuzz = @import("../../testing/fuzz.zig");

test "pq_attestation: heterogeneous 2-of-3 quorum (ML-DSA-87 + Hybrid + CNSA 2.0 LMS)" {
    const MlDsa87 = signature.MlDsa87;
    const Hybrid = signature.HybridSecp256k1MlDsa87;
    const Lms = pq.lms.LmsSha256M24H5W4;

    const witness = "fault-proof-preimage-witness-l2-block-1048576-zero-kzg";
    const claim = try OutputClaim.from_preimage(
        8453,
        1_048_576,
        @splat(0x11),
        @splat(0x22),
        witness,
    );

    const s1: [MlDsa87.seed_length]u8 = @splat(0xa1);
    const kp1 = MlDsa87.keygen_deterministic(&s1);
    const s2: [Hybrid.seed_length]u8 = @splat(0xb2);
    const kp2 = Hybrid.keygen_deterministic(&s2);
    const lms_id: Lms.Id = @splat(0xc3);
    const lms_seed: [Lms.seed_length]u8 = @splat(0xd4);
    var kp3 = Lms.keygen(&lms_id, &lms_seed);
    defer kp3.state.zeroize();

    const verifier = try ThresholdVerifier(8).init(&.{
        signer_fingerprint(MlDsa87.algorithm_id, &kp1.public_key),
        signer_fingerprint(Hybrid.algorithm_id, &kp2.public_key),
        signer_fingerprint(lms_algorithm_id(Lms), &kp3.public_key),
    }, 2);

    const a1 = try attest(MlDsa87, &kp1.secret_key, &kp1.public_key, claim, null);
    const a2 = try attest(Hybrid, &kp2.secret_key, &kp2.public_key, claim, null);
    const rand_c: [Lms.randomizer_length]u8 = @splat(0xe5);
    const a3 = try attest_lms(Lms, &kp3.state, claim, &rand_c);

    // Wire round-trip + preimage chunk verification.
    var wire_buf: [max_encoded_length]u8 = undefined;
    const encoded = try a2.encode(&wire_buf);
    const decoded = try OutputAttestation.decode(encoded);
    try testing.expect(try decoded.verify());
    try testing.expect(decoded.verify_preimage_full(witness));
    const proof = try Sha3MerkleCommitment.prove_chunk(witness, 0);
    try testing.expect(decoded.verify_preimage_chunk(0, witness, &proof));

    // Any 2-of-3 heterogeneous pair succeeds.
    const r12 = try verifier.verify_quorum(claim, &.{ a1, decoded });
    try testing.expectEqual(@as(u16, 2), r12.valid_count);
    try testing.expectEqual(@as(u16, 2), r12.distinct_algorithms);
    const r13 = try verifier.verify_quorum(claim, &.{ a1, a3 });
    try testing.expectEqual(@as(u16, 2), r13.valid_count);
    const r23 = try verifier.verify_quorum(claim, &.{ a2, a3 });
    try testing.expectEqual(@as(u16, 2), r23.valid_count);
    const r123 = try verifier.verify_quorum(claim, &.{ a1, a2, a3 });
    try testing.expectEqual(@as(u16, 3), r123.distinct_algorithms);

    // Reject duplicate signer trying to satisfy threshold.
    try testing.expectError(error.DuplicateSigner, verifier.verify_quorum(claim, &.{ a1, a1 }));

    // Reject single honest attestation (< threshold).
    try testing.expectError(error.ThresholdNotMet, verifier.verify_quorum(claim, &.{a1}));

    // Reject wrong-chain replay.
    var wrong_chain = claim;
    wrong_chain.l2_chain_id = 84532;
    try testing.expectError(error.ClaimMismatch, verifier.verify_quorum(wrong_chain, &.{ a1, a2 }));

    // Reject mismatched preimage commitment.
    const wrong_preimage = try OutputClaim.from_preimage(
        8453,
        1_048_576,
        @splat(0x11),
        @splat(0x22),
        "tampered-preimage",
    );
    try testing.expectError(
        error.ClaimMismatch,
        verifier.verify_quorum(wrong_preimage, &.{ a1, a2 }),
    );

    // Reject unauthorized PQ signer.
    const rogue_seed: [MlDsa87.seed_length]u8 = @splat(0xff);
    const rogue_kp = MlDsa87.keygen_deterministic(&rogue_seed);
    const rogue_att = try attest(
        MlDsa87,
        &rogue_kp.secret_key,
        &rogue_kp.public_key,
        claim,
        null,
    );
    try testing.expectError(
        error.UnauthorizedSigner,
        verifier.verify_quorum(claim, &.{ a1, rogue_att }),
    );

    // Reject classical secp256k1 attestation downgrade.
    var classical_att = a1;
    classical_att.alg_id = .secp256k1;
    try testing.expectError(
        error.NonPostQuantumAlgorithm,
        verifier.verify_quorum(claim, &.{ a1, classical_att }),
    );
}

fn fuzz_decode_attestation(_: void, input: []const u8) anyerror!void {
    const att = OutputAttestation.decode(input) catch return;
    const ok = att.verify() catch return;
    try testing.expect(!ok);
}

test "pq_attestation: fuzz decode and verify reject arbitrary bytes" {
    var prng = Prng.init(0xfa11_700f);
    _ = prng.int(u64);
    try fuzz.run_bytes({}, fuzz_decode_attestation, .{ .input_size_max = 256, .iterations = 128 });
}

test "pq_attestation: signer_fingerprint binds algorithm id" {
    const raw_pk = "colliding-size-public-key-bytes-0123456789abcdef";
    const fp_a = signer_fingerprint(.ml_dsa_87, raw_pk);
    const fp_b = signer_fingerprint(.lms_sha256_m24_h5_w4, raw_pk);
    try testing.expect(!std.mem.eql(u8, &fp_a, &fp_b));

    var h = shake.Sha3_256.Hasher.init();
    h.update("needlefish-pk-fp-v1:");
    h.update(&[_]u8{@backingInt(AlgorithmId.lms_sha256_m24_h5_w4)});
    h.update(raw_pk);
    try testing.expectEqualSlices(u8, &h.final(), &fp_b);
}
