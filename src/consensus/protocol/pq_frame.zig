//! Version-1 post-quantum authenticated batcher channel envelope and frame codec.
//!
//! Coexists cleanly alongside classical OP Stack `derivation_version_0 = 0x00` by introducing
//! `derivation_version_pq = 0x01`. Verifying a `PqChannelEnvelope` authenticates both:
//!   1. The post-quantum batcher identity via `scheme.DynamicVerifier` (ML-DSA / Hybrid).
//!   2. The post-quantum SHA3-256 binary Merkle DA commitment over the compressed payload.
//!
//! Zero dependence on classical secp256k1 L1 sender recovery or BLS12-381 KZG commitments.
//!
//! Wire format (`PqChannelEnvelope`):
//!   version(1)         = 0x01
//!   l2_chain_id(8 BE)
//!   channel_id(16)
//!   commitment_id(1)   (`scheme.CommitmentId`, must be post-quantum)
//!   da_commitment(38)  (`root(32) || data_len(4 BE) || chunk_count(2 BE)`)
//!   alg_id(1)          (`scheme.AlgorithmId`, must be post-quantum)
//!   public_key_len(2 BE) || public_key(pk_len)
//!   signature_len(2 BE)  || signature(sig_len)
//!   payload_len(4 BE)    || payload(payload_len)

const std = @import("std");
const assert = std.debug.assert;
const frame = @import("frame.zig");
const scheme = @import("../../common/crypto/scheme/root.zig");
const shake = @import("../../common/crypto/pq/shake.zig");
const Prng = @import("../../testing/prng.zig").Prng;
const fuzz = @import("../../testing/fuzz.zig");

pub const Frame = frame.Frame;
pub const ChannelId = frame.ChannelId;
pub const AlgorithmId = scheme.AlgorithmId;
pub const CommitmentId = scheme.CommitmentId;
pub const DynamicVerifier = scheme.DynamicVerifier;
pub const Sha3MerkleCommitment = scheme.Sha3MerkleCommitment;
pub const DaCommitment = Sha3MerkleCommitment.Commitment;

/// Derivation version byte for post-quantum authenticated batcher submissions.
pub const derivation_version_pq: u8 = 0x01;

/// Commonware-style signing namespace separating PQ batcher envelopes from all other protocols.
pub const channel_namespace: []const u8 = "needlefish-pq-batcher-channel-v1";

pub const da_commitment_length: u32 = DaCommitment.encoded_length;
pub const fixed_overhead: u32 =
    1 + 8 + frame.channel_id_length + 1 + da_commitment_length + 1 + 2 + 2 + 4;
pub const signing_preimage_length: u32 =
    1 + 8 + frame.channel_id_length + 1 + da_commitment_length + 1 + 32;
pub const max_payload_bytes: u32 = Sha3MerkleCommitment.max_data_bytes;
pub const max_crypto_overhead_bytes: u32 =
    fixed_overhead +
    scheme.signature.HybridSecp256k1MlDsa87.public_key_length +
    scheme.signature.HybridSecp256k1MlDsa87.signature_length;
pub const max_envelope_bytes: u32 = max_crypto_overhead_bytes + max_payload_bytes;
pub const max_reassembly_frames: u16 = 512;

comptime {
    assert(derivation_version_pq != frame.derivation_version_0);
    assert(da_commitment_length == 38);
    assert(fixed_overhead == 73);
    assert(signing_preimage_length == 97);
    assert(channel_namespace.len > 0);
    assert(channel_namespace.len <= scheme.signature.namespace_length_max);
    assert(max_envelope_bytes <= Frame.frame_data_length_max);
}

pub const DecodeError = error{
    EnvelopeTooShort,
    UnsupportedVersion,
    UnsupportedCommitment,
    NonPostQuantumCommitment,
    UnsupportedAlgorithm,
    NonPostQuantumAlgorithm,
    InvalidPublicKeyLength,
    InvalidSignatureLength,
    PayloadTooLarge,
    TrailingBytes,
};

pub const EncodeError = error{
    UnsupportedVersion,
    NonPostQuantumCommitment,
    NonPostQuantumAlgorithm,
    UnsupportedAlgorithm,
    InvalidPublicKeyLength,
    InvalidSignatureLength,
    PayloadTooLarge,
    BufferTooSmall,
};

pub const SignError = scheme.signature.Error || error{PayloadTooLarge};

pub const VerifyError = error{
    UnsupportedVersion,
    ChainIdMismatch,
    NonPostQuantumAlgorithm,
    UnsupportedAlgorithm,
    NonPostQuantumCommitment,
    UnauthorizedBatcher,
    InvalidPublicKey,
    InvalidSignature,
    InvalidCommitment,
};

pub const FrameParseError = frame.DecodeError || error{
    NoFrames,
    UnsupportedVersion,
    TooManyFrames,
};

pub const FrameSplitError = error{
    EmptyEnvelope,
    InvalidFrameSize,
    TooManyFrames,
};

pub const ReassembleError = error{
    NoFrames,
    ChannelIdMismatch,
    TooManyFrames,
    DuplicateFrame,
    DuplicateLastFrame,
    IncompleteChannel,
    FrameBeyondLast,
    BufferTooSmall,
};

/// Returns the fixed + key + signature byte overhead for a given PQ signature algorithm.
pub fn envelope_overhead(alg_id: AlgorithmId) u32 {
    assert(alg_id.is_post_quantum());
    assert(!alg_id.is_stateful());
    const pk_len: u32 = @intCast(alg_id.public_key_length());
    const sig_len: u32 = @intCast(alg_id.signature_length());
    const total = fixed_overhead + pk_len + sig_len;
    assert(total <= max_crypto_overhead_bytes);
    return total;
}

/// Computes the algorithm-bound 32-byte SHA3-256 fingerprint of a serialized public key:
/// `SHA3-256("needlefish-pk-fp-v1:" || alg_id || public_key)`.
pub fn public_key_fingerprint(alg_id: AlgorithmId, public_key: []const u8) [32]u8 {
    assert(public_key.len > 0);
    var h = shake.Sha3_256.Hasher.init();
    h.update("needlefish-pk-fp-v1:");
    h.update(&[_]u8{@backingInt(alg_id)});
    h.update(public_key);
    const digest = h.final();
    assert(digest.len == 32);
    return digest;
}

/// Self-describing, algorithm-agile PQ authenticated batcher channel envelope.
/// Slices borrow from the underlying wire buffer or caller storage (zero-copy).
pub const PqChannelEnvelope = struct {
    version: u8 = derivation_version_pq,
    l2_chain_id: u64,
    channel_id: ChannelId,
    commitment_id: CommitmentId = .sha3_256_merkle,
    da_commitment: DaCommitment,
    alg_id: AlgorithmId,
    public_key: []const u8,
    signature: []const u8,
    payload: []const u8,

    pub fn encoded_length(self: *const PqChannelEnvelope) u32 {
        assert(self.public_key.len <= std.math.maxInt(u16));
        assert(self.signature.len <= std.math.maxInt(u16));
        assert(self.payload.len <= max_payload_bytes);
        const total = fixed_overhead +
            @as(u32, @intCast(self.public_key.len)) +
            @as(u32, @intCast(self.signature.len)) +
            @as(u32, @intCast(self.payload.len));
        assert(total >= fixed_overhead);
        return total;
    }

    pub fn encode(self: *const PqChannelEnvelope, out: []u8) EncodeError![]u8 {
        if (self.version != derivation_version_pq) return error.UnsupportedVersion;
        if (!self.commitment_id.is_post_quantum()) return error.NonPostQuantumCommitment;
        if (!self.alg_id.is_post_quantum()) return error.NonPostQuantumAlgorithm;
        if (self.alg_id.is_stateful()) return error.UnsupportedAlgorithm;
        if (self.public_key.len != self.alg_id.public_key_length()) {
            return error.InvalidPublicKeyLength;
        }
        if (self.signature.len != self.alg_id.signature_length()) {
            return error.InvalidSignatureLength;
        }
        if (self.payload.len > max_payload_bytes) return error.PayloadTooLarge;

        const total = self.encoded_length();
        if (out.len < total) return error.BufferTooSmall;

        out[0] = self.version;
        std.mem.writeInt(u64, out[1..9], self.l2_chain_id, .big);
        out[9..25].* = self.channel_id;
        out[25] = @backingInt(self.commitment_id);
        out[26..64].* = self.da_commitment.encode();
        out[64] = @backingInt(self.alg_id);

        var offset: usize = 65;
        std.mem.writeInt(u16, out[offset..][0..2], @intCast(self.public_key.len), .big);
        offset += 2;
        @memcpy(out[offset..][0..self.public_key.len], self.public_key);
        offset += self.public_key.len;

        std.mem.writeInt(u16, out[offset..][0..2], @intCast(self.signature.len), .big);
        offset += 2;
        @memcpy(out[offset..][0..self.signature.len], self.signature);
        offset += self.signature.len;

        std.mem.writeInt(u32, out[offset..][0..4], @intCast(self.payload.len), .big);
        offset += 4;
        @memcpy(out[offset..][0..self.payload.len], self.payload);
        offset += self.payload.len;

        assert(offset == total);
        assert(out[0] == derivation_version_pq);
        return out[0..offset];
    }

    /// Zero-copy wire decoder; returned slices borrow directly from `encoded`.
    pub fn decode(encoded: []const u8) DecodeError!PqChannelEnvelope {
        if (encoded.len < fixed_overhead) return error.EnvelopeTooShort;
        if (encoded[0] != derivation_version_pq) return error.UnsupportedVersion;

        const l2_chain_id = std.mem.readInt(u64, encoded[1..9], .big);
        const channel_id = encoded[9..25].*;
        const commitment_id = CommitmentId.from_byte(encoded[25]) orelse {
            return error.UnsupportedCommitment;
        };
        if (!commitment_id.is_post_quantum()) return error.NonPostQuantumCommitment;

        const da_commitment = DaCommitment.decode(encoded[26..64]);
        const alg_id = AlgorithmId.from_byte(encoded[64]) orelse {
            return error.UnsupportedAlgorithm;
        };
        if (!alg_id.is_post_quantum()) return error.NonPostQuantumAlgorithm;
        if (alg_id.is_stateful()) return error.UnsupportedAlgorithm;

        var offset: usize = 65;
        const pk_len = std.mem.readInt(u16, encoded[offset..][0..2], .big);
        offset += 2;
        if (pk_len != alg_id.public_key_length()) return error.InvalidPublicKeyLength;
        if (encoded.len - offset < @as(usize, pk_len) + 6) return error.EnvelopeTooShort;
        const public_key = encoded[offset..][0..pk_len];
        offset += pk_len;

        const sig_len = std.mem.readInt(u16, encoded[offset..][0..2], .big);
        offset += 2;
        if (sig_len != alg_id.signature_length()) return error.InvalidSignatureLength;
        if (encoded.len - offset < @as(usize, sig_len) + 4) return error.EnvelopeTooShort;
        const signature = encoded[offset..][0..sig_len];
        offset += sig_len;

        const payload_len = std.mem.readInt(u32, encoded[offset..][0..4], .big);
        offset += 4;
        if (payload_len > max_payload_bytes) return error.PayloadTooLarge;
        if (encoded.len - offset < payload_len) return error.EnvelopeTooShort;
        const payload = encoded[offset..][0..payload_len];
        offset += payload_len;

        if (offset != encoded.len) return error.TrailingBytes;
        assert(public_key.len == alg_id.public_key_length());
        assert(signature.len == alg_id.signature_length());
        return .{
            .version = derivation_version_pq,
            .l2_chain_id = l2_chain_id,
            .channel_id = channel_id,
            .commitment_id = commitment_id,
            .da_commitment = da_commitment,
            .alg_id = alg_id,
            .public_key = public_key,
            .signature = signature,
            .payload = payload,
        };
    }
};

/// Computes the domain-bound SHA3-256 signing digest for a `PqChannelEnvelope`.
///
/// Preimage (97 bytes):
///   version(1) || l2_chain_id(8 BE) || channel_id(16) || commitment_id(1) ||
///   da_commitment(38) || alg_id(1) || public_key_fingerprint(32)
pub fn signing_digest(envelope: *const PqChannelEnvelope) [32]u8 {
    assert(envelope.version == derivation_version_pq);
    assert(envelope.public_key.len > 0);
    var preimage: [signing_preimage_length]u8 = undefined;
    preimage[0] = envelope.version;
    std.mem.writeInt(u64, preimage[1..9], envelope.l2_chain_id, .big);
    preimage[9..25].* = envelope.channel_id;
    preimage[25] = @backingInt(envelope.commitment_id);
    preimage[26..64].* = envelope.da_commitment.encode();
    preimage[64] = @backingInt(envelope.alg_id);
    preimage[65..97].* = public_key_fingerprint(envelope.alg_id, envelope.public_key);
    const digest = shake.sha3_256(&preimage);
    assert(digest.len == 32);
    return digest;
}

/// Signs a `PqChannelEnvelope` using any comptime-validated post-quantum `SignatureScheme`.
/// Writes the signature into caller-owned `signature_out` to preserve zero-copy lifetimes.
pub fn sign_envelope(
    comptime S: type,
    l2_chain_id: u64,
    channel_id: ChannelId,
    da_commitment: DaCommitment,
    payload: []const u8,
    key_pair: *const S.KeyPair,
    noise: ?*const [32]u8,
    signature_out: *S.Signature,
) SignError!PqChannelEnvelope {
    comptime {
        scheme.signature.validate(S);
        assert(S.is_post_quantum);
        assert(S.algorithm_id.is_post_quantum());
    }
    if (S.algorithm_id.is_stateful()) return error.UnsupportedAlgorithm;
    if (payload.len > max_payload_bytes) return error.PayloadTooLarge;
    assert(da_commitment.data_length == payload.len);

    var envelope: PqChannelEnvelope = .{
        .version = derivation_version_pq,
        .l2_chain_id = l2_chain_id,
        .channel_id = channel_id,
        .commitment_id = .sha3_256_merkle,
        .da_commitment = da_commitment,
        .alg_id = S.algorithm_id,
        .public_key = &key_pair.public_key,
        .signature = &.{},
        .payload = payload,
    };
    const digest = signing_digest(&envelope);
    signature_out.* = try S.sign_namespaced(
        &key_pair.secret_key,
        channel_namespace,
        &digest,
        noise,
    );
    envelope.signature = signature_out;
    assert(envelope.signature.len == S.signature_length);
    return envelope;
}

/// Verifies envelope metadata, optional expected batcher fingerprint, PQ signature, and
/// full SHA3-256 binary Merkle DA commitment over `envelope.payload`.
pub fn verify_envelope(
    envelope: *const PqChannelEnvelope,
    expected_chain_id: u64,
    expected_pq_batcher_fingerprint: ?*const [32]u8,
) VerifyError!void {
    if (envelope.version != derivation_version_pq) return error.UnsupportedVersion;
    if (envelope.l2_chain_id != expected_chain_id) return error.ChainIdMismatch;
    if (!envelope.alg_id.is_post_quantum()) return error.NonPostQuantumAlgorithm;
    if (envelope.alg_id.is_stateful()) return error.UnsupportedAlgorithm;
    if (!envelope.commitment_id.is_post_quantum()) return error.NonPostQuantumCommitment;
    if (envelope.public_key.len != envelope.alg_id.public_key_length()) {
        return error.InvalidPublicKey;
    }
    if (envelope.signature.len != envelope.alg_id.signature_length()) {
        return error.InvalidSignature;
    }

    const fingerprint = public_key_fingerprint(envelope.alg_id, envelope.public_key);
    if (expected_pq_batcher_fingerprint) |expected| {
        if (!std.crypto.timing_safe.eql([32]u8, fingerprint, expected.*)) {
            return error.UnauthorizedBatcher;
        }
    }

    const digest = signing_digest(envelope);
    const sig_valid = DynamicVerifier.verify(
        envelope.alg_id,
        envelope.public_key,
        channel_namespace,
        &digest,
        envelope.signature,
    ) catch |err| return switch (err) {
        error.InvalidPublicKey => error.InvalidPublicKey,
        else => error.InvalidSignature,
    };
    if (!sig_valid) return error.InvalidSignature;

    if (!Sha3MerkleCommitment.verify_full(envelope.da_commitment, envelope.payload)) {
        return error.InvalidCommitment;
    }
    assert(envelope.da_commitment.data_length == envelope.payload.len);
    assert(envelope.l2_chain_id == expected_chain_id);
}

/// Total wire length of `derivation_version_pq || frame*`.
pub fn pq_tx_data_length(frames: []const Frame) u64 {
    assert(frames.len > 0);
    var total: u64 = 1;
    for (frames) |*f| total += f.encoded_length();
    assert(total >= 1 + @as(u64, frames.len) * Frame.encoded_overhead);
    return total;
}

/// Encodes `frames` as a version-1 PQ batcher L1 transaction payload (`0x01 || frame*`).
pub fn encode_pq_tx_data(frames: []const Frame, out: []u8) EncodeError![]u8 {
    assert(frames.len > 0);
    const total = pq_tx_data_length(frames);
    if (out.len < total) return error.BufferTooSmall;
    out[0] = derivation_version_pq;
    var offset: usize = 1;
    for (frames) |*f| {
        offset += f.encode(out[offset..]).len;
    }
    assert(offset == total);
    return out[0..offset];
}

/// Parses every frame in a version-1 PQ batcher payload (`0x01 || frame*`) into `out`.
pub fn parse_pq_frames(encoded: []const u8, out: []Frame) FrameParseError![]Frame {
    if (encoded.len == 0) return error.NoFrames;
    if (encoded[0] != derivation_version_pq) return error.UnsupportedVersion;
    if (encoded.len == 1) return error.NoFrames;
    assert(encoded.len <= std.math.maxInt(u32));

    const body = encoded[1..];
    var offset: u32 = 0;
    var count: usize = 0;
    const iterations_max = body.len / Frame.encoded_overhead + 1;
    for (0..iterations_max) |_| {
        if (offset == body.len) break;
        const decoded = try Frame.decode(body[offset..]);
        if (count == out.len) return error.TooManyFrames;
        out[count] = decoded.frame;
        count += 1;
        offset += decoded.length;
    } else unreachable; // Proof: each frame consumes >= Frame.encoded_overhead bytes.

    if (count == 0) return error.NoFrames;
    assert(offset == body.len);
    return out[0..count];
}

/// Splits an encoded `PqChannelEnvelope` across bounded standard `Frame` chunks (zero-copy).
pub fn split_envelope_into_frames(
    channel_id: ChannelId,
    encoded_envelope: []const u8,
    max_frame_size: u32,
    frames_out: []Frame,
) FrameSplitError![]Frame {
    if (encoded_envelope.len == 0) return error.EmptyEnvelope;
    if (max_frame_size <= Frame.encoded_overhead) return error.InvalidFrameSize;
    const data_per_frame: usize = max_frame_size - Frame.encoded_overhead;
    if (data_per_frame > Frame.frame_data_length_max) return error.InvalidFrameSize;

    const frame_count = (encoded_envelope.len + data_per_frame - 1) / data_per_frame;
    if (frame_count > frames_out.len or frame_count > max_reassembly_frames) {
        return error.TooManyFrames;
    }

    var offset: usize = 0;
    var index: u16 = 0;
    while (index < frame_count) : (index += 1) {
        const remaining = encoded_envelope.len - offset;
        const chunk_len = @min(remaining, data_per_frame);
        frames_out[index] = .{
            .id = channel_id,
            .number = index,
            .data = encoded_envelope[offset..][0..chunk_len],
            .is_last = (index + 1 == frame_count),
        };
        offset += chunk_len;
    }
    assert(offset == encoded_envelope.len);
    assert(frames_out[frame_count - 1].is_last);
    return frames_out[0..frame_count];
}

/// Reassembles a `PqChannelEnvelope` from standard `Frame` chunks (order-independent, zero alloc).
pub fn reassemble_envelope_frames(
    expected_channel_id: ?ChannelId,
    frames: []const Frame,
    out: []u8,
) ReassembleError![]u8 {
    if (frames.len == 0) return error.NoFrames;
    const channel_id = expected_channel_id orelse frames[0].id;
    var slots: [max_reassembly_frames]?Frame = @splat(null);
    var last_number: ?u16 = null;
    var max_seen: u16 = 0;

    for (frames) |f| {
        if (!std.mem.eql(u8, &f.id, &channel_id)) return error.ChannelIdMismatch;
        if (f.number >= max_reassembly_frames) return error.TooManyFrames;
        if (slots[f.number] != null) return error.DuplicateFrame;
        if (f.is_last) {
            if (last_number != null) return error.DuplicateLastFrame;
            last_number = f.number;
        }
        slots[f.number] = f;
        if (f.number > max_seen) max_seen = f.number;
    }

    const end_number = last_number orelse return error.IncompleteChannel;
    if (max_seen > end_number) return error.FrameBeyondLast;

    var offset: usize = 0;
    var num: u32 = 0;
    while (num <= end_number) : (num += 1) {
        const f = slots[num] orelse return error.IncompleteChannel;
        if (f.data.len > out.len - offset) return error.BufferTooSmall;
        @memcpy(out[offset..][0..f.data.len], f.data);
        offset += f.data.len;
    }
    assert(offset <= out.len);
    assert(num == @as(u32, end_number) + 1);
    return out[0..offset];
}

const testing = std.testing;

test "pq_frame: sign, encode, decode, and verify across PQ schemes" {
    const schemes = .{
        scheme.signature.MlDsa44,
        scheme.signature.MlDsa87,
        scheme.signature.HybridSecp256k1MlDsa87,
    };
    const payload = "compressed-l2-batch-channel-bytes-for-pq-envelope-roundtrip";
    const da = try Sha3MerkleCommitment.commit(payload);
    const chain_id: u64 = 8453;
    const channel_id: ChannelId = @splat(0x42);

    var wire: [16 * 1024]u8 = undefined;
    inline for (schemes) |S| {
        var seed: [S.seed_length]u8 = undefined;
        for (&seed, 0..) |*b, idx| b.* = @truncate(idx *% 19 +% @backingInt(S.algorithm_id));
        const kp = S.keygen_deterministic(&seed);
        var sig_buf: S.Signature = undefined;
        const env = try sign_envelope(
            S,
            chain_id,
            channel_id,
            da,
            payload,
            &kp,
            null,
            &sig_buf,
        );
        const encoded = try env.encode(&wire);
        const decoded = try PqChannelEnvelope.decode(encoded);
        const fp = public_key_fingerprint(S.algorithm_id, &kp.public_key);
        try verify_envelope(&decoded, chain_id, &fp);
        try testing.expectEqual(chain_id, decoded.l2_chain_id);
        try testing.expectEqualSlices(u8, &channel_id, &decoded.channel_id);
        try testing.expectEqualSlices(u8, payload, decoded.payload);
        try testing.expect(decoded.da_commitment.eql(da));

        // Reject wrong chain ID and wrong batcher fingerprint.
        try testing.expectError(
            error.ChainIdMismatch,
            verify_envelope(&decoded, chain_id + 1, &fp),
        );
        var wrong_fp = fp;
        wrong_fp[0] ^= 0x01;
        try testing.expectError(
            error.UnauthorizedBatcher,
            verify_envelope(&decoded, chain_id, &wrong_fp),
        );
    }
}

test "pq_frame: rejects tampering and classical downgrades" {
    const S = scheme.signature.MlDsa44;
    const seed: [S.seed_length]u8 = @splat(0x7a);
    const kp = S.keygen_deterministic(&seed);
    const payload = "tamper-detection-payload-for-da-and-signature-binding";
    const da = try Sha3MerkleCommitment.commit(payload);
    const fp = public_key_fingerprint(S.algorithm_id, &kp.public_key);

    var sig_buf: S.Signature = undefined;
    const env = try sign_envelope(S, 8453, @splat(0x11), da, payload, &kp, null, &sig_buf);

    var wire: [8192]u8 = undefined;
    const encoded = try env.encode(&wire);

    // 1-bit flip in payload -> signature valid, SHA3-256 Merkle DA rejects.
    var bad_payload: [8192]u8 = undefined;
    @memcpy(bad_payload[0..encoded.len], encoded);
    bad_payload[encoded.len - 1] ^= 0x01;
    const decoded_bad_payload = try PqChannelEnvelope.decode(bad_payload[0..encoded.len]);
    try testing.expectError(
        error.InvalidCommitment,
        verify_envelope(&decoded_bad_payload, 8453, &fp),
    );

    // 1-bit flip in DA commitment root -> signing digest changes -> InvalidSignature.
    var bad_comm: [8192]u8 = undefined;
    @memcpy(bad_comm[0..encoded.len], encoded);
    bad_comm[26] ^= 0x80;
    const decoded_bad_comm = try PqChannelEnvelope.decode(bad_comm[0..encoded.len]);
    try testing.expectError(
        error.InvalidSignature,
        verify_envelope(&decoded_bad_comm, 8453, &fp),
    );

    // Classical algorithm ID (secp256k1 = 0x01) rejected on decode.
    var bad_alg: [8192]u8 = undefined;
    @memcpy(bad_alg[0..encoded.len], encoded);
    bad_alg[64] = @backingInt(AlgorithmId.secp256k1);
    try testing.expectError(
        error.NonPostQuantumAlgorithm,
        PqChannelEnvelope.decode(bad_alg[0..encoded.len]),
    );

    // Classical KZG commitment ID (0x00) rejected on decode.
    var bad_cid: [8192]u8 = undefined;
    @memcpy(bad_cid[0..encoded.len], encoded);
    bad_cid[25] = @backingInt(CommitmentId.kzg_bls12_381);
    try testing.expectError(
        error.NonPostQuantumCommitment,
        PqChannelEnvelope.decode(bad_cid[0..encoded.len]),
    );
}

test "pq_frame: multi-frame split, out-of-order reassembly, and tx payload codec" {
    const S = scheme.signature.MlDsa44;
    const seed: [S.seed_length]u8 = @splat(0x33);
    const kp = S.keygen_deterministic(&seed);
    var payload: [512]u8 = undefined;
    for (&payload, 0..) |*b, idx| b.* = @truncate(idx *% 41 +% 7);
    const da = try Sha3MerkleCommitment.commit(&payload);
    const channel_id: ChannelId = @splat(0x99);
    var sig_buf: S.Signature = undefined;
    const env = try sign_envelope(S, 8453, channel_id, da, &payload, &kp, null, &sig_buf);

    var wire: [8192]u8 = undefined;
    const encoded = try env.encode(&wire);

    var frames: [32]Frame = undefined;
    const split = try split_envelope_into_frames(channel_id, encoded, 600, &frames);
    try testing.expect(split.len >= 6);

    // Encode into version-1 L1 tx payload and parse back.
    var tx_buf: [12 * 1024]u8 = undefined;
    const tx_data = try encode_pq_tx_data(split, &tx_buf);
    try testing.expectEqual(derivation_version_pq, tx_data[0]);
    var parsed_frames: [32]Frame = undefined;
    const parsed = try parse_pq_frames(tx_data, &parsed_frames);
    try testing.expectEqual(split.len, parsed.len);

    // Reverse order before reassembly to verify order-independence.
    var reversed: [32]Frame = undefined;
    for (parsed, 0..) |f, i| {
        reversed[parsed.len - 1 - i] = f;
    }
    var reassembled_buf: [8192]u8 = undefined;
    const reassembled = try reassemble_envelope_frames(
        channel_id,
        reversed[0..parsed.len],
        &reassembled_buf,
    );
    try testing.expectEqualSlices(u8, encoded, reassembled);

    const decoded = try PqChannelEnvelope.decode(reassembled);
    const fp = public_key_fingerprint(S.algorithm_id, &kp.public_key);
    try verify_envelope(&decoded, 8453, &fp);
}

fn fuzz_pq_envelope_decode(_: void, input: []const u8) anyerror!void {
    const decoded = PqChannelEnvelope.decode(input) catch return;
    var reencoded: [fuzz.input_size_limit]u8 = undefined;
    if (decoded.encoded_length() > reencoded.len) return;
    const out = try decoded.encode(&reencoded);
    try testing.expectEqualSlices(u8, input, out);
    // Arbitrary fuzz bytes must never forge a valid PQ signature.
    const verified = verify_envelope(&decoded, decoded.l2_chain_id, null);
    try testing.expect(std.meta.isError(verified));
}

test "pq_frame: fuzz decode roundtrip and signature rejection" {
    var prng = Prng.init(0x5051_4652_414d);
    _ = prng.int(u64);
    try fuzz.run_bytes({}, fuzz_pq_envelope_decode, .{
        .seed = 0x5051_4652_414d,
        .iterations = 256,
        .input_size_max = 4096,
    });
}

test "pq_frame: rejects stateful LMS in decode, encode, verify, and sign_envelope" {
    const S = scheme.signature.MlDsa44;
    const seed: [S.seed_length]u8 = @splat(0x5c);
    const kp = S.keygen_deterministic(&seed);
    const payload = "reject-stateful-lms-in-batcher-channel";
    const da = try Sha3MerkleCommitment.commit(payload);
    var sig_buf: S.Signature = undefined;
    const env = try sign_envelope(S, 8453, @splat(0x44), da, payload, &kp, null, &sig_buf);
    var wire: [8192]u8 = undefined;
    const encoded = try env.encode(&wire);

    // Stateful LMS algorithm IDs rejected on decode.
    const lms_algs = [_]AlgorithmId{ .lms_sha256_m24_h5_w4, .lms_sha256_m24_h10_w4 };
    for (lms_algs) |lms_alg| {
        var bad: [8192]u8 = undefined;
        @memcpy(bad[0..encoded.len], encoded);
        bad[64] = @backingInt(lms_alg);
        try testing.expectError(
            error.UnsupportedAlgorithm,
            PqChannelEnvelope.decode(bad[0..encoded.len]),
        );
        var bad_env = env;
        bad_env.alg_id = lms_alg;
        try testing.expectError(error.UnsupportedAlgorithm, bad_env.encode(&bad));
        try testing.expectError(error.UnsupportedAlgorithm, verify_envelope(&bad_env, 8453, null));
    }

    // Stateful scheme wrapper rejected by sign_envelope with error.UnsupportedAlgorithm.
    const DummyStateful = struct {
        pub const algorithm_id: AlgorithmId = .lms_sha256_m24_h5_w4;
        pub const name: []const u8 = "dummy-lms";
        pub const is_post_quantum: bool = true;
        pub const seed_length: usize = 32;
        pub const public_key_length: usize = 52;
        pub const secret_key_length: usize = 32;
        pub const signature_length: usize = 1324;
        pub const PublicKey = [public_key_length]u8;
        pub const SecretKey = [secret_key_length]u8;
        pub const Signature = [signature_length]u8;
        pub const KeyPair = struct { public_key: PublicKey, secret_key: SecretKey };
        pub fn keygen_deterministic(_: *const [seed_length]u8) KeyPair {
            return .{ .public_key = @splat(1), .secret_key = @splat(2) };
        }
        pub fn sign_namespaced(
            _: *const SecretKey,
            _: []const u8,
            _: []const u8,
            _: ?*const [32]u8,
        ) scheme.signature.Error!Signature {
            return error.UnsupportedAlgorithm;
        }
        pub fn verify_namespaced(
            _: *const PublicKey,
            _: []const u8,
            _: []const u8,
            _: *const Signature,
        ) bool {
            return false;
        }
        pub fn public_key_to_address(_: *const PublicKey) [20]u8 {
            return @splat(0);
        }
        pub fn public_key_fingerprint(_: *const PublicKey) [32]u8 {
            return @splat(0);
        }
    };
    const dummy_kp = DummyStateful.keygen_deterministic(&@as([32]u8, @splat(0)));
    var dummy_sig: DummyStateful.Signature = undefined;
    try testing.expectError(
        error.UnsupportedAlgorithm,
        sign_envelope(DummyStateful, 8453, @splat(0x44), da, payload, &dummy_kp, null, &dummy_sig),
    );
}

test "pq_frame: public_key_fingerprint is algorithm-bound" {
    const raw_pk = "identical-public-key-material-across-algorithms";
    const fp_44 = public_key_fingerprint(.ml_dsa_44, raw_pk);
    const fp_87 = public_key_fingerprint(.ml_dsa_87, raw_pk);
    try testing.expect(!std.mem.eql(u8, &fp_44, &fp_87));

    var h = shake.Sha3_256.Hasher.init();
    h.update("needlefish-pk-fp-v1:");
    h.update(&[_]u8{@backingInt(AlgorithmId.ml_dsa_87)});
    h.update(raw_pk);
    try testing.expectEqualSlices(u8, &h.final(), &fp_87);
}
