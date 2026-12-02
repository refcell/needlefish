//! Post-quantum libp2p peer identity using CNSA 2.0 ML-DSA-87 (FIPS 204).
//!
//! Extends libp2p's classical secp256k1 identity with a quantum-resistant ML-DSA-87 keypair
//! that signs both the Noise X25519 static public key and the running XXhfs handshake
//! transcript hash (covering ephemeral X25519 + ML-KEM-1024 exchanges).
//!
//! Wire payload (`NoisePqHandshakePayload`) extends libp2p `NoiseHandshakePayload`:
//!   - field 1 (bytes): classical secp256k1 protobuf `PublicKey` (37 B)
//!   - field 2 (bytes): classical secp256k1 DER signature (<= 72 B)
//!   - field 5 (bytes): ML-DSA-87 public key (2592 B)
//!   - field 6 (bytes): ML-DSA-87 signature (4627 B) over static key + transcript binding

const std = @import("std");
const assert = std.debug.assert;
const pq = @import("../../../common/crypto/pq/root.zig");
const hex = @import("../../../common/primitives/hex.zig");
const identity = @import("identity.zig");
const noise = @import("noise.zig");
const protobuf = @import("protobuf.zig");
const peer_id = @import("../peers/peer_id.zig");
const varint = @import("../peers/varint.zig");

const PeerId = peer_id.PeerId;
const MlDsa87 = pq.MlDsa87;

pub const KeyPair = MlDsa87.KeyPair;
pub const PublicKey = MlDsa87.PublicKey;
pub const SecretKey = MlDsa87.SecretKey;
pub const Signature = MlDsa87.Signature;
pub const Seed = [MlDsa87.seed_length]u8;

pub const public_key_length: usize = MlDsa87.public_key_length;
pub const secret_key_length: usize = MlDsa87.secret_key_length;
pub const signature_length: usize = MlDsa87.signature_length;
pub const seed_length: usize = MlDsa87.seed_length;

pub const seed_derivation_domain = "needlefish-libp2p-pq-identity-v1:";
pub const signature_context = "needlefish-noise-pq-v1";
pub const static_binding_prefix = "noise-libp2p-pq-static-key-v1:";

pub const binding_message_length =
    static_binding_prefix.len + noise.key_length + noise.hash_length;

const field_identity_key: u32 = 1;
const field_identity_sig: u32 = 2;
const field_pq_public_key: u32 = 5;
const field_pq_signature: u32 = 6;

/// Exact worst-case encoded size of `NoisePqHandshakePayload`.
pub const local_payload_length_max: usize =
    (1 + varint.encoded_length(identity.public_key_protobuf_length) +
        identity.public_key_protobuf_length) +
    (1 + varint.encoded_length(identity.signature_length_max) +
        identity.signature_length_max) +
    (1 + varint.encoded_length(public_key_length) + public_key_length) +
    (1 + varint.encoded_length(signature_length) + signature_length);

comptime {
    assert(public_key_length == 2592);
    assert(secret_key_length == 4896);
    assert(signature_length == 4627);
    assert(seed_length == 32);
    assert(binding_message_length == 94);
    assert(signature_context.len <= MlDsa87.context_length_max);
    assert(local_payload_length_max == 7338);
}

pub const Error = error{
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidHex,
};

/// Derives a deterministic 32-byte ML-DSA-87 seed from the node's classical secp256k1 secret.
/// Domain-separated with SHA3-256 so existing nodes gain a stable PQ identity automatically.
pub fn derive_seed_from_secp256k1(secret: [32]u8) Seed {
    assert(secret.len == 32);
    var hasher = pq.Sha3_256.Hasher.init();
    hasher.update(seed_derivation_domain);
    hasher.update(&secret);
    const derived = hasher.final();
    assert(derived.len == seed_length);
    return derived;
}

/// Generates an ML-DSA-87 keypair deterministically from a 32-byte seed.
pub fn keypair_from_seed(seed: *const Seed) KeyPair {
    assert(seed.len == seed_length);
    const kp = MlDsa87.keygen_deterministic(seed);
    assert(kp.public_key.len == public_key_length);
    assert(kp.secret_key.len == secret_key_length);
    return kp;
}

/// Parses a 64-hex-char (optional `0x` prefix) 32-byte PQ identity seed.
pub fn parse_seed_hex(text: []const u8) error{InvalidHex}!Seed {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    assert(trimmed.len <= text.len);
    const seed = hex.decode_array(seed_length, trimmed) catch return error.InvalidHex;
    assert(seed.len == seed_length);
    return seed;
}

/// Builds `"noise-libp2p-pq-static-key-v1:" || static_pub || transcript_hash`.
pub fn binding_message(
    static_pub: [noise.key_length]u8,
    transcript_hash: [noise.hash_length]u8,
) [binding_message_length]u8 {
    assert(static_pub.len == noise.key_length);
    assert(transcript_hash.len == noise.hash_length);
    var message: [binding_message_length]u8 = undefined;
    @memcpy(message[0..static_binding_prefix.len], static_binding_prefix);
    @memcpy(message[static_binding_prefix.len..][0..noise.key_length], &static_pub);
    @memcpy(
        message[static_binding_prefix.len + noise.key_length ..][0..noise.hash_length],
        &transcript_hash,
    );
    return message;
}

/// Signs the static key + transcript binding with ML-DSA-87 under `signature_context`.
pub fn sign_static_binding(
    secret_key: *const SecretKey,
    static_pub: [noise.key_length]u8,
    transcript_hash: [noise.hash_length]u8,
) Error!Signature {
    assert(secret_key.len == secret_key_length);
    const message = binding_message(static_pub, transcript_hash);
    const sig = MlDsa87.sign_with_context(secret_key, &message, signature_context, null) catch {
        return error.InvalidSecretKey;
    };
    assert(sig.len == signature_length);
    return sig;
}

/// Verifies an ML-DSA-87 signature over the static key + transcript binding.
pub fn verify_static_binding(
    public_key: *const PublicKey,
    static_pub: [noise.key_length]u8,
    transcript_hash: [noise.hash_length]u8,
    signature: *const Signature,
) bool {
    assert(public_key.len == public_key_length);
    assert(signature.len == signature_length);
    const message = binding_message(static_pub, transcript_hash);
    return MlDsa87.verify_with_context(public_key, &message, signature, signature_context);
}

/// Hybrid `NoisePqHandshakePayload` protobuf encoder and verifier.
pub const NoisePqHandshakePayload = struct {
    /// Encodes classical + PQ identity fields into `output`.
    pub fn encode(
        output: []u8,
        classical_key_protobuf: []const u8,
        classical_signature: []const u8,
        pq_public_key: *const PublicKey,
        pq_signature: *const Signature,
    ) []const u8 {
        assert(output.len >= local_payload_length_max);
        assert(classical_key_protobuf.len == identity.public_key_protobuf_length);
        assert(classical_signature.len <= identity.signature_length_max);
        var writer = protobuf.Writer.init(output);
        writer.write_bytes_field(field_identity_key, classical_key_protobuf);
        writer.write_bytes_field(field_identity_sig, classical_signature);
        writer.write_bytes_field(field_pq_public_key, pq_public_key);
        writer.write_bytes_field(field_pq_signature, pq_signature);
        assert(writer.length <= local_payload_length_max);
        return writer.written();
    }

    /// Parses and verifies both classical secp256k1 and ML-DSA-87 identity bindings.
    pub fn verify(
        payload: []const u8,
        remote_static: [noise.key_length]u8,
        transcript_hash: [noise.hash_length]u8,
        remote_pq_public_key_out: *PublicKey,
    ) noise.Error!PeerId {
        assert(remote_static.len == noise.key_length);
        assert(transcript_hash.len == noise.hash_length);
        const fields = try parse_fields(payload);
        const classical_key = identity.decode_public_key(fields.identity_key) catch |err| {
            return switch (err) {
                error.UnsupportedKeyType => error.UnsupportedKeyType,
                else => error.InvalidPayload,
            };
        };
        const classical_msg = classical_signed_message(remote_static);
        if (!identity.verify(classical_key, &classical_msg, fields.identity_sig)) {
            return error.InvalidSignature;
        }
        const pq_pk: *const PublicKey = fields.pq_public_key[0..public_key_length];
        const pq_sig: *const Signature = fields.pq_signature[0..signature_length];
        if (!verify_static_binding(pq_pk, remote_static, transcript_hash, pq_sig)) {
            return error.InvalidSignature;
        }
        remote_pq_public_key_out.* = pq_pk.*;
        const remote = peer_id.from_public_key(classical_key);
        assert(remote.secp256k1_public_key() != null);
        return remote;
    }
};

const ParsedFields = struct {
    identity_key: []const u8,
    identity_sig: []const u8,
    pq_public_key: []const u8,
    pq_signature: []const u8,
};

fn parse_fields(payload: []const u8) noise.Error!ParsedFields {
    var reader = protobuf.Reader.init(payload);
    var identity_key: ?[]const u8 = null;
    var identity_sig: ?[]const u8 = null;
    var pq_public_key: ?[]const u8 = null;
    var pq_signature: ?[]const u8 = null;
    // Each protobuf field consumes at least 2 bytes, bounding the loop by `payload.len / 2`.
    while (reader.next() catch return error.InvalidPayload) |field| {
        switch (field.number) {
            field_identity_key => {
                if (field.wire_type != .bytes) return error.InvalidPayload;
                identity_key = field.bytes;
            },
            field_identity_sig => {
                if (field.wire_type != .bytes) return error.InvalidPayload;
                identity_sig = field.bytes;
            },
            field_pq_public_key => {
                if (field.wire_type != .bytes) return error.InvalidPayload;
                pq_public_key = field.bytes;
            },
            field_pq_signature => {
                if (field.wire_type != .bytes) return error.InvalidPayload;
                pq_signature = field.bytes;
            },
            else => {}, // Extensions or future fields are ignored per protobuf rules.
        }
    }
    const pq_pk = pq_public_key orelse return error.InvalidPayload;
    const pq_sig = pq_signature orelse return error.InvalidPayload;
    if (pq_pk.len != public_key_length or pq_sig.len != signature_length) {
        return error.InvalidPayload;
    }
    assert(pq_pk.len == public_key_length and pq_sig.len == signature_length);
    return .{
        .identity_key = identity_key orelse return error.InvalidPayload,
        .identity_sig = identity_sig orelse return error.InvalidPayload,
        .pq_public_key = pq_pk,
        .pq_signature = pq_sig,
    };
}

fn classical_signed_message(
    static_public: [noise.key_length]u8,
) [noise.signature_prefix.len + noise.key_length]u8 {
    assert(static_public.len == noise.key_length);
    var message: [noise.signature_prefix.len + noise.key_length]u8 = undefined;
    @memcpy(message[0..noise.signature_prefix.len], noise.signature_prefix);
    @memcpy(message[noise.signature_prefix.len..], &static_public);
    assert(message.len == 56);
    return message;
}
