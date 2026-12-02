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

pub const signature_context = "needlefish-noise-pq-v1";
pub const static_binding_prefix = "noise-libp2p-pq-static-key-v1:";

pub const Fingerprint = [32]u8;

pub const binding_message_length =
    static_binding_prefix.len + noise.key_length + noise.hash_length + @sizeOf(identity.PublicKey);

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
    assert(@sizeOf(identity.PublicKey) == 33);
    assert(binding_message_length == 127);
    assert(signature_context.len <= MlDsa87.context_length_max);
    assert(local_payload_length_max == 7338);
}

pub const Error = error{
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidHex,
};

/// Computes the SHA3-256 fingerprint of an ML-DSA-87 public key.
pub fn public_key_fingerprint(public_key: *const PublicKey) Fingerprint {
    assert(public_key.len == public_key_length);
    var hasher = pq.Sha3_256.Hasher.init();
    hasher.update(public_key);
    const digest = hasher.final();
    assert(digest.len == 32);
    return digest;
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

/// Builds `"noise-libp2p-pq-static-key-v1:" || static_pub || transcript_hash || classical_pub`.
pub fn binding_message(
    static_pub: [noise.key_length]u8,
    transcript_hash: [noise.hash_length]u8,
    classical_pub: identity.PublicKey,
) [binding_message_length]u8 {
    assert(static_pub.len == noise.key_length);
    assert(transcript_hash.len == noise.hash_length);
    assert(classical_pub[0] == 0x02 or classical_pub[0] == 0x03);
    var message: [binding_message_length]u8 = undefined;
    const off_static = static_binding_prefix.len;
    const off_hash = off_static + noise.key_length;
    const off_classical = off_hash + noise.hash_length;
    @memcpy(message[0..off_static], static_binding_prefix);
    @memcpy(message[off_static..off_hash], &static_pub);
    @memcpy(message[off_hash..off_classical], &transcript_hash);
    @memcpy(message[off_classical..], &classical_pub);
    return message;
}

/// Signs the static key + transcript + classical identity binding with ML-DSA-87.
pub fn sign_static_binding(
    secret_key: *const SecretKey,
    static_pub: [noise.key_length]u8,
    transcript_hash: [noise.hash_length]u8,
    classical_pub: identity.PublicKey,
) Error!Signature {
    assert(secret_key.len == secret_key_length);
    const message = binding_message(static_pub, transcript_hash, classical_pub);
    const sig = MlDsa87.sign_with_context(secret_key, &message, signature_context, null) catch {
        return error.InvalidSecretKey;
    };
    assert(sig.len == signature_length);
    return sig;
}

/// Verifies an ML-DSA-87 signature over static key + transcript + classical identity binding.
pub fn verify_static_binding(
    public_key: *const PublicKey,
    static_pub: [noise.key_length]u8,
    transcript_hash: [noise.hash_length]u8,
    classical_pub: identity.PublicKey,
    signature: *const Signature,
) bool {
    assert(public_key.len == public_key_length);
    assert(signature.len == signature_length);
    const message = binding_message(static_pub, transcript_hash, classical_pub);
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
        if (!verify_static_binding(pq_pk, remote_static, transcript_hash, classical_key, pq_sig)) {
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

pub const PinCheck = enum {
    ok,
    key_mismatch,
    downgrade_blocked,
};

/// Fixed-capacity zero-allocation peer PQ key pin table (explicit pins + TOFU).
///
/// Enforces two invariants on reconnect:
///   1. A peer pinned with ML-DSA-87 fingerprint F must present a key with fingerprint F.
///   2. A peer known to be PQ-capable must not silently downgrade to classical `/noise`.
pub const PqPinTable = struct {
    pub const capacity: usize = 256;
    /// TOFU pins expire after 24 hours so restarted peers without a persistent seed are not
    /// locked out forever; explicit `pin()` entries never expire.
    pub const tofu_ttl_ns: u64 = 24 * std.time.ns_per_hour;

    const Entry = struct {
        used: bool = false,
        explicit: bool = false,
        peer: PeerId = undefined,
        fingerprint: Fingerprint = @splat(0),
        /// Expiration timestamp for TOFU pins (0 means no expiration; explicit pins stay 0).
        expires_ns: u64 = 0,
    };

    entries: [capacity]Entry = @splat(.{}),
    count: u16 = 0,
    evict_cursor: u16 = 0,

    pub fn lookup(self: *const PqPinTable, peer: *const PeerId) ?Fingerprint {
        assert(self.count <= capacity);
        for (&self.entries) |*entry| {
            if (entry.used and entry.peer.eql(peer)) return entry.fingerprint;
        }
        return null;
    }

    /// Explicitly pins `peer` to `fingerprint`. Returns false only if all slots are explicit.
    pub fn pin(self: *PqPinTable, peer: PeerId, fingerprint: Fingerprint) bool {
        assert(self.count <= capacity);
        return self.upsert(peer, fingerprint, true, 0);
    }

    /// Explicitly pins `peer` to `public_key`'s SHA3-256 fingerprint.
    pub fn pin_public_key(self: *PqPinTable, peer: PeerId, public_key: *const PublicKey) bool {
        assert(public_key.len == public_key_length);
        return self.pin(peer, public_key_fingerprint(public_key));
    }

    /// Verifies `peer` against any existing pin, or records a TOFU pin on first PQ connection.
    pub fn check_and_pin(
        self: *PqPinTable,
        peer: PeerId,
        remote_pq_key: ?*const PublicKey,
    ) PinCheck {
        return self.check_and_pin_at(peer, remote_pq_key, 0);
    }

    /// Time-aware `check_and_pin`: expired TOFU pins are evicted on reconnect while explicit pins
    /// remain enforced indefinitely. `now_ns == 0` disables expiration (for deterministic tests).
    pub fn check_and_pin_at(
        self: *PqPinTable,
        peer: PeerId,
        remote_pq_key: ?*const PublicKey,
        now_ns: u64,
    ) PinCheck {
        assert(self.count <= capacity);
        const next_expiry: u64 = if (now_ns > 0) now_ns +| tofu_ttl_ns else 0;
        if (self.find_index(&peer)) |idx| {
            const entry = &self.entries[idx];
            const expired = !entry.explicit and entry.expires_ns != 0 and
                now_ns >= entry.expires_ns;
            if (!expired) {
                const pk = remote_pq_key orelse return .downgrade_blocked;
                const actual = public_key_fingerprint(pk);
                if (!std.crypto.timing_safe.eql(Fingerprint, actual, entry.fingerprint)) {
                    return .key_mismatch;
                }
                if (!entry.explicit and next_expiry != 0) entry.expires_ns = next_expiry;
                return .ok;
            }
            if (remote_pq_key) |pk| {
                entry.fingerprint = public_key_fingerprint(pk);
                entry.expires_ns = next_expiry;
            } else {
                entry.used = false;
                self.count -= 1;
            }
            return .ok;
        }
        if (remote_pq_key) |pk| {
            _ = self.upsert(peer, public_key_fingerprint(pk), false, next_expiry);
        }
        return .ok;
    }

    fn find_index(self: *const PqPinTable, peer: *const PeerId) ?usize {
        assert(self.count <= capacity);
        for (&self.entries, 0..) |*entry, idx| {
            if (entry.used and entry.peer.eql(peer)) return idx;
        }
        return null;
    }

    fn upsert(
        self: *PqPinTable,
        peer: PeerId,
        fingerprint: Fingerprint,
        explicit: bool,
        expires_ns: u64,
    ) bool {
        assert(self.count <= capacity);
        const pin_expiry: u64 = if (explicit) 0 else expires_ns;
        if (self.find_index(&peer)) |idx| {
            self.entries[idx].fingerprint = fingerprint;
            self.entries[idx].explicit = self.entries[idx].explicit or explicit;
            self.entries[idx].expires_ns = if (self.entries[idx].explicit) 0 else pin_expiry;
            return true;
        }
        for (&self.entries) |*entry| {
            if (!entry.used) {
                entry.* = .{
                    .used = true,
                    .explicit = explicit,
                    .peer = peer,
                    .fingerprint = fingerprint,
                    .expires_ns = pin_expiry,
                };
                self.count += 1;
                assert(self.count <= capacity);
                return true;
            }
        }
        var scanned: usize = 0;
        while (scanned < capacity) : (scanned += 1) {
            const idx: usize = self.evict_cursor;
            self.evict_cursor = @intCast((idx + 1) % capacity);
            if (!self.entries[idx].explicit) {
                self.entries[idx] = .{
                    .used = true,
                    .explicit = explicit,
                    .peer = peer,
                    .fingerprint = fingerprint,
                    .expires_ns = pin_expiry,
                };
                return true;
            }
        }
        return false;
    }
};

const testing = std.testing;

test "pq_identity: PqPinTable TOFU pins expire after TTL while explicit pins persist" {
    var table: PqPinTable = .{};
    const peer_tofu = PeerId{ .bytes = @splat(0x11), .length = 32 };
    const peer_explicit = PeerId{ .bytes = @splat(0x22), .length = 32 };
    const seed_a: Seed = @splat(0xaa);
    const seed_b: Seed = @splat(0xbb);
    const kp_a = keypair_from_seed(&seed_a);
    const kp_b = keypair_from_seed(&seed_b);

    const t0: u64 = 1_000_000_000;
    try testing.expectEqual(PinCheck.ok, table.check_and_pin_at(peer_tofu, &kp_a.public_key, t0));
    try testing.expectEqual(
        PinCheck.key_mismatch,
        table.check_and_pin_at(peer_tofu, &kp_b.public_key, t0 + 1),
    );
    try testing.expectEqual(
        PinCheck.downgrade_blocked,
        table.check_and_pin_at(peer_tofu, null, t0 + 1),
    );
    // After TTL expires, restarted peer with rotated PQ key is accepted and re-pinned.
    const after_ttl = t0 + PqPinTable.tofu_ttl_ns;
    try testing.expectEqual(
        PinCheck.ok,
        table.check_and_pin_at(peer_tofu, &kp_b.public_key, after_ttl),
    );
    try testing.expectEqual(
        PinCheck.key_mismatch,
        table.check_and_pin_at(peer_tofu, &kp_a.public_key, after_ttl + 1),
    );
    // Explicit pins never expire even far beyond TOFU TTL.
    try testing.expect(table.pin_public_key(peer_explicit, &kp_a.public_key));
    try testing.expectEqual(
        PinCheck.key_mismatch,
        table.check_and_pin_at(peer_explicit, &kp_b.public_key, after_ttl * 10),
    );
    try testing.expectEqual(
        PinCheck.downgrade_blocked,
        table.check_and_pin_at(peer_explicit, null, after_ttl * 10),
    );
}
