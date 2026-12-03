//! Composable Post-Quantum Consensus Discovery cryptography (`PqDisc(Kem, Signer)`) and
//! algorithm-agile Post-Quantum Ethereum Node Record (`PqEnr`).
//!
//! Replaces classical secp256k1 ECDH + ECDSA in `disc/crypto.zig` with generic post-quantum
//! `common.crypto.scheme` KEM and Signature traits, deriving `packet.zig`-compatible
//! AES-128-GCM session keys with zero heap allocation.
//!
//!   NodeId       = SHA3-256("needlefish-discv5-pq-node-id-v1:" || alg_id || id_public_key)
//!   SessionKeys  = SHAKE256("discovery v5 pq key agreement" || kem_id || shared_secret
//!                           || initiator_id || recipient_id || challenge_data || ct_hash)
//!                  -> initiator_key(16) || recipient_key(16) || session_id(32)
//!   id_proof     = Signer.sign_namespaced(sk, "discovery v5 pq identity proof",
//!                           challenge_data || kem_id || ct_hash || peer_id)
//!   PqEnr        = signed under namespace "needlefish-enr-v4-pq" across all record fields.

const std = @import("std");
const assert = std.debug.assert;
const pq = @import("../../../common/crypto/pq/root.zig");
const scheme = @import("../../../common/crypto/scheme/root.zig");
const disc_crypto = @import("crypto.zig");
const packet = @import("packet.zig");
const fuzz = @import("../../../testing/fuzz.zig");
const Prng = @import("../../../testing/prng.zig").Prng;

const Sha3_256 = pq.Sha3_256;
const Shake256 = pq.Shake256;
const AlgorithmId = scheme.AlgorithmId;
const KemId = scheme.KemId;
const DynamicVerifier = scheme.DynamicVerifier;

pub const node_id_prefix = "needlefish-discv5-pq-node-id-v1:";
pub const kdf_info_text = "discovery v5 pq key agreement";
pub const id_signature_namespace = "discovery v5 pq identity proof";
pub const enr_namespace = "needlefish-enr-v4-pq";

pub const enr_magic: [4]u8 = "PQNR".*;
pub const enr_version: u8 = 1;
pub const challenge_length: usize = disc_crypto.challenge_length;

pub const id_public_key_length_max: usize =
    scheme.signature.HybridSecp256k1MlDsa87.public_key_length;
pub const kem_public_key_length_max: usize =
    scheme.kem.X25519MlKem1024.public_key_length;
pub const signature_length_max: usize =
    scheme.signature.HybridSecp256k1MlDsa87.signature_length;

const enr_flag_ip4: u8 = 0x01;
const enr_flag_udp: u8 = 0x02;
const enr_flag_tcp: u8 = 0x04;
const enr_flag_opstack: u8 = 0x08;
const enr_flags_mask: u8 = enr_flag_ip4 | enr_flag_udp | enr_flag_tcp | enr_flag_opstack;

pub const enr_content_length_max: usize =
    4 + 1 + 1 + 1 + 1 + 8 + 4 + 2 + 2 + 8 + 6 +
    id_public_key_length_max + kem_public_key_length_max;
pub const enr_encoded_length_max: usize = enr_content_length_max + signature_length_max;

pub const Error = error{
    InvalidPublicKey,
    InvalidSecretKey,
    InvalidSignature,
    InvalidCiphertext,
    InvalidChallenge,
    InvalidHandshake,
    InvalidEnr,
    UnsupportedAlgorithm,
    UnsupportedKem,
    BufferTooSmall,
};

comptime {
    assert(challenge_length == 63);
    assert(id_signature_namespace.len <= scheme.signature.namespace_length_max);
    assert(enr_namespace.len <= scheme.signature.namespace_length_max);
    assert(enr_encoded_length_max == 8955);
}

/// Discv5 PQ session keys compatible with `disc/packet.zig` AES-128-GCM encryption.
pub const SessionKeys = struct {
    initiator_key: packet.Key,
    recipient_key: packet.Key,
    session_id: [32]u8,

    pub fn to_disc_keys(self: SessionKeys) disc_crypto.SessionKeys {
        assert(self.initiator_key.len == packet.key_length);
        assert(self.recipient_key.len == packet.key_length);
        return .{
            .initiator_key = self.initiator_key,
            .recipient_key = self.recipient_key,
        };
    }
};

/// Optional metadata fields carried inside an algorithm-agile `PqEnr`.
pub const EnrFields = struct {
    seq: u64 = 1,
    ip4: ?[4]u8 = null,
    udp: ?u16 = null,
    tcp: ?u16 = null,
    opstack_chain_id: ?u64 = null,
};

/// Derives a 32-byte PQ `packet.NodeId` from any post-quantum `AlgorithmId` and public key.
pub fn node_id_from_raw(alg_id: AlgorithmId, id_public_key: []const u8) Error!packet.NodeId {
    if (!alg_id.is_post_quantum() or alg_id.is_stateful()) return error.UnsupportedAlgorithm;
    if (id_public_key.len != alg_id.public_key_length()) return error.InvalidPublicKey;
    var hasher = Sha3_256.Hasher.init();
    hasher.update(node_id_prefix);
    hasher.update(&[_]u8{@backingInt(alg_id)});
    hasher.update(id_public_key);
    const digest = hasher.final();
    assert(digest.len == 32);
    assert(id_public_key.len == alg_id.public_key_length());
    return digest;
}

/// Validates a raw static KEM public key for any registered `KemId`.
pub fn validate_kem_public_key(kem_id: KemId, public_key: []const u8) Error!void {
    if (public_key.len != kem_id.public_key_length()) return error.InvalidPublicKey;
    const res = switch (kem_id) {
        .ml_kem_512 => scheme.kem.MlKem512.validate_public_key(
            public_key[0..scheme.kem.MlKem512.public_key_length],
        ),
        .ml_kem_768 => scheme.kem.MlKem768.validate_public_key(
            public_key[0..scheme.kem.MlKem768.public_key_length],
        ),
        .ml_kem_1024 => scheme.kem.MlKem1024.validate_public_key(
            public_key[0..scheme.kem.MlKem1024.public_key_length],
        ),
        .xwing => scheme.kem.XWing.validate_public_key(
            public_key[0..scheme.kem.XWing.public_key_length],
        ),
        .x25519_ml_kem_1024 => scheme.kem.X25519MlKem1024.validate_public_key(
            public_key[0..scheme.kem.X25519MlKem1024.public_key_length],
        ),
    };
    res catch return error.InvalidPublicKey;
    assert(public_key.len == kem_id.public_key_length());
}

/// Algorithm-agile Post-Quantum Ethereum Node Record (`PqEnr`), zero heap allocation.
pub const PqEnr = struct {
    seq: u64 = 1,
    alg_id: AlgorithmId,
    kem_id: KemId,
    ip4: ?[4]u8 = null,
    udp: ?u16 = null,
    tcp: ?u16 = null,
    opstack_chain_id: ?u64 = null,
    id_public_key_buf: [id_public_key_length_max]u8 = @splat(0),
    id_public_key_len: u16 = 0,
    static_kem_public_key_buf: [kem_public_key_length_max]u8 = @splat(0),
    static_kem_public_key_len: u16 = 0,
    signature_buf: [signature_length_max]u8 = @splat(0),
    signature_len: u16 = 0,

    pub fn id_public_key(self: *const PqEnr) []const u8 {
        assert(self.id_public_key_len <= id_public_key_length_max);
        assert(self.id_public_key_len > 0);
        return self.id_public_key_buf[0..self.id_public_key_len];
    }

    pub fn static_kem_public_key(self: *const PqEnr) []const u8 {
        assert(self.static_kem_public_key_len <= kem_public_key_length_max);
        assert(self.static_kem_public_key_len > 0);
        return self.static_kem_public_key_buf[0..self.static_kem_public_key_len];
    }

    pub fn signature(self: *const PqEnr) []const u8 {
        assert(self.signature_len <= signature_length_max);
        assert(self.signature_len > 0);
        return self.signature_buf[0..self.signature_len];
    }

    pub fn node_id(self: *const PqEnr) Error!packet.NodeId {
        assert(self.id_public_key_len <= id_public_key_length_max);
        return node_id_from_raw(self.alg_id, self.id_public_key_buf[0..self.id_public_key_len]);
    }

    /// Encodes the signed body (everything preceding the signature bytes) into `output`.
    fn optional_fields_meta(self: *const PqEnr) struct { flags: u8, length: usize } {
        var flags: u8 = 0;
        var length: usize = 0;
        if (self.ip4 != null) {
            flags |= enr_flag_ip4;
            length += 4;
        }
        if (self.udp != null) {
            flags |= enr_flag_udp;
            length += 2;
        }
        if (self.tcp != null) {
            flags |= enr_flag_tcp;
            length += 2;
        }
        if (self.opstack_chain_id != null) {
            flags |= enr_flag_opstack;
            length += 8;
        }
        assert((flags & ~enr_flags_mask) == 0);
        assert(length <= 16);
        return .{ .flags = flags, .length = length };
    }

    fn write_optional_fields(self: *const PqEnr, output: []u8, pos_in: usize) usize {
        var pos = pos_in;
        if (self.ip4) |ip| {
            output[pos..][0..4].* = ip;
            pos += 4;
        }
        if (self.udp) |port| {
            std.mem.writeInt(u16, output[pos..][0..2], port, .big);
            pos += 2;
        }
        if (self.tcp) |port| {
            std.mem.writeInt(u16, output[pos..][0..2], port, .big);
            pos += 2;
        }
        if (self.opstack_chain_id) |chain_id| {
            std.mem.writeInt(u64, output[pos..][0..8], chain_id, .big);
            pos += 8;
        }
        assert(pos >= pos_in and pos <= output.len);
        return pos;
    }

    pub fn encode_signed_content(self: *const PqEnr, output: []u8) Error![]const u8 {
        if (!self.alg_id.is_post_quantum() or self.alg_id.is_stateful()) {
            return error.UnsupportedAlgorithm;
        }
        const pk_len = self.alg_id.public_key_length();
        const kem_len = self.kem_id.public_key_length();
        const sig_len = self.alg_id.signature_length();
        if (self.id_public_key_len != pk_len) return error.InvalidPublicKey;
        if (self.static_kem_public_key_len != kem_len) return error.InvalidPublicKey;

        const meta = self.optional_fields_meta();
        const total = 16 + meta.length + 6 + pk_len + kem_len;
        if (output.len < total) return error.BufferTooSmall;

        output[0..4].* = enr_magic;
        output[4] = enr_version;
        output[5] = @backingInt(self.alg_id);
        output[6] = @backingInt(self.kem_id);
        output[7] = meta.flags;
        std.mem.writeInt(u64, output[8..16], self.seq, .big);
        var pos = self.write_optional_fields(output, 16);
        std.mem.writeInt(u16, output[pos..][0..2], @intCast(pk_len), .big);
        std.mem.writeInt(u16, output[pos + 2 ..][0..2], @intCast(kem_len), .big);
        std.mem.writeInt(u16, output[pos + 4 ..][0..2], @intCast(sig_len), .big);
        pos += 6;
        @memcpy(output[pos..][0..pk_len], self.id_public_key_buf[0..pk_len]);
        pos += pk_len;
        @memcpy(output[pos..][0..kem_len], self.static_kem_public_key_buf[0..kem_len]);
        pos += kem_len;
        assert(pos == total);
        assert(total <= enr_content_length_max);
        return output[0..pos];
    }

    /// Encodes the full signed `PqEnr` into `output`.
    pub fn encode(self: *const PqEnr, output: []u8) Error![]const u8 {
        const sig_len = self.alg_id.signature_length();
        if (self.signature_len != sig_len) return error.InvalidSignature;
        const content = try self.encode_signed_content(output);
        if (output.len < content.len + sig_len) return error.BufferTooSmall;
        @memcpy(output[content.len..][0..sig_len], self.signature_buf[0..sig_len]);
        const total = content.len + sig_len;
        assert(total <= enr_encoded_length_max);
        assert(total > content.len);
        return output[0..total];
    }

    /// Validates the static KEM public key and verifies the record signature dynamically.
    pub fn verify(self: *const PqEnr) Error!void {
        if (!self.alg_id.is_post_quantum() or self.alg_id.is_stateful()) {
            return error.UnsupportedAlgorithm;
        }
        if (self.id_public_key_len != self.alg_id.public_key_length()) {
            return error.InvalidPublicKey;
        }
        if (self.signature_len != self.alg_id.signature_length()) {
            return error.InvalidSignature;
        }
        try validate_kem_public_key(
            self.kem_id,
            self.static_kem_public_key_buf[0..self.static_kem_public_key_len],
        );
        var content_buf: [enr_content_length_max]u8 = undefined;
        const content = try self.encode_signed_content(&content_buf);
        const ok = DynamicVerifier.verify(
            self.alg_id,
            self.id_public_key_buf[0..self.id_public_key_len],
            enr_namespace,
            content,
            self.signature_buf[0..self.signature_len],
        ) catch return error.InvalidSignature;
        if (!ok) return error.InvalidSignature;
        assert(ok and content.len > 0);
    }

    fn parse_optional_fields(
        enr: *PqEnr,
        flags: u8,
        bytes: []const u8,
        pos_in: usize,
    ) Error!usize {
        var pos = pos_in;
        if ((flags & enr_flag_ip4) != 0) {
            if (bytes.len - pos < 4) return error.InvalidEnr;
            enr.ip4 = bytes[pos..][0..4].*;
            pos += 4;
        }
        if ((flags & enr_flag_udp) != 0) {
            if (bytes.len - pos < 2) return error.InvalidEnr;
            enr.udp = std.mem.readInt(u16, bytes[pos..][0..2], .big);
            pos += 2;
        }
        if ((flags & enr_flag_tcp) != 0) {
            if (bytes.len - pos < 2) return error.InvalidEnr;
            enr.tcp = std.mem.readInt(u16, bytes[pos..][0..2], .big);
            pos += 2;
        }
        if ((flags & enr_flag_opstack) != 0) {
            if (bytes.len - pos < 8) return error.InvalidEnr;
            enr.opstack_chain_id = std.mem.readInt(u64, bytes[pos..][0..8], .big);
            pos += 8;
        }
        assert(pos >= pos_in and pos <= bytes.len);
        return pos;
    }

    /// Decodes, validates the KEM public key, and verifies the signature of a wire `PqEnr`.
    pub fn decode(bytes: []const u8) Error!PqEnr {
        if (bytes.len < 22 or bytes.len > enr_encoded_length_max) return error.InvalidEnr;
        if (!std.mem.eql(u8, bytes[0..4], &enr_magic)) return error.InvalidEnr;
        if (bytes[4] != enr_version) return error.InvalidEnr;

        const alg_id = AlgorithmId.from_byte(bytes[5]) orelse return error.UnsupportedAlgorithm;
        if (!alg_id.is_post_quantum() or alg_id.is_stateful()) return error.UnsupportedAlgorithm;
        const kem_id = KemId.from_byte(bytes[6]) orelse return error.UnsupportedKem;
        const flags = bytes[7];
        if ((flags & ~enr_flags_mask) != 0) return error.InvalidEnr;

        var enr: PqEnr = .{
            .seq = std.mem.readInt(u64, bytes[8..16], .big),
            .alg_id = alg_id,
            .kem_id = kem_id,
        };
        var pos = try parse_optional_fields(&enr, flags, bytes, 16);
        if (bytes.len - pos < 6) return error.InvalidEnr;
        const pk_len = std.mem.readInt(u16, bytes[pos..][0..2], .big);
        const kem_len = std.mem.readInt(u16, bytes[pos + 2 ..][0..2], .big);
        const sig_len = std.mem.readInt(u16, bytes[pos + 4 ..][0..2], .big);
        pos += 6;

        if (pk_len != alg_id.public_key_length()) return error.InvalidPublicKey;
        if (kem_len != kem_id.public_key_length()) return error.InvalidPublicKey;
        if (sig_len != alg_id.signature_length()) return error.InvalidSignature;
        if (bytes.len != pos + pk_len + kem_len + sig_len) return error.InvalidEnr;

        @memcpy(enr.id_public_key_buf[0..pk_len], bytes[pos..][0..pk_len]);
        enr.id_public_key_len = pk_len;
        pos += pk_len;
        @memcpy(enr.static_kem_public_key_buf[0..kem_len], bytes[pos..][0..kem_len]);
        enr.static_kem_public_key_len = kem_len;
        pos += kem_len;
        @memcpy(enr.signature_buf[0..sig_len], bytes[pos..][0..sig_len]);
        enr.signature_len = sig_len;

        try enr.verify();
        assert(pos + sig_len == bytes.len);
        assert(enr.id_public_key_len == alg_id.public_key_length());
        return enr;
    }
};

/// Composable Post-Quantum discv5 cryptography over any PQ `Kem` and `Signer` traits.
pub fn PqDisc(comptime Kem: type, comptime Signer: type) type {
    comptime {
        scheme.kem.validate(Kem);
        scheme.signature.validate(Signer);
        assert(Kem.is_post_quantum and Signer.is_post_quantum);
        assert(Signer.public_key_length <= id_public_key_length_max);
        assert(Signer.signature_length <= signature_length_max);
        assert(Kem.public_key_length <= kem_public_key_length_max);
    }

    return struct {
        pub const KemScheme = Kem;
        pub const SignatureScheme = Signer;
        pub const kem_id: KemId = Kem.kem_id;
        pub const algorithm_id: AlgorithmId = Signer.algorithm_id;

        const id_proof_message_length: usize = challenge_length + 1 + 32 + 32;

        pub const request_wire_length: usize =
            2 + Kem.ciphertext_length + Signer.public_key_length + Signer.signature_length;
        pub const response_wire_length: usize =
            2 + Signer.public_key_length + Signer.signature_length;

        pub const HandshakeRequest = struct {
            kem_id: KemId,
            alg_id: AlgorithmId,
            ciphertext: Kem.Ciphertext,
            initiator_id_pk: Signer.PublicKey,
            id_proof: Signer.Signature,
        };

        pub const HandshakeResponse = struct {
            kem_id: KemId,
            alg_id: AlgorithmId,
            recipient_id_pk: Signer.PublicKey,
            id_proof: Signer.Signature,
        };

        pub const PendingHandshake = struct {
            request: HandshakeRequest,
            keys: SessionKeys,
            initiator_id: packet.NodeId,
            recipient_id: packet.NodeId,
            ciphertext_hash: [32]u8,
        };

        pub const ResponderHandshake = struct {
            response: HandshakeResponse,
            keys: SessionKeys,
            initiator_id: packet.NodeId,
        };

        /// Computes the PQ `NodeId` for a typed `Signer.PublicKey`.
        pub fn node_id(public_key: *const Signer.PublicKey) packet.NodeId {
            assert(public_key.len == Signer.public_key_length);
            // Proof: comptime validated PQ Signer and exact public_key_length.
            const id = node_id_from_raw(algorithm_id, public_key) catch unreachable;
            assert(id.len == 32);
            return id;
        }

        /// Derives discv5 AES-128-GCM `SessionKeys` + `session_id` via SHAKE256.
        pub fn derive_session_keys(
            shared_secret: *const [scheme.kem.shared_secret_bytes]u8,
            initiator_id: packet.NodeId,
            recipient_id: packet.NodeId,
            challenge_data: []const u8,
            ciphertext_hash: *const [32]u8,
        ) Error!SessionKeys {
            if (challenge_data.len != challenge_length) return error.InvalidChallenge;
            var xof = Shake256.init();
            defer std.crypto.secureZero(u8, std.mem.asBytes(&xof));
            xof.update(kdf_info_text);
            xof.update(&[_]u8{@backingInt(kem_id)});
            xof.update(shared_secret);
            xof.update(&initiator_id);
            xof.update(&recipient_id);
            xof.update(challenge_data);
            xof.update(ciphertext_hash);

            var out: [64]u8 = undefined;
            defer std.crypto.secureZero(u8, &out);
            xof.squeeze(&out);

            const keys: SessionKeys = .{
                .initiator_key = out[0..16].*,
                .recipient_key = out[16..32].*,
                .session_id = out[32..64].*,
            };
            assert(keys.initiator_key.len == packet.key_length);
            assert(keys.recipient_key.len == packet.key_length);
            return keys;
        }

        fn build_id_proof_message(
            challenge_data: []const u8,
            ciphertext_hash: *const [32]u8,
            peer_id: packet.NodeId,
        ) Error![id_proof_message_length]u8 {
            if (challenge_data.len != challenge_length) return error.InvalidChallenge;
            var msg: [id_proof_message_length]u8 = undefined;
            @memcpy(msg[0..challenge_length], challenge_data);
            msg[challenge_length] = @backingInt(kem_id);
            @memcpy(msg[challenge_length + 1 ..][0..32], ciphertext_hash);
            @memcpy(msg[challenge_length + 33 ..][0..32], &peer_id);
            assert(msg.len == id_proof_message_length);
            assert(msg[challenge_length] == @backingInt(kem_id));
            return msg;
        }

        /// Signs a PQ discv5 identity proof over `challenge_data || kem_id || ct_hash || peer_id`.
        pub fn id_sign(
            secret_key: *const Signer.SecretKey,
            challenge_data: []const u8,
            ciphertext_hash: *const [32]u8,
            recipient_id: packet.NodeId,
            noise: ?*const [32]u8,
        ) Error!Signer.Signature {
            assert(secret_key.len == Signer.secret_key_length);
            const msg = try build_id_proof_message(challenge_data, ciphertext_hash, recipient_id);
            const sig = Signer.sign_namespaced(
                secret_key,
                id_signature_namespace,
                &msg,
                noise,
            ) catch return error.InvalidSecretKey;
            assert(sig.len == Signer.signature_length);
            return sig;
        }

        /// Verifies a PQ discv5 identity proof.
        pub fn id_verify(
            public_key: *const Signer.PublicKey,
            signature: *const Signer.Signature,
            challenge_data: []const u8,
            ciphertext_hash: *const [32]u8,
            recipient_id: packet.NodeId,
        ) bool {
            assert(public_key.len == Signer.public_key_length);
            assert(signature.len == Signer.signature_length);
            const msg = build_id_proof_message(
                challenge_data,
                ciphertext_hash,
                recipient_id,
            ) catch return false;
            return Signer.verify_namespaced(public_key, id_signature_namespace, &msg, signature);
        }

        /// Initiator step: validates recipient's static KEM key, encapsulates, signs `id_proof`,
        /// and derives `SessionKeys`.
        pub fn initiate_handshake(
            initiator_keypair: *const Signer.KeyPair,
            recipient_id: packet.NodeId,
            recipient_static_kem_pk: *const Kem.PublicKey,
            challenge_data: []const u8,
            encaps_seed: *const [Kem.encaps_seed_length]u8,
            sign_noise: ?*const [32]u8,
        ) Error!PendingHandshake {
            if (challenge_data.len != challenge_length) return error.InvalidChallenge;
            Kem.validate_public_key(recipient_static_kem_pk) catch return error.InvalidPublicKey;

            var enc = Kem.encaps_deterministic(recipient_static_kem_pk, encaps_seed) catch
                return error.InvalidPublicKey;
            defer std.crypto.secureZero(u8, &enc.shared_secret);

            const ct_hash = Sha3_256.hash(&enc.ciphertext);
            const init_id = node_id(&initiator_keypair.public_key);
            const proof = try id_sign(
                &initiator_keypair.secret_key,
                challenge_data,
                &ct_hash,
                recipient_id,
                sign_noise,
            );
            const keys = try derive_session_keys(
                &enc.shared_secret,
                init_id,
                recipient_id,
                challenge_data,
                &ct_hash,
            );
            assert(ct_hash.len == 32);
            assert(keys.session_id.len == 32);
            return .{
                .request = .{
                    .kem_id = kem_id,
                    .alg_id = algorithm_id,
                    .ciphertext = enc.ciphertext,
                    .initiator_id_pk = initiator_keypair.public_key,
                    .id_proof = proof,
                },
                .keys = keys,
                .initiator_id = init_id,
                .recipient_id = recipient_id,
                .ciphertext_hash = ct_hash,
            };
        }

        /// Responder step: verifies initiator's `id_proof`, decapsulates the KEM ciphertext,
        /// derives `SessionKeys`, and signs mutual-authentication response proof.
        pub fn respond_handshake(
            recipient_keypair: *const Signer.KeyPair,
            recipient_static_kem_sk: *const Kem.SecretKey,
            challenge_data: []const u8,
            request: *const HandshakeRequest,
            sign_noise: ?*const [32]u8,
        ) Error!ResponderHandshake {
            if (challenge_data.len != challenge_length) return error.InvalidChallenge;
            if (request.kem_id != kem_id) return error.UnsupportedKem;
            if (request.alg_id != algorithm_id) return error.UnsupportedAlgorithm;

            const init_id = node_id(&request.initiator_id_pk);
            const recip_id = node_id(&recipient_keypair.public_key);
            const ct_hash = Sha3_256.hash(&request.ciphertext);

            if (!id_verify(
                &request.initiator_id_pk,
                &request.id_proof,
                challenge_data,
                &ct_hash,
                recip_id,
            )) {
                return error.InvalidSignature;
            }

            var shared_secret = Kem.decaps(recipient_static_kem_sk, &request.ciphertext) catch
                return error.InvalidCiphertext;
            defer std.crypto.secureZero(u8, &shared_secret);

            const keys = try derive_session_keys(
                &shared_secret,
                init_id,
                recip_id,
                challenge_data,
                &ct_hash,
            );
            const resp_proof = try id_sign(
                &recipient_keypair.secret_key,
                challenge_data,
                &ct_hash,
                init_id,
                sign_noise,
            );
            assert(init_id.len == 32);
            assert(keys.initiator_key.len == packet.key_length);
            return .{
                .response = .{
                    .kem_id = kem_id,
                    .alg_id = algorithm_id,
                    .recipient_id_pk = recipient_keypair.public_key,
                    .id_proof = resp_proof,
                },
                .keys = keys,
                .initiator_id = init_id,
            };
        }

        /// Initiator completion: verifies responder's mutual-authentication proof and returns
        /// the verified `SessionKeys`.
        pub fn complete_handshake(
            pending: *const PendingHandshake,
            expected_recipient_pk: *const Signer.PublicKey,
            challenge_data: []const u8,
            response: *const HandshakeResponse,
        ) Error!SessionKeys {
            if (challenge_data.len != challenge_length) return error.InvalidChallenge;
            if (response.kem_id != kem_id) return error.UnsupportedKem;
            if (response.alg_id != algorithm_id) return error.UnsupportedAlgorithm;
            if (!std.crypto.timing_safe.eql(
                Signer.PublicKey,
                response.recipient_id_pk,
                expected_recipient_pk.*,
            )) {
                return error.InvalidPublicKey;
            }
            if (!id_verify(
                expected_recipient_pk,
                &response.id_proof,
                challenge_data,
                &pending.ciphertext_hash,
                pending.initiator_id,
            )) {
                return error.InvalidSignature;
            }
            assert(pending.keys.initiator_key.len == packet.key_length);
            assert(pending.keys.recipient_key.len == packet.key_length);
            return pending.keys;
        }

        /// Serializes a `HandshakeRequest` into wire bytes.
        pub fn encode_request(request: *const HandshakeRequest, output: []u8) Error![]const u8 {
            if (output.len < request_wire_length) return error.BufferTooSmall;
            output[0] = @backingInt(request.kem_id);
            output[1] = @backingInt(request.alg_id);
            const off_id = 2 + Kem.ciphertext_length;
            const off_sig = off_id + Signer.public_key_length;
            output[2..off_id].* = request.ciphertext;
            output[off_id..off_sig].* = request.initiator_id_pk;
            output[off_sig..request_wire_length].* = request.id_proof;
            assert(off_sig + Signer.signature_length == request_wire_length);
            assert(output[0] == @backingInt(request.kem_id));
            return output[0..request_wire_length];
        }

        /// Decodes a wire `HandshakeRequest`, enforcing exact length and suite IDs.
        pub fn decode_request(bytes: []const u8) Error!HandshakeRequest {
            if (bytes.len < 2) return error.InvalidHandshake;
            const wire_kem = KemId.from_byte(bytes[0]) orelse return error.UnsupportedKem;
            if (wire_kem != kem_id) return error.UnsupportedKem;
            const wire_alg = AlgorithmId.from_byte(bytes[1]) orelse
                return error.UnsupportedAlgorithm;
            if (wire_alg != algorithm_id) return error.UnsupportedAlgorithm;
            if (bytes.len != request_wire_length) return error.InvalidHandshake;
            const off_id = 2 + Kem.ciphertext_length;
            const off_sig = off_id + Signer.public_key_length;
            assert(off_sig + Signer.signature_length == bytes.len);
            assert(wire_kem == kem_id);
            return .{
                .kem_id = wire_kem,
                .alg_id = wire_alg,
                .ciphertext = bytes[2..off_id].*,
                .initiator_id_pk = bytes[off_id..off_sig].*,
                .id_proof = bytes[off_sig..request_wire_length].*,
            };
        }

        /// Serializes a `HandshakeResponse` into wire bytes.
        pub fn encode_response(response: *const HandshakeResponse, output: []u8) Error![]const u8 {
            if (output.len < response_wire_length) return error.BufferTooSmall;
            output[0] = @backingInt(response.kem_id);
            output[1] = @backingInt(response.alg_id);
            const off_sig = 2 + Signer.public_key_length;
            output[2..off_sig].* = response.recipient_id_pk;
            output[off_sig..response_wire_length].* = response.id_proof;
            assert(off_sig + Signer.signature_length == response_wire_length);
            assert(output[1] == @backingInt(response.alg_id));
            return output[0..response_wire_length];
        }

        /// Decodes a wire `HandshakeResponse`, enforcing exact length and suite IDs.
        pub fn decode_response(bytes: []const u8) Error!HandshakeResponse {
            if (bytes.len < 2) return error.InvalidHandshake;
            const wire_kem = KemId.from_byte(bytes[0]) orelse return error.UnsupportedKem;
            if (wire_kem != kem_id) return error.UnsupportedKem;
            const wire_alg = AlgorithmId.from_byte(bytes[1]) orelse
                return error.UnsupportedAlgorithm;
            if (wire_alg != algorithm_id) return error.UnsupportedAlgorithm;
            if (bytes.len != response_wire_length) return error.InvalidHandshake;
            const off_sig = 2 + Signer.public_key_length;
            assert(off_sig + Signer.signature_length == bytes.len);
            assert(wire_alg == algorithm_id);
            return .{
                .kem_id = wire_kem,
                .alg_id = wire_alg,
                .recipient_id_pk = bytes[2..off_sig].*,
                .id_proof = bytes[off_sig..response_wire_length].*,
            };
        }

        /// Builds and signs an algorithm-agile `PqEnr` for this `(Kem, Signer)` suite.
        pub fn sign_enr(
            id_keypair: *const Signer.KeyPair,
            static_kem_pk: *const Kem.PublicKey,
            fields: EnrFields,
            sign_noise: ?*const [32]u8,
        ) Error!PqEnr {
            Kem.validate_public_key(static_kem_pk) catch return error.InvalidPublicKey;
            var enr: PqEnr = .{
                .seq = fields.seq,
                .alg_id = algorithm_id,
                .kem_id = kem_id,
                .ip4 = fields.ip4,
                .udp = fields.udp,
                .tcp = fields.tcp,
                .opstack_chain_id = fields.opstack_chain_id,
            };
            @memcpy(
                enr.id_public_key_buf[0..Signer.public_key_length],
                &id_keypair.public_key,
            );
            enr.id_public_key_len = @intCast(Signer.public_key_length);
            @memcpy(
                enr.static_kem_public_key_buf[0..Kem.public_key_length],
                static_kem_pk,
            );
            enr.static_kem_public_key_len = @intCast(Kem.public_key_length);

            var content_buf: [enr_content_length_max]u8 = undefined;
            const content = try enr.encode_signed_content(&content_buf);
            const sig = Signer.sign_namespaced(
                &id_keypair.secret_key,
                enr_namespace,
                content,
                sign_noise,
            ) catch return error.InvalidSecretKey;
            @memcpy(enr.signature_buf[0..Signer.signature_length], &sig);
            enr.signature_len = @intCast(Signer.signature_length);
            assert(enr.id_public_key_len == Signer.public_key_length);
            assert(enr.signature_len == Signer.signature_length);
            return enr;
        }
    };
}

/// Alias matching `PqDiscCrypto(Kem, Signer)`.
pub const PqDiscCrypto = PqDisc;

/// CNSA 2.0 pure post-quantum discovery (ML-KEM-1024 + ML-DSA-87).
pub const Cnsa2Disc = PqDisc(scheme.kem.MlKem1024, scheme.signature.MlDsa87);

/// Hybrid CNSA 2.0 discovery (X25519+ML-KEM-1024 + secp256k1+ML-DSA-87).
pub const HybridCnsa2Disc = PqDisc(
    scheme.kem.X25519MlKem1024,
    scheme.signature.HybridSecp256k1MlDsa87,
);

/// Fast NIST Level 2/3 post-quantum discovery (ML-KEM-768 + ML-DSA-44).
pub const FastPqDisc = PqDisc(scheme.kem.MlKem768, scheme.signature.MlDsa44);

// --- Tests ---

const testing = std.testing;

fn fill_seed(comptime len: usize, base: u8) [len]u8 {
    var out: [len]u8 = undefined;
    for (&out, 0..) |*byte, idx| {
        byte.* = @truncate(idx *% 53 +% base);
    }
    return out;
}

fn verify_disc_packet_roundtrip(
    src_id: packet.NodeId,
    dest_id: packet.NodeId,
    key: packet.Key,
    payload: []const u8,
) !void {
    var wire: [packet.size_max]u8 = undefined;
    const encoded = try packet.encode(&wire, &.{
        .dest_id = dest_id,
        .masking_iv = fill_seed(packet.masking_iv_length, 0x31),
        .nonce = fill_seed(packet.nonce_length, 0x41),
        .authdata = .{ .message = src_id },
        .plaintext = payload,
        .key = key,
    });
    var decoded: packet.Decoded = undefined;
    try packet.decode(&decoded, dest_id, encoded);
    var opened_buf: [packet.size_max]u8 = undefined;
    const opened = try packet.open_message(&decoded, key, &opened_buf);
    try testing.expectEqualSlices(u8, payload, opened);
}

fn verify_suite_enr(
    comptime Suite: type,
    resp_id_kp: *const Suite.SignatureScheme.KeyPair,
    resp_kem_pk: *const Suite.KemScheme.PublicKey,
) !PqEnr {
    const enr = try Suite.sign_enr(resp_id_kp, resp_kem_pk, .{
        .seq = 77,
        .ip4 = .{ 10, 0, 0, 42 },
        .udp = 9000,
        .tcp = 9001,
        .opstack_chain_id = 8453,
    }, null);
    var enr_wire: [enr_encoded_length_max]u8 = undefined;
    const encoded_enr = try enr.encode(&enr_wire);
    const decoded_enr = try PqEnr.decode(encoded_enr);
    try decoded_enr.verify();
    try testing.expectEqual(@as(u64, 77), decoded_enr.seq);
    try testing.expectEqual(Suite.algorithm_id, decoded_enr.alg_id);
    try testing.expectEqual(Suite.kem_id, decoded_enr.kem_id);
    try testing.expectEqual([4]u8{ 10, 0, 0, 42 }, decoded_enr.ip4.?);
    try testing.expectEqual(@as(u16, 9000), decoded_enr.udp.?);
    try testing.expectEqual(@as(u16, 9001), decoded_enr.tcp.?);
    try testing.expectEqual(@as(u64, 8453), decoded_enr.opstack_chain_id.?);
    try testing.expectEqual(Suite.node_id(&resp_id_kp.public_key), try decoded_enr.node_id());
    return decoded_enr;
}

fn run_suite_enr_and_handshake(comptime Suite: type, tag: u8) !void {
    const Kem = Suite.KemScheme;
    const Signer = Suite.SignatureScheme;

    const init_id_seed = fill_seed(Signer.seed_length, tag +% 0x10);
    const resp_id_seed = fill_seed(Signer.seed_length, tag +% 0x20);
    const resp_kem_seed = fill_seed(Kem.seed_length, tag +% 0x30);
    const encaps_seed = fill_seed(Kem.encaps_seed_length, tag +% 0x40);
    const challenge = fill_seed(challenge_length, tag +% 0x50);

    const init_id_kp = Signer.keygen_deterministic(&init_id_seed);
    const resp_id_kp = Signer.keygen_deterministic(&resp_id_seed);
    const resp_kem_kp = Kem.keygen_deterministic(&resp_kem_seed);

    const decoded_enr = try verify_suite_enr(Suite, &resp_id_kp, &resp_kem_kp.public_key);
    const recip_id = try decoded_enr.node_id();
    const recip_kem_pk: *const Kem.PublicKey =
        decoded_enr.static_kem_public_key()[0..Kem.public_key_length];

    const pending = try Suite.initiate_handshake(
        &init_id_kp,
        recip_id,
        recip_kem_pk,
        &challenge,
        &encaps_seed,
        null,
    );
    var req_buf: [Suite.request_wire_length]u8 = undefined;
    const parsed_req = try Suite.decode_request(
        try Suite.encode_request(&pending.request, &req_buf),
    );
    const responded = try Suite.respond_handshake(
        &resp_id_kp,
        &resp_kem_kp.secret_key,
        &challenge,
        &parsed_req,
        null,
    );
    try testing.expectEqual(Suite.node_id(&init_id_kp.public_key), responded.initiator_id);

    var resp_buf: [Suite.response_wire_length]u8 = undefined;
    const parsed_resp = try Suite.decode_response(
        try Suite.encode_response(&responded.response, &resp_buf),
    );
    const completed_keys = try Suite.complete_handshake(
        &pending,
        &resp_id_kp.public_key,
        &challenge,
        &parsed_resp,
    );
    try testing.expectEqual(completed_keys, responded.keys);
    try testing.expectEqual(completed_keys.to_disc_keys(), responded.keys.to_disc_keys());

    try verify_disc_packet_roundtrip(
        pending.initiator_id,
        recip_id,
        completed_keys.initiator_key,
        "\x01ping-pq-discv5",
    );
    try verify_disc_packet_roundtrip(
        recip_id,
        pending.initiator_id,
        responded.keys.recipient_key,
        "\x02pong-pq-discv5",
    );
}

test "pq_crypto: comptime algorithm-swap proof across Cnsa2, HybridCnsa2, and FastPq" {
    const suites = .{ Cnsa2Disc, HybridCnsa2Disc, FastPqDisc };
    inline for (suites, 0..) |Suite, idx| {
        try run_suite_enr_and_handshake(Suite, @intCast(idx * 23 + 3));
    }
}

test "pq_crypto: tampering every PqEnr field fails decode and verify" {
    const Suite = FastPqDisc;
    const Kem = Suite.KemScheme;
    const Signer = Suite.SignatureScheme;

    const id_seed = fill_seed(Signer.seed_length, 0x15);
    const kem_seed = fill_seed(Kem.seed_length, 0x16);
    const id_kp = Signer.keygen_deterministic(&id_seed);
    const kem_kp = Kem.keygen_deterministic(&kem_seed);

    const enr = try Suite.sign_enr(&id_kp, &kem_kp.public_key, .{
        .seq = 9,
        .ip4 = .{ 192, 168, 1, 5 },
        .udp = 30303,
        .tcp = 30304,
        .opstack_chain_id = 84532,
    }, null);
    var wire: [enr_encoded_length_max]u8 = undefined;
    const encoded = try enr.encode(&wire);

    // Optional fields occupy bytes 16..32: ip4(16..20), udp(20..22), tcp(22..24), chain(24..32).
    // Lengths are at 32..38, id_pk at 38.., kem_pk after id_pk, signature at end.
    const off_id_pk: usize = 38;
    const off_kem_pk: usize = off_id_pk + Signer.public_key_length;
    const off_sig: usize = off_kem_pk + Kem.public_key_length;

    const cases = [_]struct { offset: usize, xor: u8, expected: Error }{
        .{ .offset = 0, .xor = 0x01, .expected = error.InvalidEnr }, // magic
        .{ .offset = 4, .xor = 0x01, .expected = error.InvalidEnr }, // version
        .{ .offset = 5, .xor = 0x01, .expected = error.InvalidPublicKey }, // alg_id mismatch
        .{ .offset = 5, .xor = 0xff, .expected = error.UnsupportedAlgorithm }, // unknown alg_id
        .{ .offset = 6, .xor = 0x01, .expected = error.InvalidPublicKey }, // kem_id mismatch
        .{ .offset = 6, .xor = 0xff, .expected = error.UnsupportedKem }, // unknown kem_id
        .{ .offset = 7, .xor = 0x80, .expected = error.InvalidEnr }, // unknown flag bit
        .{ .offset = 7, .xor = 0x01, .expected = error.InvalidPublicKey }, // drop ip4 flag
        .{ .offset = 15, .xor = 0x01, .expected = error.InvalidSignature }, // seq
        .{ .offset = 17, .xor = 0x01, .expected = error.InvalidSignature }, // ip4
        .{ .offset = 21, .xor = 0x01, .expected = error.InvalidSignature }, // udp
        .{ .offset = 23, .xor = 0x01, .expected = error.InvalidSignature }, // tcp
        .{ .offset = 31, .xor = 0x01, .expected = error.InvalidSignature }, // opstack_chain_id
        .{ .offset = off_id_pk + 3, .xor = 0x01, .expected = error.InvalidSignature }, // id_pk
        .{
            .offset = off_kem_pk + Kem.public_key_length - 1,
            .xor = 0x01,
            .expected = error.InvalidSignature,
        },
        .{ .offset = off_sig + 7, .xor = 0x01, .expected = error.InvalidSignature }, // signature
    };
    for (cases) |case| {
        var mutated: [enr_encoded_length_max]u8 = undefined;
        @memcpy(mutated[0..encoded.len], encoded);
        mutated[case.offset] ^= case.xor;
        try testing.expectError(case.expected, PqEnr.decode(mutated[0..encoded.len]));
    }

    // Invalid ML-KEM public key bytes inside ENR MUST fail with InvalidPublicKey.
    var bad_kem: [enr_encoded_length_max]u8 = undefined;
    @memcpy(bad_kem[0..encoded.len], encoded);
    @memset(bad_kem[off_kem_pk..][0..6], 0xff);
    try testing.expectError(error.InvalidPublicKey, PqEnr.decode(bad_kem[0..encoded.len]));

    // Truncated & trailing bytes rejected.
    try testing.expectError(error.InvalidEnr, PqEnr.decode(encoded[0 .. encoded.len - 1]));

    // In-memory mutation rejected by verify().
    var mutated_enr = enr;
    mutated_enr.seq += 1;
    try testing.expectError(error.InvalidSignature, mutated_enr.verify());
}

test "pq_crypto: tampering handshake, challenge_data, ciphertext, and id_proof fails" {
    const Suite = Cnsa2Disc;
    const Kem = Suite.KemScheme;
    const Signer = Suite.SignatureScheme;

    const init_id_seed = fill_seed(Signer.seed_length, 0x61);
    const resp_id_seed = fill_seed(Signer.seed_length, 0x62);
    const resp_kem_seed = fill_seed(Kem.seed_length, 0x63);
    const encaps_seed = fill_seed(Kem.encaps_seed_length, 0x64);
    const challenge = fill_seed(challenge_length, 0x65);

    const init_kp = Signer.keygen_deterministic(&init_id_seed);
    const resp_kp = Signer.keygen_deterministic(&resp_id_seed);
    const resp_kem_kp = Kem.keygen_deterministic(&resp_kem_seed);
    const recip_id = Suite.node_id(&resp_kp.public_key);

    const pending = try Suite.initiate_handshake(
        &init_kp,
        recip_id,
        &resp_kem_kp.public_key,
        &challenge,
        &encaps_seed,
        null,
    );

    // 1. Tampered challenge_data (wrong length & flipped bit).
    try testing.expectError(
        error.InvalidChallenge,
        Suite.respond_handshake(
            &resp_kp,
            &resp_kem_kp.secret_key,
            challenge[0..62],
            &pending.request,
            null,
        ),
    );
    var bad_challenge = challenge;
    bad_challenge[10] ^= 0x01;
    try testing.expectError(
        error.InvalidSignature,
        Suite.respond_handshake(
            &resp_kp,
            &resp_kem_kp.secret_key,
            &bad_challenge,
            &pending.request,
            null,
        ),
    );

    // 2. Tampered kem_id and alg_id.
    var bad_kem_req = pending.request;
    bad_kem_req.kem_id = .ml_kem_768;
    try testing.expectError(
        error.UnsupportedKem,
        Suite.respond_handshake(&resp_kp, &resp_kem_kp.secret_key, &challenge, &bad_kem_req, null),
    );
    var bad_alg_req = pending.request;
    bad_alg_req.alg_id = .ml_dsa_44;
    try testing.expectError(
        error.UnsupportedAlgorithm,
        Suite.respond_handshake(&resp_kp, &resp_kem_kp.secret_key, &challenge, &bad_alg_req, null),
    );

    // 3. Tampered ciphertext & id_proof & initiator_id_pk.
    var bad_ct_req = pending.request;
    bad_ct_req.ciphertext[0] ^= 0x80;
    try testing.expectError(
        error.InvalidSignature,
        Suite.respond_handshake(&resp_kp, &resp_kem_kp.secret_key, &challenge, &bad_ct_req, null),
    );
    var bad_proof_req = pending.request;
    bad_proof_req.id_proof[5] ^= 0x01;
    try testing.expectError(
        error.InvalidSignature,
        Suite.respond_handshake(
            &resp_kp,
            &resp_kem_kp.secret_key,
            &challenge,
            &bad_proof_req,
            null,
        ),
    );
    var bad_pk_req = pending.request;
    bad_pk_req.initiator_id_pk[5] ^= 0x01;
    try testing.expectError(
        error.InvalidSignature,
        Suite.respond_handshake(&resp_kp, &resp_kem_kp.secret_key, &challenge, &bad_pk_req, null),
    );

    // 4. Tampered response in complete_handshake.
    const responded = try Suite.respond_handshake(
        &resp_kp,
        &resp_kem_kp.secret_key,
        &challenge,
        &pending.request,
        null,
    );
    var bad_resp_proof = responded.response;
    bad_resp_proof.id_proof[0] ^= 0x01;
    try testing.expectError(
        error.InvalidSignature,
        Suite.complete_handshake(&pending, &resp_kp.public_key, &challenge, &bad_resp_proof),
    );
    var bad_resp_pk = responded.response;
    bad_resp_pk.recipient_id_pk[0] ^= 0x01;
    try testing.expectError(
        error.InvalidPublicKey,
        Suite.complete_handshake(&pending, &resp_kp.public_key, &challenge, &bad_resp_pk),
    );

    // 5. ML-KEM implicit rejection on tampered ct -> mismatched AES-GCM key.
    const implicit_ss = try Kem.decaps(&resp_kem_kp.secret_key, &bad_ct_req.ciphertext);
    const bad_ct_hash = Sha3_256.hash(&bad_ct_req.ciphertext);
    const bad_keys = try Suite.derive_session_keys(
        &implicit_ss,
        pending.initiator_id,
        recip_id,
        &challenge,
        &bad_ct_hash,
    );
    var wire: [packet.size_max]u8 = undefined;
    const encoded = try packet.encode(&wire, &.{
        .dest_id = recip_id,
        .masking_iv = fill_seed(packet.masking_iv_length, 0x71),
        .nonce = fill_seed(packet.nonce_length, 0x72),
        .authdata = .{ .message = pending.initiator_id },
        .plaintext = "secret-discv5-payload",
        .key = pending.keys.initiator_key,
    });
    var decoded: packet.Decoded = undefined;
    try packet.decode(&decoded, recip_id, encoded);
    var plain: [packet.size_max]u8 = undefined;
    try testing.expectError(
        error.AuthenticationFailed,
        packet.open_message(&decoded, bad_keys.initiator_key, &plain),
    );
}

test "pq_crypto: quantum attacker holding secp256k1 secret cannot forge HybridCnsa2Disc" {
    const Suite = HybridCnsa2Disc;
    const Kem = Suite.KemScheme;
    const Signer = Suite.SignatureScheme;
    const Classical = scheme.signature.Secp256k1;

    const victim_seed = fill_seed(Signer.seed_length, 0xb1);
    const victim_kem_seed = fill_seed(Kem.seed_length, 0xb2);
    const attacker_kem_seed = fill_seed(Kem.seed_length, 0xb3);
    const victim_kp = Signer.keygen_deterministic(&victim_seed);
    const victim_kem_kp = Kem.keygen_deterministic(&victim_kem_seed);
    const attacker_kem_kp = Kem.keygen_deterministic(&attacker_kem_seed);

    const stolen_classical_sk = victim_kp.secret_key[0..Classical.secret_key_length];
    const victim_classical_pk = victim_kp.public_key[0..Classical.public_key_length];

    // 1. Forged PqEnr substituting attacker's static KEM key with a valid secp256k1 sig.
    var forged_enr = try Suite.sign_enr(&victim_kp, &victim_kem_kp.public_key, .{
        .seq = 100,
        .ip4 = .{ 1, 2, 3, 4 },
        .udp = 9000,
    }, null);
    @memcpy(
        forged_enr.static_kem_public_key_buf[0..Kem.public_key_length],
        &attacker_kem_kp.public_key,
    );
    var content_buf: [enr_content_length_max]u8 = undefined;
    const forged_content = try forged_enr.encode_signed_content(&content_buf);
    const valid_enr_classical_sig = try Classical.sign_namespaced(
        stolen_classical_sk,
        enr_namespace,
        forged_content,
        null,
    );
    try testing.expect(Classical.verify_namespaced(
        victim_classical_pk,
        enr_namespace,
        forged_content,
        &valid_enr_classical_sig,
    ));
    @memcpy(forged_enr.signature_buf[0..Classical.signature_length], &valid_enr_classical_sig);
    try testing.expectError(error.InvalidSignature, forged_enr.verify());

    // 2. Forged discv5 id_proof with valid secp256k1 half over attacker's challenge/ct_hash.
    const challenge = fill_seed(challenge_length, 0xb4);
    const peer_id: packet.NodeId = fill_seed(32, 0xb5);
    const ct_hash: [32]u8 = fill_seed(32, 0xb6);
    var forged_proof = try Suite.id_sign(
        &victim_kp.secret_key,
        &challenge,
        &fill_seed(32, 0xb7),
        peer_id,
        null,
    );
    const proof_msg = try Suite.build_id_proof_message(&challenge, &ct_hash, peer_id);
    const valid_proof_classical_sig = try Classical.sign_namespaced(
        stolen_classical_sk,
        id_signature_namespace,
        &proof_msg,
        null,
    );
    try testing.expect(Classical.verify_namespaced(
        victim_classical_pk,
        id_signature_namespace,
        &proof_msg,
        &valid_proof_classical_sig,
    ));
    forged_proof[0..Classical.signature_length].* = valid_proof_classical_sig;
    try testing.expect(!Suite.id_verify(
        &victim_kp.public_key,
        &forged_proof,
        &challenge,
        &ct_hash,
        peer_id,
    ));
}

fn fuzz_decode_pq_disc(_: void, input: []const u8) anyerror!void {
    _ = PqEnr.decode(input) catch {};
    _ = FastPqDisc.decode_request(input) catch {};
    _ = FastPqDisc.decode_response(input) catch {};
    _ = Cnsa2Disc.decode_request(input) catch {};
    _ = HybridCnsa2Disc.decode_request(input) catch {};
}

test "pq_crypto: fuzz PqEnr and handshake decoders reject hostile bytes" {
    const corpus: []const []const u8 = &.{
        "",
        "PQNR",
        "PQNR\x01\x10\x02\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00",
        "PQNR\x01\x12\x03\x0f",
        "PQNR\x01\x20\x11\xff",
        "\x02\x10",
    };
    try fuzz.run_bytes({}, fuzz_decode_pq_disc, .{
        .input_size_max = 1024,
        .iterations = 256,
        .corpus = corpus,
    });
}

fn fuzz_mutated_pq_enr(_: void, smith: *std.testing.Smith) anyerror!void {
    const Suite = FastPqDisc;
    var prng = Prng.init(smith.value(u64));
    var id_seed: [Suite.SignatureScheme.seed_length]u8 = undefined;
    var kem_seed: [Suite.KemScheme.seed_length]u8 = undefined;
    prng.fill(&id_seed);
    prng.fill(&kem_seed);
    const id_kp = Suite.SignatureScheme.keygen_deterministic(&id_seed);
    const kem_kp = Suite.KemScheme.keygen_deterministic(&kem_seed);

    const enr = try Suite.sign_enr(&id_kp, &kem_kp.public_key, .{
        .seq = prng.int(u64),
        .ip4 = .{ 127, 0, 0, 1 },
        .udp = 9000,
    }, null);
    var wire: [enr_encoded_length_max]u8 = undefined;
    const encoded = try enr.encode(&wire);
    const pos: usize = @intCast(prng.below(encoded.len));
    wire[pos] ^= @as(u8, 1) << @intCast(prng.below(8));
    const res = PqEnr.decode(wire[0..encoded.len]);
    try testing.expect(std.meta.isError(res));
}

test "pq_crypto: fuzz mutated FastPqDisc PqEnr never passes decode" {
    try fuzz.run({}, fuzz_mutated_pq_enr, .{
        .iterations = 12,
        .input_size_max = 32,
    });
}
