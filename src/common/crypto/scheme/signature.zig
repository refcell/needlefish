//! Commonware-style composable signature scheme traits, combinators, and wire-agile verifier.
//!
//! Every `SignatureScheme` satisfies `validate(S)` at comptime with zero vtable overhead on
//! hot paths, enforces mandatory namespace domain separation (`sign_namespaced` /
//! `verify_namespaced`) to prevent cross-protocol replay, and registers an `AlgorithmId` for
//! wire-level cryptographic agility across execution, consensus, batching, and snapshots.

const std = @import("std");
const assert = std.debug.assert;
const keccak = @import("../keccak.zig");
const secp256k1 = @import("../secp256k1/root.zig");
const pq = @import("../pq/root.zig");
const shake = pq.shake;
const Prng = @import("../../../testing/prng.zig").Prng;
const fuzz = @import("../../../testing/fuzz.zig");

pub const Error = error{
    UnsupportedAlgorithm,
    NamespaceTooLong,
    InvalidPublicKey,
    InvalidSecretKey,
    InvalidSignature,
    BufferTooSmall,
};

pub const namespace_length_max: usize = 255;

/// Wire identifier for signature schemes across transactions, gossip, batcher, and snapshots.
pub const AlgorithmId = enum(u8) {
    secp256k1 = 0x01,
    ml_dsa_44 = 0x10,
    ml_dsa_65 = 0x11,
    ml_dsa_87 = 0x12,
    hybrid_secp256k1_ml_dsa_87 = 0x20,
    hybrid_secp256k1_ml_dsa_65 = 0x21,
    hybrid_secp256k1_ml_dsa_44 = 0x22,
    lms_sha256_m24_h5_w4 = 0x30,
    lms_sha256_m24_h10_w4 = 0x31,

    pub fn from_byte(byte: u8) ?AlgorithmId {
        return switch (byte) {
            0x01 => .secp256k1,
            0x10 => .ml_dsa_44,
            0x11 => .ml_dsa_65,
            0x12 => .ml_dsa_87,
            0x20 => .hybrid_secp256k1_ml_dsa_87,
            0x21 => .hybrid_secp256k1_ml_dsa_65,
            0x22 => .hybrid_secp256k1_ml_dsa_44,
            0x30 => .lms_sha256_m24_h5_w4,
            0x31 => .lms_sha256_m24_h10_w4,
            else => null,
        };
    }

    pub fn is_post_quantum(id: AlgorithmId) bool {
        return id != .secp256k1;
    }

    pub fn is_stateful(id: AlgorithmId) bool {
        return id == .lms_sha256_m24_h5_w4 or id == .lms_sha256_m24_h10_w4;
    }

    pub fn public_key_length(id: AlgorithmId) usize {
        return switch (id) {
            .secp256k1 => Secp256k1.public_key_length,
            .ml_dsa_44 => MlDsa44.public_key_length,
            .ml_dsa_65 => MlDsa65.public_key_length,
            .ml_dsa_87 => MlDsa87.public_key_length,
            .hybrid_secp256k1_ml_dsa_87 => HybridSecp256k1MlDsa87.public_key_length,
            .hybrid_secp256k1_ml_dsa_65 => HybridSecp256k1MlDsa65.public_key_length,
            .hybrid_secp256k1_ml_dsa_44 => HybridSecp256k1MlDsa44.public_key_length,
            .lms_sha256_m24_h5_w4 => pq.lms.LmsSha256M24H5W4.public_key_length,
            .lms_sha256_m24_h10_w4 => pq.lms.LmsSha256M24H10W4.public_key_length,
        };
    }

    pub fn signature_length(id: AlgorithmId) usize {
        return switch (id) {
            .secp256k1 => Secp256k1.signature_length,
            .ml_dsa_44 => MlDsa44.signature_length,
            .ml_dsa_65 => MlDsa65.signature_length,
            .ml_dsa_87 => MlDsa87.signature_length,
            .hybrid_secp256k1_ml_dsa_87 => HybridSecp256k1MlDsa87.signature_length,
            .hybrid_secp256k1_ml_dsa_65 => HybridSecp256k1MlDsa65.signature_length,
            .hybrid_secp256k1_ml_dsa_44 => HybridSecp256k1MlDsa44.signature_length,
            .lms_sha256_m24_h5_w4 => pq.lms.LmsSha256M24H5W4.signature_length,
            .lms_sha256_m24_h10_w4 => pq.lms.LmsSha256M24H10W4.signature_length,
        };
    }

    /// EVM-aligned verification gas surcharge (EIP-8355 schedule for ML-DSA, 3000 for ECDSA).
    pub fn verify_gas_cost(id: AlgorithmId, message_length: usize) u64 {
        const words: u64 = (@as(u64, @intCast(message_length)) +| 31) / 32;
        const word_cost: u64 = 6 *| words;
        const cost: u64 = switch (id) {
            .secp256k1 => 3_000,
            .ml_dsa_44 => 6_500 +| word_cost,
            .ml_dsa_65 => 9_000 +| word_cost,
            .ml_dsa_87 => 13_500 +| word_cost,
            .hybrid_secp256k1_ml_dsa_44 => 3_000 +| 6_500 +| word_cost,
            .hybrid_secp256k1_ml_dsa_65 => 3_000 +| 9_000 +| word_cost,
            .hybrid_secp256k1_ml_dsa_87 => 3_000 +| 13_500 +| word_cost,
            .lms_sha256_m24_h5_w4, .lms_sha256_m24_h10_w4 => 6_500 +| word_cost,
        };
        assert(cost >= 3_000);
        return cost;
    }
};

/// Compile-time trait check for stateless composable signature schemes (Commonware style).
pub fn validate(comptime S: type) void {
    comptime {
        assert(@hasDecl(S, "algorithm_id"));
        assert(@hasDecl(S, "name"));
        assert(@hasDecl(S, "is_post_quantum"));
        assert(@hasDecl(S, "seed_length"));
        assert(@hasDecl(S, "public_key_length"));
        assert(@hasDecl(S, "secret_key_length"));
        assert(@hasDecl(S, "signature_length"));
        assert(@hasDecl(S, "PublicKey"));
        assert(@hasDecl(S, "SecretKey"));
        assert(@hasDecl(S, "Signature"));
        assert(@hasDecl(S, "KeyPair"));
        assert(@hasDecl(S, "keygen_deterministic"));
        assert(@hasDecl(S, "sign_namespaced"));
        assert(@hasDecl(S, "verify_namespaced"));
        assert(@hasDecl(S, "public_key_to_address"));
        assert(@hasDecl(S, "public_key_fingerprint"));
        assert(S.public_key_length > 0 and S.secret_key_length > 0 and S.signature_length > 0);
        assert(@sizeOf(S.PublicKey) == S.public_key_length);
        assert(@sizeOf(S.SecretKey) == S.secret_key_length);
        assert(@sizeOf(S.Signature) == S.signature_length);
    }
}

/// Domain-separated 20-byte account address derivation for PQ and hybrid public keys.
pub fn derive_pq_address(alg_id: AlgorithmId, public_key_bytes: []const u8) [20]u8 {
    assert(alg_id != .secp256k1);
    assert(public_key_bytes.len > 0);
    var hasher = keccak.Hasher.init();
    hasher.update("needlefish-pq-address-v1:");
    hasher.update(&[_]u8{@backingInt(alg_id)});
    hasher.update(public_key_bytes);
    const digest = hasher.final();
    assert(digest.len == 32);
    return digest[12..32].*;
}

/// Algorithm-bound 32-byte public key fingerprint:
/// `SHA3-256("needlefish-pk-fp-v1:" || alg_id || public_key_bytes)`.
pub fn fingerprint_for(alg_id: AlgorithmId, public_key_bytes: []const u8) [32]u8 {
    assert(public_key_bytes.len > 0);
    var h = shake.Sha3_256.Hasher.init();
    h.update("needlefish-pk-fp-v1:");
    h.update(&[_]u8{@backingInt(alg_id)});
    h.update(public_key_bytes);
    const digest = h.final();
    assert(digest.len == 32);
    return digest;
}

fn namespaced_digest(namespace: []const u8, message: []const u8) [32]u8 {
    assert(namespace.len <= namespace_length_max);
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

/// Classical secp256k1 ECDSA scheme (compressed 33-byte pk, canonical low-s 65-byte sig).
pub const Secp256k1 = struct {
    pub const algorithm_id: AlgorithmId = .secp256k1;
    pub const name: []const u8 = "secp256k1";
    pub const is_post_quantum: bool = false;
    pub const seed_length: usize = 32;
    pub const public_key_length: usize = 33;
    pub const secret_key_length: usize = 32;
    pub const signature_length: usize = 65;

    pub const PublicKey = [public_key_length]u8;
    pub const SecretKey = [secret_key_length]u8;
    pub const Signature = [signature_length]u8;
    pub const KeyPair = struct {
        public_key: PublicKey,
        secret_key: SecretKey,
    };

    pub fn keygen_deterministic(seed: *const [seed_length]u8) KeyPair {
        var candidate: SecretKey = seed.*;
        var counter: u8 = 0;
        while (counter < 64) : (counter += 1) {
            if (secp256k1.public_key(candidate)) |uncompressed| {
                const compressed = secp256k1.compress_public_key(&uncompressed).?;
                assert(compressed[0] == 0x02 or compressed[0] == 0x03);
                return .{ .public_key = compressed, .secret_key = candidate };
            } else |_| {
                var h = shake.Sha3_256.Hasher.init();
                h.update(&candidate);
                h.update(&[_]u8{counter});
                candidate = h.final();
            }
        }
        unreachable; // Proof: probability of 64 consecutive invalid secp256k1 scalars < 2^-8192.
    }

    pub fn public_key_to_address(public_key: *const PublicKey) [20]u8 {
        const uncompressed = secp256k1.decompress_public_key(public_key) orelse {
            return @splat(0);
        };
        const addr = secp256k1.public_key_to_address(&uncompressed);
        assert(addr.len == 20);
        return addr;
    }

    pub fn public_key_fingerprint(public_key: *const PublicKey) [32]u8 {
        return fingerprint_for(algorithm_id, public_key);
    }

    pub fn sign_namespaced(
        secret_key: *const SecretKey,
        namespace: []const u8,
        message: []const u8,
        noise: ?*const [32]u8,
    ) Error!Signature {
        _ = noise;
        if (namespace.len > namespace_length_max) return error.NamespaceTooLong;
        const digest = namespaced_digest(namespace, message);
        const sig = secp256k1.sign(secret_key.*, digest) catch return error.InvalidSecretKey;
        if (sig.recovery_id > 1) return error.InvalidSignature;
        var out: Signature = undefined;
        out[0..32].* = sig.r;
        out[32..64].* = sig.s;
        out[64] = sig.recovery_id;
        assert(out[64] <= 1);
        assert(secp256k1.is_low_s(out[32..64].*));
        return out;
    }

    pub fn verify_namespaced(
        public_key: *const PublicKey,
        namespace: []const u8,
        message: []const u8,
        signature: *const Signature,
    ) bool {
        if (namespace.len > namespace_length_max) return false;
        if (signature[64] > 1) return false;
        if (public_key[0] != 0x02 and public_key[0] != 0x03) return false;
        const r = signature[0..32].*;
        const s = signature[32..64].*;
        if (!secp256k1.is_low_s(s)) return false;
        const digest = namespaced_digest(namespace, message);
        assert(digest.len == 32);
        const recovered = secp256k1.ecrecover(
            digest,
            @intCast(signature[64]),
            r,
            s,
        ) orelse return false;
        const rec_compressed = secp256k1.compress_public_key(&recovered) orelse return false;
        assert(rec_compressed[0] == 0x02 or rec_compressed[0] == 0x03);
        return std.crypto.timing_safe.eql([33]u8, rec_compressed, public_key.*);
    }
};

/// Adapts any FIPS 204 ML-DSA parameter set into the composable `SignatureScheme` trait.
pub fn MlDsaScheme(comptime Dsa: type, comptime alg_id: AlgorithmId) type {
    comptime {
        assert(alg_id.is_post_quantum() and !alg_id.is_stateful());
        assert(Dsa.seed_length == 32 and Dsa.context_length_max == namespace_length_max);
    }

    return struct {
        pub const algorithm_id: AlgorithmId = alg_id;
        pub const name: []const u8 = Dsa.name;
        pub const is_post_quantum: bool = true;
        pub const seed_length: usize = Dsa.seed_length;
        pub const public_key_length: usize = Dsa.public_key_length;
        pub const secret_key_length: usize = Dsa.secret_key_length;
        pub const signature_length: usize = Dsa.signature_length;

        pub const PublicKey = Dsa.PublicKey;
        pub const SecretKey = Dsa.SecretKey;
        pub const Signature = Dsa.Signature;
        pub const KeyPair = Dsa.KeyPair;

        pub fn keygen_deterministic(seed: *const [seed_length]u8) KeyPair {
            const kp = Dsa.keygen_deterministic(seed);
            assert(kp.public_key.len == public_key_length);
            assert(kp.secret_key.len == secret_key_length);
            return kp;
        }

        pub fn public_key_to_address(public_key: *const PublicKey) [20]u8 {
            return derive_pq_address(alg_id, public_key);
        }

        pub fn public_key_fingerprint(public_key: *const PublicKey) [32]u8 {
            return fingerprint_for(algorithm_id, public_key);
        }

        pub fn sign_namespaced(
            secret_key: *const SecretKey,
            namespace: []const u8,
            message: []const u8,
            noise: ?*const [32]u8,
        ) Error!Signature {
            if (namespace.len > namespace_length_max) return error.NamespaceTooLong;
            return Dsa.sign_with_context(secret_key, message, namespace, noise) catch |err| {
                return switch (err) {
                    error.ContextTooLong => error.NamespaceTooLong,
                    error.InvalidSecretKey => error.InvalidSecretKey,
                    else => error.InvalidSignature,
                };
            };
        }

        pub fn verify_namespaced(
            public_key: *const PublicKey,
            namespace: []const u8,
            message: []const u8,
            signature: *const Signature,
        ) bool {
            if (namespace.len > namespace_length_max) return false;
            assert(public_key.len == public_key_length);
            return Dsa.verify_with_context(public_key, message, signature, namespace);
        }
    };
}

pub const MlDsa44 = MlDsaScheme(pq.MlDsa44, .ml_dsa_44);
pub const MlDsa65 = MlDsaScheme(pq.MlDsa65, .ml_dsa_65);
pub const MlDsa87 = MlDsaScheme(pq.MlDsa87, .ml_dsa_87);

/// Composable hybrid signature combinator: signs with BOTH `Classical` and `PostQuantum`
/// using strictly independent seeds and binds `Classical.PublicKey` inside the PQ signature.
pub fn Hybrid(comptime Classical: type, comptime Pq: type, comptime alg_id: AlgorithmId) type {
    return struct {
        comptime {
            validate(Classical);
            validate(Pq);
            assert(Pq.is_post_quantum);
            assert(alg_id.is_post_quantum());
        }
        pub const algorithm_id: AlgorithmId = alg_id;
        pub const PostQuantum = Pq;
        pub const name: []const u8 = Classical.name ++ "+" ++ PostQuantum.name;
        pub const is_post_quantum: bool = true;
        pub const seed_length: usize = Classical.seed_length + PostQuantum.seed_length;
        pub const public_key_length: usize =
            Classical.public_key_length + PostQuantum.public_key_length;
        pub const secret_key_length: usize =
            Classical.secret_key_length + PostQuantum.secret_key_length +
            Classical.public_key_length;
        pub const signature_length: usize =
            Classical.signature_length + PostQuantum.signature_length;

        pub const PublicKey = [public_key_length]u8;
        pub const SecretKey = [secret_key_length]u8;
        pub const Signature = [signature_length]u8;
        pub const KeyPair = struct {
            public_key: PublicKey,
            secret_key: SecretKey,
        };

        const c_pk_len = Classical.public_key_length;
        const c_sk_len = Classical.secret_key_length;
        const pq_sk_len = PostQuantum.secret_key_length;
        const c_sig_len = Classical.signature_length;

        fn pq_binding_digest(
            classical_pk: *const Classical.PublicKey,
            namespace: []const u8,
            message: []const u8,
        ) [32]u8 {
            assert(namespace.len <= namespace_length_max);
            var h = shake.Sha3_256.Hasher.init();
            h.update("needlefish-hybrid-bind-v1:");
            h.update(&[_]u8{@backingInt(alg_id)});
            h.update(classical_pk);
            var ns_len: [2]u8 = undefined;
            std.mem.writeInt(u16, &ns_len, @intCast(namespace.len), .big);
            h.update(&ns_len);
            h.update(namespace);
            h.update(message);
            const out = h.final();
            assert(out.len == 32);
            return out;
        }

        pub fn keygen_deterministic(seed: *const [seed_length]u8) KeyPair {
            var c_kp = Classical.keygen_deterministic(seed[0..Classical.seed_length]);
            defer std.crypto.secureZero(u8, &c_kp.secret_key);
            var pq_kp = PostQuantum.keygen_deterministic(
                seed[Classical.seed_length..][0..PostQuantum.seed_length],
            );
            defer std.crypto.secureZero(u8, &pq_kp.secret_key);
            var pk: PublicKey = undefined;
            pk[0..c_pk_len].* = c_kp.public_key;
            pk[c_pk_len..].* = pq_kp.public_key;
            var sk: SecretKey = undefined;
            sk[0..c_sk_len].* = c_kp.secret_key;
            sk[c_sk_len..][0..pq_sk_len].* = pq_kp.secret_key;
            sk[c_sk_len + pq_sk_len ..].* = c_kp.public_key;
            assert(pk.len == public_key_length);
            assert(sk.len == secret_key_length);
            return .{ .public_key = pk, .secret_key = sk };
        }

        pub fn public_key_to_address(public_key: *const PublicKey) [20]u8 {
            return derive_pq_address(alg_id, public_key);
        }

        pub fn public_key_fingerprint(public_key: *const PublicKey) [32]u8 {
            return fingerprint_for(algorithm_id, public_key);
        }

        pub fn sign_namespaced(
            secret_key: *const SecretKey,
            namespace: []const u8,
            message: []const u8,
            noise: ?*const [32]u8,
        ) Error!Signature {
            if (namespace.len > namespace_length_max) return error.NamespaceTooLong;
            const c_sk = secret_key[0..c_sk_len];
            const pq_sk = secret_key[c_sk_len..][0..pq_sk_len];
            const c_pk = secret_key[c_sk_len + pq_sk_len ..][0..c_pk_len];
            const c_sig = try Classical.sign_namespaced(c_sk, namespace, message, noise);
            var bound = pq_binding_digest(c_pk, namespace, message);
            defer std.crypto.secureZero(u8, &bound);
            const pq_sig = try PostQuantum.sign_namespaced(pq_sk, namespace, &bound, noise);
            var out: Signature = undefined;
            out[0..c_sig_len].* = c_sig;
            out[c_sig_len..].* = pq_sig;
            assert(out.len == signature_length);
            return out;
        }

        pub fn verify_namespaced(
            public_key: *const PublicKey,
            namespace: []const u8,
            message: []const u8,
            signature: *const Signature,
        ) bool {
            if (namespace.len > namespace_length_max) return false;
            const c_pk = public_key[0..c_pk_len];
            const pq_pk = public_key[c_pk_len..][0..PostQuantum.public_key_length];
            const c_sig = signature[0..c_sig_len];
            const pq_sig = signature[c_sig_len..][0..PostQuantum.signature_length];
            if (!Classical.verify_namespaced(c_pk, namespace, message, c_sig)) return false;
            const bound = pq_binding_digest(c_pk, namespace, message);
            return PostQuantum.verify_namespaced(pq_pk, namespace, &bound, pq_sig);
        }
    };
}

pub const HybridSecp256k1MlDsa87 = Hybrid(Secp256k1, MlDsa87, .hybrid_secp256k1_ml_dsa_87);
pub const HybridSecp256k1MlDsa65 = Hybrid(Secp256k1, MlDsa65, .hybrid_secp256k1_ml_dsa_65);
pub const HybridSecp256k1MlDsa44 = Hybrid(Secp256k1, MlDsa44, .hybrid_secp256k1_ml_dsa_44);

/// Wire-agile verifier dispatching by `AlgorithmId` with zero dynamic allocation.
pub const DynamicVerifier = struct {
    pub fn verify(
        alg_id: AlgorithmId,
        public_key: []const u8,
        namespace: []const u8,
        message: []const u8,
        signature: []const u8,
    ) Error!bool {
        if (namespace.len > namespace_length_max) return error.NamespaceTooLong;
        if (public_key.len != alg_id.public_key_length()) return error.InvalidPublicKey;
        if (signature.len != alg_id.signature_length()) return error.InvalidSignature;
        return switch (alg_id) {
            .secp256k1 => Secp256k1.verify_namespaced(
                public_key[0..Secp256k1.public_key_length],
                namespace,
                message,
                signature[0..Secp256k1.signature_length],
            ),
            .ml_dsa_44 => MlDsa44.verify_namespaced(
                public_key[0..MlDsa44.public_key_length],
                namespace,
                message,
                signature[0..MlDsa44.signature_length],
            ),
            .ml_dsa_65 => MlDsa65.verify_namespaced(
                public_key[0..MlDsa65.public_key_length],
                namespace,
                message,
                signature[0..MlDsa65.signature_length],
            ),
            .ml_dsa_87 => MlDsa87.verify_namespaced(
                public_key[0..MlDsa87.public_key_length],
                namespace,
                message,
                signature[0..MlDsa87.signature_length],
            ),
            .hybrid_secp256k1_ml_dsa_87 => HybridSecp256k1MlDsa87.verify_namespaced(
                public_key[0..HybridSecp256k1MlDsa87.public_key_length],
                namespace,
                message,
                signature[0..HybridSecp256k1MlDsa87.signature_length],
            ),
            .hybrid_secp256k1_ml_dsa_65 => HybridSecp256k1MlDsa65.verify_namespaced(
                public_key[0..HybridSecp256k1MlDsa65.public_key_length],
                namespace,
                message,
                signature[0..HybridSecp256k1MlDsa65.signature_length],
            ),
            .hybrid_secp256k1_ml_dsa_44 => HybridSecp256k1MlDsa44.verify_namespaced(
                public_key[0..HybridSecp256k1MlDsa44.public_key_length],
                namespace,
                message,
                signature[0..HybridSecp256k1MlDsa44.signature_length],
            ),
            .lms_sha256_m24_h5_w4 => verify_lms_namespaced(
                pq.lms.LmsSha256M24H5W4,
                public_key,
                namespace,
                message,
                signature,
            ),
            .lms_sha256_m24_h10_w4 => verify_lms_namespaced(
                pq.lms.LmsSha256M24H10W4,
                public_key,
                namespace,
                message,
                signature,
            ),
        };
    }

    fn verify_lms_namespaced(
        comptime Lms: type,
        public_key: []const u8,
        namespace: []const u8,
        message: []const u8,
        signature: []const u8,
    ) bool {
        assert(public_key.len == Lms.public_key_length);
        assert(signature.len == Lms.signature_length);
        const digest = namespaced_digest(namespace, message);
        return Lms.verify_slice(public_key, &digest, signature);
    }

    pub fn derive_address(alg_id: AlgorithmId, public_key: []const u8) Error![20]u8 {
        if (public_key.len != alg_id.public_key_length()) return error.InvalidPublicKey;
        if (alg_id == .secp256k1) {
            const uncompressed = secp256k1.decompress_public_key(
                public_key[0..Secp256k1.public_key_length],
            ) orelse return error.InvalidPublicKey;
            return secp256k1.public_key_to_address(&uncompressed);
        }
        return derive_pq_address(alg_id, public_key);
    }
};

/// Static-memory Commonware-style batch verifier over any `SignatureScheme`.
pub fn BatchVerifier(comptime S: type, comptime capacity: usize) type {
    comptime {
        validate(S);
        assert(capacity > 0 and capacity <= 1024);
    }

    return struct {
        const Self = @This();

        pub const Entry = struct {
            public_key: *const S.PublicKey,
            namespace: []const u8,
            message: []const u8,
            signature: *const S.Signature,
        };

        entries: [capacity]Entry = undefined,
        count: u32 = 0,

        pub fn init() Self {
            return .{};
        }

        pub fn add(
            self: *Self,
            public_key: *const S.PublicKey,
            namespace: []const u8,
            message: []const u8,
            signature: *const S.Signature,
        ) Error!void {
            if (self.count >= capacity) return error.BufferTooSmall;
            if (namespace.len > namespace_length_max) return error.NamespaceTooLong;
            self.entries[self.count] = .{
                .public_key = public_key,
                .namespace = namespace,
                .message = message,
                .signature = signature,
            };
            self.count += 1;
            assert(self.count <= capacity);
        }

        pub fn verify_all(self: *const Self) bool {
            assert(self.count <= capacity);
            for (self.entries[0..self.count]) |entry| {
                if (!S.verify_namespaced(
                    entry.public_key,
                    entry.namespace,
                    entry.message,
                    entry.signature,
                )) return false;
            }
            return true;
        }
    };
}

comptime {
    validate(Secp256k1);
    validate(MlDsa44);
    validate(MlDsa65);
    validate(MlDsa87);
    validate(HybridSecp256k1MlDsa44);
    validate(HybridSecp256k1MlDsa65);
    validate(HybridSecp256k1MlDsa87);
}

const testing = std.testing;

test "scheme/signature: all 7 composable schemes sign, verify, and isolate namespaces" {
    const schemes = .{
        Secp256k1,
        MlDsa44,
        MlDsa65,
        MlDsa87,
        HybridSecp256k1MlDsa44,
        HybridSecp256k1MlDsa65,
        HybridSecp256k1MlDsa87,
    };
    inline for (schemes) |S| {
        var seed: [S.seed_length]u8 = undefined;
        for (&seed, 0..) |*b, idx| b.* = @truncate(idx *% 37 +% @backingInt(S.algorithm_id));
        const kp = S.keygen_deterministic(&seed);
        const msg = "needlefish composable scheme test";
        const sig = try S.sign_namespaced(&kp.secret_key, "ns-alpha", msg, null);
        try testing.expect(S.verify_namespaced(&kp.public_key, "ns-alpha", msg, &sig));
        try testing.expect(!S.verify_namespaced(&kp.public_key, "ns-beta", msg, &sig));
        try testing.expect(try DynamicVerifier.verify(
            S.algorithm_id,
            &kp.public_key,
            "ns-alpha",
            msg,
            &sig,
        ));
        const addr = try DynamicVerifier.derive_address(S.algorithm_id, &kp.public_key);
        try testing.expectEqual(S.public_key_to_address(&kp.public_key), addr);
    }
}

test "scheme/signature: hybrid combinator rejects single-component forgery" {
    const H = HybridSecp256k1MlDsa87;
    const seed: [H.seed_length]u8 = @splat(0x55);
    const kp = H.keygen_deterministic(&seed);
    const sig = try H.sign_namespaced(&kp.secret_key, "block-v1", "payload", null);
    try testing.expect(H.verify_namespaced(&kp.public_key, "block-v1", "payload", &sig));
    // Tamper classical half -> rejected even with valid ML-DSA-87 half.
    var bad_classical = sig;
    bad_classical[0] ^= 0x01;
    try testing.expect(!H.verify_namespaced(&kp.public_key, "block-v1", "payload", &bad_classical));
    // Tamper PQ half -> rejected even with valid secp256k1 half.
    var bad_pq = sig;
    bad_pq[Secp256k1.signature_length] ^= 0x01;
    try testing.expect(!H.verify_namespaced(&kp.public_key, "block-v1", "payload", &bad_pq));
    // BatchVerifier checks multiple items without allocating.
    var batch = BatchVerifier(H, 4).init();
    try batch.add(&kp.public_key, "block-v1", "payload", &sig);
    try testing.expect(batch.verify_all());
    try batch.add(&kp.public_key, "block-v1", "payload", &bad_pq);
    try testing.expect(!batch.verify_all());
}

test "scheme/signature: strict recovery_id eliminates secp256k1 and hybrid malleability" {
    const s_seed: [Secp256k1.seed_length]u8 = @splat(0x71);
    const s_kp = Secp256k1.keygen_deterministic(&s_seed);
    const s_sig = try Secp256k1.sign_namespaced(&s_kp.secret_key, "malleability-v1", "msg", null);
    try testing.expect(s_sig[64] <= 1);
    try testing.expect(Secp256k1.verify_namespaced(
        &s_kp.public_key,
        "malleability-v1",
        "msg",
        &s_sig,
    ));
    for (0..256) |alt_usize| {
        const alt: u8 = @intCast(alt_usize);
        if (alt == s_sig[64]) continue;
        var mutated = s_sig;
        mutated[64] = alt;
        try testing.expect(!Secp256k1.verify_namespaced(
            &s_kp.public_key,
            "malleability-v1",
            "msg",
            &mutated,
        ));
    }

    const H = HybridSecp256k1MlDsa87;
    const h_seed: [H.seed_length]u8 = @splat(0x82);
    const h_kp = H.keygen_deterministic(&h_seed);
    const h_sig = try H.sign_namespaced(&h_kp.secret_key, "malleability-v1", "msg", null);
    try testing.expect(h_sig[64] <= 1);
    try testing.expect(H.verify_namespaced(&h_kp.public_key, "malleability-v1", "msg", &h_sig));
    for (0..256) |alt_usize| {
        const alt: u8 = @intCast(alt_usize);
        if (alt == h_sig[64]) continue;
        var mutated = h_sig;
        mutated[64] = alt;
        try testing.expect(!H.verify_namespaced(
            &h_kp.public_key,
            "malleability-v1",
            "msg",
            &mutated,
        ));
    }

    // Algorithm-bound fingerprints distinguish identical raw key bytes across AlgorithmIds.
    const fp_c = Secp256k1.public_key_fingerprint(&s_kp.public_key);
    const fp_c_direct = fingerprint_for(.secp256k1, &s_kp.public_key);
    const fp_other = fingerprint_for(.ml_dsa_44, &s_kp.public_key);
    try testing.expectEqual(fp_c_direct, fp_c);
    try testing.expect(!std.mem.eql(u8, &fp_c, &fp_other));
    try testing.expectEqual(
        fingerprint_for(H.algorithm_id, &h_kp.public_key),
        H.public_key_fingerprint(&h_kp.public_key),
    );
}

fn fuzz_dynamic_verifier(_: void, input: []const u8) anyerror!void {
    if (input.len < 2) return;
    const alg_id = AlgorithmId.from_byte(input[0]) orelse return;
    const rest = input[1..];
    const pk_len = alg_id.public_key_length();
    const sig_len = alg_id.signature_length();
    if (rest.len < pk_len + sig_len) {
        _ = DynamicVerifier.verify(alg_id, rest, "fuzz", "msg", rest) catch return;
        return;
    }
    const pk = rest[0..pk_len];
    const sig = rest[pk_len..][0..sig_len];
    const msg = rest[pk_len + sig_len ..];
    const ok = DynamicVerifier.verify(alg_id, pk, "fuzz", msg, sig) catch return;
    try testing.expect(!ok);
}

test "scheme/signature: fuzz DynamicVerifier rejects arbitrary bytes" {
    var prng = Prng.init(0x5343_4845_4d45);
    _ = prng.int(u64);
    try fuzz.run_bytes({}, fuzz_dynamic_verifier, .{ .input_size_max = 128, .iterations = 128 });
}
