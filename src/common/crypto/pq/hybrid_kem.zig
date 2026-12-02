//! Hybrid Post-Quantum / Classical Key Encapsulation Mechanisms (CFRG C2PRI combiner).
//!
//! Combines X25519 with FIPS 203 ML-KEM so confidentiality holds as long as *either*
//! classical ECDH or lattice MLWE remains unbroken:
//!   - `XWing`: ML-KEM-768 + X25519 (IETF CFRG concrete hybrid KEMs, label `\./^\`).
//!   - `X25519MlKem1024`: CNSA 2.0 ML-KEM-1024 + X25519 (C2PRI label `MLKEM1024-X25519`).

const std = @import("std");
const assert = std.debug.assert;
const X25519 = std.crypto.dh.X25519;
const ml_kem = @import("ml_kem.zig");
const shake = @import("shake.zig");

pub const Error = error{
    InvalidPublicKey,
    InvalidSecretKey,
    WeakPublicKey,
};

fn HybridKem(comptime PqKem: type, comptime label_str: []const u8) type {
    comptime {
        assert(PqKem.shared_secret_length == 32);
        assert(PqKem.seed_length == 64);
        assert(PqKem.encaps_seed_length == 32);
        assert(label_str.len > 0);
    }

    return struct {
        pub const label = label_str;
        pub const pq_public_key_length = PqKem.public_key_length;
        pub const pq_ciphertext_length = PqKem.ciphertext_length;
        pub const public_key_length = pq_public_key_length + X25519.public_length;
        pub const secret_key_length = 32;
        pub const ciphertext_length = pq_ciphertext_length + X25519.public_length;
        pub const shared_secret_length = 32;
        pub const seed_length = 32;
        pub const encaps_seed_length = PqKem.encaps_seed_length + X25519.secret_length;

        pub const PublicKey = [public_key_length]u8;
        pub const SecretKey = [secret_key_length]u8;
        pub const Ciphertext = [ciphertext_length]u8;
        pub const SharedSecret = [shared_secret_length]u8;

        pub const KeyPair = struct {
            public_key: PublicKey,
            secret_key: SecretKey,
        };

        pub const Encapsulated = struct {
            shared_secret: SharedSecret,
            ciphertext: Ciphertext,
        };

        const Expanded = struct {
            pq_kp: PqKem.KeyPair,
            x_sk: [X25519.secret_length]u8,
            x_pk: [X25519.public_length]u8,
        };

        fn expand_secret(seed: *const SecretKey) Expanded {
            var buf: [PqKem.seed_length + X25519.secret_length]u8 = undefined;
            defer std.crypto.secureZero(u8, &buf);
            shake.shake256(seed, &buf);
            const pq_kp = PqKem.keygen_deterministic(buf[0..PqKem.seed_length]);
            const x_sk = buf[PqKem.seed_length..][0..X25519.secret_length].*;
            const x_pk = X25519.recoverPublicKey(x_sk);
            assert(x_pk.len == X25519.public_length);
            return .{ .pq_kp = pq_kp, .x_sk = x_sk, .x_pk = x_pk };
        }

        fn combine(
            ss_pq: *const [32]u8,
            ss_x: *const [32]u8,
            ct_x: *const [32]u8,
            pk_x: *const [32]u8,
        ) SharedSecret {
            var hasher = shake.Sha3_256.Hasher.init();
            hasher.update(ss_pq);
            hasher.update(ss_x);
            hasher.update(ct_x);
            hasher.update(pk_x);
            hasher.update(label);
            const out = hasher.final();
            assert(out.len == shared_secret_length);
            return out;
        }

        pub fn keygen_deterministic(seed: *const [seed_length]u8) KeyPair {
            const expanded = expand_secret(seed);
            var pk: PublicKey = undefined;
            pk[0..pq_public_key_length].* = expanded.pq_kp.public_key;
            pk[pq_public_key_length..].* = expanded.x_pk;
            assert(pk.len == public_key_length);
            return .{ .public_key = pk, .secret_key = seed.* };
        }

        pub fn encaps_deterministic(
            public_key: *const PublicKey,
            seed: *const [encaps_seed_length]u8,
        ) Error!Encapsulated {
            const pk_pq = public_key[0..pq_public_key_length];
            const pk_x = public_key[pq_public_key_length..][0..32];
            const pq_enc = PqKem.encaps_deterministic(pk_pq, seed[0..32]) catch
                return error.InvalidPublicKey;
            const eph_sk = seed[32..64].*;
            const ct_x = X25519.recoverPublicKey(eph_sk);
            const ss_x = X25519.scalarmult(eph_sk, pk_x.*) catch return error.WeakPublicKey;
            var ct: Ciphertext = undefined;
            ct[0..pq_ciphertext_length].* = pq_enc.ciphertext;
            ct[pq_ciphertext_length..].* = ct_x;
            const ss = combine(&pq_enc.shared_secret, &ss_x, &ct_x, pk_x);
            assert(ss.len == shared_secret_length);
            return .{ .shared_secret = ss, .ciphertext = ct };
        }

        pub fn decaps(
            secret_key: *const SecretKey,
            ciphertext: *const Ciphertext,
        ) Error!SharedSecret {
            const expanded = expand_secret(secret_key);
            const ct_pq = ciphertext[0..pq_ciphertext_length];
            const ct_x = ciphertext[pq_ciphertext_length..][0..32];
            const ss_pq = PqKem.decaps(&expanded.pq_kp.secret_key, ct_pq) catch
                return error.InvalidSecretKey;
            const ss_x = X25519.scalarmult(expanded.x_sk, ct_x.*) catch
                return error.WeakPublicKey;
            return combine(&ss_pq, &ss_x, ct_x, &expanded.x_pk);
        }
    };
}

pub const XWing = HybridKem(ml_kem.MlKem768, "\\.//^\\");
pub const X25519MlKem1024 = HybridKem(ml_kem.MlKem1024, "MLKEM1024-X25519");

comptime {
    assert(XWing.public_key_length == 1216 and XWing.ciphertext_length == 1120);
    assert(X25519MlKem1024.public_key_length == 1600 and X25519MlKem1024.ciphertext_length == 1600);
}

test "pq/hybrid_kem: X-Wing matches std.crypto.kem.hybrid_kem.MlKem768X25519" {
    const StdXWing = std.crypto.kem.hybrid.MlKem768X25519;
    const seed: [32]u8 = @splat(0x11);
    const eseed: [64]u8 = @splat(0x22);
    const kp = XWing.keygen_deterministic(&seed);
    const std_kp = try StdXWing.KeyPair.generateDeterministic(seed);
    try std.testing.expectEqual(std_kp.public_key.toBytes(), kp.public_key);
    const enc = try XWing.encaps_deterministic(&kp.public_key, &eseed);
    const std_enc = try std_kp.public_key.encapsDeterministic(&eseed);
    try std.testing.expectEqual(std_enc.ciphertext, enc.ciphertext);
    try std.testing.expectEqual(std_enc.shared_secret, enc.shared_secret);
    const dec = try XWing.decaps(&kp.secret_key, &enc.ciphertext);
    try std.testing.expectEqual(enc.shared_secret, dec);
}

test "pq/hybrid_kem: X25519MlKem1024 round-trip" {
    const seed: [32]u8 = @splat(0x33);
    const eseed: [64]u8 = @splat(0x44);
    const kp = X25519MlKem1024.keygen_deterministic(&seed);
    const enc = try X25519MlKem1024.encaps_deterministic(&kp.public_key, &eseed);
    const dec = try X25519MlKem1024.decaps(&kp.secret_key, &enc.ciphertext);
    try std.testing.expectEqual(enc.shared_secret, dec);
}
