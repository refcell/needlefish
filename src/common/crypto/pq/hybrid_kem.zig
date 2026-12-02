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

        /// Pre-expanded hybrid secret key avoiding repeated ML-KEM matrix `A` expansion.
        pub const ExpandedSecretKey = struct {
            pq_sk: PqKem.ExpandedSecretKey,
            x_sk: [X25519.secret_length]u8,
            x_pk: [X25519.public_length]u8,

            pub fn from_seed(seed: *const SecretKey) ExpandedSecretKey {
                assert(seed.len == secret_key_length);
                var buf: [PqKem.seed_length + X25519.secret_length]u8 = undefined;
                defer std.crypto.secureZero(u8, &buf);
                shake.shake256(seed, &buf);
                var pq_kp = PqKem.keygen_expanded(buf[0..PqKem.seed_length]);
                defer pq_kp.secret_key.zeroize();
                var x_sk = buf[PqKem.seed_length..][0..X25519.secret_length].*;
                defer std.crypto.secureZero(u8, &x_sk);
                const x_pk = X25519.recoverPublicKey(x_sk);
                assert(x_pk.len == X25519.public_length);
                return .{
                    .pq_sk = pq_kp.secret_key,
                    .x_sk = x_sk,
                    .x_pk = x_pk,
                };
            }

            pub fn zeroize(self: *ExpandedSecretKey) void {
                self.pq_sk.zeroize();
                std.crypto.secureZero(u8, &self.x_sk);
            }

            pub fn decaps(
                self: *const ExpandedSecretKey,
                ciphertext: *const Ciphertext,
            ) Error!SharedSecret {
                assert(ciphertext.len == ciphertext_length);
                const ct_pq = ciphertext[0..pq_ciphertext_length];
                const ct_x = ciphertext[pq_ciphertext_length..][0..32];
                var ss_pq = self.pq_sk.decaps(ct_pq);
                defer std.crypto.secureZero(u8, &ss_pq);
                var ss_x = X25519.scalarmult(self.x_sk, ct_x.*) catch return error.WeakPublicKey;
                defer std.crypto.secureZero(u8, &ss_x);
                const ss = combine(&ss_pq, &ss_x, ct_x, &self.x_pk);
                assert(ss.len == shared_secret_length);
                return ss;
            }
        };

        fn combine(
            ss_pq: *const [32]u8,
            ss_x: *const [32]u8,
            ct_x: *const [32]u8,
            pk_x: *const [32]u8,
        ) SharedSecret {
            assert(ss_pq.len == 32 and ss_x.len == 32);
            var hasher = shake.Sha3_256.Hasher.init();
            defer std.crypto.secureZero(u8, std.mem.asBytes(&hasher));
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
            assert(seed.len == seed_length);
            var buf: [PqKem.seed_length + X25519.secret_length]u8 = undefined;
            defer std.crypto.secureZero(u8, &buf);
            shake.shake256(seed, &buf);

            var pk: PublicKey = undefined;
            pk[0..pq_public_key_length].* = PqKem.keygen_public_only(buf[0..PqKem.seed_length]);
            var x_sk = buf[PqKem.seed_length..][0..X25519.secret_length].*;
            defer std.crypto.secureZero(u8, &x_sk);
            pk[pq_public_key_length..].* = X25519.recoverPublicKey(x_sk);
            assert(pk.len == public_key_length);
            return .{ .public_key = pk, .secret_key = seed.* };
        }

        pub fn encaps_deterministic(
            public_key: *const PublicKey,
            seed: *const [encaps_seed_length]u8,
        ) Error!Encapsulated {
            assert(public_key.len == public_key_length);
            assert(seed.len == encaps_seed_length);
            const pk_pq = public_key[0..pq_public_key_length];
            const pk_x = public_key[pq_public_key_length..][0..32];

            var pq_enc = PqKem.encaps_deterministic(pk_pq, seed[0..32]) catch
                return error.InvalidPublicKey;
            defer std.crypto.secureZero(u8, &pq_enc.shared_secret);

            var eph_sk = seed[32..64].*;
            defer std.crypto.secureZero(u8, &eph_sk);
            const ct_x = X25519.recoverPublicKey(eph_sk);
            var ss_x = X25519.scalarmult(eph_sk, pk_x.*) catch return error.WeakPublicKey;
            defer std.crypto.secureZero(u8, &ss_x);

            var ct_out: Ciphertext = undefined;
            ct_out[0..pq_ciphertext_length].* = pq_enc.ciphertext;
            ct_out[pq_ciphertext_length..].* = ct_x;
            const ss = combine(&pq_enc.shared_secret, &ss_x, &ct_x, pk_x);
            assert(ss.len == shared_secret_length);
            return .{ .shared_secret = ss, .ciphertext = ct_out };
        }

        pub fn decaps(
            secret_key: *const SecretKey,
            ciphertext: *const Ciphertext,
        ) Error!SharedSecret {
            assert(secret_key.len == secret_key_length);
            assert(ciphertext.len == ciphertext_length);
            var expanded = ExpandedSecretKey.from_seed(secret_key);
            defer expanded.zeroize();
            return expanded.decaps(ciphertext);
        }
    };
}

pub const XWing = HybridKem(ml_kem.MlKem768, "\\.//^\\");
pub const X25519MlKem1024 = HybridKem(ml_kem.MlKem1024, "MLKEM1024-X25519");

comptime {
    assert(XWing.public_key_length == 1216 and XWing.ciphertext_length == 1120);
    assert(X25519MlKem1024.public_key_length == 1600 and X25519MlKem1024.ciphertext_length == 1600);
}

// ============================================================================
// Tests (differential vs std.crypto.kem.hybrid.MlKem768X25519 + fuzzing)
// ============================================================================

const testing = std.testing;
const StdXWing = std.crypto.kem.hybrid.MlKem768X25519;
const Prng = @import("../../../testing/prng.zig").Prng;
const fuzz = @import("../../../testing/fuzz.zig");

test "pq/hybrid_kem: X-Wing differential vs std (120 seeds + corrupted ciphertexts)" {
    var prng = Prng.init(0x5857_494e_4731);
    for (0..120) |_| {
        var seed: [XWing.seed_length]u8 = undefined;
        var eseed: [XWing.encaps_seed_length]u8 = undefined;
        prng.fill(&seed);
        prng.fill(&eseed);

        const kp = XWing.keygen_deterministic(&seed);
        const std_kp = try StdXWing.KeyPair.generateDeterministic(seed);
        try testing.expectEqual(std_kp.public_key.toBytes(), kp.public_key);
        try testing.expectEqual(std_kp.secret_key.toBytes(), kp.secret_key);

        const enc = try XWing.encaps_deterministic(&kp.public_key, &eseed);
        const std_enc = try std_kp.public_key.encapsDeterministic(&eseed);
        try testing.expectEqual(std_enc.ciphertext, enc.ciphertext);
        try testing.expectEqual(std_enc.shared_secret, enc.shared_secret);

        const dec = try XWing.decaps(&kp.secret_key, &enc.ciphertext);
        const std_dec = try std_kp.secret_key.decaps(&enc.ciphertext);
        try testing.expectEqual(enc.shared_secret, dec);
        try testing.expectEqual(std_dec, dec);

        var expanded = XWing.ExpandedSecretKey.from_seed(&kp.secret_key);
        defer expanded.zeroize();
        try testing.expectEqual(dec, try expanded.decaps(&enc.ciphertext));

        // Corrupt PQ portion of ciphertext: implicit rejection must match std byte-for-byte.
        var bad_pq_ct = enc.ciphertext;
        const pq_idx: usize = @intCast(prng.below(XWing.pq_ciphertext_length));
        bad_pq_ct[pq_idx] ^= 0x01;
        const rej_pq = try XWing.decaps(&kp.secret_key, &bad_pq_ct);
        const std_rej_pq = try std_kp.secret_key.decaps(&bad_pq_ct);
        try testing.expectEqual(std_rej_pq, rej_pq);
        try testing.expect(!std.mem.eql(u8, &rej_pq, &enc.shared_secret));

        // Corrupt X25519 portion of ciphertext: decaps output must match std byte-for-byte.
        var bad_x_ct = enc.ciphertext;
        bad_x_ct[XWing.pq_ciphertext_length + @as(usize, @intCast(prng.below(32)))] ^= 0x80;
        const ours_x = XWing.decaps(&kp.secret_key, &bad_x_ct);
        const std_x = std_kp.secret_key.decaps(&bad_x_ct);
        if (ours_x) |ss_ours| {
            const ss_std = try std_x;
            try testing.expectEqual(ss_std, ss_ours);
            try testing.expect(!std.mem.eql(u8, &ss_ours, &enc.shared_secret));
        } else |_| {
            try testing.expect(std.meta.isError(std_x));
        }
    }
}

test "pq/hybrid_kem: rejects low-order X25519 points and invalid ML-KEM keys" {
    const seed: [32]u8 = @splat(0x55);
    const eseed: [64]u8 = @splat(0x66);
    inline for (.{ XWing, X25519MlKem1024 }) |Kem| {
        const kp = Kem.keygen_deterministic(&seed);
        const enc = try Kem.encaps_deterministic(&kp.public_key, &eseed);

        // Low-order all-zero X25519 public key rejected in encaps.
        var zero_x_pk = kp.public_key;
        @memset(zero_x_pk[Kem.pq_public_key_length..], 0);
        try testing.expectError(
            error.WeakPublicKey,
            Kem.encaps_deterministic(&zero_x_pk, &eseed),
        );

        // Low-order all-zero X25519 ciphertext rejected in decaps.
        var zero_x_ct = enc.ciphertext;
        @memset(zero_x_ct[Kem.pq_ciphertext_length..], 0);
        try testing.expectError(
            error.WeakPublicKey,
            Kem.decaps(&kp.secret_key, &zero_x_ct),
        );

        // Non-canonical ML-KEM coefficient (4095 >= 3329) rejected in encaps.
        var bad_pq_pk = kp.public_key;
        bad_pq_pk[0] = 0xff;
        bad_pq_pk[1] |= 0x0f;
        try testing.expectError(
            error.InvalidPublicKey,
            Kem.encaps_deterministic(&bad_pq_pk, &eseed),
        );
    }

    // Confirm std X-Wing also rejects all-zero X25519 and invalid ML-KEM public keys.
    const std_kp = try StdXWing.KeyPair.generateDeterministic(seed);
    var zero_x_pk = std_kp.public_key.toBytes();
    @memset(zero_x_pk[XWing.pq_public_key_length..], 0);
    try testing.expect(std.meta.isError(
        StdXWing.PublicKey.fromBytes(&zero_x_pk).encapsDeterministic(&eseed),
    ));
    var bad_pq_pk = std_kp.public_key.toBytes();
    bad_pq_pk[0] = 0xff;
    bad_pq_pk[1] |= 0x0f;
    try testing.expect(std.meta.isError(
        StdXWing.PublicKey.fromBytes(&bad_pq_pk).encapsDeterministic(&eseed),
    ));
}

test "pq/hybrid_kem: X25519MlKem1024 round-trip and implicit rejection" {
    var prng = Prng.init(0x1024_2551);
    for (0..32) |_| {
        var seed: [X25519MlKem1024.seed_length]u8 = undefined;
        var eseed: [X25519MlKem1024.encaps_seed_length]u8 = undefined;
        prng.fill(&seed);
        prng.fill(&eseed);

        const kp = X25519MlKem1024.keygen_deterministic(&seed);
        const enc = try X25519MlKem1024.encaps_deterministic(&kp.public_key, &eseed);
        const dec = try X25519MlKem1024.decaps(&kp.secret_key, &enc.ciphertext);
        try testing.expectEqual(enc.shared_secret, dec);

        var bad_ct = enc.ciphertext;
        bad_ct[@intCast(prng.below(X25519MlKem1024.pq_ciphertext_length))] ^= 0x04;
        const rej = try X25519MlKem1024.decaps(&kp.secret_key, &bad_ct);
        try testing.expect(!std.mem.eql(u8, &rej, &enc.shared_secret));
    }
}

fn fuzz_xwing_bytes(_: void, input: []const u8) anyerror!void {
    var seeds: [96]u8 = undefined;
    shake.shake256(input, &seeds);
    const kp = XWing.keygen_deterministic(seeds[0..32]);
    const std_kp = try StdXWing.KeyPair.generateDeterministic(seeds[0..32].*);
    try testing.expectEqual(std_kp.public_key.toBytes(), kp.public_key);

    const enc = try XWing.encaps_deterministic(&kp.public_key, seeds[32..96]);
    const std_enc = try std_kp.public_key.encapsDeterministic(seeds[32..96]);
    try testing.expectEqual(std_enc.ciphertext, enc.ciphertext);
    try testing.expectEqual(std_enc.shared_secret, enc.shared_secret);
    try testing.expectEqual(enc.shared_secret, try XWing.decaps(&kp.secret_key, &enc.ciphertext));

    // Arbitrary bytes as ciphertext and public key must never panic and must agree with std.
    var raw_ct: XWing.Ciphertext = @splat(0);
    const ct_take = @min(input.len, raw_ct.len);
    @memcpy(raw_ct[0..ct_take], input[0..ct_take]);
    const ours_dec = XWing.decaps(&kp.secret_key, &raw_ct);
    const std_dec = std_kp.secret_key.decaps(&raw_ct);
    if (ours_dec) |ss| {
        try testing.expectEqual(try std_dec, ss);
    } else |_| {
        try testing.expect(std.meta.isError(std_dec));
    }

    var raw_pk: XWing.PublicKey = @splat(0);
    const pk_take = @min(input.len, raw_pk.len);
    @memcpy(raw_pk[0..pk_take], input[0..pk_take]);
    const ours_enc = XWing.encaps_deterministic(&raw_pk, seeds[32..96]);
    const std_raw_enc = StdXWing.PublicKey.fromBytes(&raw_pk).encapsDeterministic(seeds[32..96]);
    if (ours_enc) |res| {
        const sres = try std_raw_enc;
        try testing.expectEqual(sres.ciphertext, res.ciphertext);
        try testing.expectEqual(sres.shared_secret, res.shared_secret);
    } else |_| {
        try testing.expect(std.meta.isError(std_raw_enc));
    }
}

fn fuzz_x25519_ml_kem_1024_bytes(_: void, input: []const u8) anyerror!void {
    var seeds: [96]u8 = undefined;
    shake.shake256(input, &seeds);
    const kp = X25519MlKem1024.keygen_deterministic(seeds[0..32]);
    const enc = try X25519MlKem1024.encaps_deterministic(&kp.public_key, seeds[32..96]);
    const dec = try X25519MlKem1024.decaps(&kp.secret_key, &enc.ciphertext);
    try testing.expectEqual(enc.shared_secret, dec);

    var raw_pk: X25519MlKem1024.PublicKey = @splat(0);
    const pk_take = @min(input.len, raw_pk.len);
    @memcpy(raw_pk[0..pk_take], input[0..pk_take]);
    _ = X25519MlKem1024.encaps_deterministic(&raw_pk, seeds[32..96]) catch {};

    var raw_ct: X25519MlKem1024.Ciphertext = @splat(0);
    const ct_take = @min(input.len, raw_ct.len);
    @memcpy(raw_ct[0..ct_take], input[0..ct_take]);
    _ = X25519MlKem1024.decaps(&kp.secret_key, &raw_ct) catch {};
}

test "pq/hybrid_kem: fuzz X-Wing against std" {
    try fuzz.run_bytes({}, fuzz_xwing_bytes, .{
        .seed = 0x5857_494e_4700,
        .iterations = 48,
        .input_size_max = 1600,
    });
}

test "pq/hybrid_kem: fuzz X25519MlKem1024" {
    try fuzz.run_bytes({}, fuzz_x25519_ml_kem_1024_bytes, .{
        .seed = 0x1024_2551_0000,
        .iterations = 32,
        .input_size_max = 1800,
    });
}
