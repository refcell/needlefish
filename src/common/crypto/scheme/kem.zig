//! Commonware-style composable Key Encapsulation Mechanism (KEM) traits and registry.
//!
//! Lets transport protocols (libp2p Noise XXhfs, execution RLPx, discv5) swap between
//! ML-KEM-512, ML-KEM-768, CNSA 2.0 ML-KEM-1024, X-Wing, and X25519+ML-KEM-1024 at
//! comptime with zero overhead or negotiate them dynamically by `KemId`.

const std = @import("std");
const assert = std.debug.assert;
const pq = @import("../pq/root.zig");
const fuzz = @import("../../../testing/fuzz.zig");

pub const Error = error{
    UnsupportedKem,
    InvalidPublicKey,
    InvalidSecretKey,
    InvalidCiphertext,
    WeakPublicKey,
    BufferTooSmall,
};

pub const shared_secret_bytes: usize = 32;

pub const KemId = enum(u8) {
    ml_kem_512 = 0x01,
    ml_kem_768 = 0x02,
    ml_kem_1024 = 0x03,
    xwing = 0x10,
    x25519_ml_kem_1024 = 0x11,

    pub fn from_byte(byte: u8) ?KemId {
        return switch (byte) {
            0x01 => .ml_kem_512,
            0x02 => .ml_kem_768,
            0x03 => .ml_kem_1024,
            0x10 => .xwing,
            0x11 => .x25519_ml_kem_1024,
            else => null,
        };
    }

    pub fn is_post_quantum(id: KemId) bool {
        _ = id;
        return true;
    }

    pub fn public_key_length(id: KemId) usize {
        return switch (id) {
            .ml_kem_512 => MlKem512.public_key_length,
            .ml_kem_768 => MlKem768.public_key_length,
            .ml_kem_1024 => MlKem1024.public_key_length,
            .xwing => XWing.public_key_length,
            .x25519_ml_kem_1024 => X25519MlKem1024.public_key_length,
        };
    }

    pub fn secret_key_length(id: KemId) usize {
        return switch (id) {
            .ml_kem_512 => MlKem512.secret_key_length,
            .ml_kem_768 => MlKem768.secret_key_length,
            .ml_kem_1024 => MlKem1024.secret_key_length,
            .xwing => XWing.secret_key_length,
            .x25519_ml_kem_1024 => X25519MlKem1024.secret_key_length,
        };
    }

    pub fn ciphertext_length(id: KemId) usize {
        return switch (id) {
            .ml_kem_512 => MlKem512.ciphertext_length,
            .ml_kem_768 => MlKem768.ciphertext_length,
            .ml_kem_1024 => MlKem1024.ciphertext_length,
            .xwing => XWing.ciphertext_length,
            .x25519_ml_kem_1024 => X25519MlKem1024.ciphertext_length,
        };
    }

    pub fn encaps_seed_length(id: KemId) usize {
        return switch (id) {
            .ml_kem_512 => MlKem512.encaps_seed_length,
            .ml_kem_768 => MlKem768.encaps_seed_length,
            .ml_kem_1024 => MlKem1024.encaps_seed_length,
            .xwing => XWing.encaps_seed_length,
            .x25519_ml_kem_1024 => X25519MlKem1024.encaps_seed_length,
        };
    }
};

/// Compile-time trait check for composable KEM schemes.
pub fn validate(comptime K: type) void {
    comptime {
        assert(@hasDecl(K, "kem_id"));
        assert(@hasDecl(K, "name"));
        assert(@hasDecl(K, "is_post_quantum"));
        assert(@hasDecl(K, "seed_length"));
        assert(@hasDecl(K, "encaps_seed_length"));
        assert(@hasDecl(K, "public_key_length"));
        assert(@hasDecl(K, "secret_key_length"));
        assert(@hasDecl(K, "ciphertext_length"));
        assert(@hasDecl(K, "shared_secret_length"));
        assert(@hasDecl(K, "PublicKey"));
        assert(@hasDecl(K, "SecretKey"));
        assert(@hasDecl(K, "Ciphertext"));
        assert(@hasDecl(K, "SharedSecret"));
        assert(@hasDecl(K, "KeyPair"));
        assert(@hasDecl(K, "Encapsulated"));
        assert(@hasDecl(K, "keygen_deterministic"));
        assert(@hasDecl(K, "validate_public_key"));
        assert(@hasDecl(K, "encaps_deterministic"));
        assert(@hasDecl(K, "decaps"));
        assert(K.shared_secret_length == shared_secret_bytes);
    }
}

fn MlKemAdapter(comptime Kem: type, comptime id: KemId) type {
    return struct {
        pub const kem_id: KemId = id;
        pub const name: []const u8 = Kem.name;
        pub const is_post_quantum: bool = true;
        pub const seed_length: usize = Kem.seed_length;
        pub const encaps_seed_length: usize = Kem.encaps_seed_length;
        pub const public_key_length: usize = Kem.public_key_length;
        pub const secret_key_length: usize = Kem.secret_key_length;
        pub const ciphertext_length: usize = Kem.ciphertext_length;
        pub const shared_secret_length: usize = Kem.shared_secret_length;

        pub const PublicKey = Kem.PublicKey;
        pub const SecretKey = Kem.SecretKey;
        pub const Ciphertext = Kem.Ciphertext;
        pub const SharedSecret = Kem.SharedSecret;
        pub const KeyPair = Kem.KeyPair;
        pub const Encapsulated = Kem.Encapsulated;

        pub fn keygen_deterministic(seed: *const [seed_length]u8) KeyPair {
            const kp = Kem.keygen_deterministic(seed);
            assert(kp.public_key.len == public_key_length);
            return kp;
        }

        pub fn validate_public_key(public_key: *const PublicKey) Error!void {
            Kem.validate_public_key(public_key) catch return error.InvalidPublicKey;
        }

        pub fn encaps_deterministic(
            public_key: *const PublicKey,
            seed: *const [encaps_seed_length]u8,
        ) Error!Encapsulated {
            const res = Kem.encaps_deterministic(public_key, seed) catch
                return error.InvalidPublicKey;
            assert(res.shared_secret.len == shared_secret_length);
            return res;
        }

        pub fn decaps(
            secret_key: *const SecretKey,
            ciphertext: *const Ciphertext,
        ) Error!SharedSecret {
            const ss = Kem.decaps(secret_key, ciphertext) catch return error.InvalidSecretKey;
            assert(ss.len == shared_secret_length);
            return ss;
        }
    };
}

fn HybridKemAdapter(comptime Kem: type, comptime id: KemId, comptime label_name: []const u8) type {
    return struct {
        pub const kem_id: KemId = id;
        pub const name: []const u8 = label_name;
        pub const is_post_quantum: bool = true;
        pub const seed_length: usize = Kem.seed_length;
        pub const encaps_seed_length: usize = Kem.encaps_seed_length;
        pub const public_key_length: usize = Kem.public_key_length;
        pub const secret_key_length: usize = Kem.secret_key_length;
        pub const ciphertext_length: usize = Kem.ciphertext_length;
        pub const shared_secret_length: usize = Kem.shared_secret_length;

        pub const PublicKey = Kem.PublicKey;
        pub const SecretKey = Kem.SecretKey;
        pub const Ciphertext = Kem.Ciphertext;
        pub const SharedSecret = Kem.SharedSecret;
        pub const KeyPair = Kem.KeyPair;
        pub const Encapsulated = Kem.Encapsulated;

        pub fn keygen_deterministic(seed: *const [seed_length]u8) KeyPair {
            const kp = Kem.keygen_deterministic(seed);
            assert(kp.public_key.len == public_key_length);
            return kp;
        }

        pub fn validate_public_key(public_key: *const PublicKey) Error!void {
            const pq_len = Kem.pq_public_key_length;
            if (id == .xwing) {
                pq.MlKem768.validate_public_key(public_key[0..pq_len]) catch
                    return error.InvalidPublicKey;
            } else {
                pq.MlKem1024.validate_public_key(public_key[0..pq_len]) catch
                    return error.InvalidPublicKey;
            }
            const x_pub = public_key[pq_len..][0..32];
            if (std.mem.allEqual(u8, x_pub, 0)) return error.WeakPublicKey;
            assert(public_key.len == public_key_length);
        }

        pub fn encaps_deterministic(
            public_key: *const PublicKey,
            seed: *const [encaps_seed_length]u8,
        ) Error!Encapsulated {
            const res = Kem.encaps_deterministic(public_key, seed) catch |err| {
                return switch (err) {
                    error.WeakPublicKey => error.WeakPublicKey,
                    else => error.InvalidPublicKey,
                };
            };
            assert(res.shared_secret.len == shared_secret_length);
            return res;
        }

        pub fn decaps(
            secret_key: *const SecretKey,
            ciphertext: *const Ciphertext,
        ) Error!SharedSecret {
            const ss = Kem.decaps(secret_key, ciphertext) catch |err| {
                return switch (err) {
                    error.WeakPublicKey => error.WeakPublicKey,
                    else => error.InvalidSecretKey,
                };
            };
            assert(ss.len == shared_secret_length);
            return ss;
        }
    };
}

pub const MlKem512 = MlKemAdapter(pq.MlKem512, .ml_kem_512);
pub const MlKem768 = MlKemAdapter(pq.MlKem768, .ml_kem_768);
pub const MlKem1024 = MlKemAdapter(pq.MlKem1024, .ml_kem_1024);
pub const XWing = HybridKemAdapter(pq.XWing, .xwing, "X-Wing");
pub const X25519MlKem1024 = HybridKemAdapter(
    pq.X25519MlKem1024,
    .x25519_ml_kem_1024,
    "X25519+ML-KEM-1024",
);

/// Wire-agile KEM dispatch by `KemId`.
pub const DynamicKem = struct {
    pub const EncapsResult = struct {
        shared_secret: [shared_secret_bytes]u8,
        ciphertext: []const u8,
    };

    pub fn encaps_deterministic(
        kem_id: KemId,
        public_key: []const u8,
        seed: []const u8,
        ct_out: []u8,
    ) Error!EncapsResult {
        if (public_key.len != kem_id.public_key_length()) return error.InvalidPublicKey;
        if (seed.len != kem_id.encaps_seed_length()) return error.InvalidSecretKey;
        if (ct_out.len < kem_id.ciphertext_length()) return error.BufferTooSmall;
        return switch (kem_id) {
            .ml_kem_512 => encaps_impl(MlKem512, public_key, seed, ct_out),
            .ml_kem_768 => encaps_impl(MlKem768, public_key, seed, ct_out),
            .ml_kem_1024 => encaps_impl(MlKem1024, public_key, seed, ct_out),
            .xwing => encaps_impl(XWing, public_key, seed, ct_out),
            .x25519_ml_kem_1024 => encaps_impl(X25519MlKem1024, public_key, seed, ct_out),
        };
    }

    fn encaps_impl(
        comptime K: type,
        pk: []const u8,
        seed: []const u8,
        ct_out: []u8,
    ) Error!EncapsResult {
        assert(pk.len == K.public_key_length and ct_out.len >= K.ciphertext_length);
        const res = try K.encaps_deterministic(
            pk[0..K.public_key_length],
            seed[0..K.encaps_seed_length],
        );
        ct_out[0..K.ciphertext_length].* = res.ciphertext;
        return .{
            .shared_secret = res.shared_secret,
            .ciphertext = ct_out[0..K.ciphertext_length],
        };
    }

    pub fn decaps(
        kem_id: KemId,
        secret_key: []const u8,
        ciphertext: []const u8,
    ) Error![shared_secret_bytes]u8 {
        if (secret_key.len != kem_id.secret_key_length()) return error.InvalidSecretKey;
        if (ciphertext.len != kem_id.ciphertext_length()) return error.InvalidCiphertext;
        return switch (kem_id) {
            .ml_kem_512 => MlKem512.decaps(
                secret_key[0..MlKem512.secret_key_length],
                ciphertext[0..MlKem512.ciphertext_length],
            ),
            .ml_kem_768 => MlKem768.decaps(
                secret_key[0..MlKem768.secret_key_length],
                ciphertext[0..MlKem768.ciphertext_length],
            ),
            .ml_kem_1024 => MlKem1024.decaps(
                secret_key[0..MlKem1024.secret_key_length],
                ciphertext[0..MlKem1024.ciphertext_length],
            ),
            .xwing => XWing.decaps(
                secret_key[0..XWing.secret_key_length],
                ciphertext[0..XWing.ciphertext_length],
            ),
            .x25519_ml_kem_1024 => X25519MlKem1024.decaps(
                secret_key[0..X25519MlKem1024.secret_key_length],
                ciphertext[0..X25519MlKem1024.ciphertext_length],
            ),
        };
    }
};

comptime {
    validate(MlKem512);
    validate(MlKem768);
    validate(MlKem1024);
    validate(XWing);
    validate(X25519MlKem1024);
}

const testing = std.testing;

test "scheme/kem: all 5 composable KEMs round-trip and implicit-reject tampered ct" {
    const kems = .{ MlKem512, MlKem768, MlKem1024, XWing, X25519MlKem1024 };
    inline for (kems) |K| {
        const seed: [K.seed_length]u8 = @splat(0x20 +% @backingInt(K.kem_id));
        const eseed: [K.encaps_seed_length]u8 = @splat(0x40 +% @backingInt(K.kem_id));
        const kp = K.keygen_deterministic(&seed);
        try K.validate_public_key(&kp.public_key);
        var ct_buf: [2048]u8 = undefined;
        const enc = try DynamicKem.encaps_deterministic(
            K.kem_id,
            &kp.public_key,
            &eseed,
            &ct_buf,
        );
        const dec = try DynamicKem.decaps(K.kem_id, &kp.secret_key, enc.ciphertext);
        try testing.expectEqual(enc.shared_secret, dec);
        ct_buf[0] ^= 0x80;
        const bad = try DynamicKem.decaps(
            K.kem_id,
            &kp.secret_key,
            ct_buf[0..K.ciphertext_length],
        );
        try testing.expect(!std.mem.eql(u8, &enc.shared_secret, &bad));
    }
}

fn fuzz_dynamic_kem(_: void, input: []const u8) anyerror!void {
    if (input.len < 1) return;
    const kem_id = KemId.from_byte(input[0]) orelse return;
    var ct_buf: [2048]u8 = undefined;
    var seed_buf: [64]u8 = @splat(0x11);
    _ = DynamicKem.encaps_deterministic(
        kem_id,
        input[1..],
        seed_buf[0..kem_id.encaps_seed_length()],
        &ct_buf,
    ) catch return;
}

test "scheme/kem: fuzz DynamicKem rejects malformed public keys" {
    try fuzz.run_bytes({}, fuzz_dynamic_kem, .{ .input_size_max = 128, .iterations = 128 });
}
