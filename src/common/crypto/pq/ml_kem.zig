//! FIPS 203 ML-KEM (ML-KEM-512, ML-KEM-768, ML-KEM-1024).
//!
//! Public contract for needlefish's post-quantum key encapsulation mechanism.
//! ML-KEM-1024 is the CNSA 2.0 parameter set (NIST Category 5).

const std = @import("std");
const assert = std.debug.assert;
const std_ml_kem = std.crypto.kem.ml_kem;

pub const Error = error{
    /// Encapsulation key failed FIPS 203 §7.2 modulus check (coefficient >= q = 3329).
    InvalidPublicKey,
    /// Decapsulation key failed structural or embedded public-key validation.
    InvalidSecretKey,
};

fn MlKemContract(comptime Impl: type, comptime rank: u8) type {
    comptime {
        assert(rank == 2 or rank == 3 or rank == 4);
        assert(Impl.shared_length == 32);
        assert(Impl.seed_length == 64);
        assert(Impl.encaps_seed_length == 32);
    }
    return struct {
        pub const name = Impl.name;
        pub const k: u8 = rank;
        pub const public_key_length: usize = Impl.PublicKey.encoded_length;
        pub const secret_key_length: usize = Impl.SecretKey.encoded_length;
        pub const ciphertext_length: usize = Impl.ciphertext_length;
        pub const shared_secret_length: usize = Impl.shared_length;
        pub const seed_length: usize = Impl.seed_length;
        pub const encaps_seed_length: usize = Impl.encaps_seed_length;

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

        pub fn keygen_deterministic(seed: *const [seed_length]u8) KeyPair {
            const kp = Impl.KeyPair.generateDeterministic(seed.*) catch unreachable;
            const out: KeyPair = .{
                .public_key = kp.public_key.toBytes(),
                .secret_key = kp.secret_key.toBytes(),
            };
            assert(out.public_key.len == public_key_length);
            assert(out.secret_key.len == secret_key_length);
            return out;
        }

        pub fn validate_public_key(public_key: *const PublicKey) Error!void {
            _ = Impl.PublicKey.fromBytes(public_key) catch return error.InvalidPublicKey;
        }

        pub fn encaps_deterministic(
            public_key: *const PublicKey,
            seed: *const [encaps_seed_length]u8,
        ) Error!Encapsulated {
            const pk = Impl.PublicKey.fromBytes(public_key) catch return error.InvalidPublicKey;
            const res = pk.encapsDeterministic(seed);
            assert(res.shared_secret.len == shared_secret_length);
            assert(res.ciphertext.len == ciphertext_length);
            return .{
                .shared_secret = res.shared_secret,
                .ciphertext = res.ciphertext,
            };
        }

        pub fn decaps(
            secret_key: *const SecretKey,
            ciphertext: *const Ciphertext,
        ) Error!SharedSecret {
            const sk = Impl.SecretKey.fromBytes(secret_key) catch return error.InvalidSecretKey;
            const ss = sk.decaps(ciphertext) catch return error.InvalidSecretKey;
            assert(ss.len == shared_secret_length);
            return ss;
        }
    };
}

pub const MlKem512 = MlKemContract(std_ml_kem.MLKem512, 2);
pub const MlKem768 = MlKemContract(std_ml_kem.MLKem768, 3);
pub const MlKem1024 = MlKemContract(std_ml_kem.MLKem1024, 4);

comptime {
    assert(MlKem512.public_key_length == 800 and MlKem512.ciphertext_length == 768);
    assert(MlKem768.public_key_length == 1184 and MlKem768.ciphertext_length == 1088);
    assert(MlKem1024.public_key_length == 1568 and MlKem1024.ciphertext_length == 1568);
    assert(MlKem1024.secret_key_length == 3168);
}

test "pq/ml_kem: contract smoke round-trip for 512, 768, 1024" {
    inline for (.{ MlKem512, MlKem768, MlKem1024 }) |Kem| {
        const seed: [Kem.seed_length]u8 = @splat(0x42);
        const eseed: [Kem.encaps_seed_length]u8 = @splat(0x24);
        const kp = Kem.keygen_deterministic(&seed);
        try Kem.validate_public_key(&kp.public_key);
        const enc = try Kem.encaps_deterministic(&kp.public_key, &eseed);
        const dec = try Kem.decaps(&kp.secret_key, &enc.ciphertext);
        try std.testing.expectEqual(enc.shared_secret, dec);
    }
}
