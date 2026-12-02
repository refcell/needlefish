//! FIPS 204 ML-DSA (ML-DSA-44, ML-DSA-65, ML-DSA-87) + EIP-8355 precompile verification.
//!
//! Public contract for needlefish's post-quantum digital signatures.
//! ML-DSA-87 is the CNSA 2.0 signature parameter set (NIST Category 5).

const std = @import("std");
const assert = std.debug.assert;
const std_ml_dsa = std.crypto.sign.mldsa;

pub const Error = error{
    ContextTooLong,
    InvalidPublicKey,
    InvalidSecretKey,
    InvalidSignature,
    VerificationFailed,
};

fn MlDsaContract(comptime Impl: type, comptime k_val: u8, comptime l_val: u8) type {
    comptime {
        assert(Impl.seed_length == 32);
        assert(Impl.noise_length == 32);
    }
    return struct {
        pub const name = Impl.name;
        pub const k: u8 = k_val;
        pub const l: u8 = l_val;
        pub const public_key_length: usize = Impl.PublicKey.encoded_length;
        pub const secret_key_length: usize = Impl.SecretKey.encoded_length;
        pub const signature_length: usize = Impl.Signature.encoded_length;
        pub const seed_length: usize = Impl.seed_length;
        pub const noise_length: usize = Impl.noise_length;
        pub const context_length_max: usize = 255;

        pub const PublicKey = [public_key_length]u8;
        pub const SecretKey = [secret_key_length]u8;
        pub const Signature = [signature_length]u8;

        pub const KeyPair = struct {
            public_key: PublicKey,
            secret_key: SecretKey,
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

        pub fn public_key_from_secret(secret_key: *const SecretKey) Error!PublicKey {
            const sk = Impl.SecretKey.fromBytes(secret_key.*) catch return error.InvalidSecretKey;
            const pk = sk.public().toBytes();
            assert(pk.len == public_key_length);
            return pk;
        }

        pub fn sign(
            secret_key: *const SecretKey,
            message: []const u8,
            noise: ?*const [noise_length]u8,
        ) Error!Signature {
            return sign_with_context(secret_key, message, "", noise);
        }

        pub fn sign_with_context(
            secret_key: *const SecretKey,
            message: []const u8,
            context: []const u8,
            noise: ?*const [noise_length]u8,
        ) Error!Signature {
            if (context.len > context_length_max) return error.ContextTooLong;
            const sk = Impl.SecretKey.fromBytes(secret_key.*) catch return error.InvalidSecretKey;
            const noise_opt: ?[noise_length]u8 = if (noise) |n| n.* else null;
            var signer = sk.signerWithContext(noise_opt, context) catch
                return error.ContextTooLong;
            signer.update(message);
            const sig = signer.finalize().toBytes();
            assert(sig.len == signature_length);
            return sig;
        }

        pub fn verify(
            public_key: *const PublicKey,
            message: []const u8,
            signature: *const Signature,
        ) bool {
            return verify_with_context(public_key, message, signature, "");
        }

        pub fn verify_with_context(
            public_key: *const PublicKey,
            message: []const u8,
            signature: *const Signature,
            context: []const u8,
        ) bool {
            if (context.len > context_length_max) return false;
            const pk = Impl.PublicKey.fromBytes(public_key.*) catch return false;
            const sig = Impl.Signature.fromBytes(signature.*) catch return false;
            sig.verifyWithContext(message, pk, context) catch return false;
            return true;
        }

        /// EIP-8355 precompile semantics: `pubkey || signature || message`, empty context.
        /// Always returns a 32-byte word (`0x00..01` valid, `0x00..00` invalid or short).
        pub fn precompile_verify(input: []const u8) [32]u8 {
            var out: [32]u8 = @splat(0);
            const min_len = public_key_length + signature_length;
            if (input.len < min_len) return out;
            const pk = input[0..public_key_length];
            const sig = input[public_key_length..min_len];
            const msg = input[min_len..];
            if (verify(pk, msg, sig)) out[31] = 1;
            assert(out[31] == 0 or out[31] == 1);
            return out;
        }
    };
}

pub const MlDsa44 = MlDsaContract(std_ml_dsa.MLDSA44, 4, 4);
pub const MlDsa65 = MlDsaContract(std_ml_dsa.MLDSA65, 6, 5);
pub const MlDsa87 = MlDsaContract(std_ml_dsa.MLDSA87, 8, 7);

comptime {
    assert(MlDsa44.public_key_length == 1312 and MlDsa44.signature_length == 2420);
    assert(MlDsa65.public_key_length == 1952 and MlDsa65.signature_length == 3309);
    assert(MlDsa87.public_key_length == 2592 and MlDsa87.signature_length == 4627);
    assert(MlDsa44.secret_key_length == 2560);
    assert(MlDsa65.secret_key_length == 4032);
    assert(MlDsa87.secret_key_length == 4896);
}

test "pq/ml_dsa: contract smoke round-trip and EIP-8355 precompile helper" {
    inline for (.{ MlDsa44, MlDsa65, MlDsa87 }) |Dsa| {
        const seed: [32]u8 = @splat(0x77);
        const kp = Dsa.keygen_deterministic(&seed);
        const msg = "Hello world";
        const sig = try Dsa.sign(&kp.secret_key, msg, null);
        try std.testing.expect(Dsa.verify(&kp.public_key, msg, &sig));
        var input: [Dsa.public_key_length + Dsa.signature_length + msg.len]u8 = undefined;
        input[0..Dsa.public_key_length].* = kp.public_key;
        input[Dsa.public_key_length..][0..Dsa.signature_length].* = sig;
        input[Dsa.public_key_length + Dsa.signature_length ..].* = msg.*;
        try std.testing.expectEqual(@as(u8, 1), Dsa.precompile_verify(&input)[31]);
        input[Dsa.public_key_length] ^= 1;
        try std.testing.expectEqual(@as(u8, 0), Dsa.precompile_verify(&input)[31]);
    }
}
