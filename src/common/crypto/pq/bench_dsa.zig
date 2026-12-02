//! Micro benchmarks for native FIPS 204 ML-DSA (44/65/87) and EIP-8355
//! precompile verification against Zig stdlib (`std.crypto.sign.mldsa`).
//!
//! Exports `cases` in the shared `src/testing/bench.zig` table shape.

const std = @import("std");
const assert = std.debug.assert;
const ml_dsa = @import("ml_dsa.zig");
const std_mldsa = std.crypto.sign.mldsa;

pub const Case = struct {
    name: []const u8,
    iterations: u32,
    run: *const fn (iterations: u32) u64,
    bytes_per_op: u64 = 0,
};

/// EIP-8355 gas schedule for ML-DSA precompile verification.
pub const eip8355_gas_44: u64 = 6_500;
pub const eip8355_gas_65: u64 = 9_000;
pub const eip8355_gas_87: u64 = 13_500;

const bench_message = "needlefish EIP-8355 ML-DSA benchmark payload 0123456789abcdef";

fn Fixture(comptime Dsa: type) type {
    return struct {
        const input_len = Dsa.public_key_length + Dsa.signature_length + bench_message.len;

        var ready = false;
        var keypair: Dsa.KeyPair = undefined;
        var signature: Dsa.Signature = undefined;
        var precompile_input: [input_len]u8 = undefined;

        fn get() *const @This() {
            if (!ready) {
                const seed: [32]u8 = @splat(0x42);
                keypair = Dsa.keygen_deterministic(&seed);
                signature = Dsa.sign(&keypair.secret_key, bench_message, null) catch unreachable;
                precompile_input[0..Dsa.public_key_length].* = keypair.public_key;
                precompile_input[Dsa.public_key_length..][0..Dsa.signature_length].* = signature;
                precompile_input[Dsa.public_key_length + Dsa.signature_length ..].* =
                    bench_message.*;
                assert(Dsa.verify(&keypair.public_key, bench_message, &signature));
                assert(Dsa.precompile_verify(&precompile_input)[31] == 1);
                ready = true;
            }
            return &.{};
        }
    };
}

fn bench_keygen_ours(comptime Dsa: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            var seed: [32]u8 = @splat(0x31);
            var acc: u64 = 0;
            for (0..iterations) |i| {
                seed[0] = @truncate(i);
                const kp = Dsa.keygen_deterministic(&seed);
                acc +%= kp.public_key[32];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_keygen_std(comptime StdDsa: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            var seed: [32]u8 = @splat(0x31);
            var acc: u64 = 0;
            for (0..iterations) |i| {
                seed[0] = @truncate(i);
                const kp = StdDsa.KeyPair.generateDeterministic(seed) catch unreachable;
                const pk = kp.public_key.toBytes();
                acc +%= pk[32];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_sign_ours(comptime Dsa: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            _ = Fixture(Dsa).get();
            const sk = &Fixture(Dsa).keypair.secret_key;
            var acc: u64 = 0;
            for (0..iterations) |_| {
                const sig = Dsa.sign(sk, bench_message, null) catch unreachable;
                acc +%= sig[0];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_sign_std(comptime Dsa: type, comptime StdDsa: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            _ = Fixture(Dsa).get();
            const sk_bytes = Fixture(Dsa).keypair.secret_key;
            var acc: u64 = 0;
            for (0..iterations) |_| {
                const sk = StdDsa.SecretKey.fromBytes(sk_bytes) catch unreachable;
                var signer = sk.signer(null) catch unreachable;
                signer.update(bench_message);
                const sig = signer.finalize().toBytes();
                acc +%= sig[0];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_verify_ours(comptime Dsa: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            _ = Fixture(Dsa).get();
            const pk = &Fixture(Dsa).keypair.public_key;
            const sig = &Fixture(Dsa).signature;
            var valid: u64 = 0;
            for (0..iterations) |_| {
                valid += @intFromBool(Dsa.verify(pk, bench_message, sig));
            }
            assert(valid == iterations);
            return valid;
        }
    }.run;
}

fn bench_verify_std(comptime Dsa: type, comptime StdDsa: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            _ = Fixture(Dsa).get();
            const pk_bytes = Fixture(Dsa).keypair.public_key;
            const sig_bytes = Fixture(Dsa).signature;
            var valid: u64 = 0;
            for (0..iterations) |_| {
                const pk = StdDsa.PublicKey.fromBytes(pk_bytes) catch unreachable;
                const sig = StdDsa.Signature.fromBytes(sig_bytes) catch unreachable;
                sig.verify(bench_message, pk) catch unreachable;
                valid += 1;
            }
            assert(valid == iterations);
            return valid;
        }
    }.run;
}

fn bench_precompile_ours(comptime Dsa: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            _ = Fixture(Dsa).get();
            const input = &Fixture(Dsa).precompile_input;
            var valid: u64 = 0;
            for (0..iterations) |_| {
                valid += Dsa.precompile_verify(input)[31];
            }
            assert(valid == iterations);
            return valid;
        }
    }.run;
}

pub const cases = [_]Case{
    .{
        .name = "pq/ml-dsa-44 keygen",
        .iterations = 500,
        .run = bench_keygen_ours(ml_dsa.MlDsa44),
    },
    .{
        .name = "pq/ml-dsa-44 keygen (std)",
        .iterations = 500,
        .run = bench_keygen_std(std_mldsa.MLDSA44),
    },
    .{
        .name = "pq/ml-dsa-44 sign",
        .iterations = 200,
        .run = bench_sign_ours(ml_dsa.MlDsa44),
    },
    .{
        .name = "pq/ml-dsa-44 sign (std)",
        .iterations = 200,
        .run = bench_sign_std(ml_dsa.MlDsa44, std_mldsa.MLDSA44),
    },
    .{
        .name = "pq/ml-dsa-44 verify",
        .iterations = 500,
        .run = bench_verify_ours(ml_dsa.MlDsa44),
    },
    .{
        .name = "pq/ml-dsa-44 verify (std)",
        .iterations = 500,
        .run = bench_verify_std(ml_dsa.MlDsa44, std_mldsa.MLDSA44),
    },
    .{
        .name = "pq/ml-dsa-44 precompile_verify",
        .iterations = 500,
        .run = bench_precompile_ours(ml_dsa.MlDsa44),
    },
    .{
        .name = "pq/ml-dsa-65 keygen",
        .iterations = 300,
        .run = bench_keygen_ours(ml_dsa.MlDsa65),
    },
    .{
        .name = "pq/ml-dsa-65 keygen (std)",
        .iterations = 300,
        .run = bench_keygen_std(std_mldsa.MLDSA65),
    },
    .{
        .name = "pq/ml-dsa-65 sign",
        .iterations = 150,
        .run = bench_sign_ours(ml_dsa.MlDsa65),
    },
    .{
        .name = "pq/ml-dsa-65 sign (std)",
        .iterations = 150,
        .run = bench_sign_std(ml_dsa.MlDsa65, std_mldsa.MLDSA65),
    },
    .{
        .name = "pq/ml-dsa-65 verify",
        .iterations = 300,
        .run = bench_verify_ours(ml_dsa.MlDsa65),
    },
    .{
        .name = "pq/ml-dsa-65 verify (std)",
        .iterations = 300,
        .run = bench_verify_std(ml_dsa.MlDsa65, std_mldsa.MLDSA65),
    },
    .{
        .name = "pq/ml-dsa-65 precompile_verify",
        .iterations = 300,
        .run = bench_precompile_ours(ml_dsa.MlDsa65),
    },
    .{
        .name = "pq/ml-dsa-87 keygen",
        .iterations = 200,
        .run = bench_keygen_ours(ml_dsa.MlDsa87),
    },
    .{
        .name = "pq/ml-dsa-87 keygen (std)",
        .iterations = 200,
        .run = bench_keygen_std(std_mldsa.MLDSA87),
    },
    .{
        .name = "pq/ml-dsa-87 sign",
        .iterations = 100,
        .run = bench_sign_ours(ml_dsa.MlDsa87),
    },
    .{
        .name = "pq/ml-dsa-87 sign (std)",
        .iterations = 100,
        .run = bench_sign_std(ml_dsa.MlDsa87, std_mldsa.MLDSA87),
    },
    .{
        .name = "pq/ml-dsa-87 verify",
        .iterations = 200,
        .run = bench_verify_ours(ml_dsa.MlDsa87),
    },
    .{
        .name = "pq/ml-dsa-87 verify (std)",
        .iterations = 200,
        .run = bench_verify_std(ml_dsa.MlDsa87, std_mldsa.MLDSA87),
    },
    .{
        .name = "pq/ml-dsa-87 precompile_verify",
        .iterations = 200,
        .run = bench_precompile_ours(ml_dsa.MlDsa87),
    },
};
