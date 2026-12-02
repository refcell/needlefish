//! Micro benchmarks for native CNSA 2.0 NIST SP 800-208 / RFC 8554 LMS + LM-OTS
//! stateful hash-based signatures.
//!
//! Exports `cases` in the shared `src/testing/bench.zig` table shape.

const std = @import("std");
const assert = std.debug.assert;
const lms = @import("lms.zig");

pub const Case = struct {
    name: []const u8,
    iterations: u32,
    run: *const fn (iterations: u32) u64,
    bytes_per_op: u64 = 0,
};

const bench_message = "needlefish CNSA 2.0 LMS benchmark payload 0123456789abcdef";

fn Fixture(comptime Scheme: type) type {
    return struct {
        var ready: bool = false;
        var keypair: Scheme.KeyPair = undefined;
        var signature: Scheme.Signature = undefined;
        var random_c: [Scheme.m]u8 = @splat(0x55);

        fn init() void {
            if (!ready) {
                const id: Scheme.Id = @splat(0x42);
                const seed: [Scheme.m]u8 = @splat(0x24);
                keypair = Scheme.keygen(&id, &seed);
                // Pre-reserve all leaves in the benchmark fixture so repeated sign
                // iterations rotate cleanly across `0..max_signatures - 1`.
                keypair.state.next_leaf = Scheme.max_signatures;
                signature = Scheme.sign_with_reserved_leaf(
                    &keypair.state,
                    0,
                    bench_message,
                    &random_c,
                ) catch unreachable;
                assert(Scheme.verify(&keypair.public_key, bench_message, &signature));
                // Keep fixture state pristine for benchmark-local copies in bench_sign.
                keypair.state.used_leaves = @splat(0);
                ready = true;
            }
            assert(ready);
        }
    };
}

fn bench_keygen(comptime Scheme: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            var id: Scheme.Id = @splat(0x11);
            var seed: [Scheme.m]u8 = @splat(0x22);
            var acc: u64 = 0;
            for (0..iterations) |i| {
                seed[0] = @truncate(i);
                id[0] = @truncate(i >> 8);
                const kp = Scheme.keygen(&id, &seed);
                acc +%= kp.public_key[Scheme.public_key_length - 1];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_sign(comptime Scheme: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            Fixture(Scheme).init();
            var state = Fixture(Scheme).keypair.state;
            var random_c = Fixture(Scheme).random_c;
            var acc: u64 = 0;
            for (0..iterations) |i| {
                const leaf: u32 = @intCast(i & (Scheme.max_signatures - 1));
                if (leaf == 0) state.used_leaves = @splat(0);
                random_c[0] = @truncate(i);
                const sig = Scheme.sign_with_reserved_leaf(
                    &state,
                    leaf,
                    bench_message,
                    &random_c,
                ) catch unreachable;
                acc +%= sig[sig.len - 1];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_verify(comptime Scheme: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            Fixture(Scheme).init();
            const pk = &Fixture(Scheme).keypair.public_key;
            const sig = &Fixture(Scheme).signature;
            var valid: u64 = 0;
            for (0..iterations) |_| {
                valid += @intFromBool(Scheme.verify(pk, bench_message, sig));
            }
            assert(valid == iterations);
            return valid;
        }
    }.run;
}

pub const cases = [_]Case{
    .{
        .name = "pq/lms sha256-192 h5 w4 keygen",
        .iterations = 200,
        .run = bench_keygen(lms.LmsSha256M24H5W4),
    },
    .{
        .name = "pq/lms sha256-192 h5 w4 sign",
        .iterations = 2000,
        .run = bench_sign(lms.LmsSha256M24H5W4),
    },
    .{
        .name = "pq/lms sha256-192 h5 w4 verify",
        .iterations = 2000,
        .run = bench_verify(lms.LmsSha256M24H5W4),
    },
    .{
        .name = "pq/lms sha256-192 h10 w4 keygen",
        .iterations = 20,
        .run = bench_keygen(lms.LmsSha256M24H10W4),
    },
    .{
        .name = "pq/lms sha256-192 h10 w4 sign",
        .iterations = 2000,
        .run = bench_sign(lms.LmsSha256M24H10W4),
    },
    .{
        .name = "pq/lms sha256-192 h10 w4 verify",
        .iterations = 2000,
        .run = bench_verify(lms.LmsSha256M24H10W4),
    },
    .{
        .name = "pq/lms sha256-192 h5 w8 sign",
        .iterations = 400,
        .run = bench_sign(lms.LmsSha256M24H5W8),
    },
    .{
        .name = "pq/lms sha256-192 h5 w8 verify",
        .iterations = 400,
        .run = bench_verify(lms.LmsSha256M24H5W8),
    },
    .{
        .name = "pq/lms sha256-256 h5 w4 keygen",
        .iterations = 150,
        .run = bench_keygen(lms.LmsSha256M32H5W4),
    },
    .{
        .name = "pq/lms sha256-256 h5 w4 sign",
        .iterations = 1500,
        .run = bench_sign(lms.LmsSha256M32H5W4),
    },
    .{
        .name = "pq/lms sha256-256 h5 w4 verify",
        .iterations = 1500,
        .run = bench_verify(lms.LmsSha256M32H5W4),
    },
};

test "pq/bench_lms: smoke run all benchmark cases" {
    for (cases) |case| {
        const result = case.run(1);
        std.mem.doNotOptimizeAway(result);
    }
}
