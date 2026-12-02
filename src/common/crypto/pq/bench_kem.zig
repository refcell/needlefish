//! Post-quantum KEM micro benchmarks (ML-KEM-512/768/1024, X-Wing, X25519MlKem1024).
//!
//! Exports `cases` matching `src/common/crypto/bench.zig`'s `Case` layout, comparing
//! needlefish's native SIMD implementation against `std.crypto.kem.ml_kem` and
//! `std.crypto.kem.hybrid.MlKem768X25519`.

const std = @import("std");
const assert = std.debug.assert;
const ml_kem = @import("ml_kem.zig");
const hybrid_kem = @import("hybrid_kem.zig");

const std_ml_kem = std.crypto.kem.ml_kem;
const StdXWing = std.crypto.kem.hybrid.MlKem768X25519;

pub const Case = struct {
    name: []const u8,
    iterations: u32,
    run: *const fn (iterations: u32) u64,
};

fn bench_ml_kem_keygen(comptime Kem: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            var seed: [Kem.seed_length]u8 = @splat(0x42);
            var acc: u64 = 0;
            for (0..iterations) |_| {
                const kp = Kem.keygen_deterministic(&seed);
                seed[0] ^= kp.public_key[0];
                acc +%= kp.secret_key[0];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_ml_kem_keygen_std(comptime StdKem: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            var seed: [StdKem.seed_length]u8 = @splat(0x42);
            var acc: u64 = 0;
            for (0..iterations) |_| {
                const kp = StdKem.KeyPair.generateDeterministic(seed) catch unreachable;
                const pk = kp.public_key.toBytes();
                const sk = kp.secret_key.toBytes();
                seed[0] ^= pk[0];
                acc +%= sk[0];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_ml_kem_encaps(comptime Kem: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            const kg_seed: [Kem.seed_length]u8 = @splat(0x42);
            const kp = Kem.keygen_deterministic(&kg_seed);
            var seed: [Kem.encaps_seed_length]u8 = @splat(0x24);
            var acc: u64 = 0;
            for (0..iterations) |_| {
                const res = Kem.encaps_deterministic(&kp.public_key, &seed) catch unreachable;
                seed[0] ^= res.shared_secret[0];
                acc +%= res.ciphertext[0];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_ml_kem_encaps_std(comptime StdKem: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            const kg_seed: [StdKem.seed_length]u8 = @splat(0x42);
            const kp = StdKem.KeyPair.generateDeterministic(kg_seed) catch unreachable;
            const pk_bytes = kp.public_key.toBytes();
            var seed: [StdKem.encaps_seed_length]u8 = @splat(0x24);
            var acc: u64 = 0;
            for (0..iterations) |_| {
                const pk = StdKem.PublicKey.fromBytes(&pk_bytes) catch unreachable;
                const res = pk.encapsDeterministic(&seed);
                seed[0] ^= res.shared_secret[0];
                acc +%= res.ciphertext[0];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_ml_kem_encaps_expanded(comptime Kem: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            const kg_seed: [Kem.seed_length]u8 = @splat(0x42);
            const kp = Kem.keygen_deterministic(&kg_seed);
            const pk = Kem.ExpandedPublicKey.from_bytes(&kp.public_key) catch unreachable;
            var seed: [Kem.encaps_seed_length]u8 = @splat(0x24);
            var acc: u64 = 0;
            for (0..iterations) |_| {
                const res = pk.encaps_deterministic(&seed);
                seed[0] ^= res.shared_secret[0];
                acc +%= res.ciphertext[0];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_ml_kem_encaps_expanded_std(comptime StdKem: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            const kg_seed: [StdKem.seed_length]u8 = @splat(0x42);
            const kp = StdKem.KeyPair.generateDeterministic(kg_seed) catch unreachable;
            var seed: [StdKem.encaps_seed_length]u8 = @splat(0x24);
            var acc: u64 = 0;
            for (0..iterations) |_| {
                const res = kp.public_key.encapsDeterministic(&seed);
                seed[0] ^= res.shared_secret[0];
                acc +%= res.ciphertext[0];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_ml_kem_decaps(comptime Kem: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            const kg_seed: [Kem.seed_length]u8 = @splat(0x42);
            const kp = Kem.keygen_deterministic(&kg_seed);
            const enc_seed: [Kem.encaps_seed_length]u8 = @splat(0x24);
            var ct = (Kem.encaps_deterministic(&kp.public_key, &enc_seed) catch unreachable)
                .ciphertext;
            var acc: u64 = 0;
            for (0..iterations) |_| {
                const ss = Kem.decaps(&kp.secret_key, &ct) catch unreachable;
                ct[0] ^= ss[0] & 0;
                acc +%= ss[0];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_ml_kem_decaps_std(comptime StdKem: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            const kg_seed: [StdKem.seed_length]u8 = @splat(0x42);
            const kp = StdKem.KeyPair.generateDeterministic(kg_seed) catch unreachable;
            const sk_bytes = kp.secret_key.toBytes();
            const enc_seed: [StdKem.encaps_seed_length]u8 = @splat(0x24);
            var ct = kp.public_key.encapsDeterministic(&enc_seed).ciphertext;
            var acc: u64 = 0;
            for (0..iterations) |_| {
                const sk = StdKem.SecretKey.fromBytes(&sk_bytes) catch unreachable;
                const ss = sk.decaps(&ct) catch unreachable;
                ct[0] ^= ss[0] & 0;
                acc +%= ss[0];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_ml_kem_decaps_expanded(comptime Kem: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            const kg_seed: [Kem.seed_length]u8 = @splat(0x42);
            var kp = Kem.keygen_expanded(&kg_seed);
            defer kp.secret_key.zeroize();
            const enc_seed: [Kem.encaps_seed_length]u8 = @splat(0x24);
            var ct = (Kem.encaps_deterministic(&kp.public_key, &enc_seed) catch unreachable)
                .ciphertext;
            var acc: u64 = 0;
            for (0..iterations) |_| {
                const ss = kp.secret_key.decaps(&ct);
                ct[0] ^= ss[0] & 0;
                acc +%= ss[0];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_ml_kem_decaps_expanded_std(comptime StdKem: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            const kg_seed: [StdKem.seed_length]u8 = @splat(0x42);
            const kp = StdKem.KeyPair.generateDeterministic(kg_seed) catch unreachable;
            const enc_seed: [StdKem.encaps_seed_length]u8 = @splat(0x24);
            var ct = kp.public_key.encapsDeterministic(&enc_seed).ciphertext;
            var acc: u64 = 0;
            for (0..iterations) |_| {
                const ss = kp.secret_key.decaps(&ct) catch unreachable;
                ct[0] ^= ss[0] & 0;
                acc +%= ss[0];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_hybrid_keygen(comptime Kem: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            var seed: [Kem.seed_length]u8 = @splat(0x11);
            var acc: u64 = 0;
            for (0..iterations) |_| {
                const kp = Kem.keygen_deterministic(&seed);
                seed[0] ^= kp.public_key[0];
                acc +%= kp.public_key[Kem.public_key_length - 1];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_hybrid_encaps(comptime Kem: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            const seed: [Kem.seed_length]u8 = @splat(0x11);
            const kp = Kem.keygen_deterministic(&seed);
            var eseed: [Kem.encaps_seed_length]u8 = @splat(0x22);
            var acc: u64 = 0;
            for (0..iterations) |_| {
                const res = Kem.encaps_deterministic(&kp.public_key, &eseed) catch unreachable;
                eseed[0] ^= res.shared_secret[0];
                acc +%= res.ciphertext[0];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_hybrid_decaps(comptime Kem: type) fn (u32) u64 {
    return struct {
        fn run(iterations: u32) u64 {
            assert(iterations > 0);
            const seed: [Kem.seed_length]u8 = @splat(0x11);
            const kp = Kem.keygen_deterministic(&seed);
            const eseed: [Kem.encaps_seed_length]u8 = @splat(0x22);
            var ct = (Kem.encaps_deterministic(&kp.public_key, &eseed) catch unreachable)
                .ciphertext;
            var acc: u64 = 0;
            for (0..iterations) |_| {
                const ss = Kem.decaps(&kp.secret_key, &ct) catch unreachable;
                ct[0] ^= ss[0] & 0;
                acc +%= ss[0];
            }
            assert(iterations > 0);
            return acc;
        }
    }.run;
}

fn bench_xwing_keygen_std(iterations: u32) u64 {
    assert(iterations > 0);
    var seed: [32]u8 = @splat(0x11);
    var acc: u64 = 0;
    for (0..iterations) |_| {
        const kp = StdXWing.KeyPair.generateDeterministic(seed) catch unreachable;
        const pk = kp.public_key.toBytes();
        seed[0] ^= pk[0];
        acc +%= pk[pk.len - 1];
    }
    assert(iterations > 0);
    return acc;
}

fn bench_xwing_encaps_std(iterations: u32) u64 {
    assert(iterations > 0);
    const seed: [32]u8 = @splat(0x11);
    const kp = StdXWing.KeyPair.generateDeterministic(seed) catch unreachable;
    var eseed: [64]u8 = @splat(0x22);
    var acc: u64 = 0;
    for (0..iterations) |_| {
        const res = kp.public_key.encapsDeterministic(&eseed) catch unreachable;
        eseed[0] ^= res.shared_secret[0];
        acc +%= res.ciphertext[0];
    }
    assert(iterations > 0);
    return acc;
}

fn bench_xwing_decaps_std(iterations: u32) u64 {
    assert(iterations > 0);
    const seed: [32]u8 = @splat(0x11);
    const kp = StdXWing.KeyPair.generateDeterministic(seed) catch unreachable;
    const eseed: [64]u8 = @splat(0x22);
    var ct = (kp.public_key.encapsDeterministic(&eseed) catch unreachable).ciphertext;
    var acc: u64 = 0;
    for (0..iterations) |_| {
        const ss = kp.secret_key.decaps(&ct) catch unreachable;
        ct[0] ^= ss[0] & 0;
        acc +%= ss[0];
    }
    assert(iterations > 0);
    return acc;
}

pub const cases = [_]Case{
    .{
        .name = "pq/ml_kem_512 keygen",
        .iterations = 2_000,
        .run = bench_ml_kem_keygen(ml_kem.MlKem512),
    },
    .{
        .name = "pq/ml_kem_512 keygen (std)",
        .iterations = 2_000,
        .run = bench_ml_kem_keygen_std(std_ml_kem.MLKem512),
    },
    .{
        .name = "pq/ml_kem_512 encaps",
        .iterations = 2_000,
        .run = bench_ml_kem_encaps(ml_kem.MlKem512),
    },
    .{
        .name = "pq/ml_kem_512 encaps (std)",
        .iterations = 2_000,
        .run = bench_ml_kem_encaps_std(std_ml_kem.MLKem512),
    },
    .{
        .name = "pq/ml_kem_512 encaps expanded",
        .iterations = 4_000,
        .run = bench_ml_kem_encaps_expanded(ml_kem.MlKem512),
    },
    .{
        .name = "pq/ml_kem_512 encaps expanded (std)",
        .iterations = 4_000,
        .run = bench_ml_kem_encaps_expanded_std(std_ml_kem.MLKem512),
    },
    .{
        .name = "pq/ml_kem_512 decaps",
        .iterations = 2_000,
        .run = bench_ml_kem_decaps(ml_kem.MlKem512),
    },
    .{
        .name = "pq/ml_kem_512 decaps (std)",
        .iterations = 2_000,
        .run = bench_ml_kem_decaps_std(std_ml_kem.MLKem512),
    },
    .{
        .name = "pq/ml_kem_512 decaps expanded",
        .iterations = 4_000,
        .run = bench_ml_kem_decaps_expanded(ml_kem.MlKem512),
    },
    .{
        .name = "pq/ml_kem_512 decaps expanded (std)",
        .iterations = 4_000,
        .run = bench_ml_kem_decaps_expanded_std(std_ml_kem.MLKem512),
    },
    .{
        .name = "pq/ml_kem_768 keygen",
        .iterations = 2_000,
        .run = bench_ml_kem_keygen(ml_kem.MlKem768),
    },
    .{
        .name = "pq/ml_kem_768 keygen (std)",
        .iterations = 2_000,
        .run = bench_ml_kem_keygen_std(std_ml_kem.MLKem768),
    },
    .{
        .name = "pq/ml_kem_768 encaps",
        .iterations = 2_000,
        .run = bench_ml_kem_encaps(ml_kem.MlKem768),
    },
    .{
        .name = "pq/ml_kem_768 encaps (std)",
        .iterations = 2_000,
        .run = bench_ml_kem_encaps_std(std_ml_kem.MLKem768),
    },
    .{
        .name = "pq/ml_kem_768 encaps expanded",
        .iterations = 4_000,
        .run = bench_ml_kem_encaps_expanded(ml_kem.MlKem768),
    },
    .{
        .name = "pq/ml_kem_768 encaps expanded (std)",
        .iterations = 4_000,
        .run = bench_ml_kem_encaps_expanded_std(std_ml_kem.MLKem768),
    },
    .{
        .name = "pq/ml_kem_768 decaps",
        .iterations = 2_000,
        .run = bench_ml_kem_decaps(ml_kem.MlKem768),
    },
    .{
        .name = "pq/ml_kem_768 decaps (std)",
        .iterations = 2_000,
        .run = bench_ml_kem_decaps_std(std_ml_kem.MLKem768),
    },
    .{
        .name = "pq/ml_kem_768 decaps expanded",
        .iterations = 4_000,
        .run = bench_ml_kem_decaps_expanded(ml_kem.MlKem768),
    },
    .{
        .name = "pq/ml_kem_768 decaps expanded (std)",
        .iterations = 4_000,
        .run = bench_ml_kem_decaps_expanded_std(std_ml_kem.MLKem768),
    },
    .{
        .name = "pq/ml_kem_1024 keygen",
        .iterations = 1_000,
        .run = bench_ml_kem_keygen(ml_kem.MlKem1024),
    },
    .{
        .name = "pq/ml_kem_1024 keygen (std)",
        .iterations = 1_000,
        .run = bench_ml_kem_keygen_std(std_ml_kem.MLKem1024),
    },
    .{
        .name = "pq/ml_kem_1024 encaps",
        .iterations = 1_000,
        .run = bench_ml_kem_encaps(ml_kem.MlKem1024),
    },
    .{
        .name = "pq/ml_kem_1024 encaps (std)",
        .iterations = 1_000,
        .run = bench_ml_kem_encaps_std(std_ml_kem.MLKem1024),
    },
    .{
        .name = "pq/ml_kem_1024 encaps expanded",
        .iterations = 2_000,
        .run = bench_ml_kem_encaps_expanded(ml_kem.MlKem1024),
    },
    .{
        .name = "pq/ml_kem_1024 encaps expanded (std)",
        .iterations = 2_000,
        .run = bench_ml_kem_encaps_expanded_std(std_ml_kem.MLKem1024),
    },
    .{
        .name = "pq/ml_kem_1024 decaps",
        .iterations = 1_000,
        .run = bench_ml_kem_decaps(ml_kem.MlKem1024),
    },
    .{
        .name = "pq/ml_kem_1024 decaps (std)",
        .iterations = 1_000,
        .run = bench_ml_kem_decaps_std(std_ml_kem.MLKem1024),
    },
    .{
        .name = "pq/ml_kem_1024 decaps expanded",
        .iterations = 2_000,
        .run = bench_ml_kem_decaps_expanded(ml_kem.MlKem1024),
    },
    .{
        .name = "pq/ml_kem_1024 decaps expanded (std)",
        .iterations = 2_000,
        .run = bench_ml_kem_decaps_expanded_std(std_ml_kem.MLKem1024),
    },
    .{
        .name = "pq/xwing keygen",
        .iterations = 1_000,
        .run = bench_hybrid_keygen(hybrid_kem.XWing),
    },
    .{
        .name = "pq/xwing keygen (std)",
        .iterations = 1_000,
        .run = bench_xwing_keygen_std,
    },
    .{
        .name = "pq/xwing encaps",
        .iterations = 1_000,
        .run = bench_hybrid_encaps(hybrid_kem.XWing),
    },
    .{
        .name = "pq/xwing encaps (std)",
        .iterations = 1_000,
        .run = bench_xwing_encaps_std,
    },
    .{
        .name = "pq/xwing decaps",
        .iterations = 1_000,
        .run = bench_hybrid_decaps(hybrid_kem.XWing),
    },
    .{
        .name = "pq/xwing decaps (std)",
        .iterations = 1_000,
        .run = bench_xwing_decaps_std,
    },
    .{
        .name = "pq/x25519_ml_kem_1024 keygen",
        .iterations = 1_000,
        .run = bench_hybrid_keygen(hybrid_kem.X25519MlKem1024),
    },
    .{
        .name = "pq/x25519_ml_kem_1024 encaps",
        .iterations = 1_000,
        .run = bench_hybrid_encaps(hybrid_kem.X25519MlKem1024),
    },
    .{
        .name = "pq/x25519_ml_kem_1024 decaps",
        .iterations = 1_000,
        .run = bench_hybrid_decaps(hybrid_kem.X25519MlKem1024),
    },
};

test "pq/bench_kem: smoke run all cases" {
    for (cases) |case| {
        _ = case.run(1);
    }
}
