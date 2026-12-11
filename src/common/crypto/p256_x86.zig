//! Hand-tuned x86_64 NIST P-256 (`secp256r1`) field arithmetic kernels.
//!
//! - `mul_bmi2_adx`: Gueron-Krasnov fused 4-row CIOS with `mulx`/`adcx`/`adox` and
//!   9-instruction zero-mul P-256 reduction (zero stack spills).
//! - `sqr_bmi2_adx`: 10-`mulx` symmetric squaring with 4-limb-only zero-mul reduction
//!   (12 GPRs total, zero stack spills).
//! - `add_x86` / `sub_x86` / `dbl_x86`: branchless `add/adc/sub/sbb/cmov`.
//!
//! Callers must gate `mul_bmi2_adx` and `sqr_bmi2_adx` on `x86_64_u256.has_bmi2_adx()`.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const x86_64_u256 = @import("x86_64_u256.zig");

pub const supported: bool = builtin.cpu.arch == .x86_64 and
    builtin.os.tag != .windows and builtin.zig_backend == .stage2_llvm;

const p1_val: u64 = 0x00000000ffffffff;
const p3_val: u64 = 0xffffffff00000001;

fn emit_cios_reduce(
    comptime w0: []const u8,
    comptime w1: []const u8,
    comptime w2: []const u8,
    comptime w3: []const u8,
    comptime w4: []const u8,
    comptime w5: []const u8,
) []const u8 {
    return "movq " ++ w0 ++ ", %%rax\n" ++
        "shlq $32, %%rax\n" ++
        "movq " ++ w0 ++ ", %%rcx\n" ++
        "shrq $32, %%rcx\n" ++
        "movq " ++ w0 ++ ", %%rdx\n" ++
        "subq %%rax, %%rdx\n" ++
        "sbbq %%rcx, " ++ w0 ++ "\n" ++
        "addq %%rax, " ++ w1 ++ "\n" ++
        "adcq %%rcx, " ++ w2 ++ "\n" ++
        "adcq %%rdx, " ++ w3 ++ "\n" ++
        "adcq " ++ w0 ++ ", " ++ w4 ++ "\n" ++
        "adcq $0, " ++ w5 ++ "\n";
}

fn emit_cios_row(
    comptime off: []const u8,
    comptime r0: []const u8,
    comptime r1: []const u8,
    comptime r2: []const u8,
    comptime r3: []const u8,
    comptime r4: []const u8,
    comptime r5: []const u8,
) []const u8 {
    return "xorq " ++ r5 ++ ", " ++ r5 ++ "\n" ++
        "movq " ++ off ++ "(%[a]), %%rdx\n" ++
        "mulxq 0(%[b]), %%rax, %%rcx\n" ++
        "adcxq %%rax, " ++ r0 ++ "\n" ++
        "adoxq %%rcx, " ++ r1 ++ "\n" ++
        "mulxq 8(%[b]), %%rax, %%rcx\n" ++
        "adcxq %%rax, " ++ r1 ++ "\n" ++
        "adoxq %%rcx, " ++ r2 ++ "\n" ++
        "mulxq 16(%[b]), %%rax, %%rcx\n" ++
        "adcxq %%rax, " ++ r2 ++ "\n" ++
        "adoxq %%rcx, " ++ r3 ++ "\n" ++
        "mulxq 24(%[b]), %%rax, %%rcx\n" ++
        "adcxq %%rax, " ++ r3 ++ "\n" ++
        "adoxq %%rcx, " ++ r4 ++ "\n" ++
        "adcxq " ++ r5 ++ ", " ++ r4 ++ "\n" ++
        "adoxq " ++ r5 ++ ", " ++ r5 ++ "\n" ++
        "adcq $0, " ++ r5 ++ "\n";
}

const mul_bmi2_adx_asm =
    // Row 0: a[0] * b[0..4] -> (r0..r4), r5 = 0
    "movq 0(%[a]), %%rdx\n" ++
    "mulxq 0(%[b]), %[r0], %[r1]\n" ++
    "mulxq 8(%[b]), %%rax, %[r2]\n" ++
    "addq %%rax, %[r1]\n" ++
    "mulxq 16(%[b]), %%rax, %[r3]\n" ++
    "adcq %%rax, %[r2]\n" ++
    "mulxq 24(%[b]), %%rax, %[r4]\n" ++
    "adcq %%rax, %[r3]\n" ++
    "adcq $0, %[r4]\n" ++
    "xorq %[r5], %[r5]\n" ++
    emit_cios_reduce("%[r0]", "%[r1]", "%[r2]", "%[r3]", "%[r4]", "%[r5]") ++
    emit_cios_row("8", "%[r1]", "%[r2]", "%[r3]", "%[r4]", "%[r5]", "%[r0]") ++
    emit_cios_reduce("%[r1]", "%[r2]", "%[r3]", "%[r4]", "%[r5]", "%[r0]") ++
    emit_cios_row("16", "%[r2]", "%[r3]", "%[r4]", "%[r5]", "%[r0]", "%[r1]") ++
    emit_cios_reduce("%[r2]", "%[r3]", "%[r4]", "%[r5]", "%[r0]", "%[r1]") ++
    emit_cios_row("24", "%[r3]", "%[r4]", "%[r5]", "%[r0]", "%[r1]", "%[r2]") ++
    emit_cios_reduce("%[r3]", "%[r4]", "%[r5]", "%[r0]", "%[r1]", "%[r2]") ++
    // Conditional subtract P from (r4, r5, r0, r1) with top carry r2
    "movq %[r4], %%rax\n" ++
    "movq %[r5], %%rcx\n" ++
    "movq %[r0], %%rdx\n" ++
    "movq %[r1], %[r3]\n" ++
    "subq $-1, %%rax\n" ++
    "sbbq %[p1], %%rcx\n" ++
    "sbbq $0, %%rdx\n" ++
    "sbbq %[p3], %[r3]\n" ++
    "sbbq $0, %[r2]\n" ++
    "cmovncq %%rax, %[r4]\n" ++
    "cmovncq %%rcx, %[r5]\n" ++
    "cmovncq %%rdx, %[r0]\n" ++
    "cmovncq %[r3], %[r1]\n";

/// Gueron-Krasnov fused 4-row CIOS P-256 Montgomery multiply (BMI2+ADX).
pub inline fn mul_bmi2_adx(a: *const [4]u64, b: *const [4]u64) [4]u64 {
    comptime assert(supported);
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    var r4: u64 = undefined;
    var r5: u64 = undefined;
    asm (mul_bmi2_adx_asm
        : [r0] "=&r" (r0),
          [r1] "=&r" (r1),
          [r2] "=&r" (r2),
          [r3] "=&r" (r3),
          [r4] "=&r" (r4),
          [r5] "=&r" (r5),
        : [a] "r" (a),
          [b] "r" (b),
          [p1] "r" (p1_val),
          [p3] "r" (p3_val),
        : .{ .rax = true, .rcx = true, .rdx = true, .cc = true, .memory = true });
    return .{ r4, r5, r0, r1 };
}

fn emit_sqr_reduce_step(
    comptime w0: []const u8,
    comptime w1: []const u8,
    comptime w2: []const u8,
    comptime w3: []const u8,
) []const u8 {
    return "movq " ++ w0 ++ ", %%rax\n" ++
        "shlq $32, %%rax\n" ++
        "movq " ++ w0 ++ ", %%rcx\n" ++
        "shrq $32, %%rcx\n" ++
        "movq " ++ w0 ++ ", %%rdx\n" ++
        "subq %%rax, %%rdx\n" ++
        "sbbq %%rcx, " ++ w0 ++ "\n" ++
        "addq %%rax, " ++ w1 ++ "\n" ++
        "adcq %%rcx, " ++ w2 ++ "\n" ++
        "adcq %%rdx, " ++ w3 ++ "\n" ++
        "adcq $0, " ++ w0 ++ "\n";
}

const sqr_bmi2_adx_asm =
    // Off-diagonal 6 products -> (r1..r6); r0 = 0 reused as ADX zero register
    "movq 0(%[a]), %%rdx\n" ++
    "mulxq 8(%[a]), %[r1], %[r2]\n" ++
    "mulxq 16(%[a]), %%rax, %[r3]\n" ++
    "addq %%rax, %[r2]\n" ++
    "mulxq 24(%[a]), %%rax, %[r4]\n" ++
    "adcq %%rax, %[r3]\n" ++
    "adcq $0, %[r4]\n" ++
    "xorq %[r5], %[r5]\n" ++
    "xorq %[r0], %[r0]\n" ++
    "movq 8(%[a]), %%rdx\n" ++
    "mulxq 16(%[a]), %%rax, %%rcx\n" ++
    "adcxq %%rax, %[r3]\n" ++
    "adoxq %%rcx, %[r4]\n" ++
    "mulxq 24(%[a]), %%rax, %%rcx\n" ++
    "adcxq %%rax, %[r4]\n" ++
    "adoxq %%rcx, %[r5]\n" ++
    "adcxq %[r0], %[r5]\n" ++
    "adoxq %[r0], %[r5]\n" ++
    "movq 16(%[a]), %%rdx\n" ++
    "mulxq 24(%[a]), %%rax, %[r6]\n" ++
    "addq %%rax, %[r5]\n" ++
    "adcq $0, %[r6]\n" ++
    // Double off-diagonal terms (r1..r6) -> (r1..r7)
    "xorq %[r7], %[r7]\n" ++
    "addq %[r1], %[r1]\n" ++
    "adcq %[r2], %[r2]\n" ++
    "adcq %[r3], %[r3]\n" ++
    "adcq %[r4], %[r4]\n" ++
    "adcq %[r5], %[r5]\n" ++
    "adcq %[r6], %[r6]\n" ++
    "adcq $0, %[r7]\n" ++
    // Add 4 diagonal squares a[i]^2 -> (r0..r7)
    "movq 0(%[a]), %%rdx\n" ++
    "mulxq %%rdx, %[r0], %%rcx\n" ++
    "addq %%rcx, %[r1]\n" ++
    "movq 8(%[a]), %%rdx\n" ++
    "mulxq %%rdx, %%rax, %%rcx\n" ++
    "adcq %%rax, %[r2]\n" ++
    "adcq %%rcx, %[r3]\n" ++
    "movq 16(%[a]), %%rdx\n" ++
    "mulxq %%rdx, %%rax, %%rcx\n" ++
    "adcq %%rax, %[r4]\n" ++
    "adcq %%rcx, %[r5]\n" ++
    "movq 24(%[a]), %%rdx\n" ++
    "mulxq %%rdx, %%rax, %%rcx\n" ++
    "adcq %%rax, %[r6]\n" ++
    "adcq %%rcx, %[r7]\n" ++
    // 4-limb-only zero-mul Montgomery reduction on (r0..r3), then add into (r4..r7)
    emit_sqr_reduce_step("%[r0]", "%[r1]", "%[r2]", "%[r3]") ++
    emit_sqr_reduce_step("%[r1]", "%[r2]", "%[r3]", "%[r0]") ++
    emit_sqr_reduce_step("%[r2]", "%[r3]", "%[r0]", "%[r1]") ++
    emit_sqr_reduce_step("%[r3]", "%[r0]", "%[r1]", "%[r2]") ++
    "addq %[r0], %[r4]\n" ++
    "adcq %[r1], %[r5]\n" ++
    "adcq %[r2], %[r6]\n" ++
    "adcq %[r3], %[r7]\n" ++
    "sbbq %[r0], %[r0]\n" ++
    "negq %[r0]\n" ++
    // Conditional subtract P using dead r2/r3 for p1/p3 (12 GPRs total)
    "movq %[r4], %%rax\n" ++
    "movq %[r5], %%rcx\n" ++
    "movq %[r6], %%rdx\n" ++
    "movq %[r7], %[r1]\n" ++
    "movabsq $0x00000000ffffffff, %[r2]\n" ++
    "movabsq $0xffffffff00000001, %[r3]\n" ++
    "subq $-1, %%rax\n" ++
    "sbbq %[r2], %%rcx\n" ++
    "sbbq $0, %%rdx\n" ++
    "sbbq %[r3], %[r1]\n" ++
    "sbbq $0, %[r0]\n" ++
    "cmovncq %%rax, %[r4]\n" ++
    "cmovncq %%rcx, %[r5]\n" ++
    "cmovncq %%rdx, %[r6]\n" ++
    "cmovncq %[r1], %[r7]\n";

/// 10-`mulx` symmetric squaring + 4-limb-only zero-mul P-256 Montgomery reduction (BMI2+ADX).
pub inline fn sqr_bmi2_adx(a: *const [4]u64) [4]u64 {
    comptime assert(supported);
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    var r4: u64 = undefined;
    var r5: u64 = undefined;
    var r6: u64 = undefined;
    var r7: u64 = undefined;
    asm (sqr_bmi2_adx_asm
        : [r0] "=&r" (r0),
          [r1] "=&r" (r1),
          [r2] "=&r" (r2),
          [r3] "=&r" (r3),
          [r4] "=&r" (r4),
          [r5] "=&r" (r5),
          [r6] "=&r" (r6),
          [r7] "=&r" (r7),
        : [a] "r" (a),
        : .{ .rax = true, .rcx = true, .rdx = true, .cc = true, .memory = true });
    return .{ r4, r5, r6, r7 };
}

/// Branchless canonical `a + b mod p_256` on x86_64.
pub inline fn add_x86(a: [4]u64, b: [4]u64) [4]u64 {
    comptime assert(supported);
    var s0: u64 = a[0];
    var s1: u64 = a[1];
    var s2: u64 = a[2];
    var s3: u64 = a[3];
    var d0: u64 = undefined;
    var d1: u64 = undefined;
    var d2: u64 = undefined;
    var d3: u64 = undefined;
    var c: u64 = undefined;
    asm (
        \\addq %[b0], %[s0]
        \\adcq %[b1], %[s1]
        \\adcq %[b2], %[s2]
        \\adcq %[b3], %[s3]
        \\sbbq %[c], %[c]
        \\movq %[s0], %[d0]
        \\movq %[s1], %[d1]
        \\movq %[s2], %[d2]
        \\movq %[s3], %[d3]
        \\subq $-1, %[d0]
        \\sbbq %[p1], %[d1]
        \\sbbq $0, %[d2]
        \\sbbq %[p3], %[d3]
        \\sbbq $0, %[c]
        \\cmovncq %[d0], %[s0]
        \\cmovncq %[d1], %[s1]
        \\cmovncq %[d2], %[s2]
        \\cmovncq %[d3], %[s3]
        : [s0] "+&r" (s0),
          [s1] "+&r" (s1),
          [s2] "+&r" (s2),
          [s3] "+&r" (s3),
          [d0] "=&r" (d0),
          [d1] "=&r" (d1),
          [d2] "=&r" (d2),
          [d3] "=&r" (d3),
          [c] "=&r" (c),
        : [b0] "rm" (b[0]),
          [b1] "rm" (b[1]),
          [b2] "rm" (b[2]),
          [b3] "rm" (b[3]),
          [p1] "r" (p1_val),
          [p3] "r" (p3_val),
        : .{ .cc = true });
    return .{ s0, s1, s2, s3 };
}

/// Branchless canonical `a - b mod p_256` on x86_64.
pub inline fn sub_x86(a: [4]u64, b: [4]u64) [4]u64 {
    comptime assert(supported);
    var d0: u64 = a[0];
    var d1: u64 = a[1];
    var d2: u64 = a[2];
    var d3: u64 = a[3];
    var s0: u64 = undefined;
    var s1: u64 = undefined;
    var s2: u64 = undefined;
    var s3: u64 = undefined;
    var brw: u64 = undefined;
    asm (
        \\subq %[b0], %[d0]
        \\sbbq %[b1], %[d1]
        \\sbbq %[b2], %[d2]
        \\sbbq %[b3], %[d3]
        \\sbbq %[brw], %[brw]
        \\movq %[d0], %[s0]
        \\movq %[d1], %[s1]
        \\movq %[d2], %[s2]
        \\movq %[d3], %[s3]
        \\addq $-1, %[s0]
        \\adcq %[p1], %[s1]
        \\adcq $0, %[s2]
        \\adcq %[p3], %[s3]
        \\testq %[brw], %[brw]
        \\cmovnzq %[s0], %[d0]
        \\cmovnzq %[s1], %[d1]
        \\cmovnzq %[s2], %[d2]
        \\cmovnzq %[s3], %[d3]
        : [d0] "+&r" (d0),
          [d1] "+&r" (d1),
          [d2] "+&r" (d2),
          [d3] "+&r" (d3),
          [s0] "=&r" (s0),
          [s1] "=&r" (s1),
          [s2] "=&r" (s2),
          [s3] "=&r" (s3),
          [brw] "=&r" (brw),
        : [b0] "rm" (b[0]),
          [b1] "rm" (b[1]),
          [b2] "rm" (b[2]),
          [b3] "rm" (b[3]),
          [p1] "r" (p1_val),
          [p3] "r" (p3_val),
        : .{ .cc = true });
    return .{ d0, d1, d2, d3 };
}

/// Branchless canonical `2 * a mod p_256` on x86_64.
pub inline fn dbl_x86(a: [4]u64) [4]u64 {
    return add_x86(a, a);
}

/// Branchless canonical `a / 2 mod p_256` on x86_64 (17 insns, 9 GPRs).
pub inline fn half_x86(a: [4]u64) [4]u64 {
    comptime assert(supported);
    var r0: u64 = a[0];
    var r1: u64 = a[1];
    var r2: u64 = a[2];
    var r3: u64 = a[3];
    var c: u64 = undefined;
    var t1: u64 = undefined;
    var t3: u64 = undefined;
    asm (
        \\movq %[r0], %[c]
        \\andq $1, %[c]
        \\negq %[c]
        \\movq %[p1], %[t1]
        \\andq %[c], %[t1]
        \\movq %[p3], %[t3]
        \\andq %[c], %[t3]
        \\addq %[c], %[r0]
        \\adcq %[t1], %[r1]
        \\adcq $0, %[r2]
        \\adcq %[t3], %[r3]
        \\sbbq %[c], %[c]
        \\negq %[c]
        \\shrdq $1, %[r1], %[r0]
        \\shrdq $1, %[r2], %[r1]
        \\shrdq $1, %[r3], %[r2]
        \\shrdq $1, %[c], %[r3]
        : [r0] "+&r" (r0),
          [r1] "+&r" (r1),
          [r2] "+&r" (r2),
          [r3] "+&r" (r3),
          [c] "=&r" (c),
          [t1] "=&r" (t1),
          [t3] "=&r" (t3),
        : [p1] "r" (p1_val),
          [p3] "r" (p3_val),
        : .{ .cc = true });
    return .{ r0, r1, r2, r3 };
}

test "p256_x86: mul_bmi2_adx, sqr_bmi2_adx, add_x86, sub_x86 match reference" {
    if (comptime !supported) return;
    const Prng = @import("../../testing/prng.zig").Prng;
    var prng = Prng.init(0x7212_8664);
    const p: u256 = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
    const has_adx = x86_64_u256.has_bmi2_adx();
    const edges = [_]u256{ 0, 1, p - 1, p - 2, std.math.maxInt(u64), (@as(u256, 1) << 128) - 1 };
    for (edges) |a| {
        const al: [4]u64 = @bitCast(a);
        for (edges) |b| {
            const bl: [4]u64 = @bitCast(b);
            try std.testing.expectEqual(
                @as(u256, @intCast((@as(u512, a) + b) % p)),
                @as(u256, @bitCast(add_x86(al, bl))),
            );
            try std.testing.expectEqual(
                @as(u256, @intCast((@as(u512, a) + p - b) % p)),
                @as(u256, @bitCast(sub_x86(al, bl))),
            );
            if (has_adx) {
                const m_out: u256 = @bitCast(mul_bmi2_adx(&al, &bl));
                try std.testing.expect(m_out < p);
                try std.testing.expectEqual((@as(u512, a) * b) % p, (@as(u512, m_out) << 256) % p);
            }
        }
        if (has_adx) {
            const s_out: u256 = @bitCast(sqr_bmi2_adx(&al));
            try std.testing.expect(s_out < p);
            try std.testing.expectEqual((@as(u512, a) * a) % p, (@as(u512, s_out) << 256) % p);
        }
        const h_out: u256 = @bitCast(half_x86(al));
        try std.testing.expect(h_out < p);
        try std.testing.expectEqual(a, @as(u256, @intCast((@as(u512, h_out) * 2) % p)));
    }
    for (0..256) |_| {
        const a: u256 = prng.int(u256) % p;
        const b: u256 = prng.int(u256) % p;
        const al: [4]u64 = @bitCast(a);
        const bl: [4]u64 = @bitCast(b);
        try std.testing.expectEqual(
            @as(u256, @intCast((@as(u512, a) + b) % p)),
            @as(u256, @bitCast(add_x86(al, bl))),
        );
        try std.testing.expectEqual(
            @as(u256, @intCast((@as(u512, a) + p - b) % p)),
            @as(u256, @bitCast(sub_x86(al, bl))),
        );
        if (has_adx) {
            const m_out: u256 = @bitCast(mul_bmi2_adx(&al, &bl));
            try std.testing.expect(m_out < p);
            try std.testing.expectEqual((@as(u512, a) * b) % p, (@as(u512, m_out) << 256) % p);
            const s_out: u256 = @bitCast(sqr_bmi2_adx(&al));
            try std.testing.expect(s_out < p);
            try std.testing.expectEqual((@as(u512, a) * a) % p, (@as(u512, s_out) << 256) % p);
        }
    }
}
