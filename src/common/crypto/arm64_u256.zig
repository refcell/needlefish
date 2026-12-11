//! Hand-tuned AArch64 4-limb (256-bit) arithmetic kernels using straight
//! `mul`/`umulh`/`adds`/`adcs` chains with zero stack traffic and zero `.memory` barriers.
//!
//! Every kernel takes and returns limbs directly in registers (`x0..x7` -> `x0..x3`/`x0..x7`),
//! eliminating both LLVM's `cinc`/`cset` carry-chain legalization and stack store-to-load stalls.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;

pub const supported = builtin.cpu.arch == .aarch64;

/// 256x256 -> 512 multiply: `r0..r7 = x8..x15` from `a0..a3 = x0..x3`, `b0..b3 = x4..x7`.
/// Clobbers `x8..x17, nzcv`. Zero memory ops.
const mul_4x4_reg_asm =
    // Row 0: a * b0 (x4)
    "mul   x8,  x0, x4\n" ++
    "mul   x9,  x1, x4\n" ++
    "mul   x10, x2, x4\n" ++
    "mul   x11, x3, x4\n" ++
    "umulh x16, x0, x4\n" ++
    "umulh x17, x1, x4\n" ++
    "adds  x9,  x9,  x16\n" ++
    "umulh x16, x2, x4\n" ++
    "adcs  x10, x10, x17\n" ++
    "umulh x12, x3, x4\n" ++
    "adcs  x11, x11, x16\n" ++
    "adc   x12, x12, xzr\n" ++
    // Row 1: a * b1 (x5)
    "mul   x16, x0, x5\n" ++
    "mul   x17, x1, x5\n" ++
    "adds  x9,  x9,  x16\n" ++
    "mul   x16, x2, x5\n" ++
    "adcs  x10, x10, x17\n" ++
    "mul   x17, x3, x5\n" ++
    "adcs  x11, x11, x16\n" ++
    "adcs  x12, x12, x17\n" ++
    "adc   x13, xzr, xzr\n" ++
    "umulh x16, x0, x5\n" ++
    "umulh x17, x1, x5\n" ++
    "adds  x10, x10, x16\n" ++
    "umulh x16, x2, x5\n" ++
    "adcs  x11, x11, x17\n" ++
    "umulh x17, x3, x5\n" ++
    "adcs  x12, x12, x16\n" ++
    "adc   x13, x13, x17\n" ++
    // Row 2: a * b2 (x6)
    "mul   x16, x0, x6\n" ++
    "mul   x17, x1, x6\n" ++
    "adds  x10, x10, x16\n" ++
    "mul   x16, x2, x6\n" ++
    "adcs  x11, x11, x17\n" ++
    "mul   x17, x3, x6\n" ++
    "adcs  x12, x12, x16\n" ++
    "adcs  x13, x13, x17\n" ++
    "adc   x14, xzr, xzr\n" ++
    "umulh x16, x0, x6\n" ++
    "umulh x17, x1, x6\n" ++
    "adds  x11, x11, x16\n" ++
    "umulh x16, x2, x6\n" ++
    "adcs  x12, x12, x17\n" ++
    "umulh x17, x3, x6\n" ++
    "adcs  x13, x13, x16\n" ++
    "adc   x14, x14, x17\n" ++
    // Row 3: a * b3 (x7)
    "mul   x16, x0, x7\n" ++
    "mul   x17, x1, x7\n" ++
    "adds  x11, x11, x16\n" ++
    "mul   x16, x2, x7\n" ++
    "adcs  x12, x12, x17\n" ++
    "mul   x17, x3, x7\n" ++
    "adcs  x13, x13, x16\n" ++
    "adcs  x14, x14, x17\n" ++
    "adc   x15, xzr, xzr\n" ++
    "umulh x16, x0, x7\n" ++
    "umulh x17, x1, x7\n" ++
    "adds  x12, x12, x16\n" ++
    "umulh x16, x2, x7\n" ++
    "adcs  x13, x13, x17\n" ++
    "umulh x17, x3, x7\n" ++
    "adcs  x14, x14, x16\n" ++
    "adc   x15, x15, x17\n";

/// Symmetric 256-bit squaring: `r0..r7 = x8..x15` from `a0..a3 = x0..x3`.
/// Clobbers `x8..x17, nzcv`. Zero memory ops.
const sqr_4x4_reg_asm =
    "mul   x9,  x0, x1\n" ++
    "mul   x10, x0, x2\n" ++
    "mul   x11, x0, x3\n" ++
    "umulh x16, x0, x1\n" ++
    "umulh x17, x0, x2\n" ++
    "adds  x10, x10, x16\n" ++
    "umulh x12, x0, x3\n" ++
    "adcs  x11, x11, x17\n" ++
    "adc   x12, x12, xzr\n" ++
    "mul   x16, x1, x2\n" ++
    "mul   x17, x1, x3\n" ++
    "adds  x11, x11, x16\n" ++
    "adcs  x12, x12, x17\n" ++
    "adc   x13, xzr, xzr\n" ++
    "umulh x16, x1, x2\n" ++
    "umulh x17, x1, x3\n" ++
    "adds  x12, x12, x16\n" ++
    "adc   x13, x13, x17\n" ++
    "mul   x16, x2, x3\n" ++
    "umulh x17, x2, x3\n" ++
    "adds  x13, x13, x16\n" ++
    "adc   x14, x17, xzr\n" ++
    "adds  x9,  x9,  x9\n" ++
    "adcs  x10, x10, x10\n" ++
    "adcs  x11, x11, x11\n" ++
    "adcs  x12, x12, x12\n" ++
    "adcs  x13, x13, x13\n" ++
    "adcs  x14, x14, x14\n" ++
    "adc   x15, xzr, xzr\n" ++
    "mul   x8,  x0, x0\n" ++
    "umulh x16, x0, x0\n" ++
    "mul   x17, x1, x1\n" ++
    "adds  x9,  x9,  x16\n" ++
    "umulh x16, x1, x1\n" ++
    "adcs  x10, x10, x17\n" ++
    "mul   x17, x2, x2\n" ++
    "adcs  x11, x11, x16\n" ++
    "umulh x16, x2, x2\n" ++
    "adcs  x12, x12, x17\n" ++
    "mul   x17, x3, x3\n" ++
    "adcs  x13, x13, x16\n" ++
    "umulh x16, x3, x3\n" ++
    "adcs  x14, x14, x17\n" ++
    "adc   x15, x15, x16\n";

/// Branch-free canonical secp256k1 fold of `r0..r7 = x8..x15` (< p^2) into `x0..x3`.
const secp256k1_reduce_reg_asm =
    "mov   x4, #0x3d1\n" ++
    "movk  x4, #0x1, lsl #32\n" ++
    "mul   x16, x12, x4\n" ++
    "mul   x17, x13, x4\n" ++
    "adds  x8,  x8,  x16\n" ++
    "mul   x16, x14, x4\n" ++
    "adcs  x9,  x9,  x17\n" ++
    "mul   x17, x15, x4\n" ++
    "adcs  x10, x10, x16\n" ++
    "adcs  x11, x11, x17\n" ++
    "adc   x5,  xzr, xzr\n" ++
    "umulh x16, x12, x4\n" ++
    "umulh x17, x13, x4\n" ++
    "adds  x9,  x9,  x16\n" ++
    "umulh x16, x14, x4\n" ++
    "adcs  x10, x10, x17\n" ++
    "umulh x17, x15, x4\n" ++
    "adcs  x11, x11, x16\n" ++
    "adc   x5,  x5,  x17\n" ++
    "mul   x16, x5,  x4\n" ++
    "umulh x17, x5,  x4\n" ++
    "adds  x8,  x8,  x16\n" ++
    "adcs  x9,  x9,  x17\n" ++
    "adcs  x10, x10, xzr\n" ++
    "adcs  x11, x11, xzr\n" ++
    "adc   x5,  xzr, xzr\n" ++
    "adds  x0,  x8,  x4\n" ++
    "adcs  x1,  x9,  xzr\n" ++
    "adcs  x2,  x10, xzr\n" ++
    "adcs  x3,  x11, xzr\n" ++
    "adcs  xzr, x5,  xzr\n" ++
    "csel  x0,  x0,  x8,  ne\n" ++
    "csel  x1,  x1,  x9,  ne\n" ++
    "csel  x2,  x2,  x10, ne\n" ++
    "csel  x3,  x3,  x11, ne\n";

/// Weak secp256k1 fold (`x8..x15 < 2^512 -> x0..x3 < 2^256`) reusing `x4 = 0x1000003D1`.
const secp256k1_reduce_weak_asm =
    "mul   x16, x12, x4\n" ++
    "mul   x17, x13, x4\n" ++
    "adds  x8,  x8,  x16\n" ++
    "mul   x16, x14, x4\n" ++
    "adcs  x9,  x9,  x17\n" ++
    "mul   x17, x15, x4\n" ++
    "adcs  x10, x10, x16\n" ++
    "adcs  x11, x11, x17\n" ++
    "adc   x5,  xzr, xzr\n" ++
    "umulh x16, x12, x4\n" ++
    "umulh x17, x13, x4\n" ++
    "adds  x9,  x9,  x16\n" ++
    "umulh x16, x14, x4\n" ++
    "adcs  x10, x10, x17\n" ++
    "umulh x17, x15, x4\n" ++
    "adcs  x11, x11, x16\n" ++
    "adc   x5,  x5,  x17\n" ++
    "mul   x16, x5,  x4\n" ++
    "umulh x17, x5,  x4\n" ++
    "adds  x8,  x8,  x16\n" ++
    "adcs  x9,  x9,  x17\n" ++
    "adcs  x10, x10, xzr\n" ++
    "adcs  x11, x11, xzr\n" ++
    "csel  x16, x4,  xzr, hs\n" ++
    "adds  x0,  x8,  x16\n" ++
    "adc   x1,  x9,  xzr\n" ++
    "mov   x2,  x10\n" ++
    "mov   x3,  x11\n";

/// Variable-time weak fold (`x8..x15 < 2^512 -> x0..x3 < 2^256`) reusing `x4 = 0x1000003D1`.
const secp256k1_reduce_weak_fast_asm =
    "mul   x16, x12, x4\n" ++
    "mul   x17, x13, x4\n" ++
    "adds  x8,  x8,  x16\n" ++
    "mul   x16, x14, x4\n" ++
    "adcs  x9,  x9,  x17\n" ++
    "mul   x17, x15, x4\n" ++
    "adcs  x10, x10, x16\n" ++
    "adcs  x11, x11, x17\n" ++
    "adc   x5,  xzr, xzr\n" ++
    "umulh x16, x12, x4\n" ++
    "umulh x17, x13, x4\n" ++
    "adds  x9,  x9,  x16\n" ++
    "umulh x16, x14, x4\n" ++
    "adcs  x10, x10, x17\n" ++
    "umulh x17, x15, x4\n" ++
    "adcs  x11, x11, x16\n" ++
    "adc   x5,  x5,  x17\n" ++
    "mul   x16, x5,  x4\n" ++
    "umulh x17, x5,  x4\n" ++
    "adds  x0,  x8,  x16\n" ++
    "adcs  x1,  x9,  x17\n" ++
    "mov   x2,  x10\n" ++
    "mov   x3,  x11\n" ++
    "b.lo  2f\n" ++
    "adcs  x2,  x2,  xzr\n" ++
    "adcs  x3,  x3,  xzr\n" ++
    "b.lo  2f\n" ++
    "adds  x0,  x0,  x4\n" ++
    "adc   x1,  x1,  xzr\n" ++
    "2:\n";

/// Montgomery REDC body: reduces `x8..x15` (< p * 2^256) with `p0..p3 = x0..x3`, `inv = x4`,
/// outputs canonical `[4]u64` in `x0..x3`. Clobbers `x0..x17, nzcv`.
const mont_reduce_reg_asm =
    "mul   x5,  x8, x4\n" ++
    "mul   x16, x5, x0\n" ++
    "mul   x17, x5, x1\n" ++
    "adds  xzr, x8,  x16\n" ++
    "mul   x16, x5, x2\n" ++
    "adcs  x9,  x9,  x17\n" ++
    "mul   x17, x5, x3\n" ++
    "adcs  x10, x10, x16\n" ++
    "adcs  x11, x11, x17\n" ++
    "adcs  x12, x12, xzr\n" ++
    "adcs  x13, x13, xzr\n" ++
    "adcs  x14, x14, xzr\n" ++
    "adc   x15, x15, xzr\n" ++
    "umulh x16, x5, x0\n" ++
    "umulh x17, x5, x1\n" ++
    "adds  x9,  x9,  x16\n" ++
    "umulh x16, x5, x2\n" ++
    "adcs  x10, x10, x17\n" ++
    "umulh x17, x5, x3\n" ++
    "adcs  x11, x11, x16\n" ++
    "adcs  x12, x12, x17\n" ++
    "adcs  x13, x13, xzr\n" ++
    "adcs  x14, x14, xzr\n" ++
    "adc   x15, x15, xzr\n" ++
    "mul   x5,  x9, x4\n" ++
    "mul   x16, x5, x0\n" ++
    "mul   x17, x5, x1\n" ++
    "adds  xzr, x9,  x16\n" ++
    "mul   x16, x5, x2\n" ++
    "adcs  x10, x10, x17\n" ++
    "mul   x17, x5, x3\n" ++
    "adcs  x11, x11, x16\n" ++
    "adcs  x12, x12, x17\n" ++
    "adcs  x13, x13, xzr\n" ++
    "adcs  x14, x14, xzr\n" ++
    "adc   x15, x15, xzr\n" ++
    "umulh x16, x5, x0\n" ++
    "umulh x17, x5, x1\n" ++
    "adds  x10, x10, x16\n" ++
    "umulh x16, x5, x2\n" ++
    "adcs  x11, x11, x17\n" ++
    "umulh x17, x5, x3\n" ++
    "adcs  x12, x12, x16\n" ++
    "adcs  x13, x13, x17\n" ++
    "adcs  x14, x14, xzr\n" ++
    "adc   x15, x15, xzr\n" ++
    "mul   x5,  x10, x4\n" ++
    "mul   x16, x5, x0\n" ++
    "mul   x17, x5, x1\n" ++
    "adds  xzr, x10, x16\n" ++
    "mul   x16, x5, x2\n" ++
    "adcs  x11, x11, x17\n" ++
    "mul   x17, x5, x3\n" ++
    "adcs  x12, x12, x16\n" ++
    "adcs  x13, x13, x17\n" ++
    "adcs  x14, x14, xzr\n" ++
    "adc   x15, x15, xzr\n" ++
    "umulh x16, x5, x0\n" ++
    "umulh x17, x5, x1\n" ++
    "adds  x11, x11, x16\n" ++
    "umulh x16, x5, x2\n" ++
    "adcs  x12, x12, x17\n" ++
    "umulh x17, x5, x3\n" ++
    "adcs  x13, x13, x16\n" ++
    "adcs  x14, x14, x17\n" ++
    "adc   x15, x15, xzr\n" ++
    "mul   x5,  x11, x4\n" ++
    "mul   x16, x5, x0\n" ++
    "mul   x17, x5, x1\n" ++
    "adds  xzr, x11, x16\n" ++
    "mul   x16, x5, x2\n" ++
    "adcs  x12, x12, x17\n" ++
    "mul   x17, x5, x3\n" ++
    "adcs  x13, x13, x16\n" ++
    "adcs  x14, x14, x17\n" ++
    "adc   x15, x15, xzr\n" ++
    "umulh x16, x5, x0\n" ++
    "umulh x17, x5, x1\n" ++
    "adds  x12, x12, x16\n" ++
    "umulh x16, x5, x2\n" ++
    "adcs  x13, x13, x17\n" ++
    "umulh x17, x5, x3\n" ++
    "adcs  x14, x14, x16\n" ++
    "adc   x15, x15, x17\n" ++
    "subs  x8,  x12, x0\n" ++
    "sbcs  x9,  x13, x1\n" ++
    "sbcs  x10, x14, x2\n" ++
    "sbcs  x11, x15, x3\n" ++
    "csel  x0,  x8,  x12, hs\n" ++
    "csel  x1,  x9,  x13, hs\n" ++
    "csel  x2,  x10, x14, hs\n" ++
    "csel  x3,  x11, x15, hs\n";

/// Pure register-to-register 256x256 -> 512 multiply on AArch64 (63 instructions, 0 mem ops).
pub inline fn mul_u512(a: u256, b: u256) u512 {
    comptime assert(supported);
    const al: [4]u64 = @bitCast(a);
    const bl: [4]u64 = @bitCast(b);
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    var r4: u64 = undefined;
    var r5: u64 = undefined;
    var r6: u64 = undefined;
    var r7: u64 = undefined;
    asm (mul_4x4_reg_asm
        : [r0] "={x8}" (r0),
          [r1] "={x9}" (r1),
          [r2] "={x10}" (r2),
          [r3] "={x11}" (r3),
          [r4] "={x12}" (r4),
          [r5] "={x13}" (r5),
          [r6] "={x14}" (r6),
          [r7] "={x15}" (r7),
        : [a0] "{x0}" (al[0]),
          [a1] "{x1}" (al[1]),
          [a2] "{x2}" (al[2]),
          [a3] "{x3}" (al[3]),
          [b0] "{x4}" (bl[0]),
          [b1] "{x5}" (bl[1]),
          [b2] "{x6}" (bl[2]),
          [b3] "{x7}" (bl[3]),
        : .{ .nzcv = true, .x16 = true, .x17 = true });
    return @bitCast([8]u64{ r0, r1, r2, r3, r4, r5, r6, r7 });
}

/// Pure register-to-register `a * b mod p_secp256k1` (97 instructions, 0 mem ops, branch-free).
pub inline fn secp256k1_mul(a: [4]u64, b: [4]u64) [4]u64 {
    comptime assert(supported);
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    asm (mul_4x4_reg_asm ++ secp256k1_reduce_reg_asm
        : [r0] "={x0}" (r0),
          [r1] "={x1}" (r1),
          [r2] "={x2}" (r2),
          [r3] "={x3}" (r3),
        : [a0] "{x0}" (a[0]),
          [a1] "{x1}" (a[1]),
          [a2] "{x2}" (a[2]),
          [a3] "{x3}" (a[3]),
          [b0] "{x4}" (b[0]),
          [b1] "{x5}" (b[1]),
          [b2] "{x6}" (b[2]),
          [b3] "{x7}" (b[3]),
        : .{
          .nzcv = true,
          .x4 = true,
          .x5 = true,
          .x8 = true,
          .x9 = true,
          .x10 = true,
          .x11 = true,
          .x12 = true,
          .x13 = true,
          .x14 = true,
          .x15 = true,
          .x16 = true,
          .x17 = true,
        });
    return .{ r0, r1, r2, r3 };
}

/// Pure register-to-register `a^2 mod p_secp256k1` (79 instructions, 0 mem ops, branch-free).
pub inline fn secp256k1_sqr(a: [4]u64) [4]u64 {
    comptime assert(supported);
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    asm (sqr_4x4_reg_asm ++ secp256k1_reduce_reg_asm
        : [r0] "={x0}" (r0),
          [r1] "={x1}" (r1),
          [r2] "={x2}" (r2),
          [r3] "={x3}" (r3),
        : [a0] "{x0}" (a[0]),
          [a1] "{x1}" (a[1]),
          [a2] "{x2}" (a[2]),
          [a3] "{x3}" (a[3]),
        : .{
          .nzcv = true,
          .x4 = true,
          .x5 = true,
          .x8 = true,
          .x9 = true,
          .x10 = true,
          .x11 = true,
          .x12 = true,
          .x13 = true,
          .x14 = true,
          .x15 = true,
          .x16 = true,
          .x17 = true,
        });
    return .{ r0, r1, r2, r3 };
}

/// Pure register-to-register `a^(2^count) mod p_secp256k1` in a 0-spill ARM64 loop.
/// Constant time for public `count`; handles any weak input `< 2^256`, returns canonical `< p`.
pub inline fn secp256k1_sqr_n(a: [4]u64, count: u32) [4]u64 {
    comptime assert(supported);
    assert(count > 0);
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    var rem: u32 = undefined;
    asm ("mov   x4, #0x3d1\n" ++
            "movk  x4, #0x1, lsl #32\n" ++
            ".p2align 6\n" ++
            "1:\n" ++
            sqr_4x4_reg_asm ++
            secp256k1_reduce_weak_asm ++
            "subs  w6, w6, #1\n" ++
            "b.ne  1b\n" ++
            "adds  x8,  x0, x4\n" ++
            "adcs  x9,  x1, xzr\n" ++
            "adcs  x10, x2, xzr\n" ++
            "adcs  x11, x3, xzr\n" ++
            "csel  x0,  x8,  x0, hs\n" ++
            "csel  x1,  x9,  x1, hs\n" ++
            "csel  x2,  x10, x2, hs\n" ++
            "csel  x3,  x11, x3, hs\n"
        : [r0] "={x0}" (r0),
          [r1] "={x1}" (r1),
          [r2] "={x2}" (r2),
          [r3] "={x3}" (r3),
          [rem] "={w6}" (rem),
        : [a0] "{x0}" (a[0]),
          [a1] "{x1}" (a[1]),
          [a2] "{x2}" (a[2]),
          [a3] "{x3}" (a[3]),
          [cnt] "{w6}" (count),
        : .{
          .nzcv = true,
          .x4 = true,
          .x5 = true,
          .x8 = true,
          .x9 = true,
          .x10 = true,
          .x11 = true,
          .x12 = true,
          .x13 = true,
          .x14 = true,
          .x15 = true,
          .x16 = true,
          .x17 = true,
        });
    assert(rem == 0);
    return .{ r0, r1, r2, r3 };
}

/// Variable-time register-to-register `a * b mod p_secp256k1` (weak `< 2^256` output).
pub inline fn secp256k1_mul_fast(a: [4]u64, b: [4]u64) [4]u64 {
    comptime assert(supported);
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    asm (mul_4x4_reg_asm ++
            "mov   x4, #0x3d1\n" ++
            "movk  x4, #0x1, lsl #32\n" ++
            secp256k1_reduce_weak_fast_asm
        : [r0] "={x0}" (r0),
          [r1] "={x1}" (r1),
          [r2] "={x2}" (r2),
          [r3] "={x3}" (r3),
        : [a0] "{x0}" (a[0]),
          [a1] "{x1}" (a[1]),
          [a2] "{x2}" (a[2]),
          [a3] "{x3}" (a[3]),
          [b0] "{x4}" (b[0]),
          [b1] "{x5}" (b[1]),
          [b2] "{x6}" (b[2]),
          [b3] "{x7}" (b[3]),
        : .{
          .nzcv = true,
          .x4 = true,
          .x5 = true,
          .x8 = true,
          .x9 = true,
          .x10 = true,
          .x11 = true,
          .x12 = true,
          .x13 = true,
          .x14 = true,
          .x15 = true,
          .x16 = true,
          .x17 = true,
        });
    return .{ r0, r1, r2, r3 };
}

/// Variable-time register-to-register `a^2 mod p_secp256k1` (weak `< 2^256` output).
pub inline fn secp256k1_sqr_fast(a: [4]u64) [4]u64 {
    comptime assert(supported);
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    asm (sqr_4x4_reg_asm ++
            "mov   x4, #0x3d1\n" ++
            "movk  x4, #0x1, lsl #32\n" ++
            secp256k1_reduce_weak_fast_asm
        : [r0] "={x0}" (r0),
          [r1] "={x1}" (r1),
          [r2] "={x2}" (r2),
          [r3] "={x3}" (r3),
        : [a0] "{x0}" (a[0]),
          [a1] "{x1}" (a[1]),
          [a2] "{x2}" (a[2]),
          [a3] "{x3}" (a[3]),
        : .{
          .nzcv = true,
          .x4 = true,
          .x5 = true,
          .x8 = true,
          .x9 = true,
          .x10 = true,
          .x11 = true,
          .x12 = true,
          .x13 = true,
          .x14 = true,
          .x15 = true,
          .x16 = true,
          .x17 = true,
        });
    return .{ r0, r1, r2, r3 };
}

/// Variable-time 0-spill ARM64 `a^(2^count) mod p_secp256k1` (public data, e.g. ecrecover sqrt).
pub inline fn secp256k1_sqr_n_fast(a: [4]u64, count: u32) [4]u64 {
    comptime assert(supported);
    assert(count > 0);
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    var rem: u32 = undefined;
    asm ("mov   x4, #0x3d1\n" ++
            "movk  x4, #0x1, lsl #32\n" ++
            ".p2align 6\n" ++
            "1:\n" ++
            sqr_4x4_reg_asm ++
            secp256k1_reduce_weak_fast_asm ++
            "subs  w6, w6, #1\n" ++
            "b.ne  1b\n"
        : [r0] "={x0}" (r0),
          [r1] "={x1}" (r1),
          [r2] "={x2}" (r2),
          [r3] "={x3}" (r3),
          [rem] "={w6}" (rem),
        : [a0] "{x0}" (a[0]),
          [a1] "{x1}" (a[1]),
          [a2] "{x2}" (a[2]),
          [a3] "{x3}" (a[3]),
          [cnt] "{w6}" (count),
        : .{
          .nzcv = true,
          .x4 = true,
          .x5 = true,
          .x8 = true,
          .x9 = true,
          .x10 = true,
          .x11 = true,
          .x12 = true,
          .x13 = true,
          .x14 = true,
          .x15 = true,
          .x16 = true,
          .x17 = true,
        });
    assert(rem == 0);
    return .{ r0, r1, r2, r3 };
}

/// Branch-free weak `a - b mod p_secp256k1` for any `a, b < 2^256` (11 insns, 0 mrs/msr stalls).
pub inline fn secp256k1_sub_weak(a: [4]u64, b: [4]u64) [4]u64 {
    comptime assert(supported);
    const fold_val: u64 = 0x1000003D1;
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    var k: u64 = undefined;
    asm (
        \\subs  %[r0], %[a0], %[b0]
        \\sbcs  %[r1], %[a1], %[b1]
        \\sbcs  %[r2], %[a2], %[b2]
        \\sbcs  %[r3], %[a3], %[b3]
        \\csel  %[k],  %[fold], xzr, lo
        \\subs  %[r0], %[r0], %[k]
        \\sbcs  %[r1], %[r1], xzr
        \\sbcs  %[r2], %[r2], xzr
        \\sbcs  %[r3], %[r3], xzr
        \\csel  %[k],  %[fold], xzr, lo
        \\sub   %[r0], %[r0], %[k]
        : [r0] "=&r" (r0),
          [r1] "=&r" (r1),
          [r2] "=&r" (r2),
          [r3] "=&r" (r3),
          [k] "=&r" (k),
        : [a0] "r" (a[0]),
          [a1] "r" (a[1]),
          [a2] "r" (a[2]),
          [a3] "r" (a[3]),
          [b0] "r" (b[0]),
          [b1] "r" (b[1]),
          [b2] "r" (b[2]),
          [b3] "r" (b[3]),
          [fold] "r" (fold_val),
        : .{ .nzcv = true });
    assert(k == 0 or k == fold_val);
    return .{ r0, r1, r2, r3 };
}

/// Branch-free weak `a + b mod p_secp256k1` for any `a, b < 2^256` (11 insns, 0 mrs/msr stalls).
pub inline fn secp256k1_add_weak(a: [4]u64, b: [4]u64) [4]u64 {
    comptime assert(supported);
    const fold_val: u64 = 0x1000003D1;
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    var c: u64 = undefined;
    asm (
        \\adds  %[r0], %[a0], %[b0]
        \\adcs  %[r1], %[a1], %[b1]
        \\adcs  %[r2], %[a2], %[b2]
        \\adcs  %[r3], %[a3], %[b3]
        \\csel  %[c],  %[fold], xzr, hs
        \\adds  %[r0], %[r0], %[c]
        \\adcs  %[r1], %[r1], xzr
        \\adcs  %[r2], %[r2], xzr
        \\adcs  %[r3], %[r3], xzr
        \\csel  %[c],  %[fold], xzr, hs
        \\add   %[r0], %[r0], %[c]
        : [r0] "=&r" (r0),
          [r1] "=&r" (r1),
          [r2] "=&r" (r2),
          [r3] "=&r" (r3),
          [c] "=&r" (c),
        : [a0] "r" (a[0]),
          [a1] "r" (a[1]),
          [a2] "r" (a[2]),
          [a3] "r" (a[3]),
          [b0] "r" (b[0]),
          [b1] "r" (b[1]),
          [b2] "r" (b[2]),
          [b3] "r" (b[3]),
          [fold] "r" (fold_val),
        : .{ .nzcv = true });
    assert(c == 0 or c == fold_val);
    return .{ r0, r1, r2, r3 };
}

/// Branch-free canonical `a / 2 mod p_secp256k1` (12 insns, 0 mrs/msr stalls).
pub inline fn secp256k1_half(a: [4]u64) [4]u64 {
    comptime assert(supported);
    const fold_val: u64 = 0x1000003D1;
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    var c: u64 = undefined;
    asm (
        \\tst   %[a0], #1
        \\csel  %[c],  %[fold], xzr, ne
        \\subs  %[r0], %[a0], %[c]
        \\sbcs  %[r1], %[a1], xzr
        \\sbcs  %[r2], %[a2], xzr
        \\sbcs  %[r3], %[a3], xzr
        \\cset  %[c],  hs
        \\and   %[c],  %[c],  %[a0]
        \\extr  %[r0], %[r1], %[r0], #1
        \\extr  %[r1], %[r2], %[r1], #1
        \\extr  %[r2], %[r3], %[r2], #1
        \\extr  %[r3], %[c],  %[r3], #1
        : [r0] "=&r" (r0),
          [r1] "=&r" (r1),
          [r2] "=&r" (r2),
          [r3] "=&r" (r3),
          [c] "=&r" (c),
        : [a0] "r" (a[0]),
          [a1] "r" (a[1]),
          [a2] "r" (a[2]),
          [a3] "r" (a[3]),
          [fold] "r" (fold_val),
        : .{ .nzcv = true });
    assert(c <= 1);
    return .{ r0, r1, r2, r3 };
}

/// Pure register-to-register 4-limb Montgomery REDC for any `4p < 2^256` modulus.
/// Takes `wide < p * 2^256` in registers `x8..x15` and `params = {p0, p1, p2, p3, inv}`.
pub inline fn mont_reduce_4(wide: u512, comptime params: [5]u64) [4]u64 {
    comptime assert(supported);
    const t: [8]u64 = @bitCast(wide);
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    asm (mont_reduce_reg_asm
        : [r0] "={x0}" (r0),
          [r1] "={x1}" (r1),
          [r2] "={x2}" (r2),
          [r3] "={x3}" (r3),
        : [p0] "{x0}" (params[0]),
          [p1] "{x1}" (params[1]),
          [p2] "{x2}" (params[2]),
          [p3] "{x3}" (params[3]),
          [inv] "{x4}" (params[4]),
          [t0] "{x8}" (t[0]),
          [t1] "{x9}" (t[1]),
          [t2] "{x10}" (t[2]),
          [t3] "{x11}" (t[3]),
          [t4] "{x12}" (t[4]),
          [t5] "{x13}" (t[5]),
          [t6] "{x14}" (t[6]),
          [t7] "{x15}" (t[7]),
        : .{
          .nzcv = true,
          .x5 = true,
          .x8 = true,
          .x9 = true,
          .x10 = true,
          .x11 = true,
          .x12 = true,
          .x13 = true,
          .x14 = true,
          .x15 = true,
          .x16 = true,
          .x17 = true,
        });
    return .{ r0, r1, r2, r3 };
}

/// Pure register-to-register 4-limb Montgomery multiply `a * b * R^-1 mod p` for `4p < 2^256`.
pub inline fn mont_mul_4(a: [4]u64, b: [4]u64, comptime params: [5]u64) [4]u64 {
    comptime assert(supported);
    const wide = mul_u512(@bitCast(a), @bitCast(b));
    return mont_reduce_4(wide, params);
}

const p256_p0: u64 = 0xffffffffffffffff;
const p256_p1: u64 = 0x00000000ffffffff;
const p256_p3: u64 = 0xffffffff00000001;

fn p256_reduce_step_asm(
    comptime w0: []const u8,
    comptime w1: []const u8,
    comptime w2: []const u8,
    comptime w3: []const u8,
) []const u8 {
    return "lsl   x16, " ++ w0 ++ ", #32\n" ++
        "lsr   x17, " ++ w0 ++ ", #32\n" ++
        "subs  x4,  " ++ w0 ++ ", x16\n" ++
        "sbc   x5,  " ++ w0 ++ ", x17\n" ++
        "adds  " ++ w1 ++ ", " ++ w1 ++ ", x16\n" ++
        "adcs  " ++ w2 ++ ", " ++ w2 ++ ", x17\n" ++
        "adcs  " ++ w3 ++ ", " ++ w3 ++ ", x4\n" ++
        "adc   " ++ w0 ++ ", x5, xzr\n";
}

/// Zero-mul P-256 Montgomery reduction: `x8..x15 -> x0..x3` canonical `< p` (49 insns, 0 mem ops).
const p256_reduce_reg_asm =
    p256_reduce_step_asm("x8", "x9", "x10", "x11") ++
    p256_reduce_step_asm("x9", "x10", "x11", "x8") ++
    p256_reduce_step_asm("x10", "x11", "x8", "x9") ++
    p256_reduce_step_asm("x11", "x8", "x9", "x10") ++
    "adds  x8,  x8,  x12\n" ++
    "adcs  x9,  x9,  x13\n" ++
    "adcs  x10, x10, x14\n" ++
    "adcs  x11, x11, x15\n" ++
    "adc   x16, xzr, xzr\n" ++
    "mov   x4,  #-1\n" ++
    "mov   x5,  #0xffffffff\n" ++
    "mov   x6,  #0xffffffff00000001\n" ++
    "subs  x0,  x8,  x4\n" ++
    "sbcs  x1,  x9,  x5\n" ++
    "sbcs  x2,  x10, xzr\n" ++
    "sbcs  x3,  x11, x6\n" ++
    "sbcs  xzr, x16, xzr\n" ++
    "csel  x0,  x0,  x8,  hs\n" ++
    "csel  x1,  x1,  x9,  hs\n" ++
    "csel  x2,  x2,  x10, hs\n" ++
    "csel  x3,  x3,  x11, hs\n";

/// Register-to-register P-256 Montgomery multiply `a * b * R^-1 mod p` (112 insns, 0 mem ops).
pub inline fn p256_mul(a: [4]u64, b: [4]u64) [4]u64 {
    comptime assert(supported);
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    asm (mul_4x4_reg_asm ++ p256_reduce_reg_asm
        : [r0] "={x0}" (r0),
          [r1] "={x1}" (r1),
          [r2] "={x2}" (r2),
          [r3] "={x3}" (r3),
        : [a0] "{x0}" (a[0]),
          [a1] "{x1}" (a[1]),
          [a2] "{x2}" (a[2]),
          [a3] "{x3}" (a[3]),
          [b0] "{x4}" (b[0]),
          [b1] "{x5}" (b[1]),
          [b2] "{x6}" (b[2]),
          [b3] "{x7}" (b[3]),
        : .{
          .nzcv = true,
          .x4 = true,
          .x5 = true,
          .x6 = true,
          .x8 = true,
          .x9 = true,
          .x10 = true,
          .x11 = true,
          .x12 = true,
          .x13 = true,
          .x14 = true,
          .x15 = true,
          .x16 = true,
          .x17 = true,
        });
    return .{ r0, r1, r2, r3 };
}

/// Register-to-register P-256 Montgomery squaring `a^2 * R^-1 mod p` (94 insns, 0 mem ops).
pub inline fn p256_sqr(a: [4]u64) [4]u64 {
    comptime assert(supported);
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    asm (sqr_4x4_reg_asm ++ p256_reduce_reg_asm
        : [r0] "={x0}" (r0),
          [r1] "={x1}" (r1),
          [r2] "={x2}" (r2),
          [r3] "={x3}" (r3),
        : [a0] "{x0}" (a[0]),
          [a1] "{x1}" (a[1]),
          [a2] "{x2}" (a[2]),
          [a3] "{x3}" (a[3]),
        : .{
          .nzcv = true,
          .x4 = true,
          .x5 = true,
          .x6 = true,
          .x8 = true,
          .x9 = true,
          .x10 = true,
          .x11 = true,
          .x12 = true,
          .x13 = true,
          .x14 = true,
          .x15 = true,
          .x16 = true,
          .x17 = true,
        });
    return .{ r0, r1, r2, r3 };
}

/// Branch-free canonical `a + b mod p_256` (14 insns, 0 branches).
pub inline fn p256_add(a: [4]u64, b: [4]u64) [4]u64 {
    comptime assert(supported);
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    var t0: u64 = undefined;
    var t1: u64 = undefined;
    var t2: u64 = undefined;
    var t3: u64 = undefined;
    var c: u64 = undefined;
    asm (
        \\adds  %[r0], %[a0], %[b0]
        \\adcs  %[r1], %[a1], %[b1]
        \\adcs  %[r2], %[a2], %[b2]
        \\adcs  %[r3], %[a3], %[b3]
        \\adc   %[c],  xzr,   xzr
        \\subs  %[t0], %[r0], %[p0]
        \\sbcs  %[t1], %[r1], %[p1]
        \\sbcs  %[t2], %[r2], xzr
        \\sbcs  %[t3], %[r3], %[p3]
        \\sbcs  xzr,   %[c],  xzr
        \\csel  %[r0], %[t0], %[r0], hs
        \\csel  %[r1], %[t1], %[r1], hs
        \\csel  %[r2], %[t2], %[r2], hs
        \\csel  %[r3], %[t3], %[r3], hs
        : [r0] "=&r" (r0),
          [r1] "=&r" (r1),
          [r2] "=&r" (r2),
          [r3] "=&r" (r3),
          [t0] "=&r" (t0),
          [t1] "=&r" (t1),
          [t2] "=&r" (t2),
          [t3] "=&r" (t3),
          [c] "=&r" (c),
        : [a0] "r" (a[0]),
          [a1] "r" (a[1]),
          [a2] "r" (a[2]),
          [a3] "r" (a[3]),
          [b0] "r" (b[0]),
          [b1] "r" (b[1]),
          [b2] "r" (b[2]),
          [b3] "r" (b[3]),
          [p0] "r" (p256_p0),
          [p1] "r" (p256_p1),
          [p3] "r" (p256_p3),
        : .{ .nzcv = true });
    assert(c <= 1);
    return .{ r0, r1, r2, r3 };
}

/// Branch-free canonical `a - b mod p_256` (14 insns, 0 branches).
pub inline fn p256_sub(a: [4]u64, b: [4]u64) [4]u64 {
    comptime assert(supported);
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    var t0: u64 = undefined;
    var t1: u64 = undefined;
    var t2: u64 = undefined;
    var t3: u64 = undefined;
    var c: u64 = undefined;
    asm (
        \\subs  %[r0], %[a0], %[b0]
        \\sbcs  %[r1], %[a1], %[b1]
        \\sbcs  %[r2], %[a2], %[b2]
        \\sbcs  %[r3], %[a3], %[b3]
        \\cset  %[c],  lo
        \\adds  %[t0], %[r0], %[p0]
        \\adcs  %[t1], %[r1], %[p1]
        \\adcs  %[t2], %[r2], xzr
        \\adc   %[t3], %[r3], %[p3]
        \\tst   %[c],  %[c]
        \\csel  %[r0], %[t0], %[r0], ne
        \\csel  %[r1], %[t1], %[r1], ne
        \\csel  %[r2], %[t2], %[r2], ne
        \\csel  %[r3], %[t3], %[r3], ne
        : [r0] "=&r" (r0),
          [r1] "=&r" (r1),
          [r2] "=&r" (r2),
          [r3] "=&r" (r3),
          [t0] "=&r" (t0),
          [t1] "=&r" (t1),
          [t2] "=&r" (t2),
          [t3] "=&r" (t3),
          [c] "=&r" (c),
        : [a0] "r" (a[0]),
          [a1] "r" (a[1]),
          [a2] "r" (a[2]),
          [a3] "r" (a[3]),
          [b0] "r" (b[0]),
          [b1] "r" (b[1]),
          [b2] "r" (b[2]),
          [b3] "r" (b[3]),
          [p0] "r" (p256_p0),
          [p1] "r" (p256_p1),
          [p3] "r" (p256_p3),
        : .{ .nzcv = true });
    assert(c <= 1);
    return .{ r0, r1, r2, r3 };
}

/// Branch-free canonical `2 * a mod p_256`.
pub inline fn p256_dbl(a: [4]u64) [4]u64 {
    return p256_add(a, a);
}

/// Branch-free canonical `a / 2 mod p_256` (13 insns, 0 branches).
pub inline fn p256_half(a: [4]u64) [4]u64 {
    comptime assert(supported);
    var r0: u64 = undefined;
    var r1: u64 = undefined;
    var r2: u64 = undefined;
    var r3: u64 = undefined;
    var t0: u64 = undefined;
    var t1: u64 = undefined;
    var t3: u64 = undefined;
    var c: u64 = undefined;
    asm (
        \\tst   %[a0], #1
        \\csel  %[t0], %[p0], xzr, ne
        \\csel  %[t1], %[p1], xzr, ne
        \\csel  %[t3], %[p3], xzr, ne
        \\adds  %[r0], %[a0], %[t0]
        \\adcs  %[r1], %[a1], %[t1]
        \\adcs  %[r2], %[a2], xzr
        \\adcs  %[r3], %[a3], %[t3]
        \\adc   %[c],  xzr,   xzr
        \\extr  %[r0], %[r1], %[r0], #1
        \\extr  %[r1], %[r2], %[r1], #1
        \\extr  %[r2], %[r3], %[r2], #1
        \\extr  %[r3], %[c],  %[r3], #1
        : [r0] "=&r" (r0),
          [r1] "=&r" (r1),
          [r2] "=&r" (r2),
          [r3] "=&r" (r3),
          [t0] "=&r" (t0),
          [t1] "=&r" (t1),
          [t3] "=&r" (t3),
          [c] "=&r" (c),
        : [a0] "r" (a[0]),
          [a1] "r" (a[1]),
          [a2] "r" (a[2]),
          [a3] "r" (a[3]),
          [p0] "r" (p256_p0),
          [p1] "r" (p256_p1),
          [p3] "r" (p256_p3),
        : .{ .nzcv = true });
    assert(c <= 1);
    return .{ r0, r1, r2, r3 };
}

test "arm64_u256: mul_u512, secp256k1_mul/sqr, mont_reduce_4, mont_mul_4 match reference" {
    if (comptime !supported) return;
    const Prng = @import("../../testing/prng.zig").Prng;
    var prng = Prng.init(0xa64_0256);
    const secp_p: u256 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    const bn_p: u256 = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47;
    const bn_limbs: [4]u64 = @bitCast(bn_p);
    const bn_params = [5]u64{
        bn_limbs[0], bn_limbs[1], bn_limbs[2], bn_limbs[3], 0x87d20782e4866389,
    };

    const edges = [_]u256{
        0, 1, secp_p - 1, secp_p - 2, std.math.maxInt(u64), (@as(u256, 1) << 128) - 1,
    };
    for (edges) |a| {
        for (edges) |b| {
            try std.testing.expectEqual(@as(u512, a) * b, mul_u512(a, b));
            const mo = secp256k1_mul(@bitCast(a), @bitCast(b));
            try std.testing.expectEqual(
                @as(u256, @intCast((@as(u512, a) * b) % secp_p)),
                @as(u256, @bitCast(mo)),
            );
        }
        const so = secp256k1_sqr(@bitCast(a));
        try std.testing.expectEqual(
            @as(u256, @intCast((@as(u512, a) * a) % secp_p)),
            @as(u256, @bitCast(so)),
        );
    }
    for (0..200) |_| {
        const a: u256 = prng.int(u256) % secp_p;
        const b: u256 = prng.int(u256) % secp_p;
        try std.testing.expectEqual(@as(u512, a) * b, mul_u512(a, b));
        try std.testing.expectEqual(
            @as(u256, @intCast((@as(u512, a) * b) % secp_p)),
            @as(u256, @bitCast(secp256k1_mul(@bitCast(a), @bitCast(b)))),
        );
        try std.testing.expectEqual(
            @as(u256, @intCast((@as(u512, a) * a) % secp_p)),
            @as(u256, @bitCast(secp256k1_sqr(@bitCast(a)))),
        );
        var sq_ref = a;
        for (0..5) |_| sq_ref = @intCast((@as(u512, sq_ref) * sq_ref) % secp_p);
        try std.testing.expectEqual(
            sq_ref,
            @as(u256, @bitCast(secp256k1_sqr_n(@bitCast(a), 5))),
        );
        try std.testing.expectEqual(
            @as(u256, @intCast((@as(u512, a) * b) % secp_p)),
            @as(u256, @bitCast(secp256k1_mul_fast(@bitCast(a), @bitCast(b)))) % secp_p,
        );
        try std.testing.expectEqual(
            @as(u256, @intCast((@as(u512, a) * a) % secp_p)),
            @as(u256, @bitCast(secp256k1_sqr_fast(@bitCast(a)))) % secp_p,
        );
        try std.testing.expectEqual(
            sq_ref,
            @as(u256, @bitCast(secp256k1_sqr_n_fast(@bitCast(a), 5))) % secp_p,
        );
        try std.testing.expectEqual(
            @as(u256, @intCast((@as(u512, a) + b) % secp_p)),
            @as(u256, @bitCast(secp256k1_add_weak(@bitCast(a), @bitCast(b)))) % secp_p,
        );
        try std.testing.expectEqual(
            @as(u256, @intCast((@as(u512, a) + secp_p - b) % secp_p)),
            @as(u256, @bitCast(secp256k1_sub_weak(@bitCast(a), @bitCast(b)))) % secp_p,
        );
        const half_ref: u256 = @intCast((if ((a & 1) != 0) @as(u512, a) + secp_p else a) >> 1);
        try std.testing.expectEqual(
            half_ref,
            @as(u256, @bitCast(secp256k1_half(@bitCast(a)))) % secp_p,
        );

        const ba = a % bn_p;
        const bb = b % bn_p;
        const t: u512 = mul_u512(ba, bb);
        const r_val: u256 = @bitCast(mont_reduce_4(t, bn_params));
        try std.testing.expect(r_val < bn_p);
        try std.testing.expectEqual(t % bn_p, (@as(u512, r_val) << 256) % bn_p);
        const mm_val: u256 = @bitCast(mont_mul_4(@bitCast(ba), @bitCast(bb), bn_params));
        try std.testing.expectEqual(r_val, mm_val);
    }
}

test "arm64_u256: p256_mul, p256_sqr, p256_add, p256_sub match reference" {
    if (comptime !supported) return;
    const Prng = @import("../../testing/prng.zig").Prng;
    var prng = Prng.init(0x7212_a64);
    const p: u256 = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
    const edges = [_]u256{ 0, 1, p - 1, p - 2, std.math.maxInt(u64), (@as(u256, 1) << 128) - 1 };
    for (edges) |a| {
        for (edges) |b| {
            const m_out: u256 = @bitCast(p256_mul(@bitCast(a), @bitCast(b)));
            try std.testing.expect(m_out < p);
            try std.testing.expectEqual((@as(u512, a) * b) % p, (@as(u512, m_out) << 256) % p);
            try std.testing.expectEqual(
                @as(u256, @intCast((@as(u512, a) + b) % p)),
                @as(u256, @bitCast(p256_add(@bitCast(a), @bitCast(b)))),
            );
            try std.testing.expectEqual(
                @as(u256, @intCast((@as(u512, a) + p - b) % p)),
                @as(u256, @bitCast(p256_sub(@bitCast(a), @bitCast(b)))),
            );
        }
        const s_out: u256 = @bitCast(p256_sqr(@bitCast(a)));
        try std.testing.expect(s_out < p);
        try std.testing.expectEqual((@as(u512, a) * a) % p, (@as(u512, s_out) << 256) % p);
        const h_out: u256 = @bitCast(p256_half(@bitCast(a)));
        try std.testing.expect(h_out < p);
        try std.testing.expectEqual(a, @as(u256, @intCast((@as(u512, h_out) * 2) % p)));
    }
    for (0..256) |_| {
        const a: u256 = prng.int(u256) % p;
        const b: u256 = prng.int(u256) % p;
        const m_out: u256 = @bitCast(p256_mul(@bitCast(a), @bitCast(b)));
        try std.testing.expect(m_out < p);
        try std.testing.expectEqual((@as(u512, a) * b) % p, (@as(u512, m_out) << 256) % p);
        const s_out: u256 = @bitCast(p256_sqr(@bitCast(a)));
        try std.testing.expect(s_out < p);
        try std.testing.expectEqual((@as(u512, a) * a) % p, (@as(u512, s_out) << 256) % p);
        const h_out: u256 = @bitCast(p256_half(@bitCast(a)));
        try std.testing.expect(h_out < p);
        try std.testing.expectEqual(a, @as(u256, @intCast((@as(u512, h_out) * 2) % p)));
        try std.testing.expectEqual(
            @as(u256, @intCast((@as(u512, a) + b) % p)),
            @as(u256, @bitCast(p256_add(@bitCast(a), @bitCast(b)))),
        );
        try std.testing.expectEqual(
            @as(u256, @intCast((@as(u512, a) + p - b) % p)),
            @as(u256, @bitCast(p256_sub(@bitCast(a), @bitCast(b)))),
        );
    }
}
