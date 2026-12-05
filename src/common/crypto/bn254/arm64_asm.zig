//! Hand-tuned AArch64 leaf-ABI kernels for BN254 Fp2, Fp6, and Fp12 arithmetic.
//!
//! Exploits BN254's modulus headroom (`p < 2^254`, so `4*p < 2^256`, `4*p^2 < p * 2^256`,
//! and `15*p < 3 * 2^256`) to keep Fp2 Karatsuba, Fp6 lazy wide accumulation, Fp12 tower
//! multiplication/squaring, and Granger-Scott cyclotomic squaring in registers without
//! spilling wide intermediates onto the stack.
//!
//! All assembly and exported tables are gated behind `supported` (`builtin.cpu.arch == .aarch64`),
//! so x86_64 and other targets compile zero AArch64 code.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const fp = @import("fp.zig");
const Fp = fp.Fp;
const Fp2 = @import("fp2.zig").Fp2;
const Fp6 = @import("fp6.zig").Fp6;
const Fp12 = @import("fp12.zig").Fp12;

pub const supported: bool = builtin.cpu.arch == .aarch64;

const bn_p: u256 = fp.p;
const bn_p2: u512 = @as(u512, bn_p) * @as(u512, bn_p);
const bn_4p2: u512 = bn_p2 * 4;
const bn_mont_inv: u64 = 0x87d20782e4866389;

comptime {
    const p0: u64 = @truncate(bn_p);
    assert(p0 *% bn_mont_inv == std.math.maxInt(u64));
    assert(bn_p < (@as(u256, 1) << 254));
    assert(bn_4p2 < (@as(u512, bn_p) << 256));
}

const Tables = extern struct {
    p_mults: [16][4]u64,
    inv: u64,
    pad: u64,
    p2: [8]u64,
    p2_x4: [8]u64,
    q_lut: [64]u8,
};

comptime {
    assert(@offsetOf(Tables, "p_mults") == 0);
    assert(@offsetOf(Tables, "inv") == 512);
    assert(@offsetOf(Tables, "p2") == 528);
    assert(@offsetOf(Tables, "p2_x4") == 592);
    assert(@offsetOf(Tables, "q_lut") == 656);
    assert(@sizeOf(Fp) == 32);
    assert(@sizeOf(Fp2) == 64);
    assert(@offsetOf(Fp2, "c1") == 32);
    assert(@sizeOf(Fp2.Wide) == 128);
    assert(@offsetOf(Fp2.Wide, "c1") == 64);
}

fn build_tables() Tables {
    @setEvalBranchQuota(10_000);
    var tables: Tables = undefined;
    for (0..16) |k| {
        const val: u512 = @as(u512, bn_p) * k;
        const lo256: u256 = @truncate(val);
        tables.p_mults[k] = @bitCast(lo256);
    }
    tables.inv = bn_mont_inv;
    tables.pad = 0;
    tables.p2 = @bitCast(bn_p2);
    tables.p2_x4 = @bitCast(bn_4p2);
    tables.q_lut = @splat(0);
    for (0..64) |idx| {
        const num: u512 = @as(u512, idx) << 252;
        const q = num / bn_p;
        tables.q_lut[idx] = if (q > 15) 15 else @intCast(q);
        if (idx < 49) {
            const rem_min = num - @as(u512, tables.q_lut[idx]) * bn_p;
            assert(rem_min < bn_p);
            assert(rem_min + (@as(u512, 1) << 252) < @as(u512, bn_p) * 2);
        }
    }
    return tables;
}

const sym_prefix = if (builtin.object_format == .macho) "_" else "";
const text_section = if (builtin.object_format == .macho)
    ".section __TEXT,__text,regular,pure_instructions\n"
else
    ".text\n";

fn load_tables(comptime reg: []const u8) []const u8 {
    return if (builtin.object_format == .macho)
        "adrp  " ++ reg ++ ", " ++ sym_prefix ++ "nf_bn254_tables@PAGE\n" ++
            "add   " ++ reg ++ ", " ++ reg ++ ", " ++ sym_prefix ++ "nf_bn254_tables@PAGEOFF\n"
    else
        "adrp  " ++ reg ++ ", " ++ sym_prefix ++ "nf_bn254_tables\n" ++
            "add   " ++ reg ++ ", " ++ reg ++ ", :lo12:" ++ sym_prefix ++ "nf_bn254_tables\n";
}

/// 4x4 schoolbook multiply: (x0..x3) * (x4..x7) -> (x8..x15). Clobbers x16, x17.
const mul_4x4 =
    \\mul   x8,  x0, x4
    \\mul   x9,  x1, x4
    \\mul   x10, x2, x4
    \\mul   x11, x3, x4
    \\umulh x16, x0, x4
    \\umulh x17, x1, x4
    \\adds  x9,  x9,  x16
    \\umulh x16, x2, x4
    \\adcs  x10, x10, x17
    \\umulh x12, x3, x4
    \\adcs  x11, x11, x16
    \\adc   x12, x12, xzr
    \\mul   x16, x0, x5
    \\mul   x17, x1, x5
    \\adds  x9,  x9,  x16
    \\mul   x16, x2, x5
    \\adcs  x10, x10, x17
    \\mul   x17, x3, x5
    \\adcs  x11, x11, x16
    \\adcs  x12, x12, x17
    \\adc   x13, xzr, xzr
    \\umulh x16, x0, x5
    \\umulh x17, x1, x5
    \\adds  x10, x10, x16
    \\umulh x16, x2, x5
    \\adcs  x11, x11, x17
    \\umulh x17, x3, x5
    \\adcs  x12, x12, x16
    \\adc   x13, x13, x17
    \\mul   x16, x0, x6
    \\mul   x17, x1, x6
    \\adds  x10, x10, x16
    \\mul   x16, x2, x6
    \\adcs  x11, x11, x17
    \\mul   x17, x3, x6
    \\adcs  x12, x12, x16
    \\adcs  x13, x13, x17
    \\adc   x14, xzr, xzr
    \\umulh x16, x0, x6
    \\umulh x17, x1, x6
    \\adds  x11, x11, x16
    \\umulh x16, x2, x6
    \\adcs  x12, x12, x17
    \\umulh x17, x3, x6
    \\adcs  x13, x13, x16
    \\adc   x14, x14, x17
    \\mul   x16, x0, x7
    \\mul   x17, x1, x7
    \\adds  x11, x11, x16
    \\mul   x16, x2, x7
    \\adcs  x12, x12, x17
    \\mul   x17, x3, x7
    \\adcs  x13, x13, x16
    \\adcs  x14, x14, x17
    \\adc   x15, xzr, xzr
    \\umulh x16, x0, x7
    \\umulh x17, x1, x7
    \\adds  x12, x12, x16
    \\umulh x16, x2, x7
    \\adcs  x13, x13, x17
    \\umulh x17, x3, x7
    \\adcs  x14, x14, x16
    \\adc   x15, x15, x17
    \\
;

/// Carry-saved 4-limb Montgomery REDC: (x8..x15) < p * 2^256 -> canonical [0, p) in x8..x11.
/// Expects p in x0..x3 and -p^-1 mod 2^64 in x4. Clobbers x5..x7, x12..x17.
const redc_cs =
    \\mul   x5,  x8,  x4
    \\mul   x16, x5,  x0
    \\mul   x17, x5,  x1
    \\adds  xzr, x8,  x16
    \\mul   x16, x5,  x2
    \\adcs  x9,  x9,  x17
    \\mul   x17, x5,  x3
    \\adcs  x10, x10, x16
    \\adcs  x11, x11, x17
    \\adc   x6,  xzr, xzr
    \\umulh x16, x5,  x0
    \\umulh x17, x5,  x1
    \\adds  x9,  x9,  x16
    \\umulh x16, x5,  x2
    \\adcs  x10, x10, x17
    \\umulh x17, x5,  x3
    \\adcs  x11, x11, x16
    \\adc   x17, x17, x6
    \\adds  x12, x12, x17
    \\adc   x6,  xzr, xzr
    \\mul   x5,  x9,  x4
    \\mul   x16, x5,  x0
    \\mul   x17, x5,  x1
    \\adds  xzr, x9,  x16
    \\mul   x16, x5,  x2
    \\adcs  x10, x10, x17
    \\mul   x17, x5,  x3
    \\adcs  x11, x11, x16
    \\adcs  x12, x12, x17
    \\adc   x7,  xzr, xzr
    \\umulh x16, x5,  x0
    \\umulh x17, x5,  x1
    \\adds  x10, x10, x16
    \\umulh x16, x5,  x2
    \\adcs  x11, x11, x17
    \\umulh x17, x5,  x3
    \\adcs  x12, x12, x16
    \\adc   x17, x17, x7
    \\add   x17, x17, x6
    \\adds  x13, x13, x17
    \\adc   x6,  xzr, xzr
    \\mul   x5,  x10, x4
    \\mul   x16, x5,  x0
    \\mul   x17, x5,  x1
    \\adds  xzr, x10, x16
    \\mul   x16, x5,  x2
    \\adcs  x11, x11, x17
    \\mul   x17, x5,  x3
    \\adcs  x12, x12, x16
    \\adcs  x13, x13, x17
    \\adc   x7,  xzr, xzr
    \\umulh x16, x5,  x0
    \\umulh x17, x5,  x1
    \\adds  x11, x11, x16
    \\umulh x16, x5,  x2
    \\adcs  x12, x12, x17
    \\umulh x17, x5,  x3
    \\adcs  x13, x13, x16
    \\adc   x17, x17, x7
    \\add   x17, x17, x6
    \\adds  x14, x14, x17
    \\adc   x6,  xzr, xzr
    \\mul   x5,  x11, x4
    \\mul   x16, x5,  x0
    \\mul   x17, x5,  x1
    \\adds  xzr, x11, x16
    \\mul   x16, x5,  x2
    \\adcs  x12, x12, x17
    \\mul   x17, x5,  x3
    \\adcs  x13, x13, x16
    \\adcs  x14, x14, x17
    \\adc   x7,  xzr, xzr
    \\umulh x16, x5,  x0
    \\umulh x17, x5,  x1
    \\adds  x12, x12, x16
    \\umulh x16, x5,  x2
    \\adcs  x13, x13, x17
    \\umulh x17, x5,  x3
    \\adcs  x14, x14, x16
    \\adc   x17, x17, x7
    \\add   x17, x17, x6
    \\add   x15, x15, x17
    \\subs  x8,  x12, x0
    \\sbcs  x9,  x13, x1
    \\sbcs  x10, x14, x2
    \\sbcs  x11, x15, x3
    \\csel  x8,  x8,  x12, hs
    \\csel  x9,  x9,  x13, hs
    \\csel  x10, x10, x14, hs
    \\csel  x11, x11, x15, hs
    \\
;

/// Reduces (x16 = hi_top, x12..x15 = hi[0..3]) < 16*p to [0, p) in x12..x15 using q_lut.
/// Expects p in x0..x3 and &nf_bn254_tables in `tbl`. Clobbers x5, x6, x7, x16.
fn reduce_hi_qlut(comptime tbl: []const u8) []const u8 {
    return "lsr   x5,  x15, #60\n" ++
        "orr   x5,  x5,  x16, lsl #4\n" ++
        "add   x6,  " ++ tbl ++ ", #656\n" ++
        "ldrb  w5,  [x6, x5]\n" ++
        "add   x5,  " ++ tbl ++ ", x5, lsl #5\n" ++
        "ldp   x6,  x7,  [x5]\n" ++
        "subs  x12, x12, x6\n" ++
        "sbcs  x13, x13, x7\n" ++
        "ldp   x6,  x7,  [x5, #16]\n" ++
        "sbcs  x14, x14, x6\n" ++
        "sbc   x15, x15, x7\n" ++
        "subs  x5,  x12, x0\n" ++
        "sbcs  x6,  x13, x1\n" ++
        "sbcs  x7,  x14, x2\n" ++
        "sbcs  x16, x15, x3\n" ++
        "csel  x12, x5,  x12, hs\n" ++
        "csel  x13, x6,  x13, hs\n" ++
        "csel  x14, x7,  x14, hs\n" ++
        "csel  x15, x16, x15, hs\n";
}

/// Computes `9 * [ptr, #off..#off+31]` into (x16_top, x8..x11) for lo half.
fn mul9_lo_from(
    comptime ptr: []const u8,
    comptime off0: []const u8,
    comptime off16: []const u8,
) []const u8 {
    return "ldp   x5,  x6,  [" ++ ptr ++ off0 ++ "]\n" ++
        "ldp   x7,  x17, [" ++ ptr ++ off16 ++ "]\n" ++
        "lsr   x16, x17, #61\n" ++
        "extr  x11, x17, x7,  #61\n" ++
        "extr  x10, x7,  x6,  #61\n" ++
        "extr  x9,  x6,  x5,  #61\n" ++
        "lsl   x8,  x5,  #3\n" ++
        "adds  x8,  x8,  x5\n" ++
        "adcs  x9,  x9,  x6\n" ++
        "adcs  x10, x10, x7\n" ++
        "adcs  x11, x11, x17\n" ++
        "adc   x16, x16, xzr\n";
}

/// Computes `9 * [ptr, #off..#off+31]` into (x17_top, x12..x15) for hi half.
fn mul9_hi_from(
    comptime ptr: []const u8,
    comptime off0: []const u8,
    comptime off16: []const u8,
    comptime off24: []const u8,
) []const u8 {
    return "ldp   x5,  x6,  [" ++ ptr ++ off0 ++ "]\n" ++
        "ldp   x7,  x17, [" ++ ptr ++ off16 ++ "]\n" ++
        "extr  x15, x17, x7,  #61\n" ++
        "lsr   x17, x17, #61\n" ++
        "extr  x14, x7,  x6,  #61\n" ++
        "extr  x13, x6,  x5,  #61\n" ++
        "lsl   x12, x5,  #3\n" ++
        "adds  x12, x12, x5\n" ++
        "adcs  x13, x13, x6\n" ++
        "adcs  x14, x14, x7\n" ++
        "ldr   x5,  [" ++ ptr ++ off24 ++ "]\n" ++
        "adcs  x15, x15, x5\n" ++
        "adc   x17, x17, xzr\n";
}

/// Emits `c0` body of `a + (9 + u) * b` into x8..x15 (with hi reduced < p via q_lut).
/// Expects x20 = a, x21 = b, x22 = tables, x0..x3 = p.
const add_xi_c0_body =
    mul9_lo_from("x21", "", ", #16") ++
    "ldp   x5,  x6,  [x20]\n" ++
    "ldp   x7,  x17, [x20, #16]\n" ++
    "adds  x8,  x8,  x5\n" ++
    "adcs  x9,  x9,  x6\n" ++
    "adcs  x10, x10, x7\n" ++
    "adcs  x11, x11, x17\n" ++
    "adc   x16, x16, xzr\n" ++
    "ldp   x5,  x6,  [x21, #64]\n" ++
    "ldp   x7,  x17, [x21, #80]\n" ++
    "subs  x8,  x8,  x5\n" ++
    "sbcs  x9,  x9,  x6\n" ++
    "sbcs  x10, x10, x7\n" ++
    "sbcs  x11, x11, x17\n" ++
    "sbc   x16, x16, xzr\n" ++
    mul9_hi_from("x21", ", #32", ", #48", ", #56") ++
    "adds  x12, x12, x0\n" ++
    "adcs  x13, x13, x1\n" ++
    "adcs  x14, x14, x2\n" ++
    "adcs  x15, x15, x3\n" ++
    "adc   x17, x17, xzr\n" ++
    "ldp   x5,  x6,  [x20, #32]\n" ++
    "adds  x12, x12, x5\n" ++
    "adcs  x13, x13, x6\n" ++
    "ldp   x5,  x6,  [x20, #48]\n" ++
    "adcs  x14, x14, x5\n" ++
    "adcs  x15, x15, x6\n" ++
    "adc   x17, x17, xzr\n" ++
    "asr   x5,  x16, #63\n" ++
    "adds  x12, x12, x16\n" ++
    "adcs  x13, x13, x5\n" ++
    "adcs  x14, x14, x5\n" ++
    "adcs  x15, x15, x5\n" ++
    "adc   x17, x17, x5\n" ++
    "ldp   x5,  x6,  [x21, #96]\n" ++
    "subs  x12, x12, x5\n" ++
    "sbcs  x13, x13, x6\n" ++
    "ldp   x5,  x6,  [x21, #112]\n" ++
    "sbcs  x14, x14, x5\n" ++
    "sbcs  x15, x15, x6\n" ++
    "sbc   x16, x17, xzr\n" ++
    reduce_hi_qlut("x22");

/// Emits `c1` body of `a + (9 + u) * b` into x8..x15 (with hi reduced < p via q_lut).
const add_xi_c1_body =
    mul9_lo_from("x21", ", #64", ", #80") ++
    "ldp   x5,  x6,  [x20, #64]\n" ++
    "ldp   x7,  x17, [x20, #80]\n" ++
    "adds  x8,  x8,  x5\n" ++
    "adcs  x9,  x9,  x6\n" ++
    "adcs  x10, x10, x7\n" ++
    "adcs  x11, x11, x17\n" ++
    "adc   x16, x16, xzr\n" ++
    "ldp   x5,  x6,  [x21]\n" ++
    "ldp   x7,  x17, [x21, #16]\n" ++
    "adds  x8,  x8,  x5\n" ++
    "adcs  x9,  x9,  x6\n" ++
    "adcs  x10, x10, x7\n" ++
    "adcs  x11, x11, x17\n" ++
    "adc   x16, x16, xzr\n" ++
    mul9_hi_from("x21", ", #96", ", #112", ", #120") ++
    "adds  x12, x12, x16\n" ++
    "adcs  x13, x13, xzr\n" ++
    "adcs  x14, x14, xzr\n" ++
    "adcs  x15, x15, xzr\n" ++
    "adc   x17, x17, xzr\n" ++
    "ldp   x5,  x6,  [x20, #96]\n" ++
    "adds  x12, x12, x5\n" ++
    "adcs  x13, x13, x6\n" ++
    "ldp   x5,  x6,  [x20, #112]\n" ++
    "adcs  x14, x14, x5\n" ++
    "adcs  x15, x15, x6\n" ++
    "adc   x17, x17, xzr\n" ++
    "ldp   x5,  x6,  [x21, #32]\n" ++
    "adds  x12, x12, x5\n" ++
    "adcs  x13, x13, x6\n" ++
    "ldp   x5,  x6,  [x21, #48]\n" ++
    "adcs  x14, x14, x5\n" ++
    "adcs  x15, x15, x6\n" ++
    "adc   x16, x17, xzr\n" ++
    reduce_hi_qlut("x22");

/// Emits one lane of `wide_sub(c, a)` modulo `p * 2^256` into x8..x15.
fn wide_sub_lane(
    comptime c_ptr: []const u8,
    comptime a_ptr: []const u8,
    comptime base_off: u32,
) []const u8 {
    const o0 = if (base_off == 0) "" else ", #64";
    const o16 = if (base_off == 0) ", #16" else ", #80";
    const o32 = if (base_off == 0) ", #32" else ", #96";
    const o48 = if (base_off == 0) ", #48" else ", #112";
    return "ldp   x8,  x9,  [" ++ c_ptr ++ o0 ++ "]\n" ++
        "ldp   x6,  x7,  [" ++ a_ptr ++ o0 ++ "]\n" ++
        "subs  x8,  x8,  x6\n" ++
        "sbcs  x9,  x9,  x7\n" ++
        "ldp   x10, x11, [" ++ c_ptr ++ o16 ++ "]\n" ++
        "ldp   x6,  x7,  [" ++ a_ptr ++ o16 ++ "]\n" ++
        "sbcs  x10, x10, x6\n" ++
        "sbcs  x11, x11, x7\n" ++
        "ldp   x12, x13, [" ++ c_ptr ++ o32 ++ "]\n" ++
        "ldp   x6,  x7,  [" ++ a_ptr ++ o32 ++ "]\n" ++
        "sbcs  x12, x12, x6\n" ++
        "sbcs  x13, x13, x7\n" ++
        "ldp   x14, x15, [" ++ c_ptr ++ o48 ++ "]\n" ++
        "ldp   x6,  x7,  [" ++ a_ptr ++ o48 ++ "]\n" ++
        "sbcs  x14, x14, x6\n" ++
        "sbcs  x15, x15, x7\n" ++
        "csel  x5,  xzr, x0,  hs\n" ++
        "csel  x6,  xzr, x1,  hs\n" ++
        "csel  x7,  xzr, x2,  hs\n" ++
        "csel  x16, xzr, x3,  hs\n" ++
        "adds  x12, x12, x5\n" ++
        "adcs  x13, x13, x6\n" ++
        "adcs  x14, x14, x7\n" ++
        "adc   x15, x15, x16\n";
}

/// Subtracts `[b_ptr + base_off]` from `x8..x15` modulo `p * 2^256`.
fn wide_sub_acc(comptime b_ptr: []const u8, comptime base_off: u32) []const u8 {
    const o0 = if (base_off == 0) "" else ", #64";
    const o16 = if (base_off == 0) ", #16" else ", #80";
    const o32 = if (base_off == 0) ", #32" else ", #96";
    const o48 = if (base_off == 0) ", #48" else ", #112";
    return "ldp   x6,  x7,  [" ++ b_ptr ++ o0 ++ "]\n" ++
        "subs  x8,  x8,  x6\n" ++
        "sbcs  x9,  x9,  x7\n" ++
        "ldp   x6,  x7,  [" ++ b_ptr ++ o16 ++ "]\n" ++
        "sbcs  x10, x10, x6\n" ++
        "sbcs  x11, x11, x7\n" ++
        "ldp   x6,  x7,  [" ++ b_ptr ++ o32 ++ "]\n" ++
        "sbcs  x12, x12, x6\n" ++
        "sbcs  x13, x13, x7\n" ++
        "ldp   x6,  x7,  [" ++ b_ptr ++ o48 ++ "]\n" ++
        "sbcs  x14, x14, x6\n" ++
        "sbcs  x15, x15, x7\n" ++
        "csel  x5,  xzr, x0,  hs\n" ++
        "csel  x6,  xzr, x1,  hs\n" ++
        "csel  x7,  xzr, x2,  hs\n" ++
        "csel  x16, xzr, x3,  hs\n" ++
        "adds  x12, x12, x5\n" ++
        "adcs  x13, x13, x6\n" ++
        "adcs  x14, x14, x7\n" ++
        "adc   x15, x15, x16\n";
}

/// Emits one lane of `wide_add(a, b)` modulo `p * 2^256` into x8..x15.
fn wide_add_lane(
    comptime a_ptr: []const u8,
    comptime b_ptr: []const u8,
    comptime base_off: u32,
) []const u8 {
    const o0 = if (base_off == 0) "" else ", #64";
    const o16 = if (base_off == 0) ", #16" else ", #80";
    const o32 = if (base_off == 0) ", #32" else ", #96";
    const o48 = if (base_off == 0) ", #48" else ", #112";
    return "ldp   x8,  x9,  [" ++ a_ptr ++ o0 ++ "]\n" ++
        "ldp   x6,  x7,  [" ++ b_ptr ++ o0 ++ "]\n" ++
        "adds  x8,  x8,  x6\n" ++
        "adcs  x9,  x9,  x7\n" ++
        "ldp   x10, x11, [" ++ a_ptr ++ o16 ++ "]\n" ++
        "ldp   x6,  x7,  [" ++ b_ptr ++ o16 ++ "]\n" ++
        "adcs  x10, x10, x6\n" ++
        "adcs  x11, x11, x7\n" ++
        "ldp   x12, x13, [" ++ a_ptr ++ o32 ++ "]\n" ++
        "ldp   x6,  x7,  [" ++ b_ptr ++ o32 ++ "]\n" ++
        "adcs  x12, x12, x6\n" ++
        "adcs  x13, x13, x7\n" ++
        "ldp   x14, x15, [" ++ a_ptr ++ o48 ++ "]\n" ++
        "ldp   x6,  x7,  [" ++ b_ptr ++ o48 ++ "]\n" ++
        "adcs  x14, x14, x6\n" ++
        "adc   x15, x15, x7\n" ++
        "subs  x5,  x12, x0\n" ++
        "sbcs  x6,  x13, x1\n" ++
        "sbcs  x7,  x14, x2\n" ++
        "sbcs  x16, x15, x3\n" ++
        "csel  x12, x5,  x12, hs\n" ++
        "csel  x13, x6,  x13, hs\n" ++
        "csel  x14, x7,  x14, hs\n" ++
        "csel  x15, x16, x15, hs\n";
}

/// Assembles `nf_bn254_fp2_mul`, `nf_bn254_fp2_sqr`, `nf_bn254_fp2_mul_fp`, `nf_bn254_fp2_reduce`.
const asm_part_basic =
    text_section ++
    // 1. nf_bn254_fp2_reduce(x0=out: *Fp2, x1=w: *const Fp2.Wide)
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp2_reduce\n" ++
    sym_prefix ++ "nf_bn254_fp2_reduce:\n" ++
    "stp   x19, x20, [sp, #-16]!\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    load_tables("x5") ++
    "ldp   x0,  x1,  [x5, #32]\n" ++
    "ldp   x2,  x3,  [x5, #48]\n" ++
    "ldr   x4,  [x5, #512]\n" ++
    "ldp   x8,  x9,  [x20]\n" ++
    "ldp   x10, x11, [x20, #16]\n" ++
    "ldp   x12, x13, [x20, #32]\n" ++
    "ldp   x14, x15, [x20, #48]\n" ++
    redc_cs ++
    "stp   x8,  x9,  [x19]\n" ++
    "stp   x10, x11, [x19, #16]\n" ++
    "ldp   x8,  x9,  [x20, #64]\n" ++
    "ldp   x10, x11, [x20, #80]\n" ++
    "ldp   x12, x13, [x20, #96]\n" ++
    "ldp   x14, x15, [x20, #112]\n" ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #32]\n" ++
    "stp   x10, x11, [x19, #48]\n" ++
    "ldp   x19, x20, [sp], #16\n" ++
    "ret\n" ++

    // 2. nf_bn254_fp2_sqr(x0=out: *Fp2, x1=a: *const Fp2) — requires out != a
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp2_sqr\n" ++
    sym_prefix ++ "nf_bn254_fp2_sqr:\n" ++
    "stp   x19, x20, [sp, #-32]!\n" ++
    "str   x21, [sp, #16]\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    load_tables("x21") ++
    "ldp   x0,  x1,  [x20]\n" ++
    "ldp   x2,  x3,  [x20, #16]\n" ++
    "ldp   x4,  x5,  [x20, #32]\n" ++
    "ldp   x6,  x7,  [x20, #48]\n" ++
    "ldp   x8,  x9,  [x21, #32]\n" ++
    "ldp   x10, x11, [x21, #48]\n" ++
    "adds  x12, x0,  x8\n" ++
    "adcs  x13, x1,  x9\n" ++
    "adcs  x14, x2,  x10\n" ++
    "adc   x15, x3,  x11\n" ++
    "adds  x0,  x0,  x4\n" ++
    "adcs  x1,  x1,  x5\n" ++
    "adcs  x2,  x2,  x6\n" ++
    "adc   x3,  x3,  x7\n" ++
    "subs  x4,  x12, x4\n" ++
    "sbcs  x5,  x13, x5\n" ++
    "sbcs  x6,  x14, x6\n" ++
    "sbc   x7,  x15, x7\n" ++
    mul_4x4 ++
    "ldp   x0,  x1,  [x21, #32]\n" ++
    "ldp   x2,  x3,  [x21, #48]\n" ++
    "ldr   x4,  [x21, #512]\n" ++
    redc_cs ++
    "stp   x8,  x9,  [x19]\n" ++
    "stp   x10, x11, [x19, #16]\n" ++
    "ldp   x0,  x1,  [x20]\n" ++
    "ldp   x2,  x3,  [x20, #16]\n" ++
    "ldp   x4,  x5,  [x20, #32]\n" ++
    "ldp   x6,  x7,  [x20, #48]\n" ++
    "extr  x3,  x3,  x2, #63\n" ++
    "extr  x2,  x2,  x1, #63\n" ++
    "extr  x1,  x1,  x0, #63\n" ++
    "lsl   x0,  x0,  #1\n" ++
    mul_4x4 ++
    "ldp   x0,  x1,  [x21, #32]\n" ++
    "ldp   x2,  x3,  [x21, #48]\n" ++
    "ldr   x4,  [x21, #512]\n" ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #32]\n" ++
    "stp   x10, x11, [x19, #48]\n" ++
    "ldr   x21, [sp, #16]\n" ++
    "ldp   x19, x20, [sp], #32\n" ++
    "ret\n" ++

    // 3. nf_bn254_fp2_mul(x0=out: *Fp2, x1=a: *const Fp2, x2=b: *const Fp2) — requires out != a,b
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp2_mul\n" ++
    sym_prefix ++ "nf_bn254_fp2_mul:\n" ++
    "stp   x19, x20, [sp, #-96]!\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "stp   x23, x24, [sp, #32]\n" ++
    "stp   x25, x26, [sp, #48]\n" ++
    "stp   x27, x28, [sp, #64]\n" ++
    "str   x0,  [sp, #80]\n" ++
    "mov   x27, x1\n" ++
    "mov   x28, x2\n" ++
    "ldp   x0,  x1,  [x27]\n" ++
    "ldp   x2,  x3,  [x27, #16]\n" ++
    "ldp   x4,  x5,  [x28]\n" ++
    "ldp   x6,  x7,  [x28, #16]\n" ++
    mul_4x4 ++
    "mov   x19, x8\n" ++
    "mov   x20, x9\n" ++
    "mov   x21, x10\n" ++
    "mov   x22, x11\n" ++
    "mov   x23, x12\n" ++
    "mov   x24, x13\n" ++
    "mov   x25, x14\n" ++
    "mov   x26, x15\n" ++
    "ldp   x0,  x1,  [x27, #32]\n" ++
    "ldp   x2,  x3,  [x27, #48]\n" ++
    "ldp   x4,  x5,  [x28, #32]\n" ++
    "ldp   x6,  x7,  [x28, #48]\n" ++
    mul_4x4 ++
    // Compute sum = v0 + v1 into x19..x26, and w0 = v0 + p^2 - v1 into x8..x15!
    load_tables("x17") ++
    "add   x17, x17, #528\n" ++
    "ldp   x0,  x1,  [x17]\n" ++
    "ldp   x2,  x3,  [x17, #16]\n" ++
    "ldp   x4,  x5,  [x17, #32]\n" ++
    "ldp   x6,  x7,  [x17, #48]\n" ++
    "adds  x0,  x0,  x19\n" ++
    "adcs  x1,  x1,  x20\n" ++
    "adcs  x2,  x2,  x21\n" ++
    "adcs  x3,  x3,  x22\n" ++
    "adcs  x4,  x4,  x23\n" ++
    "adcs  x5,  x5,  x24\n" ++
    "adcs  x6,  x6,  x25\n" ++
    "adc   x7,  x7,  x26\n" ++
    "subs  x0,  x0,  x8\n" ++
    "sbcs  x1,  x1,  x9\n" ++
    "sbcs  x2,  x2,  x10\n" ++
    "sbcs  x3,  x3,  x11\n" ++
    "sbcs  x4,  x4,  x12\n" ++
    "sbcs  x5,  x5,  x13\n" ++
    "sbcs  x6,  x6,  x14\n" ++
    "sbc   x7,  x7,  x15\n" ++
    "adds  x19, x19, x8\n" ++
    "adcs  x20, x20, x9\n" ++
    "adcs  x21, x21, x10\n" ++
    "adcs  x22, x22, x11\n" ++
    "adcs  x23, x23, x12\n" ++
    "adcs  x24, x24, x13\n" ++
    "adcs  x25, x25, x14\n" ++
    "adc   x26, x26, x15\n" ++
    "mov   x8,  x0\n" ++
    "mov   x9,  x1\n" ++
    "mov   x10, x2\n" ++
    "mov   x11, x3\n" ++
    "mov   x12, x4\n" ++
    "mov   x13, x5\n" ++
    "mov   x14, x6\n" ++
    "mov   x15, x7\n" ++
    load_tables("x5") ++
    "ldp   x0,  x1,  [x5, #32]\n" ++
    "ldp   x2,  x3,  [x5, #48]\n" ++
    "ldr   x4,  [x5, #512]\n" ++
    redc_cs ++
    "ldr   x16, [sp, #80]\n" ++
    "stp   x8,  x9,  [x16]\n" ++
    "stp   x10, x11, [x16, #16]\n" ++
    // cross = (a0+a1)*(b0+b1) - (v0+v1) -> redc_cs
    "ldp   x0,  x1,  [x27]\n" ++
    "ldp   x2,  x3,  [x27, #16]\n" ++
    "ldp   x8,  x9,  [x27, #32]\n" ++
    "ldp   x10, x11, [x27, #48]\n" ++
    "adds  x0,  x0,  x8\n" ++
    "adcs  x1,  x1,  x9\n" ++
    "adcs  x2,  x2,  x10\n" ++
    "adc   x3,  x3,  x11\n" ++
    "ldp   x4,  x5,  [x28]\n" ++
    "ldp   x6,  x7,  [x28, #16]\n" ++
    "ldp   x8,  x9,  [x28, #32]\n" ++
    "ldp   x10, x11, [x28, #48]\n" ++
    "adds  x4,  x4,  x8\n" ++
    "adcs  x5,  x5,  x9\n" ++
    "adcs  x6,  x6,  x10\n" ++
    "adc   x7,  x7,  x11\n" ++
    mul_4x4 ++
    "subs  x8,  x8,  x19\n" ++
    "sbcs  x9,  x9,  x20\n" ++
    "sbcs  x10, x10, x21\n" ++
    "sbcs  x11, x11, x22\n" ++
    "sbcs  x12, x12, x23\n" ++
    "sbcs  x13, x13, x24\n" ++
    "sbcs  x14, x14, x25\n" ++
    "sbc   x15, x15, x26\n" ++
    load_tables("x5") ++
    "ldp   x0,  x1,  [x5, #32]\n" ++
    "ldp   x2,  x3,  [x5, #48]\n" ++
    "ldr   x4,  [x5, #512]\n" ++
    redc_cs ++
    "ldr   x16, [sp, #80]\n" ++
    "stp   x8,  x9,  [x16, #32]\n" ++
    "stp   x10, x11, [x16, #48]\n" ++
    "ldp   x27, x28, [sp, #64]\n" ++
    "ldp   x25, x26, [sp, #48]\n" ++
    "ldp   x23, x24, [sp, #32]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp], #96\n" ++
    "ret\n" ++

    // 4. nf_bn254_fp2_mul_fp(x0=out: *Fp2, x1=a: *const Fp2, x2=s: *const Fp) — requires out != a
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp2_mul_fp\n" ++
    sym_prefix ++ "nf_bn254_fp2_mul_fp:\n" ++
    "stp   x19, x20, [sp, #-32]!\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x21, x2\n" ++
    load_tables("x22") ++
    "ldp   x0,  x1,  [x20]\n" ++
    "ldp   x2,  x3,  [x20, #16]\n" ++
    "ldp   x4,  x5,  [x21]\n" ++
    "ldp   x6,  x7,  [x21, #16]\n" ++
    mul_4x4 ++
    "ldp   x0,  x1,  [x22, #32]\n" ++
    "ldp   x2,  x3,  [x22, #48]\n" ++
    "ldr   x4,  [x22, #512]\n" ++
    redc_cs ++
    "stp   x8,  x9,  [x19]\n" ++
    "stp   x10, x11, [x19, #16]\n" ++
    "ldp   x0,  x1,  [x20, #32]\n" ++
    "ldp   x2,  x3,  [x20, #48]\n" ++
    "ldp   x4,  x5,  [x21]\n" ++
    "ldp   x6,  x7,  [x21, #16]\n" ++
    mul_4x4 ++
    "ldp   x0,  x1,  [x22, #32]\n" ++
    "ldp   x2,  x3,  [x22, #48]\n" ++
    "ldr   x4,  [x22, #512]\n" ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #32]\n" ++
    "stp   x10, x11, [x19, #48]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp], #32\n" ++
    "ret\n";

/// Assembles wide producers: `sqr_wide`, `mul_raw`, `karat_cross`.
const asm_part_wide =
    // 5. nf_bn254_fp2_sqr_wide(x0=out: *Fp2.Wide, x1=a: *const Fp2)
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp2_sqr_wide\n" ++
    sym_prefix ++ "nf_bn254_fp2_sqr_wide:\n" ++
    "stp   x19, x20, [sp, #-16]!\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    load_tables("x16") ++
    "ldp   x0,  x1,  [x20]\n" ++
    "ldp   x2,  x3,  [x20, #16]\n" ++
    "ldp   x4,  x5,  [x20, #32]\n" ++
    "ldp   x6,  x7,  [x20, #48]\n" ++
    "ldp   x8,  x9,  [x16, #32]\n" ++
    "ldp   x10, x11, [x16, #48]\n" ++
    "adds  x12, x0,  x8\n" ++
    "adcs  x13, x1,  x9\n" ++
    "adcs  x14, x2,  x10\n" ++
    "adc   x15, x3,  x11\n" ++
    "adds  x0,  x0,  x4\n" ++
    "adcs  x1,  x1,  x5\n" ++
    "adcs  x2,  x2,  x6\n" ++
    "adc   x3,  x3,  x7\n" ++
    "subs  x4,  x12, x4\n" ++
    "sbcs  x5,  x13, x5\n" ++
    "sbcs  x6,  x14, x6\n" ++
    "sbc   x7,  x15, x7\n" ++
    mul_4x4 ++
    "stp   x8,  x9,  [x19]\n" ++
    "stp   x10, x11, [x19, #16]\n" ++
    "stp   x12, x13, [x19, #32]\n" ++
    "stp   x14, x15, [x19, #48]\n" ++
    "ldp   x0,  x1,  [x20]\n" ++
    "ldp   x2,  x3,  [x20, #16]\n" ++
    "ldp   x4,  x5,  [x20, #32]\n" ++
    "ldp   x6,  x7,  [x20, #48]\n" ++
    "extr  x3,  x3,  x2, #63\n" ++
    "extr  x2,  x2,  x1, #63\n" ++
    "extr  x1,  x1,  x0, #63\n" ++
    "lsl   x0,  x0,  #1\n" ++
    mul_4x4 ++
    "stp   x8,  x9,  [x19, #64]\n" ++
    "stp   x10, x11, [x19, #80]\n" ++
    "stp   x12, x13, [x19, #96]\n" ++
    "stp   x14, x15, [x19, #112]\n" ++
    "ldp   x19, x20, [sp], #16\n" ++
    "ret\n" ++

    // 6. nf_bn254_fp2_mul_raw(x0=out: *Fp2.Wide, x1=a: *const Fp2, x2=b: *const Fp2)
    // Produces c0 = v0 + p^2 - v1 in (0, 2*p^2), c1 = cross - v0 - v1 in [0, 2*p^2).
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp2_mul_raw\n" ++
    sym_prefix ++ "nf_bn254_fp2_mul_raw:\n" ++
    "stp   x19, x20, [sp, #-96]!\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "stp   x23, x24, [sp, #32]\n" ++
    "stp   x25, x26, [sp, #48]\n" ++
    "stp   x27, x28, [sp, #64]\n" ++
    "str   x0,  [sp, #80]\n" ++
    "mov   x27, x1\n" ++
    "mov   x28, x2\n" ++
    "ldp   x0,  x1,  [x27]\n" ++
    "ldp   x2,  x3,  [x27, #16]\n" ++
    "ldp   x4,  x5,  [x28]\n" ++
    "ldp   x6,  x7,  [x28, #16]\n" ++
    mul_4x4 ++
    "mov   x19, x8\n" ++
    "mov   x20, x9\n" ++
    "mov   x21, x10\n" ++
    "mov   x22, x11\n" ++
    "mov   x23, x12\n" ++
    "mov   x24, x13\n" ++
    "mov   x25, x14\n" ++
    "mov   x26, x15\n" ++
    "ldp   x0,  x1,  [x27, #32]\n" ++
    "ldp   x2,  x3,  [x27, #48]\n" ++
    "ldp   x4,  x5,  [x28, #32]\n" ++
    "ldp   x6,  x7,  [x28, #48]\n" ++
    mul_4x4 ++
    load_tables("x17") ++
    "add   x17, x17, #528\n" ++
    "ldp   x0,  x1,  [x17]\n" ++
    "ldp   x2,  x3,  [x17, #16]\n" ++
    "ldp   x4,  x5,  [x17, #32]\n" ++
    "ldp   x6,  x7,  [x17, #48]\n" ++
    "adds  x0,  x0,  x19\n" ++
    "adcs  x1,  x1,  x20\n" ++
    "adcs  x2,  x2,  x21\n" ++
    "adcs  x3,  x3,  x22\n" ++
    "adcs  x4,  x4,  x23\n" ++
    "adcs  x5,  x5,  x24\n" ++
    "adcs  x6,  x6,  x25\n" ++
    "adc   x7,  x7,  x26\n" ++
    "subs  x0,  x0,  x8\n" ++
    "sbcs  x1,  x1,  x9\n" ++
    "sbcs  x2,  x2,  x10\n" ++
    "sbcs  x3,  x3,  x11\n" ++
    "sbcs  x4,  x4,  x12\n" ++
    "sbcs  x5,  x5,  x13\n" ++
    "sbcs  x6,  x6,  x14\n" ++
    "sbc   x7,  x7,  x15\n" ++
    "adds  x19, x19, x8\n" ++
    "adcs  x20, x20, x9\n" ++
    "adcs  x21, x21, x10\n" ++
    "adcs  x22, x22, x11\n" ++
    "adcs  x23, x23, x12\n" ++
    "adcs  x24, x24, x13\n" ++
    "adcs  x25, x25, x14\n" ++
    "adc   x26, x26, x15\n" ++
    "ldr   x16, [sp, #80]\n" ++
    "stp   x0,  x1,  [x16]\n" ++
    "stp   x2,  x3,  [x16, #16]\n" ++
    "stp   x4,  x5,  [x16, #32]\n" ++
    "stp   x6,  x7,  [x16, #48]\n" ++
    "ldp   x0,  x1,  [x27]\n" ++
    "ldp   x2,  x3,  [x27, #16]\n" ++
    "ldp   x8,  x9,  [x27, #32]\n" ++
    "ldp   x10, x11, [x27, #48]\n" ++
    "adds  x0,  x0,  x8\n" ++
    "adcs  x1,  x1,  x9\n" ++
    "adcs  x2,  x2,  x10\n" ++
    "adc   x3,  x3,  x11\n" ++
    "ldp   x4,  x5,  [x28]\n" ++
    "ldp   x6,  x7,  [x28, #16]\n" ++
    "ldp   x8,  x9,  [x28, #32]\n" ++
    "ldp   x10, x11, [x28, #48]\n" ++
    "adds  x4,  x4,  x8\n" ++
    "adcs  x5,  x5,  x9\n" ++
    "adcs  x6,  x6,  x10\n" ++
    "adc   x7,  x7,  x11\n" ++
    mul_4x4 ++
    "subs  x8,  x8,  x19\n" ++
    "sbcs  x9,  x9,  x20\n" ++
    "sbcs  x10, x10, x21\n" ++
    "sbcs  x11, x11, x22\n" ++
    "sbcs  x12, x12, x23\n" ++
    "sbcs  x13, x13, x24\n" ++
    "sbcs  x14, x14, x25\n" ++
    "sbc   x15, x15, x26\n" ++
    "ldr   x16, [sp, #80]\n" ++
    "stp   x8,  x9,  [x16, #64]\n" ++
    "stp   x10, x11, [x16, #80]\n" ++
    "stp   x12, x13, [x16, #96]\n" ++
    "stp   x14, x15, [x16, #112]\n" ++
    "ldp   x27, x28, [sp, #64]\n" ++
    "ldp   x25, x26, [sp, #48]\n" ++
    "ldp   x23, x24, [sp, #32]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp], #96\n" ++
    "ret\n" ++

    // 7. nf_bn254_fp2_karat_cross(x0=out, x1=a1, x2=a2, x3=b1, x4=b2, x5=t1, x6=t2)
    // Computes (a1+a2)*(b1+b2) - t1 - t2 with unreduced sums < 2p (t1, t2 from mul_raw).
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp2_karat_cross\n" ++
    sym_prefix ++ "nf_bn254_fp2_karat_cross:\n" ++
    "stp   x19, x20, [sp, #-240]!\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "stp   x23, x24, [sp, #32]\n" ++
    "stp   x25, x26, [sp, #48]\n" ++
    "stp   x27, x28, [sp, #64]\n" ++
    "stp   x0,  x5,  [sp, #80]\n" ++
    "str   x6,  [sp, #96]\n" ++
    "mov   x27, x1\n" ++
    "mov   x28, x2\n" ++
    "mov   x19, x3\n" ++
    "mov   x20, x4\n" ++
    "ldp   x8,  x9,  [x27, #32]\n" ++
    "ldp   x10, x11, [x28, #32]\n" ++
    "adds  x8,  x8,  x10\n" ++
    "adcs  x9,  x9,  x11\n" ++
    "ldp   x12, x13, [x27, #48]\n" ++
    "ldp   x14, x15, [x28, #48]\n" ++
    "adcs  x12, x12, x14\n" ++
    "adc   x13, x13, x15\n" ++
    "stp   x8,  x9,  [sp, #144]\n" ++
    "stp   x12, x13, [sp, #160]\n" ++
    "ldp   x8,  x9,  [x19, #32]\n" ++
    "ldp   x10, x11, [x20, #32]\n" ++
    "adds  x8,  x8,  x10\n" ++
    "adcs  x9,  x9,  x11\n" ++
    "ldp   x12, x13, [x19, #48]\n" ++
    "ldp   x14, x15, [x20, #48]\n" ++
    "adcs  x12, x12, x14\n" ++
    "adc   x13, x13, x15\n" ++
    "stp   x8,  x9,  [sp, #208]\n" ++
    "stp   x12, x13, [sp, #224]\n" ++
    "ldp   x0,  x1,  [x27]\n" ++
    "ldp   x8,  x9,  [x28]\n" ++
    "adds  x0,  x0,  x8\n" ++
    "adcs  x1,  x1,  x9\n" ++
    "ldp   x2,  x3,  [x27, #16]\n" ++
    "ldp   x8,  x9,  [x28, #16]\n" ++
    "adcs  x2,  x2,  x8\n" ++
    "adc   x3,  x3,  x9\n" ++
    "stp   x0,  x1,  [sp, #112]\n" ++
    "stp   x2,  x3,  [sp, #128]\n" ++
    "ldp   x4,  x5,  [x19]\n" ++
    "ldp   x8,  x9,  [x20]\n" ++
    "adds  x4,  x4,  x8\n" ++
    "adcs  x5,  x5,  x9\n" ++
    "ldp   x6,  x7,  [x19, #16]\n" ++
    "ldp   x8,  x9,  [x20, #16]\n" ++
    "adcs  x6,  x6,  x8\n" ++
    "adc   x7,  x7,  x9\n" ++
    "stp   x4,  x5,  [sp, #176]\n" ++
    "stp   x6,  x7,  [sp, #192]\n" ++
    mul_4x4 ++
    "mov   x19, x8\n" ++
    "mov   x20, x9\n" ++
    "mov   x21, x10\n" ++
    "mov   x22, x11\n" ++
    "mov   x23, x12\n" ++
    "mov   x24, x13\n" ++
    "mov   x25, x14\n" ++
    "mov   x26, x15\n" ++
    "ldp   x0,  x1,  [sp, #144]\n" ++
    "ldp   x2,  x3,  [sp, #160]\n" ++
    "ldp   x4,  x5,  [sp, #208]\n" ++
    "ldp   x6,  x7,  [sp, #224]\n" ++
    mul_4x4 ++
    load_tables("x17") ++
    "add   x17, x17, #592\n" ++
    "ldp   x0,  x1,  [x17]\n" ++
    "ldp   x2,  x3,  [x17, #16]\n" ++
    "ldp   x4,  x5,  [x17, #32]\n" ++
    "ldp   x6,  x7,  [x17, #48]\n" ++
    "adds  x0,  x0,  x19\n" ++
    "adcs  x1,  x1,  x20\n" ++
    "adcs  x2,  x2,  x21\n" ++
    "adcs  x3,  x3,  x22\n" ++
    "adcs  x4,  x4,  x23\n" ++
    "adcs  x5,  x5,  x24\n" ++
    "adcs  x6,  x6,  x25\n" ++
    "adc   x7,  x7,  x26\n" ++
    "subs  x0,  x0,  x8\n" ++
    "sbcs  x1,  x1,  x9\n" ++
    "sbcs  x2,  x2,  x10\n" ++
    "sbcs  x3,  x3,  x11\n" ++
    "sbcs  x4,  x4,  x12\n" ++
    "sbcs  x5,  x5,  x13\n" ++
    "sbcs  x6,  x6,  x14\n" ++
    "sbc   x7,  x7,  x15\n" ++
    "adds  x19, x19, x8\n" ++
    "adcs  x20, x20, x9\n" ++
    "adcs  x21, x21, x10\n" ++
    "adcs  x22, x22, x11\n" ++
    "adcs  x23, x23, x12\n" ++
    "adcs  x24, x24, x13\n" ++
    "adcs  x25, x25, x14\n" ++
    "adc   x26, x26, x15\n" ++
    "ldr   x16, [sp, #88]\n" ++
    "ldp   x8,  x9,  [x16]\n" ++
    "ldp   x10, x11, [x16, #16]\n" ++
    "ldp   x12, x13, [x16, #32]\n" ++
    "ldp   x14, x15, [x16, #48]\n" ++
    "subs  x0,  x0,  x8\n" ++
    "sbcs  x1,  x1,  x9\n" ++
    "sbcs  x2,  x2,  x10\n" ++
    "sbcs  x3,  x3,  x11\n" ++
    "sbcs  x4,  x4,  x12\n" ++
    "sbcs  x5,  x5,  x13\n" ++
    "sbcs  x6,  x6,  x14\n" ++
    "sbc   x7,  x7,  x15\n" ++
    "ldr   x16, [sp, #96]\n" ++
    "ldp   x8,  x9,  [x16]\n" ++
    "ldp   x10, x11, [x16, #16]\n" ++
    "ldp   x12, x13, [x16, #32]\n" ++
    "ldp   x14, x15, [x16, #48]\n" ++
    "subs  x0,  x0,  x8\n" ++
    "sbcs  x1,  x1,  x9\n" ++
    "sbcs  x2,  x2,  x10\n" ++
    "sbcs  x3,  x3,  x11\n" ++
    "sbcs  x4,  x4,  x12\n" ++
    "sbcs  x5,  x5,  x13\n" ++
    "sbcs  x6,  x6,  x14\n" ++
    "sbc   x7,  x7,  x15\n" ++
    "ldr   x16, [sp, #80]\n" ++
    "stp   x0,  x1,  [x16]\n" ++
    "stp   x2,  x3,  [x16, #16]\n" ++
    "stp   x4,  x5,  [x16, #32]\n" ++
    "stp   x6,  x7,  [x16, #48]\n" ++
    "ldp   x0,  x1,  [sp, #112]\n" ++
    "ldp   x2,  x3,  [sp, #128]\n" ++
    "ldp   x8,  x9,  [sp, #144]\n" ++
    "ldp   x10, x11, [sp, #160]\n" ++
    "adds  x0,  x0,  x8\n" ++
    "adcs  x1,  x1,  x9\n" ++
    "adcs  x2,  x2,  x10\n" ++
    "adc   x3,  x3,  x11\n" ++
    "ldp   x4,  x5,  [sp, #176]\n" ++
    "ldp   x6,  x7,  [sp, #192]\n" ++
    "ldp   x8,  x9,  [sp, #208]\n" ++
    "ldp   x10, x11, [sp, #224]\n" ++
    "adds  x4,  x4,  x8\n" ++
    "adcs  x5,  x5,  x9\n" ++
    "adcs  x6,  x6,  x10\n" ++
    "adc   x7,  x7,  x11\n" ++
    mul_4x4 ++
    "subs  x8,  x8,  x19\n" ++
    "sbcs  x9,  x9,  x20\n" ++
    "sbcs  x10, x10, x21\n" ++
    "sbcs  x11, x11, x22\n" ++
    "sbcs  x12, x12, x23\n" ++
    "sbcs  x13, x13, x24\n" ++
    "sbcs  x14, x14, x25\n" ++
    "sbc   x15, x15, x26\n" ++
    "ldr   x16, [sp, #88]\n" ++
    "ldp   x0,  x1,  [x16, #64]\n" ++
    "ldp   x2,  x3,  [x16, #80]\n" ++
    "ldp   x4,  x5,  [x16, #96]\n" ++
    "ldp   x6,  x7,  [x16, #112]\n" ++
    "subs  x8,  x8,  x0\n" ++
    "sbcs  x9,  x9,  x1\n" ++
    "sbcs  x10, x10, x2\n" ++
    "sbcs  x11, x11, x3\n" ++
    "sbcs  x12, x12, x4\n" ++
    "sbcs  x13, x13, x5\n" ++
    "sbcs  x14, x14, x6\n" ++
    "sbc   x15, x15, x7\n" ++
    "ldr   x16, [sp, #96]\n" ++
    "ldp   x0,  x1,  [x16, #64]\n" ++
    "ldp   x2,  x3,  [x16, #80]\n" ++
    "ldp   x4,  x5,  [x16, #96]\n" ++
    "ldp   x6,  x7,  [x16, #112]\n" ++
    "subs  x8,  x8,  x0\n" ++
    "sbcs  x9,  x9,  x1\n" ++
    "sbcs  x10, x10, x2\n" ++
    "sbcs  x11, x11, x3\n" ++
    "sbcs  x12, x12, x4\n" ++
    "sbcs  x13, x13, x5\n" ++
    "sbcs  x14, x14, x6\n" ++
    "sbc   x15, x15, x7\n" ++
    "ldr   x16, [sp, #80]\n" ++
    "stp   x8,  x9,  [x16, #64]\n" ++
    "stp   x10, x11, [x16, #80]\n" ++
    "stp   x12, x13, [x16, #96]\n" ++
    "stp   x14, x15, [x16, #112]\n" ++
    "ldp   x27, x28, [sp, #64]\n" ++
    "ldp   x25, x26, [sp, #48]\n" ++
    "ldp   x23, x24, [sp, #32]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp], #240\n" ++
    "ret\n";

/// Assembles wide combiners and fused reducers.
const asm_part_reduce =
    // 8. nf_bn254_fp2_wide_add(x0=out: *Wide, x1=a: *const Wide, x2=b: *const Wide)
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp2_wide_add\n" ++
    sym_prefix ++ "nf_bn254_fp2_wide_add:\n" ++
    load_tables("x17") ++
    "ldp   x12, x13, [x17, #32]\n" ++
    "ldp   x14, x15, [x17, #48]\n" ++
    "ldp   x3,  x4,  [x1]\n" ++
    "ldp   x5,  x6,  [x2]\n" ++
    "adds  x3,  x3,  x5\n" ++
    "adcs  x4,  x4,  x6\n" ++
    "stp   x3,  x4,  [x0]\n" ++
    "ldp   x3,  x4,  [x1, #16]\n" ++
    "ldp   x5,  x6,  [x2, #16]\n" ++
    "adcs  x3,  x3,  x5\n" ++
    "adcs  x4,  x4,  x6\n" ++
    "stp   x3,  x4,  [x0, #16]\n" ++
    "ldp   x3,  x4,  [x1, #32]\n" ++
    "ldp   x5,  x6,  [x2, #32]\n" ++
    "ldp   x7,  x8,  [x1, #48]\n" ++
    "ldp   x9,  x10, [x2, #48]\n" ++
    "adcs  x3,  x3,  x5\n" ++
    "adcs  x4,  x4,  x6\n" ++
    "adcs  x7,  x7,  x9\n" ++
    "adc   x8,  x8,  x10\n" ++
    "subs  x5,  x3,  x12\n" ++
    "sbcs  x6,  x4,  x13\n" ++
    "sbcs  x9,  x7,  x14\n" ++
    "sbcs  x10, x8,  x15\n" ++
    "csel  x3,  x5,  x3,  hs\n" ++
    "csel  x4,  x6,  x4,  hs\n" ++
    "csel  x7,  x9,  x7,  hs\n" ++
    "csel  x8,  x10, x8,  hs\n" ++
    "stp   x3,  x4,  [x0, #32]\n" ++
    "stp   x7,  x8,  [x0, #48]\n" ++
    "ldp   x3,  x4,  [x1, #64]\n" ++
    "ldp   x5,  x6,  [x2, #64]\n" ++
    "adds  x3,  x3,  x5\n" ++
    "adcs  x4,  x4,  x6\n" ++
    "stp   x3,  x4,  [x0, #64]\n" ++
    "ldp   x3,  x4,  [x1, #80]\n" ++
    "ldp   x5,  x6,  [x2, #80]\n" ++
    "adcs  x3,  x3,  x5\n" ++
    "adcs  x4,  x4,  x6\n" ++
    "stp   x3,  x4,  [x0, #80]\n" ++
    "ldp   x3,  x4,  [x1, #96]\n" ++
    "ldp   x5,  x6,  [x2, #96]\n" ++
    "ldp   x7,  x8,  [x1, #112]\n" ++
    "ldp   x9,  x10, [x2, #112]\n" ++
    "adcs  x3,  x3,  x5\n" ++
    "adcs  x4,  x4,  x6\n" ++
    "adcs  x7,  x7,  x9\n" ++
    "adc   x8,  x8,  x10\n" ++
    "subs  x5,  x3,  x12\n" ++
    "sbcs  x6,  x4,  x13\n" ++
    "sbcs  x9,  x7,  x14\n" ++
    "sbcs  x10, x8,  x15\n" ++
    "csel  x3,  x5,  x3,  hs\n" ++
    "csel  x4,  x6,  x4,  hs\n" ++
    "csel  x7,  x9,  x7,  hs\n" ++
    "csel  x8,  x10, x8,  hs\n" ++
    "stp   x3,  x4,  [x0, #96]\n" ++
    "stp   x7,  x8,  [x0, #112]\n" ++
    "ret\n" ++

    // 9. nf_bn254_fp2_wide_add_xi(x0=out: *Wide, x1=a: *const Wide, x2=b: *const Wide)
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp2_wide_add_xi\n" ++
    sym_prefix ++ "nf_bn254_fp2_wide_add_xi:\n" ++
    "stp   x19, x20, [sp, #-32]!\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x21, x2\n" ++
    load_tables("x22") ++
    "ldp   x0,  x1,  [x22, #32]\n" ++
    "ldp   x2,  x3,  [x22, #48]\n" ++
    add_xi_c0_body ++
    "stp   x8,  x9,  [x19]\n" ++
    "stp   x10, x11, [x19, #16]\n" ++
    "stp   x12, x13, [x19, #32]\n" ++
    "stp   x14, x15, [x19, #48]\n" ++
    add_xi_c1_body ++
    "stp   x8,  x9,  [x19, #64]\n" ++
    "stp   x10, x11, [x19, #80]\n" ++
    "stp   x12, x13, [x19, #96]\n" ++
    "stp   x14, x15, [x19, #112]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp], #32\n" ++
    "ret\n" ++

    // 10. nf_bn254_fp2_wide_add_reduce(x0=out: *Fp2, x1=a: *const Wide, x2=b: *const Wide)
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp2_wide_add_reduce\n" ++
    sym_prefix ++ "nf_bn254_fp2_wide_add_reduce:\n" ++
    "stp   x19, x20, [sp, #-32]!\n" ++
    "str   x21, [sp, #16]\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x21, x2\n" ++
    load_tables("x5") ++
    "ldp   x0,  x1,  [x5, #32]\n" ++
    "ldp   x2,  x3,  [x5, #48]\n" ++
    "ldr   x4,  [x5, #512]\n" ++
    wide_add_lane("x20", "x21", 0) ++
    redc_cs ++
    "stp   x8,  x9,  [x19]\n" ++
    "stp   x10, x11, [x19, #16]\n" ++
    wide_add_lane("x20", "x21", 64) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #32]\n" ++
    "stp   x10, x11, [x19, #48]\n" ++
    "ldr   x21, [sp, #16]\n" ++
    "ldp   x19, x20, [sp], #32\n" ++
    "ret\n" ++

    // 11. nf_bn254_fp2_wide_sub_reduce(x0=out: *Fp2, x1=a: *const Wide, x2=b: *const Wide)
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp2_wide_sub_reduce\n" ++
    sym_prefix ++ "nf_bn254_fp2_wide_sub_reduce:\n" ++
    "stp   x19, x20, [sp, #-32]!\n" ++
    "str   x21, [sp, #16]\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x21, x2\n" ++
    load_tables("x5") ++
    "ldp   x0,  x1,  [x5, #32]\n" ++
    "ldp   x2,  x3,  [x5, #48]\n" ++
    "ldr   x4,  [x5, #512]\n" ++
    wide_sub_lane("x20", "x21", 0) ++
    redc_cs ++
    "stp   x8,  x9,  [x19]\n" ++
    "stp   x10, x11, [x19, #16]\n" ++
    wide_sub_lane("x20", "x21", 64) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #32]\n" ++
    "stp   x10, x11, [x19, #48]\n" ++
    "ldr   x21, [sp, #16]\n" ++
    "ldp   x19, x20, [sp], #32\n" ++
    "ret\n" ++

    // 12. nf_bn254_fp2_wide_sub2_reduce(x0=out: *Fp2, x1=c, x2=a, x3=b)
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp2_wide_sub2_reduce\n" ++
    sym_prefix ++ "nf_bn254_fp2_wide_sub2_reduce:\n" ++
    "stp   x19, x20, [sp, #-32]!\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x21, x2\n" ++
    "mov   x22, x3\n" ++
    load_tables("x5") ++
    "ldp   x0,  x1,  [x5, #32]\n" ++
    "ldp   x2,  x3,  [x5, #48]\n" ++
    "ldr   x4,  [x5, #512]\n" ++
    wide_sub_lane("x20", "x21", 0) ++
    wide_sub_acc("x22", 0) ++
    redc_cs ++
    "stp   x8,  x9,  [x19]\n" ++
    "stp   x10, x11, [x19, #16]\n" ++
    wide_sub_lane("x20", "x21", 64) ++
    wide_sub_acc("x22", 64) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #32]\n" ++
    "stp   x10, x11, [x19, #48]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp], #32\n" ++
    "ret\n" ++

    // 13. nf_bn254_fp2_wide_add_xi_reduce(x0=out: *Fp2, x1=a, x2=b)
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp2_wide_add_xi_reduce\n" ++
    sym_prefix ++ "nf_bn254_fp2_wide_add_xi_reduce:\n" ++
    "stp   x19, x20, [sp, #-32]!\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x21, x2\n" ++
    load_tables("x22") ++
    "ldp   x0,  x1,  [x22, #32]\n" ++
    "ldp   x2,  x3,  [x22, #48]\n" ++
    "ldr   x4,  [x22, #512]\n" ++
    add_xi_c0_body ++
    redc_cs ++
    "stp   x8,  x9,  [x19]\n" ++
    "stp   x10, x11, [x19, #16]\n" ++
    add_xi_c1_body ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #32]\n" ++
    "stp   x10, x11, [x19, #48]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp], #32\n" ++
    "ret\n" ++

    // 14. nf_bn254_fp2_wide_sub_xi_reduce(x0=out: *Fp2, x1=m, x2=a, x3=b)
    // Computes REDC(m - a - (9 + u) * b) for Fp12.square!
    // c0 = m.c0 + b.c1 + 10*p*2^256 - a.c0 - 9*b.c0 in (0, 12*p*2^256)
    // c1 = m.c1 + 11*p*2^256 - a.c1 - 9*b.c1 - b.c0 in (0, 12*p*2^256)
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp2_wide_sub_xi_reduce\n" ++
    sym_prefix ++ "nf_bn254_fp2_wide_sub_xi_reduce:\n" ++
    "stp   x19, x20, [sp, #-48]!\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "str   x23, [sp, #32]\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++ // m
    "mov   x21, x2\n" ++ // a
    "mov   x22, x3\n" ++ // b
    load_tables("x23") ++
    "ldp   x0,  x1,  [x23, #32]\n" ++
    "ldp   x2,  x3,  [x23, #48]\n" ++
    "ldr   x4,  [x23, #512]\n" ++
    // c0_lo: compute 9*b.c0_lo in (x16, x8..x11), then sub from m.c0_lo + b.c1_lo - a.c0_lo!
    // Easier: compute neg = a.c0_lo + 9*b.c0_lo (carry in x16 in [0..9]),
    //         then pos = m.c0_lo + b.c1_lo (carry in x17 in [0..1]),
    //         lo = pos - neg, signed carry = x17 - x16 - borrow in [-10..1]!
    mul9_lo_from("x22", "", ", #16") ++
    "ldp   x5,  x6,  [x21]\n" ++
    "ldp   x7,  x17, [x21, #16]\n" ++
    "adds  x8,  x8,  x5\n" ++
    "adcs  x9,  x9,  x6\n" ++
    "adcs  x10, x10, x7\n" ++
    "adcs  x11, x11, x17\n" ++
    "adc   x16, x16, xzr\n" ++ // x16 = carry of (a.c0_lo + 9*b.c0_lo) in [0..9]
    "ldp   x5,  x6,  [x20]\n" ++
    "ldp   x7,  x17, [x22, #64]\n" ++
    "adds  x5,  x5,  x7\n" ++
    "adcs  x6,  x6,  x17\n" ++
    "ldp   x12, x13, [x20, #16]\n" ++
    "ldp   x14, x15, [x22, #80]\n" ++
    "adcs  x12, x12, x14\n" ++
    "adcs  x13, x13, x15\n" ++
    "adc   x17, xzr, xzr\n" ++ // x17 = carry of (m.c0_lo + b.c1_lo) in [0..1]
    "subs  x8,  x5,  x8\n" ++
    "sbcs  x9,  x6,  x9\n" ++
    "sbcs  x10, x12, x10\n" ++
    "sbcs  x11, x13, x11\n" ++
    "sbc   x16, x17, x16\n" ++ // signed carry in [-10..1]
    // c0_hi: neg_hi = a.c0_hi + 9*b.c0_hi in (x17, x12..x15), then add
    // pos_hi = m.c0_hi + b.c1_hi + 10*p + signed(x16).
    // 5*p = p_mults[5] ([x23, #160]) is < 2^256 (0.945*2^256), so adding
    // 5*p twice yields exact 10*p with zero truncation.
    mul9_hi_from("x22", ", #32", ", #48", ", #56") ++
    "ldp   x5,  x6,  [x21, #32]\n" ++
    "adds  x12, x12, x5\n" ++
    "adcs  x13, x13, x6\n" ++
    "ldp   x5,  x6,  [x21, #48]\n" ++
    "adcs  x14, x14, x5\n" ++
    "adcs  x15, x15, x6\n" ++
    "adc   x17, x17, xzr\n" ++ // (x17, x12..x15) = a.c0_hi + 9*b.c0_hi
    // Subtract signed x16 from neg_hi (equivalent to adding x16 to pos_hi!):
    "asr   x5,  x16, #63\n" ++
    "subs  x12, x12, x16\n" ++
    "sbcs  x13, x13, x5\n" ++
    "sbcs  x14, x14, x5\n" ++
    "sbcs  x15, x15, x5\n" ++
    "sbc   x17, x17, x5\n" ++
    // Negate neg_hi in place (5 instructions), then add 5*p twice + m.c0_hi + b.c1_hi.
    "negs  x12, x12\n" ++
    "ngcs  x13, x13\n" ++
    "ngcs  x14, x14\n" ++
    "ngcs  x15, x15\n" ++
    "ngc   x17, x17\n" ++
    // Add 5*p ([x23, #160]) twice, + m.c0_hi + b.c1_hi!
    "ldp   x5,  x6,  [x23, #160]\n" ++
    "adds  x12, x12, x5\n" ++
    "adcs  x13, x13, x6\n" ++
    "ldp   x5,  x6,  [x23, #176]\n" ++
    "adcs  x14, x14, x5\n" ++
    "adcs  x15, x15, x6\n" ++
    "adc   x17, x17, xzr\n" ++
    "ldp   x5,  x6,  [x23, #160]\n" ++
    "adds  x12, x12, x5\n" ++
    "adcs  x13, x13, x6\n" ++
    "ldp   x5,  x6,  [x23, #176]\n" ++
    "adcs  x14, x14, x5\n" ++
    "adcs  x15, x15, x6\n" ++
    "adc   x17, x17, xzr\n" ++
    "ldp   x5,  x6,  [x20, #32]\n" ++
    "adds  x12, x12, x5\n" ++
    "adcs  x13, x13, x6\n" ++
    "ldp   x5,  x6,  [x20, #48]\n" ++
    "adcs  x14, x14, x5\n" ++
    "adcs  x15, x15, x6\n" ++
    "adc   x17, x17, xzr\n" ++
    "ldp   x5,  x6,  [x22, #96]\n" ++
    "adds  x12, x12, x5\n" ++
    "adcs  x13, x13, x6\n" ++
    "ldp   x5,  x6,  [x22, #112]\n" ++
    "adcs  x14, x14, x5\n" ++
    "adcs  x15, x15, x6\n" ++
    "adc   x16, x17, xzr\n" ++ // (x16, x12..x15) in (0, 12*p)
    reduce_hi_qlut("x23") ++
    redc_cs ++
    "stp   x8,  x9,  [x19]\n" ++
    "stp   x10, x11, [x19, #16]\n" ++

    // c1 = m.c1 + 11*p*2^256 - a.c1 - 9*b.c1 - b.c0
    mul9_lo_from("x22", ", #64", ", #80") ++
    "ldp   x5,  x6,  [x21, #64]\n" ++
    "ldp   x7,  x17, [x21, #80]\n" ++
    "adds  x8,  x8,  x5\n" ++
    "adcs  x9,  x9,  x6\n" ++
    "adcs  x10, x10, x7\n" ++
    "adcs  x11, x11, x17\n" ++
    "adc   x16, x16, xzr\n" ++
    "ldp   x5,  x6,  [x22]\n" ++
    "ldp   x7,  x17, [x22, #16]\n" ++
    "adds  x8,  x8,  x5\n" ++
    "adcs  x9,  x9,  x6\n" ++
    "adcs  x10, x10, x7\n" ++
    "adcs  x11, x11, x17\n" ++
    "adc   x16, x16, xzr\n" ++ // carry of (a.c1 + 9*b.c1 + b.c0)_lo in [0..10]
    "ldp   x5,  x6,  [x20, #64]\n" ++
    "ldp   x7,  x17, [x20, #80]\n" ++
    "subs  x8,  x5,  x8\n" ++
    "sbcs  x9,  x6,  x9\n" ++
    "sbcs  x10, x7,  x10\n" ++
    "sbcs  x11, x17, x11\n" ++
    "sbc   x16, xzr, x16\n" ++ // signed carry in [-11..0]
    mul9_hi_from("x22", ", #96", ", #112", ", #120") ++
    "ldp   x5,  x6,  [x21, #96]\n" ++
    "adds  x12, x12, x5\n" ++
    "adcs  x13, x13, x6\n" ++
    "ldp   x5,  x6,  [x21, #112]\n" ++
    "adcs  x14, x14, x5\n" ++
    "adcs  x15, x15, x6\n" ++
    "adc   x17, x17, xzr\n" ++
    "ldp   x5,  x6,  [x22, #32]\n" ++
    "adds  x12, x12, x5\n" ++
    "adcs  x13, x13, x6\n" ++
    "ldp   x5,  x6,  [x22, #48]\n" ++
    "adcs  x14, x14, x5\n" ++
    "adcs  x15, x15, x6\n" ++
    "adc   x17, x17, xzr\n" ++
    "asr   x5,  x16, #63\n" ++
    "subs  x12, x12, x16\n" ++
    "sbcs  x13, x13, x5\n" ++
    "sbcs  x14, x14, x5\n" ++
    "sbcs  x15, x15, x5\n" ++
    "sbc   x17, x17, x5\n" ++
    "negs  x12, x12\n" ++
    "ngcs  x13, x13\n" ++
    "ngcs  x14, x14\n" ++
    "ngcs  x15, x15\n" ++
    "ngc   x17, x17\n" ++
    // Add 11*p = 5*p + 5*p + p (exact, zero truncation) + m.c1_hi
    "ldp   x5,  x6,  [x23, #160]\n" ++
    "adds  x12, x12, x5\n" ++
    "adcs  x13, x13, x6\n" ++
    "ldp   x5,  x6,  [x23, #176]\n" ++
    "adcs  x14, x14, x5\n" ++
    "adcs  x15, x15, x6\n" ++
    "adc   x17, x17, xzr\n" ++
    "ldp   x5,  x6,  [x23, #160]\n" ++
    "adds  x12, x12, x5\n" ++
    "adcs  x13, x13, x6\n" ++
    "ldp   x5,  x6,  [x23, #176]\n" ++
    "adcs  x14, x14, x5\n" ++
    "adcs  x15, x15, x6\n" ++
    "adc   x17, x17, xzr\n" ++
    "adds  x12, x12, x0\n" ++
    "adcs  x13, x13, x1\n" ++
    "adcs  x14, x14, x2\n" ++
    "adcs  x15, x15, x3\n" ++
    "adc   x17, x17, xzr\n" ++
    "ldp   x5,  x6,  [x20, #96]\n" ++
    "adds  x12, x12, x5\n" ++
    "adcs  x13, x13, x6\n" ++
    "ldp   x5,  x6,  [x20, #112]\n" ++
    "adcs  x14, x14, x5\n" ++
    "adcs  x15, x15, x6\n" ++
    "adc   x16, x17, xzr\n" ++ // (x16, x12..x15) in (0, 12*p)
    reduce_hi_qlut("x23") ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #32]\n" ++
    "stp   x10, x11, [x19, #48]\n" ++
    "ldr   x23, [sp, #32]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp], #48\n" ++
    "ret\n";

const impl = struct {
    export const nf_bn254_tables: Tables align(16) = build_tables();

    comptime {
        asm (asm_part_basic ++ asm_part_wide ++ asm_part_reduce);
    }

    extern fn nf_bn254_fp2_reduce(out: *Fp2, w: *const Fp2.Wide) void;
    extern fn nf_bn254_fp2_sqr(out: *Fp2, a: *const Fp2) void;
    extern fn nf_bn254_fp2_mul(out: *Fp2, a: *const Fp2, b: *const Fp2) void;
    extern fn nf_bn254_fp2_mul_fp(out: *Fp2, a: *const Fp2, s: *const Fp) void;
    extern fn nf_bn254_fp2_sqr_wide(out: *Fp2.Wide, a: *const Fp2) void;
    extern fn nf_bn254_fp2_mul_raw(out: *Fp2.Wide, a: *const Fp2, b: *const Fp2) void;
    extern fn nf_bn254_fp2_karat_cross(
        out: *Fp2.Wide,
        a1: *const Fp2,
        a2: *const Fp2,
        b1: *const Fp2,
        b2: *const Fp2,
        t1: *const Fp2.Wide,
        t2: *const Fp2.Wide,
    ) void;
    extern fn nf_bn254_fp2_wide_add(out: *Fp2.Wide, a: *const Fp2.Wide, b: *const Fp2.Wide) void;
    extern fn nf_bn254_fp2_wide_add_xi(out: *Fp2.Wide, a: *const Fp2.Wide, b: *const Fp2.Wide) void;
    extern fn nf_bn254_fp2_wide_add_reduce(out: *Fp2, a: *const Fp2.Wide, b: *const Fp2.Wide) void;
    extern fn nf_bn254_fp2_wide_sub_reduce(out: *Fp2, a: *const Fp2.Wide, b: *const Fp2.Wide) void;
    extern fn nf_bn254_fp2_wide_sub2_reduce(
        out: *Fp2,
        c: *const Fp2.Wide,
        a: *const Fp2.Wide,
        b: *const Fp2.Wide,
    ) void;
    extern fn nf_bn254_fp2_wide_add_xi_reduce(
        out: *Fp2,
        a: *const Fp2.Wide,
        b: *const Fp2.Wide,
    ) void;
    extern fn nf_bn254_fp2_wide_sub_xi_reduce(
        out: *Fp2,
        m: *const Fp2.Wide,
        a: *const Fp2.Wide,
        b: *const Fp2.Wide,
    ) void;
};

comptime {
    if (supported) {
        _ = &impl.nf_bn254_tables;
    }
}

pub const Fp6Wide = struct {
    c0: Fp2.Wide,
    c1: Fp2.Wide,
    c2: Fp2.Wide,
};

pub fn fp2_mul(a: Fp2, b: Fp2) Fp2 {
    assert(supported);
    assert(a.c0.raw_u256() < bn_p and a.c1.raw_u256() < bn_p);
    var out: Fp2 = undefined;
    impl.nf_bn254_fp2_mul(&out, &a, &b);
    return out;
}

pub fn fp2_sqr(a: Fp2) Fp2 {
    assert(supported);
    assert(a.c0.raw_u256() < bn_p and a.c1.raw_u256() < bn_p);
    var out: Fp2 = undefined;
    impl.nf_bn254_fp2_sqr(&out, &a);
    return out;
}

pub fn fp2_mul_fp(a: Fp2, s: Fp) Fp2 {
    assert(supported);
    assert(s.raw_u256() < bn_p);
    var out: Fp2 = undefined;
    impl.nf_bn254_fp2_mul_fp(&out, &a, &s);
    return out;
}

pub fn fp2_reduce(w: *const Fp2.Wide) Fp2 {
    assert(supported);
    assert(w.c0 < Fp.modulus_wide and w.c1 < Fp.modulus_wide);
    var out: Fp2 = undefined;
    impl.nf_bn254_fp2_reduce(&out, w);
    return out;
}

pub fn fp2_mul_sub(a: Fp2, b: Fp2, c: Fp2, d: Fp2) Fp2 {
    assert(supported);
    assert(a.c0.raw_u256() < bn_p and c.c0.raw_u256() < bn_p);
    var ab: Fp2.Wide = undefined;
    var cd: Fp2.Wide = undefined;
    var out: Fp2 = undefined;
    impl.nf_bn254_fp2_mul_raw(&ab, &a, &b);
    impl.nf_bn254_fp2_mul_raw(&cd, &c, &d);
    impl.nf_bn254_fp2_wide_sub_reduce(&out, &ab, &cd);
    return out;
}

pub fn fp2_sqr_sub_3sqr(a: Fp2, b: Fp2) Fp2 {
    assert(supported);
    assert(a.c0.raw_u256() < bn_p and b.c0.raw_u256() < bn_p);
    var a2: Fp2.Wide = undefined;
    var b2: Fp2.Wide = undefined;
    var b2_x2: Fp2.Wide = undefined;
    var b2_x3: Fp2.Wide = undefined;
    var out: Fp2 = undefined;
    impl.nf_bn254_fp2_sqr_wide(&a2, &a);
    impl.nf_bn254_fp2_sqr_wide(&b2, &b);
    impl.nf_bn254_fp2_wide_add(&b2_x2, &b2, &b2);
    impl.nf_bn254_fp2_wide_add(&b2_x3, &b2_x2, &b2);
    impl.nf_bn254_fp2_wide_sub_reduce(&out, &a2, &b2_x3);
    return out;
}

pub fn fp6_mul_wide(out: *Fp6Wide, a: *const Fp6, b: *const Fp6) void {
    assert(supported);
    assert(a.c0.c0.raw_u256() < bn_p and b.c0.c0.raw_u256() < bn_p);
    var t0: Fp2.Wide = undefined;
    var t1: Fp2.Wide = undefined;
    var t2: Fp2.Wide = undefined;
    var cross: Fp2.Wide = undefined;

    impl.nf_bn254_fp2_mul_raw(&t0, &a.c0, &b.c0);
    impl.nf_bn254_fp2_mul_raw(&t1, &a.c1, &b.c1);
    impl.nf_bn254_fp2_mul_raw(&t2, &a.c2, &b.c2);

    impl.nf_bn254_fp2_karat_cross(&cross, &a.c1, &a.c2, &b.c1, &b.c2, &t1, &t2);
    impl.nf_bn254_fp2_wide_add_xi(&out.c0, &t0, &cross);

    impl.nf_bn254_fp2_karat_cross(&cross, &a.c0, &a.c1, &b.c0, &b.c1, &t0, &t1);
    impl.nf_bn254_fp2_wide_add_xi(&out.c1, &cross, &t2);

    impl.nf_bn254_fp2_karat_cross(&cross, &a.c0, &a.c2, &b.c0, &b.c2, &t0, &t2);
    impl.nf_bn254_fp2_wide_add(&out.c2, &cross, &t1);
}

pub fn fp6_mul_by_01_wide(
    out: *Fp6Wide,
    a: *const Fp6,
    b0: *const Fp2,
    b1: *const Fp2,
) void {
    assert(supported);
    assert(a.c0.c0.raw_u256() < bn_p and b0.c0.raw_u256() < bn_p);
    var t0: Fp2.Wide = undefined;
    var t1: Fp2.Wide = undefined;
    var tmp: Fp2.Wide = undefined;

    impl.nf_bn254_fp2_mul_raw(&t0, &a.c0, b0);
    impl.nf_bn254_fp2_mul_raw(&t1, &a.c1, b1);

    impl.nf_bn254_fp2_mul_raw(&tmp, &a.c2, b1);
    impl.nf_bn254_fp2_wide_add_xi(&out.c0, &t0, &tmp);

    impl.nf_bn254_fp2_karat_cross(&out.c1, &a.c0, &a.c1, b0, b1, &t0, &t1);

    impl.nf_bn254_fp2_mul_raw(&tmp, &a.c2, b0);
    impl.nf_bn254_fp2_wide_add(&out.c2, &t1, &tmp);
}

pub fn fp6_mul(a: Fp6, b: Fp6) Fp6 {
    assert(supported);
    assert(a.c0.c0.raw_u256() < bn_p and b.c0.c0.raw_u256() < bn_p);
    var wide: Fp6Wide = undefined;
    fp6_mul_wide(&wide, &a, &b);
    var out: Fp6 = undefined;
    impl.nf_bn254_fp2_reduce(&out.c0, &wide.c0);
    impl.nf_bn254_fp2_reduce(&out.c1, &wide.c1);
    impl.nf_bn254_fp2_reduce(&out.c2, &wide.c2);
    return out;
}

pub fn fp6_mul_by_01(a: Fp6, b0: Fp2, b1: Fp2) Fp6 {
    assert(supported);
    assert(a.c0.c0.raw_u256() < bn_p and b0.c0.raw_u256() < bn_p);
    var wide: Fp6Wide = undefined;
    fp6_mul_by_01_wide(&wide, &a, &b0, &b1);
    var out: Fp6 = undefined;
    impl.nf_bn254_fp2_reduce(&out.c0, &wide.c0);
    impl.nf_bn254_fp2_reduce(&out.c1, &wide.c1);
    impl.nf_bn254_fp2_reduce(&out.c2, &wide.c2);
    return out;
}

pub fn fp12_mul(a: Fp12, b: Fp12) Fp12 {
    assert(supported);
    assert(a.c0.c0.c0.raw_u256() < bn_p and b.c0.c0.c0.raw_u256() < bn_p);
    var t0: Fp6Wide = undefined;
    var t1: Fp6Wide = undefined;
    var cross: Fp6Wide = undefined;
    fp6_mul_wide(&t0, &a.c0, &b.c0);
    fp6_mul_wide(&t1, &a.c1, &b.c1);
    const a_sum = a.c0.add(a.c1);
    const b_sum = b.c0.add(b.c1);
    fp6_mul_wide(&cross, &a_sum, &b_sum);

    var out: Fp12 = undefined;
    impl.nf_bn254_fp2_wide_add_xi_reduce(&out.c0.c0, &t0.c0, &t1.c2);
    impl.nf_bn254_fp2_wide_add_reduce(&out.c0.c1, &t0.c1, &t1.c0);
    impl.nf_bn254_fp2_wide_add_reduce(&out.c0.c2, &t0.c2, &t1.c1);
    impl.nf_bn254_fp2_wide_sub2_reduce(&out.c1.c0, &cross.c0, &t0.c0, &t1.c0);
    impl.nf_bn254_fp2_wide_sub2_reduce(&out.c1.c1, &cross.c1, &t0.c1, &t1.c1);
    impl.nf_bn254_fp2_wide_sub2_reduce(&out.c1.c2, &cross.c2, &t0.c2, &t1.c2);
    return out;
}

pub fn fp12_square(a: Fp12) Fp12 {
    assert(supported);
    assert(a.c0.c0.c0.raw_u256() < bn_p and a.c1.c0.c0.raw_u256() < bn_p);
    var prod: Fp6Wide = undefined;
    var mixed: Fp6Wide = undefined;
    fp6_mul_wide(&prod, &a.c0, &a.c1);
    const a_sum = a.c0.add(a.c1);
    const a_mix = a.c0.add(a.c1.mul_by_nonresidue());
    fp6_mul_wide(&mixed, &a_sum, &a_mix);

    var out: Fp12 = undefined;
    impl.nf_bn254_fp2_wide_sub_xi_reduce(&out.c0.c0, &mixed.c0, &prod.c0, &prod.c2);
    impl.nf_bn254_fp2_wide_sub2_reduce(&out.c0.c1, &mixed.c1, &prod.c1, &prod.c0);
    impl.nf_bn254_fp2_wide_sub2_reduce(&out.c0.c2, &mixed.c2, &prod.c2, &prod.c1);
    impl.nf_bn254_fp2_reduce(&out.c1.c0, &prod.c0);
    impl.nf_bn254_fp2_reduce(&out.c1.c1, &prod.c1);
    impl.nf_bn254_fp2_reduce(&out.c1.c2, &prod.c2);
    out.c1 = out.c1.double();
    return out;
}

pub fn fp12_mul_by_01234(a: Fp12, b: Fp12) Fp12 {
    assert(supported);
    assert(b.c1.c2.is_zero());
    var t0: Fp6Wide = undefined;
    var t1: Fp6Wide = undefined;
    var cross: Fp6Wide = undefined;
    fp6_mul_wide(&t0, &a.c0, &b.c0);
    fp6_mul_by_01_wide(&t1, &a.c1, &b.c1.c0, &b.c1.c1);
    const a_sum = a.c0.add(a.c1);
    const b_sum: Fp6 = .{
        .c0 = b.c0.c0.add(b.c1.c0),
        .c1 = b.c0.c1.add(b.c1.c1),
        .c2 = b.c0.c2,
    };
    fp6_mul_wide(&cross, &a_sum, &b_sum);

    var out: Fp12 = undefined;
    impl.nf_bn254_fp2_wide_add_xi_reduce(&out.c0.c0, &t0.c0, &t1.c2);
    impl.nf_bn254_fp2_wide_add_reduce(&out.c0.c1, &t0.c1, &t1.c0);
    impl.nf_bn254_fp2_wide_add_reduce(&out.c0.c2, &t0.c2, &t1.c1);
    impl.nf_bn254_fp2_wide_sub2_reduce(&out.c1.c0, &cross.c0, &t0.c0, &t1.c0);
    impl.nf_bn254_fp2_wide_sub2_reduce(&out.c1.c1, &cross.c1, &t0.c1, &t1.c1);
    impl.nf_bn254_fp2_wide_sub2_reduce(&out.c1.c2, &cross.c2, &t0.c2, &t1.c2);
    return out;
}

pub fn fp12_mul_by_034(a: Fp12, d0: Fp2, d3: Fp2, d4: Fp2) Fp12 {
    assert(supported);
    assert(d0.c0.raw_u256() < bn_p and d3.c0.raw_u256() < bn_p);
    var t0: Fp6Wide = undefined;
    var t1: Fp6Wide = undefined;
    var cross: Fp6Wide = undefined;
    impl.nf_bn254_fp2_mul_raw(&t0.c0, &a.c0.c0, &d0);
    impl.nf_bn254_fp2_mul_raw(&t0.c1, &a.c0.c1, &d0);
    impl.nf_bn254_fp2_mul_raw(&t0.c2, &a.c0.c2, &d0);
    fp6_mul_by_01_wide(&t1, &a.c1, &d3, &d4);
    const a_sum = a.c0.add(a.c1);
    const d03 = d0.add(d3);
    fp6_mul_by_01_wide(&cross, &a_sum, &d03, &d4);

    var out: Fp12 = undefined;
    impl.nf_bn254_fp2_wide_add_xi_reduce(&out.c0.c0, &t0.c0, &t1.c2);
    impl.nf_bn254_fp2_wide_add_reduce(&out.c0.c1, &t0.c1, &t1.c0);
    impl.nf_bn254_fp2_wide_add_reduce(&out.c0.c2, &t0.c2, &t1.c1);
    impl.nf_bn254_fp2_wide_sub2_reduce(&out.c1.c0, &cross.c0, &t0.c0, &t1.c0);
    impl.nf_bn254_fp2_wide_sub2_reduce(&out.c1.c1, &cross.c1, &t0.c1, &t1.c1);
    impl.nf_bn254_fp2_wide_sub2_reduce(&out.c1.c2, &cross.c2, &t0.c2, &t1.c2);
    return out;
}

pub fn fp12_mul_lines(a0: Fp2, a3: Fp2, a4: Fp2, b0: Fp2, b3: Fp2, b4: Fp2) Fp12 {
    assert(supported);
    assert(a0.c0.raw_u256() < bn_p and b0.c0.raw_u256() < bn_p);
    var t0: Fp2.Wide = undefined;
    var t3: Fp2.Wide = undefined;
    var t4: Fp2.Wide = undefined;
    var s: Fp2.Wide = undefined;
    impl.nf_bn254_fp2_mul_raw(&t0, &a0, &b0);
    impl.nf_bn254_fp2_mul_raw(&t3, &a3, &b3);
    impl.nf_bn254_fp2_mul_raw(&t4, &a4, &b4);

    var out: Fp12 = undefined;
    impl.nf_bn254_fp2_wide_add_xi_reduce(&out.c0.c0, &t0, &t4);
    impl.nf_bn254_fp2_reduce(&out.c0.c1, &t3);

    impl.nf_bn254_fp2_karat_cross(&s, &a3, &a4, &b3, &b4, &t3, &t4);
    impl.nf_bn254_fp2_reduce(&out.c0.c2, &s);

    impl.nf_bn254_fp2_karat_cross(&s, &a0, &a3, &b0, &b3, &t0, &t3);
    impl.nf_bn254_fp2_reduce(&out.c1.c0, &s);

    impl.nf_bn254_fp2_karat_cross(&s, &a0, &a4, &b0, &b4, &t0, &t4);
    impl.nf_bn254_fp2_reduce(&out.c1.c1, &s);

    out.c1.c2 = .zero;
    return out;
}

inline fn fp4_square_pair(a: *const Fp2, b: *const Fp2, out0: *Fp2, out1: *Fp2) void {
    var a2: Fp2.Wide = undefined;
    var b2: Fp2.Wide = undefined;
    var ab2: Fp2.Wide = undefined;
    impl.nf_bn254_fp2_sqr_wide(&a2, a);
    impl.nf_bn254_fp2_sqr_wide(&b2, b);
    const ab = a.add(b.*);
    impl.nf_bn254_fp2_sqr_wide(&ab2, &ab);
    impl.nf_bn254_fp2_wide_add_xi_reduce(out0, &a2, &b2);
    impl.nf_bn254_fp2_wide_sub2_reduce(out1, &ab2, &a2, &b2);
}

pub fn fp12_cyclotomic_square(a: Fp12) Fp12 {
    assert(supported);
    assert(a.c0.c0.c0.raw_u256() < bn_p and a.c1.c0.c0.raw_u256() < bn_p);
    var t01_0: Fp2 = undefined;
    var t01_1: Fp2 = undefined;
    var t23_0: Fp2 = undefined;
    var t23_1: Fp2 = undefined;
    var t45_0: Fp2 = undefined;
    var t45_1: Fp2 = undefined;

    fp4_square_pair(&a.c0.c0, &a.c1.c1, &t01_0, &t01_1);
    fp4_square_pair(&a.c1.c0, &a.c0.c2, &t23_0, &t23_1);
    fp4_square_pair(&a.c0.c1, &a.c1.c2, &t45_0, &t45_1);

    const xi_t45_1 = t45_1.mul_by_nonresidue();
    return .{
        .c0 = .{
            .c0 = t01_0.sub(a.c0.c0).double().add(t01_0),
            .c1 = t23_0.sub(a.c0.c1).double().add(t23_0),
            .c2 = t45_0.sub(a.c0.c2).double().add(t45_0),
        },
        .c1 = .{
            .c0 = xi_t45_1.add(a.c1.c0).double().add(xi_t45_1),
            .c1 = t01_1.add(a.c1.c1).double().add(t01_1),
            .c2 = t23_1.add(a.c1.c2).double().add(t23_1),
        },
    };
}

const testing = std.testing;
const Prng = @import("../../../testing/prng.zig").Prng;
const random_fp2 = @import("fp2.zig").random_fp2;
const random_fp6 = @import("fp6.zig").random_fp6;
const random_fp12 = @import("fp12.zig").random_fp12;

test "bn254 arm64_asm: fp2, fp6, fp12 kernels match algebraic laws" {
    if (!supported) return;
    var prng = Prng.init(0x254_a64);
    for (0..64) |_| {
        const a2 = random_fp2(&prng);
        const b2 = random_fp2(&prng);
        const c2 = random_fp2(&prng);
        const d2 = random_fp2(&prng);
        const s = Fp.from_int(prng.int(u256));
        try testing.expect(fp2_mul(a2, b2).eql(Fp2.mul_wide(a2, b2).reduce()));
        try testing.expect(fp2_sqr(a2).eql(fp2_mul(a2, a2)));
        try testing.expect(fp2_mul_fp(a2, s).eql(.{ .c0 = a2.c0.mul(s), .c1 = a2.c1.mul(s) }));
        try testing.expect(fp2_mul_sub(a2, b2, c2, d2).eql(fp2_mul(a2, b2).sub(fp2_mul(c2, d2))));
        const sq_ref = fp2_sqr(a2).sub(fp2_sqr(b2).double().add(fp2_sqr(b2)));
        try testing.expect(fp2_sqr_sub_3sqr(a2, b2).eql(sq_ref));

        const a6 = random_fp6(&prng);
        const b6 = random_fp6(&prng);
        try testing.expect(fp6_mul(a6, b6).eql(fp6_mul(b6, a6)));
        const sp6: Fp6 = .{ .c0 = b6.c0, .c1 = b6.c1, .c2 = .zero };
        try testing.expect(fp6_mul_by_01(a6, b6.c0, b6.c1).eql(fp6_mul(a6, sp6)));

        const a12 = random_fp12(&prng);
        const b12 = random_fp12(&prng);
        try testing.expect(fp12_mul(a12, b12).eql(fp12_mul(b12, a12)));
        try testing.expect(fp12_square(a12).eql(fp12_mul(a12, a12)));
        const sp12: Fp12 = .{
            .c0 = .{ .c0 = a2, .c1 = .zero, .c2 = .zero },
            .c1 = .{ .c0 = b2, .c1 = c2, .c2 = .zero },
        };
        try testing.expect(fp12_mul_by_034(a12, a2, b2, c2).eql(fp12_mul(a12, sp12)));
        const l1: Fp12 = .{
            .c0 = .{ .c0 = a2, .c1 = .zero, .c2 = .zero },
            .c1 = .{ .c0 = b2, .c1 = c2, .c2 = .zero },
        };
        const l2: Fp12 = .{
            .c0 = .{ .c0 = d2, .c1 = .zero, .c2 = .zero },
            .c1 = .{ .c0 = a6.c0, .c1 = a6.c1, .c2 = .zero },
        };
        const lines = fp12_mul_lines(a2, b2, c2, d2, a6.c0, a6.c1);
        try testing.expect(lines.eql(fp12_mul(l1, l2)));
        try testing.expect(fp12_mul_by_01234(a12, lines).eql(fp12_mul(a12, lines)));

        const t = a12.conjugate().mul(a12.inverse());
        const cyc = t.frobenius(2).mul(t);
        try testing.expect(fp12_cyclotomic_square(cyc).eql(fp12_square(cyc)));
    }
}
