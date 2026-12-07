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
    assert(@as(u512, bn_p) * 5 < (@as(u512, 1) << 256));
}

const Tables = extern struct {
    p_mults: [16][4]u64,
    inv: u64,
    pad: u64,
    p2: [8]u64,
    p2_x4: [8]u64,
    q_lut: [64]u8,
    twist_b_x3: [8]u64,
};

comptime {
    assert(@offsetOf(Tables, "p_mults") == 0);
    assert(@offsetOf(Tables, "inv") == 512);
    assert(@offsetOf(Tables, "p2") == 528);
    assert(@offsetOf(Tables, "p2_x4") == 592);
    assert(@offsetOf(Tables, "q_lut") == 656);
    assert(@offsetOf(Tables, "twist_b_x3") == 720);
    assert(@sizeOf(Fp) == 32);
    assert(@sizeOf(Fp2) == 64);
    assert(@offsetOf(Fp2, "c1") == 32);
    assert(@sizeOf(Fp2.Wide) == 128);
    assert(@offsetOf(Fp2.Wide, "c1") == 64);
}

fn build_tables() Tables {
    @setEvalBranchQuota(20_000);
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
    const twist_b = Fp2.from_ints(
        0x2b149d40ceb8aaae81be18991be06ac3b5b4c5e559dbefa33267e6dc24a138e5,
        0x009713b03af0fed4cd2cafadeed8fdf4a74fa084e52d1852e4a2bd0685c315d2,
    );
    const twist_b_x3 = twist_b.double().add(twist_b);
    tables.twist_b_x3[0..4].* = twist_b_x3.c0.limbs_value;
    tables.twist_b_x3[4..8].* = twist_b_x3.c1.limbs_value;
    return tables;
}

const sym_prefix = if (builtin.object_format == .macho) "_" else "";
const text_section = if (builtin.object_format == .macho)
    ".section __TEXT,__text,regular,pure_instructions\n"
else
    ".text\n";
const hidden_dir = if (builtin.object_format == .macho) ".private_extern " else ".hidden ";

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
    \\cmp   x8,  #1
    \\umulh x8,  x5,  x0
    \\mul   x17, x5,  x1
    \\mul   x16, x5,  x2
    \\adcs  x9,  x9,  x17
    \\mul   x17, x5,  x3
    \\adcs  x10, x10, x16
    \\adcs  x11, x11, x17
    \\adc   x6,  xzr, xzr
    \\umulh x17, x5,  x1
    \\adds  x9,  x9,  x8
    \\umulh x16, x5,  x2
    \\adcs  x10, x10, x17
    \\umulh x17, x5,  x3
    \\adcs  x11, x11, x16
    \\adc   x17, x17, x6
    \\adds  x12, x12, x17
    \\adc   x6,  xzr, xzr
    \\mul   x5,  x9,  x4
    \\cmp   x9,  #1
    \\umulh x9,  x5,  x0
    \\mul   x17, x5,  x1
    \\mul   x16, x5,  x2
    \\adcs  x10, x10, x17
    \\mul   x17, x5,  x3
    \\adcs  x11, x11, x16
    \\adcs  x12, x12, x17
    \\adc   x7,  xzr, xzr
    \\umulh x17, x5,  x1
    \\adds  x10, x10, x9
    \\umulh x16, x5,  x2
    \\adcs  x11, x11, x17
    \\umulh x17, x5,  x3
    \\adcs  x12, x12, x16
    \\adc   x17, x17, x7
    \\add   x17, x17, x6
    \\adds  x13, x13, x17
    \\adc   x6,  xzr, xzr
    \\mul   x5,  x10, x4
    \\cmp   x10, #1
    \\umulh x10, x5,  x0
    \\mul   x17, x5,  x1
    \\mul   x16, x5,  x2
    \\adcs  x11, x11, x17
    \\mul   x17, x5,  x3
    \\adcs  x12, x12, x16
    \\adcs  x13, x13, x17
    \\adc   x7,  xzr, xzr
    \\umulh x17, x5,  x1
    \\adds  x11, x11, x10
    \\umulh x16, x5,  x2
    \\adcs  x12, x12, x17
    \\umulh x17, x5,  x3
    \\adcs  x13, x13, x16
    \\adc   x17, x17, x7
    \\add   x17, x17, x6
    \\adds  x14, x14, x17
    \\adc   x6,  xzr, xzr
    \\mul   x5,  x11, x4
    \\cmp   x11, #1
    \\umulh x11, x5,  x0
    \\mul   x17, x5,  x1
    \\mul   x16, x5,  x2
    \\adcs  x12, x12, x17
    \\mul   x17, x5,  x3
    \\adcs  x13, x13, x16
    \\adcs  x14, x14, x17
    \\adc   x7,  xzr, xzr
    \\umulh x17, x5,  x1
    \\adds  x12, x12, x11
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

/// Reduces (x12..x15) < 5*p < 2^256 to [0, p) via q_lut (hi_top = 0).
/// Expects p in x0..x3 and &nf_bn254_tables in `tbl`. Clobbers x5, x6, x7, x16.
fn reduce_hi0_qlut(comptime tbl: []const u8) []const u8 {
    return "lsr   x5,  x15, #60\n" ++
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

/// Emits one Fp modular addition: `[dst+off] = ([a+a_off] + [b+b_off]) mod p`.
/// Expects p in x0..x3. Clobbers x4..x15.
fn fp_add_lane(
    comptime dst: []const u8,
    comptime d_off: []const u8,
    comptime d_off16: []const u8,
    comptime a: []const u8,
    comptime a_off: []const u8,
    comptime a_off16: []const u8,
    comptime b: []const u8,
    comptime b_off: []const u8,
    comptime b_off16: []const u8,
) []const u8 {
    return "ldp   x4,  x5,  [" ++ a ++ a_off ++ "]\n" ++
        "ldp   x8,  x9,  [" ++ b ++ b_off ++ "]\n" ++
        "adds  x4,  x4,  x8\n" ++
        "adcs  x5,  x5,  x9\n" ++
        "ldp   x6,  x7,  [" ++ a ++ a_off16 ++ "]\n" ++
        "ldp   x10, x11, [" ++ b ++ b_off16 ++ "]\n" ++
        "adcs  x6,  x6,  x10\n" ++
        "adc   x7,  x7,  x11\n" ++
        "subs  x12, x4,  x0\n" ++
        "sbcs  x13, x5,  x1\n" ++
        "sbcs  x14, x6,  x2\n" ++
        "sbcs  x15, x7,  x3\n" ++
        "csel  x4,  x12, x4,  hs\n" ++
        "csel  x5,  x13, x5,  hs\n" ++
        "csel  x6,  x14, x6,  hs\n" ++
        "csel  x7,  x15, x7,  hs\n" ++
        "stp   x4,  x5,  [" ++ dst ++ d_off ++ "]\n" ++
        "stp   x6,  x7,  [" ++ dst ++ d_off16 ++ "]\n";
}

/// Emits one Fp Granger-Scott `3*u - 2*v` = `3*u + 2*p - 2*v` mod p (`u` at [x21+u_off],
/// `v` at [x20+v_off], store at [x19+v_off]). Expects p in x0..x3, tables in x22.
fn gs_sub_lane(
    comptime v_off: []const u8,
    comptime v_off16: []const u8,
    comptime u_off: []const u8,
    comptime u_off16: []const u8,
) []const u8 {
    return "ldp   x4,  x5,  [x21" ++ u_off ++ "]\n" ++
        "ldp   x6,  x7,  [x21" ++ u_off16 ++ "]\n" ++
        "adds  x12, x4,  x4\n" ++
        "adcs  x13, x5,  x5\n" ++
        "adcs  x14, x6,  x6\n" ++
        "adc   x15, x7,  x7\n" ++
        "adds  x12, x12, x4\n" ++
        "adcs  x13, x13, x5\n" ++
        "adcs  x14, x14, x6\n" ++
        "adc   x15, x15, x7\n" ++
        "ldp   x8,  x9,  [x20" ++ v_off ++ "]\n" ++
        "ldp   x10, x11, [x20" ++ v_off16 ++ "]\n" ++
        "adds  x8,  x8,  x8\n" ++
        "adcs  x9,  x9,  x9\n" ++
        "adcs  x10, x10, x10\n" ++
        "adc   x11, x11, x11\n" ++
        "ldp   x4,  x5,  [x22, #64]\n" ++
        "ldp   x6,  x7,  [x22, #80]\n" ++
        "subs  x4,  x4,  x8\n" ++
        "sbcs  x5,  x5,  x9\n" ++
        "sbcs  x6,  x6,  x10\n" ++
        "sbc   x7,  x7,  x11\n" ++
        "adds  x12, x12, x4\n" ++
        "adcs  x13, x13, x5\n" ++
        "adcs  x14, x14, x6\n" ++
        "adc   x15, x15, x7\n" ++
        reduce_hi0_qlut("x22") ++
        "stp   x12, x13, [x19" ++ v_off ++ "]\n" ++
        "stp   x14, x15, [x19" ++ v_off16 ++ "]\n";
}

/// Emits one Fp Granger-Scott `3*u + 2*v` mod p (`u` in x4..x7, `v` at [x20+v_off],
/// store at [x19+v_off]). Expects p in x0..x3, tables in x22.
fn gs_add_from_regs(comptime v_off: []const u8, comptime v_off16: []const u8) []const u8 {
    return "adds  x12, x4,  x4\n" ++
        "adcs  x13, x5,  x5\n" ++
        "adcs  x14, x6,  x6\n" ++
        "adc   x15, x7,  x7\n" ++
        "adds  x12, x12, x4\n" ++
        "adcs  x13, x13, x5\n" ++
        "adcs  x14, x14, x6\n" ++
        "adc   x15, x15, x7\n" ++
        "ldp   x8,  x9,  [x20" ++ v_off ++ "]\n" ++
        "ldp   x10, x11, [x20" ++ v_off16 ++ "]\n" ++
        "adds  x8,  x8,  x8\n" ++
        "adcs  x9,  x9,  x9\n" ++
        "adcs  x10, x10, x10\n" ++
        "adc   x11, x11, x11\n" ++
        "adds  x12, x12, x8\n" ++
        "adcs  x13, x13, x9\n" ++
        "adcs  x14, x14, x10\n" ++
        "adc   x15, x15, x11\n" ++
        reduce_hi0_qlut("x22") ++
        "stp   x12, x13, [x19" ++ v_off ++ "]\n" ++
        "stp   x14, x15, [x19" ++ v_off16 ++ "]\n";
}

fn gs_add_lane(
    comptime v_off: []const u8,
    comptime v_off16: []const u8,
    comptime u_off: []const u8,
    comptime u_off16: []const u8,
) []const u8 {
    return "ldp   x4,  x5,  [x21" ++ u_off ++ "]\n" ++
        "ldp   x6,  x7,  [x21" ++ u_off16 ++ "]\n" ++
        gs_add_from_regs(v_off, v_off16);
}

/// Emits inline `sqr_wide` storing `a^2` (128B) into `[dst]` from `[src]` using `tbl`.
fn sqr_wide_inline(
    comptime dst: []const u8,
    comptime src: []const u8,
    comptime tbl: []const u8,
) []const u8 {
    return "ldp   x0,  x1,  [" ++ src ++ "]\n" ++
        "ldp   x2,  x3,  [" ++ src ++ ", #16]\n" ++
        "ldp   x4,  x5,  [" ++ src ++ ", #32]\n" ++
        "ldp   x6,  x7,  [" ++ src ++ ", #48]\n" ++
        "ldp   x8,  x9,  [" ++ tbl ++ ", #32]\n" ++
        "ldp   x10, x11, [" ++ tbl ++ ", #48]\n" ++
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
        "stp   x8,  x9,  [" ++ dst ++ "]\n" ++
        "stp   x10, x11, [" ++ dst ++ ", #16]\n" ++
        "stp   x12, x13, [" ++ dst ++ ", #32]\n" ++
        "stp   x14, x15, [" ++ dst ++ ", #48]\n" ++
        "ldp   x0,  x1,  [" ++ src ++ "]\n" ++
        "ldp   x2,  x3,  [" ++ src ++ ", #16]\n" ++
        "ldp   x4,  x5,  [" ++ src ++ ", #32]\n" ++
        "ldp   x6,  x7,  [" ++ src ++ ", #48]\n" ++
        "extr  x3,  x3,  x2, #63\n" ++
        "extr  x2,  x2,  x1, #63\n" ++
        "extr  x1,  x1,  x0, #63\n" ++
        "lsl   x0,  x0,  #1\n" ++
        mul_4x4 ++
        "stp   x8,  x9,  [" ++ dst ++ ", #64]\n" ++
        "stp   x10, x11, [" ++ dst ++ ", #80]\n" ++
        "stp   x12, x13, [" ++ dst ++ ", #96]\n" ++
        "stp   x14, x15, [" ++ dst ++ ", #112]\n";
}

/// Emits REDC(w) followed by modular doubling mod p. Expects p in x0..x3, inv in x4.
fn reduce_double_lane(
    comptime dst: []const u8,
    comptime d_off: []const u8,
    comptime d_off16: []const u8,
    comptime src: []const u8,
    comptime s0: []const u8,
    comptime s16: []const u8,
    comptime s32: []const u8,
    comptime s48: []const u8,
) []const u8 {
    return "ldp   x8,  x9,  [" ++ src ++ s0 ++ "]\n" ++
        "ldp   x10, x11, [" ++ src ++ s16 ++ "]\n" ++
        "ldp   x12, x13, [" ++ src ++ s32 ++ "]\n" ++
        "ldp   x14, x15, [" ++ src ++ s48 ++ "]\n" ++
        redc_cs ++
        "adds  x8,  x8,  x8\n" ++
        "adcs  x9,  x9,  x9\n" ++
        "adcs  x10, x10, x10\n" ++
        "adc   x11, x11, x11\n" ++
        "subs  x12, x8,  x0\n" ++
        "sbcs  x13, x9,  x1\n" ++
        "sbcs  x14, x10, x2\n" ++
        "sbcs  x15, x11, x3\n" ++
        "csel  x8,  x12, x8,  hs\n" ++
        "csel  x9,  x13, x9,  hs\n" ++
        "csel  x10, x14, x10, hs\n" ++
        "csel  x11, x15, x11, hs\n" ++
        "stp   x8,  x9,  [" ++ dst ++ d_off ++ "]\n" ++
        "stp   x10, x11, [" ++ dst ++ d_off16 ++ "]\n";
}

/// Assembles fused Fp4/Fp6/Fp12 leaf kernels and zero-prologue internal helpers.
const asm_part_fused =
    // Internal helper: nf_bn254_int_fp4_sqr(x0=out0, x1=out1, x2=a, x3=b, x4=tables, x5=scratch256)
    // Zero-prologue; preserves x26..x30.
    ".p2align 4\n" ++
    hidden_dir ++ sym_prefix ++ "nf_bn254_int_fp4_sqr\n" ++
    sym_prefix ++ "nf_bn254_int_fp4_sqr:\n" ++
    "mov   x19, x0\n" ++ // out0
    "mov   x23, x1\n" ++ // out1
    "mov   x24, x2\n" ++ // a
    "mov   x25, x3\n" ++ // b
    "mov   x22, x4\n" ++ // tables
    "mov   x20, x5\n" ++ // a2 (128B)
    "add   x21, x5,  #128\n" ++ // b2 (128B)
    sqr_wide_inline("x20", "x24", "x22") ++
    sqr_wide_inline("x21", "x25", "x22") ++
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
    "ldp   x0,  x1,  [x24]\n" ++
    "ldp   x8,  x9,  [x25]\n" ++
    "adds  x0,  x0,  x8\n" ++
    "adcs  x1,  x1,  x9\n" ++
    "ldp   x2,  x3,  [x24, #16]\n" ++
    "ldp   x10, x11, [x25, #16]\n" ++
    "adcs  x2,  x2,  x10\n" ++
    "adc   x3,  x3,  x11\n" ++
    "ldp   x4,  x5,  [x24, #32]\n" ++
    "ldp   x8,  x9,  [x25, #32]\n" ++
    "adds  x4,  x4,  x8\n" ++
    "adcs  x5,  x5,  x9\n" ++
    "ldp   x6,  x7,  [x24, #48]\n" ++
    "ldp   x10, x11, [x25, #48]\n" ++
    "adcs  x6,  x6,  x10\n" ++
    "adc   x7,  x7,  x11\n" ++
    "ldp   x8,  x9,  [x22, #64]\n" ++
    "ldp   x10, x11, [x22, #80]\n" ++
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
    "ldp   x0,  x1,  [x20]\n" ++
    "ldp   x2,  x3,  [x20, #16]\n" ++
    "ldp   x4,  x5,  [x20, #32]\n" ++
    "ldp   x6,  x7,  [x20, #48]\n" ++
    "subs  x8,  x8,  x0\n" ++
    "sbcs  x9,  x9,  x1\n" ++
    "sbcs  x10, x10, x2\n" ++
    "sbcs  x11, x11, x3\n" ++
    "sbcs  x12, x12, x4\n" ++
    "sbcs  x13, x13, x5\n" ++
    "sbcs  x14, x14, x6\n" ++
    "sbc   x15, x15, x7\n" ++
    "ldp   x0,  x1,  [x21]\n" ++
    "ldp   x2,  x3,  [x21, #16]\n" ++
    "ldp   x4,  x5,  [x21, #32]\n" ++
    "ldp   x6,  x7,  [x21, #48]\n" ++
    "subs  x8,  x8,  x0\n" ++
    "sbcs  x9,  x9,  x1\n" ++
    "sbcs  x10, x10, x2\n" ++
    "sbcs  x11, x11, x3\n" ++
    "sbcs  x12, x12, x4\n" ++
    "sbcs  x13, x13, x5\n" ++
    "sbcs  x14, x14, x6\n" ++
    "sbc   x15, x15, x7\n" ++
    "ldp   x0,  x1,  [x22, #32]\n" ++
    "ldp   x2,  x3,  [x22, #48]\n" ++
    "ldr   x4,  [x22, #512]\n" ++
    redc_cs ++
    "stp   x8,  x9,  [x23]\n" ++
    "stp   x10, x11, [x23, #16]\n" ++
    "ldp   x0,  x1,  [x24]\n" ++
    "ldp   x8,  x9,  [x25]\n" ++
    "adds  x0,  x0,  x8\n" ++
    "adcs  x1,  x1,  x9\n" ++
    "ldp   x2,  x3,  [x24, #16]\n" ++
    "ldp   x10, x11, [x25, #16]\n" ++
    "adcs  x2,  x2,  x10\n" ++
    "adc   x3,  x3,  x11\n" ++
    "extr  x3,  x3,  x2, #63\n" ++
    "extr  x2,  x2,  x1, #63\n" ++
    "extr  x1,  x1,  x0, #63\n" ++
    "lsl   x0,  x0,  #1\n" ++
    "ldp   x4,  x5,  [x24, #32]\n" ++
    "ldp   x8,  x9,  [x25, #32]\n" ++
    "adds  x4,  x4,  x8\n" ++
    "adcs  x5,  x5,  x9\n" ++
    "ldp   x6,  x7,  [x24, #48]\n" ++
    "ldp   x10, x11, [x25, #48]\n" ++
    "adcs  x6,  x6,  x10\n" ++
    "adc   x7,  x7,  x11\n" ++
    mul_4x4 ++
    "ldp   x0,  x1,  [x20, #64]\n" ++
    "ldp   x2,  x3,  [x20, #80]\n" ++
    "ldp   x4,  x5,  [x20, #96]\n" ++
    "ldp   x6,  x7,  [x20, #112]\n" ++
    "subs  x8,  x8,  x0\n" ++
    "sbcs  x9,  x9,  x1\n" ++
    "sbcs  x10, x10, x2\n" ++
    "sbcs  x11, x11, x3\n" ++
    "sbcs  x12, x12, x4\n" ++
    "sbcs  x13, x13, x5\n" ++
    "sbcs  x14, x14, x6\n" ++
    "sbc   x15, x15, x7\n" ++
    "ldp   x0,  x1,  [x21, #64]\n" ++
    "ldp   x2,  x3,  [x21, #80]\n" ++
    "ldp   x4,  x5,  [x21, #96]\n" ++
    "ldp   x6,  x7,  [x21, #112]\n" ++
    "subs  x8,  x8,  x0\n" ++
    "sbcs  x9,  x9,  x1\n" ++
    "sbcs  x10, x10, x2\n" ++
    "sbcs  x11, x11, x3\n" ++
    "sbcs  x12, x12, x4\n" ++
    "sbcs  x13, x13, x5\n" ++
    "sbcs  x14, x14, x6\n" ++
    "sbc   x15, x15, x7\n" ++
    "ldp   x0,  x1,  [x22, #32]\n" ++
    "ldp   x2,  x3,  [x22, #48]\n" ++
    "ldr   x4,  [x22, #512]\n" ++
    redc_cs ++
    "stp   x8,  x9,  [x23, #32]\n" ++
    "stp   x10, x11, [x23, #48]\n" ++
    "ret\n" ++

    // 15. nf_bn254_fp12_cyc_sqr(x0=out: *Fp12, x1=a: *const Fp12)
    // Single-frame Granger-Scott cyclotomic squaring; alias-safe for out == a.
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp12_cyc_sqr\n" ++
    sym_prefix ++ "nf_bn254_fp12_cyc_sqr:\n" ++
    "sub   sp,  sp,  #736\n" ++
    "stp   x19, x20, [sp, #0]\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "stp   x23, x24, [sp, #32]\n" ++
    "stp   x25, x26, [sp, #48]\n" ++
    "stp   x27, x28, [sp, #64]\n" ++
    "stp   x29, x30, [sp, #80]\n" ++
    "mov   x26, x0\n" ++ // out
    "mov   x27, x1\n" ++ // a
    load_tables("x28") ++
    // Pair 0: (a.c0.c0, a.c1.c1) -> t[0], t[1] @ sp+352, sp+416
    "add   x0,  sp,  #352\n" ++
    "add   x1,  sp,  #416\n" ++
    "mov   x2,  x27\n" ++
    "add   x3,  x27, #256\n" ++
    "mov   x4,  x28\n" ++
    "add   x5,  sp,  #96\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp4_sqr\n" ++
    // Pair 1: (a.c1.c0, a.c0.c2) -> t[2], t[3] @ sp+480, sp+544
    "add   x0,  sp,  #480\n" ++
    "add   x1,  sp,  #544\n" ++
    "add   x2,  x27, #192\n" ++
    "add   x3,  x27, #128\n" ++
    "mov   x4,  x28\n" ++
    "add   x5,  sp,  #96\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp4_sqr\n" ++
    // Pair 2: (a.c0.c1, a.c1.c2) -> t[4], t[5] @ sp+608, sp+672
    "add   x0,  sp,  #608\n" ++
    "add   x1,  sp,  #672\n" ++
    "add   x2,  x27, #64\n" ++
    "add   x3,  x27, #320\n" ++
    "mov   x4,  x28\n" ++
    "add   x5,  sp,  #96\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp4_sqr\n" ++
    // Granger-Scott finish (alias-safe for out == a): x19=out, x20=a, x21=t[0..5], x22=tables.
    "mov   x19, x26\n" ++
    "mov   x20, x27\n" ++
    "add   x21, sp,  #352\n" ++
    "mov   x22, x28\n" ++
    "ldp   x0,  x1,  [x22, #32]\n" ++
    "ldp   x2,  x3,  [x22, #48]\n" ++
    gs_sub_lane("", ", #16", "", ", #16") ++
    gs_sub_lane(", #32", ", #48", ", #32", ", #48") ++
    gs_sub_lane(", #64", ", #80", ", #128", ", #144") ++
    gs_sub_lane(", #96", ", #112", ", #160", ", #176") ++
    gs_sub_lane(", #128", ", #144", ", #256", ", #272") ++
    gs_sub_lane(", #160", ", #176", ", #288", ", #304") ++
    gs_add_lane(", #256", ", #272", ", #64", ", #80") ++
    gs_add_lane(", #288", ", #304", ", #96", ", #112") ++
    gs_add_lane(", #320", ", #336", ", #192", ", #208") ++
    gs_add_lane(", #352", ", #368", ", #224", ", #240") ++
    "ldp   x4,  x5,  [x21, #320]\n" ++
    "ldp   x6,  x7,  [x21, #336]\n" ++
    "lsr   x16, x7,  #61\n" ++
    "extr  x15, x7,  x6, #61\n" ++
    "extr  x14, x6,  x5, #61\n" ++
    "extr  x13, x5,  x4, #61\n" ++
    "lsl   x12, x4,  #3\n" ++
    "adds  x12, x12, x4\n" ++
    "adcs  x13, x13, x5\n" ++
    "adcs  x14, x14, x6\n" ++
    "adcs  x15, x15, x7\n" ++
    "adc   x16, x16, xzr\n" ++
    "adds  x12, x12, x0\n" ++
    "adcs  x13, x13, x1\n" ++
    "adcs  x14, x14, x2\n" ++
    "adcs  x15, x15, x3\n" ++
    "adc   x16, x16, xzr\n" ++
    "ldp   x8,  x9,  [x21, #352]\n" ++
    "ldp   x10, x11, [x21, #368]\n" ++
    "subs  x12, x12, x8\n" ++
    "sbcs  x13, x13, x9\n" ++
    "sbcs  x14, x14, x10\n" ++
    "sbcs  x15, x15, x11\n" ++
    "sbc   x16, x16, xzr\n" ++
    reduce_hi_qlut("x22") ++
    "mov   x4,  x12\n" ++
    "mov   x5,  x13\n" ++
    "mov   x6,  x14\n" ++
    "mov   x7,  x15\n" ++
    gs_add_from_regs(", #192", ", #208") ++
    "ldp   x4,  x5,  [x21, #352]\n" ++
    "ldp   x6,  x7,  [x21, #368]\n" ++
    "lsr   x16, x7,  #61\n" ++
    "extr  x15, x7,  x6, #61\n" ++
    "extr  x14, x6,  x5, #61\n" ++
    "extr  x13, x5,  x4, #61\n" ++
    "lsl   x12, x4,  #3\n" ++
    "adds  x12, x12, x4\n" ++
    "adcs  x13, x13, x5\n" ++
    "adcs  x14, x14, x6\n" ++
    "adcs  x15, x15, x7\n" ++
    "adc   x16, x16, xzr\n" ++
    "ldp   x8,  x9,  [x21, #320]\n" ++
    "ldp   x10, x11, [x21, #336]\n" ++
    "adds  x12, x12, x8\n" ++
    "adcs  x13, x13, x9\n" ++
    "adcs  x14, x14, x10\n" ++
    "adcs  x15, x15, x11\n" ++
    "adc   x16, x16, xzr\n" ++
    reduce_hi_qlut("x22") ++
    "mov   x4,  x12\n" ++
    "mov   x5,  x13\n" ++
    "mov   x6,  x14\n" ++
    "mov   x7,  x15\n" ++
    gs_add_from_regs(", #224", ", #240") ++
    "ldp   x29, x30, [sp, #80]\n" ++
    "ldp   x27, x28, [sp, #64]\n" ++
    "ldp   x25, x26, [sp, #48]\n" ++
    "ldp   x23, x24, [sp, #32]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp, #0]\n" ++
    "add   sp,  sp,  #736\n" ++
    "ret\n" ++

    // 17. nf_bn254_fp6_add(x0=out: *Fp6, x1=a: *const Fp6, x2=b: *const Fp6)
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp6_add\n" ++
    sym_prefix ++ "nf_bn254_fp6_add:\n" ++
    "stp   x19, x20, [sp, #-16]!\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x16, x2\n" ++
    load_tables("x17") ++
    "ldp   x0,  x1,  [x17, #32]\n" ++
    "ldp   x2,  x3,  [x17, #48]\n" ++
    fp_add_lane("x19", "", ", #16", "x20", "", ", #16", "x16", "", ", #16") ++
    fp_add_lane("x19", ", #32", ", #48", "x20", ", #32", ", #48", "x16", ", #32", ", #48") ++
    fp_add_lane("x19", ", #64", ", #80", "x20", ", #64", ", #80", "x16", ", #64", ", #80") ++
    fp_add_lane("x19", ", #96", ", #112", "x20", ", #96", ", #112", "x16", ", #96", ", #112") ++
    fp_add_lane("x19", ", #128", ", #144", "x20", ", #128", ", #144", "x16", ", #128", ", #144") ++
    fp_add_lane("x19", ", #160", ", #176", "x20", ", #160", ", #176", "x16", ", #160", ", #176") ++
    "ldp   x19, x20, [sp], #16\n" ++
    "ret\n" ++

    // 18. nf_bn254_fp6_add_xi_v(x0=out: *Fp6, x1=a: *const Fp6, x2=b: *const Fp6)
    // Computes out = a + b.mul_by_nonresidue() = (a.c0 + xi*b.c2, a.c1 + b.c0, a.c2 + b.c1).
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp6_add_xi_v\n" ++
    sym_prefix ++ "nf_bn254_fp6_add_xi_v:\n" ++
    "stp   x19, x20, [sp, #-32]!\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x21, x2\n" ++
    load_tables("x22") ++
    "ldp   x0,  x1,  [x22, #32]\n" ++
    "ldp   x2,  x3,  [x22, #48]\n" ++
    // out.c0.c0 = a.c0.c0 + 9*b.c2.c0 + p - b.c2.c1 in (0, 11*p)
    "ldp   x4,  x5,  [x21, #128]\n" ++
    "ldp   x6,  x7,  [x21, #144]\n" ++
    "lsr   x16, x7,  #61\n" ++
    "extr  x15, x7,  x6, #61\n" ++
    "extr  x14, x6,  x5, #61\n" ++
    "extr  x13, x5,  x4, #61\n" ++
    "lsl   x12, x4,  #3\n" ++
    "adds  x12, x12, x4\n" ++
    "adcs  x13, x13, x5\n" ++
    "adcs  x14, x14, x6\n" ++
    "adcs  x15, x15, x7\n" ++
    "adc   x16, x16, xzr\n" ++
    "adds  x12, x12, x0\n" ++
    "adcs  x13, x13, x1\n" ++
    "adcs  x14, x14, x2\n" ++
    "adcs  x15, x15, x3\n" ++
    "adc   x16, x16, xzr\n" ++
    "ldp   x8,  x9,  [x20]\n" ++
    "ldp   x10, x11, [x20, #16]\n" ++
    "adds  x12, x12, x8\n" ++
    "adcs  x13, x13, x9\n" ++
    "adcs  x14, x14, x10\n" ++
    "adcs  x15, x15, x11\n" ++
    "adc   x16, x16, xzr\n" ++
    "ldp   x8,  x9,  [x21, #160]\n" ++
    "ldp   x10, x11, [x21, #176]\n" ++
    "subs  x12, x12, x8\n" ++
    "sbcs  x13, x13, x9\n" ++
    "sbcs  x14, x14, x10\n" ++
    "sbcs  x15, x15, x11\n" ++
    "sbc   x16, x16, xzr\n" ++
    reduce_hi_qlut("x22") ++
    "stp   x12, x13, [x19]\n" ++
    "stp   x14, x15, [x19, #16]\n" ++
    // out.c0.c1 = a.c0.c1 + 9*b.c2.c1 + b.c2.c0 in [0, 11*p)
    "ldp   x4,  x5,  [x21, #160]\n" ++
    "ldp   x6,  x7,  [x21, #176]\n" ++
    "lsr   x16, x7,  #61\n" ++
    "extr  x15, x7,  x6, #61\n" ++
    "extr  x14, x6,  x5, #61\n" ++
    "extr  x13, x5,  x4, #61\n" ++
    "lsl   x12, x4,  #3\n" ++
    "adds  x12, x12, x4\n" ++
    "adcs  x13, x13, x5\n" ++
    "adcs  x14, x14, x6\n" ++
    "adcs  x15, x15, x7\n" ++
    "adc   x16, x16, xzr\n" ++
    "ldp   x8,  x9,  [x20, #32]\n" ++
    "ldp   x10, x11, [x20, #48]\n" ++
    "adds  x12, x12, x8\n" ++
    "adcs  x13, x13, x9\n" ++
    "adcs  x14, x14, x10\n" ++
    "adcs  x15, x15, x11\n" ++
    "adc   x16, x16, xzr\n" ++
    "ldp   x8,  x9,  [x21, #128]\n" ++
    "ldp   x10, x11, [x21, #144]\n" ++
    "adds  x12, x12, x8\n" ++
    "adcs  x13, x13, x9\n" ++
    "adcs  x14, x14, x10\n" ++
    "adcs  x15, x15, x11\n" ++
    "adc   x16, x16, xzr\n" ++
    reduce_hi_qlut("x22") ++
    "stp   x12, x13, [x19, #32]\n" ++
    "stp   x14, x15, [x19, #48]\n" ++
    fp_add_lane("x19", ", #64", ", #80", "x20", ", #64", ", #80", "x21", "", ", #16") ++
    fp_add_lane("x19", ", #96", ", #112", "x20", ", #96", ", #112", "x21", ", #32", ", #48") ++
    fp_add_lane("x19", ", #128", ", #144", "x20", ", #128", ", #144", "x21", ", #64", ", #80") ++
    fp_add_lane("x19", ", #160", ", #176", "x20", ", #160", ", #176", "x21", ", #96", ", #112") ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp], #32\n" ++
    "ret\n" ++

    // 19. nf_bn254_fp12_finish_mul(x0=out: *Fp12, x1=t0, x2=t1, x3=cross)
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp12_finish_mul\n" ++
    sym_prefix ++ "nf_bn254_fp12_finish_mul:\n" ++
    "stp   x19, x20, [sp, #-48]!\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "stp   x23, x24, [sp, #32]\n" ++
    "mov   x19, x0\n" ++ // out
    "mov   x20, x1\n" ++ // t0
    "mov   x21, x2\n" ++ // t1
    "mov   x23, x3\n" ++ // cross
    load_tables("x22") ++
    "ldp   x0,  x1,  [x22, #32]\n" ++
    "ldp   x2,  x3,  [x22, #48]\n" ++
    "ldr   x4,  [x22, #512]\n" ++
    // out.c0.c0 = add_xi_reduce(t0.c0, t1.c2)
    "add   x21, x21, #256\n" ++
    add_xi_c0_body ++
    redc_cs ++
    "stp   x8,  x9,  [x19]\n" ++
    "stp   x10, x11, [x19, #16]\n" ++
    add_xi_c1_body ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #32]\n" ++
    "stp   x10, x11, [x19, #48]\n" ++
    "sub   x21, x21, #256\n" ++
    // out.c0.c1 = add_reduce(t0.c1, t1.c0)
    "add   x24, x20, #128\n" ++
    wide_add_lane("x24", "x21", 0) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #64]\n" ++
    "stp   x10, x11, [x19, #80]\n" ++
    wide_add_lane("x24", "x21", 64) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #96]\n" ++
    "stp   x10, x11, [x19, #112]\n" ++
    // out.c0.c2 = add_reduce(t0.c2, t1.c1)
    "add   x24, x20, #256\n" ++
    "add   x21, x21, #128\n" ++
    wide_add_lane("x24", "x21", 0) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #128]\n" ++
    "stp   x10, x11, [x19, #144]\n" ++
    wide_add_lane("x24", "x21", 64) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #160]\n" ++
    "stp   x10, x11, [x19, #176]\n" ++
    "sub   x21, x21, #128\n" ++
    // out.c1.c0 = sub2_reduce(cross.c0, t0.c0, t1.c0)
    wide_sub_lane("x23", "x20", 0) ++
    wide_sub_acc("x21", 0) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #192]\n" ++
    "stp   x10, x11, [x19, #208]\n" ++
    wide_sub_lane("x23", "x20", 64) ++
    wide_sub_acc("x21", 64) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #224]\n" ++
    "stp   x10, x11, [x19, #240]\n" ++
    // out.c1.c1 = sub2_reduce(cross.c1, t0.c1, t1.c1)
    "add   x23, x23, #128\n" ++
    "add   x20, x20, #128\n" ++
    "add   x21, x21, #128\n" ++
    wide_sub_lane("x23", "x20", 0) ++
    wide_sub_acc("x21", 0) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #256]\n" ++
    "stp   x10, x11, [x19, #272]\n" ++
    wide_sub_lane("x23", "x20", 64) ++
    wide_sub_acc("x21", 64) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #288]\n" ++
    "stp   x10, x11, [x19, #304]\n" ++
    // out.c1.c2 = sub2_reduce(cross.c2, t0.c2, t1.c2)
    "add   x23, x23, #128\n" ++
    "add   x20, x20, #128\n" ++
    "add   x21, x21, #128\n" ++
    wide_sub_lane("x23", "x20", 0) ++
    wide_sub_acc("x21", 0) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #320]\n" ++
    "stp   x10, x11, [x19, #336]\n" ++
    wide_sub_lane("x23", "x20", 64) ++
    wide_sub_acc("x21", 64) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #352]\n" ++
    "stp   x10, x11, [x19, #368]\n" ++
    "ldp   x23, x24, [sp, #32]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp], #48\n" ++
    "ret\n" ++

    // 20. nf_bn254_fp12_finish_sqr(x0=out: *Fp12, x1=mixed: *const Fp6Wide, x2=prod)
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp12_finish_sqr\n" ++
    sym_prefix ++ "nf_bn254_fp12_finish_sqr:\n" ++
    "stp   x19, x20, [sp, #-48]!\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "str   x23, [sp, #32]\n" ++
    "mov   x19, x0\n" ++ // out
    "mov   x20, x1\n" ++ // mixed
    "mov   x21, x2\n" ++ // prod
    load_tables("x23") ++
    "ldp   x0,  x1,  [x23, #32]\n" ++
    "ldp   x2,  x3,  [x23, #48]\n" ++
    "ldr   x4,  [x23, #512]\n" ++
    // out.c0.c0 = sub_xi_reduce(mixed.c0, prod.c0, prod.c2)
    "add   x22, x21, #256\n" ++
    mul9_lo_from("x22", "", ", #16") ++
    "ldp   x5,  x6,  [x21]\n" ++
    "ldp   x7,  x17, [x21, #16]\n" ++
    "adds  x8,  x8,  x5\n" ++
    "adcs  x9,  x9,  x6\n" ++
    "adcs  x10, x10, x7\n" ++
    "adcs  x11, x11, x17\n" ++
    "adc   x16, x16, xzr\n" ++
    "ldp   x5,  x6,  [x20]\n" ++
    "ldp   x7,  x17, [x22, #64]\n" ++
    "adds  x5,  x5,  x7\n" ++
    "adcs  x6,  x6,  x17\n" ++
    "ldp   x12, x13, [x20, #16]\n" ++
    "ldp   x14, x15, [x22, #80]\n" ++
    "adcs  x12, x12, x14\n" ++
    "adcs  x13, x13, x15\n" ++
    "adc   x17, xzr, xzr\n" ++
    "subs  x8,  x5,  x8\n" ++
    "sbcs  x9,  x6,  x9\n" ++
    "sbcs  x10, x12, x10\n" ++
    "sbcs  x11, x13, x11\n" ++
    "sbc   x16, x17, x16\n" ++
    mul9_hi_from("x22", ", #32", ", #48", ", #56") ++
    "ldp   x5,  x6,  [x21, #32]\n" ++
    "adds  x12, x12, x5\n" ++
    "adcs  x13, x13, x6\n" ++
    "ldp   x5,  x6,  [x21, #48]\n" ++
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
    "adc   x16, x17, xzr\n" ++
    reduce_hi_qlut("x23") ++
    redc_cs ++
    "stp   x8,  x9,  [x19]\n" ++
    "stp   x10, x11, [x19, #16]\n" ++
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
    "adc   x16, x16, xzr\n" ++
    "ldp   x5,  x6,  [x20, #64]\n" ++
    "ldp   x7,  x17, [x20, #80]\n" ++
    "subs  x8,  x5,  x8\n" ++
    "sbcs  x9,  x6,  x9\n" ++
    "sbcs  x10, x7,  x10\n" ++
    "sbcs  x11, x17, x11\n" ++
    "sbc   x16, xzr, x16\n" ++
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
    "adc   x16, x17, xzr\n" ++
    reduce_hi_qlut("x23") ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #32]\n" ++
    "stp   x10, x11, [x19, #48]\n" ++
    // out.c0.c1 = sub2_reduce(mixed.c1, prod.c1, prod.c0)
    "add   x20, x20, #128\n" ++
    "add   x22, x21, #128\n" ++
    wide_sub_lane("x20", "x22", 0) ++
    wide_sub_acc("x21", 0) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #64]\n" ++
    "stp   x10, x11, [x19, #80]\n" ++
    wide_sub_lane("x20", "x22", 64) ++
    wide_sub_acc("x21", 64) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #96]\n" ++
    "stp   x10, x11, [x19, #112]\n" ++
    // out.c0.c2 = sub2_reduce(mixed.c2, prod.c2, prod.c1)
    "add   x20, x20, #128\n" ++
    "add   x21, x21, #128\n" ++
    "add   x22, x22, #128\n" ++
    wide_sub_lane("x20", "x22", 0) ++
    wide_sub_acc("x21", 0) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #128]\n" ++
    "stp   x10, x11, [x19, #144]\n" ++
    wide_sub_lane("x20", "x22", 64) ++
    wide_sub_acc("x21", 64) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #160]\n" ++
    "stp   x10, x11, [x19, #176]\n" ++
    // out.c1.{c0,c1,c2} = prod.{c0,c1,c2}.reduce().double()
    "sub   x21, x21, #128\n" ++
    reduce_double_lane("x19", ", #192", ", #208", "x21", "", ", #16", ", #32", ", #48") ++
    reduce_double_lane("x19", ", #224", ", #240", "x21", ", #64", ", #80", ", #96", ", #112") ++
    reduce_double_lane(
        "x19",
        ", #256",
        ", #272",
        "x21",
        ", #128",
        ", #144",
        ", #160",
        ", #176",
    ) ++
    reduce_double_lane(
        "x19",
        ", #288",
        ", #304",
        "x21",
        ", #192",
        ", #208",
        ", #224",
        ", #240",
    ) ++
    reduce_double_lane(
        "x19",
        ", #320",
        ", #336",
        "x21",
        ", #256",
        ", #272",
        ", #288",
        ", #304",
    ) ++
    reduce_double_lane(
        "x19",
        ", #352",
        ", #368",
        "x21",
        ", #320",
        ", #336",
        ", #352",
        ", #368",
    ) ++
    "ldr   x23, [sp, #32]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp], #48\n" ++
    "ret\n";

/// Assembles zero-prologue internal wide helpers + single-frame Fp6 / mul_lines kernels.
const asm_part_fp6_fused =
    // Internal helper: nf_bn254_int_mul_raw(x0=dst, x1=a, x2=b, x3=tables)
    // Preserves x27..x30. Allocates 32B for (dst, tables, a, b).
    ".p2align 4\n" ++
    hidden_dir ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    sym_prefix ++ "nf_bn254_int_mul_raw:\n" ++
    "sub   sp,  sp,  #32\n" ++
    "stp   x0,  x3,  [sp, #0]\n" ++
    "stp   x1,  x2,  [sp, #16]\n" ++
    "mov   x16, x1\n" ++
    "mov   x17, x2\n" ++
    "ldp   x0,  x1,  [x16]\n" ++
    "ldp   x2,  x3,  [x16, #16]\n" ++
    "ldp   x4,  x5,  [x17]\n" ++
    "ldp   x6,  x7,  [x17, #16]\n" ++
    mul_4x4 ++
    "mov   x19, x8\n" ++
    "mov   x20, x9\n" ++
    "mov   x21, x10\n" ++
    "mov   x22, x11\n" ++
    "mov   x23, x12\n" ++
    "mov   x24, x13\n" ++
    "mov   x25, x14\n" ++
    "mov   x26, x15\n" ++
    "ldp   x16, x17, [sp, #16]\n" ++
    "ldp   x0,  x1,  [x16, #32]\n" ++
    "ldp   x2,  x3,  [x16, #48]\n" ++
    "ldp   x4,  x5,  [x17, #32]\n" ++
    "ldp   x6,  x7,  [x17, #48]\n" ++
    mul_4x4 ++
    "ldr   x17, [sp, #8]\n" ++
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
    "ldr   x16, [sp]\n" ++
    "stp   x0,  x1,  [x16]\n" ++
    "stp   x2,  x3,  [x16, #16]\n" ++
    "stp   x4,  x5,  [x16, #32]\n" ++
    "stp   x6,  x7,  [x16, #48]\n" ++
    "ldp   x16, x17, [sp, #16]\n" ++
    "ldp   x0,  x1,  [x16]\n" ++
    "ldp   x2,  x3,  [x16, #16]\n" ++
    "ldp   x8,  x9,  [x16, #32]\n" ++
    "ldp   x10, x11, [x16, #48]\n" ++
    "adds  x0,  x0,  x8\n" ++
    "adcs  x1,  x1,  x9\n" ++
    "adcs  x2,  x2,  x10\n" ++
    "adc   x3,  x3,  x11\n" ++
    "ldp   x4,  x5,  [x17]\n" ++
    "ldp   x6,  x7,  [x17, #16]\n" ++
    "ldp   x8,  x9,  [x17, #32]\n" ++
    "ldp   x10, x11, [x17, #48]\n" ++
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
    "ldr   x16, [sp]\n" ++
    "stp   x8,  x9,  [x16, #64]\n" ++
    "stp   x10, x11, [x16, #80]\n" ++
    "stp   x12, x13, [x16, #96]\n" ++
    "stp   x14, x15, [x16, #112]\n" ++
    "add   sp,  sp,  #32\n" ++
    "ret\n" ++

    // Internal helper: nf_bn254_int_karat_cross(x0=dst, x1=a1, x2=a2, x3=b1, x4=b2,
    //                                           x5=t1, x6=t2, x7=tables)
    ".p2align 4\n" ++
    hidden_dir ++ sym_prefix ++ "nf_bn254_int_karat_cross\n" ++
    sym_prefix ++ "nf_bn254_int_karat_cross:\n" ++
    "sub   sp,  sp,  #160\n" ++
    "stp   x0,  x5,  [sp, #0]\n" ++
    "stp   x6,  x7,  [sp, #16]\n" ++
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
    "stp   x8,  x9,  [sp, #64]\n" ++
    "stp   x12, x13, [sp, #80]\n" ++
    "ldp   x8,  x9,  [x19, #32]\n" ++
    "ldp   x10, x11, [x20, #32]\n" ++
    "adds  x8,  x8,  x10\n" ++
    "adcs  x9,  x9,  x11\n" ++
    "ldp   x12, x13, [x19, #48]\n" ++
    "ldp   x14, x15, [x20, #48]\n" ++
    "adcs  x12, x12, x14\n" ++
    "adc   x13, x13, x15\n" ++
    "stp   x8,  x9,  [sp, #128]\n" ++
    "stp   x12, x13, [sp, #144]\n" ++
    "ldp   x0,  x1,  [x27]\n" ++
    "ldp   x8,  x9,  [x28]\n" ++
    "adds  x0,  x0,  x8\n" ++
    "adcs  x1,  x1,  x9\n" ++
    "ldp   x2,  x3,  [x27, #16]\n" ++
    "ldp   x8,  x9,  [x28, #16]\n" ++
    "adcs  x2,  x2,  x8\n" ++
    "adc   x3,  x3,  x9\n" ++
    "stp   x0,  x1,  [sp, #32]\n" ++
    "stp   x2,  x3,  [sp, #48]\n" ++
    "ldp   x4,  x5,  [x19]\n" ++
    "ldp   x8,  x9,  [x20]\n" ++
    "adds  x4,  x4,  x8\n" ++
    "adcs  x5,  x5,  x9\n" ++
    "ldp   x6,  x7,  [x19, #16]\n" ++
    "ldp   x8,  x9,  [x20, #16]\n" ++
    "adcs  x6,  x6,  x8\n" ++
    "adc   x7,  x7,  x9\n" ++
    "stp   x4,  x5,  [sp, #96]\n" ++
    "stp   x6,  x7,  [sp, #112]\n" ++
    mul_4x4 ++
    "mov   x19, x8\n" ++
    "mov   x20, x9\n" ++
    "mov   x21, x10\n" ++
    "mov   x22, x11\n" ++
    "mov   x23, x12\n" ++
    "mov   x24, x13\n" ++
    "mov   x25, x14\n" ++
    "mov   x26, x15\n" ++
    "ldp   x0,  x1,  [sp, #64]\n" ++
    "ldp   x2,  x3,  [sp, #80]\n" ++
    "ldp   x4,  x5,  [sp, #128]\n" ++
    "ldp   x6,  x7,  [sp, #144]\n" ++
    mul_4x4 ++
    "ldr   x17, [sp, #24]\n" ++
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
    "ldr   x16, [sp, #8]\n" ++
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
    "ldr   x16, [sp, #16]\n" ++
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
    "ldr   x16, [sp, #0]\n" ++
    "stp   x0,  x1,  [x16]\n" ++
    "stp   x2,  x3,  [x16, #16]\n" ++
    "stp   x4,  x5,  [x16, #32]\n" ++
    "stp   x6,  x7,  [x16, #48]\n" ++
    "ldp   x0,  x1,  [sp, #32]\n" ++
    "ldp   x2,  x3,  [sp, #48]\n" ++
    "ldp   x8,  x9,  [sp, #64]\n" ++
    "ldp   x10, x11, [sp, #80]\n" ++
    "adds  x0,  x0,  x8\n" ++
    "adcs  x1,  x1,  x9\n" ++
    "adcs  x2,  x2,  x10\n" ++
    "adc   x3,  x3,  x11\n" ++
    "ldp   x4,  x5,  [sp, #96]\n" ++
    "ldp   x6,  x7,  [sp, #112]\n" ++
    "ldp   x8,  x9,  [sp, #128]\n" ++
    "ldp   x10, x11, [sp, #144]\n" ++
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
    "ldr   x16, [sp, #8]\n" ++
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
    "ldr   x16, [sp, #16]\n" ++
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
    "ldr   x16, [sp, #0]\n" ++
    "stp   x8,  x9,  [x16, #64]\n" ++
    "stp   x10, x11, [x16, #80]\n" ++
    "stp   x12, x13, [x16, #96]\n" ++
    "stp   x14, x15, [x16, #112]\n" ++
    "add   sp,  sp,  #160\n" ++
    "ret\n" ++

    // Internal helper: nf_bn254_int_add(x0=dst, x1=a, x2=b, x3=tables) — zero stack frame.
    ".p2align 4\n" ++
    hidden_dir ++ sym_prefix ++ "nf_bn254_int_add\n" ++
    sym_prefix ++ "nf_bn254_int_add:\n" ++
    "ldp   x12, x13, [x3, #32]\n" ++
    "ldp   x14, x15, [x3, #48]\n" ++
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

    // Internal helper: nf_bn254_int_add_xi(x0=dst, x1=a, x2=b, x3=tables) — zero stack frame.
    ".p2align 4\n" ++
    hidden_dir ++ sym_prefix ++ "nf_bn254_int_add_xi\n" ++
    sym_prefix ++ "nf_bn254_int_add_xi:\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x21, x2\n" ++
    "mov   x22, x3\n" ++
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
    "ret\n" ++

    // Internal helper: nf_bn254_int_add_xi_reduce(x0=dst, x1=a, x2=b, x3=tables)
    ".p2align 4\n" ++
    hidden_dir ++ sym_prefix ++ "nf_bn254_int_add_xi_reduce\n" ++
    sym_prefix ++ "nf_bn254_int_add_xi_reduce:\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x21, x2\n" ++
    "mov   x22, x3\n" ++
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
    "ret\n" ++

    // Internal helper: nf_bn254_int_reduce(x0=dst, x1=w, x2=tables) — zero stack frame.
    ".p2align 4\n" ++
    hidden_dir ++ sym_prefix ++ "nf_bn254_int_reduce\n" ++
    sym_prefix ++ "nf_bn254_int_reduce:\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x21, x2\n" ++
    "ldp   x0,  x1,  [x21, #32]\n" ++
    "ldp   x2,  x3,  [x21, #48]\n" ++
    "ldr   x4,  [x21, #512]\n" ++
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
    "ret\n" ++

    // 21. nf_bn254_fp6_mul_wide(x0=out: *Fp6Wide, x1=a: *const Fp6, x2=b: *const Fp6)
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp6_mul_wide\n" ++
    sym_prefix ++ "nf_bn254_fp6_mul_wide:\n" ++
    "sub   sp,  sp,  #640\n" ++
    "stp   x19, x20, [sp, #0]\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "stp   x23, x24, [sp, #32]\n" ++
    "stp   x25, x26, [sp, #48]\n" ++
    "stp   x27, x28, [sp, #64]\n" ++
    "stp   x29, x30, [sp, #80]\n" ++
    load_tables("x3") ++
    "stp   x0,  x1,  [sp, #96]\n" ++ // #96=out, #104=a
    "stp   x2,  x3,  [sp, #112]\n" ++ // #112=b, #120=tables
    // t0 = a.c0 * b.c0 -> sp+128
    "add   x0,  sp,  #128\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    // t1 = a.c1 * b.c1 -> sp+256
    "add   x0,  sp,  #256\n" ++
    "ldp   x1,  x2,  [sp, #104]\n" ++
    "add   x1,  x1,  #64\n" ++
    "add   x2,  x2,  #64\n" ++
    "ldr   x3,  [sp, #120]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    // t2 = a.c2 * b.c2 -> sp+384
    "add   x0,  sp,  #384\n" ++
    "ldp   x1,  x2,  [sp, #104]\n" ++
    "add   x1,  x1,  #128\n" ++
    "add   x2,  x2,  #128\n" ++
    "ldr   x3,  [sp, #120]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    // cross = karat(a.c1, a.c2, b.c1, b.c2, t1, t2) -> sp+512
    "add   x0,  sp,  #512\n" ++
    "ldp   x1,  x3,  [sp, #104]\n" ++
    "add   x2,  x1,  #128\n" ++
    "add   x1,  x1,  #64\n" ++
    "add   x4,  x3,  #128\n" ++
    "add   x3,  x3,  #64\n" ++
    "add   x5,  sp,  #256\n" ++
    "add   x6,  sp,  #384\n" ++
    "ldr   x7,  [sp, #120]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_karat_cross\n" ++
    // out.c0 = add_xi(t0, cross)
    "ldr   x0,  [sp, #96]\n" ++
    "add   x1,  sp,  #128\n" ++
    "add   x2,  sp,  #512\n" ++
    "ldr   x3,  [sp, #120]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_add_xi\n" ++
    // cross = karat(a.c0, a.c1, b.c0, b.c1, t0, t1) -> sp+512
    "add   x0,  sp,  #512\n" ++
    "ldp   x1,  x3,  [sp, #104]\n" ++
    "add   x2,  x1,  #64\n" ++
    "add   x4,  x3,  #64\n" ++
    "add   x5,  sp,  #128\n" ++
    "add   x6,  sp,  #256\n" ++
    "ldr   x7,  [sp, #120]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_karat_cross\n" ++
    // out.c1 = add_xi(cross, t2)
    "ldr   x0,  [sp, #96]\n" ++
    "add   x0,  x0,  #128\n" ++
    "add   x1,  sp,  #512\n" ++
    "add   x2,  sp,  #384\n" ++
    "ldr   x3,  [sp, #120]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_add_xi\n" ++
    // cross = karat(a.c0, a.c2, b.c0, b.c2, t0, t2) -> sp+512
    "add   x0,  sp,  #512\n" ++
    "ldp   x1,  x3,  [sp, #104]\n" ++
    "add   x2,  x1,  #128\n" ++
    "add   x4,  x3,  #128\n" ++
    "add   x5,  sp,  #128\n" ++
    "add   x6,  sp,  #384\n" ++
    "ldr   x7,  [sp, #120]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_karat_cross\n" ++
    // out.c2 = add(cross, t1)
    "ldr   x0,  [sp, #96]\n" ++
    "add   x0,  x0,  #256\n" ++
    "add   x1,  sp,  #512\n" ++
    "add   x2,  sp,  #256\n" ++
    "ldr   x3,  [sp, #120]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_add\n" ++
    "ldp   x29, x30, [sp, #80]\n" ++
    "ldp   x27, x28, [sp, #64]\n" ++
    "ldp   x25, x26, [sp, #48]\n" ++
    "ldp   x23, x24, [sp, #32]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp, #0]\n" ++
    "add   sp,  sp,  #640\n" ++
    "ret\n" ++

    // 22. nf_bn254_fp6_mul_by_01_wide(x0=out: *Fp6Wide, x1=a, x2=b0, x3=b1)
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp6_mul_by_01_wide\n" ++
    sym_prefix ++ "nf_bn254_fp6_mul_by_01_wide:\n" ++
    "sub   sp,  sp,  #528\n" ++
    "stp   x19, x20, [sp, #0]\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "stp   x23, x24, [sp, #32]\n" ++
    "stp   x25, x26, [sp, #48]\n" ++
    "stp   x27, x28, [sp, #64]\n" ++
    "stp   x29, x30, [sp, #80]\n" ++
    load_tables("x4") ++
    "stp   x0,  x1,  [sp, #96]\n" ++ // #96=out, #104=a
    "stp   x2,  x3,  [sp, #112]\n" ++ // #112=b0, #120=b1
    "str   x4,  [sp, #128]\n" ++ // #128=tables
    // t0 = a.c0 * b0 -> sp+144
    "add   x0,  sp,  #144\n" ++
    "mov   x3,  x4\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    // t1 = a.c1 * b1 -> sp+272
    "add   x0,  sp,  #272\n" ++
    "ldr   x1,  [sp, #104]\n" ++
    "add   x1,  x1,  #64\n" ++
    "ldp   x2,  x3,  [sp, #120]\n" ++ // x2=b1, x3=tables
    "bl    " ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    // tmp = a.c2 * b1 -> sp+400
    "add   x0,  sp,  #400\n" ++
    "ldr   x1,  [sp, #104]\n" ++
    "add   x1,  x1,  #128\n" ++
    "ldp   x2,  x3,  [sp, #120]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    // out.c0 = add_xi(t0, tmp)
    "ldr   x0,  [sp, #96]\n" ++
    "add   x1,  sp,  #144\n" ++
    "add   x2,  sp,  #400\n" ++
    "ldr   x3,  [sp, #128]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_add_xi\n" ++
    // out.c1 = karat(a.c0, a.c1, b0, b1, t0, t1)
    "ldr   x0,  [sp, #96]\n" ++
    "add   x0,  x0,  #128\n" ++
    "ldr   x1,  [sp, #104]\n" ++
    "add   x2,  x1,  #64\n" ++
    "ldp   x3,  x4,  [sp, #112]\n" ++
    "add   x5,  sp,  #144\n" ++
    "add   x6,  sp,  #272\n" ++
    "ldr   x7,  [sp, #128]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_karat_cross\n" ++
    // tmp = a.c2 * b0 -> sp+400
    "add   x0,  sp,  #400\n" ++
    "ldr   x1,  [sp, #104]\n" ++
    "add   x1,  x1,  #128\n" ++
    "ldr   x2,  [sp, #112]\n" ++
    "ldr   x3,  [sp, #128]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    // out.c2 = add(t1, tmp)
    "ldr   x0,  [sp, #96]\n" ++
    "add   x0,  x0,  #256\n" ++
    "add   x1,  sp,  #272\n" ++
    "add   x2,  sp,  #400\n" ++
    "ldr   x3,  [sp, #128]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_add\n" ++
    "ldp   x29, x30, [sp, #80]\n" ++
    "ldp   x27, x28, [sp, #64]\n" ++
    "ldp   x25, x26, [sp, #48]\n" ++
    "ldp   x23, x24, [sp, #32]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp, #0]\n" ++
    "add   sp,  sp,  #528\n" ++
    "ret\n" ++

    // 23. nf_bn254_fp12_mul_lines(x0=out, x1=a0, x2=a3, x3=a4, x4=b0, x5=b3, x6=b4)
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_fp12_mul_lines\n" ++
    sym_prefix ++ "nf_bn254_fp12_mul_lines:\n" ++
    "sub   sp,  sp,  #672\n" ++
    "stp   x19, x20, [sp, #0]\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "stp   x23, x24, [sp, #32]\n" ++
    "stp   x25, x26, [sp, #48]\n" ++
    "stp   x27, x28, [sp, #64]\n" ++
    "stp   x29, x30, [sp, #80]\n" ++
    load_tables("x7") ++
    "stp   x0,  x1,  [sp, #96]\n" ++ // #96=out, #104=a0
    "stp   x2,  x3,  [sp, #112]\n" ++ // #112=a3, #120=a4
    "stp   x4,  x5,  [sp, #128]\n" ++ // #128=b0, #136=b3
    "stp   x6,  x7,  [sp, #144]\n" ++ // #144=b4, #152=tables
    // t0 = a0 * b0 -> sp+160
    "add   x0,  sp,  #160\n" ++
    "mov   x2,  x4\n" ++
    "mov   x3,  x7\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    // t3 = a3 * b3 -> sp+288
    "add   x0,  sp,  #288\n" ++
    "ldr   x1,  [sp, #112]\n" ++
    "ldr   x2,  [sp, #136]\n" ++
    "ldr   x3,  [sp, #152]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    // t4 = a4 * b4 -> sp+416
    "add   x0,  sp,  #416\n" ++
    "ldr   x1,  [sp, #120]\n" ++
    "ldr   x2,  [sp, #144]\n" ++
    "ldr   x3,  [sp, #152]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    // out.c0.c0 = add_xi_reduce(t0, t4)
    "ldr   x0,  [sp, #96]\n" ++
    "add   x1,  sp,  #160\n" ++
    "add   x2,  sp,  #416\n" ++
    "ldr   x3,  [sp, #152]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_add_xi_reduce\n" ++
    // out.c0.c1 = reduce(t3)
    "ldr   x0,  [sp, #96]\n" ++
    "add   x0,  x0,  #64\n" ++
    "add   x1,  sp,  #288\n" ++
    "ldr   x2,  [sp, #152]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_reduce\n" ++
    // out.c0.c2 = reduce(karat(a3, a4, b3, b4, t3, t4))
    "add   x0,  sp,  #544\n" ++
    "ldp   x1,  x2,  [sp, #112]\n" ++
    "ldp   x3,  x4,  [sp, #136]\n" ++
    "add   x5,  sp,  #288\n" ++
    "add   x6,  sp,  #416\n" ++
    "ldr   x7,  [sp, #152]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_karat_cross\n" ++
    "ldr   x0,  [sp, #96]\n" ++
    "add   x0,  x0,  #128\n" ++
    "add   x1,  sp,  #544\n" ++
    "ldr   x2,  [sp, #152]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_reduce\n" ++
    // out.c1.c0 = reduce(karat(a0, a3, b0, b3, t0, t3))
    "add   x0,  sp,  #544\n" ++
    "ldp   x1,  x2,  [sp, #104]\n" ++
    "ldp   x3,  x4,  [sp, #128]\n" ++
    "add   x5,  sp,  #160\n" ++
    "add   x6,  sp,  #288\n" ++
    "ldr   x7,  [sp, #152]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_karat_cross\n" ++
    "ldr   x0,  [sp, #96]\n" ++
    "add   x0,  x0,  #192\n" ++
    "add   x1,  sp,  #544\n" ++
    "ldr   x2,  [sp, #152]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_reduce\n" ++
    // out.c1.c1 = reduce(karat(a0, a4, b0, b4, t0, t4))
    "add   x0,  sp,  #544\n" ++
    "ldr   x1,  [sp, #104]\n" ++
    "ldr   x2,  [sp, #120]\n" ++
    "ldr   x3,  [sp, #128]\n" ++
    "ldr   x4,  [sp, #144]\n" ++
    "add   x5,  sp,  #160\n" ++
    "add   x6,  sp,  #416\n" ++
    "ldr   x7,  [sp, #152]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_karat_cross\n" ++
    "ldr   x0,  [sp, #96]\n" ++
    "add   x0,  x0,  #256\n" ++
    "add   x1,  sp,  #544\n" ++
    "ldr   x2,  [sp, #152]\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_reduce\n" ++
    // out.c1.c2 = 0
    "ldr   x0,  [sp, #96]\n" ++
    "stp   xzr, xzr, [x0, #320]\n" ++
    "stp   xzr, xzr, [x0, #336]\n" ++
    "stp   xzr, xzr, [x0, #352]\n" ++
    "stp   xzr, xzr, [x0, #368]\n" ++
    "ldp   x29, x30, [sp, #80]\n" ++
    "ldp   x27, x28, [sp, #64]\n" ++
    "ldp   x25, x26, [sp, #48]\n" ++
    "ldp   x23, x24, [sp, #32]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp, #0]\n" ++
    "add   sp,  sp,  #672\n" ++
    "ret\n";

/// Emits canonical Fp subtraction `[dst+off] = [a+off] - [b+off] mod p` (p in x0..x3).
fn fp_sub_lane(
    comptime dst: []const u8,
    comptime a: []const u8,
    comptime b: []const u8,
    comptime o0: []const u8,
    comptime o16: []const u8,
) []const u8 {
    return "ldp   x4,  x5,  [" ++ a ++ o0 ++ "]\n" ++
        "ldp   x8,  x9,  [" ++ b ++ o0 ++ "]\n" ++
        "subs  x8,  x4,  x8\n" ++
        "sbcs  x9,  x5,  x9\n" ++
        "ldp   x6,  x7,  [" ++ a ++ o16 ++ "]\n" ++
        "ldp   x10, x11, [" ++ b ++ o16 ++ "]\n" ++
        "sbcs  x10, x6,  x10\n" ++
        "sbcs  x11, x7,  x11\n" ++
        "csel  x4,  xzr, x0,  hs\n" ++
        "csel  x5,  xzr, x1,  hs\n" ++
        "csel  x6,  xzr, x2,  hs\n" ++
        "csel  x7,  xzr, x3,  hs\n" ++
        "adds  x8,  x8,  x4\n" ++
        "adcs  x9,  x9,  x5\n" ++
        "adcs  x10, x10, x6\n" ++
        "adc   x11, x11, x7\n" ++
        "stp   x8,  x9,  [" ++ dst ++ o0 ++ "]\n" ++
        "stp   x10, x11, [" ++ dst ++ o16 ++ "]\n";
}

/// Emits canonical in-place Fp halving `[ptr+off] /= 2 mod p` (p in x0..x3, odd p < 2^254).
fn fp_half_lane(
    comptime ptr: []const u8,
    comptime o0: []const u8,
    comptime o16: []const u8,
) []const u8 {
    return "ldp   x4,  x5,  [" ++ ptr ++ o0 ++ "]\n" ++
        "ldp   x6,  x7,  [" ++ ptr ++ o16 ++ "]\n" ++
        "tst   x4,  #1\n" ++
        "csel  x8,  x0,  xzr, ne\n" ++
        "csel  x9,  x1,  xzr, ne\n" ++
        "csel  x10, x2,  xzr, ne\n" ++
        "csel  x11, x3,  xzr, ne\n" ++
        "adds  x4,  x4,  x8\n" ++
        "adcs  x5,  x5,  x9\n" ++
        "adcs  x6,  x6,  x10\n" ++
        "adc   x7,  x7,  x11\n" ++
        "extr  x4,  x5,  x4,  #1\n" ++
        "extr  x5,  x6,  x5,  #1\n" ++
        "extr  x6,  x7,  x6,  #1\n" ++
        "lsr   x7,  x7,  #1\n" ++
        "stp   x4,  x5,  [" ++ ptr ++ o0 ++ "]\n" ++
        "stp   x6,  x7,  [" ++ ptr ++ o16 ++ "]\n";
}

/// Emits canonical Fp tripling `[dst+off] = 3*[src+off] mod p` (p in x0..x3).
fn fp_triple_lane(
    comptime dst: []const u8,
    comptime src: []const u8,
    comptime o0: []const u8,
    comptime o16: []const u8,
) []const u8 {
    return "ldp   x4,  x5,  [" ++ src ++ o0 ++ "]\n" ++
        "ldp   x6,  x7,  [" ++ src ++ o16 ++ "]\n" ++
        "adds  x8,  x4,  x4\n" ++
        "adcs  x9,  x5,  x5\n" ++
        "adcs  x10, x6,  x6\n" ++
        "adc   x11, x7,  x7\n" ++
        "subs  x12, x8,  x0\n" ++
        "sbcs  x13, x9,  x1\n" ++
        "sbcs  x14, x10, x2\n" ++
        "sbcs  x15, x11, x3\n" ++
        "csel  x8,  x12, x8,  hs\n" ++
        "csel  x9,  x13, x9,  hs\n" ++
        "csel  x10, x14, x10, hs\n" ++
        "csel  x11, x15, x11, hs\n" ++
        "adds  x8,  x8,  x4\n" ++
        "adcs  x9,  x9,  x5\n" ++
        "adcs  x10, x10, x6\n" ++
        "adc   x11, x11, x7\n" ++
        "subs  x12, x8,  x0\n" ++
        "sbcs  x13, x9,  x1\n" ++
        "sbcs  x14, x10, x2\n" ++
        "sbcs  x15, x11, x3\n" ++
        "csel  x8,  x12, x8,  hs\n" ++
        "csel  x9,  x13, x9,  hs\n" ++
        "csel  x10, x14, x10, hs\n" ++
        "csel  x11, x15, x11, hs\n" ++
        "stp   x8,  x9,  [" ++ dst ++ o0 ++ "]\n" ++
        "stp   x10, x11, [" ++ dst ++ o16 ++ "]\n";
}

/// Emits `h = e + f - 2*g mod p` for one Fp lane (`e` in x19, `f` in x20, `g` in x21, `h` in x22).
fn fp_e_plus_f_sub_2g_lane(comptime o0: []const u8, comptime o16: []const u8) []const u8 {
    return "ldp   x4,  x5,  [x19" ++ o0 ++ "]\n" ++
        "ldp   x8,  x9,  [x20" ++ o0 ++ "]\n" ++
        "adds  x8,  x4,  x8\n" ++
        "adcs  x9,  x5,  x9\n" ++
        "ldp   x6,  x7,  [x19" ++ o16 ++ "]\n" ++
        "ldp   x10, x11, [x20" ++ o16 ++ "]\n" ++
        "adcs  x10, x6,  x10\n" ++
        "adc   x11, x7,  x11\n" ++
        "subs  x12, x8,  x0\n" ++
        "sbcs  x13, x9,  x1\n" ++
        "sbcs  x14, x10, x2\n" ++
        "sbcs  x15, x11, x3\n" ++
        "csel  x8,  x12, x8,  hs\n" ++
        "csel  x9,  x13, x9,  hs\n" ++
        "csel  x10, x14, x10, hs\n" ++
        "csel  x11, x15, x11, hs\n" ++
        "ldp   x4,  x5,  [x21" ++ o0 ++ "]\n" ++
        "ldp   x6,  x7,  [x21" ++ o16 ++ "]\n" ++
        "adds  x4,  x4,  x4\n" ++
        "adcs  x5,  x5,  x5\n" ++
        "adcs  x6,  x6,  x6\n" ++
        "adc   x7,  x7,  x7\n" ++
        "subs  x12, x4,  x0\n" ++
        "sbcs  x13, x5,  x1\n" ++
        "sbcs  x14, x6,  x2\n" ++
        "sbcs  x15, x7,  x3\n" ++
        "csel  x4,  x12, x4,  hs\n" ++
        "csel  x5,  x13, x5,  hs\n" ++
        "csel  x6,  x14, x6,  hs\n" ++
        "csel  x7,  x15, x7,  hs\n" ++
        "subs  x8,  x8,  x4\n" ++
        "sbcs  x9,  x9,  x5\n" ++
        "sbcs  x10, x10, x6\n" ++
        "sbcs  x11, x11, x7\n" ++
        "csel  x4,  xzr, x0,  hs\n" ++
        "csel  x5,  xzr, x1,  hs\n" ++
        "csel  x6,  xzr, x2,  hs\n" ++
        "csel  x7,  xzr, x3,  hs\n" ++
        "adds  x8,  x8,  x4\n" ++
        "adcs  x9,  x9,  x5\n" ++
        "adcs  x10, x10, x6\n" ++
        "adc   x11, x11, x7\n" ++
        "stp   x8,  x9,  [x22" ++ o0 ++ "]\n" ++
        "stp   x10, x11, [x22" ++ o16 ++ "]\n";
}

/// Assembles zero-prologue Fp2 helpers and single-frame Miller-loop G2 step kernels.
const asm_part_g2_fused =
    // Internal helper: nf_bn254_int_fp2_mul(x0=out, x1=a, x2=b, x3=tables).
    // Alias-safe for out == a or out == b; preserves x27..x30.
    ".p2align 4\n" ++
    hidden_dir ++ sym_prefix ++ "nf_bn254_int_fp2_mul\n" ++
    sym_prefix ++ "nf_bn254_int_fp2_mul:\n" ++
    "sub   sp,  sp,  #64\n" ++
    "stp   x0,  x1,  [sp, #0]\n" ++
    "stp   x2,  x3,  [sp, #16]\n" ++
    "ldp   x0,  x1,  [x1]\n" ++
    "ldp   x4,  x5,  [x2]\n" ++
    "ldr   x16, [sp, #8]\n" ++
    "ldp   x2,  x3,  [x16, #16]\n" ++
    "ldr   x16, [sp, #16]\n" ++
    "ldp   x6,  x7,  [x16, #16]\n" ++
    mul_4x4 ++
    "mov   x19, x8\n" ++
    "mov   x20, x9\n" ++
    "mov   x21, x10\n" ++
    "mov   x22, x11\n" ++
    "mov   x23, x12\n" ++
    "mov   x24, x13\n" ++
    "mov   x25, x14\n" ++
    "mov   x26, x15\n" ++
    "ldp   x16, x17, [sp, #8]\n" ++ // x16=a, x17=b
    "ldp   x0,  x1,  [x16, #32]\n" ++
    "ldp   x2,  x3,  [x16, #48]\n" ++
    "ldp   x4,  x5,  [x17, #32]\n" ++
    "ldp   x6,  x7,  [x17, #48]\n" ++
    mul_4x4 ++
    "ldr   x17, [sp, #24]\n" ++ // tables
    "add   x17, x17, #528\n" ++ // p^2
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
    "ldr   x5,  [sp, #24]\n" ++
    "ldp   x0,  x1,  [x5, #32]\n" ++
    "ldp   x2,  x3,  [x5, #48]\n" ++
    "ldr   x4,  [x5, #512]\n" ++
    redc_cs ++
    "stp   x8,  x9,  [sp, #32]\n" ++ // save c0 for alias safety
    "stp   x10, x11, [sp, #48]\n" ++
    "ldp   x16, x17, [sp, #8]\n" ++ // x16=a, x17=b
    "ldp   x0,  x1,  [x16]\n" ++
    "ldp   x2,  x3,  [x16, #16]\n" ++
    "ldp   x8,  x9,  [x16, #32]\n" ++
    "ldp   x10, x11, [x16, #48]\n" ++
    "adds  x0,  x0,  x8\n" ++
    "adcs  x1,  x1,  x9\n" ++
    "adcs  x2,  x2,  x10\n" ++
    "adc   x3,  x3,  x11\n" ++
    "ldp   x4,  x5,  [x17]\n" ++
    "ldp   x6,  x7,  [x17, #16]\n" ++
    "ldp   x8,  x9,  [x17, #32]\n" ++
    "ldp   x10, x11, [x17, #48]\n" ++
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
    "ldr   x5,  [sp, #24]\n" ++
    "ldp   x0,  x1,  [x5, #32]\n" ++
    "ldp   x2,  x3,  [x5, #48]\n" ++
    "ldr   x4,  [x5, #512]\n" ++
    redc_cs ++
    "ldr   x16, [sp, #0]\n" ++
    "ldp   x0,  x1,  [sp, #32]\n" ++
    "ldp   x2,  x3,  [sp, #48]\n" ++
    "stp   x0,  x1,  [x16]\n" ++
    "stp   x2,  x3,  [x16, #16]\n" ++
    "stp   x8,  x9,  [x16, #32]\n" ++
    "stp   x10, x11, [x16, #48]\n" ++
    "add   sp,  sp,  #64\n" ++
    "ret\n" ++

    // Internal helper: nf_bn254_int_fp2_sqr(x0=out, x1=a, x2=tables).
    // Alias-safe for out == a; preserves x23..x30.
    ".p2align 4\n" ++
    hidden_dir ++ sym_prefix ++ "nf_bn254_int_fp2_sqr\n" ++
    sym_prefix ++ "nf_bn254_int_fp2_sqr:\n" ++
    "sub   sp,  sp,  #32\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x21, x2\n" ++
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
    "stp   x8,  x9,  [sp, #0]\n" ++
    "stp   x10, x11, [sp, #16]\n" ++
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
    "ldp   x0,  x1,  [sp, #0]\n" ++
    "ldp   x2,  x3,  [sp, #16]\n" ++
    "stp   x0,  x1,  [x19]\n" ++
    "stp   x2,  x3,  [x19, #16]\n" ++
    "stp   x8,  x9,  [x19, #32]\n" ++
    "stp   x10, x11, [x19, #48]\n" ++
    "add   sp,  sp,  #32\n" ++
    "ret\n" ++

    // Internal helper: nf_bn254_int_fp2_sqr_wide(x0=out_w, x1=a, x2=tables).
    // Zero stack; preserves x22..x30.
    ".p2align 4\n" ++
    hidden_dir ++ sym_prefix ++ "nf_bn254_int_fp2_sqr_wide\n" ++
    sym_prefix ++ "nf_bn254_int_fp2_sqr_wide:\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x21, x2\n" ++
    sqr_wide_inline("x19", "x20", "x21") ++
    "ret\n" ++

    // Internal helper: nf_bn254_int_fp2_mul_fp(x0=out, x1=a, x2=s, x3=tables).
    // Requires out != a and out != s; zero stack; preserves x23..x30.
    ".p2align 4\n" ++
    hidden_dir ++ sym_prefix ++ "nf_bn254_int_fp2_mul_fp\n" ++
    sym_prefix ++ "nf_bn254_int_fp2_mul_fp:\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x21, x2\n" ++
    "mov   x22, x3\n" ++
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
    "ret\n" ++

    // Internal helper: nf_bn254_int_wide_sub_reduce(x0=out, x1=a_w, x2=b_w, x3=tables).
    // Zero stack; preserves x23..x30.
    ".p2align 4\n" ++
    hidden_dir ++ sym_prefix ++ "nf_bn254_int_wide_sub_reduce\n" ++
    sym_prefix ++ "nf_bn254_int_wide_sub_reduce:\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x21, x2\n" ++
    "mov   x22, x3\n" ++
    "ldp   x0,  x1,  [x22, #32]\n" ++
    "ldp   x2,  x3,  [x22, #48]\n" ++
    "ldr   x4,  [x22, #512]\n" ++
    wide_sub_lane("x20", "x21", 0) ++
    redc_cs ++
    "stp   x8,  x9,  [x19]\n" ++
    "stp   x10, x11, [x19, #16]\n" ++
    wide_sub_lane("x20", "x21", 64) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #32]\n" ++
    "stp   x10, x11, [x19, #48]\n" ++
    "ret\n" ++

    // Internal helper: nf_bn254_int_wide_sub2_reduce(x0=out, x1=c_w, x2=a_w, x3=b_w, x4=tables).
    // Zero stack; preserves x24..x30.
    ".p2align 4\n" ++
    hidden_dir ++ sym_prefix ++ "nf_bn254_int_wide_sub2_reduce\n" ++
    sym_prefix ++ "nf_bn254_int_wide_sub2_reduce:\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x21, x2\n" ++
    "mov   x22, x3\n" ++
    "mov   x23, x4\n" ++
    "ldp   x0,  x1,  [x23, #32]\n" ++
    "ldp   x2,  x3,  [x23, #48]\n" ++
    "ldr   x4,  [x23, #512]\n" ++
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
    "ret\n" ++

    // Internal helper: nf_bn254_int_wide_sub3_same(x0=out, x1=g_w, x2=e_w, x3=tables).
    // Computes REDC(g_w - 3*e_w). Zero stack; preserves x23..x30.
    ".p2align 4\n" ++
    hidden_dir ++ sym_prefix ++ "nf_bn254_int_wide_sub3_same\n" ++
    sym_prefix ++ "nf_bn254_int_wide_sub3_same:\n" ++
    "mov   x19, x0\n" ++
    "mov   x20, x1\n" ++
    "mov   x21, x2\n" ++
    "mov   x22, x3\n" ++
    "ldp   x0,  x1,  [x22, #32]\n" ++
    "ldp   x2,  x3,  [x22, #48]\n" ++
    "ldr   x4,  [x22, #512]\n" ++
    wide_sub_lane("x20", "x21", 0) ++
    wide_sub_acc("x21", 0) ++
    wide_sub_acc("x21", 0) ++
    redc_cs ++
    "stp   x8,  x9,  [x19]\n" ++
    "stp   x10, x11, [x19, #16]\n" ++
    wide_sub_lane("x20", "x21", 64) ++
    wide_sub_acc("x21", 64) ++
    wide_sub_acc("x21", 64) ++
    redc_cs ++
    "stp   x8,  x9,  [x19, #32]\n" ++
    "stp   x10, x11, [x19, #48]\n" ++
    "ret\n" ++

    // 24. nf_bn254_g2_double_step_scaled(x0=state, x1=out_line, x2=p_neg_y, x3=p_3x) -> u64
    // Updates homogeneous projective G2 state and writes G1-scaled line; returns 1 if z == 0.
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_g2_double_step_scaled\n" ++
    sym_prefix ++ "nf_bn254_g2_double_step_scaled:\n" ++
    "sub   sp,  sp,  #1072\n" ++
    "stp   x19, x20, [sp, #0]\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "stp   x23, x24, [sp, #32]\n" ++
    "stp   x25, x26, [sp, #48]\n" ++
    "stp   x27, x28, [sp, #64]\n" ++
    "stp   x29, x30, [sp, #80]\n" ++
    "mov   x27, x0\n" ++ // state
    "mov   x29, x1\n" ++ // out_line
    "stp   x2,  x3,  [sp, #96]\n" ++ // #96=p_neg_y, #104=p_3x
    load_tables("x28") ++
    // 1. a = (state.x * state.y) / 2 -> sp+112
    "add   x0,  sp,  #112\n" ++
    "mov   x1,  x27\n" ++
    "add   x2,  x27, #64\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul\n" ++
    "ldp   x0,  x1,  [x28, #32]\n" ++
    "ldp   x2,  x3,  [x28, #48]\n" ++
    "add   x19, sp,  #112\n" ++
    fp_half_lane("x19", "", ", #16") ++
    fp_half_lane("x19", ", #32", ", #48") ++
    // 2-3. b_w = y^2 -> sp+624, b = REDC(b_w) -> sp+176
    "add   x0,  sp,  #624\n" ++
    "add   x1,  x27, #64\n" ++
    "mov   x2,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_sqr_wide\n" ++
    "add   x0,  sp,  #176\n" ++
    "add   x1,  sp,  #624\n" ++
    "mov   x2,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_reduce\n" ++
    // 4-5. c_w = z^2 -> sp+752, c = REDC(c_w) -> sp+240
    "add   x0,  sp,  #752\n" ++
    "add   x1,  x27, #128\n" ++
    "mov   x2,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_sqr_wide\n" ++
    "add   x0,  sp,  #240\n" ++
    "add   x1,  sp,  #752\n" ++
    "mov   x2,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_reduce\n" ++
    // 6. e = (3 * twist_b) * c -> sp+304
    "add   x0,  sp,  #304\n" ++
    "add   x1,  x28, #720\n" ++
    "add   x2,  sp,  #240\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul\n" ++
    // 7. f = 3 * e -> sp+368; 8. g = (b + f) / 2 -> sp+432; 9. out_line.c2 = e - b
    "ldp   x0,  x1,  [x28, #32]\n" ++
    "ldp   x2,  x3,  [x28, #48]\n" ++
    "add   x19, sp,  #368\n" ++ // f
    "add   x20, sp,  #304\n" ++ // e
    fp_triple_lane("x19", "x20", "", ", #16") ++
    fp_triple_lane("x19", "x20", ", #32", ", #48") ++
    "add   x21, sp,  #176\n" ++ // b
    "add   x22, sp,  #432\n" ++ // g
    fp_add_lane("x22", "", ", #16", "x21", "", ", #16", "x19", "", ", #16") ++
    fp_add_lane("x22", ", #32", ", #48", "x21", ", #32", ", #48", "x19", ", #32", ", #48") ++
    fp_half_lane("x22", "", ", #16") ++
    fp_half_lane("x22", ", #32", ", #48") ++
    "add   x23, x29, #128\n" ++ // out_line.c2
    fp_sub_lane("x23", "x20", "x21", "", ", #16") ++
    fp_sub_lane("x23", "x20", "x21", ", #32", ", #48") ++
    // 10-12. yz = y + z -> sp+1008, yz_w = yz^2 -> sp+880, h = REDC(yz_w - b_w - c_w) -> sp+496
    "add   x19, sp,  #1008\n" ++
    "add   x20, x27, #64\n" ++
    "add   x21, x27, #128\n" ++
    fp_add_lane("x19", "", ", #16", "x20", "", ", #16", "x21", "", ", #16") ++
    fp_add_lane("x19", ", #32", ", #48", "x20", ", #32", ", #48", "x21", ", #32", ", #48") ++
    "add   x0,  sp,  #880\n" ++
    "add   x1,  sp,  #1008\n" ++
    "mov   x2,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_sqr_wide\n" ++
    "add   x0,  sp,  #496\n" ++
    "add   x1,  sp,  #880\n" ++
    "add   x2,  sp,  #624\n" ++
    "add   x3,  sp,  #752\n" ++
    "mov   x4,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_wide_sub2_reduce\n" ++
    // 13. j = state.x^2 -> sp+560
    "add   x0,  sp,  #560\n" ++
    "mov   x1,  x27\n" ++
    "mov   x2,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_sqr\n" ++
    // 14-15. b_sub_f = b - f -> sp+1008, state.x = a * b_sub_f
    "ldp   x0,  x1,  [x28, #32]\n" ++
    "ldp   x2,  x3,  [x28, #48]\n" ++
    "add   x19, sp,  #1008\n" ++
    "add   x20, sp,  #176\n" ++ // b
    "add   x21, sp,  #368\n" ++ // f
    fp_sub_lane("x19", "x20", "x21", "", ", #16") ++
    fp_sub_lane("x19", "x20", "x21", ", #32", ", #48") ++
    "mov   x0,  x27\n" ++
    "add   x1,  sp,  #112\n" ++ // a
    "add   x2,  sp,  #1008\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul\n" ++
    // 16-18. g_w = g^2 -> sp+624, e_w = e^2 -> sp+752, state.y = REDC(g_w - 3*e_w)
    "add   x0,  sp,  #624\n" ++
    "add   x1,  sp,  #432\n" ++
    "mov   x2,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_sqr_wide\n" ++
    "add   x0,  sp,  #752\n" ++
    "add   x1,  sp,  #304\n" ++
    "mov   x2,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_sqr_wide\n" ++
    "add   x0,  x27, #64\n" ++
    "add   x1,  sp,  #624\n" ++
    "add   x2,  sp,  #752\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_wide_sub3_same\n" ++
    // 19. state.z = b * h
    "add   x0,  x27, #128\n" ++
    "add   x1,  sp,  #176\n" ++
    "add   x2,  sp,  #496\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul\n" ++
    // 20-21. out_line.c0 = h * p_neg_y, out_line.c1 = j * p_3x
    "mov   x0,  x29\n" ++
    "add   x1,  sp,  #496\n" ++
    "ldr   x2,  [sp, #96]\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul_fp\n" ++
    "add   x0,  x29, #64\n" ++
    "add   x1,  sp,  #560\n" ++
    "ldr   x2,  [sp, #104]\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul_fp\n" ++
    // 22. return 1 iff state.z == 0
    "ldp   x0,  x1,  [x27, #128]\n" ++
    "ldp   x2,  x3,  [x27, #144]\n" ++
    "ldp   x4,  x5,  [x27, #160]\n" ++
    "ldp   x6,  x7,  [x27, #176]\n" ++
    "orr   x0,  x0,  x1\n" ++
    "orr   x2,  x2,  x3\n" ++
    "orr   x4,  x4,  x5\n" ++
    "orr   x6,  x6,  x7\n" ++
    "orr   x0,  x0,  x2\n" ++
    "orr   x4,  x4,  x6\n" ++
    "orr   x0,  x0,  x4\n" ++
    "cmp   x0,  #0\n" ++
    "cset  x0,  eq\n" ++
    "ldp   x29, x30, [sp, #80]\n" ++
    "ldp   x27, x28, [sp, #64]\n" ++
    "ldp   x25, x26, [sp, #48]\n" ++
    "ldp   x23, x24, [sp, #32]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp, #0]\n" ++
    "add   sp,  sp,  #1072\n" ++
    "ret\n" ++

    // 25. nf_bn254_g2_add_step_scaled(x0=state, x1=qx, x2=qy, x3=p_neg_x, x4=p_y, x5=out_line)
    // Returns 1 iff state.z == 0.
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_g2_add_step_scaled\n" ++
    sym_prefix ++ "nf_bn254_g2_add_step_scaled:\n" ++
    "sub   sp,  sp,  #960\n" ++
    "stp   x19, x20, [sp, #0]\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "stp   x23, x24, [sp, #32]\n" ++
    "stp   x25, x26, [sp, #48]\n" ++
    "stp   x27, x28, [sp, #64]\n" ++
    "stp   x29, x30, [sp, #80]\n" ++
    "mov   x27, x0\n" ++ // state
    "mov   x29, x5\n" ++ // out_line
    "stp   x1,  x2,  [sp, #96]\n" ++ // #96=qx, #104=qy
    "stp   x3,  x4,  [sp, #112]\n" ++ // #112=p_neg_x, #120=p_y
    load_tables("x28") ++
    // 1-2. theta = state.y - qy * state.z -> sp+128
    "add   x0,  sp,  #640\n" ++
    "mov   x1,  x2\n" ++
    "add   x2,  x27, #128\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul\n" ++
    "ldp   x0,  x1,  [x28, #32]\n" ++
    "ldp   x2,  x3,  [x28, #48]\n" ++
    "add   x19, sp,  #128\n" ++
    "add   x20, x27, #64\n" ++
    "add   x21, sp,  #640\n" ++
    fp_sub_lane("x19", "x20", "x21", "", ", #16") ++
    fp_sub_lane("x19", "x20", "x21", ", #32", ", #48") ++
    // 3-4. lambda = state.x - qx * state.z -> sp+192
    "add   x0,  sp,  #640\n" ++
    "ldr   x1,  [sp, #96]\n" ++
    "add   x2,  x27, #128\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul\n" ++
    "ldp   x0,  x1,  [x28, #32]\n" ++
    "ldp   x2,  x3,  [x28, #48]\n" ++
    "add   x19, sp,  #192\n" ++
    "mov   x20, x27\n" ++
    "add   x21, sp,  #640\n" ++
    fp_sub_lane("x19", "x20", "x21", "", ", #16") ++
    fp_sub_lane("x19", "x20", "x21", ", #32", ", #48") ++
    // 5-9. c = theta^2, d = lambda^2, e = lambda*d, f = z*c, g = x*d
    "add   x0,  sp,  #256\n" ++
    "add   x1,  sp,  #128\n" ++
    "mov   x2,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_sqr\n" ++
    "add   x0,  sp,  #320\n" ++
    "add   x1,  sp,  #192\n" ++
    "mov   x2,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_sqr\n" ++
    "add   x0,  sp,  #384\n" ++
    "add   x1,  sp,  #192\n" ++
    "add   x2,  sp,  #320\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul\n" ++
    "add   x0,  sp,  #448\n" ++
    "add   x1,  x27, #128\n" ++
    "add   x2,  sp,  #256\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul\n" ++
    "add   x0,  sp,  #512\n" ++
    "mov   x1,  x27\n" ++
    "add   x2,  sp,  #320\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul\n" ++
    // 10. h = e + f - 2*g -> sp+576
    "ldp   x0,  x1,  [x28, #32]\n" ++
    "ldp   x2,  x3,  [x28, #48]\n" ++
    "add   x19, sp,  #384\n" ++ // e
    "add   x20, sp,  #448\n" ++ // f
    "add   x21, sp,  #512\n" ++ // g
    "add   x22, sp,  #576\n" ++ // h
    fp_e_plus_f_sub_2g_lane("", ", #16") ++
    fp_e_plus_f_sub_2g_lane(", #32", ", #48") ++
    // 11. state.x = lambda * h
    "mov   x0,  x27\n" ++
    "add   x1,  sp,  #192\n" ++
    "add   x2,  sp,  #576\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul\n" ++
    // 12-15. tmp = g - h -> sp+640; state.y = REDC(theta*tmp - e*state.y)
    "ldp   x0,  x1,  [x28, #32]\n" ++
    "ldp   x2,  x3,  [x28, #48]\n" ++
    "add   x19, sp,  #640\n" ++
    "add   x20, sp,  #512\n" ++
    "add   x21, sp,  #576\n" ++
    fp_sub_lane("x19", "x20", "x21", "", ", #16") ++
    fp_sub_lane("x19", "x20", "x21", ", #32", ", #48") ++
    "add   x0,  sp,  #704\n" ++
    "add   x1,  sp,  #128\n" ++
    "add   x2,  sp,  #640\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    "add   x0,  sp,  #832\n" ++
    "add   x1,  sp,  #384\n" ++
    "add   x2,  x27, #64\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    "add   x0,  x27, #64\n" ++
    "add   x1,  sp,  #704\n" ++
    "add   x2,  sp,  #832\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_wide_sub_reduce\n" ++
    // 16. state.z = state.z * e
    "add   x0,  x27, #128\n" ++
    "add   x1,  x27, #128\n" ++
    "add   x2,  sp,  #384\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul\n" ++
    // 17-21. out_line.c0 = lambda*p_y, c1 = theta*p_neg_x, c2 = REDC(theta*qx - lambda*qy)
    "mov   x0,  x29\n" ++
    "add   x1,  sp,  #192\n" ++
    "ldr   x2,  [sp, #120]\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul_fp\n" ++
    "add   x0,  x29, #64\n" ++
    "add   x1,  sp,  #128\n" ++
    "ldr   x2,  [sp, #112]\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul_fp\n" ++
    "add   x0,  sp,  #704\n" ++
    "add   x1,  sp,  #128\n" ++
    "ldr   x2,  [sp, #96]\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    "add   x0,  sp,  #832\n" ++
    "add   x1,  sp,  #192\n" ++
    "ldr   x2,  [sp, #104]\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    "add   x0,  x29, #128\n" ++
    "add   x1,  sp,  #704\n" ++
    "add   x2,  sp,  #832\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_wide_sub_reduce\n" ++
    // 22. return 1 iff state.z == 0
    "ldp   x0,  x1,  [x27, #128]\n" ++
    "ldp   x2,  x3,  [x27, #144]\n" ++
    "ldp   x4,  x5,  [x27, #160]\n" ++
    "ldp   x6,  x7,  [x27, #176]\n" ++
    "orr   x0,  x0,  x1\n" ++
    "orr   x2,  x2,  x3\n" ++
    "orr   x4,  x4,  x5\n" ++
    "orr   x6,  x6,  x7\n" ++
    "orr   x0,  x0,  x2\n" ++
    "orr   x4,  x4,  x6\n" ++
    "orr   x0,  x0,  x4\n" ++
    "cmp   x0,  #0\n" ++
    "cset  x0,  eq\n" ++
    "ldp   x29, x30, [sp, #80]\n" ++
    "ldp   x27, x28, [sp, #64]\n" ++
    "ldp   x25, x26, [sp, #48]\n" ++
    "ldp   x23, x24, [sp, #32]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp, #0]\n" ++
    "add   sp,  sp,  #960\n" ++
    "ret\n" ++

    // 26. nf_bn254_g2_add_line_only_scaled(x0=state, x1=qx, x2=qy, x3=p_neg_x, x4=p_y, x5=out)
    // Computes only the G1-scaled addition line without updating state (final Frobenius step).
    ".p2align 4\n" ++
    ".globl " ++ sym_prefix ++ "nf_bn254_g2_add_line_only_scaled\n" ++
    sym_prefix ++ "nf_bn254_g2_add_line_only_scaled:\n" ++
    "sub   sp,  sp,  #576\n" ++
    "stp   x19, x20, [sp, #0]\n" ++
    "stp   x21, x22, [sp, #16]\n" ++
    "stp   x23, x24, [sp, #32]\n" ++
    "stp   x25, x26, [sp, #48]\n" ++
    "stp   x27, x28, [sp, #64]\n" ++
    "stp   x29, x30, [sp, #80]\n" ++
    "mov   x27, x0\n" ++ // state
    "mov   x29, x5\n" ++ // out_line
    "stp   x1,  x2,  [sp, #96]\n" ++ // #96=qx, #104=qy
    "stp   x3,  x4,  [sp, #112]\n" ++ // #112=p_neg_x, #120=p_y
    load_tables("x28") ++
    "add   x0,  sp,  #256\n" ++
    "mov   x1,  x2\n" ++
    "add   x2,  x27, #128\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul\n" ++
    "ldp   x0,  x1,  [x28, #32]\n" ++
    "ldp   x2,  x3,  [x28, #48]\n" ++
    "add   x19, sp,  #128\n" ++ // theta
    "add   x20, x27, #64\n" ++
    "add   x21, sp,  #256\n" ++
    fp_sub_lane("x19", "x20", "x21", "", ", #16") ++
    fp_sub_lane("x19", "x20", "x21", ", #32", ", #48") ++
    "add   x0,  sp,  #256\n" ++
    "ldr   x1,  [sp, #96]\n" ++
    "add   x2,  x27, #128\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul\n" ++
    "ldp   x0,  x1,  [x28, #32]\n" ++
    "ldp   x2,  x3,  [x28, #48]\n" ++
    "add   x19, sp,  #192\n" ++ // lambda
    "mov   x20, x27\n" ++
    "add   x21, sp,  #256\n" ++
    fp_sub_lane("x19", "x20", "x21", "", ", #16") ++
    fp_sub_lane("x19", "x20", "x21", ", #32", ", #48") ++
    "mov   x0,  x29\n" ++
    "add   x1,  sp,  #192\n" ++
    "ldr   x2,  [sp, #120]\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul_fp\n" ++
    "add   x0,  x29, #64\n" ++
    "add   x1,  sp,  #128\n" ++
    "ldr   x2,  [sp, #112]\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_fp2_mul_fp\n" ++
    "add   x0,  sp,  #320\n" ++
    "add   x1,  sp,  #128\n" ++
    "ldr   x2,  [sp, #96]\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    "add   x0,  sp,  #448\n" ++
    "add   x1,  sp,  #192\n" ++
    "ldr   x2,  [sp, #104]\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_mul_raw\n" ++
    "add   x0,  x29, #128\n" ++
    "add   x1,  sp,  #320\n" ++
    "add   x2,  sp,  #448\n" ++
    "mov   x3,  x28\n" ++
    "bl    " ++ sym_prefix ++ "nf_bn254_int_wide_sub_reduce\n" ++
    "ldp   x29, x30, [sp, #80]\n" ++
    "ldp   x27, x28, [sp, #64]\n" ++
    "ldp   x25, x26, [sp, #48]\n" ++
    "ldp   x23, x24, [sp, #32]\n" ++
    "ldp   x21, x22, [sp, #16]\n" ++
    "ldp   x19, x20, [sp, #0]\n" ++
    "add   sp,  sp,  #576\n" ++
    "ret\n";

const impl = struct {
    export const nf_bn254_tables: Tables align(16) = build_tables();

    comptime {
        asm (asm_part_basic ++ asm_part_wide ++ asm_part_reduce ++ asm_part_fused ++
                asm_part_fp6_fused ++ asm_part_g2_fused);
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
    extern fn nf_bn254_fp12_cyc_sqr(out: *Fp12, a: *const Fp12) void;
    extern fn nf_bn254_fp6_add(out: *Fp6, a: *const Fp6, b: *const Fp6) void;
    extern fn nf_bn254_fp6_add_xi_v(out: *Fp6, a: *const Fp6, b: *const Fp6) void;
    extern fn nf_bn254_fp12_finish_mul(
        out: *Fp12,
        t0: *const Fp6Wide,
        t1: *const Fp6Wide,
        cross: *const Fp6Wide,
    ) void;
    extern fn nf_bn254_fp12_finish_sqr(
        out: *Fp12,
        mixed: *const Fp6Wide,
        prod: *const Fp6Wide,
    ) void;
    extern fn nf_bn254_fp6_mul_wide(out: *Fp6Wide, a: *const Fp6, b: *const Fp6) void;
    extern fn nf_bn254_fp6_mul_by_01_wide(
        out: *Fp6Wide,
        a: *const Fp6,
        b0: *const Fp2,
        b1: *const Fp2,
    ) void;
    extern fn nf_bn254_fp12_mul_lines(
        out: *Fp12,
        a0: *const Fp2,
        a3: *const Fp2,
        a4: *const Fp2,
        b0: *const Fp2,
        b3: *const Fp2,
        b4: *const Fp2,
    ) void;
    extern fn nf_bn254_g2_double_step_scaled(
        state: *G2Accumulator,
        out_line: *G2Line,
        p_neg_y: *const Fp,
        p_3x: *const Fp,
    ) u64;
    extern fn nf_bn254_g2_add_step_scaled(
        state: *G2Accumulator,
        q_x: *const Fp2,
        q_y: *const Fp2,
        p_neg_x: *const Fp,
        p_y: *const Fp,
        out_line: *G2Line,
    ) u64;
    extern fn nf_bn254_g2_add_line_only_scaled(
        state: *const G2Accumulator,
        q_x: *const Fp2,
        q_y: *const Fp2,
        p_neg_x: *const Fp,
        p_y: *const Fp,
        out_line: *G2Line,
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

pub const G2Accumulator = struct {
    x: Fp2,
    y: Fp2,
    z: Fp2,
};

pub const G2Line = struct {
    c0: Fp2,
    c1: Fp2,
    c2: Fp2,
};

comptime {
    assert(@sizeOf(G2Accumulator) == 192);
    assert(@offsetOf(G2Accumulator, "y") == 64);
    assert(@offsetOf(G2Accumulator, "z") == 128);
    assert(@sizeOf(G2Line) == 192);
    assert(@offsetOf(G2Line, "c1") == 64);
    assert(@offsetOf(G2Line, "c2") == 128);
}

pub inline fn fp2_mul(a: *const Fp2, b: *const Fp2) Fp2 {
    assert(supported);
    assert(a.c0.raw_u256() < bn_p and a.c1.raw_u256() < bn_p);
    var out: Fp2 = undefined;
    impl.nf_bn254_fp2_mul(&out, a, b);
    return out;
}

pub inline fn fp2_sqr(a: *const Fp2) Fp2 {
    assert(supported);
    assert(a.c0.raw_u256() < bn_p and a.c1.raw_u256() < bn_p);
    var out: Fp2 = undefined;
    impl.nf_bn254_fp2_sqr(&out, a);
    return out;
}

pub inline fn fp2_mul_fp(a: *const Fp2, s: *const Fp) Fp2 {
    assert(supported);
    assert(s.raw_u256() < bn_p);
    var out: Fp2 = undefined;
    impl.nf_bn254_fp2_mul_fp(&out, a, s);
    return out;
}

pub inline fn fp2_reduce(w: *const Fp2.Wide) Fp2 {
    assert(supported);
    assert(w.c0 < Fp.modulus_wide and w.c1 < Fp.modulus_wide);
    var out: Fp2 = undefined;
    impl.nf_bn254_fp2_reduce(&out, w);
    return out;
}

pub inline fn fp2_mul_sub(a: *const Fp2, b: *const Fp2, c: *const Fp2, d: *const Fp2) Fp2 {
    assert(supported);
    assert(a.c0.raw_u256() < bn_p and c.c0.raw_u256() < bn_p);
    var ab: Fp2.Wide = undefined;
    var cd: Fp2.Wide = undefined;
    var out: Fp2 = undefined;
    impl.nf_bn254_fp2_mul_raw(&ab, a, b);
    impl.nf_bn254_fp2_mul_raw(&cd, c, d);
    impl.nf_bn254_fp2_wide_sub_reduce(&out, &ab, &cd);
    return out;
}

pub inline fn fp2_sqr_sub_3sqr(a: *const Fp2, b: *const Fp2) Fp2 {
    assert(supported);
    assert(a.c0.raw_u256() < bn_p and b.c0.raw_u256() < bn_p);
    var a2: Fp2.Wide = undefined;
    var b2: Fp2.Wide = undefined;
    var b2_x2: Fp2.Wide = undefined;
    var b2_x3: Fp2.Wide = undefined;
    var out: Fp2 = undefined;
    impl.nf_bn254_fp2_sqr_wide(&a2, a);
    impl.nf_bn254_fp2_sqr_wide(&b2, b);
    impl.nf_bn254_fp2_wide_add(&b2_x2, &b2, &b2);
    impl.nf_bn254_fp2_wide_add(&b2_x3, &b2_x2, &b2);
    impl.nf_bn254_fp2_wide_sub_reduce(&out, &a2, &b2_x3);
    return out;
}

pub inline fn fp6_mul_wide(out: *Fp6Wide, a: *const Fp6, b: *const Fp6) void {
    assert(supported);
    assert(a.c0.c0.raw_u256() < bn_p and b.c0.c0.raw_u256() < bn_p);
    impl.nf_bn254_fp6_mul_wide(out, a, b);
}

pub inline fn fp6_mul_by_01_wide(
    out: *Fp6Wide,
    a: *const Fp6,
    b0: *const Fp2,
    b1: *const Fp2,
) void {
    assert(supported);
    assert(a.c0.c0.raw_u256() < bn_p and b0.c0.raw_u256() < bn_p);
    impl.nf_bn254_fp6_mul_by_01_wide(out, a, b0, b1);
}

pub fn fp6_mul_into(out: *Fp6, a: *const Fp6, b: *const Fp6) void {
    assert(supported);
    assert(a.c0.c0.raw_u256() < bn_p and b.c0.c0.raw_u256() < bn_p);
    var wide: Fp6Wide = undefined;
    impl.nf_bn254_fp6_mul_wide(&wide, a, b);
    impl.nf_bn254_fp2_reduce(&out.c0, &wide.c0);
    impl.nf_bn254_fp2_reduce(&out.c1, &wide.c1);
    impl.nf_bn254_fp2_reduce(&out.c2, &wide.c2);
}

pub fn fp6_mul_by_01_into(out: *Fp6, a: *const Fp6, b0: *const Fp2, b1: *const Fp2) void {
    assert(supported);
    assert(a.c0.c0.raw_u256() < bn_p and b0.c0.raw_u256() < bn_p);
    var wide: Fp6Wide = undefined;
    impl.nf_bn254_fp6_mul_by_01_wide(&wide, a, b0, b1);
    impl.nf_bn254_fp2_reduce(&out.c0, &wide.c0);
    impl.nf_bn254_fp2_reduce(&out.c1, &wide.c1);
    impl.nf_bn254_fp2_reduce(&out.c2, &wide.c2);
}

pub fn fp12_mul_into(out: *Fp12, a: *const Fp12, b: *const Fp12) void {
    assert(supported);
    assert(a.c0.c0.c0.raw_u256() < bn_p and b.c0.c0.c0.raw_u256() < bn_p);
    var t0: Fp6Wide = undefined;
    var t1: Fp6Wide = undefined;
    var cross: Fp6Wide = undefined;
    var a_sum: Fp6 = undefined;
    var b_sum: Fp6 = undefined;
    impl.nf_bn254_fp6_mul_wide(&t0, &a.c0, &b.c0);
    impl.nf_bn254_fp6_mul_wide(&t1, &a.c1, &b.c1);
    impl.nf_bn254_fp6_add(&a_sum, &a.c0, &a.c1);
    impl.nf_bn254_fp6_add(&b_sum, &b.c0, &b.c1);
    impl.nf_bn254_fp6_mul_wide(&cross, &a_sum, &b_sum);
    impl.nf_bn254_fp12_finish_mul(out, &t0, &t1, &cross);
}

pub fn fp12_square_into(out: *Fp12, a: *const Fp12) void {
    assert(supported);
    assert(a.c0.c0.c0.raw_u256() < bn_p and a.c1.c0.c0.raw_u256() < bn_p);
    var prod: Fp6Wide = undefined;
    var mixed: Fp6Wide = undefined;
    var a_sum: Fp6 = undefined;
    var a_mix: Fp6 = undefined;
    impl.nf_bn254_fp6_mul_wide(&prod, &a.c0, &a.c1);
    impl.nf_bn254_fp6_add(&a_sum, &a.c0, &a.c1);
    impl.nf_bn254_fp6_add_xi_v(&a_mix, &a.c0, &a.c1);
    impl.nf_bn254_fp6_mul_wide(&mixed, &a_sum, &a_mix);
    impl.nf_bn254_fp12_finish_sqr(out, &mixed, &prod);
}

pub fn fp12_mul_by_01234_into(out: *Fp12, a: *const Fp12, b: *const Fp12) void {
    assert(supported);
    assert(b.c1.c2.is_zero());
    var t0: Fp6Wide = undefined;
    var t1: Fp6Wide = undefined;
    var cross: Fp6Wide = undefined;
    var a_sum: Fp6 = undefined;
    impl.nf_bn254_fp6_mul_wide(&t0, &a.c0, &b.c0);
    impl.nf_bn254_fp6_mul_by_01_wide(&t1, &a.c1, &b.c1.c0, &b.c1.c1);
    impl.nf_bn254_fp6_add(&a_sum, &a.c0, &a.c1);
    const b_sum: Fp6 = .{
        .c0 = b.c0.c0.add(b.c1.c0),
        .c1 = b.c0.c1.add(b.c1.c1),
        .c2 = b.c0.c2,
    };
    impl.nf_bn254_fp6_mul_wide(&cross, &a_sum, &b_sum);
    impl.nf_bn254_fp12_finish_mul(out, &t0, &t1, &cross);
}

pub fn fp12_mul_by_034_into(
    out: *Fp12,
    a: *const Fp12,
    d0: *const Fp2,
    d3: *const Fp2,
    d4: *const Fp2,
) void {
    assert(supported);
    assert(d0.c0.raw_u256() < bn_p and d3.c0.raw_u256() < bn_p);
    var t0: Fp6Wide = undefined;
    var t1: Fp6Wide = undefined;
    var cross: Fp6Wide = undefined;
    var a_sum: Fp6 = undefined;
    impl.nf_bn254_fp2_mul_raw(&t0.c0, &a.c0.c0, d0);
    impl.nf_bn254_fp2_mul_raw(&t0.c1, &a.c0.c1, d0);
    impl.nf_bn254_fp2_mul_raw(&t0.c2, &a.c0.c2, d0);
    impl.nf_bn254_fp6_mul_by_01_wide(&t1, &a.c1, d3, d4);
    impl.nf_bn254_fp6_add(&a_sum, &a.c0, &a.c1);
    const d03 = d0.add(d3.*);
    impl.nf_bn254_fp6_mul_by_01_wide(&cross, &a_sum, &d03, d4);
    impl.nf_bn254_fp12_finish_mul(out, &t0, &t1, &cross);
}

pub inline fn fp12_mul_lines_into(
    out: *Fp12,
    a0: *const Fp2,
    a3: *const Fp2,
    a4: *const Fp2,
    b0: *const Fp2,
    b3: *const Fp2,
    b4: *const Fp2,
) void {
    assert(supported);
    assert(a0.c0.raw_u256() < bn_p and b0.c0.raw_u256() < bn_p);
    impl.nf_bn254_fp12_mul_lines(out, a0, a3, a4, b0, b3, b4);
}

pub inline fn fp12_cyclotomic_square_into(out: *Fp12, a: *const Fp12) void {
    assert(supported);
    assert(a.c0.c0.c0.raw_u256() < bn_p and a.c1.c0.c0.raw_u256() < bn_p);
    impl.nf_bn254_fp12_cyc_sqr(out, a);
}

pub inline fn g2_double_step_scaled(
    state: *G2Accumulator,
    out_line: *G2Line,
    p_neg_y: *const Fp,
    p_3x: *const Fp,
) bool {
    assert(supported);
    assert(p_neg_y.raw_u256() < bn_p and p_3x.raw_u256() < bn_p);
    return impl.nf_bn254_g2_double_step_scaled(state, out_line, p_neg_y, p_3x) != 0;
}

pub inline fn g2_add_step_scaled(
    state: *G2Accumulator,
    q_x: *const Fp2,
    q_y: *const Fp2,
    p_neg_x: *const Fp,
    p_y: *const Fp,
    out_line: *G2Line,
) bool {
    assert(supported);
    assert(p_neg_x.raw_u256() < bn_p and p_y.raw_u256() < bn_p);
    return impl.nf_bn254_g2_add_step_scaled(state, q_x, q_y, p_neg_x, p_y, out_line) != 0;
}

pub inline fn g2_add_line_only_scaled(
    state: *const G2Accumulator,
    q_x: *const Fp2,
    q_y: *const Fp2,
    p_neg_x: *const Fp,
    p_y: *const Fp,
    out_line: *G2Line,
) void {
    assert(supported);
    assert(p_neg_x.raw_u256() < bn_p and p_y.raw_u256() < bn_p);
    impl.nf_bn254_g2_add_line_only_scaled(state, q_x, q_y, p_neg_x, p_y, out_line);
}

pub inline fn fp6_mul(a: *const Fp6, b: *const Fp6) Fp6 {
    var out: Fp6 = undefined;
    fp6_mul_into(&out, a, b);
    return out;
}

pub inline fn fp6_mul_by_01(a: *const Fp6, b0: *const Fp2, b1: *const Fp2) Fp6 {
    var out: Fp6 = undefined;
    fp6_mul_by_01_into(&out, a, b0, b1);
    return out;
}

pub inline fn fp12_mul(a: *const Fp12, b: *const Fp12) Fp12 {
    var out: Fp12 = undefined;
    fp12_mul_into(&out, a, b);
    return out;
}

pub inline fn fp12_square(a: *const Fp12) Fp12 {
    var out: Fp12 = undefined;
    fp12_square_into(&out, a);
    return out;
}

pub inline fn fp12_mul_by_01234(a: *const Fp12, b: *const Fp12) Fp12 {
    var out: Fp12 = undefined;
    fp12_mul_by_01234_into(&out, a, b);
    return out;
}

pub inline fn fp12_mul_by_034(a: *const Fp12, d0: *const Fp2, d3: *const Fp2, d4: *const Fp2) Fp12 {
    var out: Fp12 = undefined;
    fp12_mul_by_034_into(&out, a, d0, d3, d4);
    return out;
}

pub inline fn fp12_mul_lines(
    a0: *const Fp2,
    a3: *const Fp2,
    a4: *const Fp2,
    b0: *const Fp2,
    b3: *const Fp2,
    b4: *const Fp2,
) Fp12 {
    var out: Fp12 = undefined;
    fp12_mul_lines_into(&out, a0, a3, a4, b0, b3, b4);
    return out;
}

pub inline fn fp12_cyclotomic_square(a: *const Fp12) Fp12 {
    var out: Fp12 = undefined;
    fp12_cyclotomic_square_into(&out, a);
    return out;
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
        try testing.expect(fp2_mul(&a2, &b2).eql(Fp2.mul_wide(a2, b2).reduce()));
        try testing.expect(fp2_sqr(&a2).eql(fp2_mul(&a2, &a2)));
        try testing.expect(fp2_mul_fp(&a2, &s).eql(.{ .c0 = a2.c0.mul(s), .c1 = a2.c1.mul(s) }));
        try testing.expect(
            fp2_mul_sub(&a2, &b2, &c2, &d2).eql(fp2_mul(&a2, &b2).sub(fp2_mul(&c2, &d2))),
        );
        const sq_ref = fp2_sqr(&a2).sub(fp2_sqr(&b2).double().add(fp2_sqr(&b2)));
        try testing.expect(fp2_sqr_sub_3sqr(&a2, &b2).eql(sq_ref));

        const a6 = random_fp6(&prng);
        const b6 = random_fp6(&prng);
        try testing.expect(fp6_mul(&a6, &b6).eql(fp6_mul(&b6, &a6)));
        const sp6: Fp6 = .{ .c0 = b6.c0, .c1 = b6.c1, .c2 = .zero };
        try testing.expect(fp6_mul_by_01(&a6, &b6.c0, &b6.c1).eql(fp6_mul(&a6, &sp6)));

        const a12 = random_fp12(&prng);
        const b12 = random_fp12(&prng);
        try testing.expect(fp12_mul(&a12, &b12).eql(fp12_mul(&b12, &a12)));
        try testing.expect(fp12_square(&a12).eql(fp12_mul(&a12, &a12)));
        const sp12: Fp12 = .{
            .c0 = .{ .c0 = a2, .c1 = .zero, .c2 = .zero },
            .c1 = .{ .c0 = b2, .c1 = c2, .c2 = .zero },
        };
        try testing.expect(fp12_mul_by_034(&a12, &a2, &b2, &c2).eql(fp12_mul(&a12, &sp12)));
        const l1: Fp12 = .{
            .c0 = .{ .c0 = a2, .c1 = .zero, .c2 = .zero },
            .c1 = .{ .c0 = b2, .c1 = c2, .c2 = .zero },
        };
        const l2: Fp12 = .{
            .c0 = .{ .c0 = d2, .c1 = .zero, .c2 = .zero },
            .c1 = .{ .c0 = a6.c0, .c1 = a6.c1, .c2 = .zero },
        };
        const lines = fp12_mul_lines(&a2, &b2, &c2, &d2, &a6.c0, &a6.c1);
        try testing.expect(lines.eql(fp12_mul(&l1, &l2)));
        try testing.expect(fp12_mul_by_01234(&a12, &lines).eql(fp12_mul(&a12, &lines)));

        var in_place = a12;
        fp12_square_into(&in_place, &in_place);
        try testing.expect(in_place.eql(fp12_square(&a12)));
        in_place = a12;
        fp12_mul_into(&in_place, &in_place, &b12);
        try testing.expect(in_place.eql(fp12_mul(&a12, &b12)));
        in_place = a12;
        fp12_mul_by_01234_into(&in_place, &in_place, &lines);
        try testing.expect(in_place.eql(fp12_mul_by_01234(&a12, &lines)));

        const t = a12.conjugate().mul(a12.inverse());
        const cyc = t.frobenius(2).mul(t);
        var cyc_ip = cyc;
        fp12_cyclotomic_square_into(&cyc_ip, &cyc_ip);
        try testing.expect(cyc_ip.eql(fp12_square(&cyc)));
    }
}

test "bn254 arm64_asm: g2 fused step kernels match pure-zig formulas" {
    if (!supported) return;
    const twist_b = Fp2.from_ints(
        0x2b149d40ceb8aaae81be18991be06ac3b5b4c5e559dbefa33267e6dc24a138e5,
        0x009713b03af0fed4cd2cafadeed8fdf4a74fa084e52d1852e4a2bd0685c315d2,
    );
    var prng = Prng.init(0x254_62a);
    for (0..64) |_| {
        const init_state: G2Accumulator = .{
            .x = random_fp2(&prng),
            .y = random_fp2(&prng),
            .z = random_fp2(&prng),
        };
        const qx = random_fp2(&prng);
        const qy = random_fp2(&prng);
        const px = Fp.from_int(prng.int(u256));
        const py = Fp.from_int(prng.int(u256));
        const p_neg_y = py.neg();
        const p_3x = px.double().add(px);
        const p_neg_x = px.neg();

        var st_dbl = init_state;
        var line_dbl: G2Line = undefined;
        const deg_dbl = g2_double_step_scaled(&st_dbl, &line_dbl, &p_neg_y, &p_3x);
        const a = init_state.x.mul(init_state.y).half();
        const b = init_state.y.square();
        const c = init_state.z.square();
        const e = twist_b.mul(c.double().add(c));
        const f = e.double().add(e);
        const g = b.add(f).half();
        const h = init_state.y.add(init_state.z).square().sub(b.add(c));
        const j = init_state.x.square();
        const e2 = e.square();
        const ref_dbl_x = a.mul(b.sub(f));
        const ref_dbl_y = g.square().sub(e2.double().add(e2));
        const ref_dbl_z = b.mul(h);
        try testing.expectEqual(ref_dbl_z.is_zero(), deg_dbl);
        try testing.expect(st_dbl.x.eql(ref_dbl_x));
        try testing.expect(st_dbl.y.eql(ref_dbl_y));
        try testing.expect(st_dbl.z.eql(ref_dbl_z));
        try testing.expect(line_dbl.c0.eql(h.mul_by_fp(p_neg_y)));
        try testing.expect(line_dbl.c1.eql(j.mul_by_fp(p_3x)));
        try testing.expect(line_dbl.c2.eql(e.sub(b)));

        var st_add = init_state;
        var line_add: G2Line = undefined;
        const deg_add = g2_add_step_scaled(&st_add, &qx, &qy, &p_neg_x, &py, &line_add);
        var line_only: G2Line = undefined;
        g2_add_line_only_scaled(&init_state, &qx, &qy, &p_neg_x, &py, &line_only);
        const theta = init_state.y.sub(qy.mul(init_state.z));
        const lambda = init_state.x.sub(qx.mul(init_state.z));
        const cc = theta.square();
        const dd = lambda.square();
        const ee = lambda.mul(dd);
        const ff = init_state.z.mul(cc);
        const gg = init_state.x.mul(dd);
        const hh = ee.add(ff).sub(gg.double());
        const ref_add_x = lambda.mul(hh);
        const ref_add_y = theta.mul(gg.sub(hh)).sub(ee.mul(init_state.y));
        const ref_add_z = init_state.z.mul(ee);
        const ref_c0 = lambda.mul_by_fp(py);
        const ref_c1 = theta.mul_by_fp(p_neg_x);
        const ref_c2 = theta.mul(qx).sub(lambda.mul(qy));
        try testing.expectEqual(ref_add_z.is_zero(), deg_add);
        try testing.expect(st_add.x.eql(ref_add_x));
        try testing.expect(st_add.y.eql(ref_add_y));
        try testing.expect(st_add.z.eql(ref_add_z));
        try testing.expect(line_add.c0.eql(ref_c0));
        try testing.expect(line_add.c1.eql(ref_c1));
        try testing.expect(line_add.c2.eql(ref_c2));
        try testing.expect(line_only.c0.eql(ref_c0));
        try testing.expect(line_only.c1.eql(ref_c1));
        try testing.expect(line_only.c2.eql(ref_c2));
    }
}
