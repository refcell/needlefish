//! Fast unsigned division and remainder for EVM words.
//!
//! LLVM lowers `u256 / u256` (and `%`, and the u512 MULMOD reduction) to a generic
//! bit-serial expansion that costs ~500 ns per operation on aarch64, which made DIV/MOD
//! the hottest path in arithmetic-heavy contracts. This is Knuth's algorithm D
//! (TAOCP 4.3.1) over 64-bit limbs, unrolled per divisor length. Each quotient digit
//! comes from x86-64's `divq`, or elsewhere from a Möller-Granlund 2-by-1 step with a
//! precomputed reciprocal. Both paths are differentially fuzzed against the builtin
//! operators below.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const fuzz = @import("../../testing/fuzz.zig");
const Prng = @import("../../testing/prng.zig").Prng;

const limb_bits = 64;
const divisor_limbs_max = 256 / limb_bits;

pub fn DivRem(comptime T: type) type {
    return struct { quotient: T, remainder: u256 };
}

/// `a / b` and `a % b` for `b != 0`. `T` is `u256` or a wider dividend (u320 for
/// ADDMOD, u512 for MULMOD); the divisor is always a word.
pub inline fn div_rem(comptime T: type, a: T, b: u256) DivRem(T) {
    // Inlined so the paths' results stay in registers: called out of line, the 64-byte
    // result was assembled in a stack temporary from 8- and 16-byte stores and copied out with
    // 32-byte loads, which cannot be forwarded from them and stalled every division.
    return @call(.always_inline, div_rem_with, .{ hardware_divide, T, a, b });
}

/// x86-64 divides 128 by 64 bits in one instruction, which on current cores (Ice Lake and
/// later, Zen 3 and later) costs less than computing a reciprocal for the few digits an
/// EVM word has. Elsewhere each digit is a Möller-Granlund 2-by-1 step.
const hardware_divide = builtin.cpu.arch == .x86_64 and builtin.zig_backend == .stage2_llvm;

fn div_rem_with(comptime hardware: bool, comptime T: type, a: T, b: u256) DivRem(T) {
    comptime assert(@bitSizeOf(T) % limb_bits == 0);
    comptime assert(@bitSizeOf(T) >= 256);
    assert(b != 0);
    if (a < b) return .{ .quotient = 0, .remainder = @intCast(a) };
    if (a <= std.math.maxInt(u64)) {
        // b <= a, so both fit in a machine word.
        const x: u64 = @intCast(a);
        const y: u64 = @intCast(b);
        return .{ .quotient = x / y, .remainder = x % y };
    }
    if (b & (b - 1) == 0) {
        const shift: std.math.Log2Int(T) = @intCast(@ctz(b));
        return .{
            .quotient = a >> shift,
            .remainder = @intCast(a & @as(T, b - 1)),
        };
    }
    if (T != u256 and a <= std.math.maxInt(u256)) {
        // Most ADDMOD and MULMOD dividends fit a word: skip the wide limb loops.
        const word: u256 = @intCast(a);
        const narrow = @call(.always_inline, div_rem_with, .{ hardware, u256, word, b });
        return .{ .quotient = narrow.quotient, .remainder = narrow.remainder };
    }
    const dividend_limbs = limbs_of(T, a);
    const divisor_limbs = limbs_of(u256, b);
    assert(dividend_limbs >= divisor_limbs);
    return switch (divisor_limbs) {
        1 => div_rem_single(hardware, T, a, dividend_limbs, @intCast(b)),
        inline 2, 3, 4 => |n| div_rem_knuth(hardware, T, n, a, dividend_limbs, b),
        else => unreachable,
    };
}

pub inline fn div(a: u256, b: u256) u256 {
    if (b == 0) return 0;
    if (a < b) return 0;
    const al = to_limbs(u256, a);
    const bl = to_limbs(u256, b);
    if ((bl[1] | bl[2] | bl[3]) == 0) {
        if ((al[2] | al[3]) == 0) {
            const q = div_u128_by_u64(al[1], al[0], bl[0]);
            return @bitCast([4]u64{ q.q0, q.q1, 0, 0 });
        }
        return @bitCast(div_u256_by_u64_quotient(al, bl[0]));
    }
    if ((bl[2] | bl[3]) == 0 and al[3] == 0) {
        if (al[2] == 0) return div_u128_by_u128(al[0], al[1], bl[0], bl[1]);
        const q = div_u192_by_u128(al[0], al[1], al[2], bl[0], bl[1]);
        return @bitCast([4]u64{ q.q0, q.q1, 0, 0 });
    }
    return @call(.never_inline, div_wide_knuth, .{ a, b });
}

noinline fn div_wide_knuth(a: u256, b: u256) u256 {
    return div_rem(u256, a, b).quotient;
}

pub inline fn rem(a: u256, b: u256) u256 {
    if (b == 0) return 0;
    return div_rem(u256, a, b).remainder;
}

/// The full 512-bit product as a 4x4-limb schoolbook multiply (16 64x64->128 products;
/// the generic `u512 * u512` lowering multiplies wider than needed).
pub fn wide_mul(a: u256, b: u256) u512 {
    const a_limbs = to_limbs(u256, a);
    const b_limbs = to_limbs(u256, b);
    var result: [8]u64 = @splat(0);
    for (0..4) |i| {
        var carry: u64 = 0;
        for (0..4) |j| {
            const t = @as(u128, a_limbs[i]) * b_limbs[j] + result[i + j] + carry;
            result[i + j] = @truncate(t);
            carry = @truncate(t >> 64);
        }
        result[i + 4] = carry;
    }
    return @bitCast(result);
}

/// `x mod (2^256 - 1)`: 2^256 is congruent to 1, so fold the high word onto the low one.
pub fn reduce_all_ones(x: u512) u256 {
    const all_ones: u256 = std.math.maxInt(u256);
    const sum = @addWithOverflow(@as(u256, @truncate(x)), @as(u256, @truncate(x >> 256)));
    // hi + lo <= 2^257 - 2, so with a carry the low word is at most 2^256 - 2.
    const folded = sum[0] + sum[1];
    return if (folded == all_ones) 0 else folded;
}

/// Number of significant 64-bit limbs in `x` (at least one).
fn limbs_of(comptime T: type, x: T) u32 {
    const bits: u32 = @bitSizeOf(T) - @clz(x);
    return @max(1, (bits + limb_bits - 1) / limb_bits);
}

inline fn limb(x: anytype, index: u32) u64 {
    const T = @TypeOf(x);
    assert(index < @bitSizeOf(T) / limb_bits);
    return @truncate(x >> @intCast(index * limb_bits));
}

/// 11-bit seeds for the reciprocal: 0x7fd00 / (256 + i), indexed by the divisor's top 9 bits.
const reciprocal_table: [256]u16 = table: {
    var table: [256]u16 = undefined;
    for (&table, 0..) |*item, index| item.* = @intCast(0x7fd00 / (256 + index));
    break :table table;
};

inline fn high_product(a: u64, b: u64) u64 {
    return @truncate((@as(u128, a) * b) >> 64);
}

/// Möller-Granlund reciprocal of a normalized divisor: floor((2^128 - 1) / d) - 2^64.
/// Table seed plus Newton steps (algorithm 2 of the paper, as in intx) instead of a
/// software 128-bit division.
inline fn reciprocal(d: u64) u64 {
    assert(d >> 63 == 1);
    const d9 = d >> 55;
    const v0: u64 = reciprocal_table[d9 - 256];
    assert(v0 >= 1024 and v0 <= 2045);
    const d40 = (d >> 24) + 1;
    const v1 = (v0 << 11) -% @as(u64, @as(u32, @truncate((v0 *% v0 *% d40) >> 40))) -% 1;
    const v2 = (v1 << 13) +% ((v1 *% ((1 << 60) -% v1 *% d40)) >> 47);
    const d0 = d & 1;
    const d63 = (d >> 1) + d0;
    const e = ((v2 >> 1) & (0 -% d0)) -% v2 *% d63;
    const v3 = (high_product(v2, e) >> 1) +% (v2 << 31);
    const product = @as(u128, v3) * d +% d;
    const v4 = v3 -% @as(u64, @truncate(product >> 64)) -% d;
    return v4;
}

const QuotientRemainder = struct { quotient: u64, remainder: u64 };

/// Divide `high:low` by the normalized `d` (high < d) with two multiplications
/// ("Improved division by invariant integers", Möller and Granlund, algorithm 4).
inline fn div_2by1(high: u64, low: u64, d: u64, v: u64) QuotientRemainder {
    assert(high < d);
    const product = @as(u128, v) * high +% ((@as(u128, high) << 64) | low);
    var quotient: u64 = @as(u64, @truncate(product >> 64)) +% 1;
    var remainder: u64 = low -% quotient *% d;
    if (remainder > @as(u64, @truncate(product))) {
        quotient -%= 1;
        remainder +%= d;
    }
    if (remainder >= d) {
        quotient += 1;
        remainder -= d;
    }
    return .{ .quotient = quotient, .remainder = remainder };
}

pub const DivRem128 = struct { q1: u64, q0: u64, r: u64 };

/// Fast `u128 / u64` division using Möller-Granlund 2-by-1 without `u320` normalization.
pub inline fn div_rem_u128_by_u64(hi: u64, lo: u64, d: u64) DivRem128 {
    assert(d != 0);
    if (hi == 0) {
        const q0 = lo / d;
        return .{ .q1 = 0, .q0 = q0, .r = lo - q0 * d };
    }
    if (d <= std.math.maxInt(u32)) {
        var q1: u64 = 0;
        var r_hi: u64 = hi;
        if (r_hi >= d) {
            @branchHint(.unlikely);
            q1 = r_hi / d;
            r_hi -= q1 * d;
        }
        const t1 = (r_hi << 32) | (lo >> 32);
        const q_hi = t1 / d;
        const r1 = t1 - q_hi * d;
        const t0 = (r1 << 32) | (lo & 0xFFFF_FFFF);
        const q_lo = t0 / d;
        return .{ .q1 = q1, .q0 = (q_hi << 32) | q_lo, .r = t0 - q_lo * d };
    }
    var q1: u64 = 0;
    var rem_hi: u64 = hi;
    if (rem_hi >= d) {
        @branchHint(.unlikely);
        q1 = rem_hi / d;
        rem_hi -= q1 * d;
    }
    const shift: u6 = @intCast(@clz(d));
    const dn = d << shift;
    const v = reciprocal_inline(dn);
    const nh = if (shift == 0)
        rem_hi
    else
        (rem_hi << shift) | (lo >> @intCast(@as(u7, 64) - shift));
    const nl = lo << shift;
    const qr = div_2by1(nh, nl, dn, v);
    return .{ .q1 = q1, .q0 = qr.quotient, .r = qr.remainder >> shift };
}

pub const DivRem256 = struct { q: [4]u64, r: u64 };

/// Fast `u256 / u64` division using one Möller-Granlund reciprocal (zero `compiler_rt` calls).
pub inline fn div_rem_u256_by_u64(limbs: [4]u64, d: u64) DivRem256 {
    assert(d != 0);
    if ((limbs[2] | limbs[3]) == 0) {
        const res = div_rem_u128_by_u64(limbs[1], limbs[0], d);
        return .{ .q = .{ res.q0, res.q1, 0, 0 }, .r = res.r };
    }
    const shift: u6 = @intCast(@clz(d));
    const dn = d << shift;
    const v = reciprocal_inline(dn);
    const rshift: u6 = if (shift == 0) 0 else @intCast(@as(u7, 64) - shift);
    const n4: u64 = if (shift == 0) 0 else limbs[3] >> rshift;
    const n3: u64 = if (shift == 0) limbs[3] else (limbs[3] << shift) | (limbs[2] >> rshift);
    const n2: u64 = if (shift == 0) limbs[2] else (limbs[2] << shift) | (limbs[1] >> rshift);
    const n1: u64 = if (shift == 0) limbs[1] else (limbs[1] << shift) | (limbs[0] >> rshift);
    const n0: u64 = limbs[0] << shift;
    var q3: u64 = 0;
    var carry: u64 = n3;
    if (limbs[3] != 0) {
        const s3 = div_2by1(n4, n3, dn, v);
        q3 = s3.quotient;
        carry = s3.remainder;
    }
    const s2 = div_2by1(carry, n2, dn, v);
    const s1 = div_2by1(s2.remainder, n1, dn, v);
    const s0 = div_2by1(s1.remainder, n0, dn, v);
    return .{ .q = .{ s0.quotient, s1.quotient, s2.quotient, q3 }, .r = s0.remainder >> shift };
}

pub const Div128 = struct { q1: u64, q0: u64 };

const Div3by2 = struct { quotient: u64, rem_hi: u64, rem_lo: u64 };

/// Single base-2^32 division step for `(hi * 2^32 + lo32) / dn` where `hi < dn` and `dn >= 2^63`.
inline fn div_step_32(hi: u64, lo32: u32, dn: u64, d_hi: u64, d_lo: u64) QuotientRemainder {
    assert(hi < dn);
    assert(d_hi >= (@as(u64, 1) << 31));
    var q = hi / d_hi;
    if (q < (@as(u64, 1) << 32)) {
        var r = ((hi -% q *% d_hi) << 32) | lo32;
        const p = q *% d_lo;
        if (r < p) {
            q -= 1;
            const add1 = @addWithOverflow(r -% p, dn);
            r = add1[0];
            if (add1[1] == 0) {
                q -= 1;
                r +%= dn;
            }
        } else {
            r -= p;
        }
        return .{ .quotient = q, .remainder = r };
    } else {
        @branchHint(.unlikely);
        q = (@as(u64, 1) << 32) - 1;
        const num: u128 = (@as(u128, hi) << 32) | lo32;
        var prod: u128 = @as(u128, q) * dn;
        if (prod > num) {
            q -= 1;
            prod -= dn;
        }
        return .{ .quotient = q, .remainder = @intCast(num - prod) };
    }
}

/// Exact quotient and remainder of `(un_hi * 2^64 + un_lo) / dn` for normalized `dn >= 2^63`,
/// `un_hi < dn`. Uses 1 hardware `udiv` when `q < 2^32`, else 2 hardware `udiv`s.
inline fn div_2by1_udiv_norm_qr(un_hi: u64, un_lo: u64, dn: u64) QuotientRemainder {
    assert(dn >> 63 == 1);
    assert(un_hi < dn);
    const d_hi = dn >> 32;
    const d_lo: u64 = @as(u32, @truncate(dn));
    const lo32: u32 = @truncate(un_lo);
    if (un_hi < d_hi) {
        const r1 = (un_hi << 32) | (un_lo >> 32);
        return div_step_32(r1, lo32, dn, d_hi, d_lo);
    }
    const s1 = div_step_32(un_hi, @truncate(un_lo >> 32), dn, d_hi, d_lo);
    const s0 = div_step_32(s1.remainder, lo32, dn, d_hi, d_lo);
    return .{ .quotient = (s1.quotient << 32) | s0.quotient, .remainder = s0.remainder };
}

/// Exact quotient of `(un_hi * 2^64 + un_lo) / dn` for normalized `dn >= 2^63`, `un_hi < dn`.
inline fn div_2by1_udiv_norm(un_hi: u64, un_lo: u64, dn: u64) u64 {
    return div_2by1_udiv_norm_qr(un_hi, un_lo, dn).quotient;
}

/// Exact normalized 3-by-2 Knuth D3 step `(un2:un1:un0) / (vn1:vn0)` for `vn1 >= 2^63` and
/// `(un2:un1) < (vn1:vn0)`, using a single 64x64->128 multiply instead of 192-bit products.
inline fn div_3by2_knuth_norm(un2: u64, un1: u64, un0: u64, vn1: u64, vn0: u64) Div3by2 {
    assert(vn1 >> 63 == 1);
    assert(un2 < vn1 or (un2 == vn1 and un1 < vn0));
    const vn: u128 = (@as(u128, vn1) << 64) | vn0;
    var q: u64 = undefined;
    var r: u64 = undefined;
    if (un2 < vn1) {
        const qr = div_2by1_udiv_norm_qr(un2, un1, vn1);
        q = qr.quotient;
        r = qr.remainder;
    } else {
        @branchHint(.unlikely);
        q = std.math.maxInt(u64);
        const r_wide: u128 = @as(u128, un1) + vn1;
        if (r_wide >= (@as(u128, 1) << 64)) {
            const rhs_wrap: u128 = (@as(u128, @truncate(r_wide)) << 64) | un0;
            const rem_val: u128 = rhs_wrap -% @as(u128, q) * vn0;
            return .{
                .quotient = q,
                .rem_hi = @truncate(rem_val >> 64),
                .rem_lo = @truncate(rem_val),
            };
        }
        r = @intCast(r_wide);
    }
    const rhs: u128 = (@as(u128, r) << 64) | un0;
    const lhs: u128 = @as(u128, q) * vn0;
    var rem_val: u128 = undefined;
    if (lhs <= rhs) {
        rem_val = rhs - lhs;
    } else {
        const diff = lhs - rhs;
        q -= 1;
        if (diff <= vn) {
            rem_val = vn - diff;
        } else {
            q -= 1;
            rem_val = vn - (diff - vn);
        }
    }
    return .{ .quotient = q, .rem_hi = @truncate(rem_val >> 64), .rem_lo = @truncate(rem_val) };
}

/// Quotient of `(hi:lo) / d` when `0 < hi < d` and `d > maxInt(u32)`.
inline fn div_u128_lt_by_u64_wide(hi: u64, lo: u64, d: u64) u64 {
    assert(hi != 0 and hi < d);
    assert(d > std.math.maxInt(u32));
    const shift: u6 = @intCast(@clz(d));
    const dn = d << shift;
    const nh = if (shift == 0)
        hi
    else
        (hi << shift) | (lo >> @intCast(@as(u7, 64) - shift));
    return div_2by1_udiv_norm(nh, lo << shift, dn);
}

/// Pure-leaf quotient of `(hi:lo) / d` when `hi < d` (zero non-inline calls).
pub inline fn div_u128_lt_by_u64(hi: u64, lo: u64, d: u64) u64 {
    assert(d != 0 and hi < d);
    if (hi == 0) return lo / d;
    var a_hi = hi;
    var a_lo = lo;
    var d_cur = d;
    if ((d_cur & 1) == 0) {
        const tz: u6 = @intCast(@ctz(d_cur));
        d_cur >>= tz;
        const rs: u6 = @intCast(@as(u7, 64) - tz);
        a_lo = (a_hi << rs) | (a_lo >> tz);
        a_hi >>= tz;
        if (d_cur == 1) return a_lo;
        if (a_hi == 0) return a_lo / d_cur;
    }
    if (d_cur <= std.math.maxInt(u32)) {
        const t1 = (a_hi << 32) | (a_lo >> 32);
        const q_hi = t1 / d_cur;
        const r1 = t1 - q_hi * d_cur;
        const t0 = (r1 << 32) | (a_lo & 0xFFFF_FFFF);
        return (q_hi << 32) | (t0 / d_cur);
    }
    return div_u128_lt_by_u64_wide(a_hi, a_lo, d_cur);
}

noinline fn div_u128_ge_by_u64_wide(hi: u64, lo: u64, d: u64) Div128 {
    assert(hi >= d);
    assert(d > std.math.maxInt(u32));
    const q1 = hi / d;
    const rem_hi = hi - q1 * d;
    if (rem_hi == 0) return .{ .q1 = q1, .q0 = lo / d };
    return .{ .q1 = q1, .q0 = div_u128_lt_by_u64_wide(rem_hi, lo, d) };
}

/// Quotient-only `u128 / u64` division: strips trailing zeros of `d`, uses 1-UDIV when
/// `q < 2^32`, and isolates `hi >= d` out-of-line so LLVM never speculates `udiv`.
pub inline fn div_u128_by_u64(hi: u64, lo: u64, d: u64) Div128 {
    assert(d != 0);
    if (hi == 0) return .{ .q1 = 0, .q0 = lo / d };
    var a_hi = hi;
    var a_lo = lo;
    var d_cur = d;
    if ((d_cur & 1) == 0) {
        const tz: u6 = @intCast(@ctz(d_cur));
        d_cur >>= tz;
        const rs: u6 = @intCast(@as(u7, 64) - tz);
        a_lo = (a_hi << rs) | (a_lo >> tz);
        a_hi >>= tz;
        if (d_cur == 1) return .{ .q1 = a_hi, .q0 = a_lo };
        if (a_hi == 0) return .{ .q1 = 0, .q0 = a_lo / d_cur };
    }
    if (d_cur <= std.math.maxInt(u32)) {
        var q1: u64 = 0;
        var r_hi = a_hi;
        if (r_hi >= d_cur) {
            @branchHint(.unlikely);
            q1 = r_hi / d_cur;
            r_hi -= q1 * d_cur;
        }
        const t1 = (r_hi << 32) | (a_lo >> 32);
        const q_hi = t1 / d_cur;
        const r1 = t1 - q_hi * d_cur;
        const t0 = (r1 << 32) | (a_lo & 0xFFFF_FFFF);
        return .{ .q1 = q1, .q0 = (q_hi << 32) | (t0 / d_cur) };
    }
    if (a_hi < d_cur) return .{ .q1 = 0, .q0 = div_u128_lt_by_u64_wide(a_hi, a_lo, d_cur) };
    return @call(.never_inline, div_u128_ge_by_u64_wide, .{ a_hi, a_lo, d_cur });
}

/// Pure-leaf quotient-only `u128 / u128` for `b1 != 0`, staying entirely in registers.
pub inline fn div_u128_by_u128_leaf(a0: u64, a1: u64, b0: u64, b1: u64) u64 {
    assert(b1 != 0);
    if (a1 < b1 or (a1 == b1 and a0 < b0)) return 0;
    assert(a1 >= b1);
    const sb: u6 = @intCast(@clz(b1));
    if (sb == 0) return 1;
    const rb: u6 = @intCast(@as(u7, 64) - sb);
    const vn1: u64 = (b1 << sb) | (b0 >> rb);
    const vn0: u64 = b0 << sb;
    const un2: u64 = a1 >> rb;
    const un1: u64 = (a1 << sb) | (a0 >> rb);
    const un0: u64 = a0 << sb;
    const qr = div_2by1_udiv_norm_qr(un2, un1, vn1);
    var q = qr.quotient;
    const rhs: u128 = (@as(u128, qr.remainder) << 64) | un0;
    const lhs: u128 = @as(u128, q) * vn0;
    if (lhs > rhs) {
        q -= 1;
        const vn: u128 = (@as(u128, vn1) << 64) | vn0;
        if (lhs - rhs > vn) q -= 1;
    }
    return q;
}

/// Quotient-only `u128 / u128` for `b1 != 0`, staying entirely in registers.
pub fn div_u128_by_u128(a0: u64, a1: u64, b0: u64, b1: u64) u64 {
    return div_u128_by_u128_leaf(a0, a1, b0, b1);
}

/// Pure-leaf quotient of `(a2:a1:a0) / (b1:b0)` when `b1 != 0` and `(a2:a1) < (b1:b0)`.
pub inline fn div_u192_lt_by_u128_leaf(a0: u64, a1: u64, a2: u64, b0: u64, b1: u64) u64 {
    assert(b1 != 0);
    assert(a2 < b1 or (a2 == b1 and a1 < b0));
    if (a2 == 0) return div_u128_by_u128_leaf(a0, a1, b0, b1);
    const sb: u6 = @intCast(@clz(b1));
    const rb: u6 = if (sb == 0) 0 else @intCast(@as(u7, 64) - sb);
    const vn1: u64 = if (sb == 0) b1 else (b1 << sb) | (b0 >> rb);
    const vn0: u64 = b0 << sb;
    const un2: u64 = if (sb == 0) a2 else (a2 << sb) | (a1 >> rb);
    const un1: u64 = if (sb == 0) a1 else (a1 << sb) | (a0 >> rb);
    const un0: u64 = a0 << sb;
    return div_3by2_knuth_norm(un2, un1, un0, vn1, vn0).quotient;
}

/// Pure-leaf quotient-only `u192 / u128` for `b1 != 0`, normalizing `b` once for both limbs.
pub inline fn div_u192_by_u128_leaf(a0: u64, a1: u64, a2: u64, b0: u64, b1: u64) Div128 {
    assert(b1 != 0);
    if (a2 < b1 or (a2 == b1 and a1 < b0)) {
        return .{ .q1 = 0, .q0 = div_u192_lt_by_u128_leaf(a0, a1, a2, b0, b1) };
    }
    const sb: u6 = @intCast(@clz(b1));
    const rb: u6 = if (sb == 0) 0 else @intCast(@as(u7, 64) - sb);
    const vn1: u64 = if (sb == 0) b1 else (b1 << sb) | (b0 >> rb);
    const vn0: u64 = b0 << sb;
    const un3: u64 = if (sb == 0) 0 else a2 >> rb;
    const un2: u64 = if (sb == 0) a2 else (a2 << sb) | (a1 >> rb);
    const un1: u64 = if (sb == 0) a1 else (a1 << sb) | (a0 >> rb);
    const un0: u64 = a0 << sb;
    const s1 = div_3by2_knuth_norm(un3, un2, un1, vn1, vn0);
    const s0 = div_3by2_knuth_norm(s1.rem_hi, s1.rem_lo, un0, vn1, vn0);
    return .{ .q1 = s1.quotient, .q0 = s0.quotient };
}

/// Quotient-only `u192 / u128` for `b1 != 0`, staying in registers without Knuth D.
pub fn div_u192_by_u128(a0: u64, a1: u64, a2: u64, b0: u64, b1: u64) Div128 {
    return div_u192_by_u128_leaf(a0, a1, a2, b0, b1);
}

/// Quotient-only `u256 / u64`, stripping trailing zeros of `d` and skipping zero top limbs.
pub fn div_u256_by_u64_quotient(limbs: [4]u64, d: u64) [4]u64 {
    assert(d != 0);
    var a = limbs;
    var d_cur = d;
    if ((d_cur & 1) == 0) {
        const tz: u6 = @intCast(@ctz(d_cur));
        d_cur >>= tz;
        const rs: u6 = @intCast(@as(u7, 64) - tz);
        a[0] = (a[1] << rs) | (a[0] >> tz);
        a[1] = (a[2] << rs) | (a[1] >> tz);
        a[2] = (a[3] << rs) | (a[2] >> tz);
        a[3] >>= tz;
        if (d_cur == 1) return a;
    }
    if ((a[2] | a[3]) == 0) {
        const res = div_u128_by_u64(a[1], a[0], d_cur);
        return .{ res.q0, res.q1, 0, 0 };
    }
    const shift: u6 = @intCast(@clz(d_cur));
    const dn = d_cur << shift;
    const v = reciprocal_inline(dn);
    const rshift: u6 = if (shift == 0) 0 else @intCast(@as(u7, 64) - shift);
    const n4: u64 = if (shift == 0) 0 else a[3] >> rshift;
    const n3: u64 = if (shift == 0) a[3] else (a[3] << shift) | (a[2] >> rshift);
    const n2: u64 = if (shift == 0) a[2] else (a[2] << shift) | (a[1] >> rshift);
    const n1: u64 = if (shift == 0) a[1] else (a[1] << shift) | (a[0] >> rshift);
    const n0: u64 = a[0] << shift;
    var q3: u64 = 0;
    var carry: u64 = n3;
    if (a[3] != 0) {
        const s3 = div_2by1(n4, n3, dn, v);
        q3 = s3.quotient;
        carry = s3.remainder;
    }
    const s2 = div_2by1(carry, n2, dn, v);
    const s1 = div_2by1(s2.remainder, n1, dn, v);
    const s0 = div_2by1(s1.remainder, n0, dn, v);
    return .{ s0.quotient, s1.quotient, s2.quotient, q3 };
}

inline fn reciprocal_inline(d: u64) u64 {
    assert(d >> 63 == 1);
    const d9 = d >> 55;
    const v0: u64 = reciprocal_table[d9 - 256];
    const d40 = (d >> 24) + 1;
    const v1 = (v0 << 11) -% @as(u64, @as(u32, @truncate((v0 *% v0 *% d40) >> 40))) -% 1;
    const v2 = (v1 << 13) +% ((v1 *% ((1 << 60) -% v1 *% d40)) >> 47);
    const d0 = d & 1;
    const d63 = (d >> 1) + d0;
    const e = ((v2 >> 1) & (0 -% d0)) -% v2 *% d63;
    const v3 = (high_product(v2, e) >> 1) +% (v2 << 31);
    const product = @as(u128, v3) * d +% d;
    return v3 -% @as(u64, @truncate(product >> 64)) -% d;
}

fn Limbs(comptime T: type) type {
    return [@bitSizeOf(T) / limb_bits]u64;
}

/// Limbs of `x`, least significant first (the target is little-endian).
inline fn to_limbs(comptime T: type, x: T) Limbs(T) {
    comptime assert(builtin.cpu.arch.endian() == .little);
    return @bitCast(x);
}

/// The low `count` limbs of `a` shifted left by `shift`, in `count + 1` limbs so the
/// shifted-out bits are kept; the limbs above are undefined.
inline fn normalized(comptime T: type, a: T, count: u32, shift: u6) Limbs(Wide(T)) {
    assert(count >= 1 and count <= @bitSizeOf(T) / limb_bits);
    const limbs = to_limbs(T, a);
    var out: Limbs(Wide(T)) = undefined;
    out[count] = @truncate((@as(u128, limbs[count - 1]) << shift) >> limb_bits);
    var index = count - 1;
    while (index > 0) : (index -= 1) {
        const pair = (@as(u128, limbs[index]) << limb_bits) | limbs[index - 1];
        out[index] = @truncate((pair << shift) >> limb_bits);
    }
    out[0] = limbs[0] << shift;
    return out;
}

fn Wide(comptime T: type) type {
    return @Int(.unsigned, @bitSizeOf(T) + limb_bits);
}

/// Divide `high:low` by `d` (high < d): the `divq` instruction, or a Möller-Granlund step
/// with the reciprocal `v` of the normalized `d`.
inline fn divide_2by1(
    comptime hardware: bool,
    high: u64,
    low: u64,
    d: u64,
    v: u64,
) QuotientRemainder {
    assert(high < d);
    if (!hardware) return div_2by1(high, low, d, v);
    var remainder: u64 = undefined;
    const quotient = asm (
        \\divq %[d]
        : [_] "={rax}" (-> u64),
          [_] "={rdx}" (remainder),
        : [d] "r" (d),
          [_] "{rax}" (low),
          [_] "{rdx}" (high),
    );
    return .{ .quotient = quotient, .remainder = remainder };
}

/// Short division by a single-limb divisor, one digit per dividend limb. `divq` needs no
/// normalization; the reciprocal step does.
inline fn div_rem_single(
    comptime hardware: bool,
    comptime T: type,
    a: T,
    dividend_limbs: u32,
    divisor: u64,
) DivRem(T) {
    assert(divisor != 0);
    assert(dividend_limbs >= 1 and dividend_limbs <= @bitSizeOf(T) / limb_bits);
    // Unrolled per dividend length so the digits stay in registers: a loop indexing a
    // stack array stored the quotient one limb at a time and read it back as wider vectors,
    // which cannot be forwarded from the narrower stores and stalled every division.
    return switch (dividend_limbs) {
        inline 1...@bitSizeOf(T) / limb_bits => |count| div_rem_single_unrolled(
            hardware,
            T,
            count,
            a,
            divisor,
        ),
        else => unreachable,
    };
}

inline fn div_rem_single_unrolled(
    comptime hardware: bool,
    comptime T: type,
    comptime count: u32,
    a: T,
    divisor: u64,
) DivRem(T) {
    comptime assert(count >= 1 and count <= @bitSizeOf(T) / limb_bits);
    assert(divisor != 0);
    const shift: u6 = if (hardware) 0 else @intCast(@clz(divisor));
    const d = divisor << shift;
    const v = if (hardware) 0 else reciprocal(d);
    // `a` has `count` significant limbs, so limb `count` of the shifted dividend holds the
    // bits shifted out of the top one.
    const u = to_limbs(Wide(T), @as(Wide(T), a) << shift);
    var quotient: Limbs(T) = @splat(0);
    var carry: u64 = u[count];
    inline for (0..count) |step_index| {
        const index = count - 1 - step_index;
        const step = divide_2by1(hardware, carry, u[index], d, v);
        carry = step.remainder;
        quotient[index] = step.quotient;
    }
    assert(carry >> shift < divisor);
    return .{ .quotient = @bitCast(quotient), .remainder = carry >> shift };
}

/// Knuth's algorithm D for an `n`-limb divisor (n >= 2), unrolled per `n`.
fn div_rem_knuth(
    comptime hardware: bool,
    comptime T: type,
    comptime n: u32,
    a: T,
    dividend_limbs: u32,
    b: u256,
) DivRem(T) {
    comptime assert(n >= 2 and n <= divisor_limbs_max);
    assert(dividend_limbs >= n and dividend_limbs <= @bitSizeOf(T) / limb_bits);
    if (comptime T == u256) {
        return switch (dividend_limbs) {
            inline n...divisor_limbs_max => |m| div_rem_knuth_u256(hardware, n, m, a, b),
            else => unreachable,
        };
    }
    // Normalize so the divisor's top limb has its high bit set (D1).
    const shift: u6 = @intCast(@clz(b) - (divisor_limbs_max - n) * limb_bits);
    const v: [n]u64 = to_limbs(u256, b << shift)[0..n].*;
    assert(v[n - 1] >> 63 == 1);
    const top_reciprocal = if (hardware) 0 else reciprocal(v[n - 1]);
    var u = normalized(T, a, dividend_limbs, shift);
    var quotient: Limbs(T) = @splat(0);
    var j: u32 = dividend_limbs + 1 - n;
    while (j > 0) {
        j -= 1;
        quotient[j] = knuth_step(hardware, n, u[j..][0 .. n + 1], &v, top_reciprocal);
    }
    // Denormalize the remainder u[0..n] (D8).
    var remainder: [divisor_limbs_max]u64 = @splat(0);
    remainder[0..n].* = u[0..n].*;
    const result = @as(u256, @bitCast(remainder)) >> shift;
    assert(result < b);
    return .{ .quotient = @bitCast(quotient), .remainder = result };
}

inline fn div_rem_knuth_u256(
    comptime hardware: bool,
    comptime n: u32,
    comptime m: u32,
    a: u256,
    b: u256,
) DivRem(u256) {
    comptime assert(n >= 2 and n <= divisor_limbs_max);
    comptime assert(m >= n and m <= divisor_limbs_max);
    const shift: u6 = @intCast(@clz(b) - (divisor_limbs_max - n) * limb_bits);
    const v: [n]u64 = to_limbs(u256, b << shift)[0..n].*;
    assert(v[n - 1] >> 63 == 1);
    const top_reciprocal = if (hardware) 0 else reciprocal(v[n - 1]);
    var u = to_limbs(Wide(u256), @as(Wide(u256), a) << shift);
    var quotient: [divisor_limbs_max]u64 = @splat(0);
    const steps = m + 1 - n;
    inline for (0..steps) |step_index| {
        const j = steps - 1 - step_index;
        quotient[j] = knuth_step(hardware, n, u[j..][0 .. n + 1], &v, top_reciprocal);
    }
    var remainder: [divisor_limbs_max]u64 = @splat(0);
    remainder[0..n].* = u[0..n].*;
    const result = @as(u256, @bitCast(remainder)) >> shift;
    assert(result < b);
    return .{ .quotient = @bitCast(quotient), .remainder = result };
}

/// One quotient digit (D3-D6): `window` is u[j..j+n], updated in place to the remainder.
inline fn knuth_step(
    comptime hardware: bool,
    comptime n: u32,
    window: *[n + 1]u64,
    v: *const [n]u64,
    top_reciprocal: u64,
) u64 {
    assert(window[n] <= v[n - 1]);
    var estimate: u64 = std.math.maxInt(u64);
    var estimate_rem: u64 = undefined;
    var rem_overflow = false;
    if (window[n] == v[n - 1]) {
        const sum = @addWithOverflow(window[n - 1], v[n - 1]);
        estimate_rem = sum[0];
        rem_overflow = sum[1] == 1;
    } else {
        const step = divide_2by1(hardware, window[n], window[n - 1], v[n - 1], top_reciprocal);
        estimate = step.quotient;
        estimate_rem = step.remainder;
    }
    // Knuth: at most two corrections bring the estimate within one of the true digit.
    var correction: u32 = 0;
    while (correction < 2 and !rem_overflow) : (correction += 1) {
        const lhs = @as(u128, estimate) * v[n - 2];
        if (lhs <= ((@as(u128, estimate_rem) << 64) | window[n - 2])) break;
        estimate -= 1;
        const sum = @addWithOverflow(estimate_rem, v[n - 1]);
        estimate_rem = sum[0];
        rem_overflow = sum[1] == 1;
    }
    // Multiply and subtract (D4).
    var carry: u64 = 0;
    var borrow: u1 = 0;
    inline for (0..n) |i| {
        const product = @as(u128, estimate) * v[i] + carry;
        carry = @truncate(product >> 64);
        const first = @subWithOverflow(window[i], @as(u64, @truncate(product)));
        const second = @subWithOverflow(first[0], borrow);
        window[i] = second[0];
        borrow = first[1] | second[1];
    }
    const first = @subWithOverflow(window[n], carry);
    const second = @subWithOverflow(first[0], borrow);
    window[n] = second[0];
    if (first[1] | second[1] == 0) return estimate;
    // Add back (D6): the estimate was one too large.
    var add_carry: u1 = 0;
    inline for (0..n) |i| {
        const sum = @addWithOverflow(window[i], v[i]);
        const sum_carry = @addWithOverflow(sum[0], add_carry);
        window[i] = sum_carry[0];
        add_carry = sum[1] | sum_carry[1];
    }
    window[n] +%= add_carry;
    return estimate - 1;
}

// ------------------------------------------------------------------------- tests

test "uint: schoolbook product and the all-ones reduction match the builtins" {
    var prng = Prng.init(0x3c3c_0001);
    const max: u256 = std.math.maxInt(u256);
    const edges = [_]u256{ 0, 1, 2, max, max - 1, 1 << 255, (1 << 128) - 1 };
    for (edges) |a| for (edges) |b| try expect_product(a, b);
    var round: u32 = 0;
    while (round < 20_000) : (round += 1) {
        try expect_product(shaped(u256, &prng), shaped(u256, &prng));
    }
}

fn expect_product(a: u256, b: u256) !void {
    const product = @as(u512, a) * b;
    try testing.expectEqual(product, wide_mul(a, b));
    const modulus: u512 = std.math.maxInt(u256);
    try testing.expectEqual(@as(u256, @intCast(product % modulus)), reduce_all_ones(product));
}

test "uint: table-and-Newton reciprocal equals the 128-bit division" {
    var prng = Prng.init(0x2ec1_0001);
    const edges = [_]u64{ 1 << 63, (1 << 63) + 1, std.math.maxInt(u64), std.math.maxInt(u64) - 1 };
    for (edges) |d| try testing.expectEqual(@as(u64, @truncate(~@as(u128, 0) / d)), reciprocal(d));
    var round: u32 = 0;
    while (round < 100_000) : (round += 1) {
        const d = prng.int(u64) | (1 << 63);
        try testing.expectEqual(@as(u64, @truncate(~@as(u128, 0) / d)), reciprocal(d));
    }
}

const testing = std.testing;

fn expect_matches(comptime T: type, a: T, b: u256) !void {
    if (b == 0) return;
    inline for (.{ false, hardware_divide }) |hardware| {
        const result = div_rem_with(hardware, T, a, b);
        try testing.expectEqual(a / b, result.quotient);
        try testing.expectEqual(@as(u256, @intCast(a % b)), result.remainder);
    }
}

test "uint: edge cases match the builtin operators" {
    const max = std.math.maxInt(u256);
    const cases = [_][2]u256{
        .{ 0, 1 },                         .{ 1, 1 },
        .{ max, 1 },                       .{ max, max },
        .{ max, 2 },                       .{ max - 1, max },
        .{ 1 << 255, 3 },                  .{ max, 0xffff_ffff },
        .{ max, 0x1_0000_0000 },           .{ max, (1 << 64) - 1 },
        .{ max, 1 << 128 },                .{ (1 << 192) + 5, (1 << 96) + 1 },
        .{ max, (1 << 255) + 1 },          .{ 0x8000_0000_0000_0000_0000_0001, 0x8000_0001 },
        .{ (1 << 96) - 1, (1 << 64) + 1 },
    };
    for (cases) |case| try expect_matches(u256, case[0], case[1]);
    try testing.expectEqual(@as(u256, 0), div(5, 0));
    try testing.expectEqual(@as(u256, 0), rem(5, 0));
}

test "uint: wide dividends for ADDMOD and MULMOD" {
    const max = std.math.maxInt(u256);
    try expect_matches(u320, @as(u320, max) + max, max - 2);
    try expect_matches(u512, @as(u512, max) * max, max);
    try expect_matches(u512, @as(u512, max) * max, 7);
    try expect_matches(u512, @as(u512, max) * max, (1 << 200) + 3);
}

/// Random value with a random number of significant bits and sparse runs of ones and
/// zeros, which exercise the Knuth correction and add-back paths far more often than
/// uniform values.
fn shaped(comptime T: type, prng: *Prng) T {
    var value: T = 0;
    var index: u32 = 0;
    while (index < @bitSizeOf(T) / 64) : (index += 1) {
        const word: u64 = switch (prng.below(4)) {
            0 => 0,
            1 => std.math.maxInt(u64),
            else => prng.int(u64),
        };
        value |= @as(T, word) << @intCast(index * 64);
    }
    const bits: u32 = @intCast(prng.below(@bitSizeOf(T) + 1));
    if (bits == @bitSizeOf(T)) return value;
    return value & ((@as(T, 1) << @intCast(bits)) - 1);
}

test "uint: seeded differential against the builtin operators" {
    var prng = Prng.init(0x0d17_0001);
    var iteration: u32 = 0;
    while (iteration < 20_000) : (iteration += 1) {
        try expect_matches(u256, shaped(u256, &prng), shaped(u256, &prng));
    }
    iteration = 0;
    while (iteration < 2_000) : (iteration += 1) {
        try expect_matches(u512, shaped(u512, &prng), shaped(u256, &prng));
        try expect_matches(u320, shaped(u320, &prng), shaped(u256, &prng));
    }
}

fn fuzz_div_rem(_: void, bytes: []const u8) !void {
    var seed: [8]u8 = @splat(0);
    const take = @min(bytes.len, 8);
    @memcpy(seed[0..take], bytes[0..take]);
    var prng = Prng.init(std.mem.readInt(u64, &seed, .little));
    try expect_matches(u256, shaped(u256, &prng), shaped(u256, &prng));
    try expect_matches(u512, shaped(u512, &prng), shaped(u256, &prng));
}

test "uint: fuzz div_rem" {
    try fuzz.run_bytes({}, fuzz_div_rem, .{ .seed = 0x0d17_0002, .iterations = 512 });
}

test "uint: div_rem_u128_by_u64 matches builtin u128 division" {
    const cases = [_]struct { hi: u64, lo: u64, d: u64 }{
        .{ .hi = 0, .lo = 0, .d = 1 },
        .{ .hi = 0, .lo = std.math.maxInt(u64), .d = 1 },
        .{ .hi = 0, .lo = 123_456_789, .d = 1_000_000 },
        .{ .hi = 1, .lo = 0, .d = 2 },
        .{ .hi = 1, .lo = 0, .d = 1_000_000 },
        .{ .hi = 999_999, .lo = std.math.maxInt(u64), .d = 1_000_000 },
        .{ .hi = 1_000_000, .lo = 0, .d = 1_000_000 },
        .{ .hi = std.math.maxInt(u64), .lo = std.math.maxInt(u64), .d = 1 },
        .{ .hi = std.math.maxInt(u64), .lo = std.math.maxInt(u64), .d = std.math.maxInt(u64) },
        .{ .hi = (1 << 63) - 1, .lo = std.math.maxInt(u64), .d = (1 << 63) | 7 },
        .{ .hi = (1 << 63) | 5, .lo = 0x1234_5678, .d = (1 << 63) | 3 },
    };
    for (cases) |tc| {
        const res = div_rem_u128_by_u64(tc.hi, tc.lo, tc.d);
        const wide: u128 = (@as(u128, tc.hi) << 64) | tc.lo;
        try std.testing.expectEqual(wide / tc.d, (@as(u128, res.q1) << 64) | res.q0);
        try std.testing.expectEqual(@as(u64, @intCast(wide % tc.d)), res.r);
    }
    var prng = Prng.init(0x0d17_0128);
    var i: u32 = 0;
    while (i < 5_000) : (i += 1) {
        const hi = prng.int(u64);
        const lo = prng.int(u64);
        const d = @max(@as(u64, 1), @as(u64, @truncate(shaped(u64, &prng))));
        const res = div_rem_u128_by_u64(hi, lo, d);
        const wide: u128 = (@as(u128, hi) << 64) | lo;
        try std.testing.expectEqual(wide / d, (@as(u128, res.q1) << 64) | res.q0);
        try std.testing.expectEqual(@as(u64, @intCast(wide % d)), res.r);
    }
}

test "div_rem_u256_by_u64 matches div_rem" {
    const edge_ds = [_]u64{ 1, 2, 3, 10, 1_000_000_000, (@as(u64, 1) << 63), std.math.maxInt(u64) };
    const edge_as = [_]u256{
        0,
        1,
        std.math.maxInt(u64),
        std.math.maxInt(u128),
        (@as(u256, 1) << 128) | 0xdead_beef,
        (@as(u256, 1) << 192) | (@as(u256, 0x1234) << 64) | 7,
        std.math.maxInt(u256),
    };
    for (edge_as) |a| {
        const limbs = to_limbs(u256, a);
        for (edge_ds) |d| {
            const got = div_rem_u256_by_u64(limbs, d);
            const want = div_rem(u256, a, d);
            try std.testing.expectEqual(want.quotient, @as(u256, @bitCast(got.q)));
            try std.testing.expectEqual(@as(u64, @intCast(want.remainder)), got.r);
        }
    }
    var prng = Prng.init(0x0d17_0256);
    var i: u32 = 0;
    while (i < 5_000) : (i += 1) {
        const a = shaped(u256, &prng);
        const d = @max(@as(u64, 1), @as(u64, @truncate(shaped(u64, &prng))));
        const got = div_rem_u256_by_u64(to_limbs(u256, a), d);
        const want = div_rem(u256, a, d);
        try std.testing.expectEqual(want.quotient, @as(u256, @bitCast(got.q)));
        try std.testing.expectEqual(@as(u64, @intCast(want.remainder)), got.r);
    }
}

test "uint: quotient-only fast dividers match div_rem across all shapes" {
    const edge_u64 = [_]u64{
        1,
        2,
        3,
        7,
        10,
        1_000_000_000,
        1_000_000_000_000_000_000,
        (@as(u64, 1) << 32) - 1,
        @as(u64, 1) << 32,
        (@as(u64, 1) << 32) + 1,
        (@as(u64, 1) << 63) - 1,
        @as(u64, 1) << 63,
        (@as(u64, 1) << 63) + 1,
        std.math.maxInt(u64) - 1,
        std.math.maxInt(u64),
    };
    for (edge_u64) |d| {
        for (edge_u64) |hi| {
            for ([_]u64{ 0, 1, std.math.maxInt(u64) }) |lo| {
                const wide: u128 = (@as(u128, hi) << 64) | lo;
                const got = div_u128_by_u64(hi, lo, d);
                try testing.expectEqual(wide / d, (@as(u128, got.q1) << 64) | got.q0);
            }
        }
    }
    var prng = Prng.init(0x0d17_9901);
    var i: u32 = 0;
    while (i < 20_000) : (i += 1) {
        const a128 = shaped(u128, &prng);
        const b128 = @max(@as(u128, 1) << 64, shaped(u128, &prng));
        const got128 = div_u128_by_u128(
            @truncate(a128),
            @truncate(a128 >> 64),
            @truncate(b128),
            @truncate(b128 >> 64),
        );
        try testing.expectEqual(@as(u64, @intCast(a128 / b128)), got128);

        const a256 = shaped(u256, &prng) & ((@as(u256, 1) << 192) - 1);
        const al = to_limbs(u256, a256);
        const got192 = div_u192_by_u128(
            al[0],
            al[1],
            al[2],
            @truncate(b128),
            @truncate(b128 >> 64),
        );
        try testing.expectEqual(
            a256 / @as(u256, b128),
            @as(u256, @bitCast([4]u64{ got192.q0, got192.q1, 0, 0 })),
        );

        const full_a = shaped(u256, &prng);
        const full_b = @max(@as(u256, 1), shaped(u256, &prng));
        try testing.expectEqual(full_a / full_b, div(full_a, full_b));
    }
}

test "uint: Knuth D3 leaf u128/u192 edge cases (qhat=2^64, addback, all shifts)" {
    const max64 = std.math.maxInt(u64);
    const msb64: u64 = @as(u64, 1) << 63;
    // Trigger qhat = 2^64 - 1 with both r_wide >= 2^64 and r_wide < 2^64, plus q -= 2 addback.
    const cases = [_][5]u64{
        .{ 0, max64 - 1, msb64, max64, msb64 },
        .{ 0, 0, msb64, max64, msb64 },
        .{ max64, max64 - 1, max64, max64, max64 },
        .{ 0, max64, msb64 - 1, max64, msb64 },
        .{ 1, msb64, msb64, max64, msb64 },
        .{ max64, max64, max64, 1, 1 },
        .{ 0, 0, msb64, 0, msb64 },
    };
    for (cases) |c| {
        const a: u256 = @bitCast([4]u64{ c[0], c[1], c[2], 0 });
        const b: u256 = @bitCast([4]u64{ c[3], c[4], 0, 0 });
        const got = div_u192_by_u128_leaf(c[0], c[1], c[2], c[3], c[4]);
        try testing.expectEqual(a / b, @as(u256, @bitCast([4]u64{ got.q0, got.q1, 0, 0 })));
        if (c[2] < c[4] or (c[2] == c[4] and c[1] < c[3])) {
            try testing.expectEqual(
                @as(u64, @intCast(a / b)),
                div_u192_lt_by_u128_leaf(c[0], c[1], c[2], c[3], c[4]),
            );
        }
    }
    for (0..64) |shift_idx| {
        const shift: u6 = @intCast(shift_idx);
        const b1: u64 = @as(u64, 1) << shift;
        for ([_]u64{ 0, 1, max64 }) |b0| {
            const b: u256 = @bitCast([4]u64{ b0, b1, 0, 0 });
            for ([_]u64{ 0, 1, b1 - 1, b1, max64 }) |a2| {
                const a1: u64 = max64;
                const a0: u64 = max64 -% @as(u64, shift);
                const a: u256 = @bitCast([4]u64{ a0, a1, a2, 0 });
                const got192 = div_u192_by_u128_leaf(a0, a1, a2, b0, b1);
                try testing.expectEqual(
                    a / b,
                    @as(u256, @bitCast([4]u64{ got192.q0, got192.q1, 0, 0 })),
                );
                if (a2 == 0) {
                    try testing.expectEqual(
                        @as(u64, @intCast(a / b)),
                        div_u128_by_u128_leaf(a0, a1, b0, b1),
                    );
                }
            }
        }
    }
}
