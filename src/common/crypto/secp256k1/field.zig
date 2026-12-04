//! Arithmetic in the secp256k1 base field, modulo p = 2^256 - 2^32 - 977.
//!
//! Elements are four little-endian 64-bit limbs holding any value below 2^256 that is
//! congruent to the element (weakly reduced: a value may equal x or x + p). Because
//! 2^256 = 0x1000003D1 (mod p), every overflow past 2^256 folds back with one small
//! multiply. Only `normalize` (and what calls it) produces the canonical value < p.
//! All operations are branch-free so they also serve the constant-time signing path.

const arm64_u256 = @import("../arm64_u256.zig");
const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const ct = @import("../ct.zig");

/// The field prime p.
pub const p_int: u256 = 0xFFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFE_FFFFFC2F;

/// 2^256 mod p: folding constant for overflow past 256 bits.
const fold: u64 = 0x1000003D1;

comptime {
    assert(@as(u257, p_int) + fold == @as(u257, 1) << 256);
    assert(p_int % 4 == 3); // sqrt is a single exponentiation.
    // Limbs are bit-cast to and from whole u256 words.
    assert(builtin.cpu.arch.endian() == .little);
}

pub const Fe = struct {
    limbs: [4]u64,

    pub const zero: Fe = .{ .limbs = .{ 0, 0, 0, 0 } };
    pub const one: Fe = .{ .limbs = .{ 1, 0, 0, 0 } };

    pub inline fn from_int(value: u256) Fe {
        assert(value < p_int);
        return from_word(value);
    }

    /// Converts to the canonical integer below p.
    pub inline fn to_int(fe: Fe) u256 {
        const value = fe.normalize().word();
        assert(value < p_int);
        return value;
    }

    /// Parses 32 big-endian bytes; null unless the value is canonical (< p).
    pub fn from_bytes(bytes: *const [32]u8) ?Fe {
        const fe = from_bytes_unchecked(bytes);
        const canonical = fe.normalize();
        if (!std.mem.eql(u64, &fe.limbs, &canonical.limbs)) return null;
        assert(fe.limbs[3] <= std.math.maxInt(u64));
        return fe;
    }

    /// Parses 32 big-endian bytes as any value below 2^256 (implicitly reduced mod p).
    pub fn from_bytes_unchecked(bytes: *const [32]u8) Fe {
        var fe: Fe = undefined;
        inline for (0..4) |index| {
            fe.limbs[index] = std.mem.readInt(u64, bytes[32 - 8 * (index + 1) ..][0..8], .big);
        }
        return fe;
    }

    /// Serializes the canonical value as 32 big-endian bytes.
    pub fn to_bytes(fe: Fe) [32]u8 {
        const n = fe.normalize();
        var bytes: [32]u8 = undefined;
        inline for (0..4) |index| {
            std.mem.writeInt(u64, bytes[32 - 8 * (index + 1) ..][0..8], n.limbs[index], .big);
        }
        return bytes;
    }

    /// Returns the canonical representative (< p). Branch-free.
    pub inline fn normalize(fe: Fe) Fe {
        const shifted = @addWithOverflow(fe.word(), fold);
        return if (shifted[1] != 0) from_word(shifted[0]) else fe;
    }

    pub inline fn is_zero(fe: Fe) bool {
        return fe.normalize().word() == 0;
    }

    pub inline fn equal(a: Fe, b: Fe) bool {
        return a.sub(b).is_zero();
    }

    pub inline fn is_odd(fe: Fe) bool {
        return fe.normalize().limbs[0] & 1 == 1;
    }

    inline fn word(fe: Fe) u256 {
        return @bitCast(fe.limbs);
    }

    inline fn from_word(value: u256) Fe {
        return .{ .limbs = @bitCast(value) };
    }

    /// Adds `top * 2^256` (top < 2^35) into a 256-bit value via 2^256 = fold (mod p).
    inline fn fold_top(value: u256, top: u64) Fe {
        assert(top < (1 << 35));
        // top * fold < 2^69; a carry out of 2^256 leaves a value below 2^69, so the
        // second fold cannot carry again.
        const folded = @addWithOverflow(value, @as(u256, top) * fold);
        return from_word(folded[0] +% @as(u256, folded[1]) * fold);
    }

    pub inline fn add(a: Fe, b: Fe) Fe {
        // A carry is worth 2^256 = fold (mod p).
        const sum = @addWithOverflow(a.word(), b.word());
        const folded = @addWithOverflow(sum[0], @as(u256, sum[1]) * fold);
        // A second carry leaves a value below fold, so adding fold cannot carry again.
        assert(folded[1] == 0 or sum[1] == 1);
        return from_word(folded[0] +% @as(u256, folded[1]) * fold);
    }

    pub inline fn dbl(a: Fe) Fe {
        return a.add(a);
    }

    pub inline fn sub(a: Fe, b: Fe) Fe {
        // A borrow wrapped by +2^256; adding p instead means subtracting fold.
        const difference = @subWithOverflow(a.word(), b.word());
        const folded = @subWithOverflow(difference[0], @as(u256, difference[1]) * fold);
        // A second borrow leaves a value near 2^256, so this subtraction cannot borrow.
        assert(folded[1] == 0 or difference[1] == 1);
        return from_word(folded[0] -% @as(u256, folded[1]) * fold);
    }

    /// a / 2: adds p when a is odd (a 257-bit sum), then shifts right. Branch-free.
    pub inline fn half(a: Fe) Fe {
        if (comptime arm64_u256.supported) {
            return .{ .limbs = arm64_u256.secp256k1_half(a.limbs) };
        }
        const mask = 0 -% @as(u256, a.limbs[0] & 1);
        const sum = @addWithOverflow(a.word(), p_int & mask);
        assert((sum[0] & 1) == 0);
        return from_word((sum[0] >> 1) | (@as(u256, sum[1]) << 255));
    }

    pub inline fn neg(a: Fe) Fe {
        return zero.sub(a);
    }

    pub inline fn mul_small(a: Fe, comptime factor: u32) Fe {
        comptime assert(factor > 0);
        const product = @as(u320, a.word()) * factor;
        return fold_top(@truncate(product), @intCast(product >> 256));
    }

    /// Reduces a 512-bit product: low + high * fold, then folds the small top. Written on
    /// whole 256/320-bit integers so LLVM emits straight add-with-carry chains.
    inline fn reduce_wide_u512(wide: u512) Fe {
        const low_word: u256 = @truncate(wide);
        const high_word: u256 = @truncate(wide >> 256);
        const sum: u320 = if (comptime builtin.cpu.arch == .aarch64)
            @as(u320, low_word) + (@as(u320, high_word) << 32) + @as(u320, high_word) * 977
        else
            @as(u320, low_word) + @as(u320, high_word) * fold;
        const top: u64 = @intCast(sum >> 256);
        assert(top <= fold);
        return fold_top(@truncate(sum), top);
    }

    inline fn reduce_canonical_edge(low: u256, carry: u1) Fe {
        @branchHint(.cold);
        const folded = low +% @as(u256, carry) * fold;
        return from_word(folded).normalize();
    }

    /// Variable-time canonical reduction of a 512-bit product (< p^2 < 2^512).
    /// Returns a canonical representative `< p` without a second 256-bit carry chain.
    inline fn reduce_wide_canonical(wide: u512) Fe {
        const low_word: u256 = @truncate(wide);
        const high_word: u256 = @truncate(wide >> 256);
        const sum: u320 = if (comptime builtin.cpu.arch == .aarch64)
            @as(u320, low_word) + (@as(u320, high_word) << 32) + @as(u320, high_word) * 977
        else
            @as(u320, low_word) + @as(u320, high_word) * fold;
        const top: u64 = @intCast(sum >> 256);
        assert(top <= fold);
        const folded = @addWithOverflow(@as(u256, @truncate(sum)), @as(u256, top) * fold);
        if (folded[1] == 0 and @as(u64, @truncate(folded[0] >> 192)) != std.math.maxInt(u64)) {
            return from_word(folded[0]);
        } else {
            @branchHint(.unlikely);
            return reduce_canonical_edge(folded[0], folded[1]);
        }
    }

    inline fn sqr_wide(a: Fe) u512 {
        const x = a.limbs;
        const w01 = @as(u128, x[0]) * x[1];
        const w02 = @as(u128, x[0]) * x[2];
        const w03 = @as(u128, x[0]) * x[3];
        const w12 = @as(u128, x[1]) * x[2];
        const w13 = @as(u128, x[1]) * x[3];
        const w23 = @as(u128, x[2]) * x[3];
        const row0: u256 = @as(u256, w01) + (@as(u256, w02) << 64) + (@as(u256, w03) << 128);
        const row1: u192 = @as(u192, w12) + (@as(u192, w13) << 64);
        const cross: u384 = @as(u384, row0) + (@as(u384, row1) << 128) + (@as(u384, w23) << 256);
        var diagonal: u512 = 0;
        inline for (0..4) |i| {
            diagonal |= @as(u512, @as(u128, x[i]) * x[i]) << (128 * i);
        }
        return diagonal + (@as(u512, cross) << 65);
    }

    pub inline fn mul(a: Fe, b: Fe) Fe {
        if (comptime arm64_u256.supported) {
            return .{ .limbs = arm64_u256.secp256k1_mul(a.limbs, b.limbs) };
        }
        return reduce_wide_u512(@as(u512, a.word()) * b.word());
    }

    pub inline fn sqr(a: Fe) Fe {
        if (comptime arm64_u256.supported) return .{ .limbs = arm64_u256.secp256k1_sqr(a.limbs) };
        return reduce_wide_u512(a.sqr_wide());
    }

    /// Variable-time canonical operations (inputs and outputs `< p`), for public curve math.
    pub inline fn is_zero_fast(a: Fe) bool {
        assert(a.word() < p_int);
        return a.word() == 0;
    }

    pub inline fn add_fast(a: Fe, b: Fe) Fe {
        assert(a.word() < p_int and b.word() < p_int);
        if (comptime arm64_u256.supported) {
            return .{ .limbs = arm64_u256.secp256k1_add_canonical(a.limbs, b.limbs) };
        }
        const sum = @addWithOverflow(a.word(), b.word());
        const shifted = @addWithOverflow(sum[0], fold);
        const res: u256 = if ((sum[1] | shifted[1]) != 0) shifted[0] else sum[0];
        assert(res < p_int);
        return from_word(res);
    }

    pub inline fn dbl_fast(a: Fe) Fe {
        return a.add_fast(a);
    }

    pub inline fn sub_fast(a: Fe, b: Fe) Fe {
        assert(a.word() < p_int and b.word() < p_int);
        if (comptime arm64_u256.supported) {
            return .{ .limbs = arm64_u256.secp256k1_sub_canonical(a.limbs, b.limbs) };
        }
        const diff = @subWithOverflow(a.word(), b.word());
        const res = if (diff[1] != 0) diff[0] -% fold else diff[0];
        assert(res < p_int);
        return from_word(res);
    }

    pub inline fn neg_fast(a: Fe) Fe {
        assert(a.word() < p_int);
        const w = a.word();
        return if (w == 0) zero else from_word(p_int - w);
    }

    pub inline fn mul_fast(a: Fe, b: Fe) Fe {
        assert(a.word() < p_int and b.word() < p_int);
        if (comptime arm64_u256.supported) {
            return .{ .limbs = arm64_u256.secp256k1_mul_fast(a.limbs, b.limbs) };
        }
        return reduce_wide_canonical(@as(u512, a.word()) * b.word());
    }

    pub inline fn sqr_fast(a: Fe) Fe {
        assert(a.word() < p_int);
        if (comptime arm64_u256.supported) {
            return .{ .limbs = arm64_u256.secp256k1_sqr_fast(a.limbs) };
        }
        return reduce_wide_canonical(a.sqr_wide());
    }

    fn sqr_n(a: Fe, count: u32) Fe {
        assert(count > 0);
        if (comptime arm64_u256.supported) {
            return .{ .limbs = arm64_u256.secp256k1_sqr_n(a.limbs, count) };
        }
        var result = a;
        for (0..count) |_| result = result.sqr();
        return result;
    }

    fn sqr_n_fast(a: Fe, count: u32) Fe {
        assert(count > 0);
        if (comptime arm64_u256.supported) {
            return .{ .limbs = arm64_u256.secp256k1_sqr_n_fast(a.limbs, count) };
        }
        var result = a;
        for (0..count) |_| result = result.sqr_fast();
        return result;
    }

    /// Powers a^(2^k - 1) shared by inversion and square root (libsecp256k1's chain).
    const Chain = struct { x2: Fe, x22: Fe, x223: Fe };

    fn chain(a: Fe) Chain {
        const x2 = a.sqr().mul(a);
        const x3 = x2.sqr().mul(a);
        const x6 = x3.sqr_n(3).mul(x3);
        const x9 = x6.sqr_n(3).mul(x3);
        const x11 = x9.sqr_n(2).mul(x2);
        const x22 = x11.sqr_n(11).mul(x11);
        const x44 = x22.sqr_n(22).mul(x22);
        const x88 = x44.sqr_n(44).mul(x44);
        const x176 = x88.sqr_n(88).mul(x88);
        const x220 = x176.sqr_n(44).mul(x44);
        const x223 = x220.sqr_n(3).mul(x3);
        return .{ .x2 = x2, .x22 = x22, .x223 = x223 };
    }

    fn chain_fast(a: Fe) Chain {
        const x2 = a.sqr_fast().mul_fast(a);
        const x3 = x2.sqr_fast().mul_fast(a);
        const x6 = x3.sqr_n_fast(3).mul_fast(x3);
        const x9 = x6.sqr_n_fast(3).mul_fast(x3);
        const x11 = x9.sqr_n_fast(2).mul_fast(x2);
        const x22 = x11.sqr_n_fast(11).mul_fast(x11);
        const x44 = x22.sqr_n_fast(22).mul_fast(x22);
        const x88 = x44.sqr_n_fast(44).mul_fast(x44);
        const x176 = x88.sqr_n_fast(88).mul_fast(x88);
        const x220 = x176.sqr_n_fast(44).mul_fast(x44);
        const x223 = x220.sqr_n_fast(3).mul_fast(x3);
        return .{ .x2 = x2, .x22 = x22, .x223 = x223 };
    }

    /// a^(p-2), the inverse (zero maps to zero). Constant time.
    pub fn invert(a: Fe) Fe {
        const powers = chain(a);
        var t = powers.x223.sqr_n(23).mul(powers.x22);
        t = t.sqr_n(5).mul(a);
        t = t.sqr_n(3).mul(powers.x2);
        t = t.sqr_n(2).mul(a);
        assert(a.is_zero() or t.mul(a).equal(one));
        return t;
    }

    /// Square root a^((p+1)/4); null when `a` is not a quadratic residue (variable time).
    pub fn sqrt(a: Fe) ?Fe {
        const n = a.normalize();
        const powers = chain_fast(n);
        var t = powers.x223.sqr_n_fast(23).mul_fast(powers.x22);
        t = t.sqr_n_fast(6).mul_fast(powers.x2);
        t = t.sqr_n_fast(2);
        if (t.sqr_fast().word() != n.word()) return null;
        assert(t.sqr_fast().word() == n.word());
        return t;
    }

    /// Constant-time select: `b` when `flag` is 1, else `a`.
    pub fn select(a: Fe, b: Fe, flag: u1) Fe {
        const mask = ct.mask(flag);
        var result: Fe = undefined;
        inline for (0..4) |index| {
            result.limbs[index] = (a.limbs[index] & ~mask) | (b.limbs[index] & mask);
        }
        return result;
    }
};

const testing = std.testing;
const Prng = @import("../../../testing/prng.zig").Prng;

fn random_fe(prng: *Prng) Fe {
    // Mix in edge values near 0, p and 2^256 to exercise the weak representation.
    const max = ~@as(u64, 0);
    var fe: Fe = .{ .limbs = .{ prng.int(u64), prng.int(u64), prng.int(u64), prng.int(u64) } };
    switch (prng.below(8)) {
        0 => fe.limbs = .{ prng.below(4), 0, 0, 0 },
        1 => fe.limbs = .{ 0xFFFFFFFEFFFFFC2F -% prng.below(4), max, max, max },
        2 => fe.limbs = .{ max - prng.below(fold + 4), max, max, max },
        else => {},
    }
    return fe;
}

fn raw_int(fe: Fe) u512 {
    var value: u512 = 0;
    inline for (0..4) |index| value |= @as(u512, fe.limbs[index]) << (64 * index);
    return value;
}

test "field: arithmetic matches u512 reference" {
    var prng = Prng.init(0x6669656c64);
    for (0..3000) |_| {
        const a = random_fe(&prng);
        const b = random_fe(&prng);
        const x = raw_int(a);
        const y = raw_int(b);
        const p: u512 = p_int;
        try testing.expectEqual(@as(u256, @intCast((x + y) % p)), a.add(b).to_int());
        try testing.expectEqual(@as(u256, @intCast((x + p * 2 - y) % p)), a.sub(b).to_int());
        try testing.expectEqual(@as(u256, @intCast((x * y) % p)), a.mul(b).to_int());
        try testing.expectEqual(@as(u256, @intCast((x * x) % p)), a.sqr().to_int());
        try testing.expectEqual(@as(u256, @intCast((x * 21) % p)), a.mul_small(21).to_int());
        try testing.expectEqual(@as(u256, @intCast((p * 2 - x) % p)), a.neg().to_int());
        try testing.expect(a.half().dbl().equal(a));
        try testing.expectEqual(x % p == 0, a.is_zero());
    }
}

test "field: invert and sqrt" {
    var prng = Prng.init(0x696e76);
    try testing.expect(Fe.zero.invert().is_zero());
    try testing.expect(Fe.from_int(7).sqrt() == null); // b = 7 is a non-residue.
    for (0..200) |_| {
        const a = random_fe(&prng);
        if (a.is_zero()) continue;
        try testing.expect(a.mul(a.invert()).equal(Fe.one));
        const square = a.sqr();
        const root = square.sqrt().?;
        try testing.expect(root.equal(a) or root.equal(a.neg()));
    }
}

test "field: bytes round trip and canonical check" {
    const p_bytes: [32]u8 = @bitCast(@byteSwap(p_int));
    try testing.expect(Fe.from_bytes(&p_bytes) == null);
    var below = p_bytes;
    below[31] -= 1;
    const fe = Fe.from_bytes(&below).?;
    try testing.expectEqual(below, fe.to_bytes());
    try testing.expect(Fe.from_bytes_unchecked(&p_bytes).is_zero());
}
