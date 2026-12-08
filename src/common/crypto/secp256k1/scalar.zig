//! Arithmetic modulo the secp256k1 group order n, the GLV scalar split, and wNAF
//! recoding.
//!
//! Scalars are always fully reduced (< n) in four little-endian 64-bit limbs.
//! Reduction of a 512-bit product uses 2^256 = n_c (mod n), with n_c a 129-bit
//! constant, folding 512 -> 385 -> 258 -> 256 bits (the libsecp256k1 approach).
//! Arithmetic is branch-free; `invert` uses a fixed public exponent, so it is
//! constant time with respect to the scalar.

const std = @import("std");
const builtin = @import("builtin");
const arm64_u256 = @import("../arm64_u256.zig");
const assert = std.debug.assert;
const ct = @import("../ct.zig");

/// The group order n.
pub const n_int: u256 = 0xFFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFE_BAAEDCE6_AF48A03B_BFD25E8C_D0364141;
/// 2^256 - n.
const n_c_int: u256 = (1 << 256) - @as(u257, n_int);
const n_c: [3]u64 = .{ @truncate(n_c_int), @truncate(n_c_int >> 64), @truncate(n_c_int >> 128) };
const n_c_lo128: u128 = @truncate(n_c_int);

/// GLV endomorphism constants (lambda^3 = 1 mod n) and the rounding multipliers
/// g1, g2 and lattice vectors used to split k = r1 + r2 * lambda with |r1|, |r2| < 2^128.
pub const lambda_int: u256 =
    0x5363AD4CC05C30E0_A5261C028812645A_122E22EA20816678_DF02967C1B23BD72;
const g1_int: u256 = 0x3086D221A7D46BCD_E86C90E49284EB15_3DAA8A1471E8CA7F_E893209A45DBB031;
const g2_int: u256 = 0xE4437ED6010E8828_6F547FA90ABFE4C4_221208AC9DF506C6_1571B4AE8AC47F71;
const b1_negated_int: u256 = 0xE4437ED6010E8828_6F547FA90ABFE4C3;
const b2_negated_int: u256 = n_int - 0x3086D221A7D46BCD_E86C90E49284EB15;
const b1_pos_128: u128 = 0xE4437ED6010E8828_6F547FA90ABFE4C3;
const b2_pos_128: u128 = 0x3086D221A7D46BCD_E86C90E49284EB15;

comptime {
    assert(n_c[2] == 1);
    @setEvalBranchQuota(10_000);
    const n: comptime_int = n_int;
    const lambda: comptime_int = lambda_int;
    assert((lambda * lambda * lambda) % n == 1);
    assert(lambda != 1);
    assert(n_c_int == (@as(u256, 1) << 128) + n_c_lo128);
    assert(b1_pos_128 == b1_negated_int);
    assert(n_int - b2_pos_128 == b2_negated_int);
    assert((((@as(u512, n_int - 1) * g1_int) + (@as(u512, 1) << 383)) >> 384) < (1 << 128));
    assert((((@as(u512, n_int - 1) * g2_int) + (@as(u512, 1) << 383)) >> 384) < (1 << 128));
}

pub const Scalar = struct {
    limbs: [4]u64,

    pub const zero: Scalar = .{ .limbs = .{ 0, 0, 0, 0 } };
    pub const one: Scalar = .{ .limbs = .{ 1, 0, 0, 0 } };

    pub fn from_int(value: u256) Scalar {
        assert(value < n_int);
        var scalar: Scalar = undefined;
        inline for (0..4) |index| scalar.limbs[index] = @truncate(value >> (64 * index));
        return scalar;
    }

    pub fn to_int(scalar: Scalar) u256 {
        var value: u256 = 0;
        inline for (0..4) |index| value |= @as(u256, scalar.limbs[index]) << (64 * index);
        assert(value < n_int);
        return value;
    }

    fn read_limbs(bytes: *const [32]u8) [4]u64 {
        var limbs: [4]u64 = undefined;
        inline for (0..4) |index| {
            limbs[index] = std.mem.readInt(u64, bytes[32 - 8 * (index + 1) ..][0..8], .big);
        }
        return limbs;
    }

    /// Parses 32 big-endian bytes; null unless the value is below n.
    pub fn from_bytes(bytes: *const [32]u8) ?Scalar {
        const limbs = read_limbs(bytes);
        const reduced = reduce_once(limbs, 0);
        if (!std.mem.eql(u64, &limbs, &reduced.limbs)) return null;
        assert(reduced.limbs[3] == limbs[3]);
        return reduced;
    }

    /// Parses 32 big-endian bytes reduced mod n (any 256-bit value).
    pub fn from_bytes_reduce(bytes: *const [32]u8) Scalar {
        const scalar = reduce_once(read_limbs(bytes), 0);
        assert(scalar.limbs[3] <= n_int >> 192);
        return scalar;
    }

    pub fn to_bytes(scalar: Scalar) [32]u8 {
        assert(scalar.limbs[3] <= n_int >> 192);
        var bytes: [32]u8 = undefined;
        inline for (0..4) |index| {
            std.mem.writeInt(u64, bytes[32 - 8 * (index + 1) ..][0..8], scalar.limbs[index], .big);
        }
        return bytes;
    }

    pub fn is_zero(scalar: Scalar) bool {
        return (scalar.limbs[0] | scalar.limbs[1] | scalar.limbs[2] | scalar.limbs[3]) == 0;
    }

    pub fn equal(a: Scalar, b: Scalar) bool {
        return std.mem.eql(u64, &a.limbs, &b.limbs);
    }

    /// True when the scalar exceeds n / 2 (a "high-s" signature value).
    pub fn is_high(scalar: Scalar) bool {
        return scalar.to_int() > n_int / 2;
    }

    /// 1 when scalar > n / 2, from the borrow of n / 2 - scalar. Branch-free.
    pub fn is_high_bit(scalar: Scalar) u1 {
        const half = from_int_unchecked(n_int / 2);
        var borrow: u1 = 0;
        inline for (0..4) |index| {
            const step = @subWithOverflow(half.limbs[index], scalar.limbs[index]);
            const step_borrow = @subWithOverflow(step[0], borrow);
            borrow = step[1] | step_borrow[1];
        }
        return @truncate(ct.barrier(borrow));
    }

    /// `b` when `flag` is 1, else `a`, in constant time.
    pub fn select(a: Scalar, b: Scalar, flag: u1) Scalar {
        const mask = ct.mask(flag);
        var result: Scalar = undefined;
        inline for (0..4) |index| {
            result.limbs[index] = (a.limbs[index] & ~mask) | (b.limbs[index] & mask);
        }
        assert(@popCount(mask) == 0 or @popCount(mask) == 64);
        return result;
    }

    /// Reduces `value = top * 2^256 + limbs` (value < 2n) to below n. Branch-free.
    fn reduce_once(limbs: [4]u64, top: u64) Scalar {
        assert(top <= 1);
        // value >= n exactly when top is set or limbs + n_c overflows; then
        // value - n = limbs + n_c (mod 2^256).
        var shifted: [4]u64 = undefined;
        var accumulator: u128 = 0;
        inline for (0..4) |index| {
            const addend: u64 = if (index < 3) n_c[index] else 0;
            accumulator = (accumulator >> 64) + limbs[index] + addend;
            shifted[index] = @truncate(accumulator);
        }
        const overflow: u64 = @as(u64, @truncate(accumulator >> 64)) | top;
        const mask = 0 -% overflow;
        var result: Scalar = undefined;
        inline for (0..4) |index| {
            result.limbs[index] = (shifted[index] & mask) | (limbs[index] & ~mask);
        }
        assert(result.limbs[3] <= n_int >> 192);
        return result;
    }

    pub fn add(a: Scalar, b: Scalar) Scalar {
        var limbs: [4]u64 = undefined;
        var accumulator: u128 = 0;
        inline for (0..4) |index| {
            accumulator = (accumulator >> 64) + a.limbs[index] + b.limbs[index];
            limbs[index] = @truncate(accumulator);
        }
        return reduce_once(limbs, @truncate(accumulator >> 64));
    }

    pub fn neg(a: Scalar) Scalar {
        // n - a, mapped to zero when a is zero.
        const n = from_int_unchecked(n_int);
        var limbs: [4]u64 = undefined;
        var borrow: u1 = 0;
        inline for (0..4) |index| {
            const step = @subWithOverflow(n.limbs[index], a.limbs[index]);
            const step_borrow = @subWithOverflow(step[0], borrow);
            limbs[index] = step_borrow[0];
            borrow = step[1] | step_borrow[1];
        }
        assert(borrow == 0);
        const mask = 0 -% @as(u64, @intFromBool(!a.is_zero()));
        inline for (0..4) |index| limbs[index] &= mask;
        return .{ .limbs = limbs };
    }

    pub fn sub(a: Scalar, b: Scalar) Scalar {
        return a.add(b.neg());
    }

    fn from_int_unchecked(value: u256) Scalar {
        var scalar: Scalar = undefined;
        inline for (0..4) |index| scalar.limbs[index] = @truncate(value >> (64 * index));
        return scalar;
    }

    inline fn mul_u512(a: u256, b: u256) u512 {
        if (comptime builtin.cpu.arch == .aarch64) {
            return arm64_u256.mul_u512(a, b);
        }
        return std.math.mulWide(u256, a, b);
    }

    /// Multiplies 256-bit `h` by 129-bit `n_c = 2^128 + n_c_lo128` using two 128x128 muls.
    inline fn mul_by_nc(h: u256) u512 {
        const h_lo: u128 = @truncate(h);
        const h_hi: u128 = @truncate(h >> 128);
        const p0 = std.math.mulWide(u128, h_lo, n_c_lo128);
        const p1 = std.math.mulWide(u128, h_hi, n_c_lo128);
        return @as(u512, p0) + (@as(u512, p1) << 128) + (@as(u512, h) << 128);
    }

    pub fn mul(a: Scalar, b: Scalar) Scalar {
        const prod = mul_u512(@bitCast(a.limbs), @bitCast(b.limbs));
        const s1 = @as(u512, @as(u256, @truncate(prod))) + mul_by_nc(@truncate(prod >> 256));
        const hi2_lo: u128 = @truncate(s1 >> 256);
        const hi2_top: u256 = @truncate(s1 >> 384);
        assert(hi2_top <= 1);
        const p2 = @as(u512, std.math.mulWide(u128, hi2_lo, n_c_lo128)) +
            (@as(u512, hi2_lo) << 128) +
            (@as(u512, hi2_top * n_c_int) << 128);
        const s2 = @as(u512, @as(u256, @truncate(s1))) + p2;
        const carry: u256 = @truncate(s2 >> 256);
        assert(carry <= 2);
        const r1 = @addWithOverflow(@as(u256, @truncate(s2)), carry * n_c_int);
        const r2 = @addWithOverflow(r1[0], @as(u256, r1[1]) * n_c_int);
        assert(r2[1] == 0);
        return reduce_once(@bitCast(r2[0]), 0);
    }

    pub fn sqr(a: Scalar) Scalar {
        return a.mul(a);
    }

    /// a^(n-2) by a fixed 4-bit window over the public exponent. Constant time.
    pub fn invert(a: Scalar) Scalar {
        var powers: [16]Scalar = undefined;
        powers[0] = one;
        powers[1] = a;
        for (2..16) |index| powers[index] = powers[index - 1].mul(a);
        const exponent = n_int - 2;
        var result = one;
        for (0..64) |step| {
            const shift: u8 = @intCast(252 - 4 * step);
            const nibble: u4 = @truncate(exponent >> shift);
            if (step != 0) {
                for (0..4) |_| result = result.sqr();
            }
            // The exponent is public, so skipping zero nibbles leaks nothing.
            if (nibble != 0) result = result.mul(powers[nibble]);
        }
        assert(a.is_zero() or result.mul(a).equal(one));
        return result;
    }
};

/// A scalar half of magnitude below 2^129 with its sign.
pub const SignedHalf = struct {
    magnitude: [4]u64,
    negative: bool,
};

/// round(k * g / 2^384), the GLV rounding step.
fn mul_shift_384(k: u256, g: u256) u128 {
    assert(k < n_int);
    const product = Scalar.mul_u512(k, g);
    const rounded = (product >> 384) + ((product >> 383) & 1);
    assert(rounded < (1 << 128));
    return @intCast(rounded);
}

/// Splits k into (r1, r2) with k = r1 + r2 * lambda (mod n), both of small magnitude.
pub fn split_lambda(k: Scalar) [2]SignedHalf {
    const k_int = k.to_int();
    const c1 = mul_shift_384(k_int, g1_int);
    const c2 = mul_shift_384(k_int, g2_int);
    // b1_negated = b1_pos, b2_negated = -b2_pos (mod n), so r2 = p1 - p2 with |r2| < 2^128.
    const p1 = std.math.mulWide(u128, c1, b1_pos_128);
    const p2 = std.math.mulWide(u128, c2, b2_pos_128);
    const r2_neg = p1 < p2;
    const r2_abs: u256 = if (r2_neg) p2 - p1 else p1 - p2;
    assert(r2_abs < (1 << 128));

    // Compute (r2_abs * lambda) mod n via one 128x256 product and one 128x128 n_c fold.
    const r2_128: u128 = @truncate(r2_abs);
    const lam_lo: u128 = @truncate(lambda_int);
    const lam_hi: u128 = @truncate(lambda_int >> 128);
    const rl = @as(u512, std.math.mulWide(u128, r2_128, lam_lo)) +
        (@as(u512, std.math.mulWide(u128, r2_128, lam_hi)) << 128);
    const rl_hi: u128 = @truncate(rl >> 256);
    const rl_f = @as(u512, @as(u256, @truncate(rl))) +
        @as(u512, std.math.mulWide(u128, rl_hi, n_c_lo128)) +
        (@as(u512, rl_hi) << 128);
    const rl_c: u256 = @truncate(rl_f >> 256);
    assert(rl_c <= 2);
    const rl_r1 = @addWithOverflow(@as(u256, @truncate(rl_f)), rl_c * n_c_int);
    const rl_r2 = @addWithOverflow(rl_r1[0], @as(u256, rl_r1[1]) * n_c_int);
    assert(rl_r2[1] == 0);
    const r2_lam = if (rl_r2[0] >= n_int) rl_r2[0] - n_int else rl_r2[0];

    const r1: u256 = if (r2_neg) blk: {
        const sum = @addWithOverflow(k_int, r2_lam);
        break :blk if (sum[1] != 0 or sum[0] >= n_int) sum[0] -% n_int else sum[0];
    } else if (k_int >= r2_lam) k_int - r2_lam else k_int +% (n_int - r2_lam);

    const r1_neg = r1 > n_int / 2;
    const r1_abs: u256 = if (r1_neg) n_int - r1 else r1;
    assert(r1_abs < (1 << 129));
    return .{
        .{ .magnitude = @bitCast(r1_abs), .negative = r1_neg },
        .{ .magnitude = @bitCast(r2_abs), .negative = r2_neg },
    };
}

/// Maximum wNAF length for a magnitude below 2^129 (one extra digit for the carry).
pub const wnaf_length_max = 131;

/// Width-`window` non-adjacent form of a magnitude below 2^129: odd digits in
/// (-2^(window-1), 2^(window-1)), at least `window - 1` zeros between non-zero
/// digits. Returns the digit count (index of the highest non-zero digit + 1).
pub fn wnaf(magnitude: [4]u64, comptime window: u4, digits: *[wnaf_length_max]i16) u32 {
    comptime assert(window >= 2 and window <= 15);
    assert(magnitude[3] == 0 and magnitude[2] <= 1);
    const padded: [5]u64 = .{ magnitude[0], magnitude[1], magnitude[2], 0, 0 };
    var bit: u32 = 0;
    var carry: u32 = 0;
    var length: u32 = 0;
    while (bit < wnaf_length_max) {
        const word_bit: u32 = @intCast((padded[bit / 64] >> @intCast(bit % 64)) & 1);
        if (word_bit == carry) {
            digits[bit] = 0;
            bit += 1;
            continue;
        }
        const word = bits_at(&padded, bit, window) + carry;
        carry = (word >> (window - 1)) & 1;
        const digit: i32 = @as(i32, @intCast(word)) - @as(i32, @intCast(carry << window));
        assert(digit & 1 == 1);
        digits[bit] = @intCast(digit);
        length = bit + 1;
        const next_bit = @min(bit + window, wnaf_length_max);
        var z = bit + 1;
        while (z < next_bit) : (z += 1) digits[z] = 0;
        bit = next_bit;
    }
    assert(carry == 0);
    return length;
}

fn bits_at(padded: *const [5]u64, bit: u32, comptime count: u4) u32 {
    assert(bit < wnaf_length_max);
    const limb = bit / 64;
    const offset: u6 = @intCast(bit % 64);
    var value = padded[limb] >> offset;
    if (offset != 0) value |= padded[limb + 1] << @intCast(@as(u7, 64) - offset);
    return @intCast(value & ((@as(u64, 1) << count) - 1));
}

const testing = std.testing;
const Prng = @import("../../../testing/prng.zig").Prng;

fn random_scalar(prng: *Prng) Scalar {
    const value: u256 = switch (prng.below(6)) {
        0 => prng.below(3),
        1 => n_int - 1 - prng.below(3),
        2 => n_int / 2 + prng.below(3) - 1,
        else => @as(u256, prng.int(u128)) << 128 | prng.int(u128),
    };
    return Scalar.from_int(value % n_int);
}

test "scalar: arithmetic matches u512 reference" {
    var prng = Prng.init(0x7363616c6172);
    const n: u512 = n_int;
    for (0..3000) |_| {
        const a = random_scalar(&prng);
        const b = random_scalar(&prng);
        const x: u512 = a.to_int();
        const y: u512 = b.to_int();
        try testing.expectEqual(@as(u256, @intCast((x + y) % n)), a.add(b).to_int());
        try testing.expectEqual(@as(u256, @intCast((x + n - y) % n)), a.sub(b).to_int());
        try testing.expectEqual(@as(u256, @intCast((x * y) % n)), a.mul(b).to_int());
        try testing.expectEqual(@as(u256, @intCast((n - x) % n)), a.neg().to_int());
        try testing.expectEqual(x > n / 2, a.is_high());
        try testing.expectEqual(@intFromBool(x > n / 2), a.is_high_bit());
    }
    for (0..50) |_| {
        const a = random_scalar(&prng);
        if (a.is_zero()) continue;
        try testing.expect(a.mul(a.invert()).equal(Scalar.one));
    }
}

test "scalar: byte parsing" {
    const n_bytes: [32]u8 = @bitCast(@byteSwap(n_int));
    try testing.expect(Scalar.from_bytes(&n_bytes) == null);
    try testing.expect(Scalar.from_bytes_reduce(&n_bytes).is_zero());
    var below = n_bytes;
    below[31] -= 1;
    try testing.expectEqual(below, Scalar.from_bytes(&below).?.to_bytes());
    const all_ones: [32]u8 = @splat(0xff);
    try testing.expectEqual(@as(u256, n_c_int - 1), Scalar.from_bytes_reduce(&all_ones).to_int());
}

fn wnaf_value(digits: *const [wnaf_length_max]i16, length: u32) i512 {
    var value: i512 = 0;
    var index = length;
    while (index > 0) {
        index -= 1;
        value = value * 2 + digits[index];
    }
    return value;
}

test "scalar: GLV split and wNAF recode" {
    var prng = Prng.init(0x676c76);
    const lambda = Scalar.from_int(lambda_int);
    var digits: [wnaf_length_max]i16 = undefined;
    for (0..2000) |_| {
        const k = random_scalar(&prng);
        const halves = split_lambda(k);
        var parts: [2]Scalar = undefined;
        for (halves, &parts) |half, *part| {
            const magnitude: u256 = @as(u256, half.magnitude[2]) << 128 |
                @as(u256, half.magnitude[1]) << 64 | half.magnitude[0];
            try testing.expect(magnitude < (1 << 128));
            part.* = Scalar.from_int(magnitude);
            if (half.negative) part.* = part.neg();
            const window: u4 = @intCast(2 + prng.below(14));
            const length = switch (window) {
                inline 2...15 => |w| wnaf(half.magnitude, w, &digits),
                else => unreachable,
            };
            try testing.expectEqual(@as(i512, magnitude), wnaf_value(&digits, length));
        }
        try testing.expect(parts[0].add(parts[1].mul(lambda)).equal(k));
    }
}
