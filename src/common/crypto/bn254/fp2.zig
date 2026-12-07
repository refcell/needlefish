//! Fp2 = Fp[u] / (u^2 + 1), the quadratic extension carrying the G2 twist.
//!
//! The API mirrors `montgomery.Field` (add, sub, mul, square, inverse, ...) so the
//! generic Jacobian curve code in `curve.zig` serves both G1 and G2.

const std = @import("std");
const assert = std.debug.assert;
const Fp = @import("fp.zig").Fp;

const arm64_u256 = @import("../arm64_u256.zig");
const arm64_asm = @import("arm64_asm.zig");
pub const Fp2 = struct {
    c0: Fp,
    c1: Fp,

    pub const zero: Fp2 = .{ .c0 = .zero, .c1 = .zero };
    pub const one: Fp2 = .{ .c0 = .one, .c1 = .zero };

    /// Element for compile-time integers c0 + c1 * u.
    pub fn from_ints(comptime c0: comptime_int, comptime c1: comptime_int) Fp2 {
        return .{ .c0 = Fp.from_int_comptime(c0), .c1 = Fp.from_int_comptime(c1) };
    }

    pub fn is_zero(a: Fp2) bool {
        return a.c0.is_zero() and a.c1.is_zero();
    }

    pub fn eql(a: Fp2, b: Fp2) bool {
        return a.c0.eql(b.c0) and a.c1.eql(b.c1);
    }

    pub inline fn add(a: Fp2, b: Fp2) Fp2 {
        return .{ .c0 = Fp.add_fast4(a.c0, b.c0), .c1 = Fp.add_fast4(a.c1, b.c1) };
    }

    pub inline fn sub(a: Fp2, b: Fp2) Fp2 {
        return .{ .c0 = Fp.sub_fast4(a.c0, b.c0), .c1 = Fp.sub_fast4(a.c1, b.c1) };
    }

    pub inline fn double(a: Fp2) Fp2 {
        return .{ .c0 = Fp.double_fast4(a.c0), .c1 = Fp.double_fast4(a.c1) };
    }

    pub inline fn half(a: Fp2) Fp2 {
        return .{ .c0 = Fp.half_fast4(a.c0), .c1 = Fp.half_fast4(a.c1) };
    }

    pub inline fn neg(a: Fp2) Fp2 {
        return .{ .c0 = Fp.sub_fast4(.zero, a.c0), .c1 = Fp.sub_fast4(.zero, a.c1) };
    }

    /// Complex conjugate; equals the p-power Frobenius on Fp2.
    pub inline fn conjugate(a: Fp2) Fp2 {
        return .{ .c0 = a.c0, .c1 = Fp.sub_fast4(.zero, a.c1) };
    }

    /// Double-width unreduced Fp2 product with `c0, c1 < p * 2^256`.
    pub const Wide = struct {
        c0: u512,
        c1: u512,

        pub inline fn reduce(w: Wide) Fp2 {
            assert(w.c0 < Fp.modulus_wide and w.c1 < Fp.modulus_wide);
            if (comptime arm64_asm.supported) return arm64_asm.fp2_reduce(&w);
            return .{
                .c0 = Fp.reduce_wide_u512(w.c0),
                .c1 = Fp.reduce_wide_u512(w.c1),
            };
        }

        pub inline fn add(a: Wide, b: Wide) Wide {
            return .{
                .c0 = Fp.add_wide_u512(a.c0, b.c0),
                .c1 = Fp.add_wide_u512(a.c1, b.c1),
            };
        }

        pub inline fn sub(a: Wide, b: Wide) Wide {
            return .{
                .c0 = Fp.sub_wide_u512(a.c0, b.c0),
                .c1 = Fp.sub_wide_u512(a.c1, b.c1),
            };
        }

        /// Multiplies `(c0 + c1*u)` by `xi = 9 + u` modulo `p * 2^256` without reduction.
        pub inline fn mul_by_nonresidue(w: Wide) Wide {
            return .{
                .c0 = Fp.sub_wide_u512(Fp.mul9_wide_u512(w.c0), w.c1),
                .c1 = Fp.add_wide_u512(Fp.mul9_wide_u512(w.c1), w.c0),
            };
        }
    };

    /// Unreduced Karatsuba product: three u512 products, zero Montgomery reductions.
    pub noinline fn mul_wide(a: Fp2, b: Fp2) Wide {
        const a0: u256 = a.c0.raw_u256();
        const a1: u256 = a.c1.raw_u256();
        const b0: u256 = b.c0.raw_u256();
        const b1: u256 = b.c1.raw_u256();
        const v0 = if (comptime arm64_u256.supported)
            arm64_u256.mul_u512(a0, b0)
        else
            @as(u512, a0) * b0;
        const v1 = if (comptime arm64_u256.supported)
            arm64_u256.mul_u512(a1, b1)
        else
            @as(u512, a1) * b1;
        const cross = if (comptime arm64_u256.supported)
            arm64_u256.mul_u512(a0 + a1, b0 + b1)
        else
            @as(u512, a0 + a1) * (b0 + b1);
        return .{ .c0 = Fp.sub_wide_u512(v0, v1), .c1 = cross - v0 - v1 };
    }

    /// Karatsuba with lazy reduction: three u512 products, two Montgomery reductions.
    pub fn mul(a: Fp2, b: Fp2) Fp2 {
        if (comptime arm64_asm.supported) return arm64_asm.fp2_mul(&a, &b);
        return mul_wide(a, b).reduce();
    }

    /// Complex squaring: two base-field multiplications.
    pub fn square(a: Fp2) Fp2 {
        if (comptime arm64_asm.supported) return arm64_asm.fp2_sqr(&a);
        const product = Fp.mul_fast4(a.c0, a.c1);
        const c0 = Fp.mul_fast4(Fp.add_fast4(a.c0, a.c1), Fp.sub_fast4(a.c0, a.c1));
        return .{ .c0 = c0, .c1 = Fp.double_fast4(product) };
    }

    pub inline fn mul_by_fp(a: Fp2, b: Fp) Fp2 {
        if (comptime arm64_asm.supported) return arm64_asm.fp2_mul_fp(&a, &b);
        return .{ .c0 = Fp.mul_fast4(a.c0, b), .c1 = Fp.mul_fast4(a.c1, b) };
    }

    /// Multiplies by the sextic non-residue xi = 9 + u.
    pub inline fn mul_by_nonresidue(a: Fp2) Fp2 {
        const a0: u320 = a.c0.raw_u256();
        const a1: u320 = a.c1.raw_u256();
        return .{
            .c0 = Fp.reduce_small_multiple(a0 * 9 + @as(u320, Fp.modulus) - a1),
            .c1 = Fp.reduce_small_multiple(a1 * 9 + a0),
        };
    }

    /// Multiplicative inverse; inverse(0) = 0.
    pub fn inverse(a: Fp2) Fp2 {
        const norm = a.c0.square().add(a.c1.square());
        const norm_inverse = norm.inverse();
        const result: Fp2 = .{ .c0 = a.c0.mul(norm_inverse), .c1 = a.c1.mul(norm_inverse).neg() };
        assert(a.is_zero() or result.mul(a).eql(one));
        assert(!a.is_zero() or result.is_zero());
        return result;
    }

    /// a^(p^power) for power in [0, 12): conjugation for odd powers.
    pub fn frobenius(a: Fp2, power: u32) Fp2 {
        assert(power < 12);
        return if (power % 2 == 1) a.conjugate() else a;
    }
};

const testing = std.testing;
const Prng = @import("../../../testing/prng.zig").Prng;

pub fn random_fp2(prng: *Prng) Fp2 {
    return .{ .c0 = Fp.from_int(prng.int(u256)), .c1 = Fp.from_int(prng.int(u256)) };
}

test "fp2: ring laws, squaring, inverse, non-residue" {
    var prng = Prng.init(0xf2);
    const xi = Fp2.from_ints(9, 1);
    for (0..200) |_| {
        const a = random_fp2(&prng);
        const b = random_fp2(&prng);
        const c = random_fp2(&prng);
        try testing.expect(a.mul(b).eql(b.mul(a)));
        try testing.expect(a.mul(b.add(c)).eql(a.mul(b).add(a.mul(c))));
        try testing.expect(a.square().eql(a.mul(a)));
        try testing.expect(a.mul_by_nonresidue().eql(a.mul(xi)));
        try testing.expect(a.sub(b).add(b).eql(a));
        if (!a.is_zero()) try testing.expect(a.mul(a.inverse()).eql(Fp2.one));
    }
    // u^2 = -1.
    const u = Fp2.from_ints(0, 1);
    try testing.expect(u.square().eql(Fp2.one.neg()));
}
