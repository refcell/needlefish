//! Native zero-dependency FIPS 204 ML-DSA (ML-DSA-44, ML-DSA-65, ML-DSA-87)
//! and EIP-8355 precompile verification.
//!
//! Built on needlefish's own SIMD multi-lane SHAKE128/SHAKE256 (`shake.zig`)
//! and constant-time primitives (`ct.zig`). Verification streams matrix `A`
//! two rows at a time in parallel SIMD SHAKE128 batches, accumulates `A * z_hat`
//! in `i64` with a single Montgomery reduction per coefficient, applies sparse
//! hints directly, and streams `w1` into SHAKE256 without materializing `A`.
//!
//! `std.crypto.sign.mldsa` is used strictly inside `test` blocks as a
//! NIST FIPS 204 differential oracle.

const std = @import("std");
const assert = std.debug.assert;
const shake = @import("shake.zig");
const ct = @import("../ct.zig");

pub const Error = error{
    ContextTooLong,
    InvalidPublicKey,
    InvalidSecretKey,
    InvalidSignature,
    VerificationFailed,
};

const n: usize = 256;
const q: i32 = 8_380_417;
const q_half: i32 = (q - 1) / 2;
const d_bits: u5 = 13;
const d_half: i32 = 1 << (d_bits - 1);
const q_inv: i32 = 58_728_449; // q * q_inv == 1 (mod 2^32)
const zeta_root: u32 = 1753; // Primitive 512th root of unity mod q.
const f_mont: i32 = 41_978; // 256^-1 * 2^64 mod q (centered).
const f_mont_qinv: i32 = f_mont *% q_inv;
const max_reject_blocks: u32 = 64;
const max_sign_kappa: u32 = 65_536;
const shake_lanes: usize = shake.default_lanes;

const Vec4 = @Vector(4, i32);
const Vec4Wide = @Vector(4, i64);

const Poly = struct {
    coeffs: [n]i32 align(16),

    const zero: Poly = .{ .coeffs = @splat(0) };
};

inline fn secure_zero_poly(p: *Poly) void {
    const words: *[n / 4]Vec4 = @ptrCast(&p.coeffs);
    std.crypto.secureZero(Vec4, words);
}

inline fn secure_zero_polys(polys: []Poly) void {
    for (polys) |*p| secure_zero_poly(p);
}

inline fn secure_zero_acc(acc: *[n]i64) void {
    std.crypto.secureZero(i64, acc);
}

inline fn secure_zero_u64_bytes(comptime len: usize, buf: *align(8) [len]u8) void {
    comptime assert(len % 8 == 0);
    const words: *[len / 8]u64 = @ptrCast(buf);
    std.crypto.secureZero(u64, words);
}

fn mod_pow(base: u32, exp: u32) u32 {
    assert(base < @as(u32, @intCast(q)));
    var result: u64 = 1;
    var factor: u64 = base;
    var power = exp;
    var step: u32 = 0;
    while (power > 0 and step < 32) : (step += 1) {
        if ((power & 1) != 0) result = (result * factor) % @as(u64, @intCast(q));
        factor = (factor * factor) % @as(u64, @intCast(q));
        power >>= 1;
    }
    assert(power == 0);
    return @intCast(result);
}

fn to_mont_centered(value: u32) i32 {
    assert(value < @as(u32, @intCast(q)));
    const wide = (@as(u64, value) << 32) % @as(u64, @intCast(q));
    const val: i32 = @intCast(wide);
    const centered = if (val > q_half) val - q else val;
    assert(centered >= -q_half and centered <= q_half);
    return centered;
}

const zetas: [n]i32 = blk: {
    @setEvalBranchQuota(200_000);
    var table: [n]i32 = undefined;
    for (0..n) |i| {
        const brv: u8 = @bitReverse(@as(u8, @intCast(i)));
        table[i] = to_mont_centered(mod_pow(zeta_root, brv));
    }
    break :blk table;
};

const zetas_qinv: [n]i32 = blk: {
    var table: [n]i32 = undefined;
    for (0..n) |i| table[i] = zetas[i] *% q_inv;
    break :blk table;
};

// Inverse NTT twiddles in sequential consumption order: -zetas[255], -zetas[254], ..., -zetas[1].
const inv_zetas: [n - 1]i32 = blk: {
    var table: [n - 1]i32 = undefined;
    for (0..n - 1) |i| table[i] = -zetas[n - 1 - i];
    break :blk table;
};

const inv_zetas_qinv: [n - 1]i32 = blk: {
    var table: [n - 1]i32 = undefined;
    for (0..n - 1) |i| table[i] = inv_zetas[i] *% q_inv;
    break :blk table;
};

// Fused last-layer inverse NTT twiddle * f_mont * R^-1 mod q (centered).
const last_inv_zeta_f: i32 = blk: {
    const prod: i64 = @as(i64, inv_zetas[n - 2]) * @as(i64, f_mont);
    const reduced = mont_reduce(prod);
    if (reduced > q_half) break :blk reduced - q;
    if (reduced < -q_half) break :blk reduced + q;
    break :blk reduced;
};
const last_inv_zeta_f_qinv: i32 = last_inv_zeta_f *% q_inv;

comptime {
    assert(@as(u32, @intCast(q)) *% @as(u32, @intCast(q_inv)) == 1);
    assert(mod_pow(zeta_root, 256) == @as(u32, @intCast(q - 1)));
    assert(mod_pow(zeta_root, 512) == 1);
    assert((@as(u64, @intCast(f_mont)) * 256) % @as(u64, @intCast(q)) ==
        ((@as(u64, 1) << 32) % @as(u64, @intCast(q))) *
            ((@as(u64, 1) << 32) % @as(u64, @intCast(q))) % @as(u64, @intCast(q)));
    assert(last_inv_zeta_f >= -q_half and last_inv_zeta_f <= q_half);
}

inline fn mont_reduce(a: i64) i32 {
    const limit: i64 = (@as(i64, 1) << 31) * @as(i64, q);
    assert(a > -limit and a < limit);
    const lo: i32 = @truncate(a);
    const t: i32 = lo *% q_inv;
    const out: i32 = @intCast((a - @as(i64, t) * @as(i64, q)) >> 32);
    assert(out > -q and out < q);
    return out;
}

inline fn mont_mul_twiddle(a: Vec4, z: i32, zq: i32) Vec4 {
    assert(z >= -q_half and z <= q_half);
    assert(zq == z *% q_inv);
    const prod: Vec4Wide = @as(Vec4Wide, a) * @as(Vec4Wide, @splat(z));
    const t: Vec4 = a *% @as(Vec4, @splat(zq));
    const reduced: Vec4Wide = (prod - @as(Vec4Wide, t) * @as(Vec4Wide, @splat(q))) >> @splat(32);
    return @truncate(reduced);
}

inline fn mont_mul_twiddle_vec(a: Vec4, z: Vec4, zq: Vec4) Vec4 {
    const prod: Vec4Wide = @as(Vec4Wide, a) * @as(Vec4Wide, z);
    const t: Vec4 = a *% zq;
    const reduced: Vec4Wide = (prod - @as(Vec4Wide, t) * @as(Vec4Wide, @splat(q))) >> @splat(32);
    return @truncate(reduced);
}

inline fn mont_reduce_vec4(acc: Vec4Wide) Vec4 {
    const lo: Vec4 = @truncate(acc);
    const t: Vec4 = lo *% @as(Vec4, @splat(q_inv));
    const reduced: Vec4Wide = (acc - @as(Vec4Wide, t) * @as(Vec4Wide, @splat(q))) >> @splat(32);
    return @truncate(reduced);
}

fn caddq_poly(p: *Poly) void {
    const q_vec: Vec4 = @splat(q);
    const shift: @Vector(4, u5) = @splat(31);
    var i: usize = 0;
    while (i < n) : (i += 4) {
        const v: Vec4 = p.coeffs[i..][0..4].*;
        const res = v + ((v >> shift) & q_vec);
        p.coeffs[i..][0..4].* = res;
    }
    assert(p.coeffs[0] >= 0 and p.coeffs[0] < q);
    assert(p.coeffs[n - 1] >= 0 and p.coeffs[n - 1] < q);
}

fn center_poly(p: *Poly) void {
    const q_vec: Vec4 = @splat(q);
    const half_vec: Vec4 = @splat(q_half);
    const shift: @Vector(4, u5) = @splat(31);
    var i: usize = 0;
    while (i < n) : (i += 4) {
        var v: Vec4 = p.coeffs[i..][0..4].*;
        v -= ((half_vec - v) >> shift) & q_vec;
        v += ((half_vec + v) >> shift) & q_vec;
        p.coeffs[i..][0..4].* = v;
    }
    assert(p.coeffs[0] >= -q_half and p.coeffs[0] <= q_half);
    assert(p.coeffs[n - 1] >= -q_half and p.coeffs[n - 1] <= q_half);
}

fn ntt_large_layers(p: *Poly) void {
    var k: usize = 0;
    var len: usize = 128;
    while (len >= 4) : (len >>= 1) {
        var start: usize = 0;
        while (start < n) : (start += 2 * len) {
            k += 1;
            const z = zetas[k];
            const zq = zetas_qinv[k];
            var j: usize = start;
            while (j < start + len) : (j += 4) {
                const u: Vec4 = p.coeffs[j..][0..4].*;
                const v: Vec4 = p.coeffs[j + len ..][0..4].*;
                const t = mont_mul_twiddle(v, z, zq);
                p.coeffs[j..][0..4].* = u + t;
                p.coeffs[j + len ..][0..4].* = u - t;
            }
        }
    }
    assert(k == 63);
    assert(len == 2);
}

fn ntt_small_layers(p: *Poly) void {
    // Layer len = 2: 64 blocks (k = 64..127), processed two blocks (8 coeffs) per step.
    var k: usize = 64;
    var start: usize = 0;
    while (start < n) : (start += 8) {
        const a: Vec4 = p.coeffs[start..][0..4].*;
        const b: Vec4 = p.coeffs[start + 4 ..][0..4].*;
        const u = @shuffle(i32, a, b, [4]i32{ 0, 1, ~@as(i32, 0), ~@as(i32, 1) });
        const v = @shuffle(i32, a, b, [4]i32{ 2, 3, ~@as(i32, 2), ~@as(i32, 3) });
        const z: Vec4 = .{ zetas[k], zetas[k], zetas[k + 1], zetas[k + 1] };
        const zq: Vec4 = .{
            zetas_qinv[k],     zetas_qinv[k],
            zetas_qinv[k + 1], zetas_qinv[k + 1],
        };
        const t = mont_mul_twiddle_vec(v, z, zq);
        const u_out = u + t;
        const v_out = u - t;
        p.coeffs[start..][0..4].* = @shuffle(
            i32,
            u_out,
            v_out,
            [4]i32{ 0, 1, ~@as(i32, 0), ~@as(i32, 1) },
        );
        p.coeffs[start + 4 ..][0..4].* = @shuffle(
            i32,
            u_out,
            v_out,
            [4]i32{ 2, 3, ~@as(i32, 2), ~@as(i32, 3) },
        );
        k += 2;
    }
    assert(k == 128);

    // Layer len = 1: 128 blocks (k = 128..255), processed four blocks (8 coeffs) per step.
    start = 0;
    while (start < n) : (start += 8) {
        const a: Vec4 = p.coeffs[start..][0..4].*;
        const b: Vec4 = p.coeffs[start + 4 ..][0..4].*;
        const u = @shuffle(i32, a, b, [4]i32{ 0, 2, ~@as(i32, 0), ~@as(i32, 2) });
        const v = @shuffle(i32, a, b, [4]i32{ 1, 3, ~@as(i32, 1), ~@as(i32, 3) });
        const z: Vec4 = zetas[k..][0..4].*;
        const zq: Vec4 = zetas_qinv[k..][0..4].*;
        const t = mont_mul_twiddle_vec(v, z, zq);
        const u_out = u + t;
        const v_out = u - t;
        p.coeffs[start..][0..4].* = @shuffle(
            i32,
            u_out,
            v_out,
            [4]i32{ 0, ~@as(i32, 0), 1, ~@as(i32, 1) },
        );
        p.coeffs[start + 4 ..][0..4].* = @shuffle(
            i32,
            u_out,
            v_out,
            [4]i32{ 2, ~@as(i32, 2), 3, ~@as(i32, 3) },
        );
        k += 4;
    }
    assert(k == 256);
}

fn ntt(p: *Poly) void {
    assert(p.coeffs[0] > -q and p.coeffs[0] < q);
    ntt_large_layers(p);
    ntt_small_layers(p);
    assert(p.coeffs[0] > -9 * q and p.coeffs[0] < 9 * q);
}

fn inv_ntt_small_layers(p: *Poly) void {
    // Layer len = 1: 128 blocks (inv_zetas[0..128]), 4 blocks per step.
    var k: usize = 0;
    var start: usize = 0;
    while (start < n) : (start += 8) {
        const a: Vec4 = p.coeffs[start..][0..4].*;
        const b: Vec4 = p.coeffs[start + 4 ..][0..4].*;
        const u = @shuffle(i32, a, b, [4]i32{ 0, 2, ~@as(i32, 0), ~@as(i32, 2) });
        const v = @shuffle(i32, a, b, [4]i32{ 1, 3, ~@as(i32, 1), ~@as(i32, 3) });
        const z: Vec4 = inv_zetas[k..][0..4].*;
        const zq: Vec4 = inv_zetas_qinv[k..][0..4].*;
        const u_out = u + v;
        const v_out = mont_mul_twiddle_vec(u - v, z, zq);
        p.coeffs[start..][0..4].* = @shuffle(
            i32,
            u_out,
            v_out,
            [4]i32{ 0, ~@as(i32, 0), 1, ~@as(i32, 1) },
        );
        p.coeffs[start + 4 ..][0..4].* = @shuffle(
            i32,
            u_out,
            v_out,
            [4]i32{ 2, ~@as(i32, 2), 3, ~@as(i32, 3) },
        );
        k += 4;
    }
    assert(k == 128);

    // Layer len = 2: 64 blocks (inv_zetas[128..192]), 2 blocks per step.
    start = 0;
    while (start < n) : (start += 8) {
        const a: Vec4 = p.coeffs[start..][0..4].*;
        const b: Vec4 = p.coeffs[start + 4 ..][0..4].*;
        const u = @shuffle(i32, a, b, [4]i32{ 0, 1, ~@as(i32, 0), ~@as(i32, 1) });
        const v = @shuffle(i32, a, b, [4]i32{ 2, 3, ~@as(i32, 2), ~@as(i32, 3) });
        const z: Vec4 = .{ inv_zetas[k], inv_zetas[k], inv_zetas[k + 1], inv_zetas[k + 1] };
        const zq: Vec4 = .{
            inv_zetas_qinv[k],     inv_zetas_qinv[k],
            inv_zetas_qinv[k + 1], inv_zetas_qinv[k + 1],
        };
        const u_out = u + v;
        const v_out = mont_mul_twiddle_vec(u - v, z, zq);
        p.coeffs[start..][0..4].* = @shuffle(
            i32,
            u_out,
            v_out,
            [4]i32{ 0, 1, ~@as(i32, 0), ~@as(i32, 1) },
        );
        p.coeffs[start + 4 ..][0..4].* = @shuffle(
            i32,
            u_out,
            v_out,
            [4]i32{ 2, 3, ~@as(i32, 2), ~@as(i32, 3) },
        );
        k += 2;
    }
    assert(k == 192);
}

fn inv_ntt_large_and_scale(p: *Poly) void {
    var k: usize = 192;
    var len: usize = 4;
    while (len <= 64) : (len <<= 1) {
        var start: usize = 0;
        while (start < n) : (start += 2 * len) {
            const z = inv_zetas[k];
            const zq = inv_zetas_qinv[k];
            k += 1;
            var j: usize = start;
            while (j < start + len) : (j += 4) {
                const u: Vec4 = p.coeffs[j..][0..4].*;
                const v: Vec4 = p.coeffs[j + len ..][0..4].*;
                p.coeffs[j..][0..4].* = u + v;
                p.coeffs[j + len ..][0..4].* = mont_mul_twiddle(u - v, z, zq);
            }
        }
    }
    assert(k == 254);

    // Final layer len = 128 fused with 256^-1 * R scaling.
    var j: usize = 0;
    while (j < 128) : (j += 4) {
        const u: Vec4 = p.coeffs[j..][0..4].*;
        const v: Vec4 = p.coeffs[j + 128 ..][0..4].*;
        p.coeffs[j..][0..4].* = mont_mul_twiddle(u + v, f_mont, f_mont_qinv);
        p.coeffs[j + 128 ..][0..4].* = mont_mul_twiddle(
            u - v,
            last_inv_zeta_f,
            last_inv_zeta_f_qinv,
        );
    }
    assert(j == 128);
}

fn inv_ntt_tomont(p: *Poly) void {
    assert(p.coeffs[0] > -q and p.coeffs[0] < q);
    inv_ntt_small_layers(p);
    inv_ntt_large_and_scale(p);
    assert(p.coeffs[0] > -q and p.coeffs[0] < q);
}

fn pointwise_acc(acc: *[n]i64, a: *const Poly, b: *const Poly) void {
    assert(@intFromPtr(acc) != 0 and @intFromPtr(a) != 0);
    var i: usize = 0;
    while (i < n) : (i += 4) {
        const av: Vec4 = a.coeffs[i..][0..4].*;
        const bv: Vec4 = b.coeffs[i..][0..4].*;
        const cur: Vec4Wide = acc[i..][0..4].*;
        acc[i..][0..4].* = cur + @as(Vec4Wide, av) * @as(Vec4Wide, bv);
    }
    assert(i == n);
}

fn pointwise_sub_mul(acc: *[n]i64, a: *const Poly, b: *const Poly) void {
    assert(@intFromPtr(acc) != 0 and @intFromPtr(b) != 0);
    var i: usize = 0;
    while (i < n) : (i += 4) {
        const av: Vec4 = a.coeffs[i..][0..4].*;
        const bv: Vec4 = b.coeffs[i..][0..4].*;
        const cur: Vec4Wide = acc[i..][0..4].*;
        acc[i..][0..4].* = cur - @as(Vec4Wide, av) * @as(Vec4Wide, bv);
    }
    assert(i == n);
}

fn mont_reduce_acc(acc: *const [n]i64, out: *Poly) void {
    assert(@intFromPtr(acc) != 0 and @intFromPtr(out) != 0);
    var i: usize = 0;
    while (i < n) : (i += 4) {
        const cur: Vec4Wide = acc[i..][0..4].*;
        out.coeffs[i..][0..4].* = mont_reduce_vec4(cur);
    }
    assert(out.coeffs[0] > -q and out.coeffs[0] < q);
}

fn pointwise_mul(a: *const Poly, b: *const Poly, out: *Poly) void {
    assert(@intFromPtr(a) != 0 and @intFromPtr(out) != 0);
    var i: usize = 0;
    while (i < n) : (i += 4) {
        const av: Vec4 = a.coeffs[i..][0..4].*;
        const bv: Vec4 = b.coeffs[i..][0..4].*;
        const prod: Vec4Wide = @as(Vec4Wide, av) * @as(Vec4Wide, bv);
        out.coeffs[i..][0..4].* = mont_reduce_vec4(prod);
    }
    assert(out.coeffs[0] > -q and out.coeffs[0] < q);
}

/// Branchless check: returns true iff any coefficient has `|c| >= bound`.
fn poly_exceeds_norm(p: *const Poly, bound: i32) bool {
    assert(bound > 0 and bound <= q_half);
    const bound_vec: Vec4 = @splat(bound);
    const shift: @Vector(4, u5) = @splat(31);
    var bad: @Vector(4, i32) = @splat(0);
    var i: usize = 0;
    while (i < n) : (i += 4) {
        const v: Vec4 = p.coeffs[i..][0..4].*;
        const sign = v >> shift;
        const abs_v = (v ^ sign) - sign;
        // Top bit set iff bound - 1 - abs_v < 0, i.e., abs_v >= bound.
        bad |= (bound_vec - @as(Vec4, @splat(1)) - abs_v) >> shift;
    }
    assert(i == n);
    const bits: [4]i32 = bad;
    const any: u64 = @as(u32, @bitCast(bits[0] | bits[1] | bits[2] | bits[3]));
    return ct.nonzero(any) != 0;
}

inline fn power2_round(a: i32) struct { r0: i32, r1: i32 } {
    assert(a >= 0 and a < q);
    const r1: i32 = (a + d_half - 1) >> d_bits;
    const r0: i32 = a - (r1 << d_bits);
    assert(r0 > -d_half and r0 <= d_half);
    assert(r1 >= 0 and r1 < 1024);
    return .{ .r0 = r0, .r1 = r1 };
}

inline fn decompose(a: i32, comptime gamma2: i32) struct { a0: i32, a1: i32 } {
    assert(a >= 0 and a < q);
    var a1: i32 = (a + 127) >> 7;
    if (gamma2 == 261_888) {
        a1 = (a1 * 1025 + (1 << 21)) >> 22;
        a1 &= 15;
    } else if (gamma2 == 95_232) {
        a1 = (a1 * 11_275 + (1 << 23)) >> 24;
        a1 ^= ((43 - a1) >> 31) & a1;
    } else {
        @compileError("unsupported gamma2");
    }
    var a0: i32 = a - a1 * (2 * gamma2);
    a0 -= ((q_half - a0) >> 31) & q;
    assert(a0 >= -gamma2 and a0 <= gamma2);
    return .{ .a0 = a0, .a1 = a1 };
}

fn decompose_high_bits_poly(p: *const Poly, comptime gamma2: i32, w1: *[n]u8) void {
    assert(p.coeffs[0] >= 0 and p.coeffs[0] < q);
    var i: usize = 0;
    while (i < n) : (i += 4) {
        const a: Vec4 = p.coeffs[i..][0..4].*;
        var a1: Vec4 = (a + @as(Vec4, @splat(127))) >> @splat(7);
        if (gamma2 == 261_888) {
            a1 = (a1 * @as(Vec4, @splat(1025)) + @as(Vec4, @splat(1 << 21))) >> @splat(22);
            a1 &= @as(Vec4, @splat(15));
        } else {
            a1 = (a1 * @as(Vec4, @splat(11_275)) + @as(Vec4, @splat(1 << 23))) >> @splat(24);
            a1 ^= ((@as(Vec4, @splat(43)) - a1) >> @splat(31)) & a1;
        }
        const lane: [4]i32 = a1;
        w1[i] = @intCast(lane[0]);
        w1[i + 1] = @intCast(lane[1]);
        w1[i + 2] = @intCast(lane[2]);
        w1[i + 3] = @intCast(lane[3]);
    }
    assert(i == n);
}

fn decompose_poly(p: *const Poly, comptime gamma2: i32, w0: *Poly, w1: *[n]u8) void {
    assert(p.coeffs[0] >= 0 and p.coeffs[0] < q);
    const alpha_vec: Vec4 = @splat(2 * gamma2);
    const half_vec: Vec4 = @splat(q_half);
    const q_vec: Vec4 = @splat(q);
    var i: usize = 0;
    while (i < n) : (i += 4) {
        const a: Vec4 = p.coeffs[i..][0..4].*;
        var a1: Vec4 = (a + @as(Vec4, @splat(127))) >> @splat(7);
        if (gamma2 == 261_888) {
            a1 = (a1 * @as(Vec4, @splat(1025)) + @as(Vec4, @splat(1 << 21))) >> @splat(22);
            a1 &= @as(Vec4, @splat(15));
        } else {
            a1 = (a1 * @as(Vec4, @splat(11_275)) + @as(Vec4, @splat(1 << 23))) >> @splat(24);
            a1 ^= ((@as(Vec4, @splat(43)) - a1) >> @splat(31)) & a1;
        }
        var a0 = a - a1 * alpha_vec;
        a0 -= ((half_vec - a0) >> @splat(31)) & q_vec;
        w0.coeffs[i..][0..4].* = a0;
        const lane: [4]i32 = a1;
        w1[i] = @intCast(lane[0]);
        w1[i + 1] = @intCast(lane[1]);
        w1[i + 2] = @intCast(lane[2]);
        w1[i + 3] = @intCast(lane[3]);
    }
    assert(i == n);
}

fn apply_sparse_hints(
    w: *const Poly,
    w1: *[n]u8,
    hint_positions: []const u8,
    comptime gamma2: i32,
) void {
    assert(hint_positions.len <= n);
    assert(w.coeffs[0] >= 0 and w.coeffs[0] < q);
    for (hint_positions) |pos| {
        const a = w.coeffs[pos];
        const a1: i32 = w1[pos];
        var a0 = a - a1 * (2 * gamma2);
        a0 -= ((q_half - a0) >> 31) & q;
        if (gamma2 == 261_888) {
            if (a0 > 0) {
                w1[pos] = @intCast((a1 + 1) & 15);
            } else {
                w1[pos] = @intCast((a1 - 1) & 15);
            }
        } else {
            if (a0 > 0) {
                w1[pos] = if (a1 == 43) 0 else @intCast(a1 + 1);
            } else {
                w1[pos] = if (a1 == 0) 43 else @intCast(a1 - 1);
            }
        }
    }
}

fn make_hint_poly(
    z0: *const Poly,
    w1: *const [n]u8,
    comptime gamma2: i32,
    out: *[n]u8,
) u32 {
    assert(z0.coeffs[0] > -q_half and z0.coeffs[0] < q_half);
    var count: u32 = 0;
    for (0..n) |i| {
        const c = z0.coeffs[i];
        const gt: u1 = @intFromBool(c > gamma2);
        const lt: u1 = @intFromBool(c < -gamma2);
        const eq_nz: u1 = @intFromBool(c == -gamma2) & @intFromBool(w1[i] != 0);
        const h: u8 = @intCast(ct.barrier(@as(u64, gt | lt | eq_nz)));
        out[i] = h;
        count += h;
    }
    assert(count <= n);
    return count;
}

/// Strict FIPS 204 canonical hint validation (indices monotonic per poly, zero trailing pad).
fn validate_hints(bytes: []const u8, comptime k_val: u8, comptime omega: u16) bool {
    assert(bytes.len == omega + k_val);
    assert(omega <= 255);
    var prev_end: u8 = 0;
    for (0..k_val) |i| {
        const end = bytes[omega + i];
        if (end < prev_end or end > omega) return false;
        var j: usize = prev_end;
        while (j < end) : (j += 1) {
            if (j > prev_end and bytes[j] <= bytes[j - 1]) return false;
        }
        prev_end = end;
    }
    var pad: usize = prev_end;
    while (pad < omega) : (pad += 1) {
        if (bytes[pad] != 0) return false;
    }
    return true;
}

fn pack_t1(t1: *const Poly, out: *[320]u8) void {
    assert(t1.coeffs[0] >= 0 and t1.coeffs[0] < 1024);
    var i: usize = 0;
    var j: usize = 0;
    while (i < 320) : (i += 5) {
        const c0: u32 = @intCast(t1.coeffs[j]);
        const c1: u32 = @intCast(t1.coeffs[j + 1]);
        const c2: u32 = @intCast(t1.coeffs[j + 2]);
        const c3: u32 = @intCast(t1.coeffs[j + 3]);
        out[i] = @truncate(c0);
        out[i + 1] = @truncate((c0 >> 8) | (c1 << 2));
        out[i + 2] = @truncate((c1 >> 6) | (c2 << 4));
        out[i + 3] = @truncate((c2 >> 4) | (c3 << 6));
        out[i + 4] = @truncate(c3 >> 2);
        j += 4;
    }
    assert(j == n);
}

/// Unpack `t1` and left-shift by `d_bits = 13` in one pass (output in `[0, q)`).
fn unpack_t1_shift(bytes: *const [320]u8, out: *Poly) void {
    assert(@intFromPtr(bytes) != 0 and @intFromPtr(out) != 0);
    var i: usize = 0;
    var j: usize = 0;
    while (i < 320) : (i += 5) {
        const b0: u32 = bytes[i];
        const b1: u32 = bytes[i + 1];
        const b2: u32 = bytes[i + 2];
        const b3: u32 = bytes[i + 3];
        const b4: u32 = bytes[i + 4];
        out.coeffs[j] = @intCast(((b0 | (b1 << 8)) & 0x3ff) << d_bits);
        out.coeffs[j + 1] = @intCast((((b1 >> 2) | (b2 << 6)) & 0x3ff) << d_bits);
        out.coeffs[j + 2] = @intCast((((b2 >> 4) | (b3 << 4)) & 0x3ff) << d_bits);
        out.coeffs[j + 3] = @intCast((((b3 >> 6) | (b4 << 2)) & 0x3ff) << d_bits);
        j += 4;
    }
    assert(j == n);
}

fn pack_t0(t0: *const Poly, out: *[416]u8) void {
    assert(t0.coeffs[0] > -d_half and t0.coeffs[0] <= d_half);
    var i: usize = 0;
    var j: usize = 0;
    while (i < 416) : (i += 13) {
        var t: [8]u32 = undefined;
        inline for (0..8) |lane| t[lane] = @intCast(d_half - t0.coeffs[j + lane]);
        out[i] = @truncate(t[0]);
        out[i + 1] = @truncate((t[0] >> 8) | (t[1] << 5));
        out[i + 2] = @truncate(t[1] >> 3);
        out[i + 3] = @truncate((t[1] >> 11) | (t[2] << 2));
        out[i + 4] = @truncate((t[2] >> 6) | (t[3] << 7));
        out[i + 5] = @truncate(t[3] >> 1);
        out[i + 6] = @truncate((t[3] >> 9) | (t[4] << 4));
        out[i + 7] = @truncate(t[4] >> 4);
        out[i + 8] = @truncate((t[4] >> 12) | (t[5] << 1));
        out[i + 9] = @truncate((t[5] >> 7) | (t[6] << 6));
        out[i + 10] = @truncate(t[6] >> 2);
        out[i + 11] = @truncate((t[6] >> 10) | (t[7] << 3));
        out[i + 12] = @truncate(t[7] >> 5);
        j += 8;
    }
    assert(j == n);
}

fn unpack_t0(bytes: *const [416]u8, out: *Poly) void {
    assert(@intFromPtr(bytes) != 0 and @intFromPtr(out) != 0);
    var i: usize = 0;
    var j: usize = 0;
    while (i < 416) : (i += 13) {
        const b = bytes[i..][0..13];
        var t: [8]u32 = undefined;
        t[0] = (@as(u32, b[0]) | (@as(u32, b[1]) << 8)) & 0x1fff;
        t[1] = ((@as(u32, b[1]) >> 5) | (@as(u32, b[2]) << 3) | (@as(u32, b[3]) << 11)) & 0x1fff;
        t[2] = ((@as(u32, b[3]) >> 2) | (@as(u32, b[4]) << 6)) & 0x1fff;
        t[3] = ((@as(u32, b[4]) >> 7) | (@as(u32, b[5]) << 1) | (@as(u32, b[6]) << 9)) & 0x1fff;
        t[4] = ((@as(u32, b[6]) >> 4) | (@as(u32, b[7]) << 4) | (@as(u32, b[8]) << 12)) & 0x1fff;
        t[5] = ((@as(u32, b[8]) >> 1) | (@as(u32, b[9]) << 7)) & 0x1fff;
        t[6] = ((@as(u32, b[9]) >> 6) | (@as(u32, b[10]) << 2) | (@as(u32, b[11]) << 10)) & 0x1fff;
        t[7] = (@as(u32, b[11]) >> 3) | (@as(u32, b[12]) << 5);
        inline for (0..8) |lane| out.coeffs[j + lane] = d_half - @as(i32, @intCast(t[lane]));
        j += 8;
    }
    assert(j == n);
}

fn pack_eta(p: *const Poly, comptime eta: u8, out: []u8) void {
    const expected_len: usize = if (eta == 2) 96 else 128;
    assert(out.len == expected_len);
    if (eta == 2) {
        var i: usize = 0;
        var j: usize = 0;
        while (i < 96) : (i += 3) {
            var t: [8]u32 = undefined;
            inline for (0..8) |lane| t[lane] = @intCast(@as(i32, eta) - p.coeffs[j + lane]);
            out[i] = @truncate(t[0] | (t[1] << 3) | (t[2] << 6));
            out[i + 1] = @truncate((t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7));
            out[i + 2] = @truncate((t[5] >> 1) | (t[6] << 2) | (t[7] << 5));
            j += 8;
        }
        assert(j == n);
    } else {
        var j: usize = 0;
        for (0..128) |i| {
            const c0: u32 = @intCast(@as(i32, eta) - p.coeffs[j]);
            const c1: u32 = @intCast(@as(i32, eta) - p.coeffs[j + 1]);
            out[i] = @truncate(c0 | (c1 << 4));
            j += 2;
        }
        assert(j == n);
    }
}

/// Constant-time unpack of secret polynomial; returns nonzero if any coefficient exceeds `2 * eta`.
fn unpack_eta_checked(bytes: []const u8, comptime eta: u8, out: *Poly) u64 {
    const expected_len: usize = if (eta == 2) 96 else 128;
    assert(bytes.len == expected_len);
    const max_val: u32 = 2 * @as(u32, eta);
    var bad: u64 = 0;
    if (eta == 2) {
        var i: usize = 0;
        var j: usize = 0;
        while (i < 96) : (i += 3) {
            const b0: u32 = bytes[i];
            const b1: u32 = bytes[i + 1];
            const b2: u32 = bytes[i + 2];
            const t = [8]u32{
                b0 & 7,
                (b0 >> 3) & 7,
                ((b0 >> 6) | (b1 << 2)) & 7,
                (b1 >> 1) & 7,
                (b1 >> 4) & 7,
                ((b1 >> 7) | (b2 << 1)) & 7,
                (b2 >> 2) & 7,
                (b2 >> 5) & 7,
            };
            inline for (0..8) |lane| {
                bad |= @intFromBool(t[lane] > max_val);
                out.coeffs[j + lane] = @as(i32, eta) - @as(i32, @intCast(t[lane]));
            }
            j += 8;
        }
        assert(j == n);
    } else {
        var j: usize = 0;
        for (0..128) |i| {
            const t0: u32 = bytes[i] & 15;
            const t1: u32 = bytes[i] >> 4;
            bad |= @intFromBool(t0 > max_val);
            bad |= @intFromBool(t1 > max_val);
            out.coeffs[j] = @as(i32, eta) - @as(i32, @intCast(t0));
            out.coeffs[j + 1] = @as(i32, eta) - @as(i32, @intCast(t1));
            j += 2;
        }
        assert(j == n);
    }
    return ct.barrier(bad);
}

fn pack_z(p: *const Poly, comptime gamma1_bits: u5, out: []u8) void {
    const gamma1: i32 = @as(i32, 1) << gamma1_bits;
    const expected_len: usize = (@as(usize, gamma1_bits) + 1) * n / 8;
    assert(out.len == expected_len);
    if (gamma1_bits == 17) {
        var i: usize = 0;
        var j: usize = 0;
        while (i < expected_len) : (i += 9) {
            const t0: u32 = @intCast(gamma1 - p.coeffs[j]);
            const t1: u32 = @intCast(gamma1 - p.coeffs[j + 1]);
            const t2: u32 = @intCast(gamma1 - p.coeffs[j + 2]);
            const t3: u32 = @intCast(gamma1 - p.coeffs[j + 3]);
            out[i] = @truncate(t0);
            out[i + 1] = @truncate(t0 >> 8);
            out[i + 2] = @truncate((t0 >> 16) | (t1 << 2));
            out[i + 3] = @truncate(t1 >> 6);
            out[i + 4] = @truncate((t1 >> 14) | (t2 << 4));
            out[i + 5] = @truncate(t2 >> 4);
            out[i + 6] = @truncate((t2 >> 12) | (t3 << 6));
            out[i + 7] = @truncate(t3 >> 2);
            out[i + 8] = @truncate(t3 >> 10);
            j += 4;
        }
        assert(j == n);
    } else {
        var i: usize = 0;
        var j: usize = 0;
        while (i < expected_len) : (i += 5) {
            const t0: u32 = @intCast(gamma1 - p.coeffs[j]);
            const t1: u32 = @intCast(gamma1 - p.coeffs[j + 1]);
            out[i] = @truncate(t0);
            out[i + 1] = @truncate(t0 >> 8);
            out[i + 2] = @truncate((t0 >> 16) | (t1 << 4));
            out[i + 3] = @truncate(t1 >> 4);
            out[i + 4] = @truncate(t1 >> 12);
            j += 2;
        }
        assert(j == n);
    }
}

fn unpack_z(bytes: []const u8, comptime gamma1_bits: u5, out: *Poly) void {
    const gamma1: i32 = @as(i32, 1) << gamma1_bits;
    const expected_len: usize = (@as(usize, gamma1_bits) + 1) * n / 8;
    assert(bytes.len == expected_len);
    if (gamma1_bits == 17) {
        var i: usize = 0;
        var j: usize = 0;
        while (i < expected_len) : (i += 9) {
            const b = bytes[i..][0..9];
            const t0: i32 = @intCast(@as(u32, b[0]) | (@as(u32, b[1]) << 8) |
                ((@as(u32, b[2]) & 0x03) << 16));
            const t1: i32 = @intCast((@as(u32, b[2]) >> 2) | (@as(u32, b[3]) << 6) |
                ((@as(u32, b[4]) & 0x0f) << 14));
            const t2: i32 = @intCast((@as(u32, b[4]) >> 4) | (@as(u32, b[5]) << 4) |
                ((@as(u32, b[6]) & 0x3f) << 12));
            const t3: i32 = @intCast((@as(u32, b[6]) >> 6) | (@as(u32, b[7]) << 2) |
                (@as(u32, b[8]) << 10));
            out.coeffs[j] = gamma1 - t0;
            out.coeffs[j + 1] = gamma1 - t1;
            out.coeffs[j + 2] = gamma1 - t2;
            out.coeffs[j + 3] = gamma1 - t3;
            j += 4;
        }
        assert(j == n);
    } else {
        var i: usize = 0;
        var j: usize = 0;
        while (i < expected_len) : (i += 5) {
            const b = bytes[i..][0..5];
            const t0: i32 = @intCast(@as(u32, b[0]) | (@as(u32, b[1]) << 8) |
                ((@as(u32, b[2]) & 0x0f) << 16));
            const t1: i32 = @intCast((@as(u32, b[2]) >> 4) | (@as(u32, b[3]) << 4) |
                (@as(u32, b[4]) << 12));
            out.coeffs[j] = gamma1 - t0;
            out.coeffs[j + 1] = gamma1 - t1;
            j += 2;
        }
        assert(j == n);
    }
}

fn pack_w1(w1: *const [n]u8, comptime gamma2: i32, out: []u8) void {
    const expected_len: usize = if (gamma2 == 95_232) 192 else 128;
    assert(out.len == expected_len);
    if (gamma2 == 95_232) {
        var i: usize = 0;
        var j: usize = 0;
        while (i < 192) : (i += 3) {
            out[i] = w1[j] | (w1[j + 1] << 6);
            out[i + 1] = (w1[j + 1] >> 2) | (w1[j + 2] << 4);
            out[i + 2] = (w1[j + 2] >> 4) | (w1[j + 3] << 2);
            j += 4;
        }
        assert(j == n);
    } else {
        var j: usize = 0;
        for (0..128) |i| {
            out[i] = w1[j] | (w1[j + 1] << 4);
            j += 2;
        }
        assert(j == n);
    }
}

fn reject_uniform_full_block(
    block: *const [shake.Shake128.rate_bytes]u8,
    out: *Poly,
    count: *usize,
) void {
    assert(count.* + 56 <= n);
    var pos: usize = 0;
    var idx = count.*;
    while (pos < shake.Shake128.rate_bytes) : (pos += 12) {
        const w0 = std.mem.readInt(u32, block[pos..][0..4], .little) & 0x7f_ffff;
        const w1 = std.mem.readInt(u32, block[pos + 3 ..][0..4], .little) & 0x7f_ffff;
        const w2 = std.mem.readInt(u32, block[pos + 6 ..][0..4], .little) & 0x7f_ffff;
        const w3 = (std.mem.readInt(u32, block[pos + 8 ..][0..4], .little) >> 8) & 0x7f_ffff;
        if (@max(@max(w0, w1), @max(w2, w3)) < @as(u32, @intCast(q))) {
            out.coeffs[idx..][0..4].* = .{
                @intCast(w0), @intCast(w1), @intCast(w2), @intCast(w3),
            };
            idx += 4;
        } else {
            inline for (.{ w0, w1, w2, w3 }) |w| {
                if (w < @as(u32, @intCast(q))) {
                    out.coeffs[idx] = @intCast(w);
                    idx += 1;
                }
            }
        }
    }
    count.* = idx;
    assert(idx <= n);
}

fn reject_uniform_tail_block(
    block: *const [shake.Shake128.rate_bytes]u8,
    out: *Poly,
    count: *usize,
) void {
    assert(count.* <= n);
    var pos: usize = 0;
    var idx = count.*;
    while (pos < shake.Shake128.rate_bytes and idx + 4 <= n) : (pos += 12) {
        const w0 = std.mem.readInt(u32, block[pos..][0..4], .little) & 0x7f_ffff;
        const w1 = std.mem.readInt(u32, block[pos + 3 ..][0..4], .little) & 0x7f_ffff;
        const w2 = std.mem.readInt(u32, block[pos + 6 ..][0..4], .little) & 0x7f_ffff;
        const w3 = (std.mem.readInt(u32, block[pos + 8 ..][0..4], .little) >> 8) & 0x7f_ffff;
        if (@max(@max(w0, w1), @max(w2, w3)) < @as(u32, @intCast(q))) {
            out.coeffs[idx..][0..4].* = .{
                @intCast(w0), @intCast(w1), @intCast(w2), @intCast(w3),
            };
            idx += 4;
        } else {
            inline for (.{ w0, w1, w2, w3 }) |w| {
                if (w < @as(u32, @intCast(q))) {
                    out.coeffs[idx] = @intCast(w);
                    idx += 1;
                }
            }
        }
    }
    while (pos < shake.Shake128.rate_bytes and idx < n) : (pos += 3) {
        const cand: i32 = @intCast((@as(u32, block[pos]) |
            (@as(u32, block[pos + 1]) << 8) |
            (@as(u32, block[pos + 2]) << 16)) & 0x7f_ffff);
        if (cand < q) {
            out.coeffs[idx] = cand;
            idx += 1;
        }
    }
    count.* = idx;
    assert(idx <= n);
}

fn sample_a_batch(
    comptime lanes: usize,
    rho: *const [32]u8,
    rows: *const [lanes]u8,
    cols: *const [lanes]u8,
    out: *[lanes]Poly,
) void {
    var seeds: [lanes][34]u8 = undefined;
    var inputs: [lanes][]const u8 = undefined;
    inline for (0..lanes) |lane| {
        seeds[lane][0..32].* = rho.*;
        seeds[lane][32] = cols[lane];
        seeds[lane][33] = rows[lane];
        inputs[lane] = &seeds[lane];
    }
    var batch = shake.Shake128Batch(lanes).absorb(&inputs);
    var blocks: [lanes][shake.Shake128.rate_bytes]u8 = undefined;
    var counts: [lanes]usize = @splat(0);
    // First 4 blocks yield at most 4 * 56 = 224 < 256 coefficients per lane.
    for (0..4) |_| {
        batch.squeeze_block(&blocks);
        inline for (0..lanes) |lane| {
            reject_uniform_full_block(&blocks[lane], &out[lane], &counts[lane]);
        }
    }
    var step: u32 = 4;
    while (step < max_reject_blocks) : (step += 1) {
        batch.squeeze_block(&blocks);
        var done: usize = 0;
        inline for (0..lanes) |lane| {
            if (counts[lane] < n) {
                reject_uniform_tail_block(&blocks[lane], &out[lane], &counts[lane]);
            }
            done += @intFromBool(counts[lane] == n);
        }
        if (done == lanes) break;
    }
    assert(step < max_reject_blocks);
    inline for (0..lanes) |lane| assert(counts[lane] == n);
}

/// Branchless constant-time `2 - (nibble mod 5)` for `nibble in 0..15` (no secret-indexed LUT).
inline fn ct_eta2_coeff(nibble: u8) i32 {
    assert(nibble < 16);
    var r: u64 = ct.barrier(nibble);
    const ge5_a = ct.mask(@truncate(~((r -% 5) >> 63)));
    r -%= 5 & ge5_a;
    const ge5_b = ct.mask(@truncate(~((r -% 5) >> 63)));
    r -%= 5 & ge5_b;
    const coeff: i32 = 2 - @as(i32, @intCast(r));
    assert(coeff >= -3 and coeff <= 2);
    return coeff;
}

/// Branchless rejection sampling for secret polynomials (`eta = 2` or `eta = 4`).
/// Writes into `out` (`n + 2` slots) without data-dependent branches or secret-indexed LUTs.
fn reject_eta_block(
    comptime eta: u8,
    block: *const [shake.Shake256.rate_bytes]u8,
    out: *[n + 2]i32,
    count: *usize,
) void {
    assert(count.* <= n);
    var idx = count.*;
    if (eta == 2) {
        for (block) |byte| {
            if (idx >= n) break;
            const t0: u8 = byte & 0x0f;
            const t1: u8 = byte >> 4;
            out[idx] = ct_eta2_coeff(t0);
            idx += @intFromBool(t0 < 15);
            out[idx] = ct_eta2_coeff(t1);
            idx += @intFromBool(t1 < 15);
        }
    } else {
        for (block) |byte| {
            if (idx >= n) break;
            const t0: u32 = byte & 0x0f;
            const t1: u32 = byte >> 4;
            out[idx] = 4 - @as(i32, @intCast(t0));
            idx += @intFromBool(t0 < 9);
            out[idx] = 4 - @as(i32, @intCast(t1));
            idx += @intFromBool(t1 < 9);
        }
    }
    count.* = @min(idx, n);
    assert(count.* <= n);
}

fn sample_s_single(comptime eta: u8, seed: *const [64]u8, nonce: u16, out: *Poly) void {
    var input: [66]u8 = undefined;
    input[0..64].* = seed.*;
    input[64] = @truncate(nonce);
    input[65] = @truncate(nonce >> 8);
    var xof = shake.Shake256.init();
    xof.update(&input);
    var block: [shake.Shake256.rate_bytes]u8 align(8) = undefined;
    var tmp: [n + 2]i32 = undefined;
    var count: usize = 0;
    var step: u32 = 0;
    while (count < n and step < max_reject_blocks) : (step += 1) {
        xof.squeeze_block(&block);
        reject_eta_block(eta, &block, &tmp, &count);
    }
    out.coeffs = tmp[0..n].*;
    std.crypto.secureZero(u8, &input);
    secure_zero_u64_bytes(shake.Shake256.rate_bytes, &block);
    std.crypto.secureZero(i32, &tmp);
    assert(count == n);
    assert(step < max_reject_blocks);
}

fn sample_s_batch(
    comptime lanes: usize,
    comptime eta: u8,
    seed: *const [64]u8,
    nonces: *const [lanes]u16,
    out: *[lanes]Poly,
) void {
    var seeds: [lanes][66]u8 = undefined;
    var inputs: [lanes][]const u8 = undefined;
    inline for (0..lanes) |lane| {
        seeds[lane][0..64].* = seed.*;
        seeds[lane][64] = @truncate(nonces[lane]);
        seeds[lane][65] = @truncate(nonces[lane] >> 8);
        inputs[lane] = &seeds[lane];
    }
    var batch = shake.Shake256Batch(lanes).absorb(&inputs);
    var blocks: [lanes][shake.Shake256.rate_bytes]u8 align(8) = undefined;
    var tmps: [lanes][n + 2]i32 = undefined;
    var counts: [lanes]usize = @splat(0);
    var step: u32 = 0;
    while (step < max_reject_blocks) : (step += 1) {
        batch.squeeze_block(&blocks);
        var done: usize = 0;
        inline for (0..lanes) |lane| {
            if (counts[lane] < n) reject_eta_block(eta, &blocks[lane], &tmps[lane], &counts[lane]);
            done += @intFromBool(counts[lane] == n);
        }
        if (done == lanes) break;
    }
    inline for (0..lanes) |lane| {
        out[lane].coeffs = tmps[lane][0..n].*;
        std.crypto.secureZero(u8, &seeds[lane]);
        secure_zero_u64_bytes(shake.Shake256.rate_bytes, &blocks[lane]);
        std.crypto.secureZero(i32, &tmps[lane]);
        assert(counts[lane] == n);
    }
    assert(step < max_reject_blocks);
}

fn sample_mask_single(comptime gamma1_bits: u5, seed: *const [64]u8, nonce: u16, out: *Poly) void {
    const packed_len: usize = (@as(usize, gamma1_bits) + 1) * n / 8;
    var input: [66]u8 = undefined;
    input[0..64].* = seed.*;
    input[64] = @truncate(nonce);
    input[65] = @truncate(nonce >> 8);
    var buf: [packed_len]u8 align(8) = undefined;
    shake.shake256(&input, &buf);
    unpack_z(&buf, gamma1_bits, out);
    std.crypto.secureZero(u8, &input);
    secure_zero_u64_bytes(packed_len, &buf);
    assert(out.coeffs[0] <= (@as(i32, 1) << gamma1_bits));
    assert(out.coeffs[0] > -(@as(i32, 1) << gamma1_bits));
}

fn sample_mask_batch(
    comptime lanes: usize,
    comptime gamma1_bits: u5,
    seed: *const [64]u8,
    base_nonce: u16,
    out: *[lanes]Poly,
) void {
    const packed_len: usize = (@as(usize, gamma1_bits) + 1) * n / 8;
    var seeds: [lanes][66]u8 = undefined;
    var inputs: [lanes][]const u8 = undefined;
    var bufs: [lanes][packed_len]u8 align(8) = undefined;
    var outs: [lanes][]u8 = undefined;
    inline for (0..lanes) |lane| {
        const nonce: u16 = base_nonce + @as(u16, @intCast(lane));
        seeds[lane][0..64].* = seed.*;
        seeds[lane][64] = @truncate(nonce);
        seeds[lane][65] = @truncate(nonce >> 8);
        inputs[lane] = &seeds[lane];
        outs[lane] = &bufs[lane];
    }
    var batch = shake.Shake256Batch(lanes).absorb(&inputs);
    batch.squeeze(&outs);
    inline for (0..lanes) |lane| {
        unpack_z(&bufs[lane], gamma1_bits, &out[lane]);
        std.crypto.secureZero(u8, &seeds[lane]);
        secure_zero_u64_bytes(packed_len, &bufs[lane]);
    }
    assert(out[0].coeffs[0] <= (@as(i32, 1) << gamma1_bits));
    assert(out[lanes - 1].coeffs[0] > -(@as(i32, 1) << gamma1_bits));
}

fn sample_in_ball(comptime tau: u16, c_tilde: []const u8, out: *Poly) void {
    assert(c_tilde.len == 32 or c_tilde.len == 48 or c_tilde.len == 64);
    out.* = Poly.zero;
    var xof = shake.Shake256.init();
    xof.update(c_tilde);
    var block: [shake.Shake256.rate_bytes]u8 = undefined;
    xof.squeeze_block(&block);
    var signs = std.mem.readInt(u64, block[0..8], .little);
    var pos: usize = 8;
    var blocks_used: u32 = 1;
    var i: usize = n - tau;
    while (i < n) : (i += 1) {
        var b: u8 = 0;
        var tries: u32 = 0;
        while (tries < 4096) : (tries += 1) {
            if (pos == shake.Shake256.rate_bytes) {
                xof.squeeze_block(&block);
                pos = 0;
                blocks_used += 1;
                assert(blocks_used <= max_reject_blocks);
            }
            b = block[pos];
            pos += 1;
            if (b <= i) break;
        }
        assert(b <= i);
        out.coeffs[i] = out.coeffs[b];
        out.coeffs[b] = 1 - 2 * @as(i32, @intCast(signs & 1));
        signs >>= 1;
    }
    assert(i == n);
}

fn compute_mu(tr: *const [64]u8, context: []const u8, message: []const u8) [64]u8 {
    assert(context.len <= 255);
    var xof = shake.Shake256.init();
    xof.update(tr);
    const prefix = [2]u8{ 0, @intCast(context.len) };
    xof.update(&prefix);
    if (context.len > 0) xof.update(context);
    xof.update(message);
    var mu: [64]u8 = undefined;
    xof.squeeze(&mu);
    assert(mu.len == 64);
    return mu;
}

const Params = struct {
    name: []const u8,
    k: u8,
    l: u8,
    eta: u8,
    omega: u16,
    tau: u16,
    gamma1_bits: u5,
    gamma2: i32,
    ctilde_length: usize,
};

fn MlDsaImpl(comptime params: Params) type {
    comptime {
        assert(params.k == 4 or params.k == 6 or params.k == 8);
        assert(params.l == 4 or params.l == 5 or params.l == 7);
        assert(params.k % 2 == 0);
        assert(params.eta == 2 or params.eta == 4);
        assert(params.gamma1_bits == 17 or params.gamma1_bits == 19);
        assert(params.gamma2 == 95_232 or params.gamma2 == 261_888);
    }

    const gamma1: i32 = @as(i32, 1) << params.gamma1_bits;
    const beta: i32 = @as(i32, params.tau) * @as(i32, params.eta);
    const poly_t1_bytes: usize = 320;
    const poly_t0_bytes: usize = 416;
    const poly_eta_bytes: usize = if (params.eta == 2) 96 else 128;
    const poly_z_bytes: usize = (@as(usize, params.gamma1_bits) + 1) * n / 8;
    const poly_w1_bytes: usize = if (params.gamma2 == 95_232) 192 else 128;
    const tr_length: usize = 64;

    return struct {
        pub const name = params.name;
        pub const k: u8 = params.k;
        pub const l: u8 = params.l;
        pub const public_key_length: usize = 32 + poly_t1_bytes * k;
        pub const secret_key_length: usize = 32 + 32 + tr_length +
            poly_eta_bytes * (l + k) + poly_t0_bytes * k;
        pub const signature_length: usize = params.ctilde_length +
            poly_z_bytes * l + params.omega + k;
        pub const seed_length: usize = 32;
        pub const noise_length: usize = 32;
        pub const context_length_max: usize = 255;

        pub const PublicKey = [public_key_length]u8;
        pub const SecretKey = [secret_key_length]u8;
        pub const Signature = [signature_length]u8;

        pub const KeyPair = struct {
            public_key: PublicKey,
            secret_key: SecretKey,
        };

        const MatA = [k][l]Poly;

        /// Streams rows `row0` and `row0 + 1` of `A` in parallel SIMD SHAKE128 batches,
        /// accumulating `sum_j A[row][j] * v_hat[j]` directly into `acc0` and `acc1`.
        fn stream_row_pair_mul(
            rho: *const [32]u8,
            row0: u8,
            v_hat: *const [l]Poly,
            acc0: *[n]i64,
            acc1: *[n]i64,
        ) void {
            assert(row0 + 1 < k);
            acc0.* = @splat(0);
            acc1.* = @splat(0);
            const total: usize = 2 * @as(usize, l);
            var idx: usize = 0;
            while (idx + shake_lanes <= total) : (idx += shake_lanes) {
                var rows: [shake_lanes]u8 = undefined;
                var cols: [shake_lanes]u8 = undefined;
                inline for (0..shake_lanes) |lane| {
                    const pos = idx + lane;
                    rows[lane] = if (pos < l) row0 else row0 + 1;
                    cols[lane] = @intCast(if (pos < l) pos else pos - l);
                }
                var polys: [shake_lanes]Poly = undefined;
                sample_a_batch(shake_lanes, rho, &rows, &cols, &polys);
                inline for (0..shake_lanes) |lane| {
                    const target = if (rows[lane] == row0) acc0 else acc1;
                    pointwise_acc(target, &polys[lane], &v_hat[cols[lane]]);
                }
            }
            // Handle any remaining pair (since `2 * l` is always even, remainder is 0, 2, or 6).
            while (idx < total) : (idx += 2) {
                const rows = [2]u8{
                    if (idx < l) row0 else row0 + 1,
                    if (idx + 1 < l) row0 else row0 + 1,
                };
                const cols = [2]u8{
                    @intCast(if (idx < l) idx else idx - l),
                    @intCast(if (idx + 1 < l) idx + 1 else idx + 1 - l),
                };
                var polys: [2]Poly = undefined;
                sample_a_batch(2, rho, &rows, &cols, &polys);
                inline for (0..2) |lane| {
                    const target = if (rows[lane] == row0) acc0 else acc1;
                    pointwise_acc(target, &polys[lane], &v_hat[cols[lane]]);
                }
            }
            assert(idx == total);
        }

        fn sample_secret_vectors(
            rho_prime: *const [64]u8,
            s1: *[l]Poly,
            s2: *[k]Poly,
        ) void {
            const total: usize = @as(usize, l) + @as(usize, k);
            var idx: usize = 0;
            while (idx + shake_lanes <= total) : (idx += shake_lanes) {
                var nonces: [shake_lanes]u16 = undefined;
                inline for (0..shake_lanes) |lane| nonces[lane] = @intCast(idx + lane);
                var polys: [shake_lanes]Poly = undefined;
                sample_s_batch(shake_lanes, params.eta, rho_prime, &nonces, &polys);
                inline for (0..shake_lanes) |lane| {
                    const pos = idx + lane;
                    if (pos < l) s1[pos] = polys[lane] else s2[pos - l] = polys[lane];
                }
                secure_zero_polys(&polys);
            }
            while (idx < total) : (idx += 1) {
                var poly: Poly = undefined;
                sample_s_single(params.eta, rho_prime, @intCast(idx), &poly);
                if (idx < l) s1[idx] = poly else s2[idx - l] = poly;
                secure_zero_poly(&poly);
            }
            assert(idx == total);
            assert(s1[0].coeffs[0] >= -@as(i32, params.eta) and
                s1[0].coeffs[0] <= @as(i32, params.eta));
        }

        fn finish_keygen_row(
            acc: *const [n]i64,
            s2_row: *const Poly,
            t1_out: *[poly_t1_bytes]u8,
            t0_out: ?*[poly_t0_bytes]u8,
        ) void {
            assert(@intFromPtr(acc) != 0 and @intFromPtr(s2_row) != 0);
            var t_poly: Poly = undefined;
            mont_reduce_acc(acc, &t_poly);
            inv_ntt_tomont(&t_poly);
            caddq_poly(&t_poly);
            var t0_poly: Poly = undefined;
            var t1_poly: Poly = undefined;
            const q_vec: Vec4 = @splat(q);
            const qm1_vec: Vec4 = @splat(q - 1);
            const round_bias: Vec4 = @splat(d_half - 1);
            var i: usize = 0;
            while (i < n) : (i += 4) {
                const tv: Vec4 = t_poly.coeffs[i..][0..4].*;
                const sv: Vec4 = s2_row.coeffs[i..][0..4].*;
                var val: Vec4 = tv + sv;
                val += (val >> @splat(31)) & q_vec;
                val -= ((qm1_vec - val) >> @splat(31)) & q_vec;
                const r1 = (val + round_bias) >> @splat(d_bits);
                t1_poly.coeffs[i..][0..4].* = r1;
                t0_poly.coeffs[i..][0..4].* = val - (r1 << @splat(d_bits));
            }
            pack_t1(&t1_poly, t1_out);
            if (t0_out) |dst| pack_t0(&t0_poly, dst);
            secure_zero_poly(&t_poly);
            secure_zero_poly(&t0_poly);
        }

        pub fn keygen_deterministic(seed: *const [seed_length]u8) KeyPair {
            var domain_input: [34]u8 = undefined;
            domain_input[0..32].* = seed.*;
            domain_input[32] = k;
            domain_input[33] = l;
            var expanded: [128]u8 = undefined;
            shake.shake256(&domain_input, &expanded);
            defer std.crypto.secureZero(u8, &domain_input);
            defer std.crypto.secureZero(u8, &expanded);

            const rho: *const [32]u8 = expanded[0..32];
            const rho_prime: *const [64]u8 = expanded[32..96];
            const key: *const [32]u8 = expanded[96..128];

            var s1: [l]Poly = undefined;
            var s2: [k]Poly = undefined;
            defer secure_zero_polys(&s1);
            defer secure_zero_polys(&s2);
            sample_secret_vectors(rho_prime, &s1, &s2);

            var out: KeyPair = undefined;
            out.public_key[0..32].* = rho.*;
            out.secret_key[0..32].* = rho.*;
            out.secret_key[32..64].* = key.*;

            const s1_off: usize = 32 + 32 + tr_length;
            const s2_off: usize = s1_off + poly_eta_bytes * l;
            const t0_off: usize = s2_off + poly_eta_bytes * k;
            for (0..l) |i| {
                const dst = out.secret_key[s1_off + i * poly_eta_bytes ..][0..poly_eta_bytes];
                pack_eta(&s1[i], params.eta, dst);
            }
            for (0..k) |i| {
                const dst = out.secret_key[s2_off + i * poly_eta_bytes ..][0..poly_eta_bytes];
                pack_eta(&s2[i], params.eta, dst);
            }

            var s1_hat = s1;
            defer secure_zero_polys(&s1_hat);
            for (0..l) |i| ntt(&s1_hat[i]);

            var acc0: [n]i64 = undefined;
            var acc1: [n]i64 = undefined;
            defer secure_zero_acc(&acc0);
            defer secure_zero_acc(&acc1);
            var row: u8 = 0;
            while (row < k) : (row += 2) {
                stream_row_pair_mul(rho, row, &s1_hat, &acc0, &acc1);
                const r0: usize = row;
                const r1: usize = r0 + 1;
                finish_keygen_row(
                    &acc0,
                    &s2[row],
                    out.public_key[32 + r0 * poly_t1_bytes ..][0..poly_t1_bytes],
                    out.secret_key[t0_off + r0 * poly_t0_bytes ..][0..poly_t0_bytes],
                );
                finish_keygen_row(
                    &acc1,
                    &s2[row + 1],
                    out.public_key[32 + r1 * poly_t1_bytes ..][0..poly_t1_bytes],
                    out.secret_key[t0_off + r1 * poly_t0_bytes ..][0..poly_t0_bytes],
                );
            }

            shake.shake256(&out.public_key, out.secret_key[64..128]);
            assert(out.public_key.len == public_key_length);
            assert(out.secret_key.len == secret_key_length);
            return out;
        }

        fn unpack_secret_vectors(
            secret_key: *const SecretKey,
            s1: *[l]Poly,
            s2: *[k]Poly,
        ) bool {
            assert(secret_key.len == secret_key_length);
            const s1_off: usize = 32 + 32 + tr_length;
            const s2_off: usize = s1_off + poly_eta_bytes * l;
            var bad: u64 = 0;
            for (0..l) |i| {
                const slice = secret_key[s1_off + i * poly_eta_bytes ..][0..poly_eta_bytes];
                bad |= unpack_eta_checked(slice, params.eta, &s1[i]);
            }
            for (0..k) |i| {
                const slice = secret_key[s2_off + i * poly_eta_bytes ..][0..poly_eta_bytes];
                bad |= unpack_eta_checked(slice, params.eta, &s2[i]);
            }
            assert(s2_off + poly_eta_bytes * k + poly_t0_bytes * k == secret_key_length);
            return ct.nonzero(bad) == 0;
        }

        pub fn public_key_from_secret(secret_key: *const SecretKey) Error!PublicKey {
            var s1: [l]Poly = undefined;
            var s2: [k]Poly = undefined;
            defer secure_zero_polys(&s1);
            defer secure_zero_polys(&s2);
            if (!unpack_secret_vectors(secret_key, &s1, &s2)) return error.InvalidSecretKey;

            for (0..l) |i| ntt(&s1[i]);
            const rho: *const [32]u8 = secret_key[0..32];
            var pk: PublicKey = undefined;
            pk[0..32].* = rho.*;

            var acc0: [n]i64 = undefined;
            var acc1: [n]i64 = undefined;
            defer secure_zero_acc(&acc0);
            defer secure_zero_acc(&acc1);
            var row: u8 = 0;
            while (row < k) : (row += 2) {
                stream_row_pair_mul(rho, row, &s1, &acc0, &acc1);
                finish_keygen_row(
                    &acc0,
                    &s2[row],
                    pk[32 + @as(usize, row) * poly_t1_bytes ..][0..poly_t1_bytes],
                    null,
                );
                finish_keygen_row(
                    &acc1,
                    &s2[row + 1],
                    pk[32 + (@as(usize, row) + 1) * poly_t1_bytes ..][0..poly_t1_bytes],
                    null,
                );
            }
            assert(pk.len == public_key_length);
            assert(std.mem.eql(u8, pk[0..32], rho));
            return pk;
        }

        fn expand_matrix_a(rho: *const [32]u8, mat: *MatA) void {
            const total: usize = @as(usize, k) * @as(usize, l);
            var idx: usize = 0;
            while (idx + shake_lanes <= total) : (idx += shake_lanes) {
                var rows: [shake_lanes]u8 = undefined;
                var cols: [shake_lanes]u8 = undefined;
                inline for (0..shake_lanes) |lane| {
                    rows[lane] = @intCast((idx + lane) / l);
                    cols[lane] = @intCast((idx + lane) % l);
                }
                var polys: [shake_lanes]Poly = undefined;
                sample_a_batch(shake_lanes, rho, &rows, &cols, &polys);
                inline for (0..shake_lanes) |lane| mat[rows[lane]][cols[lane]] = polys[lane];
            }
            while (idx < total) : (idx += 2) {
                const rows = [2]u8{ @intCast(idx / l), @intCast((idx + 1) / l) };
                const cols = [2]u8{ @intCast(idx % l), @intCast((idx + 1) % l) };
                var polys: [2]Poly = undefined;
                sample_a_batch(2, rho, &rows, &cols, &polys);
                inline for (0..2) |lane| mat[rows[lane]][cols[lane]] = polys[lane];
            }
            assert(idx == total);
            assert(mat[0][0].coeffs[0] >= 0 and mat[0][0].coeffs[0] < q);
        }

        fn sample_mask_vec(rho_pp: *const [64]u8, kappa: u16, y: *[l]Poly) void {
            var idx: usize = 0;
            while (idx + shake_lanes <= l) : (idx += shake_lanes) {
                var polys: [shake_lanes]Poly = undefined;
                sample_mask_batch(
                    shake_lanes,
                    params.gamma1_bits,
                    rho_pp,
                    kappa + @as(u16, @intCast(idx)),
                    &polys,
                );
                inline for (0..shake_lanes) |lane| y[idx + lane] = polys[lane];
                std.crypto.secureZero(u8, std.mem.asBytes(&polys));
            }
            while (idx < l) : (idx += 1) {
                sample_mask_single(
                    params.gamma1_bits,
                    rho_pp,
                    kappa + @as(u16, @intCast(idx)),
                    &y[idx],
                );
            }
            assert(idx == l);
            assert(y[0].coeffs[0] <= gamma1 and y[0].coeffs[0] > -gamma1);
        }

        fn pack_hints_bytes(hints: *const [k][n]u8, out: *[params.omega + k]u8) void {
            assert(out.len == params.omega + k);
            var idx: usize = 0;
            for (0..k) |i| {
                for (0..n) |j| {
                    if (hints[i][j] != 0) {
                        out[idx] = @intCast(j);
                        idx += 1;
                    }
                }
                out[params.omega + i] = @intCast(idx);
            }
            assert(idx <= params.omega);
            @memset(out[idx..params.omega], 0);
        }

        fn sign_compute_w(
            mat: *const MatA,
            y_hat: *const [l]Poly,
            mu: *const [64]u8,
            w0: *[k]Poly,
            w1: *[k][n]u8,
            c_tilde: *[params.ctilde_length]u8,
        ) void {
            var hasher = shake.Shake256.init();
            hasher.update(mu);
            var w1_buf: [poly_w1_bytes]u8 = undefined;
            var acc: [n]i64 = undefined;
            var w_poly: Poly = undefined;
            defer secure_zero_acc(&acc);
            defer secure_zero_poly(&w_poly);
            for (0..k) |i| {
                acc = @splat(0);
                for (0..l) |j| pointwise_acc(&acc, &mat[i][j], &y_hat[j]);
                mont_reduce_acc(&acc, &w_poly);
                inv_ntt_tomont(&w_poly);
                caddq_poly(&w_poly);
                decompose_poly(&w_poly, params.gamma2, &w0[i], &w1[i]);
                pack_w1(&w1[i], params.gamma2, &w1_buf);
                hasher.update(&w1_buf);
            }
            hasher.squeeze(c_tilde);
            assert(c_tilde.len == params.ctilde_length);
            assert(w1[0][0] < 44);
        }

        fn sign_finish_hints_and_pack(
            c_hat: *const Poly,
            t0_hat: *const [k]Poly,
            c_tilde: *const [params.ctilde_length]u8,
            z: *const [l]Poly,
            r0: *[k]Poly,
            w1: *const [k][n]u8,
            sig_out: *Signature,
        ) bool {
            var hints: [k][n]u8 = undefined;
            var ct0: Poly = undefined;
            defer secure_zero_poly(&ct0);
            var ct0_bad = false;
            var hint_count: u32 = 0;
            for (0..k) |i| {
                pointwise_mul(c_hat, &t0_hat[i], &ct0);
                inv_ntt_tomont(&ct0);
                center_poly(&ct0);
                ct0_bad = ct0_bad or poly_exceeds_norm(&ct0, params.gamma2);
                var c: usize = 0;
                while (c < n) : (c += 4) {
                    const a: Vec4 = r0[i].coeffs[c..][0..4].*;
                    const b: Vec4 = ct0.coeffs[c..][0..4].*;
                    r0[i].coeffs[c..][0..4].* = a + b;
                }
                hint_count += make_hint_poly(&r0[i], &w1[i], params.gamma2, &hints[i]);
            }
            if (ct0_bad or ct.nonzero(@intFromBool(hint_count > params.omega)) != 0) return false;

            sig_out[0..params.ctilde_length].* = c_tilde.*;
            var offset: usize = params.ctilde_length;
            for (0..l) |j| {
                pack_z(&z[j], params.gamma1_bits, sig_out[offset..][0..poly_z_bytes]);
                offset += poly_z_bytes;
            }
            pack_hints_bytes(&hints, sig_out[offset..][0 .. params.omega + k]);
            assert(offset + params.omega + k == signature_length);
            assert(hint_count <= params.omega);
            return true;
        }

        fn sign_attempt(
            mat: *const MatA,
            s1_hat: *const [l]Poly,
            s2_hat: *const [k]Poly,
            t0_hat: *const [k]Poly,
            mu: *const [64]u8,
            rho_pp: *const [64]u8,
            kappa: u16,
            sig_out: *Signature,
        ) bool {
            assert(@intFromPtr(mat) != 0 and @intFromPtr(sig_out) != 0);
            var y: [l]Poly = undefined;
            var y_hat: [l]Poly = undefined;
            defer secure_zero_polys(&y);
            defer secure_zero_polys(&y_hat);
            sample_mask_vec(rho_pp, kappa, &y);
            y_hat = y;
            for (0..l) |j| ntt(&y_hat[j]);

            var w0: [k]Poly = undefined;
            var w1: [k][n]u8 = undefined;
            var c_tilde: [params.ctilde_length]u8 = undefined;
            defer secure_zero_polys(&w0);
            sign_compute_w(mat, &y_hat, mu, &w0, &w1, &c_tilde);

            var c_hat: Poly = undefined;
            sample_in_ball(params.tau, &c_tilde, &c_hat);
            ntt(&c_hat);

            var z: [l]Poly = undefined;
            defer secure_zero_polys(&z);
            var z_bad = false;
            for (0..l) |j| {
                pointwise_mul(&c_hat, &s1_hat[j], &z[j]);
                inv_ntt_tomont(&z[j]);
                center_poly(&z[j]);
                var c: usize = 0;
                while (c < n) : (c += 4) {
                    const a: Vec4 = z[j].coeffs[c..][0..4].*;
                    const b: Vec4 = y[j].coeffs[c..][0..4].*;
                    z[j].coeffs[c..][0..4].* = a + b;
                }
                z_bad = z_bad or poly_exceeds_norm(&z[j], gamma1 - beta);
            }
            if (z_bad) return false;

            var r0: [k]Poly = undefined;
            defer secure_zero_polys(&r0);
            var r0_bad = false;
            for (0..k) |i| {
                pointwise_mul(&c_hat, &s2_hat[i], &r0[i]);
                inv_ntt_tomont(&r0[i]);
                center_poly(&r0[i]);
                var c: usize = 0;
                while (c < n) : (c += 4) {
                    const a: Vec4 = w0[i].coeffs[c..][0..4].*;
                    const b: Vec4 = r0[i].coeffs[c..][0..4].*;
                    r0[i].coeffs[c..][0..4].* = a - b;
                }
                r0_bad = r0_bad or poly_exceeds_norm(&r0[i], params.gamma2 - beta);
            }
            if (r0_bad) return false;

            assert(!z_bad and !r0_bad);
            return sign_finish_hints_and_pack(&c_hat, t0_hat, &c_tilde, &z, &r0, &w1, sig_out);
        }

        pub fn sign(
            secret_key: *const SecretKey,
            message: []const u8,
            noise: ?*const [noise_length]u8,
        ) Error!Signature {
            return sign_with_context(secret_key, message, "", noise);
        }

        pub fn sign_with_context(
            secret_key: *const SecretKey,
            message: []const u8,
            context: []const u8,
            noise: ?*const [noise_length]u8,
        ) Error!Signature {
            if (context.len > context_length_max) return error.ContextTooLong;
            var s1_hat: [l]Poly = undefined;
            var s2_hat: [k]Poly = undefined;
            var t0_hat: [k]Poly = undefined;
            defer secure_zero_polys(&s1_hat);
            defer secure_zero_polys(&s2_hat);
            defer secure_zero_polys(&t0_hat);
            if (!unpack_secret_vectors(secret_key, &s1_hat, &s2_hat)) return error.InvalidSecretKey;

            const t0_off: usize = 32 + 32 + tr_length + poly_eta_bytes * (l + k);
            for (0..k) |i| {
                unpack_t0(secret_key[t0_off + i * poly_t0_bytes ..][0..poly_t0_bytes], &t0_hat[i]);
            }
            for (0..l) |j| ntt(&s1_hat[j]);
            for (0..k) |i| ntt(&s2_hat[i]);
            for (0..k) |i| ntt(&t0_hat[i]);

            const rho: *const [32]u8 = secret_key[0..32];
            const key: *const [32]u8 = secret_key[32..64];
            const tr: *const [64]u8 = secret_key[64..128];
            const mu = compute_mu(tr, context, message);

            var rho_pp_in: [128]u8 = undefined;
            rho_pp_in[0..32].* = key.*;
            rho_pp_in[32..64].* = if (noise) |n_ptr| n_ptr.* else @splat(0);
            rho_pp_in[64..128].* = mu;
            var rho_pp: [64]u8 = undefined;
            shake.shake256(&rho_pp_in, &rho_pp);
            defer std.crypto.secureZero(u8, &rho_pp_in);
            defer std.crypto.secureZero(u8, &rho_pp);

            var mat: MatA = undefined;
            expand_matrix_a(rho, &mat);

            var sig: Signature = undefined;
            var kappa: u32 = 0;
            while (kappa + l <= max_sign_kappa) : (kappa += l) {
                if (sign_attempt(
                    &mat,
                    &s1_hat,
                    &s2_hat,
                    &t0_hat,
                    &mu,
                    &rho_pp,
                    @intCast(kappa),
                    &sig,
                )) {
                    assert(sig.len == signature_length);
                    return sig;
                }
            }
            unreachable; // Rejection probability < 2^-10000 for 65536 / l attempts.
        }

        fn finish_verify_row(
            acc: *[n]i64,
            t1_bytes: *const [poly_t1_bytes]u8,
            c_hat: *const Poly,
            hint_positions: []const u8,
            w1_hasher: *shake.Shake256.Xof,
        ) void {
            assert(hint_positions.len <= params.omega);
            var poly: Poly = undefined;
            unpack_t1_shift(t1_bytes, &poly);
            ntt(&poly);
            pointwise_sub_mul(acc, c_hat, &poly);
            mont_reduce_acc(acc, &poly);
            inv_ntt_tomont(&poly);
            caddq_poly(&poly);
            var w1_row: [n]u8 = undefined;
            decompose_high_bits_poly(&poly, params.gamma2, &w1_row);
            if (hint_positions.len > 0) {
                apply_sparse_hints(&poly, &w1_row, hint_positions, params.gamma2);
            }
            var w1_packed: [poly_w1_bytes]u8 = undefined;
            pack_w1(&w1_row, params.gamma2, &w1_packed);
            w1_hasher.update(&w1_packed);
            assert(w1_packed.len == poly_w1_bytes);
        }

        pub fn verify(
            public_key: *const PublicKey,
            message: []const u8,
            signature: *const Signature,
        ) bool {
            return verify_with_context(public_key, message, signature, "");
        }

        pub fn verify_with_context(
            public_key: *const PublicKey,
            message: []const u8,
            signature: *const Signature,
            context: []const u8,
        ) bool {
            if (context.len > context_length_max) return false;
            const hint_off: usize = params.ctilde_length + poly_z_bytes * l;
            const hint_bytes = signature[hint_off..][0 .. params.omega + k];
            if (!validate_hints(hint_bytes, k, params.omega)) return false;

            var z_hat: [l]Poly = undefined;
            var z_off: usize = params.ctilde_length;
            for (0..l) |j| {
                unpack_z(signature[z_off..][0..poly_z_bytes], params.gamma1_bits, &z_hat[j]);
                if (poly_exceeds_norm(&z_hat[j], gamma1 - beta)) return false;
                ntt(&z_hat[j]);
                z_off += poly_z_bytes;
            }
            assert(z_off == hint_off);

            var tr: [64]u8 = undefined;
            shake.shake256(public_key, &tr);
            const mu = compute_mu(&tr, context, message);

            const c_tilde = signature[0..params.ctilde_length];
            var c_hat: Poly = undefined;
            sample_in_ball(params.tau, c_tilde, &c_hat);
            ntt(&c_hat);

            var w1_hasher = shake.Shake256.init();
            w1_hasher.update(&mu);
            const rho: *const [32]u8 = public_key[0..32];
            var acc0: [n]i64 = undefined;
            var acc1: [n]i64 = undefined;
            var row: u8 = 0;
            while (row < k) : (row += 2) {
                stream_row_pair_mul(rho, row, &z_hat, &acc0, &acc1);
                const start0: usize = if (row == 0) 0 else hint_bytes[params.omega + row - 1];
                const end0: usize = hint_bytes[params.omega + row];
                const end1: usize = hint_bytes[params.omega + row + 1];
                finish_verify_row(
                    &acc0,
                    public_key[32 + @as(usize, row) * poly_t1_bytes ..][0..poly_t1_bytes],
                    &c_hat,
                    hint_bytes[start0..end0],
                    &w1_hasher,
                );
                finish_verify_row(
                    &acc1,
                    public_key[32 + (@as(usize, row) + 1) * poly_t1_bytes ..][0..poly_t1_bytes],
                    &c_hat,
                    hint_bytes[end0..end1],
                    &w1_hasher,
                );
            }
            assert(row == k);

            var c_prime: [params.ctilde_length]u8 = undefined;
            w1_hasher.squeeze(&c_prime);
            return std.mem.eql(u8, &c_prime, c_tilde);
        }

        /// EIP-8355 precompile semantics: `pubkey || signature || message`, empty context.
        /// Always returns a 32-byte word (`0x00..01` valid, `0x00..00` invalid or short).
        pub fn precompile_verify(input: []const u8) [32]u8 {
            var out: [32]u8 = @splat(0);
            const min_len = public_key_length + signature_length;
            assert(min_len > public_key_length);
            if (input.len < min_len) return out;
            const pk: *const PublicKey = input[0..public_key_length];
            const sig: *const Signature = input[public_key_length..min_len];
            const msg = input[min_len..];
            if (verify(pk, msg, sig)) out[31] = 1;
            assert(out[31] == 0 or out[31] == 1);
            return out;
        }
    };
}

pub const MlDsa44 = MlDsaImpl(.{
    .name = "ML-DSA-44",
    .k = 4,
    .l = 4,
    .eta = 2,
    .omega = 80,
    .tau = 39,
    .gamma1_bits = 17,
    .gamma2 = 95_232,
    .ctilde_length = 32,
});

pub const MlDsa65 = MlDsaImpl(.{
    .name = "ML-DSA-65",
    .k = 6,
    .l = 5,
    .eta = 4,
    .omega = 55,
    .tau = 49,
    .gamma1_bits = 19,
    .gamma2 = 261_888,
    .ctilde_length = 48,
});

pub const MlDsa87 = MlDsaImpl(.{
    .name = "ML-DSA-87",
    .k = 8,
    .l = 7,
    .eta = 2,
    .omega = 75,
    .tau = 60,
    .gamma1_bits = 19,
    .gamma2 = 261_888,
    .ctilde_length = 64,
});

comptime {
    assert(MlDsa44.public_key_length == 1312 and MlDsa44.signature_length == 2420);
    assert(MlDsa65.public_key_length == 1952 and MlDsa65.signature_length == 3309);
    assert(MlDsa87.public_key_length == 2592 and MlDsa87.signature_length == 4627);
    assert(MlDsa44.secret_key_length == 2560);
    assert(MlDsa65.secret_key_length == 4032);
    assert(MlDsa87.secret_key_length == 4896);
}

// ============================================================================
// Tests (differential vs std.crypto.sign.mldsa, negative edge cases, fuzzing)
// ============================================================================

const testing = std.testing;
const Prng = @import("../../../testing/prng.zig").Prng;
const fuzz = @import("../../../testing/fuzz.zig");

test "pq/ml_dsa: NTT and fused inverse NTT round-trip" {
    var prng = Prng.init(0x4d4c_4453_4101);
    const r_mod_q: u64 = (@as(u64, 1) << 32) % @as(u64, @intCast(q));
    for (0..16) |_| {
        var orig: Poly = undefined;
        for (0..n) |i| orig.coeffs[i] = @intCast(prng.below(@intCast(q)));
        var work = orig;
        ntt(&work);
        for (0..n) |i| {
            // Reduce into (-q, q) before inv_ntt_tomont (as mont_reduce_acc does).
            const rem = @rem(work.coeffs[i], q);
            work.coeffs[i] = rem;
        }
        inv_ntt_tomont(&work);
        caddq_poly(&work);
        for (0..n) |i| {
            const expected: i32 = @intCast((@as(u64, @intCast(orig.coeffs[i])) * r_mod_q) %
                @as(u64, @intCast(q)));
            try testing.expectEqual(expected, work.coeffs[i]);
        }
    }
}

test "pq/ml_dsa: power2_round and decompose boundary values" {
    const boundaries = [_]i32{
        0,           1,           4095,       4096,       4097,       8191,       8192,
        95_231,      95_232,      95_233,     190_463,    190_464,    261_887,    261_888,
        261_889,     523_775,     523_776,    q_half - 1, q_half,     q_half + 1, q - 261_889,
        q - 261_888, q - 261_887, q - 95_233, q - 95_232, q - 95_231, q - 2,      q - 1,
    };
    for (boundaries) |a| {
        const p2 = power2_round(a);
        try testing.expectEqual(a, (p2.r1 << d_bits) + p2.r0);
        try testing.expect(p2.r0 > -d_half and p2.r0 <= d_half);

        inline for (.{ 95_232, 261_888 }) |gamma2| {
            const dec = decompose(a, gamma2);
            const recon = @mod(@as(i64, dec.a1) * (2 * gamma2) + dec.a0, q);
            try testing.expectEqual(@as(i64, a), recon);
            try testing.expect(dec.a0 >= -gamma2 and dec.a0 <= gamma2);
            if (dec.a0 == -gamma2) try testing.expectEqual(@as(i32, 0), dec.a1);
        }
    }
}

fn diff_suite_for_set(comptime Dsa: type, comptime StdDsa: type, seed_tag: u64) !void {
    var prng = Prng.init(seed_tag);
    var msg_long: [512]u8 = undefined;
    prng.fill(&msg_long);
    var ctx_255: [255]u8 = undefined;
    prng.fill(&ctx_255);
    const contexts = [_][]const u8{ "", "x", "needlefish-fips-204-context-32b!", &ctx_255 };

    for (0..32) |iter| {
        var seed: [32]u8 = undefined;
        prng.fill(&seed);
        const kp = Dsa.keygen_deterministic(&seed);
        const std_kp = try StdDsa.KeyPair.generateDeterministic(seed);
        try testing.expectEqualSlices(u8, &std_kp.public_key.toBytes(), &kp.public_key);
        try testing.expectEqualSlices(u8, &std_kp.secret_key.toBytes(), &kp.secret_key);

        const derived_pk = try Dsa.public_key_from_secret(&kp.secret_key);
        try testing.expectEqualSlices(u8, &kp.public_key, &derived_pk);

        const msg: []const u8 = switch (iter % 3) {
            0 => "",
            1 => "Hello FIPS 204 post-quantum world!",
            else => &msg_long,
        };
        const ctx = contexts[iter % contexts.len];
        var noise_buf: [32]u8 = undefined;
        prng.fill(&noise_buf);
        const use_hedged = (iter & 1) == 1;
        const noise_ptr: ?*const [32]u8 = if (use_hedged) &noise_buf else null;
        const std_noise: ?[32]u8 = if (use_hedged) noise_buf else null;

        const sig = try Dsa.sign_with_context(&kp.secret_key, msg, ctx, noise_ptr);
        const std_sig = (try std_kp.signWithContext(msg, std_noise, ctx)).toBytes();
        try testing.expectEqualSlices(u8, &std_sig, &sig);
        try testing.expect(Dsa.verify_with_context(&kp.public_key, msg, &sig, ctx));

        if (ctx.len == 0) {
            var input: [Dsa.public_key_length + Dsa.signature_length + 512]u8 = undefined;
            const total = Dsa.public_key_length + Dsa.signature_length + msg.len;
            input[0..Dsa.public_key_length].* = kp.public_key;
            input[Dsa.public_key_length..][0..Dsa.signature_length].* = sig;
            @memcpy(input[Dsa.public_key_length + Dsa.signature_length .. total], msg);
            var expected_word: [32]u8 = @splat(0);
            expected_word[31] = 1;
            try testing.expectEqual(expected_word, Dsa.precompile_verify(input[0..total]));
        }
    }
}

test "pq/ml_dsa: differential vs std.crypto.sign.mldsa (44, 65, 87, 32 seeds each)" {
    const std_mldsa = std.crypto.sign.mldsa;
    try diff_suite_for_set(MlDsa44, std_mldsa.MLDSA44, 0x4444_2040_0001);
    try diff_suite_for_set(MlDsa65, std_mldsa.MLDSA65, 0x6565_2040_0002);
    try diff_suite_for_set(MlDsa87, std_mldsa.MLDSA87, 0x8787_2040_0003);
}

fn check_std_rejects(
    comptime StdDsa: type,
    pk_bytes: *const [StdDsa.PublicKey.encoded_length]u8,
    sig_bytes: *const [StdDsa.Signature.encoded_length]u8,
    msg: []const u8,
    ctx: []const u8,
) bool {
    const pk = StdDsa.PublicKey.fromBytes(pk_bytes.*) catch return true;
    const sig = StdDsa.Signature.fromBytes(sig_bytes.*) catch return true;
    sig.verifyWithContext(msg, pk, ctx) catch return true;
    return false;
}

fn test_noncanonical_hints_and_bounds(
    comptime Dsa: type,
    comptime StdDsa: type,
    kp: *const Dsa.KeyPair,
    sig: *const Dsa.Signature,
    msg: []const u8,
    comptime ctilde_len: usize,
    comptime z_poly_len: usize,
    comptime omega: u16,
    comptime gamma1_bits: u5,
    comptime beta_val: i32,
) !void {
    const hint_off = ctilde_len + z_poly_len * Dsa.l;
    const zero_word: [32]u8 = @splat(0);
    var bad_hint_sig = sig.*;
    @memset(bad_hint_sig[hint_off..], 0);
    bad_hint_sig[hint_off] = 5;
    bad_hint_sig[hint_off + 1] = 5; // Duplicate index.
    for (0..Dsa.k) |i| bad_hint_sig[hint_off + omega + i] = 2;
    try testing.expect(!Dsa.verify(&kp.public_key, msg, &bad_hint_sig));
    try testing.expect(check_std_rejects(StdDsa, &kp.public_key, &bad_hint_sig, msg, ""));

    bad_hint_sig[hint_off] = 10;
    bad_hint_sig[hint_off + 1] = 9; // Decreasing index.
    try testing.expect(!Dsa.verify(&kp.public_key, msg, &bad_hint_sig));
    try testing.expect(check_std_rejects(StdDsa, &kp.public_key, &bad_hint_sig, msg, ""));

    @memset(bad_hint_sig[hint_off..], 0);
    bad_hint_sig[hint_off + omega - 1] = 1; // Non-zero trailing byte.
    try testing.expect(!Dsa.verify(&kp.public_key, msg, &bad_hint_sig));
    try testing.expect(check_std_rejects(StdDsa, &kp.public_key, &bad_hint_sig, msg, ""));

    @memset(bad_hint_sig[hint_off..], 0);
    bad_hint_sig[hint_off + omega] = @intCast(omega + 1); // Count > omega.
    try testing.expect(!Dsa.verify(&kp.public_key, msg, &bad_hint_sig));
    try testing.expect(check_std_rejects(StdDsa, &kp.public_key, &bad_hint_sig, msg, ""));

    const bound: i32 = (@as(i32, 1) << gamma1_bits) - beta_val;
    for ([_]i32{ bound, -bound }) |edge_val| {
        var edge_poly = Poly.zero;
        edge_poly.coeffs[17] = edge_val;
        var edge_sig = sig.*;
        pack_z(&edge_poly, gamma1_bits, edge_sig[ctilde_len..][0..z_poly_len]);
        try testing.expect(!Dsa.verify(&kp.public_key, msg, &edge_sig));
        try testing.expect(check_std_rejects(StdDsa, &kp.public_key, &edge_sig, msg, ""));
        var pre_in: [Dsa.public_key_length + Dsa.signature_length + 32]u8 = undefined;
        const total = Dsa.public_key_length + Dsa.signature_length + msg.len;
        pre_in[0..Dsa.public_key_length].* = kp.public_key;
        pre_in[Dsa.public_key_length..][0..Dsa.signature_length].* = edge_sig;
        @memcpy(pre_in[Dsa.public_key_length + Dsa.signature_length .. total], msg);
        try testing.expectEqual(zero_word, Dsa.precompile_verify(pre_in[0..total]));
    }
}

fn test_negative_for_set(
    comptime Dsa: type,
    comptime StdDsa: type,
    comptime ctilde_len: usize,
    comptime z_poly_len: usize,
    comptime omega: u16,
    comptime gamma1_bits: u5,
    comptime beta_val: i32,
) !void {
    const seed: [32]u8 = @splat(0x5c);
    const kp = Dsa.keygen_deterministic(&seed);
    const msg = "EIP-8355 negative test message";
    const sig = try Dsa.sign(&kp.secret_key, msg, null);
    const zero_word: [32]u8 = @splat(0);
    const hint_off = ctilde_len + z_poly_len * Dsa.l;

    const long_ctx: [256]u8 = @splat(0xaa);
    const long_res = Dsa.sign_with_context(&kp.secret_key, msg, &long_ctx, null);
    try testing.expectError(error.ContextTooLong, long_res);
    try testing.expect(!Dsa.verify_with_context(&kp.public_key, msg, &sig, &long_ctx));
    try testing.expect(!Dsa.verify_with_context(&kp.public_key, msg, &sig, "wrong-ctx"));
    try testing.expect(!Dsa.verify(&kp.public_key, "wrong-msg", &sig));

    for ([_]usize{ 0, 32 }) |pk_pos| {
        var bad_pk = kp.public_key;
        bad_pk[pk_pos] ^= 0x01;
        try testing.expect(!Dsa.verify(&bad_pk, msg, &sig));
        try testing.expect(check_std_rejects(StdDsa, &bad_pk, &sig, msg, ""));
    }

    for ([_]usize{ 0, ctilde_len, hint_off, Dsa.signature_length - 1 }) |pos| {
        var bad_sig = sig;
        bad_sig[pos] ^= 0x01;
        try testing.expect(!Dsa.verify(&kp.public_key, msg, &bad_sig));
        try testing.expect(check_std_rejects(StdDsa, &kp.public_key, &bad_sig, msg, ""));
        var pre_in: [Dsa.public_key_length + Dsa.signature_length + msg.len]u8 = undefined;
        pre_in[0..Dsa.public_key_length].* = kp.public_key;
        pre_in[Dsa.public_key_length..][0..Dsa.signature_length].* = bad_sig;
        pre_in[Dsa.public_key_length + Dsa.signature_length ..].* = msg.*;
        try testing.expectEqual(zero_word, Dsa.precompile_verify(&pre_in));
    }

    try test_noncanonical_hints_and_bounds(
        Dsa,
        StdDsa,
        &kp,
        &sig,
        msg,
        ctilde_len,
        z_poly_len,
        omega,
        gamma1_bits,
        beta_val,
    );

    try testing.expectEqual(zero_word, Dsa.precompile_verify(""));
    var short_in: [Dsa.public_key_length + Dsa.signature_length - 1]u8 = @splat(0x11);
    try testing.expectEqual(zero_word, Dsa.precompile_verify(&short_in));

    var bad_sk = kp.secret_key;
    bad_sk[128] = 0xff;
    try testing.expectError(error.InvalidSecretKey, Dsa.public_key_from_secret(&bad_sk));
    try testing.expectError(error.InvalidSecretKey, Dsa.sign(&bad_sk, msg, null));
}

test "pq/ml_dsa: negative mutations, non-canonical hints, norm bounds, malformed keys" {
    const std_mldsa = std.crypto.sign.mldsa;
    try test_negative_for_set(MlDsa44, std_mldsa.MLDSA44, 32, 576, 80, 17, 78);
    try test_negative_for_set(MlDsa65, std_mldsa.MLDSA65, 48, 640, 55, 19, 196);
    try test_negative_for_set(MlDsa87, std_mldsa.MLDSA87, 64, 640, 75, 19, 120);
}

fn fuzz_precompile_target(_: void, input: []const u8) anyerror!void {
    const std_mldsa = std.crypto.sign.mldsa;
    // Exercise ML-DSA-44, 65, and 87 precompile_verify + differential vs std on arbitrary bytes.
    const out44 = MlDsa44.precompile_verify(input);
    const out65 = MlDsa65.precompile_verify(input);
    const out87 = MlDsa87.precompile_verify(input);
    try testing.expect(out44[31] <= 1 and out65[31] <= 1 and out87[31] <= 1);
    for (0..31) |i| {
        try testing.expectEqual(@as(u8, 0), out44[i]);
        try testing.expectEqual(@as(u8, 0), out65[i]);
        try testing.expectEqual(@as(u8, 0), out87[i]);
    }
    const min44 = MlDsa44.public_key_length + MlDsa44.signature_length;
    if (input.len >= min44) {
        const pk = input[0..MlDsa44.public_key_length];
        const sig = input[MlDsa44.public_key_length..min44];
        const msg = input[min44..];
        const std_valid = !check_std_rejects(std_mldsa.MLDSA44, pk, sig, msg, "");
        try testing.expectEqual(std_valid, out44[31] == 1);
    }
}

test "pq/ml_dsa: fuzz verify and precompile_verify differential vs std" {
    try fuzz.run_bytes({}, fuzz_precompile_target, .{
        .seed = 0x8355_f105_2040,
        .iterations = 128,
        .input_size_max = 5000,
    });
}
