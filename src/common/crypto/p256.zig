//! secp256r1 (NIST P-256) ECDSA verification for the P256VERIFY precompile
//! (RIP-7212, EIP-7951, address 0x100).
//!
//! Semantics follow EIP-7951 exactly: the input is `hash || r || s || qx || qy`
//! (5 x 32 bytes, big-endian, exactly 160 bytes); `r` and `s` must be in [1, n - 1];
//! `qx` and `qy` must be below p, satisfy y^2 = x^3 - 3x + b, and not be the (0, 0)
//! point-at-infinity encoding. Success yields the 32-byte big-endian integer 1,
//! every failure yields empty output (`null` here). The hash is used as an integer
//! reduced modulo n (no truncation, it is already 256 bits), and the final check is
//! `x(R) mod n == r` for R = (h/s) * G + (r/s) * Q with R not the identity.
//!
//! Arithmetic is variable time: every input to verification is public. Points are
//! Jacobian with the a = -3 doubling formulas; u1*G + u2*Q is one interleaved wNAF
//! pass using a comptime affine table of odd multiples of G (window 11, 512 points)
//! and a co-Z runtime affine table of odd multiples of Q (window 5, 8 points). The
//! final comparison is projective, so only two SafeGCD inversions (1/s mod n and
//! 1/Z_15 mod p) are needed. `std.crypto.sign.ecdsa` is used only as a test oracle.

const std = @import("std");
const assert = std.debug.assert;
const arm64_u256 = @import("arm64_u256.zig");
const x86_64_u256 = @import("x86_64_u256.zig");
const p256_x86 = @import("p256_x86.zig");
const montgomery = @import("montgomery.zig");
const safegcd = @import("safegcd.zig");
const Prng = @import("../../testing/prng.zig").Prng;

const p_int: u256 = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
const n_int: u256 = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
const b_int: u256 = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b;
const gx_int: u256 = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296;
const gy_int: u256 = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5;

/// Special-prime Montgomery field GF(p) for NIST P-256 (`p_0 = -1`, `p_2 = 0`).
/// Dispatches to register-resident ARM64 or runtime BMI2+ADX x86_64 kernels with
/// a branchless portable `[4]u64` fallback.
pub const Fp = struct {
    pub const limbs = 4;
    pub const modulus: u256 = p_int;
    const p_limbs: [4]u64 = .{
        0xffffffffffffffff,
        0x00000000ffffffff,
        0x0000000000000000,
        0xffffffff00000001,
    };
    const r_mod: u512 = (@as(u512, 1) << 256) % p_int;
    const r_squared: [4]u64 = int_to_limbs(@intCast((r_mod * r_mod) % p_int));
    const r_cubed: [4]u64 = int_to_limbs(@intCast((r_mod * ((r_mod * r_mod) % p_int)) % p_int));
    const inv_mod = safegcd.Modulus(u256, p_int);

    v: [4]u64,

    pub const zero: Fp = .{ .v = .{ 0, 0, 0, 0 } };
    pub const one: Fp = from_int_comptime(1);

    inline fn int_to_limbs(x: u256) [4]u64 {
        return .{
            @truncate(x),
            @truncate(x >> 64),
            @truncate(x >> 128),
            @truncate(x >> 192),
        };
    }

    inline fn limbs_to_int(x: [4]u64) u256 {
        return @as(u256, x[0]) | (@as(u256, x[1]) << 64) |
            (@as(u256, x[2]) << 128) | (@as(u256, x[3]) << 192);
    }

    pub fn from_int_comptime(comptime value: comptime_int) Fp {
        const reduced: u256 = @intCast(@mod(value, @as(comptime_int, p_int)));
        const mont: u256 = @intCast((@as(u512, reduced) << 256) % p_int);
        return .{ .v = comptime int_to_limbs(mont) };
    }

    pub inline fn from_int_mode(comptime use_adx: bool, value: u256) Fp {
        const reduced = if (value >= p_int) value - p_int else value;
        return mul_mode(use_adx, .{ .v = int_to_limbs(reduced) }, .{ .v = r_squared });
    }

    pub fn from_int(value: u256) Fp {
        const reduced = if (value >= p_int) value - p_int else value;
        return mul(.{ .v = int_to_limbs(reduced) }, .{ .v = r_squared });
    }

    pub fn to_int(self: Fp) u256 {
        assert(limbs_to_int(self.v) < p_int);
        const plain = mont_reduce_4(self.v);
        return limbs_to_int(plain.v);
    }

    pub inline fn from_bytes_be_mode(comptime use_adx: bool, bytes: *const [32]u8) ?Fp {
        const x = std.mem.readInt(u256, bytes, .big);
        if (x >= p_int) return null;
        return from_int_mode(use_adx, x);
    }

    pub fn from_bytes_be(bytes: *const [32]u8) ?Fp {
        const x = std.mem.readInt(u256, bytes, .big);
        if (x >= p_int) return null;
        return from_int(x);
    }

    pub inline fn is_zero(self: Fp) bool {
        return (self.v[0] | self.v[1] | self.v[2] | self.v[3]) == 0;
    }

    pub inline fn eql(a: Fp, b: Fp) bool {
        return ((a.v[0] ^ b.v[0]) | (a.v[1] ^ b.v[1]) |
            (a.v[2] ^ b.v[2]) | (a.v[3] ^ b.v[3])) == 0;
    }

    inline fn adc(a: u64, b: u64, carry: u1) struct { u64, u1 } {
        const s1 = @addWithOverflow(a, b);
        const s2 = @addWithOverflow(s1[0], carry);
        return .{ s2[0], s1[1] | s2[1] };
    }

    inline fn sbb(a: u64, b: u64, borrow: u1) struct { u64, u1 } {
        const d1 = @subWithOverflow(a, b);
        const d2 = @subWithOverflow(d1[0], borrow);
        return .{ d2[0], d1[1] | d2[1] };
    }

    inline fn reduce_once(t: [4]u64, top: u64) Fp {
        const d0 = @subWithOverflow(t[0], p_limbs[0]);
        const d1 = sbb(t[1], p_limbs[1], d0[1]);
        const d2 = sbb(t[2], 0, d1[1]);
        const d3 = sbb(t[3], p_limbs[3], d2[1]);
        const keep = top == 0 and d3[1] == 1;
        const mask: u64 = if (keep) ~@as(u64, 0) else 0;
        const out: [4]u64 = .{
            (t[0] & mask) | (d0[0] & ~mask),
            (t[1] & mask) | (d1[0] & ~mask),
            (t[2] & mask) | (d2[0] & ~mask),
            (t[3] & mask) | (d3[0] & ~mask),
        };
        assert(limbs_to_int(out) < p_int);
        return .{ .v = out };
    }

    pub inline fn add(a: Fp, b: Fp) Fp {
        if (comptime arm64_u256.supported) return .{ .v = arm64_u256.p256_add(a.v, b.v) };
        if (comptime p256_x86.supported) return .{ .v = p256_x86.add_x86(a.v, b.v) };
        const s0 = @addWithOverflow(a.v[0], b.v[0]);
        const s1 = adc(a.v[1], b.v[1], s0[1]);
        const s2 = adc(a.v[2], b.v[2], s1[1]);
        const s3 = adc(a.v[3], b.v[3], s2[1]);
        return reduce_once(.{ s0[0], s1[0], s2[0], s3[0] }, s3[1]);
    }

    pub inline fn sub(a: Fp, b: Fp) Fp {
        if (comptime arm64_u256.supported) return .{ .v = arm64_u256.p256_sub(a.v, b.v) };
        if (comptime p256_x86.supported) return .{ .v = p256_x86.sub_x86(a.v, b.v) };
        const d0 = @subWithOverflow(a.v[0], b.v[0]);
        const d1 = sbb(a.v[1], b.v[1], d0[1]);
        const d2 = sbb(a.v[2], b.v[2], d1[1]);
        const d3 = sbb(a.v[3], b.v[3], d2[1]);
        const r0 = @addWithOverflow(d0[0], p_limbs[0]);
        const r1 = adc(d1[0], p_limbs[1], r0[1]);
        const r2 = adc(d2[0], 0, r1[1]);
        const r3 = adc(d3[0], p_limbs[3], r2[1]);
        const mask: u64 = 0 -% @as(u64, d3[1]);
        return .{ .v = .{
            (r0[0] & mask) | (d0[0] & ~mask),
            (r1[0] & mask) | (d1[0] & ~mask),
            (r2[0] & mask) | (d2[0] & ~mask),
            (r3[0] & mask) | (d3[0] & ~mask),
        } };
    }

    pub inline fn neg(a: Fp) Fp {
        if (a.is_zero()) return zero;
        if (comptime arm64_u256.supported) return .{ .v = arm64_u256.p256_sub(p_limbs, a.v) };
        const d0 = @subWithOverflow(p_limbs[0], a.v[0]);
        const d1 = sbb(p_limbs[1], a.v[1], d0[1]);
        const d2 = sbb(0, a.v[2], d1[1]);
        const d3 = sbb(p_limbs[3], a.v[3], d2[1]);
        return .{ .v = .{ d0[0], d1[0], d2[0], d3[0] } };
    }

    pub inline fn double(a: Fp) Fp {
        if (comptime arm64_u256.supported) return .{ .v = arm64_u256.p256_dbl(a.v) };
        if (comptime p256_x86.supported) return .{ .v = p256_x86.dbl_x86(a.v) };
        const top = a.v[3] >> 63;
        const s: [4]u64 = .{
            a.v[0] << 1,
            (a.v[1] << 1) | (a.v[0] >> 63),
            (a.v[2] << 1) | (a.v[1] >> 63),
            (a.v[3] << 1) | (a.v[2] >> 63),
        };
        return reduce_once(s, top);
    }

    pub inline fn half(a: Fp) Fp {
        if (comptime arm64_u256.supported) return .{ .v = arm64_u256.p256_half(a.v) };
        if (comptime p256_x86.supported) return .{ .v = p256_x86.half_x86(a.v) };
        const mask: u64 = 0 -% (a.v[0] & 1);
        const s0 = @addWithOverflow(a.v[0], p_limbs[0] & mask);
        const s1 = adc(a.v[1], p_limbs[1] & mask, s0[1]);
        const s2 = adc(a.v[2], 0, s1[1]);
        const s3 = adc(a.v[3], p_limbs[3] & mask, s2[1]);
        return .{ .v = .{
            (s0[0] >> 1) | (s1[0] << 63),
            (s1[0] >> 1) | (s2[0] << 63),
            (s2[0] >> 1) | (s3[0] << 63),
            (s3[0] >> 1) | (@as(u64, s3[1]) << 63),
        } };
    }

    /// One zero-multiply P-256 Montgomery reduction step on a 4-limb window.
    inline fn reduce_step_4(w: *[4]u64) void {
        const m = w[0];
        const lo = m << 32;
        const hi = m >> 32;
        const b = @subWithOverflow(m, lo);
        const s0 = @addWithOverflow(w[1], lo);
        const s1 = adc(w[2], hi, s0[1]);
        const s2 = adc(w[3], b[0], s1[1]);
        const s3 = (m - hi - b[1]) + s2[1];
        w.* = .{ s0[0], s1[0], s2[0], s3 };
    }

    inline fn mont_reduce_4(lo_limbs: [4]u64) Fp {
        var w = lo_limbs;
        inline for (0..4) |_| reduce_step_4(&w);
        return reduce_once(w, 0);
    }

    inline fn mont_reduce_8(t: [8]u64) Fp {
        var w: [4]u64 = .{ t[0], t[1], t[2], t[3] };
        inline for (0..4) |_| reduce_step_4(&w);
        const s0 = @addWithOverflow(w[0], t[4]);
        const s1 = adc(w[1], t[5], s0[1]);
        const s2 = adc(w[2], t[6], s1[1]);
        const s3 = adc(w[3], t[7], s2[1]);
        return reduce_once(.{ s0[0], s1[0], s2[0], s3[0] }, s3[1]);
    }

    fn mul_portable(a: Fp, b: Fp) Fp {
        var t: [8]u64 = .{ 0, 0, 0, 0, 0, 0, 0, 0 };
        inline for (0..4) |i| {
            var lo: [4]u64 = undefined;
            var hi: [4]u64 = undefined;
            inline for (0..4) |j| {
                const prod = @as(u128, a.v[j]) * b.v[i];
                lo[j] = @truncate(prod);
                hi[j] = @truncate(prod >> 64);
            }
            var c: u1 = 0;
            inline for (0..4) |j| {
                const s = adc(t[i + j], lo[j], c);
                t[i + j] = s[0];
                c = s[1];
            }
            t[i + 4] = c;
            c = 0;
            inline for (0..4) |j| {
                const s = adc(t[i + j + 1], hi[j], c);
                t[i + j + 1] = s[0];
                c = s[1];
            }
            assert(c == 0);
        }
        return mont_reduce_8(t);
    }

    fn square_portable(a: Fp) Fp {
        var p = @as(u128, a.v[0]) * a.v[1];
        var t1: u64 = @truncate(p);
        var c: u64 = @truncate(p >> 64);
        p = @as(u128, a.v[0]) * a.v[2] + c;
        var t2: u64 = @truncate(p);
        c = @truncate(p >> 64);
        p = @as(u128, a.v[0]) * a.v[3] + c;
        var t3: u64 = @truncate(p);
        var t4: u64 = @truncate(p >> 64);
        p = @as(u128, a.v[1]) * a.v[2] + t3;
        t3 = @truncate(p);
        c = @truncate(p >> 64);
        p = @as(u128, a.v[1]) * a.v[3] + t4 + c;
        t4 = @truncate(p);
        var t5: u64 = @truncate(p >> 64);
        p = @as(u128, a.v[2]) * a.v[3] + t5;
        t5 = @truncate(p);
        var t6: u64 = @truncate(p >> 64);
        const t7: u64 = t6 >> 63;
        t6 = (t6 << 1) | (t5 >> 63);
        t5 = (t5 << 1) | (t4 >> 63);
        t4 = (t4 << 1) | (t3 >> 63);
        t3 = (t3 << 1) | (t2 >> 63);
        t2 = (t2 << 1) | (t1 >> 63);
        t1 = t1 << 1;
        const d0 = @as(u128, a.v[0]) * a.v[0];
        const t0: u64 = @truncate(d0);
        const s1 = @addWithOverflow(t1, @as(u64, @truncate(d0 >> 64)));
        const d1 = @as(u128, a.v[1]) * a.v[1];
        const s2 = adc(t2, @truncate(d1), s1[1]);
        const s3 = adc(t3, @truncate(d1 >> 64), s2[1]);
        const d2 = @as(u128, a.v[2]) * a.v[2];
        const s4 = adc(t4, @truncate(d2), s3[1]);
        const s5 = adc(t5, @truncate(d2 >> 64), s4[1]);
        const d3 = @as(u128, a.v[3]) * a.v[3];
        const s6 = adc(t6, @truncate(d3), s5[1]);
        const s7 = t7 +% @as(u64, @truncate(d3 >> 64)) +% s6[1];
        return mont_reduce_8(.{ t0, s1[0], s2[0], s3[0], s4[0], s5[0], s6[0], s7 });
    }

    pub inline fn mul_mode(comptime use_adx: bool, a: Fp, b: Fp) Fp {
        if (comptime arm64_u256.supported) return .{ .v = arm64_u256.p256_mul(a.v, b.v) };
        if (comptime p256_x86.supported and use_adx) {
            return .{ .v = p256_x86.mul_bmi2_adx(&a.v, &b.v) };
        }
        return mul_portable(a, b);
    }

    pub inline fn sqr_mode(comptime use_adx: bool, a: Fp) Fp {
        if (comptime arm64_u256.supported) return .{ .v = arm64_u256.p256_sqr(a.v) };
        if (comptime p256_x86.supported and use_adx) {
            return .{ .v = p256_x86.sqr_bmi2_adx(&a.v) };
        }
        return square_portable(a);
    }

    pub inline fn mul(a: Fp, b: Fp) Fp {
        if (comptime arm64_u256.supported) return .{ .v = arm64_u256.p256_mul(a.v, b.v) };
        if (comptime p256_x86.supported) {
            if (x86_64_u256.has_bmi2_adx()) return .{ .v = p256_x86.mul_bmi2_adx(&a.v, &b.v) };
        }
        return mul_portable(a, b);
    }

    pub inline fn square(a: Fp) Fp {
        if (comptime arm64_u256.supported) return .{ .v = arm64_u256.p256_sqr(a.v) };
        if (comptime p256_x86.supported) {
            if (x86_64_u256.has_bmi2_adx()) return .{ .v = p256_x86.sqr_bmi2_adx(&a.v) };
        }
        return square_portable(a);
    }

    pub fn inverse_mode(comptime use_adx: bool, a: Fp) Fp {
        assert(!a.is_zero());
        const inv = inv_mod.invert(limbs_to_int(a.v));
        return mul_mode(use_adx, .{ .v = int_to_limbs(inv) }, .{ .v = r_cubed });
    }

    pub fn inverse(a: Fp) Fp {
        assert(!a.is_zero());
        const inv = inv_mod.invert(limbs_to_int(a.v));
        return mul(.{ .v = int_to_limbs(inv) }, .{ .v = r_cubed });
    }
};

/// Scalar field GF(n) in Montgomery form, plus direct SafeGCD modular inverse.
pub const Fn = montgomery.Field(4, n_int);
const FnInv = safegcd.Modulus(u256, n_int);
const fn_r_squared: Fn = blk: {
    const r: u512 = (@as(u512, 1) << 256) % n_int;
    const r2: u256 = @intCast((r * r) % n_int);
    break :blk .{ .limbs_value = @bitCast(r2) };
};

/// Input length of the P256VERIFY precompile.
pub const input_length = 160;
/// Window widths of the wNAF recoding for the generator and the public key.
const g_window = 12;
const q_window = 5;
const g_table_len = 1 << (g_window - 2);
const q_table_len = 1 << (q_window - 2);
const digits_max = 257;

comptime {
    assert(Fp.modulus == p_int and Fn.modulus == n_int);
    assert(n_int < p_int and p_int - n_int < (1 << 129));
    assert(g_table_len == 1024 and q_table_len == 8);
}

const Affine = struct { x: Fp, y: Fp };

/// Jacobian point (X : Y : Z) = (X/Z^2, Y/Z^3); Z = 0 is the identity.
const Point = struct {
    x: Fp,
    y: Fp,
    z: Fp,

    const identity: Point = .{ .x = Fp.one, .y = Fp.one, .z = Fp.zero };

    fn from_affine(a: Affine) Point {
        return .{ .x = a.x, .y = a.y, .z = Fp.one };
    }

    fn is_identity(p: Point) bool {
        return p.z.is_zero();
    }
};

fn comptime_mod_p(comptime value: comptime_int) comptime_int {
    const reduced = @mod(value, @as(comptime_int, p_int));
    assert(reduced >= 0 and reduced < p_int);
    return reduced;
}

fn comptime_inv_p(comptime value: comptime_int) comptime_int {
    assert(@mod(value, @as(comptime_int, p_int)) != 0);
    var old_r: comptime_int = comptime_mod_p(value);
    var r: comptime_int = p_int;
    var old_s: comptime_int = 1;
    var s: comptime_int = 0;
    var iterations: u32 = 0;
    while (r != 0) : (iterations += 1) {
        assert(iterations < 1024);
        const q = @divFloor(old_r, r);
        const next_r = old_r - q * r;
        old_r = r;
        r = next_r;
        const next_s = old_s - q * s;
        old_s = s;
        s = next_s;
    }
    assert(old_r == 1);
    return comptime_mod_p(old_s);
}

/// Odd multiples G, 3G, 5G, ..., (2*g_table_len - 1)*G in Montgomery affine form,
/// computed at comptime via co-Z stepping and one modular inversion.
const g_table: [g_table_len]Affine = blk: {
    @setEvalBranchQuota(30_000_000);
    const gx: comptime_int = gx_int;
    const gy: comptime_int = gy_int;
    const gamma = comptime_mod_p(gy * gy);
    const beta = comptime_mod_p(gx * gamma);
    const beta4 = comptime_mod_p(4 * beta);
    const gamma8 = comptime_mod_p(8 * gamma * gamma);
    const alpha = comptime_mod_p(3 * (gx * gx - 1));
    var step_x = comptime_mod_p(alpha * alpha - 2 * beta4);
    var step_y = comptime_mod_p(alpha * (beta4 - step_x) - gamma8);

    var xs: [g_table_len]u256 = undefined;
    var ys: [g_table_len]u256 = undefined;
    var zr: [g_table_len]u256 = undefined;
    xs[0] = beta4;
    ys[0] = gamma8;
    zr[0] = 1;
    var cur_x: comptime_int = beta4;
    var cur_y: comptime_int = gamma8;
    var z_prod: comptime_int = comptime_mod_p(2 * gy);
    for (1..g_table_len) |idx| {
        const h = comptime_mod_p(step_x - cur_x);
        const r = comptime_mod_p(step_y - cur_y);
        const hh = comptime_mod_p(h * h);
        const hhh = comptime_mod_p(h * hh);
        const v = comptime_mod_p(cur_x * hh);
        const nx = comptime_mod_p(r * r - hhh - 2 * v);
        const ny = comptime_mod_p(r * (v - nx) - cur_y * hhh);
        if (idx + 1 < g_table_len) {
            step_x = comptime_mod_p(v + hhh);
            step_y = comptime_mod_p(step_y * hhh);
        }
        cur_x = nx;
        cur_y = ny;
        xs[idx] = nx;
        ys[idx] = ny;
        zr[idx] = h;
        z_prod = comptime_mod_p(z_prod * h);
    }

    var table: [g_table_len]Affine = undefined;
    var inv_z: comptime_int = comptime_inv_p(z_prod);
    var idx: usize = g_table_len;
    while (idx > 0) {
        idx -= 1;
        const inv_z2 = comptime_mod_p(inv_z * inv_z);
        const inv_z3 = comptime_mod_p(inv_z2 * inv_z);
        table[idx] = .{
            .x = Fp.from_int_comptime(comptime_mod_p(@as(comptime_int, xs[idx]) * inv_z2)),
            .y = Fp.from_int_comptime(comptime_mod_p(@as(comptime_int, ys[idx]) * inv_z3)),
        };
        if (idx > 0) inv_z = comptime_mod_p(inv_z * @as(comptime_int, zr[idx]));
    }
    assert(table[0].x.eql(Fp.from_int_comptime(gx_int)));
    assert(table[0].y.eql(Fp.from_int_comptime(gy_int)));
    break :blk table;
};

const curve_b = Fp.from_int_comptime(b_int);
const three_fp = Fp.from_int_comptime(3);

/// Width-`window` non-adjacent form: odd digits in (-2^(w-1), 2^(w-1)), at most one
/// non-zero digit in any `window` consecutive positions. Returns the digit count.
fn wnaf(comptime window: u32, scalar: u256, digits: *[digits_max]i16) u32 {
    comptime assert(window >= 2 and window <= 14);
    assert(scalar < n_int);
    const window_size: i32 = 1 << window;
    var remaining = scalar;
    var count: u32 = 0;
    digits.* = @splat(0);
    while (remaining != 0) {
        const trailing: u32 = @intCast(@ctz(remaining));
        remaining >>= @intCast(trailing);
        count += trailing;
        var digit: i32 = @intCast(remaining & @as(u32, @intCast(window_size - 1)));
        if (digit >= window_size / 2) digit -= window_size;
        if (digit > 0) remaining -= @intCast(digit) else remaining += @intCast(-digit);
        assert(remaining & 1 == 0);
        digits[count] = @intCast(digit);
        count += 1;
        remaining >>= 1;
    }
    assert(count <= digits_max);
    return count;
}

/// Curve operations specialized on `use_adx` so runtime BMI2+ADX dispatch happens once
/// per `verify()` call and every field multiply/square inlines with zero branches.
fn Ops(comptime use_adx: bool) type {
    return struct {
        inline fn fmul(a: Fp, b: Fp) Fp {
            return Fp.mul_mode(use_adx, a, b);
        }

        inline fn fsqr(a: Fp) Fp {
            return Fp.sqr_mode(use_adx, a);
        }

        /// Returns `x^2` when (x, y) satisfies y^2 = x^3 - 3x + b, else null.
        inline fn check_on_curve(x: Fp, y: Fp) ?Fp {
            assert(Fp.modulus % 4 == 3 and Fp.limbs == 4);
            const x_squared = fsqr(x);
            const rhs = fmul(x_squared.sub(three_fp), x).add(curve_b);
            if (!fsqr(y).eql(rhs)) return null;
            return x_squared;
        }

        /// Runs `count` consecutive halved a = -3 Jacobian doublings (4M + 4S + 1 half).
        /// Halving Z3 = Y*Z divides X3 by 4 and Y3 by 8, cutting 7 doublings per step.
        inline fn dbl_n(p: *Point, count: u32) void {
            assert(count > 0 and !p.is_identity());
            var x = p.x;
            var y = p.y;
            var z = p.z;
            for (0..count) |_| {
                const z3 = fmul(y, z);
                const delta = fsqr(z);
                const gamma = fsqr(y);
                const beta = fmul(x, gamma);
                const t = fmul(x.sub(delta), x.add(delta));
                const m = t.add(t.half());
                const x3 = fsqr(m).sub(beta.double());
                const y3 = fmul(m, beta.sub(x3)).sub(fsqr(gamma));
                x = x3;
                y = y3;
                z = z3;
            }
            p.x = x;
            p.y = y;
            p.z = z;
        }

        /// Mixed addition P + Q for affine Q (madd-2004-hmv: 8M + 3S, 7 add/sub).
        inline fn add_mixed(p: Point, q: Affine) Point {
            assert(!q.x.is_zero() or !q.y.is_zero());
            if (p.is_identity()) return Point.from_affine(q);
            const z1z1 = fsqr(p.z);
            const h = fmul(q.x, z1z1).sub(p.x);
            const s2 = fmul(fmul(q.y, p.z), z1z1);
            const r = s2.sub(p.y);
            if (h.is_zero()) {
                @branchHint(.unlikely);
                if (r.is_zero()) {
                    var out = p;
                    dbl_n(&out, 1);
                    return out;
                }
                return Point.identity;
            }
            const hh = fsqr(h);
            const hhh = fmul(h, hh);
            const v = fmul(p.x, hh);
            const x3 = fsqr(r).sub(hhh).sub(v.double());
            const y3 = fmul(r, v.sub(x3)).sub(fmul(p.y, hhh));
            const z3 = fmul(p.z, h);
            return .{ .x = x3, .y = y3, .z = z3 };
        }

        /// Q, 3Q, ..., 15Q in affine form via co-Z stepping + one shared inversion.
        fn odd_multiples_affine(q: Affine, qx_sq: Fp) [q_table_len]Affine {
            assert(!q.y.is_zero());
            // Halved 2Q for Z = 1: Q = (beta, gamma^2) and 2Q share Z = qy for free.
            const gamma = fsqr(q.y);
            const beta = fmul(q.x, gamma);
            const gamma2 = fsqr(gamma);
            const t = qx_sq.sub(Fp.one);
            const m = t.add(t.half());
            var step_x = fsqr(m).sub(beta.double());
            var step_y = fmul(m, beta.sub(step_x)).sub(gamma2);

            var xs: [q_table_len]Fp = undefined;
            var ys: [q_table_len]Fp = undefined;
            var ratios: [q_table_len]Fp = undefined;
            var cur_x = beta;
            var cur_y = gamma2;
            var z_prod = q.y;
            for (1..q_table_len) |idx| {
                const h = step_x.sub(cur_x);
                const r = step_y.sub(cur_y);
                assert(!h.is_zero());
                const hh = fsqr(h);
                const hhh = fmul(h, hh);
                const v = fmul(cur_x, hh);
                const nx = fsqr(r).sub(hhh).sub(v.double());
                const ny = fmul(r, v.sub(nx)).sub(fmul(cur_y, hhh));
                if (idx + 1 < q_table_len) {
                    step_x = v.add(hhh);
                    step_y = fmul(step_y, hhh);
                }
                cur_x = nx;
                cur_y = ny;
                xs[idx] = nx;
                ys[idx] = ny;
                ratios[idx] = h;
                z_prod = fmul(z_prod, h);
            }

            var inv_z = Fp.inverse_mode(use_adx, z_prod);
            var table: [q_table_len]Affine = undefined;
            table[0] = q;
            var idx: usize = q_table_len;
            while (idx > 1) {
                idx -= 1;
                const inv_z2 = fsqr(inv_z);
                const inv_z3 = fmul(inv_z2, inv_z);
                table[idx] = .{ .x = fmul(xs[idx], inv_z2), .y = fmul(ys[idx], inv_z3) };
                if (idx > 1) inv_z = fmul(inv_z, ratios[idx]);
            }
            return table;
        }

        fn double_scalar_mul(u1_int: u256, u2_int: u256, q: Affine, qx_sq: Fp) Point {
            assert(u1_int < n_int and u2_int < n_int);
            var g_digits: [digits_max]i16 = undefined;
            var q_digits: [digits_max]i16 = undefined;
            const g_count = wnaf(g_window, u1_int, &g_digits);
            const q_count = wnaf(q_window, u2_int, &q_digits);
            const q_table = odd_multiples_affine(q, qx_sq);

            var acc = Point.identity;
            var position = @max(g_count, q_count);
            var pending_dbl: u32 = 0;
            while (position > 0) {
                position -= 1;
                if (!acc.is_identity()) pending_dbl += 1;
                const g_digit = g_digits[position];
                const q_digit = q_digits[position];
                if ((g_digit | q_digit) == 0) continue;
                if (pending_dbl > 0) {
                    dbl_n(&acc, pending_dbl);
                    pending_dbl = 0;
                }
                if (g_digit > 0) {
                    acc = add_mixed(acc, g_table[@intCast(g_digit >> 1)]);
                } else if (g_digit < 0) {
                    const entry = g_table[@intCast((-g_digit) >> 1)];
                    acc = add_mixed(acc, .{ .x = entry.x, .y = entry.y.neg() });
                }
                if (q_digit > 0) {
                    acc = add_mixed(acc, q_table[@intCast(q_digit >> 1)]);
                } else if (q_digit < 0) {
                    const entry = q_table[@intCast((-q_digit) >> 1)];
                    acc = add_mixed(acc, .{ .x = entry.x, .y = entry.y.neg() });
                }
            }
            if (pending_dbl > 0) dbl_n(&acc, pending_dbl);
            return acc;
        }

        noinline fn verify_inner(
            hash_int: u256,
            r_int: u256,
            s_int: u256,
            qx_bytes: *const [32]u8,
            qy_bytes: *const [32]u8,
        ) bool {
            const x = Fp.from_bytes_be_mode(use_adx, qx_bytes) orelse return false;
            const y = Fp.from_bytes_be_mode(use_adx, qy_bytes) orelse return false;
            if (x.is_zero() and y.is_zero()) return false;
            const qx_sq = check_on_curve(x, y) orelse return false;

            const s_inv_plain = FnInv.invert(s_int);
            const w_mont = Fn.mul(.{ .limbs_value = @bitCast(s_inv_plain) }, fn_r_squared);
            const h_red = if (hash_int >= n_int) hash_int - n_int else hash_int;
            const u1_limbs = Fn.mul(.{ .limbs_value = @bitCast(h_red) }, w_mont).limbs_value;
            const u2_limbs = Fn.mul(.{ .limbs_value = @bitCast(r_int) }, w_mont).limbs_value;
            const u1_int: u256 = @bitCast(u1_limbs);
            const u2_int: u256 = @bitCast(u2_limbs);

            const result = double_scalar_mul(u1_int, u2_int, .{ .x = x, .y = y }, qx_sq);
            if (result.is_identity()) return false;

            // x(R) mod n == r, compared projectively: x(R) is r or r + n (when r + n < p).
            const z_squared = fsqr(result.z);
            if (result.x.eql(fmul(Fp.from_int_mode(use_adx, r_int), z_squared))) return true;
            if (r_int < p_int - n_int) {
                return result.x.eql(fmul(Fp.from_int_mode(use_adx, r_int + n_int), z_squared));
            }
            return false;
        }
    };
}

fn is_on_curve(x: Fp, y: Fp) bool {
    return Ops(false).check_on_curve(x, y) != null;
}

fn double(p: Point) Point {
    if (p.is_identity()) return Point.identity;
    var out = p;
    Ops(false).dbl_n(&out, 1);
    return out;
}

/// General addition (add-2007-bl) used by point arithmetic tests.
fn add(p: Point, q: Point) Point {
    assert(p.z.is_zero() == p.is_identity() and q.z.is_zero() == q.is_identity());
    if (p.is_identity()) return q;
    if (q.is_identity()) return p;
    const z1z1 = p.z.square();
    const z2z2 = q.z.square();
    const x1_scaled = p.x.mul(z2z2);
    const h = q.x.mul(z1z1).sub(x1_scaled);
    const s1 = p.y.mul(q.z).mul(z2z2);
    const r = q.y.mul(p.z).mul(z1z1).sub(s1).double();
    if (h.is_zero()) {
        if (r.is_zero()) return double(p);
        return Point.identity;
    }
    const i = h.double().square();
    const j = h.mul(i);
    const v = x1_scaled.mul(i);
    const x3 = r.square().sub(j).sub(v.double());
    const y3 = r.mul(v.sub(x3)).sub(s1.mul(j).double());
    const z_sum = p.z.add(q.z).square().sub(z1z1).sub(z2z2);
    return .{ .x = x3, .y = y3, .z = z_sum.mul(h) };
}

fn negate_affine(q: Affine) Affine {
    assert(!q.x.is_zero() or !q.y.is_zero());
    return .{ .x = q.x, .y = q.y.neg() };
}

fn negate(p: Point) Point {
    assert(p.z.is_zero() == p.is_identity());
    return .{ .x = p.x, .y = p.y.neg(), .z = p.z };
}

fn read_int(bytes: *const [32]u8) u256 {
    return std.mem.readInt(u256, bytes, .big);
}

/// ECDSA verification over P-256 with EIP-7951 semantics (see the file header).
pub fn verify(
    hash: [32]u8,
    r: [32]u8,
    s: [32]u8,
    qx: [32]u8,
    qy: [32]u8,
) bool {
    const r_int = read_int(&r);
    const s_int = read_int(&s);
    if (r_int == 0 or r_int >= n_int or s_int == 0 or s_int >= n_int) return false;
    const hash_int = read_int(&hash);
    if (comptime p256_x86.supported) {
        if (x86_64_u256.has_bmi2_adx()) {
            return Ops(true).verify_inner(hash_int, r_int, s_int, &qx, &qy);
        }
    }
    return Ops(false).verify_inner(hash_int, r_int, s_int, &qx, &qy);
}

/// P256VERIFY (0x100): 160-byte input, 32-byte big-endian 1 on success, else null
/// (empty output). Gas is charged by the EVM (6900 since Osaka, 3450 under RIP-7212).
pub fn precompile_p256verify(input: []const u8) ?[32]u8 {
    if (input.len != input_length) return null;
    const valid = verify(
        input[0..32].*,
        input[32..64].*,
        input[64..96].*,
        input[96..128].*,
        input[128..160].*,
    );
    if (!valid) return null;
    var output: [32]u8 = @splat(0);
    output[31] = 1;
    return output;
}

// ---------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------

const testing = std.testing;
const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;

fn to_affine(p: Point) Affine {
    assert(!p.is_identity());
    const z_inverse = p.z.inverse();
    const z_inverse_squared = z_inverse.square();
    return .{ .x = p.x.mul(z_inverse_squared), .y = p.y.mul(z_inverse_squared).mul(z_inverse) };
}

fn affine_eql(a: Affine, b: Affine) bool {
    return a.x.eql(b.x) and a.y.eql(b.y);
}

test "p256: generator is on the curve and has order n" {
    const g: Affine = .{ .x = Fp.from_int_comptime(gx_int), .y = Fp.from_int_comptime(gy_int) };
    try testing.expect(is_on_curve(g.x, g.y));
    const minus_g = Ops(false).double_scalar_mul(n_int - 1, 0, g, g.x.square());
    try testing.expect(affine_eql(to_affine(minus_g), negate_affine(g)));
    try testing.expect(Ops(false).add_mixed(minus_g, g).is_identity());
    try testing.expect(!is_on_curve(g.x, g.y.add(Fp.one)));
}

test "p256: static generator table holds odd multiples of G" {
    const g = Point.from_affine(g_table[0]);
    const g_double = double(g);
    const gx_sq = g_table[0].x.square();
    var running = g;
    for (g_table, 0..) |entry, index| {
        try testing.expect(is_on_curve(entry.x, entry.y));
        try testing.expect(affine_eql(to_affine(running), entry));
        if (index < 16 or index == g_table_len - 1) {
            const odd: u256 = 2 * index + 1;
            const by_scalar = Ops(false).double_scalar_mul(0, odd, g_table[0], gx_sq);
            try testing.expect(affine_eql(to_affine(by_scalar), entry));
        }
        running = add(running, g_double);
    }
}

test "p256: add, double and add_mixed agree and handle exceptional cases" {
    const g = Point.from_affine(g_table[0]);
    const two_g = double(g);
    const three_g = add(two_g, g);
    try testing.expect(affine_eql(to_affine(three_g), g_table[1]));
    try testing.expect(affine_eql(to_affine(Ops(false).add_mixed(two_g, g_table[0])), g_table[1]));
    try testing.expect(affine_eql(to_affine(add(g, g)), to_affine(two_g)));
    const gg_mixed = Ops(false).add_mixed(g, g_table[0]);
    try testing.expect(affine_eql(to_affine(gg_mixed), to_affine(two_g)));
    try testing.expect(add(g, negate(g)).is_identity());
    try testing.expect(Ops(false).add_mixed(g, negate_affine(g_table[0])).is_identity());
    try testing.expect(affine_eql(to_affine(add(Point.identity, g)), g_table[0]));
    try testing.expect(affine_eql(to_affine(add(g, Point.identity)), g_table[0]));
    try testing.expect(double(Point.identity).is_identity());
}

test "p256: wnaf reconstructs the scalar and respects the digit rules" {
    var prng = Prng.init(0x7212);
    var digits: [digits_max]i16 = undefined;
    const limit: i16 = 1 << (g_window - 1);
    for (0..300) |round| {
        var scalar: u256 = prng.int(u256) % n_int;
        if (round == 0) scalar = 0;
        if (round == 1) scalar = n_int - 1;
        if (round == 2) scalar = 1;
        const count = wnaf(g_window, scalar, &digits);
        var accumulator: i512 = 0;
        var index: u32 = count;
        var last_nonzero: i32 = -100;
        while (index > 0) {
            index -= 1;
            accumulator = accumulator * 2 + digits[index];
        }
        for (digits[0..count], 0..) |digit, position| {
            if (digit == 0) continue;
            try testing.expect(@mod(digit, 2) == 1);
            try testing.expect(digit > -limit and digit < limit);
            try testing.expect(@as(i32, @intCast(position)) - last_nonzero >= g_window);
            last_nonzero = @intCast(position);
        }
        try testing.expectEqual(@as(i512, scalar), accumulator);
    }
}

fn hex_to_bytes(comptime length: usize, text: []const u8) [length]u8 {
    var out: [length]u8 = undefined;
    const decoded = std.fmt.hexToBytes(&out, text) catch unreachable;
    assert(decoded.len == length);
    return out;
}

test "p256: public vectors (RIP-7212 / EIP-7951 / Wycheproof)" {
    const vectors = @embedFile("testdata/p256_verify_vectors.txt");
    var lines = std.mem.splitScalar(u8, vectors, '\n');
    var count: u32 = 0;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var fields = std.mem.splitScalar(u8, line, ' ');
        const input = hex_to_bytes(input_length, fields.next().?);
        const expected_valid = std.mem.eql(u8, fields.next().?, "1");
        const output = precompile_p256verify(&input);
        try testing.expectEqual(expected_valid, output != null);
        if (output) |bytes| {
            try testing.expectEqual(@as(u256, 1), std.mem.readInt(u256, &bytes, .big));
        }
        count += 1;
    }
    try testing.expectEqual(@as(u32, 54), count);
}

test "p256: precompile rejects wrong lengths and malformed fields" {
    const input = first_vector_input();
    try testing.expect(precompile_p256verify(&input) != null);
    try testing.expect(precompile_p256verify(input[0..159]) == null);
    try testing.expect(precompile_p256verify(&(input ++ [1]u8{0})) == null);
    try testing.expect(precompile_p256verify(&.{}) == null);

    for (1..5) |field| {
        var zeroed = input;
        @memset(zeroed[field * 32 ..][0..32], 0);
        try testing.expect(precompile_p256verify(&zeroed) == null);
        var ones = input;
        @memset(ones[field * 32 ..][0..32], 0xff);
        try testing.expect(precompile_p256verify(&ones) == null);
    }
    var shifted = input;
    const qx = std.mem.readInt(u256, input[96..128], .big);
    if (@addWithOverflow(qx, p_int)[1] == 0) {
        std.mem.writeInt(u256, shifted[96..128], qx + p_int, .big);
        try testing.expect(precompile_p256verify(&shifted) == null);
    }
    var r_is_n = input;
    std.mem.writeInt(u256, r_is_n[32..64], n_int, .big);
    try testing.expect(precompile_p256verify(&r_is_n) == null);
    var s_is_n = input;
    std.mem.writeInt(u256, s_is_n[64..96], n_int, .big);
    try testing.expect(precompile_p256verify(&s_is_n) == null);
}

fn first_vector_input() [input_length]u8 {
    const vectors = @embedFile("testdata/p256_verify_vectors.txt");
    const end = std.mem.indexOfScalar(u8, vectors, ' ').?;
    return hex_to_bytes(input_length, vectors[0..end]);
}

fn oracle_verify(hash: [32]u8, r: [32]u8, s: [32]u8, qx: [32]u8, qy: [32]u8) bool {
    var sec1: [65]u8 = undefined;
    sec1[0] = 4;
    sec1[1..33].* = qx;
    sec1[33..65].* = qy;
    const public_key = Ecdsa.PublicKey.fromSec1(&sec1) catch return false;
    const signature = Ecdsa.Signature{ .r = r, .s = s };
    signature.verifyPrehashed(hash, public_key) catch return false;
    return true;
}

fn corrupt(prng: *Prng, bytes: *[32]u8) void {
    switch (prng.below(3)) {
        0 => bytes[prng.below(32)] ^= @as(u8, 1) << @intCast(prng.below(8)),
        1 => bytes.* = @bitCast(@as(u256, @bitCast(bytes.*)) +% 1),
        else => prng.fill(bytes),
    }
}

test "p256: seeded differential fuzz vs std ecdsa" {
    var prng = Prng.init(0x5ec9256);
    for (0..24) |round| {
        var seed: [Ecdsa.KeyPair.seed_length]u8 = undefined;
        prng.fill(&seed);
        const key_pair = try Ecdsa.KeyPair.generateDeterministic(seed);
        var hash: [32]u8 = undefined;
        prng.fill(&hash);
        if (round == 0) hash = @splat(0);
        if (round == 1) hash = @splat(0xff);
        const signature = try key_pair.signPrehashed(hash, null);
        const sec1 = key_pair.public_key.toUncompressedSec1();
        const qx = sec1[1..33].*;
        const qy = sec1[33..65].*;
        try testing.expect(verify(hash, signature.r, signature.s, qx, qy));
        for (0..6) |_| {
            var fields = [5][32]u8{ hash, signature.r, signature.s, qx, qy };
            corrupt(&prng, &fields[prng.below(5)]);
            const ours = verify(fields[0], fields[1], fields[2], fields[3], fields[4]);
            const theirs = oracle_verify(fields[0], fields[1], fields[2], fields[3], fields[4]);
            try testing.expectEqual(theirs, ours);
        }
    }
}

fn fuzz_one(_: void, smith: *testing.Smith) anyerror!void {
    var buffer: [input_length + 8]u8 = undefined;
    const length = smith.slice(&buffer);
    const input = buffer[0..length];
    const output = precompile_p256verify(input);
    if (length != input_length) {
        try testing.expect(output == null);
        return;
    }
    const expected = oracle_verify(
        input[0..32].*,
        input[32..64].*,
        input[64..96].*,
        input[96..128].*,
        input[128..160].*,
    );
    try testing.expectEqual(expected, output != null);
}

test "p256: Wycheproof edge scalars s = 2^128 and s = n - 2^128" {
    var prng = Prng.init(0x483_484);
    var seed: [Ecdsa.KeyPair.seed_length]u8 = undefined;
    prng.fill(&seed);
    const kp = try Ecdsa.KeyPair.generateDeterministic(seed);
    const sec1 = kp.public_key.toUncompressedSec1();
    const qx = sec1[1..33].*;
    const qy = sec1[33..65].*;
    const d_int = std.mem.readInt(u256, &kp.secret_key.bytes, .big);
    // k = 2 => r = x(2G) mod n.
    const r_int: u256 =
        0x7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978 % n_int;
    for ([_]u256{ @as(u256, 1) << 128, n_int - (@as(u256, 1) << 128) }) |s_edge| {
        const ks = (@as(u512, 2) * s_edge) % n_int;
        const rd = (@as(u512, r_int) * d_int) % n_int;
        const h_edge: u256 = @intCast((ks + n_int - rd) % n_int);
        var hb: [32]u8 = undefined;
        var rb: [32]u8 = undefined;
        var sb: [32]u8 = undefined;
        std.mem.writeInt(u256, &hb, h_edge, .big);
        std.mem.writeInt(u256, &rb, r_int, .big);
        std.mem.writeInt(u256, &sb, s_edge, .big);
        try testing.expect(verify(hb, rb, sb, qx, qy));
        var bad_hb = hb;
        bad_hb[31] ^= 1;
        try testing.expect(!verify(bad_hb, rb, sb, qx, qy));
    }
}

test "p256: coverage-guided fuzz over precompile input" {
    try testing.fuzz({}, fuzz_one, .{});
}
