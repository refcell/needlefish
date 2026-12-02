//! Native zero-dependency FIPS 203 ML-KEM (ML-KEM-512, ML-KEM-768, ML-KEM-1024).
//!
//! Implemented from scratch in TigerStyle Zig with `@Vector(8, i16)` / `@Vector(8, i32)` SIMD
//! NTT, inverse NTT, and precomputed-zeta basemul accumulation, paired with multi-lane SIMD
//! `Shake128Batch` / `Shake256Batch` from `./shake.zig`.
//!
//! ML-KEM-1024 is the CNSA 2.0 parameter set (NIST Category 5).
//! `std.crypto.kem.ml_kem` is used strictly in tests as a NIST FIPS 203 differential oracle.

const std = @import("std");
const assert = std.debug.assert;
const ct = @import("../ct.zig");
const shake = @import("shake.zig");

pub const Error = error{
    /// Encapsulation key failed FIPS 203 §7.2 modulus check (coefficient >= q = 3329).
    InvalidPublicKey,
    /// Decapsulation key failed FIPS 203 §7.3 embedded public-key or H(ek) hash validation.
    InvalidSecretKey,
};

const q: i16 = 3329;
const q_u16: u16 = 3329;
const q_i32: i32 = 3329;
const q_u32: u32 = 3329;
const poly_degree: usize = 256;
const poly_encoded_bytes: usize = 384;
const eta2: u8 = 2;

/// q^-1 mod 2^16 in signed 16-bit representation: 3329 * (-3327) == 1 (mod 65536).
const q_inv: i16 = -3327;
/// R^2 mod q = (2^16)^2 mod 3329.
const r2_mod_q: i16 = 1353;
/// 128^-1 * R^2 mod q, applied at the end of inverse NTT to cancel 128 and Montgomery R^-1.
const f_inv_ntt: i16 = 1441;
/// Barrett multiplier floor((2^26 + q / 2) / q).
const barrett_v: i32 = 20159;
/// Constant-time division multiplier for Compress_d: floor(2^36 / q) + 1.
const compress_magic: u64 = 20642679;
/// Upper bound on 168-byte SHAKE128 blocks squeezed for a single SampleNTT polynomial.
const sample_ntt_blocks_max: u32 = 256;

const Vec8i16 = @Vector(8, i16);
const Vec8i32 = @Vector(8, i32);

const Batch128 = shake.Shake128Batch(shake.default_lanes);
const Batch256 = shake.Shake256Batch(shake.default_lanes);

/// Precomputed centered Montgomery powers of zeta = 17: zetas[i] = 17^brv_7(i) * R mod q.
const zetas: [128]i16 = compute_zetas();
/// Signed basemul roots: even pairs use +zetas[64 + m], odd pairs use -zetas[64 + m].
const basemul_zetas: [128]i16 = compute_basemul_zetas();
/// Fused final-layer inverse NTT factor: zetas[1] * f_inv_ntt * R^-1 mod q (centered).
const zf_inv_ntt: i16 = center_mod_q(@rem(@as(i32, zetas[1]) * @as(i32, f_inv_ntt) * 169, q_i32));

comptime {
    assert(@as(i16, @truncate(@as(i32, q) *% @as(i32, q_inv))) == 1);
    assert(@rem(@as(i32, 1 << 16), q_i32) == 2285);
    assert(@rem(2285 * 2285, q_i32) == r2_mod_q);
    assert(@rem(@as(i32, 128) * @as(i32, f_inv_ntt), q_i32) == r2_mod_q);
    assert(@rem(@as(i32, 169) * @as(i32, 1 << 16), q_i32) == 1);
    assert(((compress_magic * @as(u64, q_u32)) >> 36) == 1);
    assert(poly_degree == 256 and poly_encoded_bytes == 384);
}

fn center_mod_q(x: i32) i16 {
    var r = @mod(x, q_i32);
    if (r > @divTrunc(q_i32, 2)) r -= q_i32;
    assert(r >= -1664 and r <= 1664);
    assert(@mod(x - r, q_i32) == 0);
    return @intCast(r);
}

fn mod_pow(base: i32, exp: u32) i32 {
    var result: i32 = 1;
    var factor: i32 = @mod(base, q_i32);
    var e: u32 = exp;
    while (e > 0) : (e >>= 1) {
        if ((e & 1) != 0) result = @mod(result * factor, q_i32);
        factor = @mod(factor * factor, q_i32);
    }
    assert(result >= 0 and result < q_i32);
    assert(e == 0);
    return result;
}

fn compute_zetas() [128]i16 {
    @setEvalBranchQuota(20_000);
    var table: [128]i16 = undefined;
    for (0..128) |i| {
        const exp: u32 = @bitReverse(@as(u7, @intCast(i)));
        const pow = mod_pow(17, exp);
        table[i] = center_mod_q(pow * 2285);
    }
    assert(table[0] == -1044 and table[1] == -758);
    assert(table[127] >= -1664 and table[127] <= 1664);
    return table;
}

fn compute_basemul_zetas() [128]i16 {
    var table: [128]i16 = undefined;
    for (0..64) |i| {
        table[2 * i] = zetas[64 + i];
        table[2 * i + 1] = -zetas[64 + i];
    }
    assert(table[0] == zetas[64] and table[1] == -zetas[64]);
    assert(table[126] == zetas[127] and table[127] == -zetas[127]);
    return table;
}

/// Montgomery reduction: given |a| < 2^15 * q, returns y in (-q, q) with y == a * R^-1 (mod q).
inline fn mont_reduce(a: i32) i16 {
    const t: i16 = @as(i16, @truncate(a)) *% q_inv;
    const reduced: i32 = a - @as(i32, t) * q_i32;
    return @truncate(reduced >> 16);
}

inline fn mont_reduce_vec8(a: Vec8i32) Vec8i16 {
    const t: Vec8i16 = @as(Vec8i16, @truncate(a)) *% @as(Vec8i16, @splat(q_inv));
    const reduced: Vec8i32 = a - @as(Vec8i32, t) * @as(Vec8i32, @splat(q_i32));
    return @truncate(reduced >> @splat(16));
}

inline fn fqmul_vec8(a: Vec8i16, b: Vec8i16) Vec8i16 {
    return mont_reduce_vec8(@as(Vec8i32, a) * @as(Vec8i32, b));
}

/// Centered Barrett reduction: maps every i16 into [-1664, 1664] congruent mod q.
inline fn barrett_reduce(a: i16) i16 {
    const prod: i32 = @as(i32, a) * barrett_v + (1 << 25);
    const t: i16 = @truncate(prod >> 26);
    return a -% t *% q;
}

inline fn barrett_reduce_vec8(a: Vec8i16) Vec8i16 {
    const prod = @as(Vec8i32, a) * @as(Vec8i32, @splat(barrett_v)) +
        @as(Vec8i32, @splat(1 << 25));
    const t: Vec8i16 = @truncate(prod >> @splat(26));
    return a -% t *% @as(Vec8i16, @splat(q));
}

/// Canonical reduction: maps every i16 into [0, q - 1].
inline fn normalize_vec8(a: Vec8i16) Vec8i16 {
    const r = barrett_reduce_vec8(a);
    return r + ((r >> @splat(15)) & @as(Vec8i16, @splat(q)));
}

/// Constant-time Compress_d(x) for x in [0, q - 1] and d in {4, 5, 10, 11}.
inline fn compress_coeff(comptime d: u8, x: i16) u16 {
    comptime assert(d == 4 or d == 5 or d == 10 or d == 11);
    assert(x >= 0 and x < q);
    const t: u64 = (@as(u64, @intCast(x)) << d) + 1664;
    const scaled: u64 = (t * compress_magic) >> 36;
    return @intCast(scaled & ((@as(u64, 1) << d) - 1));
}

/// Constant-time Compress_1(x) for x in [0, q - 1]: 1 iff 833 <= x <= 2496.
inline fn compress_bit(x: i16) u8 {
    assert(x >= 0 and x < q);
    const shifted: u32 = @as(u16, @intCast(x)) -% 833;
    return @intCast((shifted -% 1664) >> 31);
}

inline fn decompress_coeff(comptime d: u8, y: u32) i16 {
    comptime assert(d == 4 or d == 5 or d == 10 or d == 11);
    assert(y < (@as(u32, 1) << d));
    return @intCast((y * q_u32 + (@as(u32, 1) << (d - 1))) >> d);
}

const Poly = struct {
    coeffs: [poly_degree]i16 align(16),

    const zero: Poly = .{ .coeffs = @splat(0) };

    inline fn load8(self: *const Poly, index: usize) Vec8i16 {
        assert(index + 8 <= poly_degree and index % 8 == 0);
        return self.coeffs[index..][0..8].*;
    }

    inline fn store8(self: *Poly, index: usize, value: Vec8i16) void {
        assert(index + 8 <= poly_degree and index % 8 == 0);
        self.coeffs[index..][0..8].* = value;
    }

    fn add_in_place(self: *Poly, other: *const Poly) void {
        assert(@intFromPtr(self) % 16 == 0);
        assert(@intFromPtr(other) % 16 == 0);
        var i: usize = 0;
        while (i < poly_degree) : (i += 8) {
            self.store8(i, self.load8(i) +% other.load8(i));
        }
    }

    fn sub_in_place(self: *Poly, other: *const Poly) void {
        assert(@intFromPtr(self) % 16 == 0);
        assert(@intFromPtr(other) % 16 == 0);
        var i: usize = 0;
        while (i < poly_degree) : (i += 8) {
            self.store8(i, self.load8(i) -% other.load8(i));
        }
    }

    fn barrett_reduce_in_place(self: *Poly) void {
        assert(@intFromPtr(self) % 16 == 0);
        var i: usize = 0;
        while (i < poly_degree) : (i += 8) {
            self.store8(i, barrett_reduce_vec8(self.load8(i)));
        }
        assert(self.coeffs[0] >= -1664 and self.coeffs[0] <= 1664);
    }

    fn normalize_in_place(self: *Poly) void {
        assert(@intFromPtr(self) % 16 == 0);
        var i: usize = 0;
        while (i < poly_degree) : (i += 8) {
            self.store8(i, normalize_vec8(self.load8(i)));
        }
        assert(self.coeffs[0] >= 0 and self.coeffs[0] < q);
    }

    fn to_mont_in_place(self: *Poly) void {
        assert(@intFromPtr(self) % 16 == 0);
        const r2_vec: Vec8i16 = @splat(r2_mod_q);
        var i: usize = 0;
        while (i < poly_degree) : (i += 8) {
            self.store8(i, fqmul_vec8(self.load8(i), r2_vec));
        }
        assert(self.coeffs[0] > -q and self.coeffs[0] < q);
    }

    fn ntt_layer_wide(self: *Poly, comptime len: usize, k_start: usize) void {
        comptime assert(len >= 8 and len <= 128 and (len & (len - 1)) == 0);
        assert(k_start >= 1 and k_start < 64);
        var k: usize = k_start;
        var start: usize = 0;
        while (start < poly_degree) : (start += 2 * len) {
            const z_vec: Vec8i16 = @splat(zetas[k]);
            k += 1;
            var j: usize = start;
            while (j < start + len) : (j += 8) {
                const u = self.load8(j);
                const v = self.load8(j + len);
                const t = fqmul_vec8(z_vec, v);
                self.store8(j, u +% t);
                self.store8(j + len, u -% t);
            }
        }
        assert(k == k_start + poly_degree / (2 * len));
    }

    fn ntt_layer_4(self: *Poly) void {
        assert(@intFromPtr(self) % 16 == 0);
        const mask_u = [8]i32{ 0, 1, 2, 3, ~@as(i32, 0), ~@as(i32, 1), ~@as(i32, 2), ~@as(i32, 3) };
        const mask_v = [8]i32{ 4, 5, 6, 7, ~@as(i32, 4), ~@as(i32, 5), ~@as(i32, 6), ~@as(i32, 7) };
        var k: usize = 32;
        var start: usize = 0;
        while (start < poly_degree) : (start += 16) {
            const lo = self.load8(start);
            const hi = self.load8(start + 8);
            const u = @shuffle(i16, lo, hi, mask_u);
            const v = @shuffle(i16, lo, hi, mask_v);
            const z0 = zetas[k];
            const z1 = zetas[k + 1];
            k += 2;
            const z_vec: Vec8i16 = .{ z0, z0, z0, z0, z1, z1, z1, z1 };
            const t = fqmul_vec8(z_vec, v);
            const u_new = u +% t;
            const v_new = u -% t;
            self.store8(start, @shuffle(i16, u_new, v_new, mask_u));
            self.store8(start + 8, @shuffle(i16, u_new, v_new, mask_v));
        }
        assert(k == 64);
    }

    fn ntt_layer_2(self: *Poly) void {
        assert(@intFromPtr(self) % 16 == 0);
        const mask_u = [8]i32{ 0, 1, 4, 5, ~@as(i32, 0), ~@as(i32, 1), ~@as(i32, 4), ~@as(i32, 5) };
        const mask_v = [8]i32{ 2, 3, 6, 7, ~@as(i32, 2), ~@as(i32, 3), ~@as(i32, 6), ~@as(i32, 7) };
        const pack_lo = [8]i32{
            0, 1, ~@as(i32, 0), ~@as(i32, 1), 2, 3, ~@as(i32, 2), ~@as(i32, 3),
        };
        const pack_hi = [8]i32{
            4, 5, ~@as(i32, 4), ~@as(i32, 5), 6, 7, ~@as(i32, 6), ~@as(i32, 7),
        };
        var k: usize = 64;
        var start: usize = 0;
        while (start < poly_degree) : (start += 16) {
            const lo = self.load8(start);
            const hi = self.load8(start + 8);
            const u = @shuffle(i16, lo, hi, mask_u);
            const v = @shuffle(i16, lo, hi, mask_v);
            const z0 = zetas[k];
            const z1 = zetas[k + 1];
            const z2 = zetas[k + 2];
            const z3 = zetas[k + 3];
            k += 4;
            const z_vec: Vec8i16 = .{ z0, z0, z1, z1, z2, z2, z3, z3 };
            const t = fqmul_vec8(z_vec, v);
            const u_new = u +% t;
            const v_new = u -% t;
            self.store8(start, @shuffle(i16, u_new, v_new, pack_lo));
            self.store8(start + 8, @shuffle(i16, u_new, v_new, pack_hi));
        }
        assert(k == 128);
    }

    /// Forward NTT with centered Barrett reduction so output coefficients lie in [-1664, 1664].
    fn ntt_in_place(self: *Poly) void {
        assert(@intFromPtr(self) % 16 == 0);
        self.ntt_layer_wide(128, 1);
        self.ntt_layer_wide(64, 2);
        self.ntt_layer_wide(32, 4);
        self.ntt_layer_wide(16, 8);
        self.ntt_layer_wide(8, 16);
        self.ntt_layer_4();
        self.ntt_layer_2();
        self.barrett_reduce_in_place();
        assert(self.coeffs[0] >= -1664 and self.coeffs[0] <= 1664);
    }

    fn inv_ntt_layer_2(self: *Poly) void {
        assert(@intFromPtr(self) % 16 == 0);
        const mask_u = [8]i32{ 0, 1, 4, 5, ~@as(i32, 0), ~@as(i32, 1), ~@as(i32, 4), ~@as(i32, 5) };
        const mask_v = [8]i32{ 2, 3, 6, 7, ~@as(i32, 2), ~@as(i32, 3), ~@as(i32, 6), ~@as(i32, 7) };
        const pack_lo = [8]i32{
            0, 1, ~@as(i32, 0), ~@as(i32, 1), 2, 3, ~@as(i32, 2), ~@as(i32, 3),
        };
        const pack_hi = [8]i32{
            4, 5, ~@as(i32, 4), ~@as(i32, 5), 6, 7, ~@as(i32, 6), ~@as(i32, 7),
        };
        var k: usize = 127;
        var start: usize = 0;
        while (start < poly_degree) : (start += 16) {
            const lo = self.load8(start);
            const hi = self.load8(start + 8);
            const u = @shuffle(i16, lo, hi, mask_u);
            const v = @shuffle(i16, lo, hi, mask_v);
            const z0 = zetas[k];
            const z1 = zetas[k - 1];
            const z2 = zetas[k - 2];
            const z3 = zetas[k - 3];
            const z_vec: Vec8i16 = .{ z0, z0, z1, z1, z2, z2, z3, z3 };
            const u_new = u +% v;
            const v_new = fqmul_vec8(z_vec, v -% u);
            self.store8(start, @shuffle(i16, u_new, v_new, pack_lo));
            self.store8(start + 8, @shuffle(i16, u_new, v_new, pack_hi));
            if (start + 16 < poly_degree) k -= 4;
        }
        assert(k == 67);
    }

    fn inv_ntt_layer_4(self: *Poly) void {
        assert(@intFromPtr(self) % 16 == 0);
        const mask_u = [8]i32{ 0, 1, 2, 3, ~@as(i32, 0), ~@as(i32, 1), ~@as(i32, 2), ~@as(i32, 3) };
        const mask_v = [8]i32{ 4, 5, 6, 7, ~@as(i32, 4), ~@as(i32, 5), ~@as(i32, 6), ~@as(i32, 7) };
        var k: usize = 63;
        var start: usize = 0;
        while (start < poly_degree) : (start += 16) {
            const lo = self.load8(start);
            const hi = self.load8(start + 8);
            const u = @shuffle(i16, lo, hi, mask_u);
            const v = @shuffle(i16, lo, hi, mask_v);
            const z0 = zetas[k];
            const z1 = zetas[k - 1];
            const z_vec: Vec8i16 = .{ z0, z0, z0, z0, z1, z1, z1, z1 };
            const u_new = u +% v;
            const v_new = fqmul_vec8(z_vec, v -% u);
            self.store8(start, @shuffle(i16, u_new, v_new, mask_u));
            self.store8(start + 8, @shuffle(i16, u_new, v_new, mask_v));
            if (start + 16 < poly_degree) k -= 2;
        }
        assert(k == 33);
    }

    fn inv_ntt_layer_wide(self: *Poly, comptime len: usize, k_start: usize) void {
        comptime assert(len >= 8 and len <= 64 and (len & (len - 1)) == 0);
        assert(k_start >= 3 and k_start < 32);
        var k: usize = k_start;
        var start: usize = 0;
        while (start < poly_degree) : (start += 2 * len) {
            const z_vec: Vec8i16 = @splat(zetas[k]);
            var j: usize = start;
            while (j < start + len) : (j += 8) {
                const u = self.load8(j);
                const v = self.load8(j + len);
                self.store8(j, u +% v);
                self.store8(j + len, fqmul_vec8(z_vec, v -% u));
            }
            if (start + 2 * len < poly_degree) k -= 1;
        }
        assert(k == k_start + 1 - poly_degree / (2 * len));
    }

    /// Inverse NTT scaled by R (canceling Montgomery R^-1 from basemul). Output in (-q, q).
    fn inv_ntt_in_place(self: *Poly) void {
        assert(@intFromPtr(self) % 16 == 0);
        self.inv_ntt_layer_2();
        self.inv_ntt_layer_4();
        self.inv_ntt_layer_wide(8, 31);
        // After 3 layers, |coeff| < 5q; one SIMD Barrett pass resets every lane to <= 0.5q.
        self.barrett_reduce_in_place();
        self.inv_ntt_layer_wide(16, 15);
        self.inv_ntt_layer_wide(32, 7);
        self.inv_ntt_layer_wide(64, 3);
        // Final layer (len = 128) fused with 128^-1 * R^2 scaling.
        const f_vec: Vec8i16 = @splat(f_inv_ntt);
        const zf_vec: Vec8i16 = @splat(zf_inv_ntt);
        var j: usize = 0;
        while (j < 128) : (j += 8) {
            const u = self.load8(j);
            const v = self.load8(j + 128);
            self.store8(j, fqmul_vec8(f_vec, u +% v));
            self.store8(j + 128, fqmul_vec8(zf_vec, v -% u));
        }
        assert(self.coeffs[0] > -q and self.coeffs[0] < q);
    }

    fn byte_encode_12(self: *const Poly, out: *[poly_encoded_bytes]u8) void {
        assert(@intFromPtr(self) % 16 == 0);
        for (0..poly_degree / 2) |i| {
            const c0 = self.coeffs[2 * i];
            const c1 = self.coeffs[2 * i + 1];
            assert(c0 >= 0 and c0 < q);
            assert(c1 >= 0 and c1 < q);
            const t0: u16 = @intCast(c0);
            const t1: u16 = @intCast(c1);
            out[3 * i] = @truncate(t0);
            out[3 * i + 1] = @truncate((t0 >> 8) | (t1 << 4));
            out[3 * i + 2] = @truncate(t1 >> 4);
        }
    }

    /// Strict FIPS 203 §7.2 decode: rejects any 12-bit coefficient >= 3329.
    fn byte_decode_12_checked(in: *const [poly_encoded_bytes]u8, out: *Poly) Error!void {
        assert(@intFromPtr(out) % 16 == 0);
        var invalid: u16 = 0;
        for (0..poly_degree / 2) |i| {
            const b0: u16 = in[3 * i];
            const b1: u16 = in[3 * i + 1];
            const b2: u16 = in[3 * i + 2];
            const d0: u16 = b0 | ((b1 & 0x0f) << 8);
            const d1: u16 = (b1 >> 4) | (b2 << 4);
            invalid |= @intFromBool(d0 >= q_u16);
            invalid |= @intFromBool(d1 >= q_u16);
            out.coeffs[2 * i] = @intCast(d0);
            out.coeffs[2 * i + 1] = @intCast(d1);
        }
        if (invalid != 0) return error.InvalidPublicKey;
        assert(out.coeffs[0] >= 0 and out.coeffs[0] < q);
    }

    /// Decodes 12-bit integers into [0, q - 1] (used for dk_pke per FIPS 203 §7.3).
    fn byte_decode_12_reduced(in: *const [poly_encoded_bytes]u8) Poly {
        var out: Poly = undefined;
        for (0..poly_degree / 2) |i| {
            const b0: u16 = in[3 * i];
            const b1: u16 = in[3 * i + 1];
            const b2: u16 = in[3 * i + 2];
            const d0: i16 = @intCast(b0 | ((b1 & 0x0f) << 8));
            const d1: i16 = @intCast((b1 >> 4) | (b2 << 4));
            const r0 = d0 - q;
            const r1 = d1 - q;
            out.coeffs[2 * i] = r0 + ((r0 >> 15) & q);
            out.coeffs[2 * i + 1] = r1 + ((r1 >> 15) & q);
        }
        assert(out.coeffs[0] >= 0 and out.coeffs[0] < q);
        assert(out.coeffs[poly_degree - 1] >= 0 and out.coeffs[poly_degree - 1] < q);
        return out;
    }

    fn compress_1(self: *const Poly) [32]u8 {
        assert(@intFromPtr(self) % 16 == 0);
        var out: [32]u8 = undefined;
        for (0..32) |i| {
            var byte: u8 = 0;
            inline for (0..8) |bit| {
                const c = self.coeffs[8 * i + bit];
                assert(c >= 0 and c < q);
                byte |= compress_bit(c) << @intCast(bit);
            }
            out[i] = byte;
        }
        return out;
    }

    fn decompress_1(in: *const [32]u8) Poly {
        var out: Poly = undefined;
        for (0..32) |i| {
            const byte = in[i];
            inline for (0..8) |bit| {
                const flag: i16 = @intCast((byte >> @intCast(bit)) & 1);
                out.coeffs[8 * i + bit] = -flag & 1665;
            }
        }
        assert(out.coeffs[0] == 0 or out.coeffs[0] == 1665);
        assert(out.coeffs[poly_degree - 1] == 0 or out.coeffs[poly_degree - 1] == 1665);
        return out;
    }

    fn compress_4(self: *const Poly, out: *[128]u8) void {
        assert(@intFromPtr(self) % 16 == 0);
        for (0..128) |i| {
            const c0 = self.coeffs[2 * i];
            const c1 = self.coeffs[2 * i + 1];
            assert(c0 >= 0 and c0 < q);
            assert(c1 >= 0 and c1 < q);
            const t0: u8 = @intCast(compress_coeff(4, c0));
            const t1: u8 = @intCast(compress_coeff(4, c1));
            out[i] = t0 | (t1 << 4);
        }
    }

    fn decompress_4(in: *const [128]u8) Poly {
        var out: Poly = undefined;
        for (0..128) |i| {
            const byte: u32 = in[i];
            out.coeffs[2 * i] = decompress_coeff(4, byte & 0x0f);
            out.coeffs[2 * i + 1] = decompress_coeff(4, byte >> 4);
        }
        assert(out.coeffs[0] >= 0 and out.coeffs[0] < q);
        assert(out.coeffs[poly_degree - 1] >= 0 and out.coeffs[poly_degree - 1] < q);
        return out;
    }

    fn compress_5(self: *const Poly, out: *[160]u8) void {
        assert(@intFromPtr(self) % 16 == 0);
        for (0..32) |i| {
            var t: [8]u8 = undefined;
            inline for (0..8) |j| {
                const c = self.coeffs[8 * i + j];
                assert(c >= 0 and c < q);
                t[j] = @intCast(compress_coeff(5, c));
            }
            out[5 * i + 0] = t[0] | (t[1] << 5);
            out[5 * i + 1] = (t[1] >> 3) | (t[2] << 2) | (t[3] << 7);
            out[5 * i + 2] = (t[3] >> 1) | (t[4] << 4);
            out[5 * i + 3] = (t[4] >> 4) | (t[5] << 1) | (t[6] << 6);
            out[5 * i + 4] = (t[6] >> 2) | (t[7] << 3);
        }
    }

    fn decompress_5(in: *const [160]u8) Poly {
        var out: Poly = undefined;
        for (0..32) |i| {
            const b0: u32 = in[5 * i + 0];
            const b1: u32 = in[5 * i + 1];
            const b2: u32 = in[5 * i + 2];
            const b3: u32 = in[5 * i + 3];
            const b4: u32 = in[5 * i + 4];
            const y = [8]u32{
                b0 & 0x1f,
                ((b0 >> 5) | (b1 << 3)) & 0x1f,
                (b1 >> 2) & 0x1f,
                ((b1 >> 7) | (b2 << 1)) & 0x1f,
                ((b2 >> 4) | (b3 << 4)) & 0x1f,
                (b3 >> 1) & 0x1f,
                ((b3 >> 6) | (b4 << 2)) & 0x1f,
                b4 >> 3,
            };
            inline for (0..8) |j| out.coeffs[8 * i + j] = decompress_coeff(5, y[j]);
        }
        assert(out.coeffs[0] >= 0 and out.coeffs[0] < q);
        assert(out.coeffs[poly_degree - 1] >= 0 and out.coeffs[poly_degree - 1] < q);
        return out;
    }

    fn compress_10(self: *const Poly, out: *[320]u8) void {
        assert(@intFromPtr(self) % 16 == 0);
        for (0..64) |i| {
            var t: [4]u16 = undefined;
            inline for (0..4) |j| {
                const c = self.coeffs[4 * i + j];
                assert(c >= 0 and c < q);
                t[j] = compress_coeff(10, c);
            }
            out[5 * i + 0] = @truncate(t[0]);
            out[5 * i + 1] = @truncate((t[0] >> 8) | (t[1] << 2));
            out[5 * i + 2] = @truncate((t[1] >> 6) | (t[2] << 4));
            out[5 * i + 3] = @truncate((t[2] >> 4) | (t[3] << 6));
            out[5 * i + 4] = @truncate(t[3] >> 2);
        }
    }

    fn decompress_10(in: *const [320]u8) Poly {
        var out: Poly = undefined;
        for (0..64) |i| {
            const b0: u32 = in[5 * i + 0];
            const b1: u32 = in[5 * i + 1];
            const b2: u32 = in[5 * i + 2];
            const b3: u32 = in[5 * i + 3];
            const b4: u32 = in[5 * i + 4];
            out.coeffs[4 * i + 0] = decompress_coeff(10, (b0 | (b1 << 8)) & 0x3ff);
            out.coeffs[4 * i + 1] = decompress_coeff(10, ((b1 >> 2) | (b2 << 6)) & 0x3ff);
            out.coeffs[4 * i + 2] = decompress_coeff(10, ((b2 >> 4) | (b3 << 4)) & 0x3ff);
            out.coeffs[4 * i + 3] = decompress_coeff(10, ((b3 >> 6) | (b4 << 2)) & 0x3ff);
        }
        assert(out.coeffs[0] >= 0 and out.coeffs[0] < q);
        assert(out.coeffs[poly_degree - 1] >= 0 and out.coeffs[poly_degree - 1] < q);
        return out;
    }

    fn compress_11(self: *const Poly, out: *[352]u8) void {
        assert(@intFromPtr(self) % 16 == 0);
        for (0..32) |i| {
            var t: [8]u16 = undefined;
            inline for (0..8) |j| {
                const c = self.coeffs[8 * i + j];
                assert(c >= 0 and c < q);
                t[j] = compress_coeff(11, c);
            }
            out[11 * i + 0] = @truncate(t[0]);
            out[11 * i + 1] = @truncate((t[0] >> 8) | (t[1] << 3));
            out[11 * i + 2] = @truncate((t[1] >> 5) | (t[2] << 6));
            out[11 * i + 3] = @truncate(t[2] >> 2);
            out[11 * i + 4] = @truncate((t[2] >> 10) | (t[3] << 1));
            out[11 * i + 5] = @truncate((t[3] >> 7) | (t[4] << 4));
            out[11 * i + 6] = @truncate((t[4] >> 4) | (t[5] << 7));
            out[11 * i + 7] = @truncate(t[5] >> 1);
            out[11 * i + 8] = @truncate((t[5] >> 9) | (t[6] << 2));
            out[11 * i + 9] = @truncate((t[6] >> 6) | (t[7] << 5));
            out[11 * i + 10] = @truncate(t[7] >> 3);
        }
    }

    fn decompress_11(in: *const [352]u8) Poly {
        var out: Poly = undefined;
        for (0..32) |i| {
            const b = in[11 * i ..][0..11];
            const y = [8]u32{
                (@as(u32, b[0]) | (@as(u32, b[1]) << 8)) & 0x7ff,
                ((@as(u32, b[1]) >> 3) | (@as(u32, b[2]) << 5)) & 0x7ff,
                ((@as(u32, b[2]) >> 6) | (@as(u32, b[3]) << 2) | (@as(u32, b[4]) << 10)) & 0x7ff,
                ((@as(u32, b[4]) >> 1) | (@as(u32, b[5]) << 7)) & 0x7ff,
                ((@as(u32, b[5]) >> 4) | (@as(u32, b[6]) << 4)) & 0x7ff,
                ((@as(u32, b[6]) >> 7) | (@as(u32, b[7]) << 1) | (@as(u32, b[8]) << 9)) & 0x7ff,
                ((@as(u32, b[8]) >> 2) | (@as(u32, b[9]) << 6)) & 0x7ff,
                ((@as(u32, b[9]) >> 5) | (@as(u32, b[10]) << 3)) & 0x7ff,
            };
            inline for (0..8) |j| out.coeffs[8 * i + j] = decompress_coeff(11, y[j]);
        }
        assert(out.coeffs[0] >= 0 and out.coeffs[0] < q);
        assert(out.coeffs[poly_degree - 1] >= 0 and out.coeffs[poly_degree - 1] < q);
        return out;
    }

    fn compress(self: *const Poly, comptime d: u8, out: *[poly_degree * d / 8]u8) void {
        switch (d) {
            4 => self.compress_4(out),
            5 => self.compress_5(out),
            10 => self.compress_10(out),
            11 => self.compress_11(out),
            else => @compileError("unsupported ML-KEM compression width"),
        }
    }

    fn decompress(comptime d: u8, in: *const [poly_degree * d / 8]u8) Poly {
        return switch (d) {
            4 => decompress_4(in),
            5 => decompress_5(in),
            10 => decompress_10(in),
            11 => decompress_11(in),
            else => @compileError("unsupported ML-KEM decompression width"),
        };
    }

    fn sample_cbd(comptime eta: u8, bytes: *const [64 * eta]u8) Poly {
        comptime assert(eta == 2 or eta == 3);
        var out: Poly = undefined;
        if (eta == 2) {
            for (0..32) |i| {
                const t = std.mem.readInt(u32, bytes[4 * i ..][0..4], .little);
                var d = t & 0x5555_5555;
                d += (t >> 1) & 0x5555_5555;
                inline for (0..8) |j| {
                    const a: i16 = @intCast((d >> @intCast(4 * j)) & 0x3);
                    const b: i16 = @intCast((d >> @intCast(4 * j + 2)) & 0x3);
                    out.coeffs[8 * i + j] = a - b;
                }
            }
        } else {
            for (0..64) |i| {
                const t: u32 = @as(u32, bytes[3 * i]) |
                    (@as(u32, bytes[3 * i + 1]) << 8) |
                    (@as(u32, bytes[3 * i + 2]) << 16);
                var d = t & 0x0024_9249;
                d += (t >> 1) & 0x0024_9249;
                d += (t >> 2) & 0x0024_9249;
                inline for (0..4) |j| {
                    const a: i16 = @intCast((d >> @intCast(6 * j)) & 0x7);
                    const b: i16 = @intCast((d >> @intCast(6 * j + 3)) & 0x7);
                    out.coeffs[4 * i + j] = a - b;
                }
            }
        }
        assert(out.coeffs[0] >= -@as(i16, eta) and out.coeffs[0] <= @as(i16, eta));
        assert(out.coeffs[poly_degree - 1] >= -@as(i16, eta) and
            out.coeffs[poly_degree - 1] <= @as(i16, eta));
        return out;
    }
};

/// Pre-deinterleaved NTT polynomial with precomputed `odd * basemul_zeta` for fast dot products.
const CachedPoly = struct {
    even: [16]Vec8i16,
    odd: [16]Vec8i16,
    odd_zeta: [16]Vec8i16,

    fn from_ntt_poly(poly: *const Poly) CachedPoly {
        assert(@intFromPtr(poly) % 16 == 0);
        const mask_even = [8]i32{
            0, 2, 4, 6, ~@as(i32, 0), ~@as(i32, 2), ~@as(i32, 4), ~@as(i32, 6),
        };
        const mask_odd = [8]i32{
            1, 3, 5, 7, ~@as(i32, 1), ~@as(i32, 3), ~@as(i32, 5), ~@as(i32, 7),
        };
        var cached: CachedPoly = undefined;
        for (0..16) |block| {
            const lo = poly.load8(block * 16);
            const hi = poly.load8(block * 16 + 8);
            const ev = @shuffle(i16, lo, hi, mask_even);
            const od = @shuffle(i16, lo, hi, mask_odd);
            const z_vec: Vec8i16 = basemul_zetas[block * 8 ..][0..8].*;
            cached.even[block] = ev;
            cached.odd[block] = od;
            cached.odd_zeta[block] = fqmul_vec8(od, z_vec);
        }
        assert(cached.odd_zeta[0][0] > -q and cached.odd_zeta[0][0] < q);
        return cached;
    }
};

fn sample_ntt_from_block(
    poly: *Poly,
    count: *u16,
    block: *const [shake.Shake128.rate_bytes]u8,
) void {
    assert(count.* <= poly_degree);
    var c: u16 = count.*;
    if (c <= poly_degree - 112) {
        var pos: usize = 0;
        while (pos < block.len) : (pos += 3) {
            const b0: u16 = block[pos];
            const b1: u16 = block[pos + 1];
            const b2: u16 = block[pos + 2];
            const d1: u16 = b0 | ((b1 & 0x0f) << 8);
            const d2: u16 = (b1 >> 4) | (b2 << 4);
            if (d1 < q_u16) {
                poly.coeffs[c] = @intCast(d1);
                c += 1;
            }
            if (d2 < q_u16) {
                poly.coeffs[c] = @intCast(d2);
                c += 1;
            }
        }
    } else {
        var pos: usize = 0;
        while (pos + 3 <= block.len and c < poly_degree) : (pos += 3) {
            const b0: u16 = block[pos];
            const b1: u16 = block[pos + 1];
            const b2: u16 = block[pos + 2];
            const d1: u16 = b0 | ((b1 & 0x0f) << 8);
            const d2: u16 = (b1 >> 4) | (b2 << 4);
            if (d1 < q_u16) {
                poly.coeffs[c] = @intCast(d1);
                c += 1;
            }
            if (d2 < q_u16 and c < poly_degree) {
                poly.coeffs[c] = @intCast(d2);
                c += 1;
            }
        }
    }
    count.* = c;
    assert(count.* <= poly_degree);
}

fn sample_ntt_single(rho: *const [32]u8, x: u8, y: u8) Poly {
    var seed: [34]u8 = undefined;
    seed[0..32].* = rho.*;
    seed[32] = x;
    seed[33] = y;
    var xof = shake.Shake128.init();
    xof.update(&seed);
    var poly: Poly = undefined;
    var count: u16 = 0;
    var block: [shake.Shake128.rate_bytes]u8 = undefined;
    var blocks: u32 = 0;
    while (count < poly_degree and blocks < sample_ntt_blocks_max) : (blocks += 1) {
        xof.squeeze_block(&block);
        sample_ntt_from_block(&poly, &count, &block);
    }
    assert(count == poly_degree);
    assert(poly.coeffs[0] >= 0 and poly.coeffs[0] < q);
    return poly;
}

fn sample_ntt_batch(
    rho: *const [32]u8,
    coords: []const [2]u8,
    out: []Poly,
) void {
    const active = coords.len;
    assert(active >= 1 and active <= Batch128.lane_count);
    assert(out.len == active);
    if (active == 1) {
        out[0] = sample_ntt_single(rho, coords[0][0], coords[0][1]);
        return;
    }
    var seeds: [Batch128.lane_count][34]u8 = undefined;
    var inputs: [Batch128.lane_count][]const u8 = undefined;
    for (0..Batch128.lane_count) |lane| {
        const src = @min(lane, active - 1);
        seeds[lane][0..32].* = rho.*;
        seeds[lane][32] = coords[src][0];
        seeds[lane][33] = coords[src][1];
        inputs[lane] = &seeds[lane];
    }
    var batch = Batch128.absorb(&inputs);
    var counts: [Batch128.lane_count]u16 = @splat(poly_degree);
    for (0..active) |lane| counts[lane] = 0;
    var blocks: [Batch128.lane_count][shake.Shake128.rate_bytes]u8 = undefined;
    var squeezed: u32 = 0;
    while (squeezed < sample_ntt_blocks_max) : (squeezed += 1) {
        var remaining = false;
        for (0..active) |lane| {
            if (counts[lane] < poly_degree) remaining = true;
        }
        if (!remaining) break;
        batch.squeeze_block(&blocks);
        for (0..active) |lane| {
            if (counts[lane] < poly_degree) {
                sample_ntt_from_block(&out[lane], &counts[lane], &blocks[lane]);
            }
        }
    }
    for (0..active) |lane| assert(counts[lane] == poly_degree);
}

fn sample_cbd_single(comptime eta: u8, seed: *const [32]u8, nonce: u8) Poly {
    comptime assert(eta == 2 or eta == 3);
    var input: [33]u8 = undefined;
    defer std.crypto.secureZero(u8, &input);
    input[0..32].* = seed.*;
    input[32] = nonce;
    var prf: [64 * eta]u8 = undefined;
    defer std.crypto.secureZero(u8, &prf);
    shake.shake256(&input, &prf);
    const poly = Poly.sample_cbd(eta, &prf);
    assert(poly.coeffs[0] >= -@as(i16, eta) and poly.coeffs[0] <= @as(i16, eta));
    return poly;
}

fn sample_cbd_chunk(
    comptime eta: u8,
    seed: *const [32]u8,
    start_nonce: u8,
    out: []Poly,
) void {
    const active = out.len;
    assert(active >= 1 and active <= Batch256.lane_count);
    if (active == 1) {
        out[0] = sample_cbd_single(eta, seed, start_nonce);
        return;
    }
    var seeds: [Batch256.lane_count][33]u8 = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&seeds));
    var inputs: [Batch256.lane_count][]const u8 = undefined;
    for (0..Batch256.lane_count) |lane| {
        const offset: u8 = @intCast(@min(lane, active - 1));
        seeds[lane][0..32].* = seed.*;
        seeds[lane][32] = start_nonce + offset;
        inputs[lane] = &seeds[lane];
    }
    var batch = Batch256.absorb(&inputs);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&batch));
    if (eta == 2) {
        var blocks: [Batch256.lane_count][shake.Shake256.rate_bytes]u8 = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&blocks));
        batch.squeeze_block(&blocks);
        for (0..active) |lane| out[lane] = Poly.sample_cbd(2, blocks[lane][0..128]);
    } else {
        var prfs: [Batch256.lane_count][64 * eta]u8 = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&prfs));
        var outs: [Batch256.lane_count][]u8 = undefined;
        for (0..Batch256.lane_count) |lane| outs[lane] = &prfs[lane];
        batch.squeeze(&outs);
        for (0..active) |lane| out[lane] = Poly.sample_cbd(eta, &prfs[lane]);
    }
    assert(out[0].coeffs[0] >= -@as(i16, eta) and out[0].coeffs[0] <= @as(i16, eta));
}

fn sample_cbd_batch(comptime eta: u8, seed: *const [32]u8, start_nonce: u8, out: []Poly) void {
    comptime assert(eta == 2 or eta == 3);
    assert(out.len > 0 and out.len <= 16);
    var offset: usize = 0;
    while (offset < out.len) {
        const take = @min(Batch256.lane_count, out.len - offset);
        const nonce: u8 = start_nonce + @as(u8, @intCast(offset));
        sample_cbd_chunk(eta, seed, nonce, out[offset..][0..take]);
        offset += take;
    }
    assert(offset == out.len);
}

const Params = struct {
    name: []const u8,
    k: u8,
    eta1: u8,
    du: u8,
    dv: u8,
};

fn MlKem(comptime params: Params) type {
    comptime {
        assert(params.k == 2 or params.k == 3 or params.k == 4);
        assert(params.eta1 == 2 or params.eta1 == 3);
        assert(params.du == 10 or params.du == 11);
        assert(params.dv == 4 or params.dv == 5);
    }

    const k_val: usize = params.k;
    const vec_encoded_bytes: usize = k_val * poly_encoded_bytes;
    const poly_u_bytes: usize = poly_degree * params.du / 8;
    const poly_v_bytes: usize = poly_degree * params.dv / 8;
    const u_bytes: usize = k_val * poly_u_bytes;

    return struct {
        const Self = @This();

        pub const name = params.name;
        pub const k: u8 = params.k;
        pub const public_key_length: usize = vec_encoded_bytes + 32;
        pub const secret_key_length: usize = vec_encoded_bytes + public_key_length + 32 + 32;
        pub const ciphertext_length: usize = u_bytes + poly_v_bytes;
        pub const shared_secret_length: usize = 32;
        pub const seed_length: usize = 64;
        pub const encaps_seed_length: usize = 32;

        pub const PublicKey = [public_key_length]u8;
        pub const SecretKey = [secret_key_length]u8;
        pub const Ciphertext = [ciphertext_length]u8;
        pub const SharedSecret = [shared_secret_length]u8;

        pub const KeyPair = struct {
            public_key: PublicKey,
            secret_key: SecretKey,
        };

        pub const Encapsulated = struct {
            shared_secret: SharedSecret,
            ciphertext: Ciphertext,
        };

        pub const ExpandedKeyPair = struct {
            public_key: PublicKey,
            secret_key: ExpandedSecretKey,
        };

        const PolyVec = [k_val]Poly;
        const CachedVec = [k_val]CachedPoly;
        const Matrix = [k_val][k_val]Poly;

        comptime {
            assert(ciphertext_length % 8 == 0);
            assert(shared_secret_length == 32);
        }

        fn cache_ntt_vec(vec: *const PolyVec) CachedVec {
            assert(vec.len == k_val);
            var cached: CachedVec = undefined;
            inline for (0..k_val) |i| cached[i] = CachedPoly.from_ntt_poly(&vec[i]);
            assert(cached.len == k_val);
            return cached;
        }

        /// SIMD inner product of `row` (coefficients in [0, q-1]) and `cached` (|coeff| <= 1664).
        /// Accumulates in i32 across all k terms before a single Montgomery reduction per coeff.
        fn dot_ntt_cached(row: *const PolyVec, cached: *const CachedVec) Poly {
            assert(row.len == k_val and cached.len == k_val);
            const mask_even = [8]i32{
                0, 2, 4, 6, ~@as(i32, 0), ~@as(i32, 2), ~@as(i32, 4), ~@as(i32, 6),
            };
            const mask_odd = [8]i32{
                1, 3, 5, 7, ~@as(i32, 1), ~@as(i32, 3), ~@as(i32, 5), ~@as(i32, 7),
            };
            const zip_lo = [8]i32{
                0, ~@as(i32, 0), 1, ~@as(i32, 1), 2, ~@as(i32, 2), 3, ~@as(i32, 3),
            };
            const zip_hi = [8]i32{
                4, ~@as(i32, 4), 5, ~@as(i32, 5), 6, ~@as(i32, 6), 7, ~@as(i32, 7),
            };
            var out: Poly = undefined;
            for (0..16) |block| {
                var acc_e: Vec8i32 = @splat(0);
                var acc_o: Vec8i32 = @splat(0);
                inline for (0..k_val) |j| {
                    const lo = row[j].load8(block * 16);
                    const hi = row[j].load8(block * 16 + 8);
                    const ae: Vec8i32 = @shuffle(i16, lo, hi, mask_even);
                    const ao: Vec8i32 = @shuffle(i16, lo, hi, mask_odd);
                    const be: Vec8i32 = cached[j].even[block];
                    const bo: Vec8i32 = cached[j].odd[block];
                    const boz: Vec8i32 = cached[j].odd_zeta[block];
                    acc_e += ae * be + ao * boz;
                    acc_o += ae * bo + ao * be;
                }
                const res_e = mont_reduce_vec8(acc_e);
                const res_o = mont_reduce_vec8(acc_o);
                out.store8(block * 16, @shuffle(i16, res_e, res_o, zip_lo));
                out.store8(block * 16 + 8, @shuffle(i16, res_e, res_o, zip_hi));
            }
            assert(out.coeffs[0] > -q and out.coeffs[0] < q);
            return out;
        }

        fn sample_matrix_into(rho: *const [32]u8, comptime transposed: bool, mat: *Matrix) void {
            const total = k_val * k_val;
            var coords: [total][2]u8 = undefined;
            for (0..k_val) |row| {
                for (0..k_val) |col| {
                    const r: u8 = @intCast(row);
                    const c: u8 = @intCast(col);
                    coords[row * k_val + col] = if (transposed) .{ r, c } else .{ c, r };
                }
            }
            const flat: *[total]Poly = @ptrCast(mat);
            var offset: usize = 0;
            while (offset < total) {
                const take = @min(Batch128.lane_count, total - offset);
                sample_ntt_batch(rho, coords[offset..][0..take], flat[offset..][0..take]);
                offset += take;
            }
            assert(offset == total);
            assert(mat[0][0].coeffs[0] >= 0 and mat[0][0].coeffs[0] < q);
        }

        fn transpose_matrix(mat: *const Matrix) Matrix {
            var out: Matrix = undefined;
            for (0..k_val) |row| {
                for (0..k_val) |col| out[row][col] = mat[col][row];
            }
            assert(out[0][k_val - 1].coeffs[0] == mat[k_val - 1][0].coeffs[0]);
            assert(out[k_val - 1][0].coeffs[0] == mat[0][k_val - 1].coeffs[0]);
            return out;
        }

        fn decode_ek_checked(public_key: *const PublicKey, t_hat: *PolyVec) Error!void {
            assert(public_key.len == public_key_length);
            for (0..k_val) |i| {
                const slice = public_key[i * poly_encoded_bytes ..][0..poly_encoded_bytes];
                try Poly.byte_decode_12_checked(slice, &t_hat[i]);
            }
            assert(t_hat[0].coeffs[0] >= 0 and t_hat[0].coeffs[0] < q);
        }

        fn encode_poly_vec(vec: *const PolyVec, out: *[vec_encoded_bytes]u8) void {
            assert(vec.len == k_val);
            for (0..k_val) |i| {
                vec[i].byte_encode_12(out[i * poly_encoded_bytes ..][0..poly_encoded_bytes]);
            }
            assert(out.len == vec_encoded_bytes);
        }

        fn hash_g_keygen(d: *const [32]u8) [64]u8 {
            assert(d.len == 32);
            var input: [33]u8 = undefined;
            defer std.crypto.secureZero(u8, &input);
            input[0..32].* = d.*;
            input[32] = params.k;
            const digest = shake.sha3_512(&input);
            assert(digest.len == 64);
            return digest;
        }

        fn hash_g_encaps(m: *const [32]u8, h_ek: *const [32]u8) [64]u8 {
            assert(m.len == 32 and h_ek.len == 32);
            var input: [64]u8 = undefined;
            defer std.crypto.secureZero(u8, &input);
            input[0..32].* = m.*;
            input[32..64].* = h_ek.*;
            const digest = shake.sha3_512(&input);
            assert(digest.len == 64);
            return digest;
        }

        fn hash_j_reject(z: *const [32]u8, ciphertext: *const Ciphertext) SharedSecret {
            assert(z.len == 32 and ciphertext.len == ciphertext_length);
            var xof = shake.Shake256.init();
            defer std.crypto.secureZero(u8, std.mem.asBytes(&xof));
            xof.update(z);
            xof.update(ciphertext);
            var out: SharedSecret = undefined;
            xof.squeeze(&out);
            assert(out.len == shared_secret_length);
            return out;
        }

        fn kpke_encrypt_with_matrix(
            a_t: *const Matrix,
            t_hat: *const PolyVec,
            m: *const [32]u8,
            coins: *const [32]u8,
        ) Ciphertext {
            assert(m.len == 32 and coins.len == 32);
            var noise_all: [2 * k_val + 1]Poly = undefined;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&noise_all));
            if (params.eta1 == eta2) {
                sample_cbd_batch(eta2, coins, 0, &noise_all);
            } else {
                sample_cbd_batch(params.eta1, coins, 0, noise_all[0..k_val]);
                sample_cbd_batch(eta2, coins, params.k, noise_all[k_val .. 2 * k_val + 1]);
            }
            const r_vec: *PolyVec = noise_all[0..k_val];
            const e1_vec: *const PolyVec = noise_all[k_val .. 2 * k_val];
            const e2: *const Poly = &noise_all[2 * k_val];

            for (0..k_val) |i| r_vec[i].ntt_in_place();
            var r_cached = cache_ntt_vec(r_vec);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&r_cached));

            var ct_out: Ciphertext = undefined;
            for (0..k_val) |i| {
                var u_i = dot_ntt_cached(&a_t[i], &r_cached);
                u_i.inv_ntt_in_place();
                u_i.add_in_place(&e1_vec[i]);
                u_i.normalize_in_place();
                u_i.compress(params.du, ct_out[i * poly_u_bytes ..][0..poly_u_bytes]);
            }

            var v = dot_ntt_cached(t_hat, &r_cached);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&v));
            v.inv_ntt_in_place();
            var mu = Poly.decompress_1(m);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&mu));
            v.add_in_place(e2);
            v.add_in_place(&mu);
            v.normalize_in_place();
            v.compress(params.dv, ct_out[u_bytes..][0..poly_v_bytes]);
            assert(ct_out.len == ciphertext_length);
            return ct_out;
        }

        fn kpke_decrypt(s_cached: *const CachedVec, ciphertext: *const Ciphertext) [32]u8 {
            assert(ciphertext.len == ciphertext_length);
            var u_vec: PolyVec = undefined;
            for (0..k_val) |i| {
                u_vec[i] = Poly.decompress(
                    params.du,
                    ciphertext[i * poly_u_bytes ..][0..poly_u_bytes],
                );
                u_vec[i].ntt_in_place();
            }
            var su = dot_ntt_cached(&u_vec, s_cached);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&su));
            su.inv_ntt_in_place();

            var w = Poly.decompress(params.dv, ciphertext[u_bytes..][0..poly_v_bytes]);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&w));
            w.sub_in_place(&su);
            w.normalize_in_place();
            const m = w.compress_1();
            assert(m.len == 32);
            return m;
        }

        /// Constant-time ciphertext check and shared-secret selection via `../ct.zig`.
        fn ct_select_shared_secret(
            ciphertext: *const Ciphertext,
            reencrypted: *const Ciphertext,
            k_prime: *const SharedSecret,
            k_bar: *const SharedSecret,
        ) SharedSecret {
            assert(ciphertext.len == ciphertext_length);
            assert(reencrypted.len == ciphertext_length);
            var diff: u64 = 0;
            var offset: usize = 0;
            while (offset < ciphertext_length) : (offset += 8) {
                const a = std.mem.readInt(u64, ciphertext[offset..][0..8], .little);
                const b = std.mem.readInt(u64, reencrypted[offset..][0..8], .little);
                diff |= a ^ b;
            }
            const is_valid: u1 = ct.equal(diff, 0);
            var out: SharedSecret = undefined;
            inline for (0..4) |word| {
                const good = std.mem.readInt(u64, k_prime[word * 8 ..][0..8], .little);
                const rej = std.mem.readInt(u64, k_bar[word * 8 ..][0..8], .little);
                const chosen = ct.select(rej, good, is_valid);
                std.mem.writeInt(u64, out[word * 8 ..][0..8], chosen, .little);
            }
            return out;
        }

        /// Pre-expanded public key caching `A^T`, `t_hat`, and `H(ek)` for repeated encapsulations.
        pub const ExpandedPublicKey = struct {
            rho: [32]u8,
            t_hat: PolyVec,
            h_ek: [32]u8,
            a_t: Matrix,

            pub fn from_bytes(public_key: *const PublicKey) Error!ExpandedPublicKey {
                var expanded: ExpandedPublicKey = undefined;
                try decode_ek_checked(public_key, &expanded.t_hat);
                expanded.rho = public_key[vec_encoded_bytes..][0..32].*;
                expanded.h_ek = shake.sha3_256(public_key);
                sample_matrix_into(&expanded.rho, true, &expanded.a_t);
                assert(expanded.rho.len == 32);
                assert(expanded.h_ek.len == 32);
                return expanded;
            }

            pub fn encaps_deterministic(
                self: *const ExpandedPublicKey,
                seed: *const [encaps_seed_length]u8,
            ) Encapsulated {
                assert(seed.len == encaps_seed_length);
                var kr = hash_g_encaps(seed, &self.h_ek);
                defer std.crypto.secureZero(u8, &kr);
                const ciphertext = kpke_encrypt_with_matrix(
                    &self.a_t,
                    &self.t_hat,
                    seed,
                    kr[32..64],
                );
                assert(ciphertext.len == ciphertext_length);
                return .{
                    .shared_secret = kr[0..32].*,
                    .ciphertext = ciphertext,
                };
            }
        };

        /// Pre-expanded secret key caching `A^T`, `s_cached`, `t_hat`, `H(ek)`, and `z`.
        pub const ExpandedSecretKey = struct {
            s_cached: CachedVec,
            t_hat: PolyVec,
            h_ek: [32]u8,
            z: [32]u8,
            a_t: Matrix,

            pub fn zeroize(self: *ExpandedSecretKey) void {
                std.crypto.secureZero(u8, std.mem.asBytes(&self.s_cached));
                std.crypto.secureZero(u8, &self.z);
                assert(self.z[0] == 0 and self.z[31] == 0);
                assert(self.s_cached[0].even[0][0] == 0);
            }

            pub fn from_bytes(secret_key: *const SecretKey) Error!ExpandedSecretKey {
                assert(secret_key.len == secret_key_length);
                const ek_bytes = secret_key[vec_encoded_bytes..][0..public_key_length];
                const stored_h_ek =
                    secret_key[vec_encoded_bytes + public_key_length ..][0..32];

                var expanded: ExpandedSecretKey = undefined;
                decode_ek_checked(ek_bytes, &expanded.t_hat) catch return error.InvalidSecretKey;

                const computed_h_ek = shake.sha3_256(ek_bytes);
                var hash_diff: u64 = 0;
                inline for (0..4) |w| {
                    const a = std.mem.readInt(u64, computed_h_ek[w * 8 ..][0..8], .little);
                    const b = std.mem.readInt(u64, stored_h_ek[w * 8 ..][0..8], .little);
                    hash_diff |= a ^ b;
                }
                if (ct.equal(hash_diff, 0) == 0) return error.InvalidSecretKey;

                var s_hat: PolyVec = undefined;
                defer std.crypto.secureZero(u8, std.mem.asBytes(&s_hat));
                for (0..k_val) |i| {
                    s_hat[i] = Poly.byte_decode_12_reduced(
                        secret_key[i * poly_encoded_bytes ..][0..poly_encoded_bytes],
                    );
                }
                expanded.s_cached = cache_ntt_vec(&s_hat);
                expanded.h_ek = computed_h_ek;
                expanded.z = secret_key[vec_encoded_bytes + public_key_length + 32 ..][0..32].*;
                const rho = ek_bytes[vec_encoded_bytes..][0..32];
                sample_matrix_into(rho, true, &expanded.a_t);
                assert(expanded.z.len == 32);
                return expanded;
            }

            pub fn decaps(
                self: *const ExpandedSecretKey,
                ciphertext: *const Ciphertext,
            ) SharedSecret {
                assert(ciphertext.len == ciphertext_length);
                var m_prime = kpke_decrypt(&self.s_cached, ciphertext);
                defer std.crypto.secureZero(u8, &m_prime);
                var kr_prime = hash_g_encaps(&m_prime, &self.h_ek);
                defer std.crypto.secureZero(u8, &kr_prime);
                var k_bar = hash_j_reject(&self.z, ciphertext);
                defer std.crypto.secureZero(u8, &k_bar);
                var ct_prime = kpke_encrypt_with_matrix(
                    &self.a_t,
                    &self.t_hat,
                    &m_prime,
                    kr_prime[32..64],
                );
                defer std.crypto.secureZero(u8, &ct_prime);
                const shared = ct_select_shared_secret(
                    ciphertext,
                    &ct_prime,
                    kr_prime[0..32],
                    &k_bar,
                );
                assert(shared.len == shared_secret_length);
                return shared;
            }
        };

        /// Derives keypair plus pre-expanded secret key with a single matrix `A` expansion.
        pub fn keygen_expanded(seed: *const [seed_length]u8) ExpandedKeyPair {
            assert(seed.len == seed_length);
            var rho_sigma = hash_g_keygen(seed[0..32]);
            defer std.crypto.secureZero(u8, &rho_sigma);
            const rho = rho_sigma[0..32];
            const sigma = rho_sigma[32..64];

            var a_mat: Matrix = undefined;
            sample_matrix_into(rho, false, &a_mat);
            var noise: [2 * k_val]Poly = undefined;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&noise));
            sample_cbd_batch(params.eta1, sigma, 0, &noise);
            const s_hat: *PolyVec = noise[0..k_val];
            const e_hat: *PolyVec = noise[k_val .. 2 * k_val];
            for (0..k_val) |i| {
                s_hat[i].ntt_in_place();
                e_hat[i].ntt_in_place();
            }
            var s_cached = cache_ntt_vec(s_hat);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&s_cached));

            var t_hat: PolyVec = undefined;
            for (0..k_val) |i| {
                t_hat[i] = dot_ntt_cached(&a_mat[i], &s_cached);
                t_hat[i].to_mont_in_place();
                t_hat[i].add_in_place(&e_hat[i]);
                t_hat[i].normalize_in_place();
            }

            var public_key: PublicKey = undefined;
            encode_poly_vec(&t_hat, public_key[0..vec_encoded_bytes]);
            public_key[vec_encoded_bytes..][0..32].* = rho.*;
            const h_ek = shake.sha3_256(&public_key);
            assert(public_key.len == public_key_length);

            return .{
                .public_key = public_key,
                .secret_key = .{
                    .s_cached = s_cached,
                    .t_hat = t_hat,
                    .h_ek = h_ek,
                    .z = seed[32..64].*,
                    .a_t = transpose_matrix(&a_mat),
                },
            };
        }

        /// Derives only the public key (skips H(ek), dk_pke packing, and matrix transpose).
        pub fn keygen_public_only(seed: *const [seed_length]u8) PublicKey {
            assert(seed.len == seed_length);
            var rho_sigma = hash_g_keygen(seed[0..32]);
            defer std.crypto.secureZero(u8, &rho_sigma);
            const rho = rho_sigma[0..32];
            const sigma = rho_sigma[32..64];

            var a_mat: Matrix = undefined;
            sample_matrix_into(rho, false, &a_mat);
            var noise: [2 * k_val]Poly = undefined;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&noise));
            sample_cbd_batch(params.eta1, sigma, 0, &noise);
            const s_hat: *PolyVec = noise[0..k_val];
            const e_hat: *PolyVec = noise[k_val .. 2 * k_val];
            for (0..k_val) |i| {
                s_hat[i].ntt_in_place();
                e_hat[i].ntt_in_place();
            }
            var s_cached = cache_ntt_vec(s_hat);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&s_cached));

            var public_key: PublicKey = undefined;
            for (0..k_val) |i| {
                var t_i = dot_ntt_cached(&a_mat[i], &s_cached);
                t_i.to_mont_in_place();
                t_i.add_in_place(&e_hat[i]);
                t_i.normalize_in_place();
                t_i.byte_encode_12(public_key[i * poly_encoded_bytes ..][0..poly_encoded_bytes]);
            }
            public_key[vec_encoded_bytes..][0..32].* = rho.*;
            assert(public_key.len == public_key_length);
            return public_key;
        }

        pub fn keygen_deterministic(seed: *const [seed_length]u8) KeyPair {
            assert(seed.len == seed_length);
            var rho_sigma = hash_g_keygen(seed[0..32]);
            defer std.crypto.secureZero(u8, &rho_sigma);
            const rho = rho_sigma[0..32];
            const sigma = rho_sigma[32..64];

            var a_mat: Matrix = undefined;
            sample_matrix_into(rho, false, &a_mat);
            var noise: [2 * k_val]Poly = undefined;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&noise));
            sample_cbd_batch(params.eta1, sigma, 0, &noise);
            const s_hat: *PolyVec = noise[0..k_val];
            const e_hat: *PolyVec = noise[k_val .. 2 * k_val];
            for (0..k_val) |i| {
                s_hat[i].ntt_in_place();
                e_hat[i].ntt_in_place();
            }
            var s_cached = cache_ntt_vec(s_hat);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&s_cached));

            var public_key: PublicKey = undefined;
            var secret_key: SecretKey = undefined;
            for (0..k_val) |i| {
                var t_i = dot_ntt_cached(&a_mat[i], &s_cached);
                t_i.to_mont_in_place();
                t_i.add_in_place(&e_hat[i]);
                t_i.normalize_in_place();
                t_i.byte_encode_12(public_key[i * poly_encoded_bytes ..][0..poly_encoded_bytes]);
                s_hat[i].normalize_in_place();
                s_hat[i].byte_encode_12(
                    secret_key[i * poly_encoded_bytes ..][0..poly_encoded_bytes],
                );
            }
            public_key[vec_encoded_bytes..][0..32].* = rho.*;
            secret_key[vec_encoded_bytes..][0..public_key_length].* = public_key;
            secret_key[vec_encoded_bytes + public_key_length ..][0..32].* =
                shake.sha3_256(&public_key);
            secret_key[vec_encoded_bytes + public_key_length + 32 ..][0..32].* = seed[32..64].*;

            assert(public_key.len == public_key_length);
            assert(secret_key.len == secret_key_length);
            return .{ .public_key = public_key, .secret_key = secret_key };
        }

        pub fn validate_public_key(public_key: *const PublicKey) Error!void {
            assert(public_key.len == public_key_length);
            var invalid: u16 = 0;
            for (0..k_val * (poly_degree / 2)) |i| {
                const b0: u16 = public_key[3 * i];
                const b1: u16 = public_key[3 * i + 1];
                const b2: u16 = public_key[3 * i + 2];
                const d0: u16 = b0 | ((b1 & 0x0f) << 8);
                const d1: u16 = (b1 >> 4) | (b2 << 4);
                invalid |= @intFromBool(d0 >= q_u16);
                invalid |= @intFromBool(d1 >= q_u16);
            }
            if (invalid != 0) return error.InvalidPublicKey;
            assert(invalid == 0);
        }

        pub fn encaps_deterministic(
            public_key: *const PublicKey,
            seed: *const [encaps_seed_length]u8,
        ) Error!Encapsulated {
            assert(public_key.len == public_key_length);
            assert(seed.len == encaps_seed_length);
            const expanded = try ExpandedPublicKey.from_bytes(public_key);
            return expanded.encaps_deterministic(seed);
        }

        pub fn decaps(
            secret_key: *const SecretKey,
            ciphertext: *const Ciphertext,
        ) Error!SharedSecret {
            assert(secret_key.len == secret_key_length);
            assert(ciphertext.len == ciphertext_length);
            var expanded = try ExpandedSecretKey.from_bytes(secret_key);
            defer expanded.zeroize();
            return expanded.decaps(ciphertext);
        }
    };
}

pub const MlKem512 = MlKem(.{
    .name = "ML-KEM-512",
    .k = 2,
    .eta1 = 3,
    .du = 10,
    .dv = 4,
});

pub const MlKem768 = MlKem(.{
    .name = "ML-KEM-768",
    .k = 3,
    .eta1 = 2,
    .du = 10,
    .dv = 4,
});

pub const MlKem1024 = MlKem(.{
    .name = "ML-KEM-1024",
    .k = 4,
    .eta1 = 2,
    .du = 11,
    .dv = 5,
});

comptime {
    assert(MlKem512.public_key_length == 800 and MlKem512.ciphertext_length == 768);
    assert(MlKem512.secret_key_length == 1632);
    assert(MlKem768.public_key_length == 1184 and MlKem768.ciphertext_length == 1088);
    assert(MlKem768.secret_key_length == 2400);
    assert(MlKem1024.public_key_length == 1568 and MlKem1024.ciphertext_length == 1568);
    assert(MlKem1024.secret_key_length == 3168);
}

// ============================================================================
// Tests (using std.crypto.kem.ml_kem strictly as NIST FIPS 203 oracle)
// ============================================================================

const testing = std.testing;
const std_ml_kem = std.crypto.kem.ml_kem;
const Prng = @import("../../../testing/prng.zig").Prng;
const fuzz = @import("../../../testing/fuzz.zig");

test "pq/ml_kem: exhaustive modular reduction and compression equivalence" {
    // Every i16 reduces cleanly via centered Barrett and normalize.
    var x: i32 = std.math.minInt(i16);
    while (x <= std.math.maxInt(i16)) : (x += 1) {
        const xi: i16 = @intCast(x);
        const br = barrett_reduce(xi);
        try testing.expect(br >= -1664 and br <= 1664);
        try testing.expectEqual(@mod(x, q_i32), @mod(@as(i32, br), q_i32));

        const nv = normalize_vec8(@splat(xi))[0];
        try testing.expectEqual(@as(i16, @intCast(@mod(x, q_i32))), nv);
    }

    // Exhaustive constant-time Compress_d across all x in [0, q - 1].
    for (0..q_u32) |u| {
        const xi: i16 = @intCast(u);
        const ref1: u8 = @intCast((((u << 1) + 1664) / q_u32) & 1);
        try testing.expectEqual(ref1, compress_bit(xi));

        inline for (.{ 4, 5, 10, 11 }) |d| {
            const mask: u32 = (@as(u32, 1) << d) - 1;
            const ref_d: u16 = @intCast(((((u << d) + 1664) / q_u32)) & mask);
            try testing.expectEqual(ref_d, compress_coeff(d, xi));
        }
    }
}

test "pq/ml_kem: SIMD NTT round-trip across 256 random polynomials" {
    var prng = Prng.init(0x4e54_5432_3033);
    for (0..256) |_| {
        var poly: Poly = undefined;
        for (0..poly_degree) |i| {
            poly.coeffs[i] = @intCast(prng.range(0, q_u16 - 1));
        }
        var expected = poly;
        expected.to_mont_in_place();
        expected.normalize_in_place();

        var transformed = poly;
        transformed.ntt_in_place();
        for (transformed.coeffs) |c| {
            try testing.expect(c >= -1664 and c <= 1664);
        }
        transformed.inv_ntt_in_place();
        transformed.normalize_in_place();
        try testing.expectEqual(expected.coeffs, transformed.coeffs);
    }
}

fn verify_differential_set(comptime Kem: type, comptime StdKem: type, seed_base: u64) !void {
    var prng = Prng.init(seed_base);
    for (0..120) |_| {
        var kg_seed: [Kem.seed_length]u8 = undefined;
        var enc_seed: [Kem.encaps_seed_length]u8 = undefined;
        prng.fill(&kg_seed);
        prng.fill(&enc_seed);

        const kp = Kem.keygen_deterministic(&kg_seed);
        const std_kp = try StdKem.KeyPair.generateDeterministic(kg_seed);
        try testing.expectEqual(std_kp.public_key.toBytes(), kp.public_key);
        try testing.expectEqual(std_kp.secret_key.toBytes(), kp.secret_key);
        try testing.expectEqual(kp.public_key, Kem.keygen_public_only(&kg_seed));
        try Kem.validate_public_key(&kp.public_key);

        const enc = try Kem.encaps_deterministic(&kp.public_key, &enc_seed);
        const std_enc = std_kp.public_key.encapsDeterministic(&enc_seed);
        try testing.expectEqual(std_enc.ciphertext, enc.ciphertext);
        try testing.expectEqual(std_enc.shared_secret, enc.shared_secret);

        const dec = try Kem.decaps(&kp.secret_key, &enc.ciphertext);
        const std_dec = try std_kp.secret_key.decaps(&enc.ciphertext);
        try testing.expectEqual(enc.shared_secret, dec);
        try testing.expectEqual(std_dec, dec);

        // Expanded key APIs match byte APIs identically.
        const exp_pk = try Kem.ExpandedPublicKey.from_bytes(&kp.public_key);
        const exp_enc = exp_pk.encaps_deterministic(&enc_seed);
        try testing.expectEqual(enc.ciphertext, exp_enc.ciphertext);
        try testing.expectEqual(enc.shared_secret, exp_enc.shared_secret);

        var exp_kp = Kem.keygen_expanded(&kg_seed);
        defer exp_kp.secret_key.zeroize();
        try testing.expectEqual(kp.public_key, exp_kp.public_key);
        try testing.expectEqual(dec, exp_kp.secret_key.decaps(&enc.ciphertext));

        // Corrupted ciphertext must produce byte-for-byte identical FIPS 203 implicit rejection.
        var bad_ct = enc.ciphertext;
        const flip_idx: usize = @intCast(prng.below(Kem.ciphertext_length));
        bad_ct[flip_idx] ^= @as(u8, 1) << @intCast(prng.below(8));
        const rej = try Kem.decaps(&kp.secret_key, &bad_ct);
        const std_rej = try std_kp.secret_key.decaps(&bad_ct);
        try testing.expectEqual(std_rej, rej);
        try testing.expectEqual(rej, exp_kp.secret_key.decaps(&bad_ct));
        try testing.expect(!std.mem.eql(u8, &rej, &enc.shared_secret));
    }
}

test "pq/ml_kem: differential vs std (ML-KEM-512, 120 seeds + implicit rejection)" {
    try verify_differential_set(MlKem512, std_ml_kem.MLKem512, 0x0512_2030);
}

test "pq/ml_kem: differential vs std (ML-KEM-768, 120 seeds + implicit rejection)" {
    try verify_differential_set(MlKem768, std_ml_kem.MLKem768, 0x0768_2030);
}

test "pq/ml_kem: differential vs std (ML-KEM-1024, 120 seeds + implicit rejection)" {
    try verify_differential_set(MlKem1024, std_ml_kem.MLKem1024, 0x1024_2030);
}

fn write_coeff_12(buf: []u8, coeff_index: usize, value: u16) void {
    const pair = coeff_index / 2;
    const base = pair * 3;
    if ((coeff_index & 1) == 0) {
        buf[base] = @truncate(value);
        buf[base + 1] = (buf[base + 1] & 0xf0) | @as(u8, @truncate(value >> 8));
    } else {
        buf[base + 1] = (buf[base + 1] & 0x0f) | @as(u8, @truncate(value << 4));
        buf[base + 2] = @truncate(value >> 4);
    }
}

fn verify_strict_validation(comptime Kem: type) !void {
    const seed: [Kem.seed_length]u8 = @splat(0x7a);
    const enc_seed: [Kem.encaps_seed_length]u8 = @splat(0x5b);
    const kp = Kem.keygen_deterministic(&seed);
    const enc = try Kem.encaps_deterministic(&kp.public_key, &enc_seed);

    const total_coeffs: usize = @as(usize, Kem.k) * poly_degree;
    const positions = [_]usize{ 0, 1, total_coeffs / 2 - 1, total_coeffs / 2, total_coeffs - 1 };
    const bad_values = [_]u16{ q_u16, q_u16 + 1, 4095 };

    // FIPS 203 §7.2: reject any public-key coefficient >= 3329.
    for (positions) |pos| {
        for (bad_values) |bad_val| {
            var bad_pk = kp.public_key;
            write_coeff_12(&bad_pk, pos, bad_val);
            try testing.expectError(error.InvalidPublicKey, Kem.validate_public_key(&bad_pk));
            try testing.expectError(
                error.InvalidPublicKey,
                Kem.encaps_deterministic(&bad_pk, &enc_seed),
            );
            try testing.expectError(
                error.InvalidPublicKey,
                Kem.ExpandedPublicKey.from_bytes(&bad_pk),
            );

            // FIPS 203 §7.3: reject corrupted embedded ek inside secret key.
            var bad_sk = kp.secret_key;
            const ek_off = @as(usize, Kem.k) * poly_encoded_bytes;
            bad_sk[ek_off..][0..Kem.public_key_length].* = bad_pk;
            bad_sk[ek_off + Kem.public_key_length ..][0..32].* = shake.sha3_256(&bad_pk);
            try testing.expectError(error.InvalidSecretKey, Kem.decaps(&bad_sk, &enc.ciphertext));
        }
    }

    // FIPS 203 §7.3: reject any bit flip in stored H(ek).
    const h_off = @as(usize, Kem.k) * poly_encoded_bytes + Kem.public_key_length;
    for (0..32) |byte_idx| {
        var bad_sk = kp.secret_key;
        bad_sk[h_off + byte_idx] ^= 0x01;
        try testing.expectError(error.InvalidSecretKey, Kem.decaps(&bad_sk, &enc.ciphertext));
    }
}

test "pq/ml_kem: FIPS 203 §7.2 and §7.3 strict key validation (512, 768, 1024)" {
    try verify_strict_validation(MlKem512);
    try verify_strict_validation(MlKem768);
    try verify_strict_validation(MlKem1024);
}

fn fuzz_ml_kem_bytes(_: void, input: []const u8) anyerror!void {
    // 1. Validate arbitrary bytes as ML-KEM-768 public key; must agree with std.
    var raw_pk: MlKem768.PublicKey = @splat(0);
    const pk_take = @min(input.len, raw_pk.len);
    @memcpy(raw_pk[0..pk_take], input[0..pk_take]);

    const ours_valid = if (MlKem768.validate_public_key(&raw_pk)) |_| true else |_| false;
    const std_valid = if (std_ml_kem.MLKem768.PublicKey.fromBytes(&raw_pk)) |_|
        true
    else |_|
        false;
    try testing.expectEqual(std_valid, ours_valid);

    // 2. Arbitrary bytes as ML-KEM-512 secret key and ciphertext must never panic.
    var raw_sk: MlKem512.SecretKey = @splat(0);
    const sk_take = @min(input.len, raw_sk.len);
    @memcpy(raw_sk[0..sk_take], input[0..sk_take]);
    var raw_ct: MlKem512.Ciphertext = @splat(0);
    const ct_take = @min(input.len, raw_ct.len);
    @memcpy(raw_ct[0..ct_take], input[0..ct_take]);
    _ = MlKem512.decaps(&raw_sk, &raw_ct) catch {};

    // 3. Derived keygen + encaps + decaps + corrupted ciphertext differential vs std.
    var seeds: [96]u8 = undefined;
    shake.shake256(input, &seeds);
    const kp = MlKem512.keygen_deterministic(seeds[0..64]);
    const std_kp = try std_ml_kem.MLKem512.KeyPair.generateDeterministic(seeds[0..64].*);
    try testing.expectEqual(std_kp.public_key.toBytes(), kp.public_key);

    const enc = try MlKem512.encaps_deterministic(&kp.public_key, seeds[64..96]);
    const std_enc = std_kp.public_key.encapsDeterministic(seeds[64..96]);
    try testing.expectEqual(std_enc.ciphertext, enc.ciphertext);
    try testing.expectEqual(std_enc.shared_secret, enc.shared_secret);

    const dec = try MlKem512.decaps(&kp.secret_key, &enc.ciphertext);
    try testing.expectEqual(enc.shared_secret, dec);

    // Corrupt ciphertext deterministically from input and compare implicit rejection.
    const dec_raw = try MlKem512.decaps(&kp.secret_key, &raw_ct);
    const std_dec_raw = try std_kp.secret_key.decaps(&raw_ct);
    try testing.expectEqual(std_dec_raw, dec_raw);
}

test "pq/ml_kem: fuzz validation, encaps, decaps, and std parity" {
    try fuzz.run_bytes({}, fuzz_ml_kem_bytes, .{
        .seed = 0x4d4c_4b45_4d32_3033,
        .iterations = 64,
        .input_size_max = 2048,
    });
}
