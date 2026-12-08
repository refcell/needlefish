//! secp256k1 group operations (y^2 = x^3 + 7).
//!
//! Two independent paths:
//! - Variable time, for public data (ecrecover): Jacobian coordinates with an
//!   explicit infinity flag and every exceptional case handled, plus a GLV + wNAF
//!   Strauss-Shamir double-scalar multiplication g_factor G + r_factor R.
//! - Constant time, for secrets (signing, public keys): homogeneous projective
//!   coordinates with complete addition formulas (Renes-Costello-Batina 2015,
//!   algorithm 8) over a signed 4-bit window table, with masked table scans.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const ct = @import("../ct.zig");
const field = @import("field.zig");
const scalar_module = @import("scalar.zig");
const table = @import("table.zig");
const Fe = field.Fe;
const Scalar = scalar_module.Scalar;
const FieldInverse = @import("../safegcd.zig").Modulus(u256, field.p_int);

pub const Affine = table.Affine;

const curve_b = Fe.from_int(7);
const beta = Fe.from_int(table.beta_int);
pub const generator: Affine = .{ .x = Fe.from_int(table.g_x_int), .y = Fe.from_int(table.g_y_int) };

pub fn on_curve(point: Affine) bool {
    const right = point.x.sqr().mul(point.x).add(curve_b);
    return point.y.sqr().equal(right);
}

/// The curve point with abscissa `x` and the requested y parity, if any.
pub fn decompress(x: Fe, y_odd: bool) ?Affine {
    if (comptime builtin.cpu.arch == .aarch64) {
        return arm64_secp.decompress(x, y_odd);
    }
    const xn = x.normalize();
    const right = xn.sqr_fast().mul_fast(xn).add_fast(curve_b);
    var y = right.sqrt() orelse return null;
    if ((y.limbs[0] & 1 == 1) != y_odd) y = y.neg_fast().normalize();
    const point: Affine = .{ .x = xn, .y = y };
    assert(on_curve(point));
    assert(point.y.is_odd() == y_odd);
    return point;
}

pub const Jacobian = struct {
    x: Fe,
    y: Fe,
    z: Fe,
    infinity: bool,

    pub const identity: Jacobian = .{ .x = Fe.zero, .y = Fe.one, .z = Fe.zero, .infinity = true };

    pub fn from_affine(point: Affine) Jacobian {
        assert(!point.x.is_zero() or !point.y.is_zero());
        return .{
            .x = point.x.normalize(),
            .y = point.y.normalize(),
            .z = Fe.one,
            .infinity = false,
        };
    }

    /// Affine form in variable time (for public points).
    pub fn to_affine(point: Jacobian) ?Affine {
        if (point.infinity) return null;
        assert(!point.z.is_zero());
        const z_inverse = Fe.from_int(FieldInverse.invert(point.z.to_int()));
        const z_inverse_squared = z_inverse.sqr_fast();
        return .{
            .x = point.x.mul_fast(z_inverse_squared).normalize(),
            .y = point.y.mul_fast(z_inverse_squared.mul_fast(z_inverse)).normalize(),
        };
    }

    pub fn negate(point: Jacobian) Jacobian {
        return .{
            .x = point.x,
            .y = point.y.normalize().neg_fast(),
            .z = point.z,
            .infinity = point.infinity,
        };
    }

    /// Doubling with the libsecp256k1 formula (3M + 4S): L = 3/2 X^2, S = Y^2,
    /// X3 = L^2 - 2 X S, Y3 = L (X S - X3) - S^2, Z3 = Y Z. The curve has prime
    /// order, so no finite point doubles to infinity.
    pub fn dbl(point: Jacobian) Jacobian {
        var out = point;
        out.dbl_in_place();
        return out;
    }

    fn dbl_in_place(point: *Jacobian) void {
        point.dbl_n(1);
    }

    /// Runs `count` consecutive doublings keeping `(X, Y, Z)` local to one frame.
    fn dbl_n(point: *Jacobian, count: u32) void {
        assert(count > 0);
        if (point.infinity) return;
        var x = point.x;
        var y = point.y;
        var z = point.z;
        for (0..count) |_| {
            const z3 = y.mul_fast(z);
            const s = y.sqr_fast();
            const xx = x.sqr_fast();
            const l = xx.add_fast(xx.half());
            const xs = x.mul_fast(s);
            const x3 = l.sqr_fast().sub_fast(xs.dbl_fast());
            const y3 = l.mul_fast(xs.sub_fast(x3)).sub_fast(s.sqr_fast());
            assert(!z3.is_zero_fast());
            x = x3;
            y = y3;
            z = z3;
        }
        point.x = x;
        point.y = y;
        point.z = z;
    }

    /// Variable-time mixed addition (madd-2004-hmv) with all special cases.
    pub fn add_affine(a: Jacobian, b: Affine) Jacobian {
        var out = a;
        out.add_affine_inner(.{ .x = b.x.normalize(), .y = b.y.normalize() }, null);
        return out;
    }

    fn add_affine_canonical(a: *Jacobian, b: Affine) void {
        a.add_affine_inner(b, null);
    }

    /// Mixed addition of `b` taken with Jacobian z = 1 / `global_z`.
    fn add_affine_global_z(a: *Jacobian, b: Affine, global_z: Fe) void {
        a.add_affine_inner(b, global_z);
    }

    inline fn add_affine_inner(a: *Jacobian, b: Affine, b_z_inverse: ?Fe) void {
        if (a.infinity) {
            if (b_z_inverse) |scale| {
                const scale_squared = scale.sqr_fast();
                a.* = .{
                    .x = b.x.mul_fast(scale_squared),
                    .y = b.y.mul_fast(scale_squared.mul_fast(scale)),
                    .z = Fe.one,
                    .infinity = false,
                };
            } else {
                a.* = .{ .x = b.x, .y = b.y, .z = Fe.one, .infinity = false };
            }
            return;
        }
        const az = if (b_z_inverse) |scale| a.z.mul_fast(scale) else a.z;
        const z1z1 = az.sqr_fast();
        const x2_scaled = b.x.mul_fast(z1z1);
        const s2 = b.y.mul_fast(az).mul_fast(z1z1);
        const h = x2_scaled.sub_fast(a.x);
        const r = s2.sub_fast(a.y);
        if (h.is_zero_fast()) {
            @branchHint(.unlikely);
            if (r.is_zero_fast()) {
                @call(.never_inline, Jacobian.dbl_in_place, .{a});
            } else {
                a.* = identity;
            }
            return;
        }
        const hh = h.sqr_fast();
        const hhh = h.mul_fast(hh);
        const v = a.x.mul_fast(hh);
        const x3 = r.sqr_fast().sub_fast(hhh).sub_fast(v.dbl_fast());
        const y3 = r.mul_fast(v.sub_fast(x3)).sub_fast(a.y.mul_fast(hhh));
        const z3 = a.z.mul_fast(h);
        assert(!z3.is_zero_fast());
        a.x = x3;
        a.y = y3;
        a.z = z3;
    }
};

/// wNAF window for the arbitrary point R (2^(window-2) odd multiples).
const r_window = 5;
const r_table_size = 1 << (r_window - 2);

const Recoded = struct {
    digits: [scalar_module.wnaf_length_max]i16,
    length: u32,
};

fn recode(half: scalar_module.SignedHalf, comptime window: u4) Recoded {
    var recoded: Recoded = undefined;
    recoded.length = scalar_module.wnaf(half.magnitude, window, &recoded.digits);
    if (half.negative) {
        for (recoded.digits[0..recoded.length]) |*digit| digit.* = -digit.*;
    }
    assert(recoded.length <= scalar_module.wnaf_length_max);
    return recoded;
}

/// Odd multiples R, 3R, ..., 15R as affine points of an isomorphic frame in which a
/// Jacobian (X, Y, Z) stands for the real point (X, Y, Z * global_z). Every R digit
/// then costs a mixed addition instead of a general one (libsecp256k1's global-z
/// table). The a = 0 formulas do not involve b, so they hold in the frame unchanged.
const RTable = struct {
    entries: [r_table_size]Affine,
    global_z: Fe,
};

fn odd_multiples(point: Affine) RTable {
    // Co-Z Jacobian stepping (5M + 2S per point, zero inversions):
    // In Z = point.y frame, R = (t, yyyy) and 2R = (step_x, step_y) share Z.
    const px = point.x.normalize();
    const py = point.y.normalize();
    const xx = px.sqr_fast();
    const yy = py.sqr_fast();
    const l = xx.add_fast(xx.half());
    const t = px.mul_fast(yy);
    const yyyy = yy.sqr_fast();
    var step_x = l.sqr_fast().sub_fast(t.dbl_fast());
    var step_y = l.mul_fast(t.sub_fast(step_x)).sub_fast(yyyy);

    var table_out: RTable = undefined;
    var ratios: [r_table_size]Fe = undefined;
    table_out.entries[0] = .{ .x = t, .y = yyyy };
    var cur_x = t;
    var cur_y = yyyy;
    for (1..r_table_size) |idx| {
        const h = step_x.sub_fast(cur_x);
        const r = step_y.sub_fast(cur_y);
        const hh = h.sqr_fast();
        const hhh = h.mul_fast(hh);
        const v = cur_x.mul_fast(hh);
        const nx = r.sqr_fast().sub_fast(hhh).sub_fast(v.dbl_fast());
        const ny = r.mul_fast(v.sub_fast(nx)).sub_fast(cur_y.mul_fast(hhh));
        if (idx + 1 < r_table_size) {
            step_x = v.add_fast(hhh);
            step_y = step_y.mul_fast(hhh);
        }
        cur_x = nx;
        cur_y = ny;
        table_out.entries[idx] = .{ .x = nx, .y = ny };
        ratios[idx] = h;
    }
    var scale = Fe.one;
    var idx: usize = r_table_size - 1;
    while (idx > 0) {
        idx -= 1;
        scale = scale.mul_fast(ratios[idx + 1]);
        const scale_sq = scale.sqr_fast();
        table_out.entries[idx] = .{
            .x = table_out.entries[idx].x.mul_fast(scale_sq),
            .y = table_out.entries[idx].y.mul_fast(scale_sq.mul_fast(scale)),
        };
    }
    table_out.global_z = py.mul_fast(scale);
    assert(!table_out.global_z.is_zero_fast());
    return table_out;
}

inline fn add_r_digit(
    acc: *Jacobian,
    multiples: *const [r_table_size]Affine,
    digit: i16,
) void {
    if (digit > 0) {
        acc.add_affine_canonical(multiples[@intCast((digit - 1) >> 1)]);
    } else if (digit < 0) {
        const entry = multiples[@intCast((-digit - 1) >> 1)];
        acc.add_affine_canonical(.{ .x = entry.x, .y = entry.y.neg_fast() });
    }
}

/// Adds a real affine G multiple into an accumulator kept in the R table's frame.
fn add_g_digit(
    acc: *Jacobian,
    digit: i16,
    global_z: Fe,
    comptime apply_beta: bool,
) void {
    if (digit == 0) return;
    const entry = table.g_odd[@as(usize, @abs(digit)) >> 1];
    const x = if (apply_beta) entry.x.mul_fast(beta) else entry.x;
    const y = if (digit < 0) entry.y.neg_fast() else entry.y;
    acc.add_affine_global_z(.{ .x = x, .y = y }, global_z);
}

/// g_factor G + r_factor R in variable time (Strauss-Shamir with GLV on both scalars).
pub fn mul_double_var(g_factor: Scalar, r_factor: Scalar, r_point: Affine) Jacobian {
    assert(on_curve(r_point));
    if (comptime builtin.cpu.arch == .aarch64) {
        return arm64_secp.mul_double_var(g_factor, r_factor, r_point);
    }
    const g_halves = scalar_module.split_lambda(g_factor);
    const r_halves = scalar_module.split_lambda(r_factor);
    const g1 = recode(g_halves[0], table.g_window);
    const g2 = recode(g_halves[1], table.g_window);
    const r1 = recode(r_halves[0], r_window);
    const r2 = recode(r_halves[1], r_window);

    const r_table = odd_multiples(r_point);
    var r_lambda_multiples: [r_table_size]Affine = r_table.entries;
    for (&r_lambda_multiples) |*entry| entry.x = entry.x.mul_fast(beta);

    const length = @max(@max(g1.length, g2.length), @max(r1.length, r2.length));
    var acc = Jacobian.identity;
    var index = length;
    var pending_dbl: u32 = 0;
    while (index > 0) {
        index -= 1;
        if (!acc.infinity) pending_dbl += 1;
        const d_r1: i16 = if (index < r1.length) r1.digits[index] else 0;
        const d_r2: i16 = if (index < r2.length) r2.digits[index] else 0;
        const d_g1: i16 = if (index < g1.length) g1.digits[index] else 0;
        const d_g2: i16 = if (index < g2.length) g2.digits[index] else 0;
        if ((d_r1 | d_r2 | d_g1 | d_g2) == 0) continue;
        if (pending_dbl > 0) {
            acc.dbl_n(pending_dbl);
            pending_dbl = 0;
        }
        if (d_r1 != 0) add_r_digit(&acc, &r_table.entries, d_r1);
        if (d_r2 != 0) add_r_digit(&acc, &r_lambda_multiples, d_r2);
        if (d_g1 != 0) add_g_digit(&acc, d_g1, r_table.global_z, false);
        if (d_g2 != 0) add_g_digit(&acc, d_g2, r_table.global_z, true);
    }
    if (pending_dbl > 0) acc.dbl_n(pending_dbl);
    assert(index == 0);
    // Back from the frame to real Jacobian coordinates.
    if (!acc.infinity) acc.z = acc.z.mul_fast(r_table.global_z);
    return acc;
}

/// Homogeneous projective point (X : Y : Z) for the constant-time path.
const Projective = struct {
    x: Fe,
    y: Fe,
    z: Fe,

    const identity: Projective = .{ .x = Fe.zero, .y = Fe.one, .z = Fe.zero };

    /// Complete mixed addition, RCB15 algorithm 8 (a = 0, b3 = 21). Correct for
    /// every `a` (including identity and a == b) as long as `b` is a curve point.
    fn add_affine(a: Projective, b: Affine) Projective {
        var t0 = a.x.mul(b.x);
        var t1 = a.y.mul(b.y);
        var t3 = b.x.add(b.y);
        var t4 = a.x.add(a.y);
        t3 = t3.mul(t4);
        t4 = t0.add(t1);
        t3 = t3.sub(t4);
        t4 = b.y.mul(a.z).add(a.y);
        var y3 = b.x.mul(a.z).add(a.x);
        var x3 = t0.dbl();
        t0 = x3.add(t0);
        var t2 = a.z.mul_small(21);
        var z3 = t1.add(t2);
        t1 = t1.sub(t2);
        y3 = y3.mul_small(21);
        x3 = t4.mul(y3);
        t2 = t3.mul(t1);
        x3 = t2.sub(x3);
        y3 = y3.mul(t0);
        t1 = t1.mul(z3);
        y3 = t1.add(y3);
        t0 = t0.mul(t3);
        z3 = z3.mul(t4).add(t0);
        return .{ .x = x3, .y = y3, .z = z3 };
    }

    /// Complete doubling, RCB15 algorithm 9 (a = 0, b3 = 21). Correct for every
    /// point including the identity.
    fn dbl(a: Projective) Projective {
        const t0 = a.y.sqr();
        var z3 = t0.mul_small(8);
        var t1 = a.y.mul(a.z);
        var t2 = a.z.sqr().mul_small(21);
        var x3 = t2.mul(z3);
        var y3 = t0.add(t2);
        z3 = t1.mul(z3);
        t1 = t2.dbl();
        t2 = t1.add(t2);
        const t0_reduced = t0.sub(t2);
        y3 = t0_reduced.mul(y3).add(x3);
        t1 = a.x.mul(a.y);
        x3 = t0_reduced.mul(t1).dbl();
        return .{ .x = x3, .y = y3, .z = z3 };
    }

    fn select(a: Projective, b: Projective, flag: u1) Projective {
        return .{
            .x = a.x.select(b.x, flag),
            .y = a.y.select(b.y, flag),
            .z = a.z.select(b.z, flag),
        };
    }
};

/// Scans a whole row and returns entry |digit| - 1, negated when digit < 0 (zero
/// when digit is 0). Memory access and branches do not depend on the digit.
pub fn lookup(row: *const [table.gen_row_size]Affine, digit: i8) Affine {
    const sign: u8 = @bitCast(digit >> 7);
    const magnitude: u8 = (@as(u8, @bitCast(digit)) ^ sign) -% sign;
    assert(magnitude <= table.gen_row_size);
    var result: Affine = .{ .x = Fe.zero, .y = Fe.zero };
    for (row, 1..) |entry, position| {
        const flag = ct.equal(magnitude, position);
        result.x = result.x.select(entry.x, flag);
        result.y = result.y.select(entry.y, flag);
    }
    result.y = result.y.select(result.y.neg(), @truncate(sign));
    return result;
}

/// Signed nibbles in [-8, 7] plus a final carry digit, so k = sum d_i 16^i.
/// Branch-free in k.
fn signed_nibbles(k: Scalar) [table.gen_row_count]i8 {
    var digits: [table.gen_row_count]i8 = undefined;
    var carry: u8 = 0;
    for (0..64) |index| {
        const limb = k.limbs[index / 16];
        const nibble: u8 = @as(u8, @truncate(limb >> @intCast(4 * (index % 16)))) & 0x0f;
        const value = nibble + carry;
        carry = (value + 8) >> 4;
        digits[index] = @intCast(@as(i16, value) - 16 * @as(i16, carry));
    }
    digits[64] = @intCast(carry);
    assert(carry <= 1);
    assert(digits.len == 65);
    return digits;
}

/// Affine form of a constant-time projective result. The variable-time inversion
/// runs on Z * blind, which is independent of the secret for a secret uniform blind.
fn to_affine_blinded(acc: Projective, blind: Fe) Affine {
    assert(!acc.z.is_zero());
    const z_inverse = if (blind.is_zero())
        acc.z.invert()
    else
        Fe.from_int(FieldInverse.invert(acc.z.mul(blind).to_int())).mul(blind);
    const point: Affine = .{
        .x = acc.x.mul(z_inverse).normalize(),
        .y = acc.y.mul(z_inverse).normalize(),
    };
    assert(on_curve(point));
    return point;
}

/// k G in constant time. Returns null only for k = 0. `blind` is a secret, uniformly
/// random field element: the final inversion runs in variable time on Z * blind,
/// which is independent of k, so its timing reveals nothing about k.
pub fn mul_generator_ct(k: Scalar, blind: Fe) ?Affine {
    const digits = signed_nibbles(k);
    var acc = Projective.identity;
    for (&table.gen_rows, digits) |*row, digit| {
        const sum = acc.add_affine(lookup(row, digit));
        acc = acc.select(sum, ct.nonzero(@as(u8, @bitCast(digit))));
    }
    if (k.is_zero()) return null;
    return to_affine_blinded(acc, blind);
}

/// [P, 2P, ..., 8P] in affine form with one shared inversion. P is public.
fn small_multiples_affine(base: Affine) [table.gen_row_size]Affine {
    var jacobian: [table.gen_row_size]Jacobian = undefined;
    jacobian[0] = Jacobian.from_affine(base);
    for (1..jacobian.len) |index| jacobian[index] = jacobian[index - 1].add_affine(base);
    // Prime order: iP for i <= 8 is never the identity.
    var prefix: [table.gen_row_size]Fe = undefined;
    var product = Fe.one;
    for (jacobian, &prefix) |entry, *slot| {
        assert(!entry.infinity);
        slot.* = product;
        product = product.mul(entry.z);
    }
    var inverse = Fe.from_int(FieldInverse.invert(product.to_int()));
    var multiples: [table.gen_row_size]Affine = undefined;
    var index: usize = jacobian.len;
    while (index > 0) {
        index -= 1;
        const z_inverse = inverse.mul(prefix[index]);
        inverse = inverse.mul(jacobian[index].z);
        const z_inverse_squared = z_inverse.sqr();
        multiples[index] = .{
            .x = jacobian[index].x.mul(z_inverse_squared).normalize(),
            .y = jacobian[index].y.mul(z_inverse_squared.mul(z_inverse)).normalize(),
        };
    }
    assert(multiples[0].x.equal(base.x));
    return multiples;
}

/// k P in constant time in k for a public curve point P (ECDH). Returns null only
/// for k = 0. The table of P multiples is built in variable time (P is public); the
/// digit loop uses complete formulas, full-row lookups, and no secret branches.
/// `blind` has the same role as in `mul_generator_ct`.
pub fn mul_ct(base: Affine, k: Scalar, blind: Fe) ?Affine {
    assert(on_curve(base));
    const multiples = small_multiples_affine(base);
    const digits = signed_nibbles(k);
    var acc = Projective.identity;
    var index: usize = digits.len;
    while (index > 0) {
        index -= 1;
        for (0..4) |_| acc = acc.dbl();
        const sum = acc.add_affine(lookup(&multiples, digits[index]));
        acc = acc.select(sum, ct.nonzero(@as(u8, @bitCast(digits[index]))));
    }
    if (k.is_zero()) return null;
    return to_affine_blinded(acc, blind);
}

/// ARM64 fused secp256k1 decompression and event-driven Strauss-Shamir double-scalar
/// multiplication (`g_factor * G + r_factor * R`).
const arm64_secp = struct {
    const is_macho = builtin.object_format == .macho;
    const sym_prefix = if (is_macho) "_" else "";
    const text_section = if (is_macho)
        ".section __TEXT,__text,regular,pure_instructions\n"
    else
        ".text\n";
    const hidden_dir = if (is_macho) ".private_extern " else ".hidden ";

    const gx_off = @offsetOf(Affine, "x");
    const gy_off = @offsetOf(Affine, "y");

    comptime {
        assert(@sizeOf(Fe) == 32);
        assert(@offsetOf(Fe, "limbs") == 0);
        assert(@sizeOf(Affine) == 64);
        assert((gx_off == 0 and gy_off == 32) or (gx_off == 32 and gy_off == 0));
        assert(r_window == 5 and r_table_size == 8);
    }

    const gx_lo_str = if (gx_off == 0) "#0" else "#32";
    const gx_hi_str = if (gx_off == 0) "#16" else "#48";
    const gy_lo_str = if (gy_off == 32) "#32" else "#0";
    const gy_hi_str = if (gy_off == 32) "#48" else "#16";

    const Event = extern struct {
        dbl_before: u8,
        /// bit 0: negate y, bit 1: is G table (else unified R table), bit 2: apply beta (G only).
        flags: u8,
        idx: u16,
        next_g_off: u32,
    };

    comptime {
        assert(@sizeOf(Event) == 8);
        assert(@offsetOf(Event, "next_g_off") == 4);
    }

    const WnafBits = struct {
        m0: u64 = 0,
        m1: u64 = 0,
        m2: u64 = 0,
        len: u32 = 0,
        digits: [32]u16 = undefined,
    };

    extern fn nf_secp256k1_decompress(x: *const [4]u64, odd_y: u32, out_y: *[4]u64) u32;
    extern fn nf_secp256k1_ecmul_ev3(
        r_point: *const [8]u64,
        g_odd: [*]const u8,
        events: [*]const Event,
        event_count: u32,
        tail_dbl: u32,
        beta_ptr: *const [4]u64,
        out_jac: *[12]u64,
    ) u32;

    fn decompress(x: Fe, y_odd: bool) ?Affine {
        const xn = x.normalize();
        var y_limbs: [4]u64 = undefined;
        if (nf_secp256k1_decompress(&xn.limbs, @intFromBool(y_odd), &y_limbs) == 0) {
            return null;
        }
        const point: Affine = .{ .x = xn, .y = .{ .limbs = y_limbs } };
        assert(on_curve(point));
        assert(point.y.is_odd() == y_odd);
        return point;
    }

    fn ctz_wnaf_fast(
        half: scalar_module.SignedHalf,
        comptime window: u4,
        comptime idx_offset: u16,
    ) WnafBits {
        assert(half.magnitude[3] == 0 and half.magnitude[2] <= 1);
        var out: WnafBits = .{};
        var w0: u64 = half.magnitude[0];
        var w1: u64 = half.magnitude[1];
        var w2: u64 = half.magnitude[2];
        var bit: u32 = 0;
        const mask: u32 = (@as(u32, 1) << window) - 1;
        const half_w: u32 = @as(u32, 1) << (window - 1);
        const full_w: u32 = @as(u32, 1) << window;
        const w_comp: u6 = @intCast(@as(u7, 64) - window);
        while (true) {
            if (w0 == 0) {
                if (w1 == 0) {
                    if (w2 == 0) break;
                    w0 = w2;
                    w2 = 0;
                    bit += 128;
                } else {
                    w0 = w1;
                    w1 = w2;
                    w2 = 0;
                    bit += 64;
                }
            }
            const tz: u6 = @intCast(@ctz(w0));
            if (tz != 0) {
                const rsh: u6 = @intCast(@as(u7, 64) - tz);
                w0 = (w0 >> tz) | (w1 << rsh);
                w1 = (w1 >> tz) | (w2 << rsh);
                w2 >>= tz;
                bit += tz;
            }
            const word: u32 = @as(u32, @truncate(w0)) & mask;
            var digit_neg = half.negative;
            var abs_d: u32 = word;
            if (word >= half_w) {
                abs_d = full_w - word;
                digit_neg = !digit_neg;
                const a0 = @addWithOverflow(w0, @as(u64, abs_d));
                w0 = a0[0];
                if (a0[1] != 0) {
                    const a1 = @addWithOverflow(w1, 1);
                    w1 = a1[0];
                    w2 += a1[1];
                }
            } else {
                w0 -= abs_d;
            }
            if (bit < 64) {
                out.m0 |= @as(u64, 1) << @intCast(bit);
            } else if (bit < 128) {
                out.m1 |= @as(u64, 1) << @intCast(bit - 64);
            } else out.m2 |= @as(u64, 1) << @intCast(bit - 128);
            assert(out.len < 32);
            const idx: u16 = @intCast((abs_d >> 1) + idx_offset);
            out.digits[out.len] = (idx << 1) | @as(u16, @intFromBool(digit_neg));
            out.len += 1;
            w0 = (w0 >> window) | (w1 << w_comp);
            w1 = (w1 >> window) | (w2 << w_comp);
            w2 >>= window;
            bit += window;
        }
        return out;
    }

    inline fn push_r_event(
        events: *[128]Event,
        count: *u32,
        dbl_b: *u8,
        packed_digit: u16,
    ) void {
        assert(count.* < 128);
        events[count.*] = .{
            .dbl_before = dbl_b.*,
            .flags = @truncate(packed_digit & 1),
            .idx = packed_digit >> 1,
            .next_g_off = 0,
        };
        dbl_b.* = 0;
        count.* += 1;
    }

    inline fn push_g_event(
        events: *[128]Event,
        count: *u32,
        last_g_ev: *i32,
        dbl_b: *u8,
        packed_digit: u16,
        base_flags: u8,
    ) void {
        assert(count.* < 128);
        const idx = packed_digit >> 1;
        events[count.*] = .{
            .dbl_before = dbl_b.*,
            .flags = base_flags | @as(u8, @truncate(packed_digit & 1)),
            .idx = idx,
            .next_g_off = 0,
        };
        if (count.* >= 2 and events[count.* - 2].next_g_off == 0) {
            events[count.* - 2].next_g_off = @as(u32, idx) << 6;
        } else if (last_g_ev.* >= 0) {
            events[@intCast(last_g_ev.*)].next_g_off = @as(u32, idx) << 6;
        }
        last_g_ev.* = @intCast(count.*);
        dbl_b.* = 0;
        count.* += 1;
    }

    inline fn emit_segment_events(
        base_bit: i32,
        masks: [4]u64,
        r1: *WnafBits,
        r2: *WnafBits,
        g1: *WnafBits,
        g2: *WnafBits,
        events: *[128]Event,
        count: *u32,
        prev_bit: *i32,
        last_g_ev: *i32,
    ) void {
        assert(base_bit == 0 or base_bit == 64 or base_bit == 128);
        var union_mask: u64 = masks[0] | masks[1] | masks[2] | masks[3];
        while (union_mask != 0) {
            const b_off: u6 = @intCast(63 - @clz(union_mask));
            const bit_mask: u64 = @as(u64, 1) << b_off;
            union_mask ^= bit_mask;
            const cur_bit: i32 = base_bit + b_off;
            var dbl_b: u8 = if (prev_bit.* < 0) 0 else @intCast(prev_bit.* - cur_bit);
            prev_bit.* = cur_bit;
            if ((masks[0] & bit_mask) != 0) {
                r1.len -= 1;
                push_r_event(events, count, &dbl_b, r1.digits[r1.len]);
            }
            if ((masks[1] & bit_mask) != 0) {
                r2.len -= 1;
                push_r_event(events, count, &dbl_b, r2.digits[r2.len]);
            }
            if ((masks[2] & bit_mask) != 0) {
                g1.len -= 1;
                push_g_event(events, count, last_g_ev, &dbl_b, g1.digits[g1.len], 2);
            }
            if ((masks[3] & bit_mask) != 0) {
                g2.len -= 1;
                push_g_event(events, count, last_g_ev, &dbl_b, g2.digits[g2.len], 6);
            }
        }
    }

    fn build_events_fast(
        g_halves: [2]scalar_module.SignedHalf,
        r_halves: [2]scalar_module.SignedHalf,
        events: *[128]Event,
    ) struct { count: u32, tail_dbl: u32 } {
        var r1 = ctz_wnaf_fast(r_halves[0], r_window, 0);
        var r2 = ctz_wnaf_fast(r_halves[1], r_window, r_table_size);
        var g1 = ctz_wnaf_fast(g_halves[0], table.g_window, 0);
        var g2 = ctz_wnaf_fast(g_halves[1], table.g_window, 0);

        var count: u32 = 0;
        var prev_bit: i32 = -1;
        var last_g_ev: i32 = -1;
        emit_segment_events(
            128,
            .{ r1.m2, r2.m2, g1.m2, g2.m2 },
            &r1,
            &r2,
            &g1,
            &g2,
            events,
            &count,
            &prev_bit,
            &last_g_ev,
        );
        emit_segment_events(
            64,
            .{ r1.m1, r2.m1, g1.m1, g2.m1 },
            &r1,
            &r2,
            &g1,
            &g2,
            events,
            &count,
            &prev_bit,
            &last_g_ev,
        );
        emit_segment_events(
            0,
            .{ r1.m0, r2.m0, g1.m0, g2.m0 },
            &r1,
            &r2,
            &g1,
            &g2,
            events,
            &count,
            &prev_bit,
            &last_g_ev,
        );
        assert(r1.len == 0 and r2.len == 0 and g1.len == 0 and g2.len == 0);
        return .{ .count = count, .tail_dbl = if (prev_bit > 0) @intCast(prev_bit) else 0 };
    }

    fn mul_double_var(g_factor: Scalar, r_factor: Scalar, r_point: Affine) Jacobian {
        assert(on_curve(r_point));
        const g_halves = scalar_module.split_lambda(g_factor);
        const r_halves = scalar_module.split_lambda(r_factor);
        var events: [128]Event = undefined;
        const ev = build_events_fast(g_halves, r_halves, &events);
        if (ev.count == 0) return Jacobian.identity;

        const rx = r_point.x.normalize().limbs;
        const ry = r_point.y.normalize().limbs;
        const r_pt: [8]u64 = .{ rx[0], rx[1], rx[2], rx[3], ry[0], ry[1], ry[2], ry[3] };
        const g_ptr: [*]const u8 = @ptrCast(&table.g_odd);
        var out_jac: [12]u64 = undefined;
        const is_inf = nf_secp256k1_ecmul_ev3(
            &r_pt,
            g_ptr,
            &events,
            ev.count,
            ev.tail_dbl,
            &beta.limbs,
            &out_jac,
        );
        if (is_inf != 0) return Jacobian.identity;
        const result: Jacobian = .{
            .x = .{ .limbs = out_jac[0..4].* },
            .y = .{ .limbs = out_jac[4..8].* },
            .z = .{ .limbs = out_jac[8..12].* },
            .infinity = false,
        };
        assert(!result.z.is_zero_fast());
        return result;
    }

    // 4x64 schoolbook multiplication: (x0..x3) * (x4..x7) -> (x8..x15).
    const mul_4x4 =
        \\  mul   x8,  x0, x4
        \\  mul   x9,  x1, x4
        \\  mul   x10, x2, x4
        \\  mul   x11, x3, x4
        \\  umulh x16, x0, x4
        \\  umulh x17, x1, x4
        \\  adds  x9,  x9,  x16
        \\  umulh x16, x2, x4
        \\  adcs  x10, x10, x17
        \\  umulh x12, x3, x4
        \\  adcs  x11, x11, x16
        \\  adc   x12, x12, xzr
        \\  mul   x16, x0, x5
        \\  mul   x17, x1, x5
        \\  adds  x9,  x9,  x16
        \\  mul   x16, x2, x5
        \\  adcs  x10, x10, x17
        \\  mul   x17, x3, x5
        \\  adcs  x11, x11, x16
        \\  adcs  x12, x12, x17
        \\  adc   x13, xzr, xzr
        \\  umulh x16, x0, x5
        \\  umulh x17, x1, x5
        \\  adds  x10, x10, x16
        \\  umulh x16, x2, x5
        \\  adcs  x11, x11, x17
        \\  umulh x17, x3, x5
        \\  adcs  x12, x12, x16
        \\  adc   x13, x13, x17
        \\  mul   x16, x0, x6
        \\  mul   x17, x1, x6
        \\  adds  x10, x10, x16
        \\  mul   x16, x2, x6
        \\  adcs  x11, x11, x17
        \\  mul   x17, x3, x6
        \\  adcs  x12, x12, x16
        \\  adcs  x13, x13, x17
        \\  adc   x14, xzr, xzr
        \\  umulh x16, x0, x6
        \\  umulh x17, x1, x6
        \\  adds  x11, x11, x16
        \\  umulh x16, x2, x6
        \\  adcs  x12, x12, x17
        \\  umulh x17, x3, x6
        \\  adcs  x13, x13, x16
        \\  adc   x14, x14, x17
        \\  mul   x16, x0, x7
        \\  mul   x17, x1, x7
        \\  adds  x11, x11, x16
        \\  mul   x16, x2, x7
        \\  adcs  x12, x12, x17
        \\  mul   x17, x3, x7
        \\  adcs  x13, x13, x16
        \\  adcs  x14, x14, x17
        \\  adc   x15, xzr, xzr
        \\  umulh x16, x0, x7
        \\  umulh x17, x1, x7
        \\  adds  x12, x12, x16
        \\  umulh x16, x2, x7
        \\  adcs  x13, x13, x17
        \\  umulh x17, x3, x7
        \\  adcs  x14, x14, x16
        \\  adc   x15, x15, x17
        \\
    ;

    // 4x64 squaring: (x0..x3)^2 -> (x8..x15).
    const sqr_4x4 =
        \\  mul   x9,  x0, x1
        \\  mul   x10, x0, x2
        \\  mul   x11, x0, x3
        \\  umulh x16, x0, x1
        \\  umulh x17, x0, x2
        \\  adds  x10, x10, x16
        \\  umulh x12, x0, x3
        \\  adcs  x11, x11, x17
        \\  adc   x12, x12, xzr
        \\  mul   x16, x1, x2
        \\  mul   x17, x1, x3
        \\  adds  x11, x11, x16
        \\  adcs  x12, x12, x17
        \\  adc   x13, xzr, xzr
        \\  umulh x16, x1, x2
        \\  umulh x17, x1, x3
        \\  adds  x12, x12, x16
        \\  adc   x13, x13, x17
        \\  mul   x16, x2, x3
        \\  umulh x14, x2, x3
        \\  adds  x13, x13, x16
        \\  adc   x14, x14, xzr
        \\  adds  x9,  x9,  x9
        \\  adcs  x10, x10, x10
        \\  adcs  x11, x11, x11
        \\  adcs  x12, x12, x12
        \\  adcs  x13, x13, x13
        \\  adcs  x14, x14, x14
        \\  adc   x15, xzr, xzr
        \\  mul   x8,  x0, x0
        \\  umulh x16, x0, x0
        \\  mul   x17, x1, x1
        \\  adds  x9,  x9,  x16
        \\  umulh x16, x1, x1
        \\  adcs  x10, x10, x17
        \\  mul   x17, x2, x2
        \\  adcs  x11, x11, x16
        \\  umulh x16, x2, x2
        \\  adcs  x12, x12, x17
        \\  mul   x17, x3, x3
        \\  adcs  x13, x13, x16
        \\  umulh x16, x3, x3
        \\  adcs  x14, x14, x17
        \\  adc   x15, x15, x16
        \\
    ;

    // High-first 4x64 squaring for repeated squarings (x2, x3 ready early after reduce_fast2).
    const sqr_4x4_hi =
        \\  mul   x13, x2, x3
        \\  umulh x14, x2, x3
        \\  mul   x16, x2, x2
        \\  umulh x17, x2, x2
        \\  mul   x4,  x3, x3
        \\  umulh x5,  x3, x3
        \\  mul   x9,  x0, x1
        \\  mul   x10, x0, x2
        \\  mul   x11, x0, x3
        \\  umulh x6,  x0, x1
        \\  umulh x7,  x0, x2
        \\  adds  x10, x10, x6
        \\  umulh x12, x0, x3
        \\  adcs  x11, x11, x7
        \\  adc   x12, x12, xzr
        \\  mul   x6,  x1, x2
        \\  mul   x7,  x1, x3
        \\  adds  x11, x11, x6
        \\  adcs  x12, x12, x7
        \\  adc   x6,  xzr, xzr
        \\  umulh x7,  x1, x2
        \\  adds  x12, x12, x7
        \\  umulh x7,  x1, x3
        \\  adc   x6,  x6,  x7
        \\  adds  x13, x13, x6
        \\  adc   x14, x14, xzr
        \\  adds  x9,  x9,  x9
        \\  adcs  x10, x10, x10
        \\  adcs  x11, x11, x11
        \\  adcs  x12, x12, x12
        \\  adcs  x13, x13, x13
        \\  adcs  x14, x14, x14
        \\  adc   x15, xzr, xzr
        \\  mul   x8,  x0, x0
        \\  umulh x6,  x0, x0
        \\  mul   x7,  x1, x1
        \\  adds  x9,  x9,  x6
        \\  umulh x6,  x1, x1
        \\  adcs  x10, x10, x7
        \\  adcs  x11, x11, x6
        \\  adcs  x12, x12, x16
        \\  adcs  x13, x13, x17
        \\  adcs  x14, x14, x4
        \\  adc   x15, x15, x5
        \\
    ;

    // Fast weak secp256k1 reduction (x8..x15 -> x0..x3) with x28 = 0x1000003D1.
    const reduce_fast2 =
        \\  mul   x16, x12, x28
        \\  mul   x17, x13, x28
        \\  adds  x8,  x8,  x16
        \\  mul   x16, x14, x28
        \\  adcs  x9,  x9,  x17
        \\  mul   x17, x15, x28
        \\  adcs  x10, x10, x16
        \\  adcs  x11, x11, x17
        \\  adc   x4,  xzr, xzr
        \\  umulh x16, x12, x28
        \\  umulh x17, x13, x28
        \\  adds  x9,  x9,  x16
        \\  umulh x16, x14, x28
        \\  adcs  x10, x10, x17
        \\  umulh x17, x15, x28
        \\  adcs  x11, x11, x16
        \\  adc   x4,  x4,  x17
        \\  mul   x16, x4,  x28
        \\  umulh x17, x4,  x28
        \\  adds  x0,  x8,  x16
        \\  adcs  x1,  x9,  x17
        \\  mov   x2,  x10
        \\  mov   x3,  x11
        \\  b.lo  9f
        \\  adcs  x2,  x2,  xzr
        \\  adcs  x3,  x3,  xzr
        \\  b.lo  9f
        \\  adds  x0,  x0,  x28
        \\  adc   x1,  x1,  xzr
        \\9:
        \\
    ;

    // Weak add/sub/half with 7-insn csel + 2^-31 rare-overflow branch.
    fn add_fast(comptime o: [4][]const u8, comptime b: [4][]const u8) []const u8 {
        return "  adds " ++ o[0] ++ ", " ++ o[0] ++ ", " ++ b[0] ++ "\n" ++
            "  adcs " ++ o[1] ++ ", " ++ o[1] ++ ", " ++ b[1] ++ "\n" ++
            "  adcs " ++ o[2] ++ ", " ++ o[2] ++ ", " ++ b[2] ++ "\n" ++
            "  adcs " ++ o[3] ++ ", " ++ o[3] ++ ", " ++ b[3] ++ "\n" ++
            "  csel x16, x28, xzr, hs\n" ++
            "  adds " ++ o[0] ++ ", " ++ o[0] ++ ", x16\n" ++
            "  b.hs 9f\n" ++
            "  b    8f\n" ++
            "9:\n" ++
            "  adcs " ++ o[1] ++ ", " ++ o[1] ++ ", xzr\n" ++
            "  adcs " ++ o[2] ++ ", " ++ o[2] ++ ", xzr\n" ++
            "  adcs " ++ o[3] ++ ", " ++ o[3] ++ ", xzr\n" ++
            "  csel x16, x28, xzr, hs\n" ++
            "  add  " ++ o[0] ++ ", " ++ o[0] ++ ", x16\n" ++
            "8:\n";
    }

    fn sub_fast(comptime o: [4][]const u8, comptime b: [4][]const u8) []const u8 {
        return "  subs " ++ o[0] ++ ", " ++ o[0] ++ ", " ++ b[0] ++ "\n" ++
            "  sbcs " ++ o[1] ++ ", " ++ o[1] ++ ", " ++ b[1] ++ "\n" ++
            "  sbcs " ++ o[2] ++ ", " ++ o[2] ++ ", " ++ b[2] ++ "\n" ++
            "  sbcs " ++ o[3] ++ ", " ++ o[3] ++ ", " ++ b[3] ++ "\n" ++
            "  csel x16, x28, xzr, lo\n" ++
            "  subs " ++ o[0] ++ ", " ++ o[0] ++ ", x16\n" ++
            "  b.lo 9f\n" ++
            "  b    8f\n" ++
            "9:\n" ++
            "  sbcs " ++ o[1] ++ ", " ++ o[1] ++ ", xzr\n" ++
            "  sbcs " ++ o[2] ++ ", " ++ o[2] ++ ", xzr\n" ++
            "  sbcs " ++ o[3] ++ ", " ++ o[3] ++ ", xzr\n" ++
            "  csel x16, x28, xzr, lo\n" ++
            "  sub  " ++ o[0] ++ ", " ++ o[0] ++ ", x16\n" ++
            "8:\n";
    }

    const half_bl_03 =
        \\  tst  x0, #1
        \\  csel x16, x28, xzr, ne
        \\  subs x0, x0, x16
        \\  sbcs x1, x1, xzr
        \\  sbcs x2, x2, xzr
        \\  sbcs x3, x3, xzr
        \\  csel x17, x16, xzr, hs
        \\  extr x0, x1, x0, #1
        \\  extr x1, x2, x1, #1
        \\  extr x2, x3, x2, #1
        \\  lsr  x3, x3, #1
        \\  orr  x3, x3, x17, lsl #63
        \\
    ;

    const ColdAsm = struct {
        hot: []const u8 = "",
        cold: []const u8 = "",
        id: usize = 0,
        pfx: []const u8,

        fn emit(comptime self: *ColdAsm, comptime s: []const u8) void {
            self.hot = self.hot ++ s;
        }

        fn reduce_cold(comptime self: *ColdAsm) void {
            const n = self.id;
            self.id += 1;
            const lbl = std.fmt.comptimePrint("L_sp_{s}_rc_{}", .{ self.pfx, n });
            const ret = std.fmt.comptimePrint("L_sp_{s}_rr_{}", .{ self.pfx, n });
            self.hot = self.hot ++
                \\  mul   x16, x12, x28
                \\  mul   x17, x13, x28
                \\  adds  x8,  x8,  x16
                \\  mul   x16, x14, x28
                \\  adcs  x9,  x9,  x17
                \\  mul   x17, x15, x28
                \\  adcs  x10, x10, x16
                \\  adcs  x11, x11, x17
                \\  adc   x4,  xzr, xzr
                \\  umulh x16, x12, x28
                \\  umulh x17, x13, x28
                \\  adds  x9,  x9,  x16
                \\  umulh x16, x14, x28
                \\  adcs  x10, x10, x17
                \\  umulh x17, x15, x28
                \\  adcs  x11, x11, x16
                \\  adc   x4,  x4,  x17
                \\  mul   x16, x4,  x28
                \\  umulh x17, x4,  x28
                \\  adds  x0,  x8,  x16
                \\  adcs  x1,  x9,  x17
                \\  mov   x2,  x10
                \\  mov   x3,  x11
                \\
            ++ "  b.hs " ++ lbl ++ "\n" ++ ret ++ ":\n";
            self.cold = self.cold ++ lbl ++ ":\n" ++
                \\  adcs  x2,  x2,  xzr
                \\  adcs  x3,  x3,  xzr
                \\  b.lo  1f
                \\  adds  x0,  x0,  x28
                \\  adc   x1,  x1,  xzr
                \\1:
                \\
            ++ "  b " ++ ret ++ "\n";
        }

        fn add_cold(
            comptime self: *ColdAsm,
            comptime d: [4][]const u8,
            comptime a: [4][]const u8,
            comptime b: [4][]const u8,
        ) void {
            const n = self.id;
            self.id += 1;
            const lbl = std.fmt.comptimePrint("L_sp_{s}_ac_{}", .{ self.pfx, n });
            const ret = std.fmt.comptimePrint("L_sp_{s}_ar_{}", .{ self.pfx, n });
            self.hot = self.hot ++
                "  adds " ++ d[0] ++ ", " ++ a[0] ++ ", " ++ b[0] ++ "\n" ++
                "  adcs " ++ d[1] ++ ", " ++ a[1] ++ ", " ++ b[1] ++ "\n" ++
                "  adcs " ++ d[2] ++ ", " ++ a[2] ++ ", " ++ b[2] ++ "\n" ++
                "  adcs " ++ d[3] ++ ", " ++ a[3] ++ ", " ++ b[3] ++ "\n" ++
                "  csel x16, x28, xzr, hs\n" ++
                "  adds " ++ d[0] ++ ", " ++ d[0] ++ ", x16\n" ++
                "  b.hs " ++ lbl ++ "\n" ++ ret ++ ":\n";
            self.cold = self.cold ++ lbl ++ ":\n" ++
                "  adcs " ++ d[1] ++ ", " ++ d[1] ++ ", xzr\n" ++
                "  adcs " ++ d[2] ++ ", " ++ d[2] ++ ", xzr\n" ++
                "  adcs " ++ d[3] ++ ", " ++ d[3] ++ ", xzr\n" ++
                "  csel x16, x28, xzr, hs\n" ++
                "  add  " ++ d[0] ++ ", " ++ d[0] ++ ", x16\n" ++
                "  b " ++ ret ++ "\n";
        }

        fn sub_cold(
            comptime self: *ColdAsm,
            comptime d: [4][]const u8,
            comptime a: [4][]const u8,
            comptime b: [4][]const u8,
        ) void {
            const n = self.id;
            self.id += 1;
            const lbl = std.fmt.comptimePrint("L_sp_{s}_sc_{}", .{ self.pfx, n });
            const ret = std.fmt.comptimePrint("L_sp_{s}_sr_{}", .{ self.pfx, n });
            self.hot = self.hot ++
                "  subs " ++ d[0] ++ ", " ++ a[0] ++ ", " ++ b[0] ++ "\n" ++
                "  sbcs " ++ d[1] ++ ", " ++ a[1] ++ ", " ++ b[1] ++ "\n" ++
                "  sbcs " ++ d[2] ++ ", " ++ a[2] ++ ", " ++ b[2] ++ "\n" ++
                "  sbcs " ++ d[3] ++ ", " ++ a[3] ++ ", " ++ b[3] ++ "\n" ++
                "  csel x16, x28, xzr, lo\n" ++
                "  subs " ++ d[0] ++ ", " ++ d[0] ++ ", x16\n" ++
                "  b.lo " ++ lbl ++ "\n" ++ ret ++ ":\n";
            self.cold = self.cold ++ lbl ++ ":\n" ++
                "  sbcs " ++ d[1] ++ ", " ++ d[1] ++ ", xzr\n" ++
                "  sbcs " ++ d[2] ++ ", " ++ d[2] ++ ", xzr\n" ++
                "  sbcs " ++ d[3] ++ ", " ++ d[3] ++ ", xzr\n" ++
                "  csel x16, x28, xzr, lo\n" ++
                "  sub  " ++ d[0] ++ ", " ++ d[0] ++ ", x16\n" ++
                "  b " ++ ret ++ "\n";
        }

        fn dbl_cold(
            comptime self: *ColdAsm,
            comptime d: [4][]const u8,
            comptime a: [4][]const u8,
        ) void {
            const n = self.id;
            self.id += 1;
            const lbl = std.fmt.comptimePrint("L_sp_{s}_dc_{}", .{ self.pfx, n });
            const ret = std.fmt.comptimePrint("L_sp_{s}_dr_{}", .{ self.pfx, n });
            self.hot = self.hot ++
                "  tst  " ++ a[3] ++ ", #0x8000000000000000\n" ++
                "  csel x16, x28, xzr, ne\n" ++
                "  extr " ++ d[3] ++ ", " ++ a[3] ++ ", " ++ a[2] ++ ", #63\n" ++
                "  extr " ++ d[2] ++ ", " ++ a[2] ++ ", " ++ a[1] ++ ", #63\n" ++
                "  extr " ++ d[1] ++ ", " ++ a[1] ++ ", " ++ a[0] ++ ", #63\n" ++
                "  lsl  " ++ d[0] ++ ", " ++ a[0] ++ ", #1\n" ++
                "  adds " ++ d[0] ++ ", " ++ d[0] ++ ", x16\n" ++
                "  b.hs " ++ lbl ++ "\n" ++ ret ++ ":\n";
            self.cold = self.cold ++ lbl ++ ":\n" ++
                "  adcs " ++ d[1] ++ ", " ++ d[1] ++ ", xzr\n" ++
                "  adcs " ++ d[2] ++ ", " ++ d[2] ++ ", xzr\n" ++
                "  adcs " ++ d[3] ++ ", " ++ d[3] ++ ", xzr\n" ++
                "  csel x16, x28, xzr, hs\n" ++
                "  add  " ++ d[0] ++ ", " ++ d[0] ++ ", x16\n" ++
                "  b " ++ ret ++ "\n";
        }
    };

    const r03 = [4][]const u8{ "x0", "x1", "x2", "x3" };
    const r47 = [4][]const u8{ "x4", "x5", "x6", "x7" };
    const rx1 = [4][]const u8{ "x19", "x20", "x21", "x22" };
    const ry1 = [4][]const u8{ "x23", "x24", "x25", "x26" };

    fn emit_dbl_top(comptime b: *ColdAsm) void {
        b.emit(
            \\.p2align 5
            \\L_sp_ec_dbl_n:
            \\  stp x23, x24, [sp, #128]
            \\  stp x25, x26, [sp, #144]
            \\  mov x0, x19
            \\  mov x1, x20
            \\  mov x2, x21
            \\  mov x3, x22
            \\
        ++ sqr_4x4);
        b.reduce_cold();
        b.emit("  mov x4, x0\n  mov x5, x1\n  mov x6, x2\n  mov x7, x3\n" ++ half_bl_03);
        b.add_cold(r03, r47, r03);
        b.emit(
            \\  stp x0, x1, [sp, #96]
            \\  stp x2, x3, [sp, #112]
            \\  mov x0, x23
            \\  mov x1, x24
            \\  mov x2, x25
            \\  mov x3, x26
            \\
        ++ sqr_4x4);
        b.reduce_cold();
        b.emit(
            \\  stp x0, x1, [sp, #32]
            \\  stp x2, x3, [sp, #48]
            \\  ldp x0, x1, [sp, #96]
            \\  ldp x2, x3, [sp, #112]
            \\
        ++ sqr_4x4);
        b.reduce_cold();
    }

    fn build_dbl_v5_asm() []const u8 {
        @setEvalBranchQuota(1_000_000);
        var b = ColdAsm{ .pfx = "dbl" };
        emit_dbl_top(&b);
        b.emit(
            \\  stp x0, x1, [sp, #64]
            \\  stp x2, x3, [sp, #80]
            \\  ldp x0, x1, [sp, #32]
            \\  ldp x2, x3, [sp, #48]
            \\  mov x4, x19
            \\  mov x5, x20
            \\  mov x6, x21
            \\  mov x7, x22
            \\
        ++ mul_4x4);
        b.reduce_cold();
        b.emit("  stp x0, x1, [sp, #160]\n  stp x2, x3, [sp, #176]\n");
        b.dbl_cold(r47, r03);
        b.emit(
            \\  stp x4, x5, [sp, #224]
            \\  stp x6, x7, [sp, #240]
            \\  ldp x0, x1, [sp, #32]
            \\  ldp x2, x3, [sp, #48]
            \\
        ++ sqr_4x4);
        b.reduce_cold();
        b.emit(
            \\  stp x0, x1, [sp, #192]
            \\  stp x2, x3, [sp, #208]
            \\  ldp x0, x1, [sp, #64]
            \\  ldp x2, x3, [sp, #80]
            \\  ldp x4, x5, [sp, #224]
            \\  ldp x6, x7, [sp, #240]
            \\
        );
        b.sub_cold(rx1, r03, r47);
        b.emit("  ldp x4, x5, [sp, #160]\n  ldp x6, x7, [sp, #176]\n");
        b.sub_cold(r03, r47, rx1);
        b.emit("  ldp x4, x5, [sp, #96]\n  ldp x6, x7, [sp, #112]\n" ++ mul_4x4);
        b.reduce_cold();
        b.emit("  ldp x4, x5, [sp, #192]\n  ldp x6, x7, [sp, #208]\n");
        b.sub_cold(ry1, r03, r47);
        b.emit(
            \\  ldp x0, x1, [sp, #128]
            \\  ldp x2, x3, [sp, #144]
            \\  tbnz w27, #1, L_sp_ec_dz1_cold
            \\  ldp x4, x5, [sp, #0]
            \\  ldp x6, x7, [sp, #16]
            \\
        ++ mul_4x4);
        b.reduce_cold();
        return b.hot ++
            \\L_sp_ec_dzs:
            \\  stp x0, x1, [sp, #0]
            \\  stp x2, x3, [sp, #16]
            \\  subs w29, w29, #1
            \\  b.ne L_sp_ec_dbl_n
            \\  ret
            \\L_sp_ec_dz1_cold:
            \\  and w27, w27, #~2
            \\  b L_sp_ec_dzs
            \\
        ++ b.cold;
    }

    fn emit_add_setup(comptime b: *ColdAsm) void {
        b.emit(
            \\.p2align 5
            \\L_sp_ec_add_r:
            \\  tbnz w27, #0, L_sp_ec_infr
            \\  ldp x0, x1, [sp, #0]
            \\  ldp x2, x3, [sp, #16]
            \\  b   L_sp_ec_addc
            \\.p2align 5
            \\L_sp_ec_add_g:
            \\  tbnz w27, #0, L_sp_ec_infg
            \\  ldp x0, x1, [sp, #0]
            \\  ldp x2, x3, [sp, #16]
            \\  ldp x4, x5, [sp, #256]
            \\  ldp x6, x7, [sp, #272]
            \\
        ++ mul_4x4);
        b.reduce_cold();
        b.emit("L_sp_ec_addc:\n  stp x0, x1, [sp, #64]\n  stp x2, x3, [sp, #80]\n" ++ sqr_4x4);
        b.reduce_cold();
        b.emit(
            \\  stp x0, x1, [sp, #32]
            \\  stp x2, x3, [sp, #48]
            \\  ldp x4, x5, [sp, #288]
            \\  ldp x6, x7, [sp, #304]
            \\
        ++ mul_4x4);
        b.reduce_cold();
        b.sub_cold(r03, r03, rx1);
        b.emit(
            \\  orr x16, x0, x1
            \\  orr x17, x2, x3
            \\  orr x16, x16, x17
            \\  cbz x16, L_sp_ec_ahz
            \\  mvn x16, x3
            \\  cbz x16, L_sp_ec_chkp
            \\L_sp_ec_ahok:
            \\  stp x0, x1, [sp, #96]
            \\  stp x2, x3, [sp, #112]
            \\
        );
    }

    fn emit_add_mid(comptime b: *ColdAsm) void {
        b.emit(
            \\  ldp x0, x1, [sp, #32]
            \\  ldp x2, x3, [sp, #48]
            \\  ldp x4, x5, [sp, #64]
            \\  ldp x6, x7, [sp, #80]
            \\
        ++ mul_4x4);
        b.reduce_cold();
        b.emit(
            \\  stp x0, x1, [sp, #64]
            \\  stp x2, x3, [sp, #80]
            \\  ldp x0, x1, [sp, #96]
            \\  ldp x2, x3, [sp, #112]
            \\
        ++ sqr_4x4);
        b.reduce_cold();
        b.emit(
            \\  stp x0, x1, [sp, #128]
            \\  stp x2, x3, [sp, #144]
            \\  ldp x0, x1, [sp, #64]
            \\  ldp x2, x3, [sp, #80]
            \\  ldp x4, x5, [sp, #320]
            \\  ldp x6, x7, [sp, #336]
            \\
        ++ mul_4x4);
        b.reduce_cold();
        b.sub_cold(r03, r03, ry1);
        b.emit(
            \\  stp x0, x1, [sp, #64]
            \\  stp x2, x3, [sp, #80]
            \\  ldp x0, x1, [sp, #128]
            \\  ldp x2, x3, [sp, #144]
            \\  ldp x4, x5, [sp, #96]
            \\  ldp x6, x7, [sp, #112]
            \\
        ++ mul_4x4);
        b.reduce_cold();
        b.emit(
            \\  stp x0, x1, [sp, #160]
            \\  stp x2, x3, [sp, #176]
            \\  ldp x0, x1, [sp, #64]
            \\  ldp x2, x3, [sp, #80]
            \\
        ++ sqr_4x4);
        b.reduce_cold();
    }

    fn build_add_v1_asm() []const u8 {
        @setEvalBranchQuota(1_000_000);
        var b = ColdAsm{ .pfx = "add" };
        emit_add_setup(&b);
        emit_add_mid(&b);
        b.emit(
            \\  stp x0, x1, [sp, #224]
            \\  stp x2, x3, [sp, #240]
            \\  ldp x0, x1, [sp, #128]
            \\  ldp x2, x3, [sp, #144]
            \\  mov x4, x19
            \\  mov x5, x20
            \\  mov x6, x21
            \\  mov x7, x22
            \\
        ++ mul_4x4);
        b.reduce_cold();
        b.emit("  stp x0, x1, [sp, #192]\n  stp x2, x3, [sp, #208]\n");
        b.dbl_cold(r03, r03);
        b.emit("  ldp x4, x5, [sp, #160]\n  ldp x6, x7, [sp, #176]\n");
        b.add_cold(r03, r03, r47);
        b.emit(
            \\  stp x0, x1, [sp, #128]
            \\  stp x2, x3, [sp, #144]
            \\  ldp x0, x1, [sp, #160]
            \\  ldp x2, x3, [sp, #176]
            \\  mov x4, x23
            \\  mov x5, x24
            \\  mov x6, x25
            \\  mov x7, x26
            \\
        ++ mul_4x4);
        b.reduce_cold();
        b.emit(
            \\  stp x0, x1, [sp, #160]
            \\  stp x2, x3, [sp, #176]
            \\  ldp x0, x1, [sp, #224]
            \\  ldp x2, x3, [sp, #240]
            \\  ldp x4, x5, [sp, #128]
            \\  ldp x6, x7, [sp, #144]
            \\
        );
        b.sub_cold(rx1, r03, r47);
        b.emit("  ldp x4, x5, [sp, #192]\n  ldp x6, x7, [sp, #208]\n");
        b.sub_cold(r03, r47, rx1);
        b.emit("  ldp x4, x5, [sp, #64]\n  ldp x6, x7, [sp, #80]\n" ++ mul_4x4);
        b.reduce_cold();
        b.emit("  ldp x4, x5, [sp, #160]\n  ldp x6, x7, [sp, #176]\n");
        b.sub_cold(ry1, r03, r47);
        b.emit(
            \\  ldp x0, x1, [sp, #0]
            \\  ldp x2, x3, [sp, #16]
            \\  ldp x4, x5, [sp, #96]
            \\  ldp x6, x7, [sp, #112]
            \\
        ++ mul_4x4);
        b.reduce_cold();
        return b.hot ++
            \\  stp x0, x1, [sp, #0]
            \\  stp x2, x3, [sp, #16]
            \\  and w27, w27, #~2
            \\  ret
            \\
        ++ b.cold;
    }

    const decompress_asm =
        text_section ++
        ".p2align 5\n" ++
        hidden_dir ++ sym_prefix ++ "nf_secp256k1_decompress\n" ++
        sym_prefix ++ "nf_secp256k1_decompress:\n" ++
        \\  sub sp, sp, #288
        \\  stp x19, x20, [sp, #208]
        \\  stp x21, x22, [sp, #224]
        \\  stp x23, x24, [sp, #240]
        \\  stp x25, x26, [sp, #256]
        \\  stp x27, x28, [sp, #272]
        \\  stp x2,  x30, [sp, #192]
        \\  mov w26, w1
        \\  movz x28, #0x03d1
        \\  movk x28, #0x0001, lsl #32
        \\  ldp x2, x3, [x0, #16]
        \\  ldp x0, x1, [x0]
        \\  mov x19, x0
        \\  mov x20, x1
        \\  mov x21, x2
        \\  mov x22, x3
        \\  mov w25, #1
        \\  bl  L_sp_dc_sqrn
        \\  mov x4, x19
        \\  mov x5, x20
        \\  mov x6, x21
        \\  mov x7, x22
        \\  bl  L_sp_dc_mul
        \\  adds x0, x0, #7
        \\  adcs x1, x1, xzr
        \\  adcs x2, x2, xzr
        \\  adcs x3, x3, xzr
        \\  b.lo L_sp_dc_r0
        \\  adds x0, x0, x28
        \\  adcs x1, x1, xzr
        \\  adcs x2, x2, xzr
        \\  adc  x3, x3, xzr
        \\L_sp_dc_r0:
        \\  adds x16, x0, x28
        \\  adcs x17, x1, xzr
        \\  adcs x14, x2, xzr
        \\  adcs x15, x3, xzr
        \\  csel x0, x16, x0, hs
        \\  csel x1, x17, x1, hs
        \\  csel x2, x14, x2, hs
        \\  csel x3, x15, x3, hs
        \\  stp x0, x1, [sp, #0]
        \\  stp x2, x3, [sp, #16]
        \\  mov w25, #1
        \\  bl  L_sp_dc_sqrn
        \\  ldp x4, x5, [sp, #0]
        \\  ldp x6, x7, [sp, #16]
        \\  bl  L_sp_dc_mul
        \\  stp x0, x1, [sp, #32]
        \\  stp x2, x3, [sp, #48]
        \\  mov w25, #1
        \\  bl  L_sp_dc_sqrn
        \\  ldp x4, x5, [sp, #0]
        \\  ldp x6, x7, [sp, #16]
        \\  bl  L_sp_dc_mul
        \\  stp x0, x1, [sp, #64]
        \\  stp x2, x3, [sp, #80]
        \\  mov w25, #3
        \\  bl  L_sp_dc_sqrn
        \\  ldp x4, x5, [sp, #64]
        \\  ldp x6, x7, [sp, #80]
        \\  bl  L_sp_dc_mul
        \\  mov w25, #3
        \\  bl  L_sp_dc_sqrn
        \\  ldp x4, x5, [sp, #64]
        \\  ldp x6, x7, [sp, #80]
        \\  bl  L_sp_dc_mul
        \\  mov w25, #2
        \\  bl  L_sp_dc_sqrn
        \\  ldp x4, x5, [sp, #32]
        \\  ldp x6, x7, [sp, #48]
        \\  bl  L_sp_dc_mul
        \\  stp x0, x1, [sp, #96]
        \\  stp x2, x3, [sp, #112]
        \\  mov w25, #11
        \\  bl  L_sp_dc_sqrn
        \\  ldp x4, x5, [sp, #96]
        \\  ldp x6, x7, [sp, #112]
        \\  bl  L_sp_dc_mul
        \\  stp x0, x1, [sp, #96]
        \\  stp x2, x3, [sp, #112]
        \\  mov w25, #22
        \\  bl  L_sp_dc_sqrn
        \\  ldp x4, x5, [sp, #96]
        \\  ldp x6, x7, [sp, #112]
        \\  bl  L_sp_dc_mul
        \\  stp x0, x1, [sp, #128]
        \\  stp x2, x3, [sp, #144]
        \\  mov w25, #44
        \\  bl  L_sp_dc_sqrn
        \\  ldp x4, x5, [sp, #128]
        \\  ldp x6, x7, [sp, #144]
        \\  bl  L_sp_dc_mul
        \\  stp x0, x1, [sp, #160]
        \\  stp x2, x3, [sp, #176]
        \\  mov w25, #88
        \\  bl  L_sp_dc_sqrn
        \\  ldp x4, x5, [sp, #160]
        \\  ldp x6, x7, [sp, #176]
        \\  bl  L_sp_dc_mul
        \\  mov w25, #44
        \\  bl  L_sp_dc_sqrn
        \\  ldp x4, x5, [sp, #128]
        \\  ldp x6, x7, [sp, #144]
        \\  bl  L_sp_dc_mul
        \\  mov w25, #3
        \\  bl  L_sp_dc_sqrn
        \\  ldp x4, x5, [sp, #64]
        \\  ldp x6, x7, [sp, #80]
        \\  bl  L_sp_dc_mul
        \\  mov w25, #23
        \\  bl  L_sp_dc_sqrn
        \\  ldp x4, x5, [sp, #96]
        \\  ldp x6, x7, [sp, #112]
        \\  bl  L_sp_dc_mul
        \\  mov w25, #6
        \\  bl  L_sp_dc_sqrn
        \\  ldp x4, x5, [sp, #32]
        \\  ldp x6, x7, [sp, #48]
        \\  bl  L_sp_dc_mul
        \\  mov w25, #2
        \\  bl  L_sp_dc_sqrn
        \\  adds x16, x0, x28
        \\  adcs x17, x1, xzr
        \\  adcs x14, x2, xzr
        \\  adcs x15, x3, xzr
        \\  csel x19, x16, x0, hs
        \\  csel x20, x17, x1, hs
        \\  csel x21, x14, x2, hs
        \\  csel x22, x15, x3, hs
        \\  mov x0, x19
        \\  mov x1, x20
        \\  mov x2, x21
        \\  mov x3, x22
        \\  mov w25, #1
        \\  bl  L_sp_dc_sqrn
        \\  adds x16, x0, x28
        \\  adcs x17, x1, xzr
        \\  adcs x14, x2, xzr
        \\  adcs x15, x3, xzr
        \\  csel x0, x16, x0, hs
        \\  csel x1, x17, x1, hs
        \\  csel x2, x14, x2, hs
        \\  csel x3, x15, x3, hs
        \\  ldp x4, x5, [sp, #0]
        \\  ldp x6, x7, [sp, #16]
        \\  eor x8, x0, x4
        \\  eor x9, x1, x5
        \\  orr x8, x8, x9
        \\  eor x9, x2, x6
        \\  eor x10, x3, x7
        \\  orr x8, x8, x9
        \\  orr x8, x8, x10
        \\  cbnz x8, L_sp_dc_fail
        \\  and x8, x19, #1
        \\  eor w8, w8, w26
        \\  cbz w8, L_sp_dc_store
        \\  orr x9, x19, x20
        \\  orr x10, x21, x22
        \\  orr x9, x9, x10
        \\  cbz x9, L_sp_dc_store
        \\  mvn x16, x28
        \\  add x16, x16, #1
        \\  mov x17, #-1
        \\  subs x19, x16, x19
        \\  sbcs x20, x17, x20
        \\  sbcs x21, x17, x21
        \\  sbc  x22, x17, x22
        \\L_sp_dc_store:
        \\  ldr x8, [sp, #192]
        \\  stp x19, x20, [x8]
        \\  stp x21, x22, [x8, #16]
        \\  mov w0, #1
        \\  b   L_sp_dc_ret
        \\L_sp_dc_fail:
        \\  mov w0, #0
        \\L_sp_dc_ret:
        \\  ldr x30, [sp, #200]
        \\  ldp x19, x20, [sp, #208]
        \\  ldp x21, x22, [sp, #224]
        \\  ldp x23, x24, [sp, #240]
        \\  ldp x25, x26, [sp, #256]
        \\  ldp x27, x28, [sp, #272]
        \\  add sp, sp, #288
        \\  ret
        \\.p2align 5
        \\L_sp_dc_sqrn:
        \\
        ++ sqr_4x4_hi ++ reduce_fast2 ++
        \\  subs w25, w25, #1
        \\  b.ne L_sp_dc_sqrn
        \\  ret
        \\.p2align 5
        \\L_sp_dc_mul:
        \\
        ++ mul_4x4 ++ reduce_fast2 ++
        \\  ret
        \\
        ;

    const ecmul_ev3_asm =
        text_section ++
        ".p2align 5\n" ++
        hidden_dir ++ sym_prefix ++ "nf_secp256k1_ecmul_ev3\n" ++
        sym_prefix ++ "nf_secp256k1_ecmul_ev3:\n" ++
        \\  sub sp, sp, #1536
        \\  stp x19, x20, [sp, #416]
        \\  stp x21, x22, [sp, #432]
        \\  stp x23, x24, [sp, #448]
        \\  stp x25, x26, [sp, #464]
        \\  stp x27, x28, [sp, #480]
        \\  stp x29, x30, [sp, #496]
        \\  movz x28, #0x03d1
        \\  movk x28, #0x0001, lsl #32
        \\  stp x1, x2, [sp, #352]
        \\  add x8, x2, x3, lsl #3
        \\  stp x8, x4, [sp, #368]
        \\  stp x6, x5, [sp, #384]
        \\  ldp x19, x20, [x0]
        \\  ldp x21, x22, [x0, #16]
        \\  ldp x23, x24, [x0, #32]
        \\  ldp x25, x26, [x0, #48]
        \\  stp x19, x20, [sp, #288]
        \\  stp x21, x22, [sp, #304]
        \\  stp x23, x24, [sp, #320]
        \\  stp x25, x26, [sp, #336]
        \\  mov x0, x19
        \\  mov x1, x20
        \\  mov x2, x21
        \\  mov x3, x22
        \\  bl  L_sp_ec_sqr
        \\  stp x0, x1, [sp, #32]
        \\  stp x2, x3, [sp, #48]
        \\
        ++ half_bl_03 ++
        \\  ldp x4, x5, [sp, #32]
        \\  ldp x6, x7, [sp, #48]
        \\
        ++ add_fast(.{ "x0", "x1", "x2", "x3" }, .{ "x4", "x5", "x6", "x7" }) ++
        \\  stp x0, x1, [sp, #32]
        \\  stp x2, x3, [sp, #48]
        \\  mov x0, x23
        \\  mov x1, x24
        \\  mov x2, x25
        \\  mov x3, x26
        \\  bl  L_sp_ec_sqr
        \\  stp x0, x1, [sp, #64]
        \\  stp x2, x3, [sp, #80]
        \\  mov x4, x19
        \\  mov x5, x20
        \\  mov x6, x21
        \\  mov x7, x22
        \\  bl  L_sp_ec_mul
        \\  stp x0, x1, [sp, #96]
        \\  stp x2, x3, [sp, #112]
        \\  add x8, sp, #512
        \\  stp x0, x1, [x8]
        \\  stp x2, x3, [x8, #16]
        \\  mov x19, x0
        \\  mov x20, x1
        \\  mov x21, x2
        \\  mov x22, x3
        \\  ldp x0, x1, [sp, #64]
        \\  ldp x2, x3, [sp, #80]
        \\  bl  L_sp_ec_sqr
        \\  stp x0, x1, [sp, #128]
        \\  stp x2, x3, [sp, #144]
        \\  add x8, sp, #512
        \\  stp x0, x1, [x8, #32]
        \\  stp x2, x3, [x8, #48]
        \\  mov x23, x0
        \\  mov x24, x1
        \\  mov x25, x2
        \\  mov x26, x3
        \\  ldp x0, x1, [sp, #32]
        \\  ldp x2, x3, [sp, #48]
        \\  bl  L_sp_ec_sqr
        \\  ldp x4, x5, [sp, #96]
        \\  ldp x6, x7, [sp, #112]
        \\
        ++ sub_fast(.{ "x0", "x1", "x2", "x3" }, .{ "x4", "x5", "x6", "x7" }) ++
        sub_fast(.{ "x0", "x1", "x2", "x3" }, .{ "x4", "x5", "x6", "x7" }) ++
        \\  stp x0, x1, [sp, #288]
        \\  stp x2, x3, [sp, #304]
        \\  mov x4, x0
        \\  mov x5, x1
        \\  mov x6, x2
        \\  mov x7, x3
        \\  ldp x0, x1, [sp, #96]
        \\  ldp x2, x3, [sp, #112]
        \\
        ++ sub_fast(.{ "x0", "x1", "x2", "x3" }, .{ "x4", "x5", "x6", "x7" }) ++
        \\  ldp x4, x5, [sp, #32]
        \\  ldp x6, x7, [sp, #48]
        \\  bl  L_sp_ec_mul
        \\  ldp x4, x5, [sp, #128]
        \\  ldp x6, x7, [sp, #144]
        \\
        ++ sub_fast(.{ "x0", "x1", "x2", "x3" }, .{ "x4", "x5", "x6", "x7" }) ++
        \\  stp x0, x1, [sp, #256]
        \\  stp x2, x3, [sp, #272]
        \\  mov w27, #1
        \\L_sp_ec_ofwd:
        \\  ldp x0, x1, [sp, #288]
        \\  ldp x2, x3, [sp, #304]
        \\
        ++ sub_fast(.{ "x0", "x1", "x2", "x3" }, .{ "x19", "x20", "x21", "x22" }) ++
        \\  stp x0, x1, [sp, #32]
        \\  stp x2, x3, [sp, #48]
        \\  add x4, sp, #1024
        \\  add x4, x4, x27, lsl #5
        \\  stp x0, x1, [x4]
        \\  stp x2, x3, [x4, #16]
        \\  bl  L_sp_ec_sqr
        \\  stp x0, x1, [sp, #64]
        \\  stp x2, x3, [sp, #80]
        \\  ldp x4, x5, [sp, #32]
        \\  ldp x6, x7, [sp, #48]
        \\  bl  L_sp_ec_mul
        \\  stp x0, x1, [sp, #96]
        \\  stp x2, x3, [sp, #112]
        \\  mov x0, x19
        \\  mov x1, x20
        \\  mov x2, x21
        \\  mov x3, x22
        \\  ldp x4, x5, [sp, #64]
        \\  ldp x6, x7, [sp, #80]
        \\  bl  L_sp_ec_mul
        \\  stp x0, x1, [sp, #128]
        \\  stp x2, x3, [sp, #144]
        \\  ldp x0, x1, [sp, #256]
        \\  ldp x2, x3, [sp, #272]
        \\
        ++ sub_fast(.{ "x0", "x1", "x2", "x3" }, .{ "x23", "x24", "x25", "x26" }) ++
        \\  stp x0, x1, [sp, #32]
        \\  stp x2, x3, [sp, #48]
        \\  bl  L_sp_ec_sqr
        \\  ldp x4, x5, [sp, #96]
        \\  ldp x6, x7, [sp, #112]
        \\
        ++ sub_fast(.{ "x0", "x1", "x2", "x3" }, .{ "x4", "x5", "x6", "x7" }) ++
        \\  ldp x4, x5, [sp, #128]
        \\  ldp x6, x7, [sp, #144]
        \\
        ++ sub_fast(.{ "x0", "x1", "x2", "x3" }, .{ "x4", "x5", "x6", "x7" }) ++
        sub_fast(.{ "x0", "x1", "x2", "x3" }, .{ "x4", "x5", "x6", "x7" }) ++
        \\  mov x19, x0
        \\  mov x20, x1
        \\  mov x21, x2
        \\  mov x22, x3
        \\  ldp x0, x1, [sp, #128]
        \\  ldp x2, x3, [sp, #144]
        \\
        ++ sub_fast(.{ "x0", "x1", "x2", "x3" }, .{ "x19", "x20", "x21", "x22" }) ++
        \\  ldp x4, x5, [sp, #32]
        \\  ldp x6, x7, [sp, #48]
        \\  bl  L_sp_ec_mul
        \\  stp x0, x1, [sp, #64]
        \\  stp x2, x3, [sp, #80]
        \\  mov x0, x23
        \\  mov x1, x24
        \\  mov x2, x25
        \\  mov x3, x26
        \\  ldp x4, x5, [sp, #96]
        \\  ldp x6, x7, [sp, #112]
        \\  bl  L_sp_ec_mul
        \\  mov x4, x0
        \\  mov x5, x1
        \\  mov x6, x2
        \\  mov x7, x3
        \\  ldp x0, x1, [sp, #64]
        \\  ldp x2, x3, [sp, #80]
        \\
        ++ sub_fast(.{ "x0", "x1", "x2", "x3" }, .{ "x4", "x5", "x6", "x7" }) ++
        \\  mov x23, x0
        \\  mov x24, x1
        \\  mov x25, x2
        \\  mov x26, x3
        \\  add x4, sp, #512
        \\  add x4, x4, x27, lsl #6
        \\  stp x19, x20, [x4]
        \\  stp x21, x22, [x4, #16]
        \\  stp x23, x24, [x4, #32]
        \\  stp x25, x26, [x4, #48]
        \\  cmp w27, #7
        \\  b.eq L_sp_ec_ofwd_end
        \\  ldp x0, x1, [sp, #128]
        \\  ldp x2, x3, [sp, #144]
        \\  ldp x4, x5, [sp, #96]
        \\  ldp x6, x7, [sp, #112]
        \\
        ++ add_fast(.{ "x0", "x1", "x2", "x3" }, .{ "x4", "x5", "x6", "x7" }) ++
        \\  stp x0, x1, [sp, #288]
        \\  stp x2, x3, [sp, #304]
        \\  ldp x0, x1, [sp, #256]
        \\  ldp x2, x3, [sp, #272]
        \\  ldp x4, x5, [sp, #96]
        \\  ldp x6, x7, [sp, #112]
        \\  bl  L_sp_ec_mul
        \\  stp x0, x1, [sp, #256]
        \\  stp x2, x3, [sp, #272]
        \\  add w27, w27, #1
        \\  b   L_sp_ec_ofwd
        \\L_sp_ec_ofwd_end:
        \\  mov x19, #1
        \\  mov x20, #0
        \\  mov x21, #0
        \\  mov x22, #0
        \\  mov w27, #7
        \\L_sp_ec_obwd:
        \\  add x8, sp, #1024
        \\  add x8, x8, x27, lsl #5
        \\  ldp x4, x5, [x8]
        \\  ldp x6, x7, [x8, #16]
        \\  mov x0, x19
        \\  mov x1, x20
        \\  mov x2, x21
        \\  mov x3, x22
        \\  bl  L_sp_ec_mul
        \\  mov x19, x0
        \\  mov x20, x1
        \\  mov x21, x2
        \\  mov x22, x3
        \\  bl  L_sp_ec_sqr
        \\  stp x0, x1, [sp, #32]
        \\  stp x2, x3, [sp, #48]
        \\  mov x4, x19
        \\  mov x5, x20
        \\  mov x6, x21
        \\  mov x7, x22
        \\  bl  L_sp_ec_mul
        \\  stp x0, x1, [sp, #64]
        \\  stp x2, x3, [sp, #80]
        \\  sub w27, w27, #1
        \\  add x8, sp, #512
        \\  add x8, x8, x27, lsl #6
        \\  ldp x0, x1, [x8]
        \\  ldp x2, x3, [x8, #16]
        \\  ldp x4, x5, [sp, #32]
        \\  ldp x6, x7, [sp, #48]
        \\  bl  L_sp_ec_mul
        \\  add x8, sp, #512
        \\  add x8, x8, x27, lsl #6
        \\  stp x0, x1, [x8]
        \\  stp x2, x3, [x8, #16]
        \\  ldp x0, x1, [x8, #32]
        \\  ldp x2, x3, [x8, #48]
        \\  ldp x4, x5, [sp, #64]
        \\  ldp x6, x7, [sp, #80]
        \\  bl  L_sp_ec_mul
        \\  add x8, sp, #512
        \\  add x8, x8, x27, lsl #6
        \\  stp x0, x1, [x8, #32]
        \\  stp x2, x3, [x8, #48]
        \\  cbnz w27, L_sp_ec_obwd
        \\  mov x0, x19
        \\  mov x1, x20
        \\  mov x2, x21
        \\  mov x3, x22
        \\  ldp x4, x5, [sp, #320]
        \\  ldp x6, x7, [sp, #336]
        \\  bl  L_sp_ec_mul
        \\  stp x0, x1, [sp, #256]
        \\  stp x2, x3, [sp, #272]
        \\  mov w27, #0
        \\L_sp_ec_obeta:
        \\  add x8, sp, #512
        \\  add x8, x8, x27, lsl #6
        \\  ldp x0, x1, [x8]
        \\  ldp x2, x3, [x8, #16]
        \\  ldr x9, [sp, #392]
        \\  ldp x4, x5, [x9]
        \\  ldp x6, x7, [x9, #16]
        \\  bl  L_sp_ec_mul
        \\  add x8, sp, #512
        \\  add x8, x8, x27, lsl #6
        \\  add x9, x8, #512
        \\  stp x0, x1, [x9]
        \\  stp x2, x3, [x9, #16]
        \\  ldp x0, x1, [x8, #32]
        \\  ldp x2, x3, [x8, #48]
        \\  stp x0, x1, [x9, #32]
        \\  stp x2, x3, [x9, #48]
        \\  add w27, w27, #1
        \\  cmp w27, #8
        \\  b.ne L_sp_ec_obeta
        \\  mov w27, #1
        \\.p2align 5
        \\L_sp_ec_loop:
        \\  ldp x0, x1, [sp, #360]
        \\  cmp x0, x1
        \\  b.eq L_sp_ec_tail
        \\  ldr x2, [x0], #8
        \\  str x0, [sp, #360]
        \\  ldr x4, [sp, #352]
        \\  add x4, x4, x2, lsr #32
        \\  prfm pldl1keep, [x4]
        \\  and w29, w2, #0xff
        \\  cbz w29, L_sp_ec_nodbl
        \\  tbnz w27, #0, L_sp_ec_nodbl
        \\  str x2, [sp, #400]
        \\  bl  L_sp_ec_dbl_n
        \\  ldr x2, [sp, #400]
        \\L_sp_ec_nodbl:
        \\  ubfx x4, x2, #16, #16
        \\  ubfx w9, w2, #8, #8
        \\  tbnz w9, #1, L_sp_ec_isg
        \\  add x5, sp, #512
        \\  add x4, x5, x4, lsl #6
        \\  ldp x5, x6, [x4]
        \\  ldp x7, x8, [x4, #16]
        \\  stp x5, x6, [sp, #288]
        \\  stp x7, x8, [sp, #304]
        \\  ldp x0, x1, [x4, #32]
        \\  ldp x2, x3, [x4, #48]
        \\  adds x5, x0, x28
        \\  adcs x6, x1, xzr
        \\  adcs x7, x2, xzr
        \\  adcs x8, x3, xzr
        \\  csel x0, x5, x0, hs
        \\  csel x1, x6, x1, hs
        \\  csel x2, x7, x2, hs
        \\  csel x3, x8, x3, hs
        \\  mvn x16, x28
        \\  add x16, x16, #1
        \\  mov x17, #-1
        \\  subs x5, x16, x0
        \\  sbcs x6, x17, x1
        \\  sbcs x7, x17, x2
        \\  sbc  x8, x17, x3
        \\  tst w9, #1
        \\  csel x0, x5, x0, ne
        \\  csel x1, x6, x1, ne
        \\  csel x2, x7, x2, ne
        \\  csel x3, x8, x3, ne
        \\  stp x0, x1, [sp, #320]
        \\  stp x2, x3, [sp, #336]
        \\  bl  L_sp_ec_add_r
        \\  b   L_sp_ec_loop
        \\L_sp_ec_isg:
        \\  ldr x5, [sp, #352]
        \\  add x4, x5, x4, lsl #6
        \\  stp x4, x9, [sp, #400]
        \\  ldp x0, x1, [x4, 
        ++ gx_lo_str ++ "]\n" ++
        \\  ldp x2, x3, [x4, 
        ++ gx_hi_str ++ "]\n" ++
        \\  tbz w9, #2, L_sp_ec_gxb
        \\  ldr x8, [sp, #392]
        \\  ldp x4, x5, [x8]
        \\  ldp x6, x7, [x8, #16]
        \\  bl  L_sp_ec_mul
        \\L_sp_ec_gxb:
        \\  stp x0, x1, [sp, #288]
        \\  stp x2, x3, [sp, #304]
        \\  ldp x4, x9, [sp, #400]
        \\  ldp x0, x1, [x4, 
        ++ gy_lo_str ++ "]\n" ++
        \\  ldp x2, x3, [x4, 
        ++ gy_hi_str ++ "]\n" ++
        \\  mvn x16, x28
        \\  add x16, x16, #1
        \\  mov x17, #-1
        \\  subs x5, x16, x0
        \\  sbcs x6, x17, x1
        \\  sbcs x7, x17, x2
        \\  sbc  x8, x17, x3
        \\  tst w9, #1
        \\  csel x0, x5, x0, ne
        \\  csel x1, x6, x1, ne
        \\  csel x2, x7, x2, ne
        \\  csel x3, x8, x3, ne
        \\  stp x0, x1, [sp, #320]
        \\  stp x2, x3, [sp, #336]
        \\  bl  L_sp_ec_add_g
        \\  b   L_sp_ec_loop
        \\L_sp_ec_tail:
        \\  tbnz w27, #0, L_sp_ec_inf
        \\  ldr w29, [sp, #376]
        \\  cbz w29, L_sp_ec_fin
        \\  bl  L_sp_ec_dbl_n
        \\L_sp_ec_fin:
        \\  ldp x0, x1, [sp, #0]
        \\  ldp x2, x3, [sp, #16]
        \\  ldp x4, x5, [sp, #256]
        \\  ldp x6, x7, [sp, #272]
        \\  bl  L_sp_ec_mul
        \\  ldr x8, [sp, #384]
        \\  stp x19, x20, [x8]
        \\  stp x21, x22, [x8, #16]
        \\  stp x23, x24, [x8, #32]
        \\  stp x25, x26, [x8, #48]
        \\  stp x0,  x1,  [x8, #64]
        \\  stp x2,  x3,  [x8, #80]
        \\  mov w0, #0
        \\  b   L_sp_ec_ret
        \\L_sp_ec_inf:
        \\  mov w0, #1
        \\L_sp_ec_ret:
        \\  ldp x19, x20, [sp, #416]
        \\  ldp x21, x22, [sp, #432]
        \\  ldp x23, x24, [sp, #448]
        \\  ldp x25, x26, [sp, #464]
        \\  ldp x27, x28, [sp, #480]
        \\  ldp x29, x30, [sp, #496]
        \\  add sp, sp, #1536
        \\  ret
        \\
        ++ build_dbl_v5_asm() ++ build_add_v1_asm() ++
        \\L_sp_ec_infr:
        \\  ldp x19, x20, [sp, #288]
        \\  ldp x21, x22, [sp, #304]
        \\  ldp x23, x24, [sp, #320]
        \\  ldp x25, x26, [sp, #336]
        \\  mov x0, #1
        \\  stp x0,  xzr, [sp, #0]
        \\  stp xzr, xzr, [sp, #16]
        \\  mov w27, #2
        \\  ret
        \\L_sp_ec_infg:
        \\  ldp x0, x1, [sp, #256]
        \\  ldp x2, x3, [sp, #272]
        \\
        ++ sqr_4x4 ++ reduce_fast2 ++
        \\  stp x0, x1, [sp, #32]
        \\  stp x2, x3, [sp, #48]
        \\  ldp x4, x5, [sp, #288]
        \\  ldp x6, x7, [sp, #304]
        \\
        ++ mul_4x4 ++ reduce_fast2 ++
        \\  mov x19, x0
        \\  mov x20, x1
        \\  mov x21, x2
        \\  mov x22, x3
        \\  ldp x0, x1, [sp, #32]
        \\  ldp x2, x3, [sp, #48]
        \\  ldp x4, x5, [sp, #256]
        \\  ldp x6, x7, [sp, #272]
        \\
        ++ mul_4x4 ++ reduce_fast2 ++
        \\  ldp x4, x5, [sp, #320]
        \\  ldp x6, x7, [sp, #336]
        \\
        ++ mul_4x4 ++ reduce_fast2 ++
        \\  mov x23, x0
        \\  mov x24, x1
        \\  mov x25, x2
        \\  mov x26, x3
        \\  mov x0, #1
        \\  stp x0,  xzr, [sp, #0]
        \\  stp xzr, xzr, [sp, #16]
        \\  mov w27, #2
        \\  ret
        \\L_sp_ec_chkp:
        \\  adds x16, x0, x28
        \\  adcs x17, x1, xzr
        \\  orr  x16, x16, x17
        \\  adcs x17, x2, xzr
        \\  orr  x16, x16, x17
        \\  adcs x17, x3, xzr
        \\  orr  x16, x16, x17
        \\  cbnz x16, L_sp_ec_ahok
        \\L_sp_ec_ahz:
        \\  ldp x0, x1, [sp, #32]
        \\  ldp x2, x3, [sp, #48]
        \\  ldp x4, x5, [sp, #64]
        \\  ldp x6, x7, [sp, #80]
        \\
        ++ mul_4x4 ++ reduce_fast2 ++
        \\  ldp x4, x5, [sp, #320]
        \\  ldp x6, x7, [sp, #336]
        \\
        ++ mul_4x4 ++ reduce_fast2 ++
        sub_fast(.{ "x0", "x1", "x2", "x3" }, .{ "x23", "x24", "x25", "x26" }) ++
        \\  orr x16, x0, x1
        \\  orr x17, x2, x3
        \\  orr x16, x16, x17
        \\  cbz x16, L_sp_ec_adbl
        \\  adds x16, x0, x28
        \\  adcs x17, x1, xzr
        \\  orr  x16, x16, x17
        \\  adcs x17, x2, xzr
        \\  orr  x16, x16, x17
        \\  adcs x17, x3, xzr
        \\  orr  x16, x16, x17
        \\  cbz x16, L_sp_ec_adbl
        \\  mov w27, #1
        \\  ret
        \\L_sp_ec_adbl:
        \\  mov w29, #1
        \\  b   L_sp_ec_dbl_n
        \\.p2align 5
        \\L_sp_ec_sqr:
        \\
        ++ sqr_4x4 ++ reduce_fast2 ++
        \\  ret
        \\.p2align 5
        \\L_sp_ec_mul:
        \\
        ++ mul_4x4 ++ reduce_fast2 ++
        \\  ret
        \\
        ;

    comptime {
        if (builtin.cpu.arch == .aarch64) {
            asm (decompress_asm ++ ecmul_ev3_asm);
        }
    }
};
