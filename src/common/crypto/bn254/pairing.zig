//! Optimal ate pairing on bn254.
//!
//! Miller loop over the NAF of 6x + 2 with the G2 accumulator in homogeneous
//! projective coordinates, so line functions need no inversions (Costello,
//! Lange, Naehrig, "Faster pairing computations on curves with high-degree
//! twists"). The twist is D-type, so each line is sparse in Fp12 at positions
//! (0, 3, 4). Pairs are processed in lockstep chunks so one Fp12 squaring per
//! loop step serves every pair, and all chunks share a single final
//! exponentiation (easy part, then the Fuentes-Castaneda et al. hard part).

const std = @import("std");
const assert = std.debug.assert;
const fp = @import("fp.zig");
const Fp = fp.Fp;
const Fp2 = @import("fp2.zig").Fp2;
const Fp12 = @import("fp12.zig").Fp12;
const g1 = @import("g1.zig");
const g2 = @import("g2.zig");
const G1Affine = g1.G1Affine;
const G2Affine = g2.G2Affine;
const arm64_asm = @import("arm64_asm.zig");

/// Signed binary digits of 6x + 2, least significant first.
const ate_loop_naf = [65]i2{
    0,  0, 0, 1,  0, 1, 0, -1, 0,  0, -1, 0,  0, 0,  1, 0, 0, -1, 0, -1, 0, 0,
    0,  1, 0, -1, 0, 0, 0, 0,  -1, 0, 0,  1,  0, -1, 0, 0, 1, 0,  0, 0,  0, 0,
    -1, 0, 0, -1, 0, 1, 0, -1, 0,  0, 0,  -1, 0, -1, 0, 0, 0, 1,  0, 1,  1,
};

comptime {
    @setEvalBranchQuota(10_000);
    var ate: i128 = 0;
    for (0..ate_loop_naf.len) |index| {
        ate += @as(i128, ate_loop_naf[index]) << @intCast(index);
    }
    assert(ate == 6 * @as(i128, fp.curve_x) + 2);
    // Verify the 16-multiplication addition chain for fp.curve_x = 0x44e992b44a6909f1.
    const c_10: u64 = 2;
    const c_100: u64 = 4;
    const c_1000: u64 = 8;
    const c_10001: u64 = 17;
    const c_10011: u64 = c_10 + c_10001;
    const c_10100: u64 = 1 + c_10011;
    const c_11001: u64 = c_1000 + c_10001;
    const c_100111: u64 = c_10011 + c_10100;
    const c_101001: u64 = c_10 + c_100111;
    var acc: u64 = ((c_10001 << 7) + c_100 + c_11001);
    acc = (acc << 7) + c_11001;
    acc = (acc << 8) + c_101001 + c_10;
    acc = (acc << 6) + c_10001;
    acc = (acc << 8) + c_101001;
    acc = (acc << 6) + c_101001;
    acc = (acc << 10) + c_100111;
    acc = (acc << 6) + c_101001 + c_1000;
    assert(acc == fp.curve_x);
}

/// Pairs processed in lockstep per Miller loop; bounds the stack state.
pub const chunk_pairs_max = 8;

/// G2 accumulator in homogeneous projective coordinates (x / z, y / z).
const Accumulator = struct {
    x: Fp2,
    y: Fp2,
    z: Fp2,

    fn to_jacobian(a: Accumulator) g2.G2 {
        if (a.z.is_zero()) return g2.G2.infinity;
        return .{ .x = a.x.mul(a.z), .y = a.y.mul(a.z.square()), .z = a.z };
    }
};

/// Line coefficients before scaling by the G1 point: l = c0 yP + c1 xP w + c2 v w.
const Line = struct { c0: Fp2, c1: Fp2, c2: Fp2 };

fn double_step(state: *Accumulator, degenerate: *bool) Line {
    const a = state.x.mul(state.y).half();
    const b = state.y.square();
    const c = state.z.square();
    const e = g2.twist_b.mul(c.double().add(c));
    const f = e.double().add(e);
    const g = b.add(f).half();
    const h = state.y.add(state.z).square().sub(b.add(c));
    const i = e.sub(b);
    const j = state.x.square();
    state.x = a.mul(b.sub(f));
    state.y = if (comptime arm64_asm.supported)
        arm64_asm.fp2_sqr_sub_3sqr(&g, &e)
    else blk: {
        const e_squared = e.square();
        break :blk g.square().sub(e_squared.double().add(e_squared));
    };
    state.z = b.mul(h);
    if (state.z.is_zero()) degenerate.* = true;
    return .{ .c0 = h.neg(), .c1 = j.double().add(j), .c2 = i };
}

fn add_step(state: *Accumulator, q: G2Affine, degenerate: *bool) Line {
    assert(!q.is_infinity);
    const theta = state.y.sub(q.y.mul(state.z));
    const lambda = state.x.sub(q.x.mul(state.z));
    const c = theta.square();
    const d = lambda.square();
    const e = lambda.mul(d);
    const f = state.z.mul(c);
    const g = state.x.mul(d);
    const h = e.add(f).sub(g.double());
    state.x = lambda.mul(h);
    state.y = if (comptime arm64_asm.supported) blk: {
        const gh = g.sub(h);
        break :blk arm64_asm.fp2_mul_sub(&theta, &gh, &e, &state.y);
    } else theta.mul(g.sub(h)).sub(e.mul(state.y));
    state.z = state.z.mul(e);
    if (state.z.is_zero()) degenerate.* = true;
    const j = if (comptime arm64_asm.supported)
        arm64_asm.fp2_mul_sub(&theta, &q.x, &lambda, &q.y)
    else
        theta.mul(q.x).sub(lambda.mul(q.y));
    return .{ .c0 = lambda, .c1 = theta.neg(), .c2 = j };
}

fn evaluate_into(f: *Fp12, line: *const Line, p: G1Affine) void {
    const d0 = line.c0.mul_by_fp(p.y);
    const d3 = line.c1.mul_by_fp(p.x);
    Fp12.mul_by_034_into(f, f, &d0, &d3, &line.c2);
}

fn evaluate_batch_into(
    f: *Fp12,
    lines: []const Line,
    g1_points: []const G1Affine,
    is_first: bool,
) void {
    assert(lines.len == g1_points.len);
    var index: usize = 0;
    while (index + 1 < lines.len) : (index += 2) {
        const l0 = &lines[index];
        const l1 = &lines[index + 1];
        const p0 = g1_points[index];
        const p1 = g1_points[index + 1];
        const a0 = l0.c0.mul_by_fp(p0.y);
        const a3 = l0.c1.mul_by_fp(p0.x);
        const b0 = l1.c0.mul_by_fp(p1.y);
        const b3 = l1.c1.mul_by_fp(p1.x);
        if (is_first and index == 0) {
            Fp12.mul_lines_into(f, &a0, &a3, &l0.c2, &b0, &b3, &l1.c2);
        } else {
            var pair: Fp12 = undefined;
            Fp12.mul_lines_into(&pair, &a0, &a3, &l0.c2, &b0, &b3, &l1.c2);
            Fp12.mul_by_01234_into(f, f, &pair);
        }
    }
    if (index < lines.len) {
        evaluate_into(f, &lines[index], g1_points[index]);
    }
}

fn verify_chunk_subgroups(
    g2_points: []const G2Affine,
    states: []const Accumulator,
    degenerate: []const bool,
) error{PointNotInSubgroup}!void {
    for (g2_points, 0..) |q, index| {
        const ok = if (degenerate[index])
            g2.is_in_subgroup(q)
        else
            g2.is_in_subgroup_from_six_x_plus_two(q, states[index].to_jacobian());
        if (!ok) return error.PointNotInSubgroup;
    }
}

fn miller_loop_impl(
    g1_points: []const G1Affine,
    g2_points: []const G2Affine,
    comptime check_subgroup: bool,
) error{PointNotInSubgroup}!Fp12 {
    assert(g1_points.len == g2_points.len);
    assert(g1_points.len <= chunk_pairs_max);
    var states: [chunk_pairs_max]Accumulator = undefined;
    var negated: [chunk_pairs_max]G2Affine = undefined;
    var degenerate: [chunk_pairs_max]bool = @splat(false);
    var lines: [chunk_pairs_max]Line = undefined;
    for (g1_points, g2_points, 0..) |p, q, index| {
        assert(!p.is_infinity and !q.is_infinity);
        states[index] = .{ .x = q.x, .y = q.y, .z = Fp2.one };
        negated[index] = q.neg();
    }
    var f = Fp12.one;
    var bit_index: u32 = ate_loop_naf.len - 1;
    while (bit_index > 0) {
        bit_index -= 1;
        const is_first = bit_index == ate_loop_naf.len - 2;
        if (!is_first) Fp12.square_into(&f, &f);
        for (0..g1_points.len) |index| {
            lines[index] = double_step(&states[index], &degenerate[index]);
        }
        evaluate_batch_into(&f, lines[0..g1_points.len], g1_points, is_first);
        const digit = ate_loop_naf[bit_index];
        if (digit == 0) continue;
        for (g2_points, 0..) |q, index| {
            const addend = if (digit == 1) q else negated[index];
            lines[index] = add_step(&states[index], addend, &degenerate[index]);
        }
        evaluate_batch_into(&f, lines[0..g1_points.len], g1_points, false);
    }
    if (check_subgroup) {
        try verify_chunk_subgroups(
            g2_points,
            states[0..g1_points.len],
            degenerate[0..g1_points.len],
        );
    }
    for (g1_points, g2_points, 0..) |p, q, index| {
        const q1 = g2.psi_affine(q);
        const q2 = g2.psi_affine(q1).neg();
        const l1 = add_step(&states[index], q1, &degenerate[index]);
        const l2 = add_step(&states[index], q2, &degenerate[index]);
        const a0 = l1.c0.mul_by_fp(p.y);
        const a3 = l1.c1.mul_by_fp(p.x);
        const b0 = l2.c0.mul_by_fp(p.y);
        const b3 = l2.c1.mul_by_fp(p.x);
        var pair: Fp12 = undefined;
        Fp12.mul_lines_into(&pair, &a0, &a3, &l1.c2, &b0, &b3, &l2.c2);
        Fp12.mul_by_01234_into(&f, &f, &pair);
    }
    return f;
}

/// Miller loop product over up to `chunk_pairs_max` pairs, none at infinity.
pub fn miller_loop(g1_points: []const G1Affine, g2_points: []const G2Affine) Fp12 {
    return miller_loop_impl(g1_points, g2_points, false) catch unreachable;
}

/// Miller loop that also verifies G2 subgroup membership from the `[6x + 2] Q` state.
pub fn miller_loop_checked(
    g1_points: []const G1Affine,
    g2_points: []const G2Affine,
) error{PointNotInSubgroup}!Fp12 {
    return miller_loop_impl(g1_points, g2_points, true);
}

inline fn cyclotomic_square_n_in_place(value: *Fp12, comptime count: u32) void {
    for (0..count) |_| Fp12.cyclotomic_square_into(value, value);
}

/// f^x for f in the cyclotomic subgroup via a 16-mul addition chain (vs 23 in NAF).
fn cyclotomic_pow_x_into(out: *Fp12, f: *const Fp12) void {
    var x_10: Fp12 = undefined;
    var x_100: Fp12 = undefined;
    var x_1000: Fp12 = undefined;
    var x_10000: Fp12 = undefined;
    var x_10001: Fp12 = undefined;
    var x_10011: Fp12 = undefined;
    var x_10100: Fp12 = undefined;
    var x_11001: Fp12 = undefined;
    var x_100111: Fp12 = undefined;
    var x_101001: Fp12 = undefined;
    Fp12.cyclotomic_square_into(&x_10, f);
    Fp12.cyclotomic_square_into(&x_100, &x_10);
    Fp12.cyclotomic_square_into(&x_1000, &x_100);
    Fp12.cyclotomic_square_into(&x_10000, &x_1000);
    Fp12.mul_into(&x_10001, f, &x_10000);
    Fp12.mul_into(&x_10011, &x_10, &x_10001);
    Fp12.mul_into(&x_10100, f, &x_10011);
    Fp12.mul_into(&x_11001, &x_1000, &x_10001);
    Fp12.mul_into(&x_100111, &x_10011, &x_10100);
    Fp12.mul_into(&x_101001, &x_10, &x_100111);
    out.* = x_10001;
    cyclotomic_square_n_in_place(out, 7);
    Fp12.mul_into(out, out, &x_100);
    Fp12.mul_into(out, out, &x_11001);
    cyclotomic_square_n_in_place(out, 7);
    Fp12.mul_into(out, out, &x_11001);
    cyclotomic_square_n_in_place(out, 8);
    Fp12.mul_into(out, out, &x_101001);
    Fp12.mul_into(out, out, &x_10);
    cyclotomic_square_n_in_place(out, 6);
    Fp12.mul_into(out, out, &x_10001);
    cyclotomic_square_n_in_place(out, 8);
    Fp12.mul_into(out, out, &x_101001);
    cyclotomic_square_n_in_place(out, 6);
    Fp12.mul_into(out, out, &x_101001);
    cyclotomic_square_n_in_place(out, 10);
    Fp12.mul_into(out, out, &x_100111);
    cyclotomic_square_n_in_place(out, 6);
    Fp12.mul_into(out, out, &x_101001);
    Fp12.mul_into(out, out, &x_1000);
}

fn cyclotomic_pow_negative_x_into(out: *Fp12, f: *const Fp12) void {
    cyclotomic_pow_x_into(out, f);
    out.c1 = out.c1.neg();
}

/// f^((p^12 - 1) / r): easy part f^((p^6 - 1)(p^2 + 1)), then the hard part
/// f^(2x (6x^2 + 3x + 1) (p^4 - p^2 + 1) / r) (Fuentes-Castaneda et al.), a
/// fixed power coprime to r, so the result is 1 exactly when the pairing is.
pub fn final_exponentiation(f: Fp12) Fp12 {
    const f_inverse = f.inverse();
    assert(!f_inverse.c0.is_zero() or !f_inverse.c1.is_zero());
    const f_conj = f.conjugate();
    var t: Fp12 = undefined;
    Fp12.mul_into(&t, &f_conj, &f_inverse);
    const t_frob2 = t.frobenius(2);
    var r: Fp12 = undefined;
    Fp12.mul_into(&r, &t_frob2, &t);
    var y0: Fp12 = undefined;
    var y1: Fp12 = undefined;
    var y2: Fp12 = undefined;
    var y3: Fp12 = undefined;
    var y4: Fp12 = undefined;
    var y5: Fp12 = undefined;
    var y6: Fp12 = undefined;
    var y7: Fp12 = undefined;
    var y8: Fp12 = undefined;
    var y9: Fp12 = undefined;
    var y10: Fp12 = undefined;
    var y11: Fp12 = undefined;
    var y13: Fp12 = undefined;
    var y14: Fp12 = undefined;
    cyclotomic_pow_negative_x_into(&y0, &r);
    Fp12.cyclotomic_square_into(&y1, &y0);
    Fp12.cyclotomic_square_into(&y2, &y1);
    Fp12.mul_into(&y3, &y2, &y1);
    cyclotomic_pow_negative_x_into(&y4, &y3);
    Fp12.cyclotomic_square_into(&y5, &y4);
    cyclotomic_pow_x_into(&y6, &y5);
    Fp12.mul_into(&y7, &y6, &y4);
    y3.c1 = y3.c1.neg();
    Fp12.mul_into(&y8, &y7, &y3);
    Fp12.mul_into(&y9, &y8, &y1);
    Fp12.mul_into(&y10, &y8, &y4);
    Fp12.mul_into(&y11, &y10, &r);
    const y9_frob1 = y9.frobenius(1);
    Fp12.mul_into(&y13, &y9_frob1, &y11);
    const y8_frob2 = y8.frobenius(2);
    Fp12.mul_into(&y14, &y8_frob2, &y13);
    r.c1 = r.c1.neg();
    var y15: Fp12 = undefined;
    Fp12.mul_into(&y15, &r, &y9);
    const y15_frob3 = y15.frobenius(3);
    var y16: Fp12 = undefined;
    Fp12.mul_into(&y16, &y15_frob3, &y14);
    return y16;
}

/// Full reduced pairing e(P, Q); identity when either input is at infinity.
pub fn pairing(p: G1Affine, q: G2Affine) Fp12 {
    if (p.is_infinity or q.is_infinity) return Fp12.one;
    const g1_points = [1]G1Affine{p};
    const g2_points = [1]G2Affine{q};
    const result = final_exponentiation(miller_loop(&g1_points, &g2_points));
    assert(!result.c0.is_zero() or !result.c1.is_zero());
    return result;
}

/// Accumulates Miller loops over many pairs in chunks, then exponentiates once.
pub const Checker = struct {
    product: Fp12 = Fp12.one,
    g1_points: [chunk_pairs_max]G1Affine = undefined,
    g2_points: [chunk_pairs_max]G2Affine = undefined,
    pending: u32 = 0,

    /// Adds a validated pair (on curve, G2 in subgroup); pairs with infinity skip.
    pub fn push(checker: *Checker, p: G1Affine, q: G2Affine) void {
        assert(p.is_on_curve() and q.is_on_curve());
        if (p.is_infinity or q.is_infinity) return;
        assert(checker.pending < chunk_pairs_max);
        checker.g1_points[checker.pending] = p;
        checker.g2_points[checker.pending] = q;
        checker.pending += 1;
        if (checker.pending == chunk_pairs_max) checker.flush();
    }

    fn flush(checker: *Checker) void {
        assert(checker.pending <= chunk_pairs_max);
        if (checker.pending == 0) return;
        const count = checker.pending;
        const loop = miller_loop(checker.g1_points[0..count], checker.g2_points[0..count]);
        if (checker.product.is_one()) {
            checker.product = loop;
        } else {
            Fp12.mul_into(&checker.product, &checker.product, &loop);
        }
        checker.pending = 0;
    }

    /// True when the product of all pushed pairings is 1.
    pub fn finish(checker: *Checker) bool {
        checker.flush();
        assert(checker.pending == 0);
        if (checker.product.is_one()) return true;
        return final_exponentiation(checker.product).is_one();
    }

    /// Adds an on-curve pair whose G2 subgroup check is deferred to the Miller loop.
    pub fn push_checked(
        checker: *Checker,
        p: G1Affine,
        q: G2Affine,
    ) error{PointNotInSubgroup}!void {
        assert(p.is_on_curve() and q.is_on_curve());
        if (p.is_infinity or q.is_infinity) return;
        assert(checker.pending < chunk_pairs_max);
        checker.g1_points[checker.pending] = p;
        checker.g2_points[checker.pending] = q;
        checker.pending += 1;
        if (checker.pending == chunk_pairs_max) try checker.flush_checked();
    }

    fn flush_checked(checker: *Checker) error{PointNotInSubgroup}!void {
        assert(checker.pending <= chunk_pairs_max);
        if (checker.pending == 0) return;
        const count = checker.pending;
        const loop = try miller_loop_checked(
            checker.g1_points[0..count],
            checker.g2_points[0..count],
        );
        if (checker.product.is_one()) {
            checker.product = loop;
        } else {
            Fp12.mul_into(&checker.product, &checker.product, &loop);
        }
        checker.pending = 0;
    }

    /// Verifies deferred G2 subgroups and returns whether the pairing product is 1.
    pub fn finish_checked(checker: *Checker) error{PointNotInSubgroup}!bool {
        try checker.flush_checked();
        assert(checker.pending == 0);
        if (checker.product.is_one()) return true;
        return final_exponentiation(checker.product).is_one();
    }
};

const testing = std.testing;
const Prng = @import("../../../testing/prng.zig").Prng;
const G1 = g1.G1;
const G2 = g2.G2;

test "pairing: bilinearity e(aP, bQ) = e(P, Q)^(ab)" {
    var prng = Prng.init(0xb111);
    const base = pairing(g1.generator, g2.generator);
    try testing.expect(!base.is_one());
    // Order r: e(P, Q)^r = 1.
    try testing.expect(base.pow(fp.r).is_one());
    for (0..2) |_| {
        const a = prng.int(u256) % fp.r;
        const b = prng.int(u256) % fp.r;
        const pa = g1.mul(G1.from_affine(g1.generator), a).to_affine();
        const qb = G2.from_affine(g2.generator).mul(b).to_affine();
        const ab: u256 = @intCast((@as(u512, a) * b) % fp.r);
        try testing.expect(pairing(pa, qb).eql(base.pow(ab)));
        const pab = g1.mul(G1.from_affine(g1.generator), ab).to_affine();
        try testing.expect(pairing(pab, g2.generator).eql(pairing(pa, qb)));
    }
}

test "pairing: multi-pairing check over chunks" {
    var prng = Prng.init(0xc4ec);
    var checker: Checker = .{};
    // sum of a_i b_i = 0 across 11 pairs (more than one chunk).
    var total: u512 = 0;
    for (0..10) |_| {
        const a = prng.int(u256) % fp.r;
        const b = prng.int(u256) % fp.r;
        total = (total + @as(u512, a) * b) % fp.r;
        const pa = g1.mul(G1.from_affine(g1.generator), a).to_affine();
        checker.push(pa, G2.from_affine(g2.generator).mul(b).to_affine());
    }
    var failing = checker;
    const minus: u256 = @intCast((fp.r - total) % fp.r);
    const closing = g1.mul(G1.from_affine(g1.generator), minus).to_affine();
    checker.push(closing, g2.generator);
    try testing.expect(checker.finish());
    failing.push(closing.neg(), g2.generator);
    try testing.expect(!failing.finish());
}
