//! Variable-time modular inversion by the Bernstein-Yang "safegcd" divstep method,
//! generic over the modulus width (used by secp256k1 and `montgomery.Field.inverse`).
//!
//! Only for public inputs: the number of outer iterations depends on the value.
//! Batches of 62 divsteps run on the low 64 bits of (f, g) (`divsteps_var`, after
//! libsecp256k1's modinv64_divsteps_62_var: zero runs skipped with ctz, several low bits
//! of g cleared per multiply); the resulting 2x2 transition matrix is then applied to the
//! full values in signed 62-bit limbs. With f0 = m and g0 = x, the invariants f = d x, g = e x
//! (mod m) hold throughout, and the loop ends at g = 0, f = +-1, so x^-1 = +-d.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;

const limb_bits = 62;
const limb_mask: u64 = (1 << limb_bits) - 1;

const Matrix = struct { u: i64, v: i64, q: i64, r: i64 };

pub fn Modulus(comptime Int: type, comptime modulus: Int) type {
    comptime assert(modulus & 1 == 1);
    comptime assert(@typeInfo(Int).int.signedness == .unsigned);
    const bits = @typeInfo(Int).int.bits;
    return struct {
        /// 62-bit limbs with headroom for the sign and |d|, |e| < 2m.
        const limb_count = (bits + 3 + limb_bits - 1) / limb_bits;
        /// Divsteps are bounded by (49 bits + 57) / 17 (Bernstein-Yang theorem 11.2).
        const batch_count_max = ((49 * bits + 57) / 17 + limb_bits - 1) / limb_bits + 1;
        const Signed62 = [limb_count]i64;
        // Rounded up to whole words: odd widths (i318) generate much slower code.
        const Wide = @Int(.signed, (limb_bits * limb_count + 8 + 63) / 64 * 64);
        const m_limbs = to_signed62(modulus);
        /// m^-1 mod 2^62 by Newton iteration.
        const m_inverse_62: u64 = blk: {
            var inverse: u64 = 1;
            for (0..6) |_| inverse *%= 2 -% @as(u64, @truncate(modulus)) *% inverse;
            assert(inverse *% @as(u64, @truncate(modulus)) == 1);
            break :blk inverse & limb_mask;
        };
        const m_limbs_u64: [4]u64 = if (Int == u256) @bitCast(modulus) else .{ 0, 0, 0, 0 };
        const m_neg_inv_64: u64 = blk: {
            var inverse: u64 = 1;
            for (0..6) |_| inverse *%= 2 -% @as(u64, @truncate(modulus)) *% inverse;
            assert(inverse *% @as(u64, @truncate(modulus)) == 1);
            break :blk 0 -% inverse;
        };

        /// x^-1 mod m for x in [1, m), in variable time; zero maps to zero.
        pub fn invert(x: Int) Int {
            assert(x < modulus);
            if (x == 0) return 0;
            if (comptime builtin.cpu.arch == .aarch64 and Int == u256) {
                return invert_arm64(x);
            }
            var f: Signed62 = m_limbs;
            var g: Signed62 = to_signed62(x);
            var d: Signed62 = @splat(0);
            var e: Signed62 = to_signed62(1);
            var delta: i64 = 1;
            var len: usize = limb_count;
            var batches: u32 = 0;
            while (true) : (batches += 1) {
                assert(batches < batch_count_max);
                const low_f = low_bits_len(&f, len);
                const low_g = low_bits_len(&g, len);
                const matrix = divsteps_var(&delta, low_f, low_g);
                update_fg_len(&f, &g, matrix, len);
                while (len > 1 and (f[len - 1] == 0 or f[len - 1] == -1) and
                    (g[len - 1] == 0 or g[len - 1] == -1))
                {
                    f[len - 2] += f[len - 1] << limb_bits;
                    g[len - 2] += g[len - 1] << limb_bits;
                    len -= 1;
                }
                if (is_zero_len(&g, len)) {
                    update_d_only(&d, &e, matrix);
                    break;
                }
                if (batches == 0) {
                    update_de_first(&d, &e, matrix);
                } else {
                    update_de(&d, &e, matrix);
                }
            }
            // f = +-1 because gcd(x, m) = 1.
            const sign_negative = f[len - 1] < 0;
            assert(f[0] == 1 or f[0] == -1 or f[0] == limb_mask);
            const inverse = reduce(&d, sign_negative);
            assert(mul_mod(inverse, x) == 1);
            return inverse;
        }

        fn invert_arm64(x: u256) u256 {
            assert(x > 0 and x < modulus);
            const x_limbs: [4]u64 = @bitCast(x);
            var out_limbs: [4]u64 = undefined;
            if (comptime modulus == secp256k1_modulus) {
                arm64_bingcd.nf_safegcd_inv_secp256k1_p(
                    &x_limbs,
                    &m_limbs_u64,
                    m_neg_inv_64,
                    &out_limbs,
                );
            } else {
                arm64_bingcd.nf_safegcd_inv_u256(
                    &x_limbs,
                    &m_limbs_u64,
                    m_neg_inv_64,
                    &out_limbs,
                );
            }
            const inverse: u256 = @bitCast(out_limbs);
            assert(mul_mod(inverse, x) == 1);
            return inverse;
        }

        /// Bit length k of the modulus and Barrett's mu = floor(2^2k / m).
        const modulus_bits = bits - @clz(modulus);
        const Barrett = @Int(.unsigned, (2 * modulus_bits + 2 + 63) / 64 * 64);
        const barrett_mu: Barrett = (@as(Barrett, 1) << (2 * modulus_bits)) / modulus;

        /// a * b mod m for a, b < m by Barrett reduction (HAC 14.42, base 2) with mu fixed at
        /// comptime: `invert`'s safe-build self-check. LLVM lowers a wide `%` to a bit-serial
        /// loop of about 70k instructions at 256 bits, on every inversion of an ecrecover.
        fn mul_mod(a: Int, b: Int) Int {
            assert(a < modulus and b < modulus);
            // Wrapping operations cannot wrap: x < 2^2k, q1 * mu < 2^(2k + 2) fits `Barrett`,
            // and q3 <= floor(x / m), so x - q3 m is in [0, 3m) (HAC 14.42).
            const x: Barrett = @as(Barrett, @intCast(a)) *% @as(Barrett, @intCast(b));
            const q1 = x >> (modulus_bits - 1);
            const q3 = (q1 *% barrett_mu) >> (modulus_bits + 1);
            var remainder = x -% q3 *% modulus;
            var rounds: u32 = 0;
            while (remainder >= modulus) : (rounds += 1) {
                assert(rounds < 2);
                remainder -= modulus;
            }
            return @intCast(remainder);
        }

        fn update_de(d: *Signed62, e: *Signed62, t: Matrix) void {
            var cd: i128 = @as(i128, t.u) * d[0] + @as(i128, t.v) * e[0];
            var ce: i128 = @as(i128, t.q) * d[0] + @as(i128, t.r) * e[0];
            // Add md * m, me * m so the low 62 bits vanish (exact division by 2^62).
            const md = cancel_factor(cd);
            const me = cancel_factor(ce);
            cd += @as(i128, md) * m_limbs[0];
            ce += @as(i128, me) * m_limbs[0];
            assert(cd & limb_mask == 0 and ce & limb_mask == 0);
            cd >>= limb_bits;
            ce >>= limb_bits;
            inline for (1..limb_count) |i| {
                cd += @as(i128, t.u) * d[i] + @as(i128, t.v) * e[i] + @as(i128, md) * m_limbs[i];
                ce += @as(i128, t.q) * d[i] + @as(i128, t.r) * e[i] + @as(i128, me) * m_limbs[i];
                d[i - 1] = @intCast(cd & limb_mask);
                e[i - 1] = @intCast(ce & limb_mask);
                cd >>= limb_bits;
                ce >>= limb_bits;
            }
            d[limb_count - 1] = @intCast(cd);
            e[limb_count - 1] = @intCast(ce);
        }

        fn update_de_first(d: *Signed62, e: *Signed62, t: Matrix) void {
            var cd: i128 = t.v;
            var ce: i128 = t.r;
            const md = cancel_factor(cd);
            const me = cancel_factor(ce);
            cd = (cd + @as(i128, md) * m_limbs[0]) >> limb_bits;
            ce = (ce + @as(i128, me) * m_limbs[0]) >> limb_bits;
            inline for (1..limb_count) |i| {
                cd += @as(i128, md) * m_limbs[i];
                ce += @as(i128, me) * m_limbs[i];
                d[i - 1] = @intCast(cd & limb_mask);
                e[i - 1] = @intCast(ce & limb_mask);
                cd >>= limb_bits;
                ce >>= limb_bits;
            }
            d[limb_count - 1] = @intCast(cd);
            e[limb_count - 1] = @intCast(ce);
        }

        fn update_d_only(d: *Signed62, e: *const Signed62, t: Matrix) void {
            var cd: i128 = @as(i128, t.u) * d[0] + @as(i128, t.v) * e[0];
            const md = cancel_factor(cd);
            cd = (cd + @as(i128, md) * m_limbs[0]) >> limb_bits;
            inline for (1..limb_count) |i| {
                cd += @as(i128, t.u) * d[i] + @as(i128, t.v) * e[i] + @as(i128, md) * m_limbs[i];
                d[i - 1] = @intCast(cd & limb_mask);
                cd >>= limb_bits;
            }
            d[limb_count - 1] = @intCast(cd);
        }

        /// The multiple of m in [0, 2^62) that makes `value + factor * m` divisible by 2^62.
        fn cancel_factor(value: i128) i64 {
            const low: u64 = @truncate(@as(u128, @bitCast(value)));
            const factor = ((0 -% low) *% m_inverse_62) & limb_mask;
            assert((low +% factor *% @as(u64, @truncate(modulus))) & limb_mask == 0);
            return @intCast(factor);
        }

        /// Converts +-d (|d| < 16 m) to the canonical residue in [0, m).
        fn reduce(d: *const Signed62, negate: bool) Int {
            var value: Wide = 0;
            inline for (0..limb_count) |step| {
                const index = limb_count - 1 - step;
                value = (value << limb_bits) + d[index];
            }
            if (negate) value = -value;
            const m: Wide = modulus;
            var rounds: u32 = 0;
            while (value < 0) : (rounds += 1) {
                assert(rounds < 32);
                value += m;
            }
            while (value >= m) : (rounds += 1) {
                assert(rounds < 32);
                value -= m;
            }
            return @intCast(value);
        }

        fn to_signed62(value: Int) Signed62 {
            var limbs: Signed62 = undefined;
            inline for (0..limb_count) |index| {
                limbs[index] = @intCast((value >> (limb_bits * index)) & limb_mask);
            }
            assert(limbs[limb_count - 1] >= 0);
            return limbs;
        }

        /// The low 64 bits of the two's complement value.
        inline fn low_bits_len(limbs: *const Signed62, len: usize) u64 {
            const low: u64 = @bitCast(limbs[0]);
            if (len == 1) return low;
            const next: u64 = @bitCast(limbs[1]);
            return low | (next << limb_bits);
        }

        inline fn is_zero_len(limbs: *const Signed62, len: usize) bool {
            if (len == 1) return limbs[0] == 0;
            var accumulated: i64 = 0;
            for (limbs[0..len]) |limb| accumulated |= limb;
            return accumulated == 0;
        }

        /// 62 branch-free divsteps on the low bits of (f, g). Returns the matrix with
        /// 2^62 (f', g') = (u f + v g, q f + r g).
        fn divsteps(delta: *i64, f_low: u64, g_low: u64) Matrix {
            assert(f_low & 1 == 1);
            var f = f_low;
            var g = g_low;
            var u: u64 = 1;
            var v: u64 = 0;
            var q: u64 = 0;
            var r: u64 = 1;
            var d = delta.*;
            for (0..limb_bits) |_| {
                // Swap when delta > 0 and g is odd: (delta, f, g) <- (-delta, g, -f).
                const g_odd: u64 = 0 -% (g & 1);
                const swap: u64 = g_odd & @as(u64, @bitCast((-d) >> 63));
                const d_bits: u64 = @bitCast(d);
                d = @bitCast((d_bits ^ swap) -% swap);
                const f_new = (f & ~swap) | (g & swap);
                const g_new = (g & ~swap) | ((0 -% f) & swap);
                const u_new = (u & ~swap) | (q & swap);
                const v_new = (v & ~swap) | (r & swap);
                const q_new = (q & ~swap) | ((0 -% u) & swap);
                const r_new = (r & ~swap) | ((0 -% v) & swap);
                f = f_new;
                // g odd: add f (after a swap, g = -f_old is always odd).
                g = g_new +% (f & g_odd);
                q = q_new +% (u_new & g_odd);
                r = r_new +% (v_new & g_odd);
                g >>= 1;
                u = u_new << 1;
                v = v_new << 1;
                d +%= 1;
            }
            delta.* = d;
            assert(f & 1 == 1);
            return .{ .u = @bitCast(u), .v = @bitCast(v), .q = @bitCast(q), .r = @bitCast(r) };
        }

        fn update_fg_len(f: *Signed62, g: *Signed62, t: Matrix, len: usize) void {
            assert(len >= 1 and len <= limb_count);
            switch (len) {
                inline 1...limb_count => |k| update_fg_k(k, f, g, t),
                else => unreachable,
            }
        }

        fn update_fg_k(comptime k: usize, f: *Signed62, g: *Signed62, t: Matrix) void {
            var cf: i128 = @as(i128, t.u) * f[0] + @as(i128, t.v) * g[0];
            var cg: i128 = @as(i128, t.q) * f[0] + @as(i128, t.r) * g[0];
            assert(cf & limb_mask == 0 and cg & limb_mask == 0);
            cf >>= limb_bits;
            cg >>= limb_bits;
            inline for (1..k) |i| {
                cf += @as(i128, t.u) * f[i] + @as(i128, t.v) * g[i];
                cg += @as(i128, t.q) * f[i] + @as(i128, t.r) * g[i];
                f[i - 1] = @intCast(cf & limb_mask);
                g[i - 1] = @intCast(cg & limb_mask);
                cf >>= limb_bits;
                cg >>= limb_bits;
            }
            f[k - 1] = @intCast(cf);
            g[k - 1] = @intCast(cg);
        }
    };
}

/// The same 62 divsteps and matrix as `Modulus(..).divsteps`, in variable time: runs of
/// zero bits of g are skipped with ctz, and while f stays put one multiply clears up to
/// 4 (no swap) or 6 (after a swap) low bits of g, using w = -g / f mod 2^limit.
fn divsteps_var(delta: *i64, f_low: u64, g_low: u64) Matrix {
    assert(f_low & 1 == 1);
    var f = f_low;
    var g = g_low;
    var u: u64 = 1;
    var v: u64 = 0;
    var q: u64 = 0;
    var r: u64 = 1;
    var eta: i64 = -delta.*;
    var remaining: u32 = limb_bits;
    var rounds: u32 = 0;
    while (true) : (rounds += 1) {
        assert(rounds <= limb_bits);
        const zeros: u32 = @ctz(g | (~@as(u64, 0) << @intCast(remaining)));
        assert(zeros <= remaining);
        g >>= @intCast(zeros);
        u <<= @intCast(zeros);
        v <<= @intCast(zeros);
        eta -= zeros;
        remaining -= zeros;
        if (remaining == 0) break;
        var w: u64 = undefined;
        var mask: u64 = undefined;
        if (eta < 0) {
            eta = -eta;
            const old_f = f;
            f = g;
            g = 0 -% old_f;
            const old_u = u;
            u = q;
            q = 0 -% old_u;
            const old_v = v;
            v = r;
            r = 0 -% old_v;
            const limit: u32 = @intCast(@min(eta + 1, remaining));
            mask = (~@as(u64, 0) >> @intCast(64 - limit)) & 63;
            w = (f *% g *% (f *% f -% 2)) & mask;
        } else {
            const limit: u32 = @intCast(@min(eta + 1, remaining));
            mask = (~@as(u64, 0) >> @intCast(64 - limit)) & 15;
            w = f +% (((f +% 1) & 4) << 1);
            w = (0 -% w) *% g & mask;
        }
        g +%= f *% w;
        q +%= u *% w;
        r +%= v *% w;
        assert(g & mask == 0);
    }
    delta.* = -eta;
    assert(f & 1 == 1);
    return .{ .u = @bitCast(u), .v = @bitCast(v), .q = @bitCast(q), .r = @bitCast(r) };
}

/// ARM64 64-bit dual-approximation binary GCD modular inversion for 256-bit odd moduli.
/// Maintains 256-bit `a, b` and modular cofactors `u, v in [0, m)` in 4x64 limbs,
/// extracting 60 steps per outer iteration using leading-word + low-word approximations.
const arm64_bingcd = struct {
    const is_macho = builtin.object_format == .macho;
    const sym_prefix = if (is_macho) "_" else "";
    const text_section = if (is_macho)
        ".section __TEXT,__text,regular,pure_instructions\n"
    else
        ".text\n";
    const hidden_dir = if (is_macho) ".private_extern " else ".hidden ";

    extern fn nf_safegcd_inv_u256(
        x: *const [4]u64,
        m: *const [4]u64,
        neg_inv: u64,
        out: *[4]u64,
    ) void;
    extern fn nf_safegcd_inv_secp256k1_p(
        x: *const [4]u64,
        m: *const [4]u64,
        neg_inv: u64,
        out: *[4]u64,
    ) void;

    const asr5_by_x26 =
        \\  lsr   x8,  x8,  x26
        \\  lsl   x16, x9,  x27
        \\  orr   x8,  x8,  x16
        \\  lsr   x9,  x9,  x26
        \\  lsl   x16, x10, x27
        \\  orr   x9,  x9,  x16
        \\  lsr   x10, x10, x26
        \\  lsl   x16, x11, x27
        \\  orr   x10, x10, x16
        \\  lsr   x11, x11, x26
        \\  lsl   x16, x12, x27
        \\  orr   x11, x11, x16
        \\  asr   x12, x12, x26
        \\
    ;

    fn update_ab4(comptime f_reg: []const u8, comptime g_reg: []const u8) []const u8 {
        return "  cmp " ++ f_reg ++ ", #0\n  cneg x4, " ++ f_reg ++ ", lt\n" ++
            "  ldp x0, x1, [sp, #96]\n  ldp x2, x3, [sp, #112]\n" ++
            "  mul x8, x0, x4\n  mul x9, x1, x4\n  mul x10, x2, x4\n  mul x11, x3, x4\n" ++
            "  umulh x16, x0, x4\n  umulh x17, x1, x4\n  adds x9, x9, x16\n" ++
            "  umulh x16, x2, x4\n  adcs x10, x10, x17\n  umulh x12, x3, x4\n" ++
            "  adcs x11, x11, x16\n  adc x12, x12, xzr\n" ++
            "  cmp " ++ g_reg ++ ", #0\n  cneg x4, " ++ g_reg ++ ", lt\n" ++
            "  ldp x0, x1, [sp, #128]\n  ldp x2, x3, [sp, #144]\n" ++
            "  mul x13, x0, x4\n  mul x14, x1, x4\n  mul x15, x2, x4\n  mul x5, x3, x4\n" ++
            "  umulh x16, x0, x4\n  umulh x17, x1, x4\n  adds x14, x14, x16\n" ++
            "  umulh x16, x2, x4\n  adcs x15, x15, x17\n  umulh x6, x3, x4\n" ++
            "  adcs x5, x5, x16\n  adc x6, x6, xzr\n" ++
            "  subs x8, x8, x13\n  sbcs x9, x9, x14\n  sbcs x10, x10, x15\n" ++
            "  sbcs x11, x11, x5\n  sbc x12, x12, x6\n" ++
            asr5_by_x26 ++
            "  asr x15, x12, #63\n" ++
            "  eor x8, x8, x15\n  eor x9, x9, x15\n  eor x10, x10, x15\n  eor x11, x11, x15\n" ++
            "  subs x8, x8, x15\n  sbcs x9, x9, x15\n  sbcs x10, x10, x15\n" ++
            "  sbc x11, x11, x15\n" ++
            "  cmp " ++ f_reg ++ ", #0\n  csetm x16, lt\n" ++
            "  cmp " ++ g_reg ++ ", #0\n  csetm x17, gt\n  orr x16, x16, x17\n" ++
            "  eor x16, x15, x16\n" ++
            "  eor " ++ f_reg ++ ", " ++ f_reg ++ ", x16\n" ++
            "  sub " ++ f_reg ++ ", " ++ f_reg ++ ", x16\n" ++
            "  eor " ++ g_reg ++ ", " ++ g_reg ++ ", x16\n" ++
            "  sub " ++ g_reg ++ ", " ++ g_reg ++ ", x16\n";
    }

    fn update_ab2(comptime f_reg: []const u8, comptime g_reg: []const u8) []const u8 {
        return "  cmp " ++ f_reg ++ ", #0\n  cneg x4, " ++ f_reg ++ ", lt\n" ++
            "  ldp x0, x1, [sp, #96]\n  mul x8, x0, x4\n  mul x9, x1, x4\n" ++
            "  umulh x16, x0, x4\n  umulh x10, x1, x4\n  adds x9, x9, x16\n" ++
            "  adc x10, x10, xzr\n" ++
            "  cmp " ++ g_reg ++ ", #0\n  cneg x4, " ++ g_reg ++ ", lt\n" ++
            "  ldp x0, x1, [sp, #128]\n  mul x13, x0, x4\n  mul x14, x1, x4\n" ++
            "  umulh x16, x0, x4\n  umulh x15, x1, x4\n  adds x14, x14, x16\n" ++
            "  adc x15, x15, xzr\n" ++
            "  subs x8, x8, x13\n  sbcs x9, x9, x14\n  sbc x10, x10, x15\n" ++
            "  lsr x8, x8, x26\n  lsl x16, x9, x27\n  orr x8, x8, x16\n" ++
            "  lsr x9, x9, x26\n  lsl x16, x10, x27\n  orr x9, x9, x16\n" ++
            "  asr x10, x10, x26\n" ++
            "  asr x15, x10, #63\n  eor x8, x8, x15\n  eor x9, x9, x15\n" ++
            "  subs x8, x8, x15\n  sbc x9, x9, x15\n  mov x10, #0\n  mov x11, #0\n" ++
            "  cmp " ++ f_reg ++ ", #0\n  csetm x16, lt\n" ++
            "  cmp " ++ g_reg ++ ", #0\n  csetm x17, gt\n  orr x16, x16, x17\n" ++
            "  eor x16, x15, x16\n" ++
            "  eor " ++ f_reg ++ ", " ++ f_reg ++ ", x16\n" ++
            "  sub " ++ f_reg ++ ", " ++ f_reg ++ ", x16\n" ++
            "  eor " ++ g_reg ++ ", " ++ g_reg ++ ", x16\n" ++
            "  sub " ++ g_reg ++ ", " ++ g_reg ++ ", x16\n";
    }

    fn lin_comb_opp4(
        comptime f_reg: []const u8,
        comptime g_reg: []const u8,
        comptime off_a: []const u8,
        comptime off_b: []const u8,
    ) []const u8 {
        return "  cmp " ++ f_reg ++ ", #0\n  cneg x4, " ++ f_reg ++ ", lt\n" ++
            "  ldp x0, x1, [sp, #" ++ off_a ++ "]\n" ++
            "  ldp x2, x3, [sp, #" ++ off_a ++ " + 16]\n" ++
            "  mul x8, x0, x4\n  mul x9, x1, x4\n  mul x10, x2, x4\n  mul x11, x3, x4\n" ++
            "  umulh x16, x0, x4\n  umulh x17, x1, x4\n  adds x9, x9, x16\n" ++
            "  umulh x16, x2, x4\n  adcs x10, x10, x17\n  umulh x12, x3, x4\n" ++
            "  adcs x11, x11, x16\n  adc x12, x12, xzr\n" ++
            "  cmp " ++ g_reg ++ ", #0\n  cneg x4, " ++ g_reg ++ ", lt\n" ++
            "  ldp x0, x1, [sp, #" ++ off_b ++ "]\n" ++
            "  ldp x2, x3, [sp, #" ++ off_b ++ " + 16]\n" ++
            "  mul x13, x0, x4\n  mul x14, x1, x4\n  mul x15, x2, x4\n  mul x5, x3, x4\n" ++
            "  umulh x16, x0, x4\n  umulh x17, x1, x4\n  adds x14, x14, x16\n" ++
            "  umulh x16, x2, x4\n  adcs x15, x15, x17\n  umulh x6, x3, x4\n" ++
            "  adcs x5, x5, x16\n  adc x6, x6, xzr\n" ++
            "  subs x8, x8, x13\n  sbcs x9, x9, x14\n  sbcs x10, x10, x15\n" ++
            "  sbcs x11, x11, x5\n  sbc x12, x12, x6\n" ++
            "  cmp " ++ f_reg ++ ", #0\n  csetm x16, lt\n" ++
            "  cmp " ++ g_reg ++ ", #0\n  csetm x17, gt\n  orr x16, x16, x17\n" ++
            "  eor x8, x8, x16\n  eor x9, x9, x16\n  eor x10, x10, x16\n" ++
            "  eor x11, x11, x16\n  eor x12, x12, x16\n" ++
            "  subs x8, x8, x16\n  sbcs x9, x9, x16\n  sbcs x10, x10, x16\n" ++
            "  sbcs x11, x11, x16\n  sbc x12, x12, x16\n";
    }

    const finish_mod_m_bl =
        \\  ldr x4, [sp, #232]
        \\  mul x4, x8, x4
        \\  and x4, x4, x28
        \\  ldr x7, [sp, #224]
        \\  ldp x0, x1, [x7, #0]
        \\  ldp x2, x3, [x7, #16]
        \\  mul x13, x0, x4
        \\  mul x14, x1, x4
        \\  mul x15, x2, x4
        \\  mul x5,  x3, x4
        \\  umulh x16, x0, x4
        \\  umulh x17, x1, x4
        \\  adds x14, x14, x16
        \\  umulh x16, x2, x4
        \\  adcs x15, x15, x17
        \\  umulh x6,  x3, x4
        \\  adcs x5,  x5,  x16
        \\  adc  x6,  x6,  xzr
        \\  adds x8,  x8,  x13
        \\  adcs x9,  x9,  x14
        \\  adcs x10, x10, x15
        \\  adcs x11, x11, x5
        \\  adc  x12, x12, x6
        \\
    ++ asr5_by_x26 ++
        \\  asr x17, x12, #63
        \\  and x13, x0, x17
        \\  and x14, x1, x17
        \\  and x15, x2, x17
        \\  and x5,  x3, x17
        \\  adds x8,  x8,  x13
        \\  adcs x9,  x9,  x14
        \\  adcs x10, x10, x15
        \\  adcs x11, x11, x5
        \\  adc  x12, x12, xzr
        \\  subs x13, x8,  x0
        \\  sbcs x14, x9,  x1
        \\  sbcs x15, x10, x2
        \\  sbcs x5,  x11, x3
        \\  sbcs xzr, x12, xzr
        \\  csel x8,  x13, x8,  hs
        \\  csel x9,  x14, x9,  hs
        \\  csel x10, x15, x10, hs
        \\  csel x11, x5,  x11, hs
        \\
    ;

    const finish_mod_p_bl =
        \\  ldr x4, [sp, #232]
        \\  mul x4, x8, x4
        \\  and x4, x4, x28
        \\  ldr x7, [sp, #248]
        \\  mul x13, x4, x7
        \\  umulh x14, x4, x7
        \\  subs x8,  x8,  x13
        \\  sbcs x9,  x9,  x14
        \\  sbcs x10, x10, xzr
        \\  sbcs x11, x11, xzr
        \\  sbc  x12, x12, xzr
        \\  add  x12, x12, x4
        \\
    ++ asr5_by_x26 ++
        \\  asr x17, x12, #63
        \\  and x13, x7, x17
        \\  subs x8,  x8,  x13
        \\  sbcs x9,  x9,  xzr
        \\  sbcs x10, x10, xzr
        \\  sbcs x11, x11, xzr
        \\  sbc  x12, x12, x17
        \\  adds x13, x8,  x7
        \\  adcs x14, x9,  xzr
        \\  adcs x15, x10, xzr
        \\  adcs x5,  x11, xzr
        \\  adcs xzr, x12, xzr
        \\  csel x8,  x13, x8,  ne
        \\  csel x9,  x14, x9,  ne
        \\  csel x10, x15, x10, ne
        \\  csel x11, x5,  x11, ne
        \\
    ;

    fn build_prologue(comptime p: []const u8, comptime is_secp_p: bool) []const u8 {
        const init_c = if (is_secp_p)
            "  mov x7, #0x3d1\n  movk x7, #0x1, lsl #32\n  str x7, [sp, #248]\n"
        else
            "";
        return "  stp x19, x20, [sp, #-256]!\n  stp x21, x22, [sp, #16]\n" ++
            "  stp x23, x24, [sp, #32]\n  stp x25, x26, [sp, #48]\n" ++
            "  stp x27, x28, [sp, #64]\n  stp x29, x30, [sp, #80]\n" ++
            "  stp x1, x2, [sp, #224]\n  str x3, [sp, #240]\n" ++ init_c ++
            "  ldp x4, x5, [x0, #0]\n  ldp x6, x7, [x0, #16]\n" ++
            "  stp x4, x5, [sp, #96]\n  stp x6, x7, [sp, #112]\n" ++
            "  ldp x8, x9, [x1, #0]\n  ldp x10, x11, [x1, #16]\n" ++
            "  stp x8, x9, [sp, #128]\n  stp x10, x11, [sp, #144]\n" ++
            "  mov x12, #1\n  stp x12, xzr, [sp, #160]\n  stp xzr, xzr, [sp, #176]\n" ++
            "  stp xzr, xzr, [sp, #192]\n  stp xzr, xzr, [sp, #208]\n" ++
            "  mov w25, #0\n  b " ++ p ++ "entry\n" ++
            ".p2align 5\n" ++ p ++ "outer:\n" ++
            "  ldp x4, x5, [sp, #96]\n  ldp x6, x7, [sp, #112]\n" ++
            "  ldp x8, x9, [sp, #128]\n  ldp x10, x11, [sp, #144]\n" ++
            p ++ "entry:\n" ++
            "  orr x12, x4, x5\n  orr x13, x6, x7\n  orr x12, x12, x13\n" ++
            "  cbz x12, " ++ p ++ "done\n" ++
            "  orr x12, x5, x6\n  orr x12, x12, x7\n  sub x13, x4, #1\n" ++
            "  orr x12, x12, x13\n  cbz x12, " ++ p ++ "retu\n" ++
            "  orr x12, x9, x10\n  orr x12, x12, x11\n  sub x13, x8, #1\n" ++
            "  orr x12, x12, x13\n  cbz x12, " ++ p ++ "done\n" ++
            "  mov x2, x4\n  mov x3, x8\n" ++
            "  orr x12, x7, x11\n  cbnz x12, " ++ p ++ "t3\n" ++
            "  orr x12, x6, x10\n  cbnz x12, " ++ p ++ "t2\n" ++
            "  orr x12, x5, x9\n  cbnz x12, " ++ p ++ "t1\n";
    }

    fn build_exact_and_top(comptime p: []const u8) []const u8 {
        return "  mov x0, x4\n  mov x1, x8\n  mov x19, #1\n  mov x20, #0\n" ++
            "  mov x21, #0\n  mov x22, #1\n  mov x23, #60\n  mov x24, #1\n" ++
            ".p2align 4\n" ++ p ++ "ex:\n" ++
            "  lsl x12, x24, x23\n  orr x12, x0, x12\n  rbit x12, x12\n  clz x12, x12\n" ++
            "  lsr x0, x0, x12\n  lsl x21, x21, x12\n  lsl x22, x22, x12\n" ++
            "  subs x23, x23, x12\n  b.eq " ++ p ++ "exu\n" ++
            "  subs x14, x0, x1\n  sub x15, x1, x0\n" ++
            "  csel x1, x1, x0, hs\n  csel x0, x14, x15, hs\n" ++
            "  sub x14, x19, x21\n  sub x15, x21, x19\n" ++
            "  csel x21, x21, x19, hs\n  csel x19, x14, x15, hs\n" ++
            "  sub x14, x20, x22\n  sub x15, x22, x20\n" ++
            "  csel x22, x22, x20, hs\n  csel x20, x14, x15, hs\n" ++
            "  cbnz x0, " ++ p ++ "ex\n" ++
            "  mov x26, #60\n  sub x26, x26, x23\n  mov x27, #64\n  sub x27, x27, x26\n" ++
            "  mov x28, #1\n  lsl x28, x28, x26\n  sub x28, x28, #1\n" ++
            "  tbz w25, #0, " ++ p ++ "fvf\n  b " ++ p ++ "fv\n" ++
            p ++ "exu:\n" ++
            "  stp x0, xzr, [sp, #96]\n  stp xzr, xzr, [sp, #112]\n" ++
            "  stp x1, xzr, [sp, #128]\n  stp xzr, xzr, [sp, #144]\n" ++
            "  mov x26, #60\n  mov x27, #4\n  mov x28, #1\n" ++
            "  lsl x28, x28, x26\n  sub x28, x28, #1\n  b " ++ p ++ "uv\n" ++
            p ++ "t3:\n  clz x13, x12\n  cbz x13, " ++ p ++ "t3z\n" ++
            "  mov x14, #64\n  sub x14, x14, x13\n  lsl x0, x7, x13\n" ++
            "  lsr x15, x6, x14\n  orr x0, x0, x15\n  lsl x1, x11, x13\n" ++
            "  lsr x15, x10, x14\n  orr x1, x1, x15\n  and w25, w25, #1\n  b " ++ p ++ "ai\n" ++
            p ++ "t3z:\n  mov x0, x7\n  mov x1, x11\n  and w25, w25, #1\n  b " ++ p ++ "ai\n" ++
            p ++ "t2:\n  clz x13, x12\n  cbz x13, " ++ p ++ "t2z\n" ++
            "  mov x14, #64\n  sub x14, x14, x13\n  lsl x0, x6, x13\n" ++
            "  lsr x15, x5, x14\n  orr x0, x0, x15\n  lsl x1, x10, x13\n" ++
            "  lsr x15, x9, x14\n  orr x1, x1, x15\n  and w25, w25, #1\n  b " ++ p ++ "ai\n" ++
            p ++ "t2z:\n  mov x0, x6\n  mov x1, x10\n  and w25, w25, #1\n  b " ++ p ++ "ai\n" ++
            p ++ "t1:\n  clz x13, x12\n  cbz x13, " ++ p ++ "t1z\n" ++
            "  mov x14, #64\n  sub x14, x14, x13\n  lsl x0, x5, x13\n" ++
            "  lsr x15, x4, x14\n  orr x0, x0, x15\n  lsl x1, x9, x13\n" ++
            "  lsr x15, x8, x14\n  orr x1, x1, x15\n  orr w25, w25, #2\n  b " ++ p ++ "ai\n" ++
            p ++ "t1z:\n  mov x0, x5\n  mov x1, x9\n  orr w25, w25, #2\n";
    }

    fn build_approx_and_ab(comptime p: []const u8) []const u8 {
        return p ++ "ai:\n" ++
            "  mov x19, #1\n  mov x20, #0\n  mov x21, #0\n  mov x22, #1\n" ++
            "  mov x23, #60\n  mov x24, #1\n" ++
            "  lsl x12, x24, x23\n  orr x12, x2, x12\n  rbit x12, x12\n  clz x12, x12\n" ++
            "  lsr x2, x2, x12\n  lsr x0, x0, x12\n  lsl x21, x21, x12\n" ++
            "  lsl x22, x22, x12\n  subs x23, x23, x12\n  b.eq " ++ p ++ "ad\n" ++
            "  cmp x23, #60\n  b.eq " ++ p ++ "ab\n" ++
            ".p2align 4\n" ++ p ++ "ac:\n  cmp x0, #4\n  b.lo " ++ p ++ "ad\n" ++
            p ++ "ab:\n" ++
            "  sub x14, x2, x3\n  lsl x12, x24, x23\n  orr x12, x14, x12\n" ++
            "  rbit x12, x12\n  clz x12, x12\n  sub x15, x3, x2\n" ++
            "  subs x16, x0, x1\n  sub x17, x1, x0\n" ++
            "  csel x1, x1, x0, hs\n  csel x0, x16, x17, hs\n" ++
            "  csel x3, x3, x2, hs\n  csel x2, x14, x15, hs\n" ++
            "  sub x14, x19, x21\n  sub x15, x21, x19\n" ++
            "  csel x21, x21, x19, hs\n  csel x19, x14, x15, hs\n" ++
            "  sub x14, x20, x22\n  sub x15, x22, x20\n" ++
            "  csel x22, x22, x20, hs\n  csel x20, x14, x15, hs\n" ++
            "  lsr x2, x2, x12\n  lsr x0, x0, x12\n  lsl x21, x21, x12\n" ++
            "  lsl x22, x22, x12\n  subs x23, x23, x12\n  b.ne " ++ p ++ "ac\n" ++
            p ++ "ad:\n" ++
            "  mov x26, #60\n  sub x26, x26, x23\n  mov x27, #64\n  sub x27, x27, x26\n" ++
            "  mov x28, #1\n  lsl x28, x28, x26\n  sub x28, x28, #1\n" ++
            "  tbnz w25, #1, " ++ p ++ "ab2\n" ++
            update_ab4("x19", "x20") ++
            "  mov x29, x8\n  mov x30, x9\n  mov x23, x10\n  mov x24, x11\n" ++
            update_ab4("x21", "x22") ++ "  b " ++ p ++ "abs\n" ++
            p ++ "ab2:\n" ++
            update_ab2("x19", "x20") ++
            "  mov x29, x8\n  mov x30, x9\n  mov x23, #0\n  mov x24, #0\n" ++
            update_ab2("x21", "x22") ++
            p ++ "abs:\n" ++
            "  stp x29, x30, [sp, #96]\n  stp x23, x24, [sp, #112]\n" ++
            "  stp x8, x9, [sp, #128]\n  stp x10, x11, [sp, #144]\n" ++
            "  orr x12, x29, x30\n  orr x13, x23, x24\n  orr x12, x12, x13\n" ++
            "  cbnz x12, " ++ p ++ "uv\n" ++
            "  tbz w25, #0, " ++ p ++ "fvf\n  b " ++ p ++ "fv\n";
    }

    fn build_uv_epilogue(comptime p: []const u8, comptime use_p_mod: bool) []const u8 {
        const fin = if (use_p_mod) finish_mod_p_bl else finish_mod_m_bl;
        return p ++ "uv:\n  tbz w25, #0, " ++ p ++ "uvf\n" ++
            lin_comb_opp4("x19", "x20", "160", "192") ++ fin ++
            "  mov x29, x8\n  mov x30, x9\n  mov x23, x10\n  mov x24, x11\n" ++
            lin_comb_opp4("x21", "x22", "160", "192") ++ fin ++
            "  stp x29, x30, [sp, #160]\n  stp x23, x24, [sp, #176]\n" ++
            "  stp x8, x9, [sp, #192]\n  stp x10, x11, [sp, #208]\n" ++
            "  b " ++ p ++ "outer\n" ++
            p ++ "uvf:\n  orr w25, w25, #1\n" ++
            "  mov x8, x19\n  asr x9, x19, #63\n  mov x10, x9\n  mov x11, x9\n" ++
            "  mov x12, x9\n" ++ fin ++
            "  mov x29, x8\n  mov x30, x9\n  mov x23, x10\n  mov x24, x11\n" ++
            "  mov x8, x21\n  asr x9, x21, #63\n  mov x10, x9\n  mov x11, x9\n" ++
            "  mov x12, x9\n" ++ fin ++
            "  stp x29, x30, [sp, #160]\n  stp x23, x24, [sp, #176]\n" ++
            "  stp x8, x9, [sp, #192]\n  stp x10, x11, [sp, #208]\n" ++
            "  b " ++ p ++ "outer\n" ++
            p ++ "fvf:\n" ++
            "  mov x8, x21\n  asr x9, x21, #63\n  mov x10, x9\n  mov x11, x9\n" ++
            "  mov x12, x9\n" ++ fin ++
            "  stp x8, x9, [sp, #192]\n  stp x10, x11, [sp, #208]\n  b " ++ p ++ "done\n" ++
            p ++ "fv:\n" ++
            lin_comb_opp4("x21", "x22", "160", "192") ++ fin ++
            "  stp x8, x9, [sp, #192]\n  stp x10, x11, [sp, #208]\n" ++
            p ++ "done:\n  ldr x14, [sp, #240]\n" ++
            "  ldp x8, x9, [sp, #192]\n  ldp x10, x11, [sp, #208]\n" ++
            "  stp x8, x9, [x14, #0]\n  stp x10, x11, [x14, #16]\n  b " ++ p ++ "ep\n" ++
            p ++ "retu:\n  ldr x14, [sp, #240]\n" ++
            "  ldp x8, x9, [sp, #160]\n  ldp x10, x11, [sp, #176]\n" ++
            "  stp x8, x9, [x14, #0]\n  stp x10, x11, [x14, #16]\n" ++
            p ++ "ep:\n  ldp x29, x30, [sp, #80]\n  ldp x27, x28, [sp, #64]\n" ++
            "  ldp x25, x26, [sp, #48]\n  ldp x23, x24, [sp, #32]\n" ++
            "  ldp x21, x22, [sp, #16]\n  ldp x19, x20, [sp], #256\n  ret\n";
    }

    fn build_fn(
        comptime name: []const u8,
        comptime p: []const u8,
        comptime use_p_mod: bool,
    ) []const u8 {
        return text_section ++
            ".p2align 6\n" ++
            hidden_dir ++ sym_prefix ++ name ++ "\n" ++
            sym_prefix ++ name ++ ":\n" ++
            build_prologue(p, use_p_mod) ++
            build_exact_and_top(p) ++
            build_approx_and_ab(p) ++
            build_uv_epilogue(p, use_p_mod);
    }

    comptime {
        if (builtin.cpu.arch == .aarch64) {
            asm (build_fn("nf_safegcd_inv_u256", "L_sg_n_", false) ++
                    build_fn("nf_safegcd_inv_secp256k1_p", "L_sg_p_", true));
        }
    }
};

const testing = std.testing;
const Prng = @import("../../testing/prng.zig").Prng;

fn check_modulus(comptime Int: type, comptime modulus: Int, seed: u64) !void {
    const Inverse = Modulus(Int, modulus);
    const Wide = @Int(.unsigned, 2 * @typeInfo(Int).int.bits);
    var prng = Prng.init(seed);
    try testing.expectEqual(@as(Int, 0), Inverse.invert(0));
    try testing.expectEqual(@as(Int, 1), Inverse.invert(1));
    try testing.expectEqual(modulus - 1, Inverse.invert(modulus - 1));
    for (0..300) |_| {
        var x: Int = 0;
        for (0..@sizeOf(Int) / 8) |_| x = (x << 32 << 32) | prng.int(u64);
        if (prng.chance(1, 8)) x >>= @intCast(prng.below(@typeInfo(Int).int.bits));
        x %= modulus;
        if (x == 0) continue;
        const inverse = Inverse.invert(x);
        try testing.expectEqual(@as(Wide, 1), @as(Wide, inverse) * x % modulus);
        // The Barrett product behind `invert`'s self-check, against the wide `%`.
        const y = (inverse ^ @as(Int, @truncate(prng.int(u64)))) % modulus;
        const expected: Int = @intCast(@as(Wide, x) * y % modulus);
        try testing.expectEqual(expected, Inverse.mul_mod(x, y));
    }
    const top = modulus - 1;
    const expected_top: Int = @intCast(@as(Wide, top) * top % modulus);
    try testing.expectEqual(expected_top, Inverse.mul_mod(top, top));
}

test "safegcd: bn254, p256, bls12-381 and secp256k1 moduli" {
    try check_modulus(u256, 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47, 1);
    try check_modulus(u256, 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff, 2);
    try check_modulus(u256, 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f, 3);
    try check_modulus(u256, (@as(u256, 1) << 127) - 1, 8);
    try check_modulus(u256, 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141, 5);
    try check_modulus(u256, 0xffffffffffffffc5, 6);
    try check_modulus(u256, 17, 7);
    try check_modulus(
        u384,
        (0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf << 192) |
            0x6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab,
        4,
    );
}

const bls_modulus: u384 = (0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf << 192) |
    0x6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;
const secp256k1_modulus: u256 =
    0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f;

fn fuzz_one(_: void, smith: *testing.Smith) anyerror!void {
    const x = smith.value(u384) % bls_modulus;
    const inverse = Modulus(u384, bls_modulus).invert(x);
    const expected: u768 = if (x == 0) 0 else 1;
    try testing.expectEqual(expected, @as(u768, inverse) * x % bls_modulus);
    const y = smith.value(u256) % secp256k1_modulus;
    const inverse_y = Modulus(u256, secp256k1_modulus).invert(y);
    const expected_y: u512 = if (y == 0) 0 else 1;
    try testing.expectEqual(expected_y, @as(u512, inverse_y) * y % secp256k1_modulus);
}

test "safegcd: coverage-guided fuzz" {
    try testing.fuzz({}, fuzz_one, .{});
}

/// Compares `divsteps_var` with the branch-free reference for one (delta, f, g).
fn expect_divsteps_match(delta: i64, f_low: u64, g_low: u64) !void {
    const Reference = Modulus(u256, secp256k1_modulus);
    var delta_reference = delta;
    var delta_var = delta;
    const expected = Reference.divsteps(&delta_reference, f_low | 1, g_low);
    const actual = divsteps_var(&delta_var, f_low | 1, g_low);
    try testing.expectEqual(expected, actual);
    try testing.expectEqual(delta_reference, delta_var);
}

test "safegcd: divsteps_var matches the branch-free divsteps (seeded)" {
    var prng = Prng.init(0x64697673);
    try expect_divsteps_match(1, 1, 0);
    try expect_divsteps_match(1, std.math.maxInt(u64), std.math.maxInt(u64));
    for (0..20_000) |round| {
        const delta: i64 = switch (round % 4) {
            0 => 1,
            1 => @as(i64, @intCast(prng.below(1200))) - 600,
            else => @as(i64, @intCast(prng.below(40))) - 20,
        };
        var g = prng.int(u64);
        if (prng.chance(1, 4)) g <<= @intCast(prng.below(64));
        try expect_divsteps_match(delta, prng.int(u64), g);
    }
}

fn fuzz_divsteps(_: void, smith: *testing.Smith) anyerror!void {
    const delta: i64 = @as(i64, smith.value(i16));
    try expect_divsteps_match(delta, smith.value(u64), smith.value(u64));
}

test "safegcd: coverage-guided fuzz of divsteps_var vs branch-free divsteps" {
    try testing.fuzz({}, fuzz_divsteps, .{});
}
