//! Generic prime fields in Montgomery form over little-endian 64-bit limbs.
//!
//! `Field(limb_count, modulus)` returns a type whose elements are `[limb_count]u64`
//! holding `a * R mod p` with `R = 2^(64 * limb_count)`. All constants (the
//! Montgomery inverse, R^2, exponents) are derived at compile time from the
//! modulus, so bn254 (4 limbs), BLS12-381 (6 limbs) and P-256 (4 limbs) share one
//! audited implementation. Arithmetic is branch-free on secret data except the
//! final conditional subtraction, which is done with a mask.

const std = @import("std");
const arm64_u256 = @import("arm64_u256.zig");
const x86_64_u256 = @import("x86_64_u256.zig");
const assert = std.debug.assert;
const Prng = @import("../../testing/prng.zig").Prng;
const safegcd = @import("safegcd.zig");

pub fn Field(comptime limb_count: comptime_int, comptime modulus_int: anytype) type {
    comptime assert(limb_count >= 1 and limb_count <= 8);
    return struct {
        const Self = @This();
        pub const limbs = limb_count;
        pub const bits = 64 * limb_count;
        pub const Int = @Int(.unsigned, bits);
        const Wide = @Int(.unsigned, 2 * bits);
        pub const bytes_length = bits / 8;
        pub const modulus: Int = modulus_int;
        pub const modulus_limbs: [limbs]u64 = int_to_limbs(modulus);
        /// -p^-1 mod 2^64.
        const inverse_word: u64 = compute_inverse_word(modulus_limbs[0]);
        const x86_params: [limbs + 1]u64 = modulus_limbs ++ .{inverse_word};
        const r_mod: Wide = (@as(Wide, 1) << bits) % modulus;
        const r_squared: Int = @intCast((r_mod * r_mod) % modulus);
        const r_cubed: Int = @intCast((r_mod * r_squared) % modulus);

        comptime {
            assert(modulus % 2 == 1);
            assert(modulus > 3);
            assert(modulus_limbs[0] *% inverse_word == std.math.maxInt(u64));
        }

        limbs_value: [limbs]u64,

        pub const zero: Self = .{ .limbs_value = @splat(0) };
        pub const one: Self = from_int_comptime(1);

        fn int_to_limbs(value: Int) [limbs]u64 {
            var out: [limbs]u64 = undefined;
            inline for (0..limbs) |index| out[index] = @truncate(value >> (64 * index));
            return out;
        }

        fn limbs_to_int(value: [limbs]u64) Int {
            var out: Int = 0;
            inline for (0..limbs) |index| out |= @as(Int, value[index]) << (64 * index);
            return out;
        }

        fn compute_inverse_word(word: u64) u64 {
            // Newton iteration for word^-1 mod 2^64; each step doubles correct bits.
            var word_inverse: u64 = 1;
            for (0..6) |_| word_inverse *%= 2 -% word *% word_inverse;
            assert(word *% word_inverse == 1);
            return 0 -% word_inverse;
        }

        /// Element for a compile-time known integer (reduced modulo p).
        pub fn from_int_comptime(comptime value: comptime_int) Self {
            const reduced: Int = @intCast(@mod(value, @as(comptime_int, modulus)));
            const mont: Int = @intCast((@as(Wide, reduced) << bits) % modulus);
            return .{ .limbs_value = comptime int_to_limbs(mont) };
        }

        /// Element for a runtime integer; reduces modulo p first.
        pub fn from_int(value: Int) Self {
            const reduced = value % modulus;
            const plain: Self = .{ .limbs_value = int_to_limbs(reduced) };
            const result = plain.mul(.{ .limbs_value = comptime int_to_limbs(r_squared) });
            assert(result.is_canonical());
            return result;
        }

        /// Canonical integer value in [0, p).
        pub fn to_int(element: Self) Int {
            assert(element.is_canonical());
            var one_plain: [limbs]u64 = @splat(0);
            one_plain[0] = 1;
            const plain = element.mul(.{ .limbs_value = one_plain });
            const value = limbs_to_int(plain.limbs_value);
            assert(value < modulus);
            return value;
        }

        /// Parses a big-endian encoding; rejects values >= p (EVM precompile rule).
        pub fn from_bytes_be(bytes: *const [bytes_length]u8) ?Self {
            const value = std.mem.readInt(Int, bytes, .big);
            if (value >= modulus) return null;
            return from_int(value);
        }

        pub fn to_bytes_be(element: Self) [bytes_length]u8 {
            var out: [bytes_length]u8 = undefined;
            std.mem.writeInt(Int, &out, element.to_int(), .big);
            return out;
        }

        pub fn is_canonical(element: Self) bool {
            return limbs_to_int(element.limbs_value) < modulus;
        }

        pub fn is_zero(element: Self) bool {
            var accumulator: u64 = 0;
            for (element.limbs_value) |limb| accumulator |= limb;
            return accumulator == 0;
        }

        pub fn eql(a: Self, b: Self) bool {
            var accumulator: u64 = 0;
            for (a.limbs_value, b.limbs_value) |x, y| accumulator |= x ^ y;
            return accumulator == 0;
        }

        /// Subtracts p from `value` (with an extra top word) when value >= p.
        inline fn reduce_once(value: [limbs]u64, top: u64) Self {
            var difference: [limbs]u64 = undefined;
            var borrow: u1 = 0;
            inline for (0..limbs) |index| {
                const step1 = @subWithOverflow(value[index], modulus_limbs[index]);
                const step2 = @subWithOverflow(step1[0], borrow);
                difference[index] = step2[0];
                borrow = step1[1] | step2[1];
            }
            // Keep `value` when the subtraction borrowed past the top word.
            const keep_original = @as(u64, borrow) & ~top & 1;
            const mask = 0 -% keep_original;
            var out: [limbs]u64 = undefined;
            inline for (0..limbs) |index| {
                out[index] = (value[index] & mask) | (difference[index] & ~mask);
            }
            return .{ .limbs_value = out };
        }

        pub fn add(a: Self, b: Self) Self {
            if (comptime limbs == 4 and lazy_supported) {
                const sum = limbs_to_int(a.limbs_value) +% limbs_to_int(b.limbs_value);
                const reduced = @subWithOverflow(sum, modulus);
                const result: Self = .{
                    .limbs_value = int_to_limbs(if (reduced[1] == 0) reduced[0] else sum),
                };
                assert(result.is_canonical());
                return result;
            }
            var sum: [limbs]u64 = undefined;
            var carry: u1 = 0;
            inline for (0..limbs) |index| {
                const step1 = @addWithOverflow(a.limbs_value[index], b.limbs_value[index]);
                const step2 = @addWithOverflow(step1[0], carry);
                sum[index] = step2[0];
                carry = step1[1] | step2[1];
            }
            const result = reduce_once(sum, carry);
            assert(result.is_canonical());
            return result;
        }

        pub fn sub(a: Self, b: Self) Self {
            if (comptime limbs == 4 and lazy_supported) {
                const diff = @subWithOverflow(
                    limbs_to_int(a.limbs_value),
                    limbs_to_int(b.limbs_value),
                );
                const mask: Int = @bitCast(-@as(@Int(.signed, bits), diff[1]));
                const result: Self = .{ .limbs_value = int_to_limbs(diff[0] +% (modulus & mask)) };
                assert(result.is_canonical());
                return result;
            }
            var difference: [limbs]u64 = undefined;
            var borrow: u1 = 0;
            inline for (0..limbs) |index| {
                const step1 = @subWithOverflow(a.limbs_value[index], b.limbs_value[index]);
                const step2 = @subWithOverflow(step1[0], borrow);
                difference[index] = step2[0];
                borrow = step1[1] | step2[1];
            }
            // Add p back when the subtraction went negative.
            const mask = 0 -% @as(u64, borrow);
            var carry: u1 = 0;
            inline for (0..limbs) |index| {
                const step1 = @addWithOverflow(difference[index], modulus_limbs[index] & mask);
                const step2 = @addWithOverflow(step1[0], carry);
                difference[index] = step2[0];
                carry = step1[1] | step2[1];
            }
            const result: Self = .{ .limbs_value = difference };
            assert(result.is_canonical());
            return result;
        }

        pub fn neg(a: Self) Self {
            return zero.sub(a);
        }

        pub fn double(a: Self) Self {
            return a.add(a);
        }

        inline fn multiply_add(a: u64, b: u64, c: u64, carry: u64) struct { u64, u64 } {
            const wide = @as(u128, a) * b + c + carry;
            return .{ @truncate(wide), @truncate(wide >> 64) };
        }

        /// Adds `addend` into `accumulator[offset..offset + limbs]` with one carry chain and
        /// ripples the carry into the following words of the window.
        inline fn accumulate(
            accumulator: *[limbs + 2]u64,
            comptime offset: usize,
            addend: *const [limbs]u64,
        ) void {
            comptime assert(offset <= 1);
            var carry: u1 = 0;
            inline for (0..limbs) |j| {
                const step1 = @addWithOverflow(accumulator[offset + j], addend[j]);
                const step2 = @addWithOverflow(step1[0], carry);
                accumulator[offset + j] = step2[0];
                carry = step1[1] | step2[1];
            }
            inline for (offset + limbs..limbs + 2) |k| {
                const step = @addWithOverflow(accumulator[k], carry);
                accumulator[k] = step[0];
                carry = step[1];
            }
            assert(carry == 0);
        }

        /// Adds the row x * y[0..limbs] into the window: low halves at offset 0, high
        /// halves at offset 1, as two straight carry chains (adds/adcs on AArch64).
        inline fn accumulate_row(accumulator: *[limbs + 2]u64, x: u64, y: *const [limbs]u64) void {
            var low: [limbs]u64 = undefined;
            var high: [limbs]u64 = undefined;
            inline for (0..limbs) |j| {
                const product = @as(u128, x) * y[j];
                low[j] = @truncate(product);
                high[j] = @truncate(product >> 64);
            }
            accumulate(accumulator, 0, &low);
            accumulate(accumulator, 1, &high);
        }

        /// Montgomery product a * b * R^-1 mod p (CIOS, row-wise carry chains).
        pub fn mul(a: Self, b: Self) Self {
            if (!@inComptime() and limbs == 6 and lazy_supported and x86_64_u256.supported) {
                const res: Self = .{ .limbs_value = x86_64_u256.mont_mul_6(
                    a.limbs_value,
                    b.limbs_value,
                    x86_params,
                ) };
                assert(res.is_canonical());
                return res;
            }
            if (comptime limbs == 4 and lazy_supported) {
                if (comptime arm64_u256.supported) {
                    const params = [5]u64{
                        modulus_limbs[0], modulus_limbs[1], modulus_limbs[2], modulus_limbs[3],
                        inverse_word,
                    };
                    const result: Self = .{
                        .limbs_value = arm64_u256.mont_mul_4(a.limbs_value, b.limbs_value, params),
                    };
                    assert(result.is_canonical());
                    return result;
                }
                if (!@inComptime() and x86_64_u256.has_bmi2_adx()) {
                    const out = x86_64_u256.mont_mul_4(a.limbs_value, b.limbs_value, x86_params);
                    const res: Self = .{ .limbs_value = out };
                    assert(res.is_canonical());
                    return res;
                }
                // 4-limb no-extra-carry CIOS (4p < R => high + carry < 2^64).
                var t: [4]u64 = @splat(0);
                inline for (0..4) |i| {
                    var product: u128 = @as(u128, a.limbs_value[0]) * b.limbs_value[i] + t[0];
                    var high: u64 = @truncate(product >> 64);
                    const factor: u64 = @as(u64, @truncate(product)) *% inverse_word;
                    var reduced: u128 = @as(u128, factor) * modulus_limbs[0] +
                        @as(u64, @truncate(product));
                    var carry: u64 = @truncate(reduced >> 64);
                    inline for (1..4) |j| {
                        product = @as(u128, a.limbs_value[j]) * b.limbs_value[i] + t[j] + high;
                        high = @truncate(product >> 64);
                        reduced = @as(u128, factor) * modulus_limbs[j] +
                            @as(u64, @truncate(product)) + carry;
                        carry = @truncate(reduced >> 64);
                        t[j - 1] = @truncate(reduced);
                    }
                    t[3] = high + carry;
                }
                const c = limbs_to_int(t);
                const subbed = @subWithOverflow(c, modulus);
                const result: Self = .{
                    .limbs_value = int_to_limbs(if (subbed[1] == 0) subbed[0] else c),
                };
                assert(result.is_canonical());
                return result;
            }
            var t: [limbs + 2]u64 = @splat(0);
            inline for (0..limbs) |i| {
                accumulate_row(&t, b.limbs_value[i], &a.limbs_value);
                const m = t[0] *% inverse_word;
                accumulate_row(&t, m, &modulus_limbs);
                assert(t[0] == 0);
                inline for (0..limbs + 1) |k| t[k] = t[k + 1];
                t[limbs + 1] = 0;
            }
            assert(t[limbs] <= 1);
            const result = reduce_once(t[0..limbs].*, t[limbs]);
            assert(result.is_canonical());
            return result;
        }

        // Lazy reduction: double-width products reduced once (Montgomery REDC), for
        // extension-field formulas that combine several products before reducing.
        // Needs 4p < R so unreduced sums (< 2p) and combinations (< 2p^2 < pR) fit.

        /// A 2 * limbs product, little-endian, not reduced.
        pub const WideLimbs = [2 * limbs]u64;
        pub const lazy_supported = modulus < (@as(Int, 1) << (bits - 2));
        const modulus_squared_wide: WideLimbs = wide_from_int(@as(Wide, modulus) * modulus);

        fn wide_from_int(value: Wide) WideLimbs {
            var out: WideLimbs = undefined;
            inline for (0..2 * limbs) |index| out[index] = @truncate(value >> (64 * index));
            return out;
        }

        /// a + b without reduction; the result is below 2p and only valid as an input to
        /// `mul_wide`.
        pub fn add_unreduced(a: Self, b: Self) Self {
            comptime assert(lazy_supported);
            var sum: [limbs]u64 = undefined;
            var carry: u1 = 0;
            inline for (0..limbs) |index| {
                const step1 = @addWithOverflow(a.limbs_value[index], b.limbs_value[index]);
                const step2 = @addWithOverflow(step1[0], carry);
                sum[index] = step2[0];
                carry = step1[1] | step2[1];
            }
            assert(carry == 0);
            return .{ .limbs_value = sum };
        }

        /// The full product a * b (inputs below 2p), as 2 * limbs words.
        pub fn mul_wide(a: Self, b: Self) WideLimbs {
            comptime assert(lazy_supported);
            if (!@inComptime() and limbs == 4 and x86_64_u256.has_bmi2_adx()) {
                return @bitCast(x86_64_u256.mul_u512(
                    @bitCast(a.limbs_value),
                    @bitCast(b.limbs_value),
                ));
            }
            if (!@inComptime() and limbs == 6 and x86_64_u256.supported) {
                const t = x86_64_u256.mul_wide_6(a.limbs_value, b.limbs_value);
                assert(t[2 * limbs - 1] >> 62 == 0);
                return t;
            }
            if (comptime limbs == 4) {
                const prod = @as(Wide, limbs_to_int(a.limbs_value)) *
                    @as(Wide, limbs_to_int(b.limbs_value));
                return wide_from_int(prod);
            }
            var t: WideLimbs = @splat(0);
            inline for (0..limbs) |i| {
                var carry: u64 = 0;
                inline for (0..limbs) |j| {
                    const step = multiply_add(a.limbs_value[j], b.limbs_value[i], t[i + j], carry);
                    t[i + j] = step[0];
                    carry = step[1];
                }
                t[i + limbs] = carry;
            }
            // Inputs below 2p < R / 2 give a product below R^2 / 4.
            assert(t[2 * limbs - 1] >> 62 == 0);
            return t;
        }

        pub fn wide_add(a: WideLimbs, b: WideLimbs) WideLimbs {
            var out: WideLimbs = undefined;
            var carry: u1 = 0;
            inline for (0..2 * limbs) |index| {
                const step1 = @addWithOverflow(a[index], b[index]);
                const step2 = @addWithOverflow(step1[0], carry);
                out[index] = step2[0];
                carry = step1[1] | step2[1];
            }
            assert(carry == 0);
            return out;
        }

        fn wide_to_int(value: WideLimbs) Wide {
            var out: Wide = 0;
            inline for (0..2 * limbs) |index| out |= @as(Wide, value[index]) << (64 * index);
            return out;
        }

        /// a - b; the caller guarantees a >= b.
        pub fn wide_sub(a: WideLimbs, b: WideLimbs) WideLimbs {
            if (comptime limbs == 4) return wide_from_int(wide_to_int(a) - wide_to_int(b));
            var out: WideLimbs = undefined;
            var borrow: u1 = 0;
            inline for (0..2 * limbs) |index| {
                const step1 = @subWithOverflow(a[index], b[index]);
                const step2 = @subWithOverflow(step1[0], borrow);
                out[index] = step2[0];
                borrow = step1[1] | step2[1];
            }
            assert(borrow == 0);
            return out;
        }

        /// a - b + p^2, nonnegative for a, b below p^2.
        pub fn wide_sub_plus_p_squared(a: WideLimbs, b: WideLimbs) WideLimbs {
            if (comptime limbs == 4) {
                const p_sq: Wide = @as(Wide, modulus) * modulus;
                return wide_from_int(wide_to_int(a) + p_sq - wide_to_int(b));
            }
            return wide_sub(wide_add(a, modulus_squared_wide), b);
        }

        /// Montgomery reduction t * R^-1 mod p for t < p * R.
        pub fn reduce_wide(value: WideLimbs) Self {
            comptime assert(lazy_supported);
            if (!@inComptime() and limbs == 4 and x86_64_u256.has_bmi2_adx()) {
                const res: Self = .{
                    .limbs_value = x86_64_u256.mont_reduce_4(@bitCast(value), x86_params),
                };
                assert(res.is_canonical());
                return res;
            }
            if (!@inComptime() and limbs == 6 and x86_64_u256.supported) {
                const res: Self = .{
                    .limbs_value = x86_64_u256.mont_reduce_6(value, x86_params),
                };
                assert(res.is_canonical());
                return res;
            }
            if (comptime limbs == 4) {
                var t = value;
                var carry_top: u64 = 0;
                inline for (0..4) |i| {
                    const m = t[i] *% inverse_word;
                    var low: [4]u64 = undefined;
                    var high: [4]u64 = undefined;
                    inline for (0..4) |j| {
                        const prod = @as(u128, m) * modulus_limbs[j];
                        low[j] = @truncate(prod);
                        high[j] = @truncate(prod >> 64);
                    }
                    const cur = limbs_to_int(t[i..][0..4].*);
                    const s1 = @addWithOverflow(cur, limbs_to_int(low));
                    const s2 = @addWithOverflow(s1[0], @as(Int, high[0]) << 64 |
                        @as(Int, high[1]) << 128 | @as(Int, high[2]) << 192);
                    inline for (0..4) |j| t[i + j] = @truncate(s2[0] >> (64 * j));
                    assert(t[i] == 0);
                    const add_hi: u128 = @as(u128, t[i + 4]) + high[3] + s1[1] + s2[1] + carry_top;
                    t[i + 4] = @truncate(add_hi);
                    carry_top = @truncate(add_hi >> 64);
                }
                const c = limbs_to_int(t[4..8].*);
                const subbed = @subWithOverflow(c, modulus);
                const chosen = if (carry_top != 0 or subbed[1] == 0) subbed[0] else c;
                const result: Self = .{ .limbs_value = int_to_limbs(chosen) };
                assert(result.is_canonical());
                return result;
            }
            var t = value;
            var carry_top: u64 = 0;
            inline for (0..limbs) |i| {
                const m = t[i] *% inverse_word;
                var carry: u64 = 0;
                inline for (0..limbs) |j| {
                    const step = multiply_add(m, modulus_limbs[j], t[i + j], carry);
                    t[i + j] = step[0];
                    carry = step[1];
                }
                assert(t[i] == 0);
                const step1 = @addWithOverflow(t[i + limbs], carry);
                const step2 = @addWithOverflow(step1[0], carry_top);
                t[i + limbs] = step2[0];
                carry_top = @as(u64, step1[1]) + step2[1];
            }
            const result = reduce_once(t[limbs..].*, carry_top);
            assert(result.is_canonical());
            return result;
        }

        /// Table of largest multiples of p <= top * 2^252 (mod 2^256) for reducing values < 10p.
        const small_multiple_table: [31]u256 = if (limbs == 4 and lazy_supported) blk: {
            var table: [31]u256 = undefined;
            for (&table, 0..) |*entry, top| {
                const q = (@as(u512, top) << 252) / modulus;
                entry.* = @truncate(q * modulus);
            }
            break :blk table;
        } else @splat(0);

        /// Reduces a 320-bit value below 10p into canonical `[0, p)` (BN254 non-residue helper).
        pub inline fn reduce_small_multiple(wide: u320) Self {
            comptime assert(limbs == 4 and lazy_supported);
            const top: usize = @as(u8, @truncate(wide >> 252));
            const partial = @as(u256, @truncate(wide)) -%
                small_multiple_table[@min(top, small_multiple_table.len - 1)];
            const reduced = @subWithOverflow(partial, modulus);
            const result: Self = .{
                .limbs_value = int_to_limbs(if (reduced[1] == 0) reduced[0] else partial),
            };
            assert(result.is_canonical());
            return result;
        }

        pub inline fn raw_u256(a: Self) u256 {
            comptime assert(limbs == 4);
            return limbs_to_int(a.limbs_value);
        }

        pub inline fn add_fast4(a: Self, b: Self) Self {
            comptime assert(limbs == 4 and lazy_supported);
            const sum = limbs_to_int(a.limbs_value) +% limbs_to_int(b.limbs_value);
            const reduced = @subWithOverflow(sum, modulus);
            const result: Self = .{
                .limbs_value = int_to_limbs(if (reduced[1] == 0) reduced[0] else sum),
            };
            assert(result.is_canonical());
            return result;
        }

        pub inline fn sub_fast4(a: Self, b: Self) Self {
            comptime assert(limbs == 4 and lazy_supported);
            const diff = @subWithOverflow(
                limbs_to_int(a.limbs_value),
                limbs_to_int(b.limbs_value),
            );
            const mask: Int = @bitCast(-@as(@Int(.signed, bits), diff[1]));
            const result: Self = .{ .limbs_value = int_to_limbs(diff[0] +% (modulus & mask)) };
            assert(result.is_canonical());
            return result;
        }

        pub inline fn double_fast4(a: Self) Self {
            return add_fast4(a, a);
        }

        /// a / 2 mod p for 4-limb fields with 2p < 2^256 (branch-free).
        pub inline fn half_fast4(a: Self) Self {
            comptime assert(limbs == 4 and lazy_supported);
            const v = limbs_to_int(a.limbs_value);
            const odd_mask: Int = 0 -% (v & 1);
            const sum = v +% (modulus & odd_mask);
            assert((sum & 1) == 0);
            const result: Self = .{ .limbs_value = int_to_limbs(sum >> 1) };
            assert(result.is_canonical());
            return result;
        }

        /// 4-limb no-extra-carry CIOS Montgomery product (inlined for BN254).
        pub inline fn mul_fast4(a: Self, b: Self) Self {
            comptime assert(limbs == 4 and lazy_supported);
            if (comptime arm64_u256.supported) {
                const params = [5]u64{
                    modulus_limbs[0], modulus_limbs[1], modulus_limbs[2], modulus_limbs[3],
                    inverse_word,
                };
                const result: Self = .{
                    .limbs_value = arm64_u256.mont_mul_4(a.limbs_value, b.limbs_value, params),
                };
                assert(result.is_canonical());
                return result;
            }
            if (!@inComptime() and x86_64_u256.supported and x86_64_u256.has_bmi2_adx()) {
                const params = [5]u64{
                    modulus_limbs[0], modulus_limbs[1], modulus_limbs[2], modulus_limbs[3],
                    inverse_word,
                };
                const result: Self = .{
                    .limbs_value = x86_64_u256.mont_mul_4(a.limbs_value, b.limbs_value, params),
                };
                assert(result.is_canonical());
                return result;
            }
            var t: [4]u64 = @splat(0);
            inline for (0..4) |i| {
                var product: u128 = @as(u128, a.limbs_value[0]) * b.limbs_value[i] + t[0];
                var high: u64 = @truncate(product >> 64);
                const factor: u64 = @as(u64, @truncate(product)) *% inverse_word;
                var reduced: u128 = @as(u128, factor) * modulus_limbs[0] +
                    @as(u64, @truncate(product));
                var carry: u64 = @truncate(reduced >> 64);
                inline for (1..4) |j| {
                    product = @as(u128, a.limbs_value[j]) * b.limbs_value[i] + t[j] + high;
                    high = @truncate(product >> 64);
                    reduced = @as(u128, factor) * modulus_limbs[j] +
                        @as(u64, @truncate(product)) + carry;
                    carry = @truncate(reduced >> 64);
                    t[j - 1] = @truncate(reduced);
                }
                t[3] = high + carry;
            }
            const c = limbs_to_int(t);
            const subbed = @subWithOverflow(c, modulus);
            const result: Self = .{
                .limbs_value = int_to_limbs(if (subbed[1] == 0) subbed[0] else c),
            };
            assert(result.is_canonical());
            return result;
        }

        /// `p * 2^256`: adding it preserves Montgomery reduction mod p.
        pub const modulus_wide: Wide = @as(Wide, modulus) << bits;

        /// `lhs - rhs` in u512, adding `p * 2^256` on borrow (both inputs < p * 2^256).
        pub inline fn sub_wide_u512(lhs: u512, rhs: u512) u512 {
            comptime assert(limbs == 4 and lazy_supported);
            assert(lhs < modulus_wide and rhs < modulus_wide);
            const diff = @subWithOverflow(lhs, rhs);
            const lo: u256 = @truncate(diff[0]);
            const hi: u256 = @truncate(diff[0] >> bits);
            const hi_out = if (diff[1] != 0) hi +% modulus else hi;
            return (@as(u512, hi_out) << bits) | lo;
        }

        /// `a + b` in u512 mod `p * 2^256` (both inputs `< p * 2^256`).
        pub inline fn add_wide_u512(a: u512, b: u512) u512 {
            comptime assert(limbs == 4 and lazy_supported);
            assert(a < modulus_wide and b < modulus_wide);
            const sum = a + b;
            const lo: u256 = @truncate(sum);
            const hi: u256 = @truncate(sum >> bits);
            const reduced = @subWithOverflow(hi, modulus);
            const hi_out = if (reduced[1] == 0) reduced[0] else hi;
            return (@as(u512, hi_out) << bits) | lo;
        }

        /// `9 * x` mod `p * 2^256` for `x < p * 2^256` (BN254 non-residue lazy helper).
        pub inline fn mul9_wide_u512(x: u512) u512 {
            comptime assert(limbs == 4 and lazy_supported);
            assert(x < modulus_wide);
            const lo: u256 = @truncate(x);
            const hi: u256 = @truncate(x >> bits);
            const lo9: u320 = @as(u320, lo) * 9;
            const res_lo: u256 = @truncate(lo9);
            const carry: u320 = lo9 >> bits;
            const hi_red: u256 = reduce_small_multiple(@as(u320, hi) * 9 + carry).raw_u256();
            return (@as(u512, hi_red) << bits) | res_lo;
        }

        /// 4-limb CIOS Montgomery reduction of `wide < p * 2^256`. Out-of-line so u512
        /// passes in 8 registers on AArch64 and callers stay compact in L1I cache.
        pub fn reduce_wide_u512(wide: u512) Self {
            comptime assert(limbs == 4 and lazy_supported);
            assert(wide < modulus_wide);
            if (comptime arm64_u256.supported) {
                const params = [5]u64{
                    modulus_limbs[0], modulus_limbs[1], modulus_limbs[2], modulus_limbs[3],
                    inverse_word,
                };
                const result: Self = .{ .limbs_value = arm64_u256.mont_reduce_4(wide, params) };
                assert(result.is_canonical());
                return result;
            }
            if (!@inComptime() and x86_64_u256.supported and x86_64_u256.has_bmi2_adx()) {
                const params = [5]u64{
                    modulus_limbs[0], modulus_limbs[1], modulus_limbs[2], modulus_limbs[3],
                    inverse_word,
                };
                const result: Self = .{ .limbs_value = x86_64_u256.mont_reduce_4(wide, params) };
                assert(result.is_canonical());
                return result;
            }
            var t: [8]u64 = @bitCast(wide);
            var carry_top: u64 = 0;
            inline for (0..4) |i| {
                const factor = t[i] *% inverse_word;
                const p0: u128 = @as(u128, factor) * modulus_limbs[0] + t[i];
                var carry: u64 = @truncate(p0 >> 64);
                inline for (1..4) |j| {
                    const prod: u128 = @as(u128, factor) * modulus_limbs[j] + t[i + j] + carry;
                    t[i + j] = @truncate(prod);
                    carry = @truncate(prod >> 64);
                }
                const hi: u128 = @as(u128, t[i + 4]) + carry + carry_top;
                t[i + 4] = @truncate(hi);
                carry_top = @truncate(hi >> 64);
            }
            assert(carry_top == 0);
            const c = limbs_to_int(.{ t[4], t[5], t[6], t[7] });
            const subbed = @subWithOverflow(c, modulus);
            const chosen = if (subbed[1] == 0) subbed[0] else c;
            const result: Self = .{ .limbs_value = int_to_limbs(chosen) };
            assert(result.is_canonical());
            return result;
        }

        pub fn square(a: Self) Self {
            return a.mul(a);
        }

        /// a^exponent for a public exponent (square-and-multiply, MSB first).
        const pow_window = 5;

        /// a^exponent with a left-to-right sliding window (odd powers a, a^3, ..., a^31).
        /// The exponent must be public: the multiplication pattern follows its bits. The
        /// base may be secret (fixed-exponent uses such as Fermat inversion stay uniform).
        pub fn pow(a: Self, exponent: Int) Self {
            if (exponent == 0) return one;
            var table: [1 << (pow_window - 1)]Self = undefined;
            table[0] = a;
            const a_squared = a.square();
            for (1..table.len) |index| table[index] = table[index - 1].mul(a_squared);
            var result = one;
            var started = false;
            var top: i32 = bits - 1 - @as(i32, @clz(exponent));
            while (top >= 0) {
                if ((exponent >> @intCast(top)) & 1 == 0) {
                    result = result.square();
                    top -= 1;
                    continue;
                }
                // Longest window [low, top] of at most pow_window bits ending in a one.
                var low: i32 = @max(top - (pow_window - 1), 0);
                while ((exponent >> @intCast(low)) & 1 == 0) low += 1;
                const width: u32 = @intCast(top - low + 1);
                const mask = (@as(Int, 1) << @intCast(width)) - 1;
                const value: u32 = @intCast((exponent >> @intCast(low)) & mask);
                assert(value & 1 == 1 and value < (1 << pow_window));
                if (started) {
                    for (0..width) |_| result = result.square();
                    result = result.mul(table[value >> 1]);
                } else {
                    result = table[value >> 1];
                    started = true;
                }
                top = low - 1;
            }
            assert(started);
            return result;
        }

        /// Multiplicative inverse via Fermat in constant time; inverse(0) = 0. Use this
        /// for secret values.
        pub fn inverse_constant_time(a: Self) Self {
            const result = a.pow(modulus - 2);
            assert(a.is_zero() or result.mul(a).eql(one));
            return result;
        }

        /// Multiplicative inverse in variable time (Bernstein-Yang safegcd), for public
        /// values only (every current user: precompiles and verification); 5-7x faster
        /// than `inverse_constant_time`. inverse(0) = 0. With a = x R stored, safegcd returns
        /// x^-1 R^-1, and one Montgomery product with R^3 gives x^-1 R.
        pub fn inverse(a: Self) Self {
            const stored = limbs_to_int(a.limbs_value);
            assert(stored < modulus);
            const inverted = safegcd.Modulus(Int, modulus).invert(stored);
            const plain: Self = .{ .limbs_value = int_to_limbs(inverted) };
            const result = plain.mul(.{ .limbs_value = comptime int_to_limbs(r_cubed) });
            assert(a.is_zero() == result.is_zero());
            return result;
        }

        /// Square root when p = 3 mod 4; null when `a` is not a square.
        pub fn sqrt(a: Self) ?Self {
            comptime assert(modulus % 4 == 3);
            const candidate = a.pow((modulus + 1) / 4);
            if (!candidate.square().eql(a)) return null;
            return candidate;
        }

        /// Legendre-style check: true for zero and quadratic residues.
        pub fn is_square(a: Self) bool {
            const symbol = a.pow((modulus - 1) / 2);
            return symbol.is_zero() or symbol.eql(one);
        }

        /// Sign of the canonical value, as used by hash-to-curve: value mod 2.
        pub fn is_odd(a: Self) bool {
            return a.to_int() & 1 == 1;
        }
    };
}

// Tests use the bn254 base field (4 limbs, 254 bits), the P-256 field (4 limbs,
// full 256 bits, exercising the carry word), and the BLS12-381 field (6 limbs).
const bn254_p = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47;
const p256_p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
const bls_p = (0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf << 192) |
    0x6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

const testing = std.testing;

fn check_lazy_reduction(comptime F: type, seed: u64) !void {
    var prng = Prng.init(seed);
    for (0..500) |round| {
        const random = F.from_int(prng.int(F.Int) % F.modulus);
        const a = if (round == 0) F.from_int(F.modulus - 1) else random;
        const b = if (round == 0) a else F.from_int(prng.int(F.Int) % F.modulus);
        const c = F.from_int(prng.int(F.Int) % F.modulus);
        const d = F.from_int(prng.int(F.Int) % F.modulus);
        try testing.expect(F.reduce_wide(F.mul_wide(a, b)).eql(a.mul(b)));
        // Karatsuba Fp2 combinations as used by the towers.
        const ab = F.mul_wide(a, b);
        const cd = F.mul_wide(c, d);
        const real = F.reduce_wide(F.wide_sub_plus_p_squared(ab, cd));
        try testing.expect(real.eql(a.mul(b).sub(c.mul(d))));
        const cross = F.mul_wide(F.add_unreduced(a, c), F.add_unreduced(b, d));
        const imaginary = F.reduce_wide(F.wide_sub(F.wide_sub(cross, ab), cd));
        try testing.expect(imaginary.eql(a.mul(d).add(c.mul(b))));
    }
}

test "montgomery: sliding-window pow on edge exponents" {
    const F = Field(6, bls_p);
    var prng = Prng.init(0x706f77);
    const a = F.from_int(prng.int(u384) % F.modulus);
    try testing.expect(a.pow(0).eql(F.one));
    try testing.expect(a.pow(1).eql(a));
    try testing.expect(a.pow(2).eql(a.square()));
    try testing.expect(a.pow(31).eql(a.pow(16).mul(a.pow(15))));
    try testing.expect(a.pow(32).eql(a.pow(16).square()));
    try testing.expect(a.pow(F.modulus - 1).eql(F.one));
    try testing.expect(a.pow(F.modulus - 2).mul(a).eql(F.one));
    const max = std.math.maxInt(F.Int);
    try testing.expect(a.pow(max).eql(a.pow(max - 1).mul(a)));
}

test "montgomery: lazy reduction matches mul for bn254 and bls12-381" {
    try check_lazy_reduction(Field(4, bn254_p), 0x6c617a);
    try check_lazy_reduction(Field(6, bls_p), 0x6c617b);
    try testing.expect(!Field(4, p256_p).lazy_supported);
}

fn check_field_against_big_ints(comptime F: type, seed: u64) !void {
    const Wide = @Int(.unsigned, 2 * F.bits);
    var prng = Prng.init(seed);
    for (0..400) |round| {
        var a_int: F.Int = 0;
        var b_int: F.Int = 0;
        for (0..F.limbs) |index| {
            a_int |= @as(F.Int, prng.int(u64)) << @intCast(64 * index);
            b_int |= @as(F.Int, prng.int(u64)) << @intCast(64 * index);
        }
        // Mix in edge values near 0 and p.
        if (round % 7 == 0) a_int = F.modulus - 1 - (round % 3);
        if (round % 11 == 0) b_int = round % 2;
        a_int %= F.modulus;
        b_int %= F.modulus;
        const a = F.from_int(a_int);
        const b = F.from_int(b_int);
        try testing.expectEqual(a_int, a.to_int());
        try testing.expectEqual((@as(Wide, a_int) + b_int) % F.modulus, a.add(b).to_int());
        try testing.expectEqual(
            (@as(Wide, a_int) + F.modulus - b_int) % F.modulus,
            a.sub(b).to_int(),
        );
        try testing.expectEqual((@as(Wide, a_int) * b_int) % F.modulus, a.mul(b).to_int());
        try testing.expectEqual((@as(Wide, a_int) * a_int) % F.modulus, a.square().to_int());
        if (round % 50 == 0 and !a.is_zero()) {
            try testing.expect(a.inverse().mul(a).eql(F.one));
            try testing.expect(a.inverse().eql(a.inverse_constant_time()));
            const s = a.square();
            const root = s.sqrt().?;
            try testing.expect(root.eql(a) or root.eql(a.neg()));
            try testing.expect(s.is_square());
        }
    }
}

test "montgomery: bn254 base field matches big-int arithmetic" {
    try check_field_against_big_ints(Field(4, bn254_p), 1);
}

test "montgomery: p256 field (full-width modulus) matches big-int arithmetic" {
    try check_field_against_big_ints(Field(4, p256_p), 2);
}

test "montgomery: bls12-381 base field matches big-int arithmetic" {
    try check_field_against_big_ints(Field(6, bls_p), 3);
}

test "montgomery: byte encoding rejects non-canonical values" {
    const F = Field(4, bn254_p);
    var bytes: [32]u8 = undefined;
    std.mem.writeInt(u256, &bytes, bn254_p, .big);
    try testing.expect(F.from_bytes_be(&bytes) == null);
    std.mem.writeInt(u256, &bytes, bn254_p - 1, .big);
    const element = F.from_bytes_be(&bytes).?;
    try testing.expectEqualSlices(u8, &bytes, &element.to_bytes_be());
    try testing.expect(element.add(F.one).is_zero());
}

fn fuzz_one(_: void, smith: *testing.Smith) anyerror!void {
    const F = Field(4, p256_p);
    const a_int = smith.value(u256) % F.modulus;
    const b_int = smith.value(u256) % F.modulus;
    const a = F.from_int(a_int);
    const b = F.from_int(b_int);
    try testing.expectEqual((@as(u512, a_int) * b_int) % F.modulus, a.mul(b).to_int());
    try testing.expect(a.sub(b).add(b).eql(a));
    try testing.expect(a.inverse().eql(a.inverse_constant_time()));
    // Lazy reduction on bn254 (the only tower using it) against the fused product.
    const L = Field(4, bn254_p);
    const c = L.from_int(smith.value(u256) % L.modulus);
    const d = L.from_int(smith.value(u256) % L.modulus);
    try testing.expect(L.reduce_wide(L.mul_wide(c, d)).eql(c.mul(d)));
    const sum_product = L.mul_wide(L.add_unreduced(c, d), L.add_unreduced(d, c));
    try testing.expect(L.reduce_wide(sum_product).eql(c.add(d).square()));
}

test "montgomery: coverage-guided fuzz" {
    try testing.fuzz({}, fuzz_one, .{});
}
