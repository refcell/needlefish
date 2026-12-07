//! Fixed-capacity big-integer helpers for the MODEXP precompile.
//!
//! Numbers are little-endian slices of 64-bit limbs owned by the caller, so nothing here
//! allocates. `Padded` views a big-endian byte string that is logically right-padded with
//! zeros (the EVM precompile input rule) without materializing the padding.
//! `std.math.big` is used only as a test oracle.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const Prng = @import("../../testing/prng.zig").Prng;

pub const Limb = u64;
pub const limb_bits = 64;
pub const limb_bytes = 8;
pub const has_arm64_mont32: bool = builtin.cpu.arch == .aarch64;

comptime {
    assert(@bitSizeOf(Limb) == limb_bits);
    assert(limb_bytes * 8 == limb_bits);
}

/// A big-endian integer of `len` bytes whose last `len - data.len` bytes are zero.
pub const Padded = struct {
    data: []const u8,
    len: u64,

    pub fn from_slice(bytes: []const u8) Padded {
        return .{ .data = bytes, .len = bytes.len };
    }

    /// Byte at distance `from_end` from the least significant end; zero beyond the top.
    pub fn byte_at(padded: Padded, from_end: u64) u8 {
        if (from_end >= padded.len) return 0;
        const position = padded.len - 1 - from_end;
        return if (position < padded.data.len) padded.data[@intCast(position)] else 0;
    }

    /// The `index`-th 64-bit little-endian limb of the value.
    pub fn limb_at(padded: Padded, index: u64) Limb {
        assert(padded.data.len <= padded.len);
        var value: Limb = 0;
        var step: u64 = limb_bytes;
        const base = index *| limb_bytes;
        while (step > 0) {
            step -= 1;
            value = (value << 8) | padded.byte_at(base +| step);
        }
        return value;
    }

    pub fn bit(padded: Padded, index: u64) bool {
        const byte = padded.byte_at(index / 8);
        return (byte >> @as(u3, @intCast(index % 8))) & 1 == 1;
    }

    /// Position of the first non-zero byte, or null when the value is zero.
    fn first_nonzero(padded: Padded) ?u64 {
        assert(padded.data.len <= padded.len);
        for (padded.data, 0..) |byte, position| {
            if (byte != 0) return position;
        }
        return null;
    }

    pub fn bit_length(padded: Padded) u64 {
        const position = padded.first_nonzero() orelse return 0;
        const byte = padded.data[@intCast(position)];
        const bits_in_byte: u64 = 8 - @clz(byte);
        return (padded.len - position - 1) * 8 + bits_in_byte;
    }

    /// Number of limbs needed to hold the value (zero for zero).
    pub fn significant_limbs(padded: Padded) u64 {
        return (padded.bit_length() + limb_bits - 1) / limb_bits;
    }

    /// Writes limbs `0..out.len`; the value must fit.
    pub fn load_limbs(padded: Padded, out: []Limb) void {
        assert(padded.significant_limbs() <= out.len);
        for (out, 0..) |*limb, index| limb.* = padded.limb_at(index);
    }
};

pub fn trimmed_len(limbs: []const Limb) u32 {
    var length = limbs.len;
    while (length > 0 and limbs[length - 1] == 0) length -= 1;
    return @intCast(length);
}

pub fn bit_length_limbs(limbs: []const Limb) u32 {
    const length = trimmed_len(limbs);
    if (length == 0) return 0;
    return length * limb_bits - @clz(limbs[length - 1]);
}

pub fn is_zero(limbs: []const Limb) bool {
    return trimmed_len(limbs) == 0;
}

/// Compares two numbers of equal limb count.
pub fn compare(a: []const Limb, b: []const Limb) std.math.Order {
    assert(a.len == b.len);
    var index = a.len;
    while (index > 0) {
        index -= 1;
        if (a[index] != b[index]) return std.math.order(a[index], b[index]);
    }
    return .eq;
}

/// out = a + b over equal limb counts; returns the carry. `out` may alias an input.
pub fn add(out: []Limb, a: []const Limb, b: []const Limb) u1 {
    assert(out.len == a.len and a.len == b.len);
    var carry: u1 = 0;
    for (out, a, b) |*limb, x, y| {
        const first = @addWithOverflow(x, y);
        const second = @addWithOverflow(first[0], carry);
        limb.* = second[0];
        carry = first[1] | second[1];
    }
    return carry;
}

/// out += b where b has at most out.len limbs; returns the carry.
pub fn add_short(out: []Limb, b: []const Limb) u1 {
    assert(b.len <= out.len);
    var carry: u1 = 0;
    for (out, 0..) |*limb, index| {
        const y: Limb = if (index < b.len) b[index] else 0;
        const first = @addWithOverflow(limb.*, y);
        const second = @addWithOverflow(first[0], carry);
        limb.* = second[0];
        carry = first[1] | second[1];
    }
    return carry;
}

/// out = a - b over equal limb counts; returns the borrow. `out` may alias an input.
pub fn sub(out: []Limb, a: []const Limb, b: []const Limb) u1 {
    assert(out.len == a.len and a.len == b.len);
    var borrow: u1 = 0;
    for (out, a, b) |*limb, x, y| {
        const first = @subWithOverflow(x, y);
        const second = @subWithOverflow(first[0], borrow);
        limb.* = second[0];
        borrow = first[1] | second[1];
    }
    return borrow;
}

/// out = a << shift for shift < 64; returns the bits shifted out. May alias.
pub fn shift_left_bits(out: []Limb, a: []const Limb, shift: u6) Limb {
    assert(out.len == a.len);
    if (shift == 0) {
        @memcpy(out, a);
        return 0;
    }
    const back: u6 = @intCast(limb_bits - @as(u7, shift));
    var index = a.len;
    var spill: Limb = 0;
    if (index > 0) spill = a[index - 1] >> back;
    while (index > 1) {
        index -= 1;
        out[index] = (a[index] << shift) | (a[index - 1] >> back);
    }
    if (index > 0) out[0] = a[0] << shift;
    return spill;
}

/// out = a >> shift_bits for any shift_bits; out.len == a.len. May alias.
pub fn shift_right_bits(out: []Limb, a: []const Limb, shift_bits: u32) void {
    assert(out.len == a.len);
    const whole: usize = shift_bits / limb_bits;
    const part: u6 = @intCast(shift_bits % limb_bits);
    for (0..out.len) |index| {
        const low: Limb = if (index + whole < a.len) a[index + whole] else 0;
        const high: Limb = if (index + whole + 1 < a.len) a[index + whole + 1] else 0;
        if (part == 0) {
            out[index] = low;
        } else {
            const back: u6 = @intCast(limb_bits - @as(u7, part));
            out[index] = (low >> part) | (high << back);
        }
    }
}

pub fn trailing_zero_bits(limbs: []const Limb) u32 {
    var total: u32 = 0;
    for (limbs) |limb| {
        if (limb != 0) return total + @ctz(limb);
        total += limb_bits;
    }
    return total;
}

/// out = low `out.len` limbs of a * b. `out` must not alias the inputs.
pub fn mul_low(out: []Limb, a: []const Limb, b: []const Limb) void {
    assert(out.ptr != a.ptr and out.ptr != b.ptr);
    @memset(out, 0);
    for (a, 0..) |x, i| {
        if (i >= out.len) break;
        var carry: Limb = 0;
        var j: usize = 0;
        while (j < b.len and i + j < out.len) : (j += 1) {
            const wide = @as(u128, x) * b[j] + out[i + j] + carry;
            out[i + j] = @truncate(wide);
            carry = @intCast(wide >> 64);
        }
        if (i + j < out.len) out[i + j] = carry;
    }
}

/// x with a * x == 1 (mod 2^64) for odd a (Newton iteration, 3 bits correct to start).
pub fn inverse_limb(a: Limb) Limb {
    assert(a & 1 == 1);
    var x = a;
    for (0..5) |_| x *%= 2 -% a *% x;
    assert(a *% x == 1);
    return x;
}

/// out = a^-1 mod 2^(64 * out.len) for odd a; `scratch` holds 2 * out.len limbs.
pub fn inverse_mod_pow2(out: []Limb, a: []const Limb, scratch: []Limb) void {
    const count = out.len;
    assert(count > 0 and a.len == count and a[0] & 1 == 1);
    assert(scratch.len >= 2 * count);
    @memset(out, 0);
    out[0] = inverse_limb(a[0]);
    const product = scratch[0..count];
    const next = scratch[count .. 2 * count];
    var precision: usize = 1;
    while (precision < count) : (precision *= 2) {
        mul_low(product, a, out); // 1 + 2^precision * junk
        // product = 2 - product
        var borrow: u1 = 0;
        for (product, 0..) |*limb, index| {
            const two: Limb = if (index == 0) 2 else 0;
            const first = @subWithOverflow(two, limb.*);
            const second = @subWithOverflow(first[0], borrow);
            limb.* = second[0];
            borrow = first[1] | second[1];
        }
        mul_low(next, out, product);
        @memcpy(out, next);
    }
    mul_low(product, a, out);
    assert(product[0] == 1);
}

/// -m0^-1 mod 2^64, the Montgomery constant for an odd modulus limb.
pub fn montgomery_constant(m0: Limb) Limb {
    return 0 -% inverse_limb(m0);
}

/// out = a * b * 2^(-64 n) mod m (CIOS) for odd m with n = m.len limbs, a, b < m.
/// `t` is scratch of n + 2 limbs. `out` may alias `a` or `b`.
pub fn montgomery_mul(
    out: []Limb,
    a: []const Limb,
    b: []const Limb,
    m: []const Limb,
    constant: Limb,
    t: []Limb,
) void {
    switch (m.len) {
        // Small moduli get a compile-time length so LLVM unrolls the loops.
        inline 1...specialized_limbs_max => |count| {
            montgomery_mul_n(count, out, a, b, m, constant, t);
        },
        16 => {
            var w = mul_wide_16(a[0..16], b[0..16]);
            montgomery_reduce_fixed(16, out[0..16], &w, m[0..16], constant);
        },
        32 => {
            var w = mul_wide_32(a[0..32], b[0..32]);
            montgomery_reduce_fixed(32, out[0..32], &w, m[0..32], constant);
        },
        else => montgomery_mul_n(m.len, out, a, b, m, constant, t),
    }
}

/// Moduli up to this many limbs (512 bits) use length-specialized code.
const specialized_limbs_max = 8;

inline fn montgomery_mul_n(
    n: usize,
    out: []Limb,
    a: []const Limb,
    b: []const Limb,
    m: []const Limb,
    constant: Limb,
    t: []Limb,
) void {
    assert(n > 0 and m.len == n and a.len == n and b.len == n and out.len == n and t.len >= n + 2);
    assert(m[0] & 1 == 1);
    const acc = t[0 .. n + 2];
    @memset(acc, 0);
    for (b) |bi| {
        // Small (comptime) lengths: fused shifting loops; large: unrolled row helper.
        if (n <= specialized_limbs_max) cios_row_small(n, acc, a, m, bi, constant) else {
            cios_row_large(n, acc, a, m, bi, constant);
        }
    }
    if (acc[n] != 0 or compare(acc[0..n], m) != .lt) {
        _ = sub(out, acc[0..n], m);
    } else {
        @memcpy(out, acc[0..n]);
    }
}

/// out = a * a * 2^(-64 n) mod m for odd m, a < m: a dedicated square (half the products of
/// `montgomery_mul`) followed by word-by-word Montgomery reduction. `t` holds 2 * n limbs.
/// `out` may alias `a`.
pub fn montgomery_sqr(
    out: []Limb,
    a: []const Limb,
    m: []const Limb,
    constant: Limb,
    t: []Limb,
) void {
    switch (m.len) {
        inline 1...specialized_limbs_max => |count| montgomery_sqr_n(count, out, a, m, constant, t),
        16 => {
            var w = sqr_wide_16(a[0..16]);
            montgomery_reduce_fixed(16, out[0..16], &w, m[0..16], constant);
        },
        32 => {
            var w = sqr_wide_32(a[0..32]);
            montgomery_reduce_fixed(32, out[0..32], &w, m[0..32], constant);
        },
        else => montgomery_sqr_n(m.len, out, a, m, constant, t),
    }
}

inline fn montgomery_sqr_n(
    n: usize,
    out: []Limb,
    a: []const Limb,
    m: []const Limb,
    constant: Limb,
    t: []Limb,
) void {
    assert(n > 0 and m.len == n and a.len == n and out.len == n and t.len >= 2 * n);
    assert(m[0] & 1 == 1);
    const w = t[0 .. 2 * n];
    @memset(w, 0);
    for (0..n - 1) |i| { // off-diagonal products a[i] * a[j], j > i
        w[i + n] = mul_add_row_sized(n, w[2 * i + 1 .. i + n], a[i + 1 .. n], a[i]);
    }
    assert(shift_left_bits(w, w, 1) == 0);
    var carry: Limb = 0;
    for (0..n) |i| { // diagonal a[i]^2
        const square = @as(u128, a[i]) * a[i];
        const low = @as(u128, w[2 * i]) + @as(Limb, @truncate(square)) + carry;
        w[2 * i] = @truncate(low);
        const high = @as(u128, w[2 * i + 1]) + @as(Limb, @intCast(square >> 64)) + (low >> 64);
        w[2 * i + 1] = @truncate(high);
        carry = @intCast(high >> 64);
    }
    assert(carry == 0);
    var pending: Limb = 0; // carry into position i + n of the next row
    for (0..n) |i| {
        const q = w[i] *% constant;
        const row_carry = mul_add_row_sized(n, w[i..][0..n], m, q);
        const top = @as(u128, w[i + n]) + row_carry + pending;
        w[i + n] = @truncate(top);
        pending = @intCast(top >> 64);
    }
    const result = w[n .. 2 * n];
    if (pending != 0 or compare(result, m) != .lt) {
        _ = sub(out, result, m);
    } else {
        @memcpy(out, result);
    }
}

inline fn cios_row_small(
    n: usize,
    acc: []Limb,
    a: []const Limb,
    m: []const Limb,
    bi: Limb,
    constant: Limb,
) void {
    assert(acc.len == n + 2 and a.len == n);
    var carry: Limb = 0;
    for (0..n) |j| {
        const wide = @as(u128, a[j]) * bi + acc[j] + carry;
        acc[j] = @truncate(wide);
        carry = @intCast(wide >> 64);
    }
    const top = @as(u128, acc[n]) + carry;
    acc[n] = @truncate(top);
    acc[n + 1] = @intCast(top >> 64);
    const q = acc[0] *% constant;
    var wide = @as(u128, q) * m[0] + acc[0];
    carry = @intCast(wide >> 64);
    for (1..n) |j| {
        wide = @as(u128, q) * m[j] + acc[j] + carry;
        acc[j - 1] = @truncate(wide);
        carry = @intCast(wide >> 64);
    }
    const high = @as(u128, acc[n]) + carry;
    acc[n - 1] = @truncate(high);
    acc[n] = acc[n + 1] + @as(Limb, @intCast(high >> 64));
}

fn cios_row_large(
    n: usize,
    acc: []Limb,
    a: []const Limb,
    m: []const Limb,
    bi: Limb,
    constant: Limb,
) void {
    assert(acc.len == n + 2 and a.len == n);
    const carry = mul_add_row(acc[0..n], a, bi);
    const top = @as(u128, acc[n]) + carry;
    acc[n] = @truncate(top);
    acc[n + 1] = @intCast(top >> 64);
    const q = acc[0] *% constant;
    const reduce_carry = mul_add_row(acc[0..n], m, q);
    assert(acc[0] == 0);
    const high = @as(u128, acc[n]) + reduce_carry;
    std.mem.copyForwards(Limb, acc[0 .. n - 1], acc[1..n]);
    acc[n - 1] = @truncate(high);
    acc[n] = acc[n + 1] + @as(Limb, @intCast(high >> 64));
}

/// `mul_add_row`, but plain loops for the comptime-length small moduli.
inline fn mul_add_row_sized(n: usize, row: []Limb, m: []const Limb, q: Limb) Limb {
    assert(row.len == m.len and m.len <= n);
    if (n > specialized_limbs_max) return mul_add_row(row, m, q);
    var carry: Limb = 0;
    for (row, m) |*limb, factor| {
        const wide = @as(u128, q) * factor + limb.* + carry;
        limb.* = @truncate(wide);
        carry = @intCast(wide >> 64);
    }
    return carry;
}

/// row += q * m over row.len limbs; returns the carry out. Unrolled by four so the
/// independent multiplies of a group overlap.
inline fn pack4(words: [4]Limb) u256 {
    return @as(u256, words[0]) |
        (@as(u256, words[1]) << 64) |
        (@as(u256, words[2]) << 128) |
        (@as(u256, words[3]) << 192);
}

inline fn mul_add_chunk(acc: *[4]Limb, a: *const [4]Limb, b: Limb, carry: Limb) Limb {
    var low: [4]Limb = undefined;
    var high: [4]Limb = undefined;
    inline for (0..4) |k| {
        const wide = @as(u128, a[k]) * b;
        low[k] = @truncate(wide);
        high[k] = @truncate(wide >> 64);
    }
    const first = @addWithOverflow(pack4(acc.*), pack4(low));
    const second = @addWithOverflow(first[0], pack4(.{ carry, high[0], high[1], high[2] }));
    inline for (0..4) |k| acc[k] = @truncate(second[0] >> (64 * k));
    return high[3] + first[1] + second[1];
}

/// row += q * m over row.len limbs; returns the carry out. Processes 4-limb chunks as two
/// hardware 256-bit carry chains so the four 64x64 multiplies execute in parallel.
inline fn mul_add_row(row: []Limb, m: []const Limb, q: Limb) Limb {
    assert(row.len == m.len);
    var carry: Limb = 0;
    var j: usize = 0;
    while (j + 4 <= m.len) : (j += 4) {
        carry = mul_add_chunk(row[j..][0..4], m[j..][0..4], q, carry);
    }
    while (j < m.len) : (j += 1) {
        const wide = @as(u128, q) * m[j] + row[j] + carry;
        row[j] = @truncate(wide);
        carry = @intCast(wide >> 64);
    }
    return carry;
}

inline fn mul_add_fixed(comptime n: usize, row: *[n]Limb, m: *const [n]Limb, q: Limb) Limb {
    comptime assert(n % 4 == 0);
    var carry: Limb = 0;
    inline for (0..n / 4) |chunk| {
        const off = chunk * 4;
        carry = mul_add_chunk(row[off..][0..4], m[off..][0..4], q, carry);
    }
    return carry;
}

fn montgomery_reduce_fixed(
    comptime n: usize,
    out: *[n]Limb,
    w: *[2 * n]Limb,
    m: *const [n]Limb,
    constant: Limb,
) void {
    assert(m[0] & 1 == 1);
    var pending: Limb = 0;
    for (0..n) |i| {
        const q = w[i] *% constant;
        const row_carry = mul_add_fixed(n, w[i..][0..n], m, q);
        assert(w[i] == 0);
        const top = @as(u128, w[i + n]) + row_carry + pending;
        w[i + n] = @truncate(top);
        pending = @intCast(top >> 64);
    }
    const result = w[n .. 2 * n];
    if (pending != 0 or compare(result, m) != .lt) {
        _ = sub(out, result, m);
    } else {
        out.* = result.*;
    }
}

fn mul_wide_16(a: *const [16]Limb, b: *const [16]Limb) [32]Limb {
    if (comptime has_arm64_mont32) {
        var w: [32]Limb = undefined;
        arm64_mont32.mul_16(&w, a, b);
        return w;
    }
    var w: [32]Limb = @splat(0);
    inline for (0..16) |i| {
        w[i + 16] = mul_add_fixed(16, w[i..][0..16], a, b[i]);
    }
    return w;
}

fn sqr_wide_16(a: *const [16]Limb) [32]Limb {
    if (comptime has_arm64_mont32) {
        var w: [32]Limb = undefined;
        arm64_mont32.sqr_16(&w, a);
        return w;
    }
    var w: [32]Limb = @splat(0);
    inline for (0..15) |i| {
        w[i + 16] = mul_add_row(w[2 * i + 1 .. i + 16], a[i + 1 .. 16], a[i]);
    }
    assert(shift_left_bits(&w, &w, 1) == 0);
    var carry: Limb = 0;
    inline for (0..16) |i| {
        const sq = @as(u128, a[i]) * a[i];
        const low = @as(u128, w[2 * i]) + @as(Limb, @truncate(sq)) + carry;
        w[2 * i] = @truncate(low);
        const high = @as(u128, w[2 * i + 1]) + @as(Limb, @intCast(sq >> 64)) + (low >> 64);
        w[2 * i + 1] = @truncate(high);
        carry = @intCast(high >> 64);
    }
    assert(carry == 0);
    return w;
}

/// Computes `out = |a - b|` for 16-limb operands; returns true when `a < b`.
fn abs_diff_16(out: *[16]Limb, a: *const [16]Limb, b: *const [16]Limb) bool {
    const neg = compare(a, b) == .lt;
    const hi = if (neg) b else a;
    const lo = if (neg) a else b;
    const borrow = sub(out, hi, lo);
    assert(borrow == 0);
    return neg;
}

/// Assembles `p0 + (p0 + p2 +/- pm) * B^16 + p2 * B^32` into 64 limbs.
fn combine_karatsuba_32(
    p0: *const [32]Limb,
    p2: *const [32]Limb,
    pm: *const [32]Limb,
    add_pm: bool,
) [64]Limb {
    var mid: [32]Limb = undefined;
    var mid_carry: Limb = add(&mid, p0, p2);
    if (add_pm) {
        mid_carry += add(&mid, &mid, pm);
    } else {
        const borrow = sub(&mid, &mid, pm);
        assert(mid_carry >= borrow);
        mid_carry -= borrow;
    }
    assert(mid_carry <= 1);
    var out: [64]Limb = undefined;
    out[0..32].* = p0.*;
    out[32..64].* = p2.*;
    var carry: Limb = add(out[16..48], out[16..48], &mid) + mid_carry;
    for (48..64) |i| {
        if (carry == 0) break;
        const step = @addWithOverflow(out[i], carry);
        out[i] = step[0];
        carry = step[1];
    }
    assert(carry == 0);
    return out;
}

fn mul_wide_32(a: *const [32]Limb, b: *const [32]Limb) [64]Limb {
    if (comptime has_arm64_mont32) {
        var w: [64]Limb = undefined;
        arm64_mont32.mul_32(&w, a, b);
        return w;
    }
    const p0 = mul_wide_16(a[0..16], b[0..16]);
    const p2 = mul_wide_16(a[16..32], b[16..32]);
    var da: [16]Limb = undefined;
    var db: [16]Limb = undefined;
    const sa = abs_diff_16(&da, a[16..32], a[0..16]);
    const sb = abs_diff_16(&db, b[16..32], b[0..16]);
    const pm = mul_wide_16(&da, &db);
    return combine_karatsuba_32(&p0, &p2, &pm, sa != sb);
}

fn sqr_wide_32(a: *const [32]Limb) [64]Limb {
    if (comptime has_arm64_mont32) {
        var w: [64]Limb = undefined;
        arm64_mont32.sqr_32(&w, a);
        return w;
    }
    const p0 = sqr_wide_16(a[0..16]);
    const p2 = sqr_wide_16(a[16..32]);
    var da: [16]Limb = undefined;
    _ = abs_diff_16(&da, a[16..32], a[0..16]);
    const pm = sqr_wide_16(&da);
    return combine_karatsuba_32(&p0, &p2, &pm, false);
}

/// Precomputed 2048-bit (32-limb) Montgomery context for the AArch64 fused scalar+NEON
/// 2-step reduction kernel. Offsets are fixed by assembly layout.
pub const MontgomeryCtx32 = extern struct {
    m: [32]Limb,
    mu16: [16]Limb,
    m1_r29: [20]u32,
    m2_r29: [20]u32,
    m3_r29: [20]u32,
    mu0_r29: [20]u32,
    mu1_r29: [20]u32,

    comptime {
        assert(@offsetOf(MontgomeryCtx32, "m") == 0);
        assert(@offsetOf(MontgomeryCtx32, "mu16") == 256);
        assert(@offsetOf(MontgomeryCtx32, "m1_r29") == 384);
        assert(@offsetOf(MontgomeryCtx32, "m2_r29") == 464);
        assert(@offsetOf(MontgomeryCtx32, "m3_r29") == 544);
        assert(@offsetOf(MontgomeryCtx32, "mu0_r29") == 624);
        assert(@offsetOf(MontgomeryCtx32, "mu1_r29") == 704);
        assert(@sizeOf(MontgomeryCtx32) == 784);
    }

    pub fn init(m: *const [32]Limb) MontgomeryCtx32 {
        assert(has_arm64_mont32);
        assert(m[0] & 1 == 1);
        var ctx: MontgomeryCtx32 = undefined;
        ctx.m = m.*;

        // 4 Newton-Raphson iterations: inv = m_lo^-1 mod 2^1024, then mu16 = -inv mod 2^1024.
        var inv: [16]Limb = @splat(0);
        inv[0] = inverse_limb(m[0]);
        var t: [16]Limb = undefined;
        var prod: [16]Limb = undefined;
        for (0..4) |_| {
            arm64_mont32.mul_low_16(&t, m[0..16], &inv);
            var borrow: u64 = 0;
            for (0..16) |i| {
                const rhs: u64 = if (i == 0) 2 else 0;
                const d1 = @subWithOverflow(rhs, t[i]);
                const d2 = @subWithOverflow(d1[0], borrow);
                t[i] = d2[0];
                borrow = @as(u64, d1[1]) + d2[1];
            }
            arm64_mont32.mul_low_16(&prod, &inv, &t);
            inv = prod;
        }
        var borrow: u64 = 0;
        for (0..16) |i| {
            const d1 = @subWithOverflow(@as(u64, 0), inv[i]);
            const d2 = @subWithOverflow(d1[0], borrow);
            ctx.mu16[i] = d2[0];
            borrow = @as(u64, d1[1]) + d2[1];
        }
        assert(m[0] *% ctx.mu16[0] == std.math.maxInt(Limb));
        unpack_8_to_r29(&ctx.m1_r29, m[8..16], 0);

        unpack_8_to_r29(&ctx.m2_r29, m[16..24], 0);
        unpack_8_to_r29(&ctx.m3_r29, m[24..32], 0);
        unpack_8_to_r29(&ctx.mu0_r29, ctx.mu16[0..8], 0);
        unpack_8_to_r29(&ctx.mu1_r29, ctx.mu16[8..16], 0);
        return ctx;
    }

    /// out = a * a * 2^-2048 mod m. `out` may alias `a`.
    pub fn mont_sqr(self: *const MontgomeryCtx32, out: *[32]Limb, a: *const [32]Limb) void {
        self.mont_sqr_n(out, a, 1);
    }

    /// Repeated Montgomery squaring (`count >= 1`): out = a^(2^count) * R^(1 - 2^count) mod m.
    /// `out` may alias `a`.
    pub fn mont_sqr_n(
        self: *const MontgomeryCtx32,
        out: *[32]Limb,
        a: *const [32]Limb,
        count: usize,
    ) void {
        assert(has_arm64_mont32);
        assert(count > 0 and compare(a, &self.m) == .lt);
        arm64_mont32.mont_sqr_n_32(out, a, self, count);
        assert(compare(out, &self.m) == .lt);
    }

    /// out = a * b * 2^-2048 mod m. `out` may alias `a` or `b`.
    pub fn mont_mul(
        self: *const MontgomeryCtx32,
        out: *[32]Limb,
        a: *const [32]Limb,
        b: *const [32]Limb,
    ) void {
        assert(has_arm64_mont32);
        assert(compare(a, &self.m) == .lt and compare(b, &self.m) == .lt);
        arm64_mont32.mont_mul_32(out, a, b, self);
        assert(compare(out, &self.m) == .lt);
    }

    /// out = a * 2^-2048 mod m (leave Montgomery form).
    pub fn from_mont(self: *const MontgomeryCtx32, out: *[32]Limb, a: *const [32]Limb) void {
        assert(has_arm64_mont32);
        assert(compare(a, &self.m) == .lt);
        var one: [32]Limb = @splat(0);
        one[0] = 1;
        arm64_mont32.mont_mul_32(out, a, &one, self);
        assert(compare(out, &self.m) == .lt);
    }
};

fn unpack_8_to_r29(out: *[20]u32, a: *const [8]Limb, extra_bit: Limb) void {
    assert(extra_bit <= 1);
    @memset(out, 0);
    var bit_pos: u32 = 0;
    for (0..18) |k| {
        const limb_index = bit_pos >> 6;
        const shift: u6 = @truncate(bit_pos & 63);
        var value: u64 = if (limb_index < 8) a[limb_index] >> shift else 0;
        if (shift > 35) {
            const hi_word: u64 = if (limb_index + 1 < 8) a[limb_index + 1] else extra_bit;
            value |= hi_word << @as(u6, @truncate(@as(u7, 64) - shift));
        }
        out[k] = @truncate(value & 0x1FFF_FFFF);
        bit_pos += 29;
    }
    assert(out[18] == 0 and out[19] == 0);
}

const arm64_mont32 = struct {
    const sym_prefix = if (builtin.object_format == .macho) "_" else "";
    const text_section = if (builtin.object_format == .macho)
        ".section __TEXT,__text,regular,pure_instructions\n"
    else
        ".text\n";
    const hidden_dir = if (builtin.object_format == .macho)
        ".private_extern "
    else
        ".hidden ";

    extern fn nf_bigint_mul_low_16(
        out: *[16]Limb,
        a: *const [16]Limb,
        b: *const [16]Limb,
    ) callconv(.c) void;
    extern fn nf_bigint_sqr_16(out: *[32]Limb, a: *const [16]Limb) callconv(.c) void;
    extern fn nf_bigint_mul_16(
        out: *[32]Limb,
        a: *const [16]Limb,
        b: *const [16]Limb,
    ) callconv(.c) void;
    extern fn nf_bigint_sqr_32(out: *[64]Limb, a: *const [32]Limb) callconv(.c) void;
    extern fn nf_bigint_mul_32(
        out: *[64]Limb,
        a: *const [32]Limb,
        b: *const [32]Limb,
    ) callconv(.c) void;
    extern fn nf_bigint_mont_sqr_n_32(
        out: *[32]Limb,
        a: *const [32]Limb,
        ctx: *const MontgomeryCtx32,
        count: usize,
    ) callconv(.c) void;
    extern fn nf_bigint_mont_mul_32(
        out: *[32]Limb,
        a: *const [32]Limb,
        b: *const [32]Limb,
        ctx: *const MontgomeryCtx32,
    ) callconv(.c) void;

    fn mul_low_16(out: *[16]Limb, a: *const [16]Limb, b: *const [16]Limb) void {
        if (comptime has_arm64_mont32) nf_bigint_mul_low_16(out, a, b) else unreachable;
    }
    fn sqr_16(out: *[32]Limb, a: *const [16]Limb) void {
        if (comptime has_arm64_mont32) nf_bigint_sqr_16(out, a) else unreachable;
    }
    fn mul_16(out: *[32]Limb, a: *const [16]Limb, b: *const [16]Limb) void {
        if (comptime has_arm64_mont32) nf_bigint_mul_16(out, a, b) else unreachable;
    }
    fn sqr_32(out: *[64]Limb, a: *const [32]Limb) void {
        if (comptime has_arm64_mont32) nf_bigint_sqr_32(out, a) else unreachable;
    }
    fn mul_32(out: *[64]Limb, a: *const [32]Limb, b: *const [32]Limb) void {
        if (comptime has_arm64_mont32) nf_bigint_mul_32(out, a, b) else unreachable;
    }
    fn mont_sqr_n_32(
        out: *[32]Limb,
        a: *const [32]Limb,
        ctx: *const MontgomeryCtx32,
        count: usize,
    ) void {
        if (comptime has_arm64_mont32) nf_bigint_mont_sqr_n_32(out, a, ctx, count) else unreachable;
    }
    fn mont_mul_32(
        out: *[32]Limb,
        a: *const [32]Limb,
        b: *const [32]Limb,
        ctx: *const MontgomeryCtx32,
    ) void {
        if (comptime has_arm64_mont32) nf_bigint_mont_mul_32(out, a, b, ctx) else unreachable;
    }

    fn sym(comptime name: []const u8) []const u8 {
        return sym_prefix ++ name;
    }

    fn fn_hdr(comptime name: []const u8, comptime exported: bool) []const u8 {
        const dir = if (exported) ".globl " else hidden_dir;
        return ".p2align 4\n" ++ dir ++ sym(name) ++ "\n" ++ sym(name) ++ ":\n";
    }

    fn emit_mul8_row0(
        ops: *[400][]const u8,
        n: *usize,
        w: *[9][]const u8,
        out_p: []const u8,
        a_reg: [8][]const u8,
    ) void {
        ops[n.*] = "  mul   " ++ w[0] ++ ", x3, x21";
        n.* += 1;
        ops[n.*] = "  umulh " ++ w[1] ++ ", x3, x21";
        n.* += 1;
        inline for (1..8) |i| {
            const tmp = if (i % 2 == 1) "x22" else "x23";
            const add_op = if (i == 1) "  adds  " else "  adcs  ";
            ops[n.*] = "  mul   " ++ tmp ++ ", " ++ a_reg[i] ++ ", x21";
            n.* += 1;
            ops[n.*] = "  umulh " ++ w[i + 1] ++ ", " ++ a_reg[i] ++ ", x21";
            n.* += 1;
            ops[n.*] = add_op ++ w[i] ++ ", " ++ w[i] ++ ", " ++ tmp;
            n.* += 1;
        }
        ops[n.*] = "  adc   " ++ w[8] ++ ", " ++ w[8] ++ ", xzr";
        n.* += 1;
        ops[n.*] = "  str   " ++ w[0] ++ ", [" ++ out_p ++ "]";
        n.* += 1;
        const old0 = w[0];
        inline for (0..8) |k| w[k] = w[k + 1];
        w[8] = old0;
    }

    fn emit_mul8_rowj(
        ops: *[400][]const u8,
        n: *usize,
        w: *[9][]const u8,
        out_p: []const u8,
        b_p: []const u8,
        a_reg: [8][]const u8,
        comptime j: usize,
    ) void {
        ops[n.*] = std.fmt.comptimePrint("  ldr   x21, [{s}, #{d}]", .{ b_p, j * 8 });
        n.* += 1;
        inline for (0..8) |i| {
            const tmp = if (i % 2 == 0) "x22" else "x23";
            const add_op = if (i == 0) "  adds  " else "  adcs  ";
            ops[n.*] = "  mul   " ++ tmp ++ ", " ++ a_reg[i] ++ ", x21";
            n.* += 1;
            ops[n.*] = add_op ++ w[i] ++ ", " ++ w[i] ++ ", " ++ tmp;
            n.* += 1;
        }
        ops[n.*] = "  adc   x26, xzr, xzr";
        n.* += 1;
        inline for (0..8) |i| {
            const tmp = if (i % 2 == 0) "x24" else "x25";
            ops[n.*] = "  umulh " ++ tmp ++ ", " ++ a_reg[i] ++ ", x21";
            n.* += 1;
            ops[n.*] = if (i == 0)
                "  adds  " ++ w[1] ++ ", " ++ w[1] ++ ", " ++ tmp
            else if (i < 7)
                "  adcs  " ++ w[i + 1] ++ ", " ++ w[i + 1] ++ ", " ++ tmp
            else
                "  adc   " ++ w[8] ++ ", x26, " ++ tmp;
            n.* += 1;
        }
        ops[n.*] = std.fmt.comptimePrint("  str   {s}, [{s}, #{d}]", .{ w[0], out_p, j * 8 });
        n.* += 1;
        const old0 = w[0];
        inline for (0..8) |k| w[k] = w[k + 1];
        w[8] = old0;
    }

    fn build_scalar_mul8_ops(
        out_p: []const u8,
        a_p: []const u8,
        b_p: []const u8,
    ) []const []const u8 {
        @setEvalBranchQuota(200_000);
        comptime var ops: [400][]const u8 = undefined;
        comptime var n: usize = 0;
        const a_reg = [8][]const u8{ "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10" };
        comptime var w = [9][]const u8{
            "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20",
        };
        ops[n] = "  ldp   x3,  x4,  [" ++ a_p ++ "]";
        ops[n + 1] = "  ldp   x5,  x6,  [" ++ a_p ++ ", #16]";
        ops[n + 2] = "  ldp   x7,  x8,  [" ++ a_p ++ ", #32]";
        ops[n + 3] = "  ldp   x9,  x10, [" ++ a_p ++ ", #48]";
        ops[n + 4] = "  ldr   x21, [" ++ b_p ++ "]";
        n += 5;
        emit_mul8_row0(&ops, &n, &w, out_p, a_reg);
        inline for (1..8) |j| emit_mul8_rowj(&ops, &n, &w, out_p, b_p, a_reg, j);
        ops[n] = "  stp   " ++ w[0] ++ ", " ++ w[1] ++ ", [" ++ out_p ++ ", #64]";
        ops[n + 1] = "  stp   " ++ w[2] ++ ", " ++ w[3] ++ ", [" ++ out_p ++ ", #80]";
        ops[n + 2] = "  stp   " ++ w[4] ++ ", " ++ w[5] ++ ", [" ++ out_p ++ ", #96]";
        ops[n + 3] = "  stp   " ++ w[6] ++ ", " ++ w[7] ++ ", [" ++ out_p ++ ", #112]";
        n += 4;
        const res = ops[0..n].*;
        return &res;
    }

    fn emit_mul_hi9_rowj(
        ops: *[250][]const u8,
        n: *usize,
        b_p: []const u8,
        a_reg: [8][]const u8,
        c_reg: [9][]const u8,
        comptime j: usize,
    ) void {
        ops[n.*] = std.fmt.comptimePrint("  ldr   x21, [{s}, #{d}]", .{ b_p, j * 8 });
        n.* += 1;
        inline for (0..j + 1) |k| {
            const i = 7 - j + k;
            const tmp = if (k % 2 == 0) "x22" else "x23";
            const add_op = if (k == 0) "  adds  " else "  adcs  ";
            ops[n.*] = "  mul   " ++ tmp ++ ", " ++ a_reg[i] ++ ", x21";
            n.* += 1;
            ops[n.*] = add_op ++ c_reg[k] ++ ", " ++ c_reg[k] ++ ", " ++ tmp;
            n.* += 1;
        }
        ops[n.*] = "  adc   x24, xzr, xzr";
        n.* += 1;
        if (j <= 6) {
            ops[n.*] = "  umulh x22, " ++ a_reg[6 - j] ++ ", x21";
            n.* += 1;
            ops[n.*] = "  adds  " ++ c_reg[0] ++ ", " ++ c_reg[0] ++ ", x22";
            n.* += 1;
            inline for (0..j + 1) |k| {
                const i = 7 - j + k;
                const tmp = if (k % 2 == 0) "x23" else "x22";
                ops[n.*] = "  umulh " ++ tmp ++ ", " ++ a_reg[i] ++ ", x21";
                n.* += 1;
                ops[n.*] = if (k < j)
                    "  adcs  " ++ c_reg[k + 1] ++ ", " ++ c_reg[k + 1] ++ ", " ++ tmp
                else
                    "  adc   " ++ c_reg[j + 1] ++ ", x24, " ++ tmp;
                n.* += 1;
            }
        } else {
            inline for (0..8) |k| {
                const tmp = if (k % 2 == 0) "x22" else "x23";
                ops[n.*] = "  umulh " ++ tmp ++ ", " ++ a_reg[k] ++ ", x21";
                n.* += 1;
                ops[n.*] = if (k == 0)
                    "  adds  " ++ c_reg[1] ++ ", " ++ c_reg[1] ++ ", " ++ tmp
                else if (k < 7)
                    "  adcs  " ++ c_reg[k + 1] ++ ", " ++ c_reg[k + 1] ++ ", " ++ tmp
                else
                    "  adc   " ++ c_reg[8] ++ ", x24, " ++ tmp;
                n.* += 1;
            }
        }
    }

    fn build_scalar_mul_hi9_ops(
        out_p: []const u8,
        a_p: []const u8,
        b_p: []const u8,
    ) []const []const u8 {
        @setEvalBranchQuota(200_000);
        comptime var ops: [250][]const u8 = undefined;
        comptime var n: usize = 0;
        const a_reg = [8][]const u8{ "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10" };
        const c_reg = [9][]const u8{
            "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20",
        };
        ops[n] = "  ldp   x3,  x4,  [" ++ a_p ++ "]";
        ops[n + 1] = "  ldp   x5,  x6,  [" ++ a_p ++ ", #16]";
        ops[n + 2] = "  ldp   x7,  x8,  [" ++ a_p ++ ", #32]";
        ops[n + 3] = "  ldp   x9,  x10, [" ++ a_p ++ ", #48]";
        ops[n + 4] = "  ldr   x21, [" ++ b_p ++ "]";
        ops[n + 5] = "  umulh x11, x9,  x21";
        ops[n + 6] = "  mul   x22, x10, x21";
        ops[n + 7] = "  umulh x12, x10, x21";
        ops[n + 8] = "  adds  x11, x11, x22";
        ops[n + 9] = "  adc   x12, x12, xzr";
        n += 10;
        inline for (1..8) |j| emit_mul_hi9_rowj(&ops, &n, b_p, a_reg, c_reg, j);
        ops[n] = "  stp   x11, x12, [" ++ out_p ++ "]";
        ops[n + 1] = "  stp   x13, x14, [" ++ out_p ++ ", #16]";
        ops[n + 2] = "  stp   x15, x16, [" ++ out_p ++ ", #32]";
        ops[n + 3] = "  stp   x17, x19, [" ++ out_p ++ ", #48]";
        ops[n + 4] = "  str   x20,      [" ++ out_p ++ ", #64]";
        n += 5;
        const res = ops[0..n].*;
        return &res;
    }

    fn emit_sqr8_offdiag(
        ops: *[250][]const u8,
        n: *usize,
        a_reg: [8][]const u8,
        c_reg: [14][]const u8,
    ) void {
        ops[n.*] = "  mul   " ++ c_reg[0] ++ ", x2, x3";
        ops[n.* + 1] = "  umulh " ++ c_reg[1] ++ ", x2, x3";
        n.* += 2;
        inline for (2..8) |j| {
            const add_op = if (j == 2) "  adds  " else "  adcs  ";
            ops[n.*] = "  mul   x25, x2, " ++ a_reg[j];
            ops[n.* + 1] = "  umulh " ++ c_reg[j] ++ ", x2, " ++ a_reg[j];
            ops[n.* + 2] = add_op ++ c_reg[j - 1] ++ ", " ++ c_reg[j - 1] ++ ", x25";
            n.* += 3;
        }
        ops[n.*] = "  adc   " ++ c_reg[7] ++ ", " ++ c_reg[7] ++ ", xzr";
        n.* += 1;
        inline for (1..7) |i| {
            inline for (i + 1..8) |j| {
                const dst = c_reg[i + j - 1];
                const tmp = if ((j - i) % 2 == 1) "x25" else "x26";
                const add_op = if (j == i + 1) "  adds  " else "  adcs  ";
                ops[n.*] = "  mul   " ++ tmp ++ ", " ++ a_reg[i] ++ ", " ++ a_reg[j];
                ops[n.* + 1] = add_op ++ dst ++ ", " ++ dst ++ ", " ++ tmp;
                n.* += 2;
            }
            ops[n.*] = "  adc   x1, xzr, xzr";
            n.* += 1;
            inline for (i + 1..8) |j| {
                const tmp = if ((j - i) % 2 == 1) "x25" else "x26";
                ops[n.*] = "  umulh " ++ tmp ++ ", " ++ a_reg[i] ++ ", " ++ a_reg[j];
                n.* += 1;
                ops[n.*] = if (j == 7)
                    (if (i + 1 == 7) "  add   " else "  adc   ") ++
                        c_reg[i + 7] ++ ", x1, " ++ tmp
                else if (j == i + 1)
                    "  adds  " ++ c_reg[i + j] ++ ", " ++ c_reg[i + j] ++ ", " ++ tmp
                else
                    "  adcs  " ++ c_reg[i + j] ++ ", " ++ c_reg[i + j] ++ ", " ++ tmp;
                n.* += 1;
            }
        }
        ops[n.*] = "  adds  " ++ c_reg[0] ++ ", " ++ c_reg[0] ++ ", " ++ c_reg[0];
        n.* += 1;
        inline for (1..14) |k| {
            ops[n.*] = "  adcs  " ++ c_reg[k] ++ ", " ++ c_reg[k] ++ ", " ++ c_reg[k];
            n.* += 1;
        }
        ops[n.*] = "  adc   x1, xzr, xzr";
        n.* += 1;
    }

    fn emit_sqr8_diags(
        ops: *[250][]const u8,
        n: *usize,
        out_p: []const u8,
        a_reg: [8][]const u8,
        c_reg: [14][]const u8,
    ) void {
        ops[n.*] = "  mul   x25, x2, x2";
        ops[n.* + 1] = "  umulh x26, x2, x2";
        ops[n.* + 2] = "  adds  x10, x10, x26";
        ops[n.* + 3] = "  stp   x25, x10, [" ++ out_p ++ "]";
        n.* += 4;
        inline for (1..7) |i| {
            const c_lo = c_reg[2 * i - 1];
            const c_hi = c_reg[2 * i];
            ops[n.*] = "  mul   x25, " ++ a_reg[i] ++ ", " ++ a_reg[i];
            ops[n.* + 1] = "  umulh x26, " ++ a_reg[i] ++ ", " ++ a_reg[i];
            ops[n.* + 2] = "  adcs  " ++ c_lo ++ ", " ++ c_lo ++ ", x25";
            ops[n.* + 3] = "  adcs  " ++ c_hi ++ ", " ++ c_hi ++ ", x26";
            ops[n.* + 4] = std.fmt.comptimePrint(
                "  stp   {s}, {s}, [{s}, #{d}]",
                .{ c_lo, c_hi, out_p, i * 16 },
            );
            n.* += 5;
        }
        ops[n.*] = "  mul   x25, x9, x9";
        ops[n.* + 1] = "  umulh x26, x9, x9";
        ops[n.* + 2] = "  adcs  x24, x24, x25";
        ops[n.* + 3] = "  adc   x1,  x1,  x26";
        ops[n.* + 4] = "  stp   x24, x1,  [" ++ out_p ++ ", #112]";
        n.* += 5;
    }

    fn build_scalar_sqr8_ops(out_p: []const u8, a_p: []const u8) []const []const u8 {
        @setEvalBranchQuota(200_000);
        comptime var ops: [250][]const u8 = undefined;
        comptime var n: usize = 0;
        const a_reg = [8][]const u8{ "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9" };
        const c_reg = [14][]const u8{
            "x10", "x11", "x12", "x13", "x14", "x15", "x16",
            "x17", "x19", "x20", "x21", "x22", "x23", "x24",
        };
        ops[n] = "  ldp   x2, x3, [" ++ a_p ++ "]";
        ops[n + 1] = "  ldp   x4, x5, [" ++ a_p ++ ", #16]";
        ops[n + 2] = "  ldp   x6, x7, [" ++ a_p ++ ", #32]";
        ops[n + 3] = "  ldp   x8, x9, [" ++ a_p ++ ", #48]";
        n += 4;
        emit_sqr8_offdiag(&ops, &n, a_reg, c_reg);
        emit_sqr8_diags(&ops, &n, out_p, a_reg, c_reg);
        const res = ops[0..n].*;
        return &res;
    }

    const MontFrame = struct {
        const w: usize = 0;
        const t_mid: usize = 512;
        const r0: usize = 512;
        const r1: usize = 640;
        const r2: usize = 768;
        const d16_a: usize = 768;
        const d16_b: usize = 896;
        const q: usize = 1024;
        const s_tmp: usize = 1152;
        const s_tmp_b: usize = 1280;
        const s_tmp2: usize = 1408;
        const s_hi0: usize = 1536;
        const s_hi1: usize = 1616;
        const n_e0: usize = 1696;
        const n_e1: usize = 1984;
        const n_e2: usize = 2272;
        const n_s0: usize = 2560;
        const n_s1: usize = 2848;
        const n_s2: usize = 3136;
        const n_u0: usize = 3424;
        const n_u1: usize = 3504;
        const n_u2: usize = 3584;
        const n_ub0: usize = 3664;
        const n_ub1: usize = 3744;
        const n_ub2: usize = 3824;
        const scal: usize = 3904;
        const save_out: usize = 4032;
        const save_a: usize = 4040;
        const save_b: usize = 4048;
        const save_cnt: usize = 4056;
        const size: usize = 4064;
        const diff_buf: usize = 4064;
        const extra_size: usize = 256;

        const c_p: usize = scal + 0;
        const c1: usize = scal + 8;
        const c16: usize = scal + 16;
        const k8: usize = scal + 24;
        const k16: usize = scal + 32;
        const k24: usize = scal + 40;
        const step1_c: usize = scal + 48;
        const step2_c: usize = scal + 56;
        const sa_lo: usize = scal + 64;
        const sb_lo: usize = scal + 72;
        const sa_32: usize = scal + 96;
        const sb_32: usize = scal + 104;
        const b_sub: usize = scal + 64;

        const ctx_m1: usize = @offsetOf(MontgomeryCtx32, "m1_r29");
        const ctx_m2: usize = @offsetOf(MontgomeryCtx32, "m2_r29");
        const ctx_m3: usize = @offsetOf(MontgomeryCtx32, "m3_r29");
        const ctx_mu0: usize = @offsetOf(MontgomeryCtx32, "mu0_r29");
        const ctx_mu1: usize = @offsetOf(MontgomeryCtx32, "mu1_r29");
    };

    fn build_abs_diff8_ops(
        dst_off: usize,
        a_p: []const u8,
        a_off: usize,
        b_p: []const u8,
        b_off: usize,
        sign_off: ?usize,
    ) []const []const u8 {
        @setEvalBranchQuota(100_000);
        comptime var ops: [60][]const u8 = undefined;
        comptime var n: usize = 0;
        const r = [8][]const u8{ "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15" };
        ops[n] = std.fmt.comptimePrint("  add   x1, {s}, #{d}", .{ a_p, a_off });
        ops[n + 1] = std.fmt.comptimePrint("  add   x2, {s}, #{d}", .{ b_p, b_off });
        n += 2;
        inline for (0..4) |p| {
            ops[n] = std.fmt.comptimePrint(
                "  ldp   {s}, {s}, [x1, #{d}]",
                .{ r[2 * p], r[2 * p + 1], p * 16 },
            );
            n += 1;
        }
        inline for (0..4) |p| {
            const op = if (p == 0) "  subs  " else "  sbcs  ";
            ops[n] = std.fmt.comptimePrint("  ldp   x16, x17, [x2, #{d}]", .{p * 16});
            ops[n + 1] = op ++ r[2 * p] ++ ", " ++ r[2 * p] ++ ", x16";
            ops[n + 2] = "  sbcs  " ++ r[2 * p + 1] ++ ", " ++ r[2 * p + 1] ++ ", x17";
            n += 3;
        }
        ops[n] = "  csetm x16, lo";
        ops[n + 1] = "  cset  x17, lo";
        n += 2;
        if (sign_off) |so| {
            ops[n] = std.fmt.comptimePrint("  str   x17, [sp, #{d}]", .{so});
            n += 1;
        }
        inline for (0..8) |i| {
            ops[n] = "  eor   " ++ r[i] ++ ", " ++ r[i] ++ ", x16";
            n += 1;
        }
        ops[n] = "  adds  x8,  x8,  x17";
        inline for (1..7) |i| ops[n + i] = "  adcs  " ++ r[i] ++ ", " ++ r[i] ++ ", xzr";
        ops[n + 7] = "  adc   x15, x15, xzr";
        ops[n + 8] = std.fmt.comptimePrint("  add   x0, sp, #{d}", .{dst_off});
        n += 9;
        inline for (0..4) |p| {
            ops[n] = std.fmt.comptimePrint(
                "  stp   {s}, {s}, [x0, #{d}]",
                .{ r[2 * p], r[2 * p + 1], p * 16 },
            );
            n += 1;
        }
        const res = ops[0..n].*;
        return &res;
    }

    fn build_abs_diff16_ops(
        dst_off: usize,
        a_p: []const u8,
        a_off: usize,
        b_p: []const u8,
        b_off: usize,
        sign_off: ?usize,
    ) []const []const u8 {
        @setEvalBranchQuota(150_000);
        comptime var ops: [90][]const u8 = undefined;
        comptime var n: usize = 0;
        const r = [16][]const u8{
            "x0", "x1", "x2",  "x3",  "x4",  "x5",  "x6",  "x7",
            "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
        };
        ops[n] = std.fmt.comptimePrint("  add   x19, {s}, #{d}", .{ a_p, a_off });
        ops[n + 1] = std.fmt.comptimePrint("  add   x20, {s}, #{d}", .{ b_p, b_off });
        n += 2;
        inline for (0..8) |p| {
            const op = if (p == 0) "  subs  " else "  sbcs  ";
            ops[n] = std.fmt.comptimePrint(
                "  ldp   {s}, {s}, [x19, #{d}]",
                .{ r[2 * p], r[2 * p + 1], p * 16 },
            );
            ops[n + 1] = std.fmt.comptimePrint("  ldp   x16, x17, [x20, #{d}]", .{p * 16});
            ops[n + 2] = op ++ r[2 * p] ++ ", " ++ r[2 * p] ++ ", x16";
            ops[n + 3] = "  sbcs  " ++ r[2 * p + 1] ++ ", " ++ r[2 * p + 1] ++ ", x17";
            n += 4;
        }
        ops[n] = "  csetm x16, lo";
        ops[n + 1] = "  cset  x17, lo";
        n += 2;
        if (sign_off) |so| {
            ops[n] = std.fmt.comptimePrint("  str   x17, [sp, #{d}]", .{so});
            n += 1;
        }
        inline for (0..16) |i| {
            ops[n] = "  eor   " ++ r[i] ++ ", " ++ r[i] ++ ", x16";
            n += 1;
        }
        ops[n] = "  adds  x0, x0, x17";
        inline for (1..15) |i| ops[n + i] = "  adcs  " ++ r[i] ++ ", " ++ r[i] ++ ", xzr";
        ops[n + 15] = "  adc   x15, x15, xzr";
        ops[n + 16] = std.fmt.comptimePrint("  add   x19, sp, #{d}", .{dst_off});
        n += 17;
        inline for (0..8) |p| {
            ops[n] = std.fmt.comptimePrint(
                "  stp   {s}, {s}, [x19, #{d}]",
                .{ r[2 * p], r[2 * p + 1], p * 16 },
            );
            n += 1;
        }
        const res = ops[0..n].*;
        return &res;
    }

    fn emit_cond_pm_loop(
        ops: anytype,
        n: *usize,
        m_regs: [16][]const u8,
        base_off: usize,
        comptime is_signed: bool,
        comptime init_flags: bool,
        comptime store_pm: bool,
        mask_reg: []const u8,
    ) void {
        inline for (0..8) |p| {
            const off = base_off + p * 16;
            ops[n.*] = std.fmt.comptimePrint("  ldp   x16, x17, [x21, #{d}]", .{off});
            n.* += 1;
            if (is_signed) {
                ops[n.*] = "  eor   x16, x16, " ++ mask_reg;
                ops[n.* + 1] = "  eor   x17, x17, " ++ mask_reg;
                ops[n.* + 2] = "  adcs  " ++ m_regs[2 * p] ++ ", " ++ m_regs[2 * p] ++ ", x16";
                ops[n.* + 3] = "  adcs  " ++
                    m_regs[2 * p + 1] ++ ", " ++ m_regs[2 * p + 1] ++ ", x17";
                n.* += 4;
            } else {
                const op = if (init_flags and p == 0) "  subs  " else "  sbcs  ";
                ops[n.*] = op ++ m_regs[2 * p] ++ ", " ++ m_regs[2 * p] ++ ", x16";
                ops[n.* + 1] = "  sbcs  " ++
                    m_regs[2 * p + 1] ++ ", " ++ m_regs[2 * p + 1] ++ ", x17";
                n.* += 2;
            }
            if (store_pm) {
                ops[n.*] = std.fmt.comptimePrint(
                    "  stp   {s}, {s}, [x21, #{d}]",
                    .{ m_regs[2 * p], m_regs[2 * p + 1], off },
                );
                n.* += 1;
            }
        }
    }

    fn emit_load_sign_mask(
        ops: anytype,
        n: *usize,
        sa_off: usize,
        sb_off: usize,
        mask_reg: []const u8,
        flag_reg: []const u8,
    ) void {
        ops[n.*] = std.fmt.comptimePrint("  ldr   {s}, [sp, #{d}]", .{ mask_reg, sa_off });
        ops[n.* + 1] = std.fmt.comptimePrint("  ldr   {s}, [sp, #{d}]", .{ flag_reg, sb_off });
        ops[n.* + 2] = "  eor   " ++ flag_reg ++ ", " ++ mask_reg ++ ", " ++ flag_reg;
        ops[n.* + 3] = "  eor   " ++ flag_reg ++ ", " ++ flag_reg ++ ", #1";
        ops[n.* + 4] = "  neg   " ++ mask_reg ++ ", " ++ flag_reg;
        ops[n.* + 5] = "  subs  xzr, " ++ flag_reg ++ ", #1";
        n.* += 6;
    }

    fn build_sub_combine16_ops(
        out_off: usize,
        pm_off: usize,
        sa_off: ?usize,
        sb_off: ?usize,
    ) []const []const u8 {
        @setEvalBranchQuota(250_000);
        comptime var ops: [180][]const u8 = undefined;
        comptime var n: usize = 0;
        const m = [16][]const u8{
            "x0", "x1", "x2",  "x3",  "x4",  "x5",  "x6",  "x7",
            "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
        };
        ops[n] = std.fmt.comptimePrint("  add   x19, sp, #{d}", .{out_off});
        ops[n + 1] = std.fmt.comptimePrint("  add   x20, sp, #{d}", .{out_off + 128});
        ops[n + 2] = std.fmt.comptimePrint("  add   x21, sp, #{d}", .{pm_off});
        n += 3;
        inline for (0..8) |p| {
            const op = if (p == 0) "  adds  " else "  adcs  ";
            ops[n] = std.fmt.comptimePrint(
                "  ldp   {s}, {s}, [x19, #{d}]",
                .{ m[2 * p], m[2 * p + 1], p * 16 },
            );
            ops[n + 1] = std.fmt.comptimePrint("  ldp   x16, x17, [x20, #{d}]", .{p * 16});
            ops[n + 2] = op ++ m[2 * p] ++ ", " ++ m[2 * p] ++ ", x16";
            ops[n + 3] = "  adcs  " ++ m[2 * p + 1] ++ ", " ++ m[2 * p + 1] ++ ", x17";
            n += 4;
        }
        ops[n] = "  adc   x22, xzr, xzr";
        n += 1;
        if (sa_off == null) {
            emit_cond_pm_loop(&ops, &n, m, 0, false, true, false, "x23");
            ops[n] = "  sbc   x22, x22, xzr";
            n += 1;
        } else {
            emit_load_sign_mask(&ops, &n, sa_off.?, sb_off.?, "x23", "x24");
            emit_cond_pm_loop(&ops, &n, m, 0, true, false, false, "x23");
            ops[n] = "  adc   x22, x22, x23";
            n += 1;
        }
        ops[n] = "  add   x19, x19, #64";
        n += 1;
        inline for (0..8) |p| {
            const op = if (p == 0) "  adds  " else "  adcs  ";
            ops[n] = std.fmt.comptimePrint("  ldp   x16, x17, [x19, #{d}]", .{p * 16});
            ops[n + 1] = op ++ m[2 * p] ++ ", " ++ m[2 * p] ++ ", x16";
            ops[n + 2] = "  adcs  " ++ m[2 * p + 1] ++ ", " ++ m[2 * p + 1] ++ ", x17";
            ops[n + 3] = std.fmt.comptimePrint(
                "  stp   {s}, {s}, [x19, #{d}]",
                .{ m[2 * p], m[2 * p + 1], p * 16 },
            );
            n += 4;
        }
        ops[n] = "  adc   x22, x22, xzr";
        ops[n + 1] = "  ldp   x0, x1, [x20, #64]";
        ops[n + 2] = "  ldp   x2, x3, [x20, #80]";
        ops[n + 3] = "  ldp   x4, x5, [x20, #96]";
        ops[n + 4] = "  ldp   x6, x7, [x20, #112]";
        ops[n + 5] = "  adds  x0, x0, x22";
        inline for (1..7) |i| ops[n + 5 + i] = "  adcs  " ++ m[i] ++ ", " ++ m[i] ++ ", xzr";
        ops[n + 12] = "  adc   x7, x7, xzr";
        ops[n + 13] = "  stp   x0, x1, [x20, #64]";
        ops[n + 14] = "  stp   x2, x3, [x20, #80]";
        ops[n + 15] = "  stp   x4, x5, [x20, #96]";
        ops[n + 16] = "  stp   x6, x7, [x20, #112]";
        n += 17;
        const res = ops[0..n].*;
        return &res;
    }

    fn emit_sub_combine32_add_out(ops: *[360][]const u8, n: *usize, m: [16][]const u8) void {
        ops[n.*] = "  add   x19, sp, #128";
        n.* += 1;
        inline for (0..8) |p| {
            const op = if (p == 0) "  adds  " else "  adcs  ";
            ops[n.*] = std.fmt.comptimePrint("  ldp   x16, x17, [x19, #{d}]", .{p * 16});
            ops[n.* + 1] = std.fmt.comptimePrint("  ldp   x23, x24, [x21, #{d}]", .{p * 16});
            ops[n.* + 2] = op ++ "x16, x16, x23";
            ops[n.* + 3] = "  adcs  x17, x17, x24";
            ops[n.* + 4] = std.fmt.comptimePrint("  stp   x16, x17, [x19, #{d}]", .{p * 16});
            n.* += 5;
        }
        inline for (0..8) |p| {
            ops[n.*] = std.fmt.comptimePrint("  ldp   x16, x17, [x20, #{d}]", .{p * 16});
            ops[n.* + 1] = "  adcs  " ++ m[2 * p] ++ ", " ++ m[2 * p] ++ ", x16";
            ops[n.* + 2] = "  adcs  " ++ m[2 * p + 1] ++ ", " ++ m[2 * p + 1] ++ ", x17";
            ops[n.* + 3] = std.fmt.comptimePrint(
                "  stp   {s}, {s}, [x20, #{d}]",
                .{ m[2 * p], m[2 * p + 1], p * 16 },
            );
            n.* += 4;
        }
        ops[n.*] = "  adc   x22, x22, xzr";
        n.* += 1;
        inline for (0..8) |p| {
            ops[n.*] = std.fmt.comptimePrint("  ldp   x16, x17, [x20, #{d}]", .{128 + p * 16});
            ops[n.* + 1] = if (p == 0) "  adds  x16, x16, x22" else "  adcs  x16, x16, xzr";
            ops[n.* + 2] = if (p < 7) "  adcs  x17, x17, xzr" else "  adc   x17, x17, xzr";
            ops[n.* + 3] = std.fmt.comptimePrint("  stp   x16, x17, [x20, #{d}]", .{128 + p * 16});
            n.* += 4;
        }
    }

    fn build_sub_combine32_ops(
        pm_off: usize,
        sa_off: ?usize,
        sb_off: ?usize,
    ) []const []const u8 {
        @setEvalBranchQuota(400_000);
        comptime var ops: [360][]const u8 = undefined;
        comptime var n: usize = 0;
        const m = [16][]const u8{
            "x0", "x1", "x2",  "x3",  "x4",  "x5",  "x6",  "x7",
            "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
        };
        ops[n] = "  mov   x19, sp";
        ops[n + 1] = "  add   x20, sp, #256";
        ops[n + 2] = std.fmt.comptimePrint("  add   x21, sp, #{d}", .{pm_off});
        n += 3;
        inline for (0..8) |p| {
            const op = if (p == 0) "  adds  " else "  adcs  ";
            ops[n] = std.fmt.comptimePrint(
                "  ldp   {s}, {s}, [x19, #{d}]",
                .{ m[2 * p], m[2 * p + 1], p * 16 },
            );
            ops[n + 1] = std.fmt.comptimePrint("  ldp   x16, x17, [x20, #{d}]", .{p * 16});
            ops[n + 2] = op ++ m[2 * p] ++ ", " ++ m[2 * p] ++ ", x16";
            ops[n + 3] = "  adcs  " ++ m[2 * p + 1] ++ ", " ++ m[2 * p + 1] ++ ", x17";
            n += 4;
        }
        ops[n] = "  adc   x22, xzr, xzr";
        n += 1;
        if (sa_off == null) {
            emit_cond_pm_loop(&ops, &n, m, 0, false, true, true, "x24");
        } else {
            emit_load_sign_mask(&ops, &n, sa_off.?, sb_off.?, "x24", "x25");
            emit_cond_pm_loop(&ops, &n, m, 0, true, false, true, "x24");
        }
        ops[n] = "  cset  x23, hs";
        ops[n + 1] = "  subs  xzr, x22, #1";
        n += 2;
        inline for (0..8) |p| {
            ops[n] = std.fmt.comptimePrint(
                "  ldp   {s}, {s}, [x19, #{d}]",
                .{ m[2 * p], m[2 * p + 1], 128 + p * 16 },
            );
            ops[n + 1] = std.fmt.comptimePrint("  ldp   x16, x17, [x20, #{d}]", .{128 + p * 16});
            ops[n + 2] = "  adcs  " ++ m[2 * p] ++ ", " ++ m[2 * p] ++ ", x16";
            ops[n + 3] = "  adcs  " ++ m[2 * p + 1] ++ ", " ++ m[2 * p + 1] ++ ", x17";
            n += 4;
        }
        ops[n] = "  adc   x22, xzr, xzr";
        ops[n + 1] = "  subs  xzr, x23, #1";
        n += 2;
        if (sa_off == null) {
            emit_cond_pm_loop(&ops, &n, m, 128, false, false, false, "x24");
            ops[n] = "  sbc   x22, x22, xzr";
        } else {
            emit_cond_pm_loop(&ops, &n, m, 128, true, false, false, "x24");
            ops[n] = "  adc   x22, x22, x24";
        }
        n += 1;
        emit_sub_combine32_add_out(&ops, &n, m);
        const res = ops[0..n].*;
        return &res;
    }

    fn build_unpack8_ops(sp_dst: usize, ptr_reg: []const u8, off: usize) []const []const u8 {
        @setEvalBranchQuota(150_000);
        comptime var ops: [64][]const u8 = undefined;
        comptime var n: usize = 0;
        const src = [8][]const u8{ "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15" };
        ops[n] = std.fmt.comptimePrint("  add   x1, {s}, #{d}", .{ ptr_reg, off });
        ops[n + 1] = "  ldp   x8,  x9,  [x1]";
        ops[n + 2] = "  ldp   x10, x11, [x1, #16]";
        ops[n + 3] = "  ldp   x12, x13, [x1, #32]";
        ops[n + 4] = "  ldp   x14, x15, [x1, #48]";
        n += 5;
        inline for (0..9) |p| {
            inline for (0..2) |lane| {
                const k = 2 * p + lane;
                const dst = if (lane == 0) "x16" else "x17";
                const bit = k * 29;
                const li = bit >> 6;
                const sh = bit & 63;
                if (sh == 0) {
                    ops[n] = "  and   " ++ dst ++ ", " ++ src[li] ++ ", #0x1fffffff";
                    n += 1;
                } else if (sh <= 35) {
                    ops[n] = std.fmt.comptimePrint(
                        "  ubfx  {s}, {s}, #{d}, #29",
                        .{ dst, src[li], sh },
                    );
                    n += 1;
                } else if (li + 1 < 8) {
                    ops[n] = std.fmt.comptimePrint(
                        "  extr  {s}, {s}, {s}, #{d}",
                        .{ dst, src[li + 1], src[li], sh },
                    );
                    ops[n + 1] = "  and   " ++ dst ++ ", " ++ dst ++ ", #0x1fffffff";
                    n += 2;
                } else {
                    ops[n] = std.fmt.comptimePrint("  lsr   {s}, {s}, #{d}", .{ dst, src[li], sh });
                    n += 1;
                }
            }
            ops[n] = "  orr   x16, x16, x17, lsl #32";
            ops[n + 1] = std.fmt.comptimePrint("  str   x16, [sp, #{d}]", .{sp_dst + p * 8});
            n += 2;
        }
        ops[n] = std.fmt.comptimePrint("  str   xzr, [sp, #{d}]", .{sp_dst + 72});
        n += 1;
        const res = ops[0..n].*;
        return &res;
    }

    fn emit_repack_stream0(
        ops: anytype,
        n: *usize,
        sp_e: usize,
        comptime limbs: usize,
        comptime elem_count: usize,
        r: [limbs][]const u8,
    ) void {
        comptime var written: [limbs]bool = @splat(false);
        inline for (0..elem_count) |idx| {
            const k = idx * 3;
            const bit = k * 29;
            const li = bit >> 6;
            const sh = bit & 63;
            ops[n.*] = std.fmt.comptimePrint("  ldr   x16, [sp, #{d}]", .{sp_e + k * 8});
            n.* += 1;
            if (sh == 0) {
                ops[n.*] = "  mov   " ++ r[li] ++ ", x16";
                n.* += 1;
                written[li] = true;
            } else {
                ops[n.*] = if (!written[li])
                    std.fmt.comptimePrint("  lsl   {s}, x16, #{d}", .{ r[li], sh })
                else
                    std.fmt.comptimePrint("  orr   {s}, {s}, x16, lsl #{d}", .{ r[li], r[li], sh });
                n.* += 1;
                written[li] = true;
                if (li + 1 < limbs) {
                    ops[n.*] = if (!written[li + 1])
                        std.fmt.comptimePrint("  lsr   {s}, x16, #{d}", .{ r[li + 1], 64 - sh })
                    else
                        std.fmt.comptimePrint(
                            "  orr   {s}, {s}, x16, lsr #{d}",
                            .{ r[li + 1], r[li + 1], 64 - sh },
                        );
                    n.* += 1;
                    written[li + 1] = true;
                }
            }
        }
        inline for (0..limbs) |li| {
            if (!written[li]) {
                ops[n.*] = "  mov   " ++ r[li] ++ ", #0";
                n.* += 1;
            }
        }
    }

    fn emit_repack_stream_add(
        ops: anytype,
        n: *usize,
        sp_e: usize,
        comptime limbs: usize,
        comptime max_k: usize,
        r: [limbs][]const u8,
        comptime st: usize,
        comptime has_hi: bool,
    ) void {
        inline for (0..limbs) |limb_idx| {
            const limb_lo = limb_idx * 64;
            const limb_hi = limb_lo + 63;
            comptime var prev_k: i32 = -1;
            comptime var start_k: i32 = -1;
            inline for (0..max_k) |k| {
                if (k % 3 == st) {
                    const lb = k * 29;
                    if (lb < limb_lo and lb + 63 >= limb_lo) prev_k = @intCast(k);
                    if (lb >= limb_lo and lb <= limb_hi) start_k = @intCast(k);
                }
            }
            if (start_k >= 0) {
                const sk: usize = @intCast(start_k);
                const sh_s = sk * 29 - limb_lo;
                if (prev_k >= 0) {
                    const sh_p = limb_lo - @as(usize, @intCast(prev_k)) * 29;
                    const off = sp_e + sk * 8;
                    ops[n.*] = std.fmt.comptimePrint("  lsr   x17, x16, #{d}", .{sh_p});
                    ops[n.* + 1] = std.fmt.comptimePrint("  ldr   x16, [sp, #{d}]", .{off});
                    ops[n.* + 2] = if (sh_s == 0)
                        "  orr   x17, x17, x16"
                    else
                        std.fmt.comptimePrint("  orr   x17, x17, x16, lsl #{d}", .{sh_s});
                    n.* += 3;
                } else {
                    ops[n.*] = std.fmt.comptimePrint("  ldr   x16, [sp, #{d}]", .{sp_e + sk * 8});
                    ops[n.* + 1] = if (sh_s == 0)
                        "  mov   x17, x16"
                    else
                        std.fmt.comptimePrint("  lsl   x17, x16, #{d}", .{sh_s});
                    n.* += 2;
                }
            } else if (prev_k >= 0) {
                const sh_p = limb_lo - @as(usize, @intCast(prev_k)) * 29;
                ops[n.*] = std.fmt.comptimePrint("  lsr   x17, x16, #{d}", .{sh_p});
                n.* += 1;
            } else {
                ops[n.*] = "  mov   x17, #0";
                n.* += 1;
            }
            const mid = has_hi or limb_idx + 1 < limbs;
            const op = if (limb_idx == 0) "  adds  " else if (mid) "  adcs  " else "  adc   ";
            ops[n.*] = op ++ r[limb_idx] ++ ", " ++ r[limb_idx] ++ ", x17";
            n.* += 1;
        }
        if (has_hi) {
            if (st == 1) {
                ops[n.*] = "  adc   x20, xzr, xzr";
                ops[n.* + 1] = "  add   x20, x20, x16, lsr #38";
                n.* += 2;
            } else {
                ops[n.*] = "  adc   x20, x20, xzr";
                n.* += 1;
            }
        }
    }

    fn build_repack_ops(sp_e: usize, sp_out: usize, hi_off: ?usize) []const []const u8 {
        @setEvalBranchQuota(500_000);
        comptime var ops: [190][]const u8 = undefined;
        comptime var n: usize = 0;
        const r = [16][]const u8{
            "x0", "x1", "x2",  "x3",  "x4",  "x5",  "x6",  "x7",
            "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
        };
        emit_repack_stream0(&ops, &n, sp_e, 16, 12, r);
        emit_repack_stream_add(&ops, &n, sp_e, 16, 35, r, 1, hi_off != null);
        emit_repack_stream_add(&ops, &n, sp_e, 16, 35, r, 2, hi_off != null);
        if (hi_off) |ho| {
            ops[n] = std.fmt.comptimePrint("  str   x20, [sp, #{d}]", .{ho});
            n += 1;
        }
        ops[n] = std.fmt.comptimePrint("  add   x19, sp, #{d}", .{sp_out});
        n += 1;
        inline for (0..8) |p| {
            ops[n] = std.fmt.comptimePrint(
                "  stp   {s}, {s}, [x19, #{d}]",
                .{ r[2 * p], r[2 * p + 1], p * 16 },
            );
            n += 1;
        }
        const res = ops[0..n].*;
        return &res;
    }

    fn build_repack_low8_add_ops(sp_e: usize, acc_off: usize) []const []const u8 {
        @setEvalBranchQuota(400_000);
        comptime var ops: [120][]const u8 = undefined;
        comptime var n: usize = 0;
        const r = [8][]const u8{ "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7" };
        emit_repack_stream0(&ops, &n, sp_e, 8, 6, r);
        emit_repack_stream_add(&ops, &n, sp_e, 8, 18, r, 1, false);
        emit_repack_stream_add(&ops, &n, sp_e, 8, 18, r, 2, false);
        ops[n] = std.fmt.comptimePrint("  add   x19, sp, #{d}", .{acc_off});
        n += 1;
        inline for (0..4) |p| {
            const op0 = if (p == 0) "  adds  " else "  adcs  ";
            const op1 = if (p < 3) "  adcs  " else "  adc   ";
            ops[n] = std.fmt.comptimePrint("  ldp   x8, x9, [x19, #{d}]", .{p * 16});
            ops[n + 1] = op0 ++ r[2 * p] ++ ", " ++ r[2 * p] ++ ", x8";
            ops[n + 2] = op1 ++ r[2 * p + 1] ++ ", " ++ r[2 * p + 1] ++ ", x9";
            ops[n + 3] = std.fmt.comptimePrint(
                "  stp   {s}, {s}, [x19, #{d}]",
                .{ r[2 * p], r[2 * p + 1], p * 16 },
            );
            n += 4;
        }
        const res = ops[0..n].*;
        return &res;
    }

    fn rotate_ring(comptime step: usize, w: *[9][]const u8, q: *[9][]const u8) void {
        comptime var old_w: [step][]const u8 = undefined;
        comptime var old_q: [step][]const u8 = undefined;
        inline for (0..step) |i| {
            old_w[i] = w[i];
            old_q[i] = q[i];
        }
        inline for (0..9 - step) |k| {
            w[k] = w[k + step];
            q[k] = q[k + step];
        }
        inline for (0..step) |i| {
            w[9 - step + i] = old_w[i];
            q[9 - step + i] = old_q[i];
        }
    }

    const neon_a_vec = [9][]const u8{ "v0", "v0", "v1", "v1", "v2", "v2", "v3", "v3", "v4" };
    const neon_d_vec = [9][]const u8{ "v5", "v5", "v6", "v6", "v7", "v7", "v8", "v8", "v9" };
    const neon_a_hi = [9]bool{ false, true, false, true, false, true, false, true, false };
    const neon_ew_init = [9][]const u8{
        "v10", "v11", "v12", "v13", "v14", "v15", "v16", "v17", "v18",
    };
    const neon_eq_init = [9][]const u8{
        "q10", "q11", "q12", "q13", "q14", "q15", "q16", "q17", "q18",
    };
    const neon_ow_init = [9][]const u8{
        "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27",
    };
    const neon_oq_init = [9][]const u8{
        "q19", "q20", "q21", "q22", "q23", "q24", "q25", "q26", "q27",
    };

    fn emit_zs_sqr18_row(
        ops: *[260][]const u8,
        n: *usize,
        e_off: usize,
        ew: *[9][]const u8,
        eq: *[9][]const u8,
        ow: *[9][]const u8,
        oq: *[9][]const u8,
        ev_init: *[17]bool,
        od_init: *[17]bool,
        comptime r: usize,
    ) void {
        const be = std.fmt.comptimePrint("v{d}.s[{d}]", .{ (2 * r) / 4, (2 * r) % 4 });
        const bo = std.fmt.comptimePrint("v{d}.s[{d}]", .{ (2 * r + 1) / 4, (2 * r + 1) % 4 });
        const base_idx = 2 * r + 1;
        inline for (r + 1..9) |p| {
            const idx = r + p;
            const slot = idx - base_idx;
            const mne = if (!ev_init[idx])
                (if (neon_a_hi[p]) "umull2" else "umull ")
            else
                (if (neon_a_hi[p]) "umlal2" else "umlal ");
            const mno = if (!od_init[idx])
                (if (neon_a_hi[p]) "umull2" else "umull ")
            else
                (if (neon_a_hi[p]) "umlal2" else "umlal ");
            const sf = if (neon_a_hi[p]) ".4s" else ".2s";
            ops[n.*] = "  " ++ mne ++ " " ++ ew[slot] ++ ".2d, " ++
                neon_a_vec[p] ++ sf ++ ", " ++ be;
            ops[n.* + 1] = "  " ++ mno ++ " " ++ ow[slot] ++ ".2d, " ++
                neon_a_vec[p] ++ sf ++ ", " ++ bo;
            n.* += 2;
            ev_init[idx] = true;
            od_init[idx] = true;
        }
        ops[n.*] = "  movi  v29.2d, #0";
        ops[n.* + 1] = "  ext   v29.16b, v30.16b, v29.16b, #8";
        ops[n.* + 2] = "  ext   v31.16b, v28.16b, " ++ ow[0] ++ ".16b, #8";
        ops[n.* + 3] = "  mov   v28.16b, " ++ ow[0] ++ ".16b";
        ops[n.* + 4] = "  add   " ++ ew[0] ++ ".2d, " ++ ew[0] ++ ".2d, v31.2d";
        ops[n.* + 5] = "  add   " ++ ew[0] ++ ".2d, " ++ ew[0] ++ ".2d, " ++ ew[0] ++ ".2d";
        ops[n.* + 6] = "  add   " ++ ew[0] ++ ".2d, " ++ ew[0] ++ ".2d, v29.2d";
        ops[n.* + 7] = std.fmt.comptimePrint(
            "  str   {s}, [sp, #{d}]",
            .{ eq[0], e_off + base_idx * 16 },
        );
        n.* += 8;
        emit_zs_sqr18_diag(ops, n, e_off, ew, eq, ow, base_idx, r + 1);
        rotate_ring(2, ew, eq);
        rotate_ring(2, ow, oq);
    }

    fn emit_zs_sqr18_diag(
        ops: *[260][]const u8,
        n: *usize,
        e_off: usize,
        ew: *[9][]const u8,
        eq: *[9][]const u8,
        ow: *[9][]const u8,
        comptime base_idx: usize,
        comptime pr: usize,
    ) void {
        const sf = if (neon_a_hi[pr]) ".4s" else ".2s";
        const um = if (neon_a_hi[pr]) "umull2" else "umull ";
        const aj = std.fmt.comptimePrint("v{d}.s[{d}]", .{ (2 * pr) / 4, (2 * pr) % 4 });
        ops[n.*] = "  " ++ um ++ " v30.2d, " ++
            neon_a_vec[pr] ++ sf ++ ", " ++ neon_a_vec[pr] ++ sf;
        ops[n.* + 1] = "  " ++ um ++ " v29.2d, " ++ neon_d_vec[pr] ++ sf ++ ", " ++ aj;
        ops[n.* + 2] = "  ins   v29.d[0], v30.d[0]";
        n.* += 3;
        if (base_idx + 1 <= 15) {
            ops[n.*] = "  ext   v31.16b, v28.16b, " ++ ow[1] ++ ".16b, #8";
            ops[n.* + 1] = "  mov   v28.16b, " ++ ow[1] ++ ".16b";
            ops[n.* + 2] = "  add   " ++ ew[1] ++ ".2d, " ++ ew[1] ++ ".2d, v31.2d";
            ops[n.* + 3] = "  add   " ++ ew[1] ++ ".2d, " ++ ew[1] ++ ".2d, " ++ ew[1] ++ ".2d";
            ops[n.* + 4] = "  add   " ++ ew[1] ++ ".2d, " ++ ew[1] ++ ".2d, v29.2d";
            ops[n.* + 5] = std.fmt.comptimePrint(
                "  str   {s}, [sp, #{d}]",
                .{ eq[1], e_off + (base_idx + 1) * 16 },
            );
            n.* += 6;
        } else {
            ops[n.*] = "  movi  v31.2d, #0";
            ops[n.* + 1] = "  ext   v31.16b, v28.16b, v31.16b, #8";
            ops[n.* + 2] = "  add   v31.2d, v31.2d, v31.2d";
            ops[n.* + 3] = "  add   v31.2d, v31.2d, v29.2d";
            ops[n.* + 4] = std.fmt.comptimePrint("  str   q31, [sp, #{d}]", .{e_off + 256});
            n.* += 5;
        }
    }

    fn build_zs_sqr18_ops(e_off: usize, a_off: usize) []const []const u8 {
        @setEvalBranchQuota(2_000_000);
        comptime var ops: [260][]const u8 = undefined;
        comptime var n: usize = 0;
        inline for (0..5) |i| {
            ops[n + i] = std.fmt.comptimePrint("  ldr   q{d}, [sp, #{d}]", .{ i, a_off + i * 16 });
        }
        inline for (0..5) |i| {
            ops[n + 5 + i] = std.fmt.comptimePrint(
                "  add   v{d}.4s, v{d}.4s, v{d}.4s",
                .{ 5 + i, i, i },
            );
        }
        ops[n + 10] = "  movi  v28.2d, #0";
        ops[n + 11] = "  umull v30.2d, v0.2s, v0.2s";
        ops[n + 12] = "  umull v29.2d, v5.2s, v0.s[0]";
        ops[n + 13] = "  ins   v29.d[0], v30.d[0]";
        ops[n + 14] = std.fmt.comptimePrint("  str   q29, [sp, #{d}]", .{e_off});
        n += 15;
        comptime var ew = neon_ew_init;
        comptime var eq = neon_eq_init;
        comptime var ow = neon_ow_init;
        comptime var oq = neon_oq_init;
        comptime var ev_init: [17]bool = @splat(false);
        comptime var od_init: [17]bool = @splat(false);
        inline for (0..8) |r| {
            emit_zs_sqr18_row(&ops, &n, e_off, &ew, &eq, &ow, &oq, &ev_init, &od_init, r);
        }
        ops[n] = "  movi  v29.2d, #0";
        ops[n + 1] = "  ext   v29.16b, v30.16b, v29.16b, #8";
        ops[n + 2] = std.fmt.comptimePrint("  str   q29, [sp, #{d}]", .{e_off + 272});
        n += 3;
        const res = ops[0..n].*;
        return &res;
    }

    fn build_zs_mul18_ops(
        e_off: usize,
        a_off: usize,
        b_base: []const u8,
        b_off: usize,
    ) []const []const u8 {
        @setEvalBranchQuota(2_000_000);
        comptime var ops: [320][]const u8 = undefined;
        comptime var n: usize = 0;
        inline for (0..5) |i| {
            ops[n + i] = std.fmt.comptimePrint("  ldr   q{d}, [sp, #{d}]", .{ i, a_off + i * 16 });
        }
        inline for (0..5) |i| {
            ops[n + 5 + i] = std.fmt.comptimePrint(
                "  ldr   q{d}, [{s}, #{d}]",
                .{ 5 + i, b_base, b_off + i * 16 },
            );
        }
        ops[n + 10] = "  movi  v28.2d, #0";
        n += 11;
        comptime var ew = neon_ew_init;
        comptime var eq = neon_eq_init;
        comptime var ow = neon_ow_init;
        comptime var oq = neon_oq_init;
        inline for (0..9) |r| {
            const be = std.fmt.comptimePrint("v{d}.s[{d}]", .{ 5 + (2 * r) / 4, (2 * r) % 4 });
            const bo = std.fmt.comptimePrint(
                "v{d}.s[{d}]",
                .{ 5 + (2 * r + 1) / 4, (2 * r + 1) % 4 },
            );
            inline for (0..9) |p| {
                const mn = if (r == 0 or p == 8)
                    (if (neon_a_hi[p]) "umull2" else "umull ")
                else
                    (if (neon_a_hi[p]) "umlal2" else "umlal ");
                const sf = if (neon_a_hi[p]) ".4s" else ".2s";
                ops[n] = "  " ++ mn ++ " " ++ ew[p] ++ ".2d, " ++ neon_a_vec[p] ++ sf ++ ", " ++ be;
                ops[n + 1] = "  " ++ mn ++ " " ++ ow[p] ++ ".2d, " ++
                    neon_a_vec[p] ++ sf ++ ", " ++ bo;
                n += 2;
            }
            ops[n] = "  ext   v29.16b, v28.16b, " ++ ow[0] ++ ".16b, #8";
            ops[n + 1] = "  mov   v28.16b, " ++ ow[0] ++ ".16b";
            ops[n + 2] = "  add   " ++ ew[0] ++ ".2d, " ++ ew[0] ++ ".2d, v29.2d";
            ops[n + 3] = std.fmt.comptimePrint(
                "  str   {s}, [sp, #{d}]",
                .{ eq[0], e_off + r * 16 },
            );
            n += 4;
            rotate_ring(1, &ew, &eq);
            rotate_ring(1, &ow, &oq);
        }
        emit_zs_mul18_tail(&ops, &n, e_off, ew, eq, ow, "v29", "q29");
        const res = ops[0..n].*;
        return &res;
    }

    fn emit_zs_mul18_tail(
        ops: anytype,
        n: *usize,
        e_off: usize,
        ew: [9][]const u8,
        eq: [9][]const u8,
        ow: [9][]const u8,
        tmp_v: []const u8,
        tmp_q: []const u8,
    ) void {
        inline for (0..8) |k| {
            ops[n.*] = "  ext   " ++ tmp_v ++ ".16b, v28.16b, " ++ ow[k] ++ ".16b, #8";
            ops[n.* + 1] = "  mov   v28.16b, " ++ ow[k] ++ ".16b";
            ops[n.* + 2] = "  add   " ++ ew[k] ++ ".2d, " ++ ew[k] ++ ".2d, " ++ tmp_v ++ ".2d";
            ops[n.* + 3] = std.fmt.comptimePrint(
                "  str   {s}, [sp, #{d}]",
                .{ eq[k], e_off + (9 + k) * 16 },
            );
            n.* += 4;
        }
        ops[n.*] = "  movi  " ++ tmp_v ++ ".2d, #0";
        ops[n.* + 1] = "  ext   " ++ tmp_v ++ ".16b, v28.16b, " ++ tmp_v ++ ".16b, #8";
        ops[n.* + 2] = std.fmt.comptimePrint("  str   {s}, [sp, #{d}]", .{ tmp_q, e_off + 272 });
        n.* += 3;
    }

    fn build_zs_mul18_pair_ops(
        e_off: usize,
        a0_off: usize,
        b0_base: []const u8,
        b0_off: usize,
        a1_off: usize,
        b1_base: []const u8,
        b1_off: usize,
    ) []const []const u8 {
        @setEvalBranchQuota(4_000_000);
        comptime var ops: [500][]const u8 = undefined;
        comptime var n: usize = 0;
        inline for (0..5) |i| {
            ops[n + i] = std.fmt.comptimePrint("  ldr   q{d}, [sp, #{d}]", .{ i, a0_off + i * 16 });
            ops[n + 5 + i] = std.fmt.comptimePrint(
                "  ldr   q{d}, [sp, #{d}]",
                .{ 5 + i, a1_off + i * 16 },
            );
        }
        ops[n + 10] = "  movi  v28.2d, #0";
        n += 11;
        comptime var ew = neon_ew_init;
        comptime var eq = neon_eq_init;
        comptime var ow = neon_ow_init;
        comptime var oq = neon_oq_init;
        inline for (0..9) |r| {
            ops[n] = std.fmt.comptimePrint(
                "  ldr   d29, [{s}, #{d}]",
                .{ b0_base, b0_off + r * 8 },
            );
            ops[n + 1] = std.fmt.comptimePrint(
                "  ldr   d30, [{s}, #{d}]",
                .{ b1_base, b1_off + r * 8 },
            );
            n += 2;
            inline for (0..9) |p| {
                const mn0 = if (r == 0 or p == 8)
                    (if (neon_a_hi[p]) "umull2" else "umull ")
                else
                    (if (neon_a_hi[p]) "umlal2" else "umlal ");
                const mn1 = if (neon_a_hi[p]) "umlal2" else "umlal ";
                const sf = if (neon_a_hi[p]) ".4s" else ".2s";
                ops[n] = "  " ++ mn0 ++ " " ++ ew[p] ++ ".2d, " ++
                    neon_a_vec[p] ++ sf ++ ", v29.s[0]";
                ops[n + 1] = "  " ++ mn0 ++ " " ++ ow[p] ++ ".2d, " ++
                    neon_a_vec[p] ++ sf ++ ", v29.s[1]";
                ops[n + 2] = "  " ++ mn1 ++ " " ++ ew[p] ++ ".2d, " ++
                    neon_d_vec[p] ++ sf ++ ", v30.s[0]";
                ops[n + 3] = "  " ++ mn1 ++ " " ++ ow[p] ++ ".2d, " ++
                    neon_d_vec[p] ++ sf ++ ", v30.s[1]";
                n += 4;
            }
            ops[n] = "  ext   v31.16b, v28.16b, " ++ ow[0] ++ ".16b, #8";
            ops[n + 1] = "  mov   v28.16b, " ++ ow[0] ++ ".16b";
            ops[n + 2] = "  add   " ++ ew[0] ++ ".2d, " ++ ew[0] ++ ".2d, v31.2d";
            ops[n + 3] = std.fmt.comptimePrint(
                "  str   {s}, [sp, #{d}]",
                .{ eq[0], e_off + r * 16 },
            );
            n += 4;
            rotate_ring(1, &ew, &eq);
            rotate_ring(1, &ow, &oq);
        }
        emit_zs_mul18_tail(&ops, &n, e_off, ew, eq, ow, "v31", "q31");
        const res = ops[0..n].*;
        return &res;
    }

    fn build_zs_mul_low18_pair_ops(
        e_off: usize,
        a0_off: usize,
        b0_base: []const u8,
        b0_off: usize,
        a1_off: usize,
        b1_base: []const u8,
        b1_off: usize,
    ) []const []const u8 {
        @setEvalBranchQuota(2_000_000);
        comptime var ops: [260][]const u8 = undefined;
        comptime var n: usize = 0;
        const ew = neon_ew_init;
        const eq = neon_eq_init;
        const ow = neon_ow_init;
        inline for (0..2) |pair| {
            const ao = if (pair == 0) a0_off else a1_off;
            const bb = if (pair == 0) b0_base else b1_base;
            const bo_off = if (pair == 0) b0_off else b1_off;
            inline for (0..5) |i| {
                ops[n + i] = std.fmt.comptimePrint("  ldr   q{d}, [sp, #{d}]", .{ i, ao + i * 16 });
                ops[n + 5 + i] = std.fmt.comptimePrint(
                    "  ldr   q{d}, [{s}, #{d}]",
                    .{ 5 + i, bb, bo_off + i * 16 },
                );
            }
            n += 10;
            inline for (0..9) |r| {
                const be = std.fmt.comptimePrint("v{d}.s[{d}]", .{ 5 + (2 * r) / 4, (2 * r) % 4 });
                const bo = std.fmt.comptimePrint(
                    "v{d}.s[{d}]",
                    .{ 5 + (2 * r + 1) / 4, (2 * r + 1) % 4 },
                );
                inline for (0..9 - r) |p| {
                    const col = r + p;
                    const mn = if (pair == 0 and r == 0)
                        (if (neon_a_hi[p]) "umull2" else "umull ")
                    else
                        (if (neon_a_hi[p]) "umlal2" else "umlal ");
                    const sf = if (neon_a_hi[p]) ".4s" else ".2s";
                    ops[n] = "  " ++ mn ++ " " ++ ew[col] ++ ".2d, " ++
                        neon_a_vec[p] ++ sf ++ ", " ++ be;
                    ops[n + 1] = "  " ++ mn ++ " " ++ ow[col] ++ ".2d, " ++
                        neon_a_vec[p] ++ sf ++ ", " ++ bo;
                    n += 2;
                }
            }
        }
        ops[n] = "  movi  v28.2d, #0";
        n += 1;
        inline for (0..9) |col| {
            ops[n] = "  ext   v29.16b, v28.16b, " ++ ow[col] ++ ".16b, #8";
            ops[n + 1] = "  mov   v28.16b, " ++ ow[col] ++ ".16b";
            ops[n + 2] = "  add   " ++ ew[col] ++ ".2d, " ++ ew[col] ++ ".2d, v29.2d";
            ops[n + 3] = std.fmt.comptimePrint(
                "  str   {s}, [sp, #{d}]",
                .{ eq[col], e_off + col * 16 },
            );
            n += 4;
        }
        const res = ops[0..n].*;
        return &res;
    }

    fn build_school16_combine_ops(
        out_off: usize,
        mid_off: usize,
        c1_off: usize,
    ) []const []const u8 {
        @setEvalBranchQuota(200_000);
        comptime var ops: [80][]const u8 = undefined;
        comptime var n: usize = 0;
        const r = [8][]const u8{ "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7" };
        ops[n] = std.fmt.comptimePrint("  add   x19, sp, #{d}", .{out_off + 64});
        ops[n + 1] = std.fmt.comptimePrint("  add   x20, sp, #{d}", .{mid_off});
        n += 2;
        inline for (0..8) |p| {
            const op = if (p == 0) "  adds  " else "  adcs  ";
            const ri = (p % 4) * 2;
            ops[n] = std.fmt.comptimePrint(
                "  ldp   {s}, {s}, [x19, #{d}]",
                .{ r[ri], r[ri + 1], p * 16 },
            );
            ops[n + 1] = std.fmt.comptimePrint("  ldp   x8, x9, [x20, #{d}]", .{p * 16});
            ops[n + 2] = op ++ r[ri] ++ ", " ++ r[ri] ++ ", x8";
            ops[n + 3] = "  adcs  " ++ r[ri + 1] ++ ", " ++ r[ri + 1] ++ ", x9";
            ops[n + 4] = std.fmt.comptimePrint(
                "  stp   {s}, {s}, [x19, #{d}]",
                .{ r[ri], r[ri + 1], p * 16 },
            );
            n += 5;
        }
        ops[n] = std.fmt.comptimePrint("  ldr   x8, [sp, #{d}]", .{c1_off});
        ops[n + 1] = "  adc   x8, x8, xzr";
        n += 2;
        inline for (0..4) |p| {
            const op0 = if (p == 0) "  adds  " else "  adcs  ";
            const op1 = if (p < 3) "  adcs  " else "  adc   ";
            const off = 128 + p * 16;
            ops[n] = std.fmt.comptimePrint(
                "  ldp   {s}, {s}, [x19, #{d}]",
                .{ r[2 * p], r[2 * p + 1], off },
            );
            ops[n + 1] = op0 ++ r[2 * p] ++ ", " ++ r[2 * p] ++ ", " ++
                (if (p == 0) "x8" else "xzr");
            ops[n + 2] = op1 ++ r[2 * p + 1] ++ ", " ++ r[2 * p + 1] ++ ", xzr";
            ops[n + 3] = std.fmt.comptimePrint(
                "  stp   {s}, {s}, [x19, #{d}]",
                .{ r[2 * p], r[2 * p + 1], off },
            );
            n += 4;
        }
        const res = ops[0..n].*;
        return &res;
    }

    fn build_compute_c16_ops(
        w_lo_off: usize,
        q_off: usize,
        hi0_off: usize,
        hi1_off: usize,
        c16_off: usize,
    ) []const []const u8 {
        @setEvalBranchQuota(100_000);
        return &.{
            std.fmt.comptimePrint("  add   x19, sp, #{d}", .{w_lo_off}),
            "  ldp   x0,  x1,  [x19]",
            "  ldp   x2,  x3,  [x19, #16]",
            "  ldp   x4,  x5,  [x19, #32]",
            "  ldp   x6,  x7,  [x19, #48]",
            "  orr   x0,  x0,  x1",
            "  orr   x2,  x2,  x3",
            "  orr   x4,  x4,  x5",
            "  orr   x6,  x6,  x7",
            "  orr   x0,  x0,  x2",
            "  orr   x4,  x4,  x6",
            "  orr   x8,  x0,  x4",
            "  ldp   x0,  x1,  [x19, #64]",
            "  ldp   x2,  x3,  [x19, #80]",
            "  ldp   x4,  x5,  [x19, #96]",
            "  ldp   x6,  x7,  [x19, #112]",
            "  orr   x0,  x0,  x1",
            "  orr   x2,  x2,  x3",
            "  orr   x4,  x4,  x5",
            "  orr   x8,  x8,  x0",
            "  orr   x2,  x2,  x4",
            "  orr   x8,  x8,  x2",
            "  orr   x8,  x8,  x6",
            "  cmp   x8,  #0",
            "  cset  x9,  ne",
            "  orr   x10, x8,  x7",
            "  cmp   x10, #0",
            "  cset  x10, ne",
            "  neg   x11, x7",
            "  sub   x11, x11, x9",
            std.fmt.comptimePrint("  ldr   x0,  [sp, #{d}]", .{hi0_off}),
            std.fmt.comptimePrint("  ldr   x1,  [sp, #{d}]", .{hi1_off}),
            std.fmt.comptimePrint("  ldr   x2,  [sp, #{d}]", .{q_off + 56}),
            "  ldr   x3,  [x27, #56]",
            "  umulh x4,  x2,  x3",
            "  adds  x0,  x0,  x1",
            "  adc   x13, xzr, xzr",
            "  adds  x0,  x0,  x4",
            "  adc   x13, x13, xzr",
            "  cmp   x11, x0",
            "  cset  x14, lo",
            "  add   x13, x13, x14",
            "  add   x20, x13, x10",
            std.fmt.comptimePrint("  str   x20, [sp, #{d}]", .{c16_off}),
        };
    }

    fn emit_add8_sub_chunk(
        ops: *[220][]const u8,
        n: *usize,
        comptime ch: usize,
    ) void {
        const f = MontFrame;
        const m_off = ch * 64;
        ops[n.*] = std.fmt.comptimePrint("  add   x20, sp, #{d}", .{f.diff_buf});
        n.* += 1;
        if (ch > 0) {
            ops[n.*] = std.fmt.comptimePrint("  add   x20, x20, #{d}", .{ch * 64});
            n.* += 1;
        }
        ops[n.*] = std.fmt.comptimePrint("  ldp   x8,  x9,  [x27, #{d}]", .{m_off});
        ops[n.* + 1] = std.fmt.comptimePrint("  ldp   x10, x11, [x27, #{d}]", .{m_off + 16});
        ops[n.* + 2] = std.fmt.comptimePrint("  ldp   x12, x13, [x27, #{d}]", .{m_off + 32});
        ops[n.* + 3] = std.fmt.comptimePrint("  ldp   x14, x15, [x27, #{d}]", .{m_off + 48});
        n.* += 4;
        if (ch == 0) {
            ops[n.*] = "  subs  x0, x0, x8";
            n.* += 1;
        } else {
            ops[n.*] = std.fmt.comptimePrint("  ldr   x21, [sp, #{d}]", .{f.b_sub});
            ops[n.* + 1] = "  subs  xzr, x21, #1";
            ops[n.* + 2] = "  sbcs  x0, x0, x8";
            n.* += 3;
        }
        ops[n.*] = "  sbcs  x1, x1, x9";
        ops[n.* + 1] = "  sbcs  x2, x2, x10";
        ops[n.* + 2] = "  sbcs  x3, x3, x11";
        ops[n.* + 3] = "  sbcs  x4, x4, x12";
        ops[n.* + 4] = "  sbcs  x5, x5, x13";
        ops[n.* + 5] = "  sbcs  x6, x6, x14";
        ops[n.* + 6] = "  sbcs  x7, x7, x15";
        ops[n.* + 7] = "  stp   x0, x1, [x20]";
        ops[n.* + 8] = "  stp   x2, x3, [x20, #16]";
        ops[n.* + 9] = "  stp   x4, x5, [x20, #32]";
        ops[n.* + 10] = "  stp   x6, x7, [x20, #48]";
        n.* += 11;
        if (ch < 3) {
            ops[n.*] = "  cset  x21, hs";
            ops[n.* + 1] = std.fmt.comptimePrint("  str   x21, [sp, #{d}]", .{f.b_sub});
            n.* += 2;
        } else {
            ops[n.*] = "  sbcs  xzr, x22, xzr";
            ops[n.* + 1] = std.fmt.comptimePrint("  add   x19, sp, #{d}", .{f.w + 256});
            ops[n.* + 2] = std.fmt.comptimePrint("  add   x20, sp, #{d}", .{f.diff_buf});
            ops[n.* + 3] = "  csel  x19, x20, x19, hs";
            n.* += 4;
        }
    }

    fn build_add8_accum_ops(
        dst_off: usize,
        src_offs: []const usize,
        carry_in_off: ?usize,
        extra_carry_off: ?usize,
        carry_out_off: usize,
        comptime sub_chunk: ?usize,
    ) []const []const u8 {
        @setEvalBranchQuota(200_000);
        comptime var ops: [220][]const u8 = undefined;
        comptime var n: usize = 0;
        const r = [8][]const u8{ "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7" };
        ops[n] = std.fmt.comptimePrint("  add   x19, sp, #{d}", .{dst_off});
        ops[n + 1] = "  ldp   x0,  x1,  [x19]";
        ops[n + 2] = "  ldp   x2,  x3,  [x19, #16]";
        ops[n + 3] = "  ldp   x4,  x5,  [x19, #32]";
        ops[n + 4] = "  ldp   x6,  x7,  [x19, #48]";
        ops[n + 5] = "  mov   x22, #0";
        n += 6;
        if (carry_in_off) |cio| {
            ops[n] = std.fmt.comptimePrint("  ldr   x20, [sp, #{d}]", .{cio});
            n += 1;
            if (extra_carry_off) |eco| {
                ops[n] = std.fmt.comptimePrint("  ldr   x21, [sp, #{d}]", .{eco});
                ops[n + 1] = "  add   x20, x20, x21";
                n += 2;
            }
            ops[n] = "  adds  x0, x0, x20";
            inline for (1..8) |i| ops[n + i] = "  adcs  " ++ r[i] ++ ", " ++ r[i] ++ ", xzr";
            ops[n + 8] = "  adc   x22, x22, xzr";
            n += 9;
        }
        inline for (src_offs) |so| {
            ops[n] = std.fmt.comptimePrint("  add   x20, sp, #{d}", .{so});
            ops[n + 1] = "  ldp   x8,  x9,  [x20]";
            ops[n + 2] = "  ldp   x10, x11, [x20, #16]";
            ops[n + 3] = "  ldp   x12, x13, [x20, #32]";
            ops[n + 4] = "  ldp   x14, x15, [x20, #48]";
            ops[n + 5] = "  adds  x0, x0, x8";
            inline for (1..8) |i| {
                ops[n + 5 + i] = "  adcs  " ++ r[i] ++ ", " ++ r[i] ++ ", x" ++
                    std.fmt.comptimePrint("{d}", .{8 + i});
            }
            ops[n + 13] = "  adc   x22, x22, xzr";
            n += 14;
        }
        ops[n] = "  stp   x0,  x1,  [x19]";
        ops[n + 1] = "  stp   x2,  x3,  [x19, #16]";
        ops[n + 2] = "  stp   x4,  x5,  [x19, #32]";
        ops[n + 3] = "  stp   x6,  x7,  [x19, #48]";
        ops[n + 4] = std.fmt.comptimePrint("  str   x22, [sp, #{d}]", .{carry_out_off});
        n += 5;
        if (sub_chunk) |ch| emit_add8_sub_chunk(&ops, &n, ch);
        const res = ops[0..n].*;
        return &res;
    }

    fn build_redc_s4_asm() []const u8 {
        const f = MontFrame;
        const s4_scalar = concat_arrays(&.{
            &.{
                std.fmt.comptimePrint("  add   x0, sp, #{d}", .{f.r2}),
                std.fmt.comptimePrint("  add   x1, sp, #{d}", .{f.q + 64}),
                "  add   x2, x27, #192",
            },
            build_scalar_mul8_ops("x0", "x1", "x2"),
            &.{
                std.fmt.comptimePrint("  add   x0, sp, #{d}", .{f.s_hi0}),
                std.fmt.comptimePrint("  add   x1, sp, #{d}", .{f.q}),
                "  add   x2, x27, #64",
            },
            build_scalar_mul_hi9_ops("x0", "x1", "x2"),
            &.{
                std.fmt.comptimePrint("  add   x0, sp, #{d}", .{f.s_hi1}),
                std.fmt.comptimePrint("  add   x1, sp, #{d}", .{f.q + 64}),
                "  mov   x2, x27",
            },
            build_scalar_mul_hi9_ops("x0", "x1", "x2"),
            build_compute_c16_ops(f.w + 128, f.q, f.s_hi0, f.s_hi1, f.c16),
            build_repack_ops(f.n_s0, f.r0, f.c_p),
            build_add8_accum_ops(
                f.w + 256,
                &.{ f.r0, f.s_hi0 + 8, f.s_hi1 + 8 },
                f.c16,
                null,
                f.k8,
                0,
            ),
            &.{
                std.fmt.comptimePrint("  ldr   x16, [sp, #{d}]", .{f.step1_c}),
                std.fmt.comptimePrint("  ldr   x17, [sp, #{d}]", .{f.c_p}),
                "  add   x16, x16, x17",
                std.fmt.comptimePrint("  str   x16, [sp, #{d}]", .{f.step1_c}),
            },
            build_repack_ops(f.n_s1, f.r1, f.c1),
            build_add8_accum_ops(f.w + 320, &.{ f.r0 + 64, f.r1 }, f.k8, null, f.k16, 1),
        });
        const s4_neon = concat_arrays(&.{
            build_zs_mul18_pair_ops(f.n_s0, f.n_ub0, "x27", f.ctx_m2, f.n_ub1, "x27", f.ctx_m1),
            build_zs_mul18_pair_ops(f.n_s1, f.n_ub0, "x27", f.ctx_m3, f.n_ub1, "x27", f.ctx_m2),
        });
        return interleave_ops(s4_scalar, s4_neon, 4, 4);
    }

    fn build_redc_tail_asm() []const u8 {
        @setEvalBranchQuota(60_000_000);
        const f = MontFrame;
        const s3a_scalar = concat_arrays(&.{
            build_repack_ops(f.n_s1, f.r1, f.c1),
            build_add8_accum_ops(f.w + 192, &.{ f.r0 + 64, f.r1 }, f.k8, null, f.k16, null),
            build_unpack8_ops(f.n_u1, "sp", f.w + 192),
            build_repack_ops(f.n_e0, f.r2, null),
            build_add8_accum_ops(f.w + 256, &.{ f.r1 + 64, f.r2 }, f.k16, f.c_p, f.k24, null),
            build_add8_accum_ops(f.w + 320, &.{f.r2 + 64}, f.k24, f.c1, f.step1_c, null),
            build_repack_ops(f.n_e2, f.q, null),
            build_unpack8_ops(f.n_ub0, "sp", f.q),
            build_repack_low8_add_ops(f.n_e1, f.q + 64),
            build_unpack8_ops(f.n_ub1, "sp", f.q + 64),
        });
        const s3a_neon = concat_arrays(&.{
            build_zs_mul18_ops(f.n_e2, f.n_u0, "x27", f.ctx_mu0),
            build_zs_mul_low18_pair_ops(f.n_e1, f.n_u0, "x27", f.ctx_mu1, f.n_u1, "x27", f.ctx_mu0),
        });
        const s5 = concat_ops(concat_arrays(&.{
            build_add8_accum_ops(f.w + 384, &.{ f.r1 + 64, f.r2 }, f.k16, f.step1_c, f.k24, 2),
            build_add8_accum_ops(f.w + 448, &.{f.r2 + 64}, f.k24, f.c1, f.step2_c, 3),
        }));
        return interleave_ops(s3a_scalar, s3a_neon, 5, 4) ++ build_redc_s4_asm() ++ s5;
    }

    fn build_mont_sqr32_s1_asm() []const u8 {
        const f = MontFrame;
        const pre1 = concat_ops(build_unpack8_ops(f.n_u0, "x28", 128));
        const s1_scalar = concat_arrays(&.{
            build_abs_diff8_ops(f.s_tmp + 64, "x28", 128, "x28", 192, null),
            build_unpack8_ops(f.n_u1, "x28", 192),
            build_unpack8_ops(f.n_u2, "sp", f.s_tmp + 64),
            build_abs_diff8_ops(f.s_tmp, "x28", 0, "x28", 64, null),
            &.{ "  mov   x0, sp", "  mov   x1, x28" },
            build_scalar_sqr8_ops("x0", "x1"),
            &.{ "  add   x0, sp, #128", "  add   x1, x28, #64" },
            build_scalar_sqr8_ops("x0", "x1"),
            &.{
                std.fmt.comptimePrint("  add   x0, sp, #{d}", .{f.s_tmp2}),
                std.fmt.comptimePrint("  add   x1, sp, #{d}", .{f.s_tmp}),
            },
            build_scalar_sqr8_ops("x0", "x1"),
            build_sub_combine16_ops(f.w, f.s_tmp2, null, null),
            build_unpack8_ops(f.n_u0, "sp", f.w),
            build_unpack8_ops(f.n_u1, "sp", f.w + 64),
        });
        const s1_neon = concat_arrays(&.{
            build_zs_sqr18_ops(f.n_e0, f.n_u0),
            build_zs_sqr18_ops(f.n_e1, f.n_u1),
            build_zs_sqr18_ops(f.n_e2, f.n_u2),
        });
        return pre1 ++ interleave_ops(s1_scalar, s1_neon, 5, 4);
    }

    fn build_mont_sqr32_asm() []const u8 {
        @setEvalBranchQuota(60_000_000);
        const f = MontFrame;
        const s1b_scalar = concat_arrays(&.{
            build_abs_diff16_ops(f.d16_a, "x28", 128, "x28", 0, null),
            build_abs_diff8_ops(f.s_tmp, "sp", f.d16_a, "sp", f.d16_a + 64, null),
            &.{
                std.fmt.comptimePrint("  add   x0, sp, #{d}", .{f.t_mid}),
                std.fmt.comptimePrint("  add   x1, sp, #{d}", .{f.d16_a}),
            },
            build_scalar_sqr8_ops("x0", "x1"),
            &.{
                std.fmt.comptimePrint("  add   x0, sp, #{d}", .{f.t_mid + 128}),
                std.fmt.comptimePrint("  add   x1, sp, #{d}", .{f.d16_a + 64}),
            },
            build_scalar_sqr8_ops("x0", "x1"),
            build_repack_ops(f.n_s0, f.q, null),
            build_unpack8_ops(f.n_ub0, "sp", f.q),
            build_repack_low8_add_ops(f.n_s2, f.q + 64),
            build_unpack8_ops(f.n_ub1, "sp", f.q + 64),
        });
        const s1b_neon = concat_arrays(&.{
            build_zs_mul18_ops(f.n_s0, f.n_u0, "x27", f.ctx_mu0),
            build_zs_mul_low18_pair_ops(f.n_s2, f.n_u0, "x27", f.ctx_mu1, f.n_u1, "x27", f.ctx_mu0),
        });
        const s2_scalar = concat_arrays(&.{
            &.{
                std.fmt.comptimePrint("  add   x0, sp, #{d}", .{f.s_tmp2}),
                std.fmt.comptimePrint("  add   x1, sp, #{d}", .{f.s_tmp}),
            },
            build_scalar_sqr8_ops("x0", "x1"),
            build_sub_combine16_ops(f.t_mid, f.s_tmp2, null, null),
            build_repack_ops(f.n_e0, f.w + 256, null),
            build_repack_ops(f.n_e1, f.w + 384, null),
            build_repack_ops(f.n_e2, f.s_tmp2, null),
            build_sub_combine16_ops(f.w + 256, f.s_tmp2, null, null),
            build_sub_combine32_ops(f.t_mid, null, null),
            &.{
                std.fmt.comptimePrint("  add   x0, sp, #{d}", .{f.s_hi0}),
                std.fmt.comptimePrint("  add   x1, sp, #{d}", .{f.q}),
                "  add   x2, x27, #64",
            },
            build_scalar_mul_hi9_ops("x0", "x1", "x2"),
            &.{
                std.fmt.comptimePrint("  add   x0, sp, #{d}", .{f.s_hi1}),
                std.fmt.comptimePrint("  add   x1, sp, #{d}", .{f.q + 64}),
                "  mov   x2, x27",
            },
            build_scalar_mul_hi9_ops("x0", "x1", "x2"),
            build_repack_ops(f.n_s0, f.r0, f.c_p),
            build_compute_c16_ops(f.w, f.q, f.s_hi0, f.s_hi1, f.c16),
            build_add8_accum_ops(
                f.w + 128,
                &.{ f.r0, f.s_hi0 + 8, f.s_hi1 + 8 },
                f.c16,
                null,
                f.k8,
                null,
            ),
            build_unpack8_ops(f.n_u0, "sp", f.w + 128),
        });
        const s2_neon = concat_arrays(&.{
            build_zs_mul18_pair_ops(f.n_s0, f.n_ub0, "x27", f.ctx_m2, f.n_ub1, "x27", f.ctx_m1),
            build_zs_mul18_pair_ops(f.n_s1, f.n_ub0, "x27", f.ctx_m3, f.n_ub1, "x27", f.ctx_m2),
            build_zs_mul18_ops(f.n_e0, f.n_ub1, "x27", f.ctx_m3),
        });
        return build_mont_sqr32_s1_asm() ++
            interleave_ops(s1b_scalar, s1b_neon, 5, 4) ++
            interleave_ops(s2_scalar, s2_neon, 7, 4);
    }

    fn build_mont_mul32_s1_asm() []const u8 {
        @setEvalBranchQuota(60_000_000);
        const f = MontFrame;
        const load_b = std.fmt.comptimePrint("  ldr   x25, [sp, #{d}]", .{f.save_b});
        const pre1 = concat_ops(concat_arrays(&.{
            build_unpack8_ops(f.n_u0, "x28", 128),
            &.{load_b},
            build_unpack8_ops(f.n_ub0, "x25", 128),
        }));
        const s1_scalar = concat_arrays(&.{
            build_unpack8_ops(f.n_u1, "x28", 192),
            &.{load_b},
            build_unpack8_ops(f.n_ub1, "x25", 192),
            build_abs_diff8_ops(f.s_tmp, "x28", 0, "x28", 64, f.sa_lo),
            &.{load_b},
            build_abs_diff8_ops(f.s_tmp_b, "x25", 0, "x25", 64, f.sb_lo),
            &.{
                "  mov   x0, sp",
                "  mov   x1, x28",
                std.fmt.comptimePrint("  ldr   x2, [sp, #{d}]", .{f.save_b}),
            },
            build_scalar_mul8_ops("x0", "x1", "x2"),
            &.{
                "  add   x0, sp, #128",
                "  add   x1, x28, #64",
                std.fmt.comptimePrint("  ldr   x2, [sp, #{d}]", .{f.save_b}),
                "  add   x2, x2, #64",
            },
            build_scalar_mul8_ops("x0", "x1", "x2"),
            &.{
                std.fmt.comptimePrint("  add   x0, sp, #{d}", .{f.s_tmp2}),
                std.fmt.comptimePrint("  add   x1, sp, #{d}", .{f.s_tmp}),
                std.fmt.comptimePrint("  add   x2, sp, #{d}", .{f.s_tmp_b}),
            },
            build_scalar_mul8_ops("x0", "x1", "x2"),
            build_sub_combine16_ops(f.w, f.s_tmp2, f.sa_lo, f.sb_lo),
            build_unpack8_ops(f.n_u0, "sp", f.w),
            build_unpack8_ops(f.n_u1, "sp", f.w + 64),
        });
        const s1_neon = concat_arrays(&.{
            build_zs_mul18_ops(f.n_e0, f.n_u0, "sp", f.n_ub0),
            build_zs_mul18_pair_ops(f.n_e1, f.n_u0, "sp", f.n_ub1, f.n_u1, "sp", f.n_ub0),
            build_zs_mul18_ops(f.n_e2, f.n_u1, "sp", f.n_ub1),
        });
        return pre1 ++ interleave_ops(s1_scalar, s1_neon, 5, 4);
    }

    fn build_mont_mul32_s1b_asm() []const u8 {
        @setEvalBranchQuota(60_000_000);
        const f = MontFrame;
        const load_b = std.fmt.comptimePrint("  ldr   x25, [sp, #{d}]", .{f.save_b});
        const s1b_scalar = concat_arrays(&.{
            build_abs_diff16_ops(f.d16_a, "x28", 0, "x28", 128, f.sa_32),
            &.{load_b},
            build_abs_diff16_ops(f.d16_b, "x25", 0, "x25", 128, f.sb_32),
            build_unpack8_ops(f.n_u2, "sp", f.d16_a),
            build_unpack8_ops(f.n_ub2, "sp", f.d16_b),
            build_unpack8_ops(f.n_ub0, "sp", f.d16_a + 64),
            build_unpack8_ops(f.n_ub1, "sp", f.d16_b + 64),
            build_repack_ops(f.n_e0, f.w + 256, null),
            build_repack_ops(f.n_e2, f.w + 384, null),
            build_repack_ops(f.n_e1, f.s_tmp2, f.c1),
            build_school16_combine_ops(f.w + 256, f.s_tmp2, f.c1),
        });
        const s1b_neon = concat_arrays(&.{
            build_zs_mul18_ops(f.n_s0, f.n_u0, "x27", f.ctx_mu0),
            build_zs_mul_low18_pair_ops(f.n_s2, f.n_u0, "x27", f.ctx_mu1, f.n_u1, "x27", f.ctx_mu0),
            build_zs_mul18_ops(f.n_s1, f.n_u2, "sp", f.n_ub2),
        });
        return interleave_ops(s1b_scalar, s1b_neon, 5, 4);
    }

    fn build_mont_mul32_asm() []const u8 {
        @setEvalBranchQuota(60_000_000);
        const f = MontFrame;
        const s2_scalar = concat_arrays(&.{
            build_repack_ops(f.n_s0, f.q, null),
            build_repack_low8_add_ops(f.n_s2, f.q + 64),
            build_unpack8_ops(f.n_u0, "sp", f.q),
            build_unpack8_ops(f.n_u1, "sp", f.q + 64),
            build_repack_ops(f.n_s1, f.t_mid, null),
            &.{
                std.fmt.comptimePrint("  add   x0, sp, #{d}", .{f.s_hi0}),
                std.fmt.comptimePrint("  add   x1, sp, #{d}", .{f.q}),
                "  add   x2, x27, #64",
            },
            build_scalar_mul_hi9_ops("x0", "x1", "x2"),
            &.{
                std.fmt.comptimePrint("  add   x0, sp, #{d}", .{f.s_hi1}),
                std.fmt.comptimePrint("  add   x1, sp, #{d}", .{f.q + 64}),
                "  mov   x2, x27",
            },
            build_scalar_mul_hi9_ops("x0", "x1", "x2"),
            &.{
                std.fmt.comptimePrint("  add   x0, sp, #{d}", .{f.t_mid + 128}),
                std.fmt.comptimePrint("  add   x1, sp, #{d}", .{f.d16_a + 64}),
                std.fmt.comptimePrint("  add   x2, sp, #{d}", .{f.d16_b + 64}),
            },
            build_scalar_mul8_ops("x0", "x1", "x2"),
            build_repack_ops(f.n_e1, f.s_tmp2, f.c1),
            build_school16_combine_ops(f.t_mid, f.s_tmp2, f.c1),
            build_sub_combine32_ops(f.t_mid, f.sa_32, f.sb_32),
            build_repack_ops(f.n_s0, f.r0, f.c_p),
            build_compute_c16_ops(f.w, f.q, f.s_hi0, f.s_hi1, f.c16),
            build_add8_accum_ops(
                f.w + 128,
                &.{ f.r0, f.s_hi0 + 8, f.s_hi1 + 8 },
                f.c16,
                null,
                f.k8,
                null,
            ),
            build_unpack8_ops(f.n_u0, "sp", f.w + 128),
        });
        const s2_neon = concat_arrays(&.{
            build_zs_mul18_pair_ops(f.n_e1, f.n_u2, "sp", f.n_ub1, f.n_ub0, "sp", f.n_ub2),
            build_zs_mul18_pair_ops(f.n_s0, f.n_u0, "x27", f.ctx_m2, f.n_u1, "x27", f.ctx_m1),
            build_zs_mul18_pair_ops(f.n_s1, f.n_u0, "x27", f.ctx_m3, f.n_u1, "x27", f.ctx_m2),
            build_zs_mul18_ops(f.n_e0, f.n_u1, "x27", f.ctx_m3),
        });
        return build_mont_mul32_s1_asm() ++
            build_mont_mul32_s1b_asm() ++
            interleave_ops(s2_scalar, s2_neon, 6, 5);
    }

    fn gen_mul_low8_rowj(a_reg: [8][]const u8, c_reg: [8][]const u8, comptime j: usize) []const u8 {
        const cnt = 8 - j;
        comptime var s: []const u8 = std.fmt.comptimePrint("  ldr   x20, [x2, #{d}]\n", .{j * 8});
        inline for (0..cnt) |i| {
            const tmp = if (i % 2 == 0) "x21" else "x22";
            const dst = c_reg[j + i];
            const op = if (cnt == 1)
                "  add   "
            else if (i == 0)
                "  adds  "
            else if (i + 1 < cnt)
                "  adcs  "
            else
                "  adc   ";
            s = s ++ "  mul   " ++ tmp ++ ", " ++ a_reg[i] ++ ", x20\n" ++
                op ++ dst ++ ", " ++ dst ++ ", " ++ tmp ++ "\n";
        }
        if (cnt > 1) {
            inline for (0..cnt - 1) |i| {
                const tmp = if (i % 2 == 0) "x21" else "x22";
                const dst = c_reg[j + i + 1];
                const op = if (cnt == 2)
                    "  add   "
                else if (i == 0)
                    "  adds  "
                else if (i + 2 < cnt)
                    "  adcs  "
                else
                    "  adc   ";
                s = s ++ "  umulh " ++ tmp ++ ", " ++ a_reg[i] ++ ", x20\n" ++
                    op ++ dst ++ ", " ++ dst ++ ", " ++ tmp ++ "\n";
            }
        }
        return s;
    }

    fn gen_mul_low8_body() []const u8 {
        @setEvalBranchQuota(200_000);
        const a_reg = [8][]const u8{ "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10" };
        const c_reg = [8][]const u8{ "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x19" };
        comptime var s: []const u8 =
            \\  stp x19, x20, [sp, #-32]!
            \\  stp x21, x22, [sp, #16]
            \\  ldp x3,  x4,  [x1]
            \\  ldp x5,  x6,  [x1, #16]
            \\  ldp x7,  x8,  [x1, #32]
            \\  ldp x9,  x10, [x1, #48]
            \\  ldr x20, [x2]
            \\  mul x11, x3, x20
            \\
        ;
        inline for (1..8) |i| {
            const tmp = if (i % 2 == 1) "x21" else "x22";
            const op = if (i == 1) "  adds  " else if (i < 7) "  adcs  " else "  adc   ";
            s = s ++ "  umulh " ++ c_reg[i] ++ ", " ++ a_reg[i - 1] ++ ", x20\n" ++
                "  mul   " ++ tmp ++ ", " ++ a_reg[i] ++ ", x20\n" ++
                op ++ c_reg[i] ++ ", " ++ c_reg[i] ++ ", " ++ tmp ++ "\n";
        }
        inline for (1..8) |j| s = s ++ gen_mul_low8_rowj(a_reg, c_reg, j);
        return s ++
            \\  stp x11, x12, [x0]
            \\  stp x13, x14, [x0, #16]
            \\  stp x15, x16, [x0, #32]
            \\  stp x17, x19, [x0, #48]
            \\  ldp x21, x22, [sp, #16]
            \\  ldp x19, x20, [sp], #32
            \\  ret
            \\
        ;
    }

    fn interleave_ops(
        comptime ops_a: []const []const u8,
        comptime ops_b: []const []const u8,
        comptime r_a: usize,
        comptime r_b: usize,
    ) []const u8 {
        @setEvalBranchQuota(15_000_000);
        comptime var total_len: usize = 0;
        for (ops_a) |op| total_len += op.len + 1;
        for (ops_b) |op| total_len += op.len + 1;
        comptime var buf: [total_len]u8 = undefined;
        comptime var pos: usize = 0;
        comptime var ia: usize = 0;
        comptime var ib: usize = 0;
        while (ia < ops_a.len or ib < ops_b.len) {
            comptime var ca: usize = 0;
            while (ca < r_a and ia < ops_a.len) : ({
                ca += 1;
                ia += 1;
            }) {
                @memcpy(buf[pos .. pos + ops_a[ia].len], ops_a[ia]);
                pos += ops_a[ia].len;
                buf[pos] = '\n';
                pos += 1;
            }
            comptime var cb: usize = 0;
            while (cb < r_b and ib < ops_b.len) : ({
                cb += 1;
                ib += 1;
            }) {
                @memcpy(buf[pos .. pos + ops_b[ib].len], ops_b[ib]);
                pos += ops_b[ib].len;
                buf[pos] = '\n';
                pos += 1;
            }
        }
        const final_buf = buf;
        return &final_buf;
    }

    fn concat_arrays(comptime arrs: []const []const []const u8) []const []const u8 {
        @setEvalBranchQuota(5_000_000);
        comptime var total: usize = 0;
        for (arrs) |a| total += a.len;
        comptime var out: [total][]const u8 = undefined;
        comptime var pos: usize = 0;
        for (arrs) |a| {
            for (a) |item| {
                out[pos] = item;
                pos += 1;
            }
        }
        const res = out;
        return &res;
    }

    fn concat_ops(comptime ops: []const []const u8) []const u8 {
        @setEvalBranchQuota(5_000_000);
        comptime var total_len: usize = 0;
        for (ops) |op| total_len += op.len + 1;
        comptime var buf: [total_len]u8 = undefined;
        comptime var pos: usize = 0;
        for (ops) |op| {
            @memcpy(buf[pos .. pos + op.len], op);
            pos += op.len;
            buf[pos] = '\n';
            pos += 1;
        }
        const final_buf = buf;
        return &final_buf;
    }

    const asm_source = blk: {
        @setEvalBranchQuota(150_000_000);
        const f = MontFrame;
        const leaf_prolog =
            \\  stp x19, x20, [sp, #-144]!
            \\  stp x21, x22, [sp, #16]
            \\  stp x23, x24, [sp, #32]
            \\  stp x25, x26, [sp, #48]
            \\  stp x27, x28, [sp, #64]
            \\  stp d8,  d9,  [sp, #80]
            \\  stp d10, d11, [sp, #96]
            \\  stp d12, d13, [sp, #112]
            \\  stp d14, d15, [sp, #128]
            \\
        ;
        const leaf_epilog = std.fmt.comptimePrint(
            "  add sp, sp, #{d}\n  add sp, sp, #{d}\n",
            .{ f.extra_size, f.size },
        ) ++
            \\  ldp d14, d15, [sp, #128]
            \\  ldp d12, d13, [sp, #112]
            \\  ldp d10, d11, [sp, #96]
            \\  ldp d8,  d9,  [sp, #80]
            \\  ldp x27, x28, [sp, #64]
            \\  ldp x25, x26, [sp, #48]
            \\  ldp x23, x24, [sp, #32]
            \\  ldp x21, x22, [sp, #16]
            \\  ldp x19, x20, [sp], #144
            \\  ret
            \\
        ;
        const copy_out_256 =
            \\  ldp x0, x1, [x19, #0]
            \\  ldp x2, x3, [x19, #16]
            \\  ldp x4, x5, [x19, #32]
            \\  ldp x6, x7, [x19, #48]
            \\  stp x0, x1, [x20, #0]
            \\  stp x2, x3, [x20, #16]
            \\  stp x4, x5, [x20, #32]
            \\  stp x6, x7, [x20, #48]
            \\  ldp x0, x1, [x19, #64]
            \\  ldp x2, x3, [x19, #80]
            \\  ldp x4, x5, [x19, #96]
            \\  ldp x6, x7, [x19, #112]
            \\  stp x0, x1, [x20, #64]
            \\  stp x2, x3, [x20, #80]
            \\  stp x4, x5, [x20, #96]
            \\  stp x6, x7, [x20, #112]
            \\  ldp x0, x1, [x19, #128]
            \\  ldp x2, x3, [x19, #144]
            \\  ldp x4, x5, [x19, #160]
            \\  ldp x6, x7, [x19, #176]
            \\  stp x0, x1, [x20, #128]
            \\  stp x2, x3, [x20, #144]
            \\  stp x4, x5, [x20, #160]
            \\  stp x6, x7, [x20, #176]
            \\  ldp x0, x1, [x19, #192]
            \\  ldp x2, x3, [x19, #208]
            \\  ldp x4, x5, [x19, #224]
            \\  ldp x6, x7, [x19, #240]
            \\  stp x0, x1, [x20, #192]
            \\  stp x2, x3, [x20, #208]
            \\  stp x4, x5, [x20, #224]
            \\  stp x6, x7, [x20, #240]
            \\
        ;

        break :blk text_section ++
            fn_hdr("nf_bigint_sqr_8", false) ++
            \\  stp x19, x20, [sp, #-64]!
            \\  stp x21, x22, [sp, #16]
            \\  stp x23, x24, [sp, #32]
            \\  stp x25, x26, [sp, #48]
            \\
        ++ concat_ops(build_scalar_sqr8_ops("x0", "x1")) ++
            \\  ldp x25, x26, [sp, #48]
            \\  ldp x23, x24, [sp, #32]
            \\  ldp x21, x22, [sp, #16]
            \\  ldp x19, x20, [sp], #64
            \\  ret
            \\
        ++ fn_hdr("nf_bigint_mul_8", false) ++
            \\  stp x19, x20, [sp, #-64]!
            \\  stp x21, x22, [sp, #16]
            \\  stp x23, x24, [sp, #32]
            \\  stp x25, x26, [sp, #48]
            \\
        ++ concat_ops(build_scalar_mul8_ops("x0", "x1", "x2")) ++
            \\  ldp x25, x26, [sp, #48]
            \\  ldp x23, x24, [sp, #32]
            \\  ldp x21, x22, [sp, #16]
            \\  ldp x19, x20, [sp], #64
            \\  ret
            \\
        ++ fn_hdr("nf_bigint_mul_low_8", false) ++
            gen_mul_low8_body() ++
            fn_hdr("nf_bigint_combine_16", false) ++
            \\  mov x3, x1
            \\  mov x4, x0
            \\  add x5, x0, #128
            \\  mov x6, #4
            \\  mov x16, #1
            \\  mov x17, #1
            \\L_nf_c16_sub:
            \\  ldp x8,  x9,  [x3]
            \\  ldp x10, x11, [x3, #16]
            \\  ldp x12, x13, [x4], #16
            \\  ldp x14, x15, [x4], #16
            \\  subs xzr, x16, #1
            \\  sbcs x8,  x8,  x12
            \\  sbcs x9,  x9,  x13
            \\  sbcs x10, x10, x14
            \\  sbcs x11, x11, x15
            \\  cset x16, hs
            \\  ldp x12, x13, [x5], #16
            \\  ldp x14, x15, [x5], #16
            \\  subs xzr, x17, #1
            \\  sbcs x8,  x8,  x12
            \\  sbcs x9,  x9,  x13
            \\  sbcs x10, x10, x14
            \\  sbcs x11, x11, x15
            \\  cset x17, hs
            \\  stp x8,  x9,  [x3], #16
            \\  stp x10, x11, [x3], #16
            \\  sub x6, x6, #1
            \\  cbnz x6, L_nf_c16_sub
            \\  add x2, x2, x16
            \\  add x2, x2, x17
            \\  sub x2, x2, #2
            \\  add x4, x0, #64
            \\  mov x3, x1
            \\  mov x6, #4
            \\  adds xzr, xzr, xzr
            \\L_nf_c16_add:
            \\  ldp x8,  x9,  [x4]
            \\  ldp x10, x11, [x4, #16]
            \\  ldp x12, x13, [x3], #16
            \\  ldp x14, x15, [x3], #16
            \\  adcs x8,  x8,  x12
            \\  adcs x9,  x9,  x13
            \\  adcs x10, x10, x14
            \\  adcs x11, x11, x15
            \\  stp x8,  x9,  [x4], #16
            \\  stp x10, x11, [x4], #16
            \\  sub x6, x6, #1
            \\  cbnz x6, L_nf_c16_add
            \\  adc x2, x2, xzr
            \\  ldp x8,  x9,  [x4]
            \\  ldp x10, x11, [x4, #16]
            \\  ldp x12, x13, [x4, #32]
            \\  ldp x14, x15, [x4, #48]
            \\  adds x8,  x8,  x2
            \\  adcs x9,  x9,  xzr
            \\  adcs x10, x10, xzr
            \\  adcs x11, x11, xzr
            \\  adcs x12, x12, xzr
            \\  adcs x13, x13, xzr
            \\  adcs x14, x14, xzr
            \\  adc  x15, x15, xzr
            \\  stp x8,  x9,  [x4]
            \\  stp x10, x11, [x4, #16]
            \\  stp x12, x13, [x4, #32]
            \\  stp x14, x15, [x4, #48]
            \\  ret
            \\
        ++ fn_hdr("nf_bigint_combine_32", false) ++
            \\  mov x3, x1
            \\  mov x4, x0
            \\  add x5, x0, #256
            \\  mov x6, #8
            \\  mov x16, #1
            \\  mov x17, #1
            \\L_nf_c32_sub:
            \\  ldp x8,  x9,  [x3]
            \\  ldp x10, x11, [x3, #16]
            \\  ldp x12, x13, [x4], #16
            \\  ldp x14, x15, [x4], #16
            \\  subs xzr, x16, #1
            \\  sbcs x8,  x8,  x12
            \\  sbcs x9,  x9,  x13
            \\  sbcs x10, x10, x14
            \\  sbcs x11, x11, x15
            \\  cset x16, hs
            \\  ldp x12, x13, [x5], #16
            \\  ldp x14, x15, [x5], #16
            \\  subs xzr, x17, #1
            \\  sbcs x8,  x8,  x12
            \\  sbcs x9,  x9,  x13
            \\  sbcs x10, x10, x14
            \\  sbcs x11, x11, x15
            \\  cset x17, hs
            \\  stp x8,  x9,  [x3], #16
            \\  stp x10, x11, [x3], #16
            \\  sub x6, x6, #1
            \\  cbnz x6, L_nf_c32_sub
            \\  add x2, x2, x16
            \\  add x2, x2, x17
            \\  sub x2, x2, #2
            \\  add x4, x0, #128
            \\  mov x3, x1
            \\  mov x6, #8
            \\  adds xzr, xzr, xzr
            \\L_nf_c32_add:
            \\  ldp x8,  x9,  [x4]
            \\  ldp x10, x11, [x4, #16]
            \\  ldp x12, x13, [x3], #16
            \\  ldp x14, x15, [x3], #16
            \\  adcs x8,  x8,  x12
            \\  adcs x9,  x9,  x13
            \\  adcs x10, x10, x14
            \\  adcs x11, x11, x15
            \\  stp x8,  x9,  [x4], #16
            \\  stp x10, x11, [x4], #16
            \\  sub x6, x6, #1
            \\  cbnz x6, L_nf_c32_add
            \\  adc x2, x2, xzr
            \\  ldp x8,  x9,  [x4]
            \\  ldp x10, x11, [x4, #16]
            \\  adds x8,  x8,  x2
            \\  adcs x9,  x9,  xzr
            \\  adcs x10, x10, xzr
            \\  adcs x11, x11, xzr
            \\  stp x8,  x9,  [x4], #16
            \\  stp x10, x11, [x4], #16
            \\  mov x6, #3
            \\L_nf_c32_prop:
            \\  ldp x8,  x9,  [x4]
            \\  ldp x10, x11, [x4, #16]
            \\  adcs x8,  x8,  xzr
            \\  adcs x9,  x9,  xzr
            \\  adcs x10, x10, xzr
            \\  adcs x11, x11, xzr
            \\  stp x8,  x9,  [x4], #16
            \\  stp x10, x11, [x4], #16
            \\  sub x6, x6, #1
            \\  cbnz x6, L_nf_c32_prop
            \\  ret
            \\
        ++ fn_hdr("nf_bigint_mul_low_16", true) ++
            \\  sub sp, sp, #176
            \\  stp x19, x20, [sp, #128]
            \\  stp x21, x22, [sp, #144]
            \\  stp x29, x30, [sp, #160]
            \\  mov x19, x0
            \\  mov x20, x1
            \\  mov x21, x2
            \\  bl  
        ++ sym("nf_bigint_mul_8") ++ "\n" ++
            \\  mov x0, sp
            \\  mov x1, x20
            \\  add x2, x21, #64
            \\  bl  
        ++ sym("nf_bigint_mul_low_8") ++ "\n" ++
            \\  add x0, sp, #64
            \\  add x1, x20, #64
            \\  mov x2, x21
            \\  bl  
        ++ sym("nf_bigint_mul_low_8") ++ "\n" ++
            \\  ldp x0, x1, [x19, #64]
            \\  ldp x2, x3, [x19, #80]
            \\  ldp x4, x5, [x19, #96]
            \\  ldp x6, x7, [x19, #112]
            \\  ldp x8,  x9,  [sp]
            \\  ldp x10, x11, [sp, #16]
            \\  ldp x12, x13, [sp, #32]
            \\  ldp x14, x15, [sp, #48]
            \\  adds x0, x0, x8
            \\  adcs x1, x1, x9
            \\  adcs x2, x2, x10
            \\  adcs x3, x3, x11
            \\  adcs x4, x4, x12
            \\  adcs x5, x5, x13
            \\  adcs x6, x6, x14
            \\  adc  x7, x7, x15
            \\  ldp x8,  x9,  [sp, #64]
            \\  ldp x10, x11, [sp, #80]
            \\  ldp x12, x13, [sp, #96]
            \\  ldp x14, x15, [sp, #112]
            \\  adds x0, x0, x8
            \\  adcs x1, x1, x9
            \\  adcs x2, x2, x10
            \\  adcs x3, x3, x11
            \\  adcs x4, x4, x12
            \\  adcs x5, x5, x13
            \\  adcs x6, x6, x14
            \\  adc  x7, x7, x15
            \\  stp x0, x1, [x19, #64]
            \\  stp x2, x3, [x19, #80]
            \\  stp x4, x5, [x19, #96]
            \\  stp x6, x7, [x19, #112]
            \\  ldp x29, x30, [sp, #160]
            \\  ldp x21, x22, [sp, #144]
            \\  ldp x19, x20, [sp, #128]
            \\  add sp, sp, #176
            \\  ret
            \\
        ++ fn_hdr("nf_bigint_sqr_16", true) ++
            \\  sub sp, sp, #240
            \\  stp x19, x20, [sp, #192]
            \\  stp x21, x22, [sp, #208]
            \\  stp x29, x30, [sp, #224]
            \\  mov x19, x0
            \\  mov x20, x1
            \\  bl  
        ++ sym("nf_bigint_sqr_8") ++ "\n" ++
            \\  add x0, x19, #128
            \\  add x1, x20, #64
            \\  bl  
        ++ sym("nf_bigint_sqr_8") ++ "\n" ++
            \\  ldp x0, x1, [x20]
            \\  ldp x2, x3, [x20, #16]
            \\  ldp x4, x5, [x20, #32]
            \\  ldp x6, x7, [x20, #48]
            \\  ldp x8,  x9,  [x20, #64]
            \\  ldp x10, x11, [x20, #80]
            \\  ldp x12, x13, [x20, #96]
            \\  ldp x14, x15, [x20, #112]
            \\  adds x0, x0, x8
            \\  adcs x1, x1, x9
            \\  adcs x2, x2, x10
            \\  adcs x3, x3, x11
            \\  adcs x4, x4, x12
            \\  adcs x5, x5, x13
            \\  adcs x6, x6, x14
            \\  adcs x7, x7, x15
            \\  csetm x21, hs
            \\  stp x0, x1, [sp, #128]
            \\  stp x2, x3, [sp, #144]
            \\  stp x4, x5, [sp, #160]
            \\  stp x6, x7, [sp, #176]
            \\  mov x0, sp
            \\  add x1, sp, #128
            \\  bl  
        ++ sym("nf_bigint_sqr_8") ++ "\n" ++
            \\  ldp x0, x1, [sp, #64]
            \\  ldp x2, x3, [sp, #80]
            \\  ldp x4, x5, [sp, #96]
            \\  ldp x6, x7, [sp, #112]
            \\  ldp x8,  x9,  [sp, #128]
            \\  ldp x10, x11, [sp, #144]
            \\  ldp x12, x13, [sp, #160]
            \\  ldp x14, x15, [sp, #176]
            \\  and x8,  x8,  x21
            \\  and x9,  x9,  x21
            \\  and x10, x10, x21
            \\  and x11, x11, x21
            \\  and x12, x12, x21
            \\  and x13, x13, x21
            \\  and x14, x14, x21
            \\  and x15, x15, x21
            \\  and x22, x21, #1
            \\  adds x0, x0, x8
            \\  adcs x1, x1, x9
            \\  adcs x2, x2, x10
            \\  adcs x3, x3, x11
            \\  adcs x4, x4, x12
            \\  adcs x5, x5, x13
            \\  adcs x6, x6, x14
            \\  adcs x7, x7, x15
            \\  adc  x22, x22, xzr
            \\  adds x0, x0, x8
            \\  adcs x1, x1, x9
            \\  adcs x2, x2, x10
            \\  adcs x3, x3, x11
            \\  adcs x4, x4, x12
            \\  adcs x5, x5, x13
            \\  adcs x6, x6, x14
            \\  adcs x7, x7, x15
            \\  adc  x16, x22, xzr
            \\  stp x0, x1, [sp, #64]
            \\  stp x2, x3, [sp, #80]
            \\  stp x4, x5, [sp, #96]
            \\  stp x6, x7, [sp, #112]
            \\  mov x0, x19
            \\  mov x1, sp
            \\  mov x2, x16
            \\  bl  
        ++ sym("nf_bigint_combine_16") ++ "\n" ++
            \\  ldp x29, x30, [sp, #224]
            \\  ldp x21, x22, [sp, #208]
            \\  ldp x19, x20, [sp, #192]
            \\  add sp, sp, #240
            \\  ret
            \\
        ++ fn_hdr("nf_bigint_mul_16", true) ++
            \\  sub sp, sp, #320
            \\  stp x19, x20, [sp, #256]
            \\  stp x21, x22, [sp, #272]
            \\  stp x23, x24, [sp, #288]
            \\  stp x29, x30, [sp, #304]
            \\  mov x19, x0
            \\  mov x20, x1
            \\  mov x21, x2
            \\  bl  
        ++ sym("nf_bigint_mul_8") ++ "\n" ++
            \\  add x0, x19, #128
            \\  add x1, x20, #64
            \\  add x2, x21, #64
            \\  bl  
        ++ sym("nf_bigint_mul_8") ++ "\n" ++
            \\  ldp x0, x1, [x20]
            \\  ldp x2, x3, [x20, #16]
            \\  ldp x4, x5, [x20, #32]
            \\  ldp x6, x7, [x20, #48]
            \\  ldp x8,  x9,  [x20, #64]
            \\  ldp x10, x11, [x20, #80]
            \\  ldp x12, x13, [x20, #96]
            \\  ldp x14, x15, [x20, #112]
            \\  adds x0, x0, x8
            \\  adcs x1, x1, x9
            \\  adcs x2, x2, x10
            \\  adcs x3, x3, x11
            \\  adcs x4, x4, x12
            \\  adcs x5, x5, x13
            \\  adcs x6, x6, x14
            \\  adcs x7, x7, x15
            \\  csetm x22, hs
            \\  stp x0, x1, [sp, #128]
            \\  stp x2, x3, [sp, #144]
            \\  stp x4, x5, [sp, #160]
            \\  stp x6, x7, [sp, #176]
            \\  ldp x0, x1, [x21]
            \\  ldp x2, x3, [x21, #16]
            \\  ldp x4, x5, [x21, #32]
            \\  ldp x6, x7, [x21, #48]
            \\  ldp x8,  x9,  [x21, #64]
            \\  ldp x10, x11, [x21, #80]
            \\  ldp x12, x13, [x21, #96]
            \\  ldp x14, x15, [x21, #112]
            \\  adds x0, x0, x8
            \\  adcs x1, x1, x9
            \\  adcs x2, x2, x10
            \\  adcs x3, x3, x11
            \\  adcs x4, x4, x12
            \\  adcs x5, x5, x13
            \\  adcs x6, x6, x14
            \\  adcs x7, x7, x15
            \\  csetm x23, hs
            \\  stp x0, x1, [sp, #192]
            \\  stp x2, x3, [sp, #208]
            \\  stp x4, x5, [sp, #224]
            \\  stp x6, x7, [sp, #240]
            \\  mov x0, sp
            \\  add x1, sp, #128
            \\  add x2, sp, #192
            \\  bl  
        ++ sym("nf_bigint_mul_8") ++ "\n" ++
            \\  and x24, x22, x23
            \\  and x24, x24, #1
            \\  ldp x0, x1, [sp, #64]
            \\  ldp x2, x3, [sp, #80]
            \\  ldp x4, x5, [sp, #96]
            \\  ldp x6, x7, [sp, #112]
            \\  ldp x8,  x9,  [sp, #192]
            \\  ldp x10, x11, [sp, #208]
            \\  ldp x12, x13, [sp, #224]
            \\  ldp x14, x15, [sp, #240]
            \\  and x8,  x8,  x22
            \\  and x9,  x9,  x22
            \\  and x10, x10, x22
            \\  and x11, x11, x22
            \\  and x12, x12, x22
            \\  and x13, x13, x22
            \\  and x14, x14, x22
            \\  and x15, x15, x22
            \\  adds x0, x0, x8
            \\  adcs x1, x1, x9
            \\  adcs x2, x2, x10
            \\  adcs x3, x3, x11
            \\  adcs x4, x4, x12
            \\  adcs x5, x5, x13
            \\  adcs x6, x6, x14
            \\  adcs x7, x7, x15
            \\  adc  x24, x24, xzr
            \\  ldp x8,  x9,  [sp, #128]
            \\  ldp x10, x11, [sp, #144]
            \\  ldp x12, x13, [sp, #160]
            \\  ldp x14, x15, [sp, #176]
            \\  and x8,  x8,  x23
            \\  and x9,  x9,  x23
            \\  and x10, x10, x23
            \\  and x11, x11, x23
            \\  and x12, x12, x23
            \\  and x13, x13, x23
            \\  and x14, x14, x23
            \\  and x15, x15, x23
            \\  adds x0, x0, x8
            \\  adcs x1, x1, x9
            \\  adcs x2, x2, x10
            \\  adcs x3, x3, x11
            \\  adcs x4, x4, x12
            \\  adcs x5, x5, x13
            \\  adcs x6, x6, x14
            \\  adcs x7, x7, x15
            \\  adc  x16, x24, xzr
            \\  stp x0, x1, [sp, #64]
            \\  stp x2, x3, [sp, #80]
            \\  stp x4, x5, [sp, #96]
            \\  stp x6, x7, [sp, #112]
            \\  mov x0, x19
            \\  mov x1, sp
            \\  mov x2, x16
            \\  bl  
        ++ sym("nf_bigint_combine_16") ++ "\n" ++
            \\  ldp x29, x30, [sp, #304]
            \\  ldp x23, x24, [sp, #288]
            \\  ldp x21, x22, [sp, #272]
            \\  ldp x19, x20, [sp, #256]
            \\  add sp, sp, #320
            \\  ret
            \\
        ++ fn_hdr("nf_bigint_sqr_32", true) ++
            \\  stp x19, x20, [sp, #-48]!
            \\  stp x21, x22, [sp, #16]
            \\  stp x29, x30, [sp, #32]
            \\  sub sp, sp, #384
            \\  mov x19, x0
            \\  mov x20, x1
            \\  bl  
        ++ sym("nf_bigint_sqr_16") ++ "\n" ++
            \\  add x0, x19, #256
            \\  add x1, x20, #128
            \\  bl  
        ++ sym("nf_bigint_sqr_16") ++ "\n" ++
            \\  mov x3, x20
            \\  add x4, x20, #128
            \\  add x5, sp, #256
            \\  mov x6, #4
            \\  adds xzr, xzr, xzr
            \\L_nf_s32_add:
            \\  ldp x8,  x9,  [x3], #16
            \\  ldp x10, x11, [x3], #16
            \\  ldp x12, x13, [x4], #16
            \\  ldp x14, x15, [x4], #16
            \\  adcs x8,  x8,  x12
            \\  adcs x9,  x9,  x13
            \\  adcs x10, x10, x14
            \\  adcs x11, x11, x15
            \\  stp x8,  x9,  [x5], #16
            \\  stp x10, x11, [x5], #16
            \\  sub x6, x6, #1
            \\  cbnz x6, L_nf_s32_add
            \\  csetm x21, hs
            \\  mov x0, sp
            \\  add x1, sp, #256
            \\  bl  
        ++ sym("nf_bigint_sqr_16") ++ "\n" ++
            \\  and x22, x21, #1
            \\  add x3, sp, #128
            \\  add x4, sp, #256
            \\  mov x6, #4
            \\  adds xzr, xzr, xzr
            \\L_nf_s32_c1:
            \\  ldp x8,  x9,  [x3]
            \\  ldp x10, x11, [x3, #16]
            \\  ldp x12, x13, [x4], #16
            \\  ldp x14, x15, [x4], #16
            \\  and x12, x12, x21
            \\  and x13, x13, x21
            \\  and x14, x14, x21
            \\  and x15, x15, x21
            \\  adcs x8,  x8,  x12
            \\  adcs x9,  x9,  x13
            \\  adcs x10, x10, x14
            \\  adcs x11, x11, x15
            \\  stp x8,  x9,  [x3], #16
            \\  stp x10, x11, [x3], #16
            \\  sub x6, x6, #1
            \\  cbnz x6, L_nf_s32_c1
            \\  adc x22, x22, xzr
            \\  add x3, sp, #128
            \\  add x4, sp, #256
            \\  mov x6, #4
            \\  adds xzr, xzr, xzr
            \\L_nf_s32_c2:
            \\  ldp x8,  x9,  [x3]
            \\  ldp x10, x11, [x3, #16]
            \\  ldp x12, x13, [x4], #16
            \\  ldp x14, x15, [x4], #16
            \\  and x12, x12, x21
            \\  and x13, x13, x21
            \\  and x14, x14, x21
            \\  and x15, x15, x21
            \\  adcs x8,  x8,  x12
            \\  adcs x9,  x9,  x13
            \\  adcs x10, x10, x14
            \\  adcs x11, x11, x15
            \\  stp x8,  x9,  [x3], #16
            \\  stp x10, x11, [x3], #16
            \\  sub x6, x6, #1
            \\  cbnz x6, L_nf_s32_c2
            \\  adc x2, x22, xzr
            \\  mov x0, x19
            \\  mov x1, sp
            \\  bl  
        ++ sym("nf_bigint_combine_32") ++ "\n" ++
            \\  add sp, sp, #384
            \\  ldp x29, x30, [sp, #32]
            \\  ldp x21, x22, [sp, #16]
            \\  ldp x19, x20, [sp], #48
            \\  ret
            \\
        ++ fn_hdr("nf_bigint_mul_32", true) ++
            \\  stp x19, x20, [sp, #-64]!
            \\  stp x21, x22, [sp, #16]
            \\  stp x23, x24, [sp, #32]
            \\  stp x29, x30, [sp, #48]
            \\  sub sp, sp, #512
            \\  mov x19, x0
            \\  mov x20, x1
            \\  mov x21, x2
            \\  bl  
        ++ sym("nf_bigint_mul_16") ++ "\n" ++
            \\  add x0, x19, #256
            \\  add x1, x20, #128
            \\  add x2, x21, #128
            \\  bl  
        ++ sym("nf_bigint_mul_16") ++ "\n" ++
            \\  mov x3, x20
            \\  add x4, x20, #128
            \\  add x5, sp, #256
            \\  mov x6, #4
            \\  adds xzr, xzr, xzr
            \\L_nf_m32_sa:
            \\  ldp x8,  x9,  [x3], #16
            \\  ldp x10, x11, [x3], #16
            \\  ldp x12, x13, [x4], #16
            \\  ldp x14, x15, [x4], #16
            \\  adcs x8,  x8,  x12
            \\  adcs x9,  x9,  x13
            \\  adcs x10, x10, x14
            \\  adcs x11, x11, x15
            \\  stp x8,  x9,  [x5], #16
            \\  stp x10, x11, [x5], #16
            \\  sub x6, x6, #1
            \\  cbnz x6, L_nf_m32_sa
            \\  csetm x22, hs
            \\  mov x3, x21
            \\  add x4, x21, #128
            \\  add x5, sp, #384
            \\  mov x6, #4
            \\  adds xzr, xzr, xzr
            \\L_nf_m32_sb:
            \\  ldp x8,  x9,  [x3], #16
            \\  ldp x10, x11, [x3], #16
            \\  ldp x12, x13, [x4], #16
            \\  ldp x14, x15, [x4], #16
            \\  adcs x8,  x8,  x12
            \\  adcs x9,  x9,  x13
            \\  adcs x10, x10, x14
            \\  adcs x11, x11, x15
            \\  stp x8,  x9,  [x5], #16
            \\  stp x10, x11, [x5], #16
            \\  sub x6, x6, #1
            \\  cbnz x6, L_nf_m32_sb
            \\  csetm x23, hs
            \\  mov x0, sp
            \\  add x1, sp, #256
            \\  add x2, sp, #384
            \\  bl  
        ++ sym("nf_bigint_mul_16") ++ "\n" ++
            \\  and x24, x22, x23
            \\  and x24, x24, #1
            \\  add x3, sp, #128
            \\  add x4, sp, #384
            \\  mov x6, #4
            \\  adds xzr, xzr, xzr
            \\L_nf_m32_c1:
            \\  ldp x8,  x9,  [x3]
            \\  ldp x10, x11, [x3, #16]
            \\  ldp x12, x13, [x4], #16
            \\  ldp x14, x15, [x4], #16
            \\  and x12, x12, x22
            \\  and x13, x13, x22
            \\  and x14, x14, x22
            \\  and x15, x15, x22
            \\  adcs x8,  x8,  x12
            \\  adcs x9,  x9,  x13
            \\  adcs x10, x10, x14
            \\  adcs x11, x11, x15
            \\  stp x8,  x9,  [x3], #16
            \\  stp x10, x11, [x3], #16
            \\  sub x6, x6, #1
            \\  cbnz x6, L_nf_m32_c1
            \\  adc x24, x24, xzr
            \\  add x3, sp, #128
            \\  add x4, sp, #256
            \\  mov x6, #4
            \\  adds xzr, xzr, xzr
            \\L_nf_m32_c2:
            \\  ldp x8,  x9,  [x3]
            \\  ldp x10, x11, [x3, #16]
            \\  ldp x12, x13, [x4], #16
            \\  ldp x14, x15, [x4], #16
            \\  and x12, x12, x23
            \\  and x13, x13, x23
            \\  and x14, x14, x23
            \\  and x15, x15, x23
            \\  adcs x8,  x8,  x12
            \\  adcs x9,  x9,  x13
            \\  adcs x10, x10, x14
            \\  adcs x11, x11, x15
            \\  stp x8,  x9,  [x3], #16
            \\  stp x10, x11, [x3], #16
            \\  sub x6, x6, #1
            \\  cbnz x6, L_nf_m32_c2
            \\  adc x2, x24, xzr
            \\  mov x0, x19
            \\  mov x1, sp
            \\  bl  
        ++ sym("nf_bigint_combine_32") ++ "\n" ++
            \\  add sp, sp, #512
            \\  ldp x29, x30, [sp, #48]
            \\  ldp x23, x24, [sp, #32]
            \\  ldp x21, x22, [sp, #16]
            \\  ldp x19, x20, [sp], #64
            \\  ret
            \\
        ++ fn_hdr("nf_bigint_mont_redc_tail", false) ++
            build_redc_tail_asm() ++
            std.fmt.comptimePrint(
                "  ldr x0, [sp, #{d}]\n  subs x0, x0, #1\n  b.eq 1f\n  str x0, [sp, #{d}]\n" ++
                    "  mov x28, x19\n  b {s}\n1:\n  ldr x20, [sp, #{d}]\n",
                .{ f.save_cnt, f.save_cnt, sym("nf_bigint_mont_sqr_loop"), f.save_out },
            ) ++ copy_out_256 ++ leaf_epilog ++
            fn_hdr("nf_bigint_mont_sqr_n_32", true) ++
            leaf_prolog ++
            std.fmt.comptimePrint(
                "  sub sp, sp, #{d}\n  sub sp, sp, #{d}\n  str x0, [sp, #{d}]\n" ++
                    "  str x1, [sp, #{d}]\n  str x3, [sp, #{d}]\n",
                .{ f.size, f.extra_size, f.save_out, f.save_a, f.save_cnt },
            ) ++
            "  mov x28, x1\n  mov x27, x2\n  b " ++ sym("nf_bigint_mont_sqr_loop") ++ "\n" ++
            fn_hdr("nf_bigint_mont_sqr_loop", false) ++
            build_mont_sqr32_asm() ++
            "  b " ++ sym("nf_bigint_mont_redc_tail") ++ "\n" ++
            fn_hdr("nf_bigint_mont_mul_32", true) ++
            leaf_prolog ++
            std.fmt.comptimePrint(
                "  sub sp, sp, #{d}\n  sub sp, sp, #{d}\n  mov x4, #1\n" ++
                    "  str x0, [sp, #{d}]\n  str x1, [sp, #{d}]\n" ++
                    "  str x2, [sp, #{d}]\n  str x4, [sp, #{d}]\n",
                .{ f.size, f.extra_size, f.save_out, f.save_a, f.save_b, f.save_cnt },
            ) ++
            \\  mov x28, x1
            \\  mov x27, x3
            \\
        ++ build_mont_mul32_asm() ++
            "  b " ++ sym("nf_bigint_mont_redc_tail") ++ "\n";
    };
};

comptime {
    if (has_arm64_mont32) {
        asm (arm64_mont32.asm_source);
    }
}

/// One Knuth-D step: rem = (rem * 2^64 + w) mod dn, for dn normalized (top bit set),
/// rem < dn, n = dn.len >= 1. `u` is scratch of n + 1 limbs.
fn reduce_step(rem: []Limb, dn: []const Limb, w: Limb, u: []Limb) void {
    const n = dn.len;
    assert(n > 0 and rem.len == n and u.len >= n + 1);
    assert(dn[n - 1] >> 63 == 1);
    if (n == 1) {
        const numerator = (@as(u128, rem[0]) << 64) | w;
        rem[0] = @intCast(numerator % dn[0]);
        return;
    }
    u[0] = w;
    @memcpy(u[1 .. n + 1], rem);
    const d1: u128 = dn[n - 1];
    const d0: u128 = dn[n - 2];
    const numerator = (@as(u128, u[n]) << 64) | u[n - 1];
    var qhat: u128 = numerator / d1;
    var rhat: u128 = numerator % d1;
    for (0..2) |_| {
        const too_big = qhat > std.math.maxInt(Limb) or qhat * d0 > ((rhat << 64) | u[n - 2]);
        if (!too_big) break;
        qhat -= 1;
        rhat += d1;
        if (rhat > std.math.maxInt(Limb)) break;
    }
    assert(qhat <= std.math.maxInt(Limb));
    if (multiply_subtract(u[0 .. n + 1], dn, @intCast(qhat))) {
        _ = add(u[0..n], u[0..n], dn);
    }
    @memcpy(rem, u[0..n]);
}

/// u -= q * dn (u has dn.len + 1 limbs); returns true when the result went negative.
fn multiply_subtract(u: []Limb, dn: []const Limb, q: Limb) bool {
    const n = dn.len;
    assert(u.len == n + 1);
    var borrow: u64 = 0;
    var carry: Limb = 0;
    for (0..n) |j| {
        const product = @as(u128, q) * dn[j] + carry;
        carry = @intCast(product >> 64);
        const first = @subWithOverflow(u[j], @as(Limb, @truncate(product)));
        const second = @subWithOverflow(first[0], borrow);
        u[j] = second[0];
        borrow = @as(u64, first[1]) + second[1];
    }
    const first = @subWithOverflow(u[n], carry);
    const second = @subWithOverflow(first[0], borrow);
    u[n] = second[0];
    return (@as(u64, first[1]) + second[1]) != 0;
}

/// The i-th limb of (value << shift), counted from the least significant end.
fn shifted_limb(value: Padded, index: u64, shift: u6) Limb {
    const high = value.limb_at(index) << shift;
    if (shift == 0 or index == 0) return high;
    const back: u6 = @intCast(limb_bits - @as(u7, shift));
    return high | (value.limb_at(index - 1) >> back);
}

/// out = (value * 2^(64 * zero_limbs)) mod m for m with n = m.len limbs (top limb non-zero),
/// streaming the value one limb at a time so `value` may be arbitrarily long.
/// `scratch` holds 2 * n + 1 limbs. Zero limbs convert into Montgomery form without R^2.
pub fn reduce_shifted(
    out: []Limb,
    m: []const Limb,
    value: Padded,
    zero_limbs: u32,
    scratch: []Limb,
) void {
    const n = m.len;
    assert(n > 0 and m[n - 1] != 0 and out.len == n and scratch.len >= 2 * n + 1);
    const shift: u6 = @intCast(@clz(m[n - 1]));
    const dn = scratch[0..n];
    assert(shift_left_bits(dn, m, shift) == 0);
    const u = scratch[n .. 2 * n + 1];
    @memset(out, 0);
    // The shifted stream has one more limb than the value: index count..0.
    var index = value.significant_limbs() + 1;
    while (index > 0) {
        index -= 1;
        reduce_step(out, dn, shifted_limb(value, index, shift), u);
    }
    for (0..zero_limbs) |_| reduce_step(out, dn, 0, u);
    shift_right_bits(out, out, shift);
    assert(compare(out, m) == .lt);
}

/// Writes the value right-aligned into `out`, zero filling; the value must fit.
pub fn to_be_bytes(out: []u8, limbs: []const Limb) void {
    @memset(out, 0);
    for (limbs, 0..) |limb, index| {
        for (0..limb_bytes) |byte_index| {
            const byte: u8 = @truncate(limb >> @as(u6, @intCast(byte_index * 8)));
            const distance = index * limb_bytes + byte_index;
            if (distance < out.len) {
                out[out.len - 1 - distance] = byte;
            } else {
                assert(byte == 0);
            }
        }
    }
}

/// A big integer with a compile-time capacity; `len` counts limbs in use (trimmed).
pub fn Fixed(comptime limbs_max: u32) type {
    return struct {
        const Self = @This();
        limbs: [limbs_max]Limb = @splat(0),
        len: u32 = 0,

        pub fn from_u64(value: u64) Self {
            var result: Self = .{};
            result.limbs[0] = value;
            result.len = trimmed_len(result.limbs[0..1]);
            return result;
        }

        pub fn from_be_bytes(bytes: []const u8) Self {
            const padded = Padded.from_slice(bytes);
            assert(padded.significant_limbs() <= limbs_max);
            var result: Self = .{};
            padded.load_limbs(&result.limbs);
            result.len = trimmed_len(&result.limbs);
            return result;
        }

        pub fn to_be_bytes(self: *const Self, out: []u8) void {
            to_be_bytes_free(out, self.limbs[0..self.len]);
        }

        pub fn bit_length(self: *const Self) u32 {
            return bit_length_limbs(self.limbs[0..self.len]);
        }

        pub fn order(self: *const Self, other: *const Self) std.math.Order {
            return compare(&self.limbs, &other.limbs);
        }

        pub fn plus(self: *const Self, other: *const Self) Self {
            var result: Self = .{};
            const carry = add(&result.limbs, &self.limbs, &other.limbs);
            assert(carry == 0);
            result.len = trimmed_len(&result.limbs);
            return result;
        }

        pub fn minus(self: *const Self, other: *const Self) Self {
            assert(self.order(other) != .lt);
            var result: Self = .{};
            const borrow = sub(&result.limbs, &self.limbs, &other.limbs);
            assert(borrow == 0);
            result.len = trimmed_len(&result.limbs);
            return result;
        }

        /// The product must fit the capacity.
        pub fn times(self: *const Self, other: *const Self) Self {
            assert(self.bit_length() + other.bit_length() <= limbs_max * limb_bits + 1);
            var result: Self = .{};
            mul_low(&result.limbs, self.limbs[0..self.len], other.limbs[0..other.len]);
            result.len = trimmed_len(&result.limbs);
            return result;
        }
    };
}

const to_be_bytes_free = to_be_bytes;

// ---------------------------------------------------------------- tests

const testing = std.testing;
const big = std.math.big.int;

fn managed_from_bytes(allocator: std.mem.Allocator, bytes: []const u8) !big.Managed {
    var value = try big.Managed.init(allocator);
    errdefer value.deinit();
    var hex = try allocator.alloc(u8, bytes.len * 2 + 1);
    defer allocator.free(hex);
    hex[0] = '0';
    for (bytes, 0..) |byte, index| {
        hex[1 + index * 2] = "0123456789abcdef"[byte >> 4];
        hex[2 + index * 2] = "0123456789abcdef"[byte & 15];
    }
    try value.setString(16, hex);
    return value;
}

fn managed_to_bytes(value: *const big.Managed, out: []u8) void {
    @memset(out, 0);
    const bits = value.bitCountAbs();
    assert((bits + 7) / 8 <= out.len);
    value.toConst().writeTwosComplement(out, .big);
}

test "bigint: padded view implements right padding and leading zeros" {
    const padded = Padded{ .data = &.{ 0x01, 0x02 }, .len = 4 };
    try testing.expectEqual(@as(u64, 0x0102_0000), padded.limb_at(0));
    try testing.expectEqual(@as(u64, 0), padded.limb_at(1));
    try testing.expectEqual(@as(u64, 25), padded.bit_length());
    try testing.expect(padded.bit(24));
    try testing.expect(!padded.bit(23));
    const zero = Padded{ .data = &.{ 0, 0 }, .len = 9 };
    try testing.expectEqual(@as(u64, 0), zero.bit_length());
    try testing.expectEqual(@as(u64, 0), Padded.from_slice(&.{}).bit_length());
    const wide = Padded.from_slice(&[_]u8{ 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5 });
    try testing.expectEqual(@as(u64, 73), wide.bit_length());
    try testing.expectEqual(@as(u64, 5), wide.limb_at(0));
    try testing.expectEqual(@as(u64, 0x100), wide.limb_at(1));
}

test "bigint: fixed add, sub, mul, shifts against std big ints" {
    var prng = Prng.init(0xb161);
    const F = Fixed(8);
    for (0..200) |_| {
        var a_bytes: [40]u8 = undefined;
        var b_bytes: [40]u8 = undefined;
        prng.fill(&a_bytes);
        prng.fill(&b_bytes);
        const a_len: usize = @intCast(prng.below(41));
        const b_len: usize = @intCast(prng.below(41));
        const a = F.from_be_bytes(a_bytes[0..a_len]);
        const b = F.from_be_bytes(b_bytes[0..b_len]);

        var ma = try managed_from_bytes(testing.allocator, a_bytes[0..a_len]);
        defer ma.deinit();
        var mb = try managed_from_bytes(testing.allocator, b_bytes[0..b_len]);
        defer mb.deinit();
        var expected = try big.Managed.init(testing.allocator);
        defer expected.deinit();
        var out: [64]u8 = undefined;
        var want: [64]u8 = undefined;

        try expected.mul(&ma, &mb);
        if (a.bit_length() + b.bit_length() <= 512) {
            a.times(&b).to_be_bytes(&out);
            managed_to_bytes(&expected, &want);
            try testing.expectEqualSlices(u8, &want, &out);
        }
        if (a.order(&b) != .lt) {
            try expected.sub(&ma, &mb);
            a.minus(&b).to_be_bytes(&out);
            managed_to_bytes(&expected, &want);
            try testing.expectEqualSlices(u8, &want, &out);
        }
        if (a.bit_length() < 511 and b.bit_length() < 511) {
            try expected.add(&ma, &mb);
            a.plus(&b).to_be_bytes(&out);
            managed_to_bytes(&expected, &want);
            try testing.expectEqualSlices(u8, &want, &out);
        }
    }
}

test "bigint: shifts, inverse, trailing zeros" {
    var limbs = [_]Limb{ 0x8000_0000_0000_0001, 0x1, 0 };
    var shifted: [3]Limb = undefined;
    try testing.expectEqual(@as(Limb, 0), shift_left_bits(&shifted, &limbs, 4));
    try testing.expectEqual(@as(Limb, 0x10), shifted[0]);
    try testing.expectEqual(@as(Limb, 0x18), shifted[1]);
    shift_right_bits(&shifted, &limbs, 65);
    try testing.expectEqual(@as(Limb, 0), shifted[0]);
    shift_right_bits(&shifted, &limbs, 1);
    try testing.expectEqual(@as(Limb, 0xc000_0000_0000_0000), shifted[0]);
    try testing.expectEqual(@as(u32, 0), trailing_zero_bits(&limbs));
    try testing.expectEqual(@as(u32, 128), trailing_zero_bits(&[_]Limb{ 0, 0, 4 }) - 2);

    var prng = Prng.init(77);
    for (0..100) |_| {
        var odd: [5]Limb = undefined;
        for (&odd) |*limb| limb.* = prng.int(u64);
        odd[0] |= 1;
        var inverse: [5]Limb = undefined;
        var scratch: [10]Limb = undefined;
        inverse_mod_pow2(&inverse, &odd, &scratch);
        var product: [5]Limb = undefined;
        mul_low(&product, &odd, &inverse);
        try testing.expectEqual(@as(Limb, 1), product[0]);
        try testing.expect(is_zero(product[1..]));
    }
}

test "bigint: reduce_shifted and montgomery_mul match std big ints" {
    var prng = Prng.init(0x4d6f6e74);
    for (0..300) |_| {
        const n: usize = @intCast(prng.range(1, 6));
        var m: [6]Limb = @splat(0);
        for (m[0..n]) |*limb| limb.* = prng.int(u64);
        if (prng.chance(1, 4)) m[n - 1] >>= @intCast(prng.below(64));
        if (m[n - 1] == 0) m[n - 1] = 1;
        var value_bytes: [64]u8 = undefined;
        prng.fill(&value_bytes);
        const value_len: usize = @intCast(prng.below(65));
        const zero_limbs: u32 = @intCast(prng.below(4));
        var out: [6]Limb = undefined;
        var scratch: [13]Limb = undefined;
        const value = Padded.from_slice(value_bytes[0..value_len]);
        reduce_shifted(out[0..n], m[0..n], value, zero_limbs, &scratch);

        var m_bytes: [48]u8 = undefined;
        to_be_bytes(&m_bytes, m[0..n]);
        var mm = try managed_from_bytes(testing.allocator, &m_bytes);
        defer mm.deinit();
        var v = try managed_from_bytes(testing.allocator, value_bytes[0..value_len]);
        defer v.deinit();
        var shifted = try big.Managed.init(testing.allocator);
        defer shifted.deinit();
        try shifted.shiftLeft(&v, zero_limbs * 64);
        var q = try big.Managed.init(testing.allocator);
        defer q.deinit();
        var r = try big.Managed.init(testing.allocator);
        defer r.deinit();
        try q.divFloor(&r, &shifted, &mm);
        var got: [48]u8 = undefined;
        var want: [48]u8 = undefined;
        to_be_bytes(&got, out[0..n]);
        managed_to_bytes(&r, &want);
        try testing.expectEqualSlices(u8, &want, &got);
    }
}

test "bigint: montgomery_sqr equals montgomery_mul(a, a)" {
    var prng = Prng.init(0x73717572);
    for (0..500) |_| {
        const n: usize = @intCast(prng.range(1, 9));
        var m: [9]Limb = undefined;
        for (m[0..n]) |*limb| limb.* = prng.int(u64);
        m[0] |= 1;
        if (prng.chance(1, 4)) m[n - 1] = std.math.maxInt(Limb);
        if (m[n - 1] == 0) m[n - 1] = 1;
        if (n == 1 and m[0] == 1) continue;
        var a: [9]Limb = undefined;
        for (a[0..n]) |*limb| limb.* = prng.int(u64);
        if (prng.chance(1, 4)) @memset(a[0..n], std.math.maxInt(Limb));
        // Reduce a below m by clearing the top limb until smaller.
        while (compare(a[0..n], m[0..n]) != .lt) a[n - 1] >>= 1;
        const constant = montgomery_constant(m[0]);
        var scratch: [20]Limb = undefined;
        var by_mul: [9]Limb = undefined;
        var by_sqr: [9]Limb = undefined;
        montgomery_mul(by_mul[0..n], a[0..n], a[0..n], m[0..n], constant, &scratch);
        montgomery_sqr(by_sqr[0..n], a[0..n], m[0..n], constant, &scratch);
        try testing.expectEqualSlices(Limb, by_mul[0..n], by_sqr[0..n]);
    }
}

test "bigint: arm64 32-limb Montgomery context matches reference" {
    if (comptime !has_arm64_mont32) return;
    var prng = Prng.init(0x6d6f6e74_3332);
    var scratch: [66]Limb = undefined;
    for (0..200) |trial| {
        var m: [32]Limb = undefined;
        var a: [32]Limb = undefined;
        var b: [32]Limb = undefined;
        for (0..32) |i| {
            m[i] = prng.int(u64);
            a[i] = prng.int(u64);
            b[i] = prng.int(u64);
        }
        m[0] |= 1;
        if (trial == 0) {
            @memset(&m, std.math.maxInt(Limb));
            @memset(&a, std.math.maxInt(Limb));
            a[0] -= 1;
            @memset(&b, std.math.maxInt(Limb));
            b[0] -= 1;
        } else if (trial == 1) {
            @memset(&m, 0);
            m[0] = 1;
            m[31] = 1;
            @memset(&a, 0);
            @memset(&b, 0);
        } else if (trial % 4 == 0) {
            m[31] = std.math.maxInt(Limb);
        } else if (m[31] == 0) {
            m[31] = 1;
        }
        while (compare(&a, &m) != .lt) a[31] >>= 1;
        while (compare(&b, &m) != .lt) b[31] >>= 1;

        const constant = montgomery_constant(m[0]);
        const ctx = MontgomeryCtx32.init(&m);
        var got_sqr: [32]Limb = a;
        var want_sqr: [32]Limb = undefined;
        ctx.mont_sqr(&got_sqr, &got_sqr);
        montgomery_sqr(&want_sqr, &a, &m, constant, &scratch);
        try testing.expectEqualSlices(Limb, &want_sqr, &got_sqr);

        var got_mul: [32]Limb = a;
        var want_mul: [32]Limb = undefined;
        ctx.mont_mul(&got_mul, &got_mul, &b);
        montgomery_mul(&want_mul, &a, &b, &m, constant, &scratch);
        try testing.expectEqualSlices(Limb, &want_mul, &got_mul);

        var got_mul_b: [32]Limb = b;
        ctx.mont_mul(&got_mul_b, &a, &got_mul_b);
        try testing.expectEqualSlices(Limb, &want_mul, &got_mul_b);

        var got_mul_self: [32]Limb = undefined;
        ctx.mont_mul(&got_mul_self, &a, &a);
        try testing.expectEqualSlices(Limb, &want_sqr, &got_mul_self);

        var one: [32]Limb = @splat(0);
        one[0] = 1;
        var got_from: [32]Limb = a;
        var want_from: [32]Limb = undefined;
        ctx.from_mont(&got_from, &got_from);
        montgomery_mul(&want_from, &a, &one, &m, constant, &scratch);
        try testing.expectEqualSlices(Limb, &want_from, &got_from);

        const sqr_counts = [_]usize{ 2, 6, 13 };
        for (sqr_counts) |cnt| {
            var got_n: [32]Limb = a;
            var want_n: [32]Limb = a;
            ctx.mont_sqr_n(&got_n, &got_n, cnt);
            for (0..cnt) |_| montgomery_sqr(&want_n, &want_n, &m, constant, &scratch);
            try testing.expectEqualSlices(Limb, &want_n, &got_n);
        }
    }
}
