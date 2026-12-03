//! AArch64 lowering of 256-bit and narrow 64-bit arithmetic, bitwise, shift,
//! comparison, and constant-folding operations over `VStack` register limbs.

const std = @import("std");
const a64 = @import("arm64_emit.zig");
const analysis = @import("analysis.zig");
const vstack = @import("arm64_vstack.zig");
const ctx_mod = @import("context.zig");

const Kind = analysis.Kind;
const VStack = vstack.VStack;
const Limbs = vstack.Limbs;
const Reg = vstack.Reg;
const zr = vstack.zr;
const T = vstack.T;

pub const R = vstack.R;
pub const Error = vstack.Error || error{UnsupportedOpcode};
pub const max_small: u32 = 4095;

pub fn ctx_offset(comptime name: []const u8) u32 {
    return @offsetOf(ctx_mod.JitContext, name);
}

pub fn add(vs: *VStack, a: Limbs, b: Limbs) Error!Limbs {
    return add_with(vs, a, b, 0);
}

pub fn add_small(vs: *VStack, a: Limbs, small: u32) Error!Limbs {
    return add_with(vs, a, vstack.zero_limbs, small);
}

pub fn sub(vs: *VStack, a: Limbs, b: Limbs) Error!Limbs {
    return sub_with(vs, a, b, 0);
}

pub fn sub_small(vs: *VStack, a: Limbs, small: u32) Error!Limbs {
    return sub_with(vs, a, vstack.zero_limbs, small);
}

fn add_with(vs: *VStack, a: Limbs, b: Limbs, small: u32) Error!Limbs {
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    var carry = false;
    for (0..4) |k| {
        const x = a[k];
        const y = b[k];
        if (k == 0 and small != 0) {
            out[0] = try vs.alloc_over(x, zr);
            try vs.e.adds_imm(out[0], x, small);
            carry = true;
            continue;
        }
        if (!carry) {
            if (x == zr or y == zr) {
                out[k] = vs.retain(if (x == zr) y else x);
                continue;
            }
            out[k] = try vs.alloc_over(x, y);
            try vs.e.adds(out[k], x, y);
            carry = true;
            continue;
        }
        out[k] = try vs.alloc_over(x, y);
        if (x == zr and y == zr) {
            try vs.e.adc(out[k], zr, zr);
            carry = false;
            continue;
        }
        try vs.e.adcs(out[k], x, y);
    }
    return out;
}

fn sub_with(vs: *VStack, a: Limbs, b: Limbs, small: u32) Error!Limbs {
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    var borrow = false;
    var fill: Reg = zr;
    for (0..4) |k| {
        const x = a[k];
        const y = b[k];
        if (k == 0 and small != 0) {
            out[0] = try vs.alloc_over(x, zr);
            try vs.e.subs_imm(out[0], x, small);
            borrow = true;
            continue;
        }
        if (!borrow) {
            if (y == zr) {
                out[k] = vs.retain(x);
                continue;
            }
            out[k] = try vs.alloc_over(x, y);
            try vs.e.subs(out[k], x, y);
            borrow = true;
            continue;
        }
        if (x == zr and y == zr) {
            if (fill == zr) {
                fill = try vs.alloc();
                try vs.e.sbcs(fill, zr, zr);
                out[k] = fill;
                continue;
            }
            out[k] = vs.retain(fill);
            continue;
        }
        fill = zr;
        out[k] = try vs.alloc_over(x, y);
        try vs.e.sbcs(out[k], x, y);
    }
    return out;
}

pub fn mul(vs: *VStack, a: Limbs, b: Limbs) Error!Limbs {
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    const e = vs.e;
    if (b[0] != zr and b[1] == zr and b[2] == zr and b[3] == zr and
        (a[1] != zr or a[2] != zr or a[3] != zr))
    {
        out = try vs.alloc4();
        try mul_1x4_into(vs, out, b[0], a);
        return out;
    }
    if (a[0] != zr and a[1] == zr and a[2] == zr and a[3] == zr and
        (b[1] != zr or b[2] != zr or b[3] != zr))
    {
        out = try vs.alloc4();
        try mul_1x4_into(vs, out, a[0], b);
        return out;
    }
    for (0..4) |col| {
        for (0..2) |high| {
            if (high == 1 and col == 0) continue;
            const sum = col - high;
            for (0..sum + 1) |i| {
                const x = a[i];
                const y = b[sum - i];
                if (x == zr or y == zr) continue;
                try emit_mul_term(vs, e, &out, col, high == 1, x, y);
            }
        }
    }
    return out;
}

fn emit_mul_term(
    vs: *VStack,
    e: *a64.Emitter,
    out: *Limbs,
    col: usize,
    high: bool,
    x: Reg,
    y: Reg,
) Error!void {
    if (out[col] == zr) {
        out[col] = try vs.alloc();
        if (high) try e.umulh(out[col], x, y) else try e.mul(out[col], x, y);
        return;
    }
    if (col == 3) {
        if (!high) return e.madd(out[3], x, y, out[3]);
        try e.umulh(T.a, x, y);
        return e.add(out[3], out[3], T.a);
    }
    if (high) try e.umulh(T.a, x, y) else try e.mul(T.a, x, y);
    try e.adds(out[col], out[col], T.a);
    if (out[col + 1] == zr) {
        out[col + 1] = try vs.alloc();
        return e.adc(out[col + 1], zr, zr);
    }
    return e.adc(out[col + 1], out[col + 1], zr);
}

/// Low 256 bits of 1-limb `s` times 4-limb `b` into pre-allocated distinct `out`.
pub fn mul_1x4_into(vs: *VStack, out: Limbs, s: Reg, b: Limbs) Error!void {
    const e = vs.e;
    try e.mul(out[0], s, b[0]);
    try e.umulh(T.a, s, b[0]);
    try e.mul(T.b, s, b[1]);
    try e.adds(out[1], T.b, T.a);
    try e.umulh(T.a, s, b[1]);
    try e.mul(T.b, s, b[2]);
    try e.adcs(out[2], T.b, T.a);
    try e.umulh(T.a, s, b[2]);
    try e.mul(T.b, s, b[3]);
    try e.adc(out[3], T.b, T.a);
}

/// Low 256 bits of `a * b` into pre-allocated distinct `out` (all 4 limbs non-zr).
pub fn mul_into(vs: *VStack, out: Limbs, a: Limbs, b: Limbs) Error!void {
    const e = vs.e;
    var init_mask = [4]bool{ false, false, false, false };
    for (0..4) |col| {
        for (0..2) |high| {
            if (high == 1 and col == 0) continue;
            const sum = col - high;
            for (0..sum + 1) |i| {
                const x = a[i];
                const y = b[sum - i];
                if (x == zr or y == zr) continue;
                try emit_mul_into_term(e, out, &init_mask, col, high == 1, x, y);
            }
        }
    }
    for (0..4) |col| {
        if (!init_mask[col]) try e.movz(out[col], 0, 0);
    }
}

fn emit_mul_into_term(
    e: *a64.Emitter,
    out: Limbs,
    init_mask: *[4]bool,
    col: usize,
    high: bool,
    x: Reg,
    y: Reg,
) Error!void {
    if (!init_mask[col]) {
        init_mask[col] = true;
        if (high) try e.umulh(out[col], x, y) else try e.mul(out[col], x, y);
        return;
    }
    if (col == 3) {
        if (!high) return e.madd(out[3], x, y, out[3]);
        try e.umulh(T.a, x, y);
        return e.add(out[3], out[3], T.a);
    }
    if (high) try e.umulh(T.a, x, y) else try e.mul(T.a, x, y);
    try e.adds(out[col], out[col], T.a);
    if (!init_mask[col + 1]) {
        init_mask[col + 1] = true;
        return e.adc(out[col + 1], zr, zr);
    }
    return e.adc(out[col + 1], out[col + 1], zr);
}

pub fn logic(vs: *VStack, kind: Kind, a: Limbs, b: Limbs) Error!Limbs {
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    for (0..4) |k| {
        const x = a[k];
        const y = b[k];
        switch (kind) {
            .and_ => {
                if (x == zr or y == zr) continue;
                if (x == y) {
                    out[k] = vs.retain(x);
                    continue;
                }
                out[k] = try vs.alloc_over(x, y);
                try vs.e.and_reg(out[k], x, y);
            },
            .or_, .xor => {
                if (x == zr or y == zr) {
                    out[k] = vs.retain(if (x == zr) y else x);
                    continue;
                }
                if (x == y) {
                    if (kind == .or_) out[k] = vs.retain(x);
                    continue;
                }
                out[k] = try vs.alloc_over(x, y);
                if (kind == .or_) try vs.e.orr(out[k], x, y) else try vs.e.eor(out[k], x, y);
            },
            else => return error.UnsupportedOpcode,
        }
    }
    return out;
}

pub fn and_const(vs: *VStack, a: Limbs, mask: u256) Error!Limbs {
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    for (0..4) |k| {
        const bits = vstack.limb_of(mask, k);
        if (bits == 0 or a[k] == zr) continue;
        if (bits == std.math.maxInt(u64)) {
            out[k] = vs.retain(a[k]);
            continue;
        }
        out[k] = try vs.alloc_over(a[k], zr);
        try vs.e.mov_imm64(T.a, bits);
        try vs.e.and_reg(out[k], a[k], T.a);
    }
    return out;
}

pub fn not(vs: *VStack, a: Limbs) Error!Limbs {
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    for (0..4) |k| {
        out[k] = try vs.alloc_over(a[k], zr);
        try vs.e.orn(out[k], zr, a[k]);
    }
    return out;
}

pub fn test_zero(vs: *VStack, a: Limbs) Error!void {
    const e = vs.e;
    var acc: Reg = zr;
    for (a) |reg| {
        if (reg == zr) continue;
        if (acc == zr) {
            acc = reg;
            continue;
        }
        try e.orr(T.a, acc, reg);
        acc = T.a;
    }
    try e.cmp(acc, zr);
}

pub fn compare(vs: *VStack, kind: Kind, a: Limbs, b: Limbs) Error!a64.Cond {
    return switch (kind) {
        .lt => less(vs, a, b, false),
        .gt => less(vs, b, a, false),
        .slt => less(vs, a, b, true),
        .sgt => less(vs, b, a, true),
        .eq => equal(vs, a, b),
        else => error.UnsupportedOpcode,
    };
}

fn less(vs: *VStack, x: Limbs, y: Limbs, signed: bool) Error!a64.Cond {
    const full = signed and (x[3] != zr or y[3] != zr);
    var last: usize = 0;
    for (0..4) |k| {
        if (x[k] != zr or y[k] != zr) last = k;
    }
    if (full) last = 3;
    try vs.e.cmp(x[0], y[0]);
    for (1..last + 1) |k| try vs.e.sbcs(zr, x[k], y[k]);
    return if (full) .lt else .lo;
}

fn equal(vs: *VStack, x: Limbs, y: Limbs) Error!a64.Cond {
    var started = false;
    for (0..4) |k| {
        if (x[k] == y[k]) continue;
        if (!started) {
            try vs.e.cmp(x[k], y[k]);
            started = true;
            continue;
        }
        try vs.e.ccmp(x[k], y[k], 0, .eq);
    }
    if (!started) try vs.e.cmp(zr, zr);
    return .eq;
}

pub fn boolean(vs: *VStack, cond: a64.Cond) Error!Limbs {
    const reg = try vs.alloc();
    try vs.e.cset(reg, cond);
    return .{ reg, zr, zr, zr };
}

pub fn shr_const(vs: *VStack, a: Limbs, shift: u8) Error!Limbs {
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    const words: usize = shift / 64;
    const bits: u6 = @intCast(shift % 64);
    for (0..4) |k| {
        const low: Reg = if (k + words < 4) a[k + words] else zr;
        const high: Reg = if (k + words + 1 < 4) a[k + words + 1] else zr;
        if (bits == 0) {
            out[k] = vs.retain(low);
            continue;
        }
        if (low == zr and high == zr) continue;
        out[k] = try vs.alloc();
        if (high == zr) {
            try vs.e.lsr_imm(out[k], low, bits);
        } else if (low == zr) {
            try vs.e.lsl_imm(out[k], high, @intCast(64 - @as(u7, bits)));
        } else {
            try vs.e.extr(out[k], high, low, bits);
        }
    }
    return out;
}

pub fn shl_const(vs: *VStack, a: Limbs, shift: u8) Error!Limbs {
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    const words: usize = shift / 64;
    const bits: u6 = @intCast(shift % 64);
    for (0..4) |k| {
        const high: Reg = if (k >= words) a[k - words] else zr;
        const low: Reg = if (k >= words + 1) a[k - words - 1] else zr;
        if (bits == 0) {
            out[k] = vs.retain(high);
            continue;
        }
        if (low == zr and high == zr) continue;
        out[k] = try vs.alloc();
        if (low == zr) {
            try vs.e.lsl_imm(out[k], high, bits);
        } else if (high == zr) {
            try vs.e.lsr_imm(out[k], low, @intCast(64 - @as(u7, bits)));
        } else {
            try vs.e.extr(out[k], high, low, @intCast(64 - @as(u7, bits)));
        }
    }
    return out;
}

pub fn signextend_const(vs: *VStack, a: Limbs, byte_idx: u8) Error!Limbs {
    if (byte_idx >= 31) {
        return .{ vs.retain(a[0]), vs.retain(a[1]), vs.retain(a[2]), vs.retain(a[3]) };
    }
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    const word: usize = byte_idx / 8;
    const bit: u6 = @intCast((byte_idx % 8) * 8 + 7);
    for (0..word) |k| out[k] = vs.retain(a[k]);
    if (a[word] == zr) return out;
    if (bit == 63) {
        out[word] = vs.retain(a[word]);
    } else {
        const shift: u6 = @intCast(63 - @as(u7, bit));
        out[word] = try vs.alloc_over(a[word], zr);
        try vs.e.lsl_imm(out[word], a[word], shift);
        try vs.e.asr_imm(out[word], out[word], shift);
    }
    if (word < 3) {
        const fill = try vs.alloc();
        try vs.e.asr_imm(fill, out[word], 63);
        out[word + 1] = fill;
        for (word + 2..4) |k| out[k] = vs.retain(fill);
    }
    return out;
}

pub fn sar_const(vs: *VStack, a: Limbs, shift: u8) Error!Limbs {
    if (a[3] == zr) return shr_const(vs, a, shift);
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    const words: usize = shift / 64;
    const bits: u6 = @intCast(shift % 64);
    var fill: Reg = zr;
    if (words > 0) {
        fill = try vs.alloc();
        try vs.e.asr_imm(fill, a[3], 63);
    }
    var fill_used = false;
    for (0..4) |k| {
        if (k + words >= 4) {
            out[k] = if (!fill_used) fill else vs.retain(fill);
            fill_used = true;
        } else if (k + words == 3) {
            if (bits == 0) {
                out[k] = vs.retain(a[3]);
            } else {
                out[k] = try vs.alloc();
                try vs.e.asr_imm(out[k], a[3], bits);
            }
        } else {
            const low = a[k + words];
            const high = a[k + words + 1];
            if (bits == 0) {
                out[k] = vs.retain(low);
            } else if (low == zr and high == zr) {
                continue;
            } else {
                out[k] = try vs.alloc();
                if (high == zr) {
                    try vs.e.lsr_imm(out[k], low, bits);
                } else if (low == zr) {
                    try vs.e.lsl_imm(out[k], high, @intCast(64 - @as(u7, bits)));
                } else {
                    try vs.e.extr(out[k], high, low, bits);
                }
            }
        }
    }
    return out;
}

pub fn byte_const(vs: *VStack, value: Limbs, index: u8) Error!Limbs {
    if (index >= 32) return vstack.zero_limbs;
    const limb = value[3 - (index >> 3)];
    if (limb == zr) return vstack.zero_limbs;
    const lsb: u6 = @intCast(56 - 8 * (index & 7));
    const out = try vs.alloc_over(limb, zr);
    try vs.e.ubfx(out, limb, lsb, 8);
    return .{ out, zr, zr, zr };
}

pub fn clz(vs: *VStack, a: Limbs) Error!Limbs {
    const e = vs.e;
    const out = try vs.alloc();
    if (a[0] == zr) {
        try e.movz(out, 256, 0);
    } else {
        try e.clz(out, a[0]);
        try e.add_imm(out, out, 192);
    }
    for (1..4) |k| {
        if (a[k] == zr) continue;
        try e.clz(T.a, a[k]);
        if (k < 3) try e.add_imm(T.a, T.a, @intCast(64 * (3 - k)));
        try e.cmp(a[k], zr);
        try e.csel(out, T.a, out, .ne);
    }
    return .{ out, zr, zr, zr };
}

pub fn div_mod64_into(
    vs: *VStack,
    out: Reg,
    a: Reg,
    b: Reg,
    modulo: bool,
    nonzero: bool,
) Error!void {
    const e = vs.e;
    if (!modulo) return e.udiv(out, a, b);
    try e.udiv(T.a, a, b);
    try e.msub(out, T.a, b, a);
    if (nonzero) return;
    try e.cmp(b, zr);
    try e.csel(out, zr, out, .eq);
}

pub fn div_mod64(vs: *VStack, a: Reg, b: Reg, modulo: bool, nonzero: bool) Error!Limbs {
    if (a == zr or b == zr) return vstack.zero_limbs;
    const out = try vs.alloc();
    try div_mod64_into(vs, out, a, b, modulo, nonzero);
    return .{ out, zr, zr, zr };
}

pub fn fold(op_byte: u8, a: u256, b: u256) ?u256 {
    const sa: i256 = @bitCast(a);
    const sb: i256 = @bitCast(b);
    return switch (op_byte) {
        0x01 => a +% b,
        0x02 => a *% b,
        0x03 => a -% b,
        0x04 => if (b == 0) 0 else a / b,
        0x05 => if (b == 0)
            0
        else if (sa == std.math.minInt(i256) and sb == -1)
            a
        else
            @bitCast(@divTrunc(sa, sb)),
        0x06 => if (b == 0) 0 else a % b,
        0x07 => if (b == 0)
            0
        else if (sa == std.math.minInt(i256) and sb == -1)
            0
        else
            @bitCast(@rem(sa, sb)),
        0x0B => if (a >= 31)
            b
        else blk: {
            const sh: u8 = @intCast((31 - a) * 8);
            const signed_shifted: i256 = @bitCast(b << sh);
            break :blk @bitCast(signed_shifted >> sh);
        },
        0x10 => @intFromBool(a < b),
        0x11 => @intFromBool(a > b),
        0x12 => @intFromBool(sa < sb),
        0x13 => @intFromBool(sa > sb),
        0x14 => @intFromBool(a == b),
        0x15 => @intFromBool(a == 0),
        0x16 => a & b,
        0x17 => a | b,
        0x18 => a ^ b,
        0x19 => ~a,
        0x1A => if (a >= 32) 0 else (b >> @intCast(248 - 8 * a)) & 0xFF,
        0x1B => if (a >= 256) 0 else b << @intCast(a),
        0x1C => if (a >= 256) 0 else b >> @intCast(a),
        0x1D => if (a >= 256)
            (if (sb < 0) std.math.maxInt(u256) else 0)
        else
            @bitCast(sb >> @intCast(a)),
        else => null,
    };
}
