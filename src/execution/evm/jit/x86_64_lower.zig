//! x86-64 lowering of 256-bit EVM arithmetic, logic, comparisons, shifts, BYTE, CLZ, and div64.
//!
//! Uses memory operands (`Src.mem`) directly when an operand resides on the EVM stack or in
//! native scratch slots, avoiding register pressure on 9-GPR x86-64 while keeping hot narrow
//! and 256-bit values completely in registers.

const std = @import("std");
const assert = std.debug.assert;
const x86 = @import("x86_64_emit.zig");
const analysis = @import("analysis.zig");
const vstack = @import("x86_64_vstack.zig");
const ctx_mod = @import("context.zig");
const arm64_lower = @import("arm64_lower.zig");
const x86_u256 = @import("../../../common/crypto/x86_64_u256.zig");

pub const Reg = x86.Reg;
pub const Cond = x86.Cond;
pub const Alu = x86.Alu;
pub const Limbs = vstack.Limbs;
pub const Src = vstack.Src;
pub const VStack = vstack.VStack;
pub const Kind = analysis.Kind;
pub const R = vstack.R;
pub const T = vstack.T;

pub const Error = vstack.Error || error{ UnsupportedOpcode, UnboundLabel };

/// Reuse the architecture-independent compile-time constant folder.
pub const fold = arm64_lower.fold;

pub const max_small: u64 = std.math.maxInt(i32);

/// Fixed offsets inside the JIT native stack frame (rsp is 16-byte aligned).
pub const scratch_a: i32 = 128;
pub const scratch_b: i32 = 160;
pub const scratch_c: i32 = 192;
pub const scratch_d: i32 = 224;

pub fn ctx_offset(comptime name: []const u8) i32 {
    return @offsetOf(ctx_mod.JitContext, name);
}

pub fn alu_src_limb(e: *x86.Emitter, op: Alu, dst: Reg, src: Src, k: usize) Error!void {
    assert(k < 4);
    switch (src) {
        .limbs => |l| {
            if (l[k]) |r| {
                try e.alu_rr(op, dst, r);
            } else {
                try e.alu_ri(op, dst, 0);
            }
        },
        .mem => |m| try e.alu_rm(op, dst, m.base, m.disp + @as(i32, @intCast(8 * k))),
        .constant => |v| {
            const word = vstack.limb_of(v, k);
            if (vstack.simm32(word)) |imm| {
                try e.alu_ri(op, dst, imm);
            } else {
                try e.mov_imm(T.a, word);
                try e.alu_rr(op, dst, T.a);
            }
        },
    }
}

pub fn load_src_limb(e: *x86.Emitter, dst: Reg, src: Src, k: usize) Error!void {
    assert(k < 4);
    switch (src) {
        .limbs => |l| {
            if (l[k]) |r| {
                try e.mov_rr(dst, r);
            } else {
                try e.mov_imm(dst, 0);
            }
        },
        .mem => |m| try e.load(dst, m.base, m.disp + @as(i32, @intCast(8 * k))),
        .constant => |v| try e.mov_imm(dst, vstack.limb_of(v, k)),
    }
}

fn src_limb_is_zero(src: Src, k: usize) bool {
    return switch (src) {
        .limbs => |l| l[k] == null,
        .mem => false,
        .constant => |v| vstack.limb_of(v, k) == 0,
    };
}

fn src_limbs_dead_count(vs: *const VStack, limbs: Limbs) usize {
    var count: usize = 0;
    for (limbs) |mreg| {
        if (vs.is_dead(mreg)) count += 1;
    }
    return count;
}

/// Ensure at least `need` free (or reusable) GPRs by spilling `b` into `scratch_b` if necessary.
fn prepare_binary_src(vs: *VStack, a: Limbs, b_src: *Src) Error!void {
    if (b_src.* != .limbs) return;
    const lb = b_src.*.limbs;
    var a_live: usize = 0;
    for (a) |r| {
        if (r != null) a_live += 1;
    }
    var b_live: usize = 0;
    for (lb) |r| {
        if (r != null) b_live += 1;
    }
    const reusable = src_limbs_dead_count(vs, a) + src_limbs_dead_count(vs, lb);
    if (a_live + b_live <= vstack.pool_len - 4 or reusable >= 4) return;
    b_src.* = try vs.spill_to_scratch(lb, .rsp, scratch_b);
}

pub fn add_src(vs: *VStack, a_in: Limbs, b_in: *Src) Error!Limbs {
    try prepare_binary_src(vs, a_in, b_in);
    const b = b_in.*;
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    var carry = false;
    for (0..4) |k| {
        const x = a_in[k];
        const y_zero = src_limb_is_zero(b, k);
        if (x == null and y_zero and !carry) continue;
        const y_reg: ?Reg = if (b == .limbs) b.limbs[k] else null;
        if (!carry) {
            if (x == null) {
                if (y_reg) |r| {
                    out[k] = vs.retain(r);
                } else {
                    const dst = try vs.alloc();
                    try load_src_limb(vs.e, dst, b, k);
                    out[k] = dst;
                }
                continue;
            }
            if (y_zero) {
                out[k] = vs.retain(x);
                continue;
            }
            const dst = try vs.alloc_over(x, y_reg);
            out[k] = dst;
            if (dst == x.?) {
                try alu_src_limb(vs.e, .add, dst, b, k);
            } else if (y_reg != null and dst == y_reg.?) {
                try vs.e.alu_rr(.add, dst, x.?);
            } else {
                try vs.e.mov_rr(dst, x.?);
                try alu_src_limb(vs.e, .add, dst, b, k);
            }
            carry = true;
            continue;
        }
        const dst = try vs.alloc_over(x, y_reg);
        out[k] = dst;
        if (x == null and y_zero) {
            try vs.e.mov_imm(dst, 0);
            try vs.e.alu_ri(.adc, dst, 0);
            carry = false;
        } else if (x == null) {
            try load_src_limb(vs.e, dst, b, k);
            try vs.e.alu_ri(.adc, dst, 0);
        } else if (y_zero) {
            try vs.e.mov_rr(dst, x.?);
            try vs.e.alu_ri(.adc, dst, 0);
        } else if (dst == x.?) {
            try alu_src_limb(vs.e, .adc, dst, b, k);
        } else if (y_reg != null and dst == y_reg.?) {
            try vs.e.alu_rr(.adc, dst, x.?);
        } else {
            try vs.e.mov_rr(dst, x.?);
            try alu_src_limb(vs.e, .adc, dst, b, k);
        }
    }
    return out;
}

pub fn add_small(vs: *VStack, a: Limbs, imm: i32) Error!Limbs {
    assert(imm > 0);
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    const d0 = try vs.alloc_over(a[0], null);
    out[0] = d0;
    if (a[0]) |r0| {
        try vs.e.mov_rr(d0, r0);
        try vs.e.alu_ri(.add, d0, imm);
    } else {
        try vs.e.mov_imm(d0, @intCast(imm));
        for (1..4) |k| out[k] = vs.retain(a[k]);
        return out;
    }
    var carry = true;
    for (1..4) |k| {
        if (a[k] == null and !carry) continue;
        const dk = try vs.alloc_over(a[k], null);
        out[k] = dk;
        if (a[k]) |rk| {
            try vs.e.mov_rr(dk, rk);
            try vs.e.alu_ri(.adc, dk, 0);
        } else {
            try vs.e.mov_imm(dk, 0);
            try vs.e.alu_ri(.adc, dk, 0);
            carry = false;
        }
    }
    return out;
}

pub fn sub_small(vs: *VStack, a: Limbs, imm: i32) Error!Limbs {
    assert(imm > 0);
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    for (0..4) |k| {
        const dk = try vs.alloc_over(a[k], null);
        out[k] = dk;
        if (a[k]) |rk| {
            try vs.e.mov_rr(dk, rk);
        } else {
            try vs.e.mov_imm(dk, 0);
        }
        if (k == 0) {
            try vs.e.alu_ri(.sub, dk, imm);
        } else {
            try vs.e.alu_ri(.sbb, dk, 0);
        }
    }
    return out;
}

pub fn sub_src(vs: *VStack, a_in: Limbs, b_in: *Src) Error!Limbs {
    try prepare_binary_src(vs, a_in, b_in);
    const b = b_in.*;
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    var borrow = false;
    for (0..4) |k| {
        const x = a_in[k];
        const y_zero = src_limb_is_zero(b, k);
        if (!borrow and y_zero) {
            out[k] = vs.retain(x);
            continue;
        }
        const y_reg: ?Reg = if (b == .limbs) b.limbs[k] else null;
        // Careful: non-commutative `dst = x - y`. Do not clobber y_reg before reading it!
        const reuse_y: ?Reg = if (y_reg != null and y_reg == x) y_reg else null;
        const dst = try vs.alloc_over(x, reuse_y);
        out[k] = dst;
        if (x) |rx| {
            try vs.e.mov_rr(dst, rx);
        } else {
            try vs.e.mov_imm(dst, 0);
        }
        const op: Alu = if (borrow) .sbb else .sub;
        try alu_src_limb(vs.e, op, dst, b, k);
        borrow = true;
    }
    return out;
}

pub fn logic_src(vs: *VStack, kind: Kind, a_in: Limbs, b_in: *Src) Error!Limbs {
    try prepare_binary_src(vs, a_in, b_in);
    const b = b_in.*;
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    const alu_op: Alu = switch (kind) {
        .and_ => .@"and",
        .or_ => .@"or",
        .xor => .xor,
        else => return error.UnsupportedOpcode,
    };
    for (0..4) |k| {
        const x = a_in[k];
        const y_zero = src_limb_is_zero(b, k);
        const y_reg: ?Reg = if (b == .limbs) b.limbs[k] else null;
        if (kind == .and_) {
            if (x == null or y_zero) continue;
            if (y_reg != null and x == y_reg) {
                out[k] = vs.retain(x);
                continue;
            }
            const dst = try vs.alloc_over(x, y_reg);
            out[k] = dst;
            if (dst == x.?) {
                try alu_src_limb(vs.e, .@"and", dst, b, k);
            } else if (y_reg != null and dst == y_reg.?) {
                try vs.e.alu_rr(.@"and", dst, x.?);
            } else {
                try vs.e.mov_rr(dst, x.?);
                try alu_src_limb(vs.e, .@"and", dst, b, k);
            }
            continue;
        }
        if (x == null and y_zero) continue;
        if (x == null) {
            if (y_reg) |r| {
                out[k] = vs.retain(r);
            } else {
                const dst = try vs.alloc();
                try load_src_limb(vs.e, dst, b, k);
                out[k] = dst;
            }
            continue;
        }
        if (y_zero) {
            out[k] = vs.retain(x);
            continue;
        }
        if (y_reg != null and x == y_reg) {
            if (kind == .or_) out[k] = vs.retain(x);
            continue;
        }
        const dst = try vs.alloc_over(x, y_reg);
        out[k] = dst;
        if (dst == x.?) {
            try alu_src_limb(vs.e, alu_op, dst, b, k);
        } else if (y_reg != null and dst == y_reg.?) {
            try vs.e.alu_rr(alu_op, dst, x.?);
        } else {
            try vs.e.mov_rr(dst, x.?);
            try alu_src_limb(vs.e, alu_op, dst, b, k);
        }
    }
    return out;
}

pub fn and_const(vs: *VStack, a: Limbs, mask: u256) Error!Limbs {
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    for (0..4) |k| {
        const bits = vstack.limb_of(mask, k);
        const rx = a[k] orelse continue;
        if (bits == 0) continue;
        if (bits == std.math.maxInt(u64)) {
            out[k] = vs.retain(rx);
            continue;
        }
        const dst = try vs.alloc_over(rx, null);
        out[k] = dst;
        try vs.e.mov_rr(dst, rx);
        if (vstack.simm32(bits)) |imm| {
            try vs.e.alu_ri(.@"and", dst, imm);
        } else {
            try vs.e.mov_imm(T.a, bits);
            try vs.e.alu_rr(.@"and", dst, T.a);
        }
    }
    return out;
}

pub fn not_limbs(vs: *VStack, a: Limbs) Error!Limbs {
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    for (0..4) |k| {
        const dst = try vs.alloc_over(a[k], null);
        out[k] = dst;
        if (a[k]) |rk| {
            try vs.e.mov_rr(dst, rk);
            try vs.e.not_r(dst);
        } else {
            try vs.e.mov_imm(dst, std.math.maxInt(u64));
        }
    }
    return out;
}

fn emit_mul_128(e: *x86.Emitter, a_reg: Reg, b_src: Src, j: usize, use_mulx: bool) Error!void {
    if (use_mulx) {
        try e.mov_rr(T.d, a_reg);
        switch (b_src) {
            .limbs => |lb| try e.mulx_r(T.d, T.a, lb[j].?),
            .mem => |m| try e.mulx_m(T.d, T.a, m.base, m.disp + @as(i32, @intCast(8 * j))),
            .constant => |v| {
                try e.mov_imm(T.c, vstack.limb_of(v, j));
                try e.mulx_r(T.d, T.a, T.c);
            },
        }
        return;
    }
    try e.mov_rr(T.a, a_reg);
    switch (b_src) {
        .limbs => |lb| try e.mul_r(lb[j].?),
        .mem => |m| try e.mul_m(m.base, m.disp + @as(i32, @intCast(8 * j))),
        .constant => |v| {
            try e.mov_imm(T.c, vstack.limb_of(v, j));
            try e.mul_r(T.c);
        },
    }
}

fn emit_mul_lo64(e: *x86.Emitter, a_reg: Reg, b_src: Src, j: usize) Error!void {
    try e.mov_rr(T.a, a_reg);
    switch (b_src) {
        .limbs => |lb| try e.imul_rr(T.a, lb[j].?),
        .mem => |m| try e.imul_rm(T.a, m.base, m.disp + @as(i32, @intCast(8 * j))),
        .constant => |v| {
            try e.mov_imm(T.c, vstack.limb_of(v, j));
            try e.imul_rr(T.a, T.c);
        },
    }
}

fn accumulate_mul_term(
    e: *x86.Emitter,
    out: *[4]?Reg,
    vs: *VStack,
    k: usize,
) Error!void {
    if (out[k] == null) {
        const dk = try vs.alloc();
        out[k] = dk;
        try e.mov_rr(dk, T.a);
        if (k + 1 < 4) {
            if (out[k + 1]) |d1| {
                try e.alu_rr(.add, d1, T.d);
                for (k + 2..4) |m| {
                    const dm = out[m] orelse blk: {
                        const r = try vs.alloc();
                        out[m] = r;
                        try e.mov_imm(r, 0);
                        break :blk r;
                    };
                    try e.alu_ri(.adc, dm, 0);
                }
            } else {
                const d1 = try vs.alloc();
                out[k + 1] = d1;
                try e.mov_rr(d1, T.d);
            }
        }
        return;
    }
    try e.alu_rr(.add, out[k].?, T.a);
    if (k + 1 >= 4) return;
    if (out[k + 1]) |d1| {
        try e.alu_rr(.adc, d1, T.d);
    } else {
        const d1 = try vs.alloc();
        out[k + 1] = d1;
        try e.mov_rr(d1, T.d);
        try e.alu_ri(.adc, d1, 0);
        return;
    }
    for (k + 2..4) |m| {
        const dm = out[m] orelse blk: {
            const r = try vs.alloc();
            out[m] = r;
            try e.mov_imm(r, 0);
            break :blk r;
        };
        try e.alu_ri(.adc, dm, 0);
    }
}

/// 256-bit wrapping multiplication `a * b_in mod 2^256`.
/// Caller still owns `a` (released by caller); if `b_in` is `.limbs` and spills to
/// `scratch_b`, this helper releases `b_in` and returns `true` in `b_consumed`.
pub fn mul_src(vs: *VStack, a: Limbs, b_in: *Src) Error!Limbs {
    const use_mulx = x86_u256.supported and x86_u256.has_bmi2_adx();
    var a_count: usize = 0;
    for (a) |r| {
        if (r != null) a_count += 1;
    }
    if (b_in.* == .limbs) {
        var b_count: usize = 0;
        for (b_in.*.limbs) |r| {
            if (r != null) b_count += 1;
        }
        if (a_count + b_count + 4 > vstack.pool_len) {
            b_in.* = try vs.spill_to_scratch(b_in.*.limbs, .rsp, scratch_b);
        }
    }
    const b = b_in.*;
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    for (0..4) |i| {
        const ai = a[i] orelse continue;
        for (0..4 - i) |j| {
            if (src_limb_is_zero(b, j)) continue;
            const k = i + j;
            if (k == 3) {
                try emit_mul_lo64(vs.e, ai, b, j);
                if (out[3]) |d3| {
                    try vs.e.alu_rr(.add, d3, T.a);
                } else {
                    const d3 = try vs.alloc();
                    out[3] = d3;
                    try vs.e.mov_rr(d3, T.a);
                }
            } else {
                try emit_mul_128(vs.e, ai, b, j, use_mulx);
                try accumulate_mul_term(vs.e, &out, vs, k);
            }
        }
    }
    return out;
}

pub fn or_limbs(e: *x86.Emitter, regs: []const ?Reg) Error!?Reg {
    var acc: ?Reg = null;
    for (regs) |mreg| {
        const r = mreg orelse continue;
        if (acc == null) {
            acc = r;
        } else if (acc.? == T.a) {
            try e.alu_rr(.@"or", T.a, r);
        } else {
            try e.mov_rr(T.a, acc.?);
            try e.alu_rr(.@"or", T.a, r);
            acc = T.a;
        }
    }
    return acc;
}

pub fn test_zero(e: *x86.Emitter, a: Limbs) Error!void {
    const acc = try or_limbs(e, &a);
    if (acc) |r| {
        try e.test_rr(r, r);
    } else {
        try e.alu_rr(.xor, T.a, T.a);
    }
}

pub fn compare_src(vs: *VStack, kind: Kind, a: Limbs, b: Src) Error!Cond {
    return switch (kind) {
        .lt => less_src(vs.e, a, b, false),
        .gt => greater_src(vs.e, a, b, false),
        .slt => less_src(vs.e, a, b, true),
        .sgt => greater_src(vs.e, a, b, true),
        .eq => equal_src(vs.e, a, b),
        else => error.UnsupportedOpcode,
    };
}

fn less_src(e: *x86.Emitter, x: Limbs, y: Src, signed: bool) Error!Cond {
    const full = signed and (x[3] != null or !src_limb_is_zero(y, 3));
    var last: usize = 0;
    for (0..4) |k| {
        if (x[k] != null or !src_limb_is_zero(y, k)) last = k;
    }
    if (full) last = 3;
    for (0..last + 1) |k| {
        if (k == 0) {
            if (x[0]) |r0| {
                try alu_src_limb(e, .cmp, r0, y, 0);
            } else {
                try e.mov_imm(T.c, 0);
                try alu_src_limb(e, .cmp, T.c, y, 0);
            }
        } else {
            if (x[k]) |rk| {
                try e.mov_rr(T.c, rk);
            } else {
                try e.mov_imm(T.c, 0);
            }
            try alu_src_limb(e, .sbb, T.c, y, k);
        }
    }
    return if (full) .l else .b;
}

fn greater_src(e: *x86.Emitter, x: Limbs, y: Src, signed: bool) Error!Cond {
    // x > y  <=>  y < x: subtract x from y using T.c as accumulator!
    const full = signed and (x[3] != null or !src_limb_is_zero(y, 3));
    var last: usize = 0;
    for (0..4) |k| {
        if (x[k] != null or !src_limb_is_zero(y, k)) last = k;
    }
    if (full) last = 3;
    for (0..last + 1) |k| {
        try load_src_limb(e, T.c, y, k);
        const op: Alu = if (k == 0) .cmp else .sbb;
        if (x[k]) |rk| {
            try e.alu_rr(op, T.c, rk);
        } else {
            try e.alu_ri(op, T.c, 0);
        }
    }
    return if (full) .l else .b;
}

fn equal_src(e: *x86.Emitter, x: Limbs, y: Src) Error!Cond {
    var acc_used = false;
    for (0..4) |k| {
        const rx = x[k];
        const yz = src_limb_is_zero(y, k);
        if (rx == null and yz) continue;
        if (y == .limbs and rx == y.limbs[k]) continue;
        if (rx == null) {
            try load_src_limb(e, T.c, y, k);
        } else if (yz) {
            try e.mov_rr(T.c, rx.?);
        } else {
            try e.mov_rr(T.c, rx.?);
            try alu_src_limb(e, .xor, T.c, y, k);
        }
        if (!acc_used) {
            try e.mov_rr(T.d, T.c);
            acc_used = true;
        } else {
            try e.alu_rr(.@"or", T.d, T.c);
        }
    }
    if (!acc_used) {
        try e.alu_rr(.xor, T.d, T.d);
    } else {
        try e.test_rr(T.d, T.d);
    }
    return .e;
}

pub fn boolean(vs: *VStack, cond: Cond) Error!Limbs {
    const reg = try vs.alloc();
    try vs.e.mov_imm(reg, 0); // preserves flags!
    try vs.e.setcc(cond, reg);
    return .{ reg, null, null, null };
}

pub fn shr_const(vs: *VStack, a: Limbs, shift: u8) Error!Limbs {
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    const words: usize = shift / 64;
    const bits: u6 = @intCast(shift % 64);
    for (0..4) |k| {
        const lo: ?Reg = if (k + words < 4) a[k + words] else null;
        const hi: ?Reg = if (k + words + 1 < 4) a[k + words + 1] else null;
        if (bits == 0) {
            out[k] = vs.retain(lo);
            continue;
        }
        if (lo == null and hi == null) continue;
        const dst = try vs.alloc();
        out[k] = dst;
        if (hi == null) {
            try vs.e.mov_rr(dst, lo.?);
            try vs.e.shift_imm(.shr, dst, bits);
        } else if (lo == null) {
            try vs.e.mov_rr(dst, hi.?);
            try vs.e.shift_imm(.shl, dst, @intCast(64 - @as(u7, bits)));
        } else {
            try vs.e.mov_rr(dst, lo.?);
            try vs.e.shrd_imm(dst, hi.?, bits);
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
        const hi: ?Reg = if (k >= words) a[k - words] else null;
        const lo: ?Reg = if (k >= words + 1) a[k - words - 1] else null;
        if (bits == 0) {
            out[k] = vs.retain(hi);
            continue;
        }
        if (lo == null and hi == null) continue;
        const dst = try vs.alloc();
        out[k] = dst;
        if (lo == null) {
            try vs.e.mov_rr(dst, hi.?);
            try vs.e.shift_imm(.shl, dst, bits);
        } else if (hi == null) {
            try vs.e.mov_rr(dst, lo.?);
            try vs.e.shift_imm(.shr, dst, @intCast(64 - @as(u7, bits)));
        } else {
            try vs.e.mov_rr(dst, hi.?);
            try vs.e.shld_imm(dst, lo.?, bits);
        }
    }
    return out;
}

pub fn sar_const(vs: *VStack, a: Limbs, shift: u8) Error!Limbs {
    if (a[3] == null) return shr_const(vs, a, shift);
    var out: Limbs = vstack.zero_limbs;
    errdefer vs.release(out);
    const words: usize = shift / 64;
    const bits: u6 = @intCast(shift % 64);
    var fill: ?Reg = null;
    if (words > 0) {
        const f = try vs.alloc();
        try vs.e.mov_rr(f, a[3].?);
        try vs.e.shift_imm(.sar, f, 63);
        fill = f;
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
                const dst = try vs.alloc();
                out[k] = dst;
                try vs.e.mov_rr(dst, a[3].?);
                try vs.e.shift_imm(.sar, dst, bits);
            }
        } else {
            const lo = a[k + words];
            const hi = a[k + words + 1];
            if (bits == 0) {
                out[k] = vs.retain(lo);
            } else if (lo == null and hi == null) {
                continue;
            } else {
                const dst = try vs.alloc();
                out[k] = dst;
                if (hi == null) {
                    try vs.e.mov_rr(dst, lo.?);
                    try vs.e.shift_imm(.shr, dst, bits);
                } else if (lo == null) {
                    try vs.e.mov_rr(dst, hi.?);
                    try vs.e.shift_imm(.shl, dst, @intCast(64 - @as(u7, bits)));
                } else {
                    try vs.e.mov_rr(dst, lo.?);
                    try vs.e.shrd_imm(dst, hi.?, bits);
                }
            }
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
    const aw = a[word] orelse return out;
    if (bit == 63) {
        out[word] = vs.retain(aw);
    } else {
        const shift: u6 = @intCast(63 - @as(u7, bit));
        const dst = try vs.alloc_over(aw, null);
        out[word] = dst;
        try vs.e.mov_rr(dst, aw);
        try vs.e.shift_imm(.shl, dst, shift);
        try vs.e.shift_imm(.sar, dst, shift);
    }
    if (word < 3) {
        const fill = try vs.alloc();
        try vs.e.mov_rr(fill, out[word].?);
        try vs.e.shift_imm(.sar, fill, 63);
        out[word + 1] = fill;
        for (word + 2..4) |k| out[k] = vs.retain(fill);
    }
    return out;
}

pub fn byte_const(vs: *VStack, value: Limbs, index: u8) Error!Limbs {
    if (index >= 32) return vstack.zero_limbs;
    const limb = value[3 - (index >> 3)] orelse return vstack.zero_limbs;
    const lsb: u6 = @intCast(56 - 8 * (index & 7));
    const dst = try vs.alloc_over(limb, null);
    try vs.e.mov_rr(dst, limb);
    if (lsb > 0) try vs.e.shift_imm(.shr, dst, lsb);
    try vs.e.alu_ri(.@"and", dst, 0xFF);
    return .{ dst, null, null, null };
}

pub fn clz(vs: *VStack, a: Limbs) Error!Limbs {
    const e = vs.e;
    const out = try vs.alloc();
    try e.mov_imm(out, 256);
    for (0..4) |k| {
        const rk = a[k] orelse continue;
        // bsr sets ZF=1 when rk==0, else T.a = bit_index (0..63), so clz = (63 + 64*(3-k)) - bsr.
        try e.bsr(T.a, rk);
        try e.mov_imm(T.c, 63 + 64 * (3 - k));
        try e.alu_rr(.sub, T.c, T.a);
        try e.test_rr(rk, rk);
        try e.cmov(.ne, out, T.c);
    }
    return .{ out, null, null, null };
}

pub fn div_mod64_into(
    e: *x86.Emitter,
    out: Reg,
    a: Reg,
    b: Reg,
    modulo: bool,
    nonzero: bool,
) Error!void {
    if (!nonzero) {
        // Avoid #DE on x86_64: if b == 0, return 0 without executing `div`.
        try e.mov_imm(out, 0);
        try e.test_rr(b, b);
        const skip = try e.jcc_placeholder(.e);
        try e.mov_rr(T.a, a);
        try e.zero_reg(T.d);
        try e.div_r(b);
        try e.mov_rr(out, if (modulo) T.d else T.a);
        try e.patch(skip, e.offset());
        return;
    }
    try e.mov_rr(T.a, a);
    try e.zero_reg(T.d);
    try e.div_r(b);
    try e.mov_rr(out, if (modulo) T.d else T.a);
}

pub fn div_mod64(vs: *VStack, a: ?Reg, b: ?Reg, modulo: bool, nonzero: bool) Error!Limbs {
    const ra = a orelse return vstack.zero_limbs;
    const rb = b orelse return vstack.zero_limbs;
    const out = try vs.alloc();
    try div_mod64_into(vs.e, out, ra, rb, modulo, nonzero);
    return .{ out, null, null, null };
}
