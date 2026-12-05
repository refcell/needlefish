//! x86-64 opcode lowering: arithmetic, comparisons (with fused JUMPI branches),
//! shifts, BYTE, SIGNEXTEND, CLZ, inline environment loads, and pure C helpers.

const std = @import("std");
const analysis = @import("analysis.zig");
const ctx_mod = @import("context.zig");
const x86 = @import("x86_64_emit.zig");
const vstack = @import("x86_64_vstack.zig");
const lower = @import("x86_64_lower.zig");
const codegen = @import("x86_64_codegen.zig");
const fast = @import("x86_64_fast.zig");

const Codegen = codegen.Codegen;
const Error = codegen.Error;
const Instr = analysis.Instr;
const Kind = analysis.Kind;
const Cond = x86.Cond;
const Limbs = vstack.Limbs;
const VVal = vstack.VVal;
const R = vstack.R;
const T = vstack.T;

pub fn emit_binary(self: *Codegen, instr: Instr) Error!void {
    const vs = &self.vs;
    const a = try self.pop_val();
    const b = try self.pop_val();
    if (a == .const_u256 and b == .const_u256) {
        if (lower.fold(instr.op_byte, a.const_u256, b.const_u256)) |v| return vs.push_const(v);
    }
    if (instr.kind == .add or instr.kind == .sub) {
        if (try emit_add_sub_const(self, instr.kind, a, b)) return;
    }
    if (instr.kind == .and_ and (a == .const_u256 or b == .const_u256)) {
        const reg_val = if (a == .const_u256) b else a;
        const mask = if (a == .const_u256) a.const_u256 else b.const_u256;
        const ra = try vs.to_regs(reg_val);
        defer vs.release(ra);
        return vs.push_limbs(try lower.and_const(vs, ra, mask));
    }
    if (instr.kind == .mul) {
        if (try emit_mul_const(self, a, b)) return;
        return fast.mul_wide(self, a, b);
    }
    // Prefer keeping a register operand as `a` (for commutative ops) and `.mem`/`.const` as `b`.
    const swap_ops = (instr.kind != .sub) and (!a.uses_regs()) and b.uses_regs();
    const lhs_val = if (swap_ops) b else a;
    const rhs_val = if (swap_ops) a else b;
    const ra = try vs.to_regs(lhs_val);
    defer vs.release(ra);
    var sb = vs.to_src(rhs_val);
    defer vs.release_src(sb);
    const out = switch (instr.kind) {
        .add => try lower.add_src(vs, ra, &sb),
        .sub => try lower.sub_src(vs, ra, &sb),
        .and_, .or_, .xor => try lower.logic_src(vs, instr.kind, ra, &sb),
        else => return error.UnsupportedOpcode,
    };
    try vs.push_limbs(out);
}

fn emit_add_sub_const(self: *Codegen, kind: Kind, a: VVal, b: VVal) Error!bool {
    const vs = &self.vs;
    if (kind == .add and (a == .const_u256 or b == .const_u256)) {
        const reg_val = if (a == .const_u256) b else a;
        const value = if (a == .const_u256) a.const_u256 else b.const_u256;
        if (value == 0) {
            try vs.push(reg_val);
            return true;
        }
        if (value <= lower.max_small) {
            const ra = try vs.to_regs(reg_val);
            defer vs.release(ra);
            try vs.push_limbs(try lower.add_small(vs, ra, @intCast(value)));
            return true;
        }
        const neg_val = 0 -% value;
        if (neg_val <= lower.max_small) {
            const ra = try vs.to_regs(reg_val);
            defer vs.release(ra);
            try vs.push_limbs(try lower.sub_small(vs, ra, @intCast(neg_val)));
            return true;
        }
    }
    if (kind == .sub and b == .const_u256) {
        if (b.const_u256 == 0) {
            try vs.push(a);
            return true;
        }
        if (b.const_u256 <= lower.max_small) {
            const ra = try vs.to_regs(a);
            defer vs.release(ra);
            try vs.push_limbs(try lower.sub_small(vs, ra, @intCast(b.const_u256)));
            return true;
        }
    }
    return false;
}

fn emit_mul_const(self: *Codegen, a: VVal, b: VVal) Error!bool {
    const vs = &self.vs;
    if (a != .const_u256 and b != .const_u256) return false;
    const reg_val = if (a == .const_u256) b else a;
    const value = if (a == .const_u256) a.const_u256 else b.const_u256;
    if (value == 0) {
        vs.release_val(reg_val);
        try vs.push_const(0);
        return true;
    }
    if (value == 1) {
        try vs.push(reg_val);
        return true;
    }
    if ((value & (value - 1)) == 0) {
        const ra = try vs.to_regs(reg_val);
        defer vs.release(ra);
        try vs.push_limbs(try lower.shl_const(vs, ra, @intCast(@ctz(value))));
        return true;
    }
    return false;
}

pub fn emit_not(self: *Codegen) Error!void {
    const vs = &self.vs;
    const a = try self.pop_val();
    if (a == .const_u256) return vs.push_const(~a.const_u256);
    const ra = try vs.to_regs(a);
    defer vs.release(ra);
    try vs.push_limbs(try lower.not_limbs(vs, ra));
}

pub fn emit_compare(self: *Codegen, instr: Instr, end_pc: u32) Error!u32 {
    const vs = &self.vs;
    if (instr.kind == .iszero) {
        const a = try self.pop_val();
        if (a == .const_u256) {
            try vs.push_const(@intFromBool(a.const_u256 == 0));
            return instr.next();
        }
        const ra = try vs.to_regs(a);
        const fused = self.fused_jumpi(instr.next(), end_pc);
        if (fused) |pair| {
            const combined = try lower.or_limbs(&self.e, &ra);
            vs.release(ra);
            try self.branch_zero(combined, !pair.negated, pair.target, pair.next_pc == end_pc);
            return pair.next_pc;
        }
        defer vs.release(ra);
        try lower.test_zero(&self.e, ra);
        try vs.push_limbs(try lower.boolean(vs, .e));
        return instr.next();
    }
    const a = try self.pop_val();
    const b = try self.pop_val();
    if (a == .const_u256 and b == .const_u256) {
        if (lower.fold(instr.op_byte, a.const_u256, b.const_u256)) |v| {
            try vs.push_const(v);
            return instr.next();
        }
    }
    const ra = try vs.to_regs(a);
    defer vs.release(ra);
    const sb = vs.to_src(b);
    defer vs.release_src(sb);
    const cond = try lower.compare_src(vs, instr.kind, ra, sb);
    if (self.fused_jumpi(instr.next(), end_pc)) |pair| {
        const branch_cond = if (pair.negated) cond.invert() else cond;
        try self.branch_to(branch_cond, pair.target, pair.next_pc == end_pc);
        return pair.next_pc;
    }
    try vs.push_limbs(try lower.boolean(vs, cond));
    return instr.next();
}

pub fn emit_signextend(self: *Codegen, instr: Instr) Error!void {
    const vs = &self.vs;
    const index = try self.pop_val();
    const value = try self.pop_val();
    if (index == .const_u256) {
        if (value == .const_u256) {
            if (lower.fold(instr.op_byte, index.const_u256, value.const_u256)) |v| {
                return vs.push_const(v);
            }
        }
        if (index.const_u256 >= 31) return vs.push(value);
        const rv = try vs.to_regs(value);
        defer vs.release(rv);
        return vs.push_limbs(try lower.signextend_const(vs, rv, @intCast(index.const_u256)));
    }
    try vs.push(value);
    try vs.push(index);
    return pure_helper(self, instr);
}

pub fn emit_byte(self: *Codegen, instr: Instr) Error!void {
    const vs = &self.vs;
    const index = try self.pop_val();
    const value = try self.pop_val();
    if (index == .const_u256) {
        if (value == .const_u256) {
            if (lower.fold(instr.op_byte, index.const_u256, value.const_u256)) |v| {
                return vs.push_const(v);
            }
        }
        if (index.const_u256 >= 32) {
            vs.release_val(value);
            return vs.push_const(0);
        }
        const rv = try vs.to_regs(value);
        defer vs.release(rv);
        return vs.push_limbs(try lower.byte_const(vs, rv, @intCast(index.const_u256)));
    }
    try vs.push(value);
    try vs.push(index);
    return pure_helper(self, instr);
}

pub fn emit_shift(self: *Codegen, instr: Instr) Error!void {
    const vs = &self.vs;
    const shift = try self.pop_val();
    const value = try self.pop_val();
    if (shift == .const_u256 and value == .const_u256) {
        if (lower.fold(instr.op_byte, shift.const_u256, value.const_u256)) |v| {
            return vs.push_const(v);
        }
    }
    if (shift == .const_u256) {
        if (shift.const_u256 == 0) return vs.push(value);
        if (shift.const_u256 >= 256) {
            if (instr.op_byte != 0x1D) {
                vs.release_val(value);
                return vs.push_const(0);
            }
            const rv = try vs.to_regs(value);
            defer vs.release(rv);
            if (rv[3] == null) return vs.push_const(0);
            const fill = try vs.alloc();
            try self.e.mov_rr(fill, rv[3].?);
            try self.e.shift_imm(.sar, fill, 63);
            return vs.push_limbs(.{
                fill,
                vs.retain(fill),
                vs.retain(fill),
                vs.retain(fill),
            });
        }
        const amount: u8 = @intCast(shift.const_u256);
        const rv = try vs.to_regs(value);
        defer vs.release(rv);
        const out = switch (instr.op_byte) {
            0x1B => try lower.shl_const(vs, rv, amount),
            0x1C => try lower.shr_const(vs, rv, amount),
            0x1D => try lower.sar_const(vs, rv, amount),
            else => return error.UnsupportedOpcode,
        };
        return vs.push_limbs(out);
    }
    return fast.shift_dynamic(self, instr, shift, value);
}

pub fn emit_clz(self: *Codegen) Error!void {
    const vs = &self.vs;
    const a = try self.pop_val();
    if (a == .const_u256) return vs.push_const(@clz(a.const_u256));
    const ra = try vs.to_regs(a);
    defer vs.release(ra);
    try vs.push_limbs(try lower.clz(vs, ra));
}

pub fn pure_helper(self: *Codegen, instr: Instr) Error!void {
    const shape = instr.shape(self.shapes);
    const e = &self.e;
    try self.vs.flush();
    self.checked_growth = 0;
    try e.mov_rr(.rdi, R.sp);
    if (shape.pops == 1) {
        try e.mov_rr(.rsi, R.sp);
    } else if (shape.pops == 2) {
        try e.lea(.rsi, R.sp, 32);
        try e.mov_rr(.rdx, .rsi);
    } else if (shape.pops == 3) {
        try e.lea(.rsi, R.sp, 32);
        try e.lea(.rdx, R.sp, 64);
        try e.mov_rr(.rcx, .rdx);
    } else {
        return error.UnsupportedOpcode;
    }
    try e.load(T.a, R.ctx, lower.ctx_offset("helpers"));
    try e.call_mem(T.a, shape.helper);
    if (shape.pops > 1) {
        const delta: i32 = @intCast((shape.pops - 1) * 32);
        try e.lea(R.sp, R.sp, delta);
    }
    if (!try self.vs.after_call(shape.pops, 1)) return error.UnsupportedOpcode;
}

pub fn push_field(self: *Codegen, offset: i32) Error!void {
    const reg = try self.vs.alloc();
    try self.e.load(reg, R.ctx, offset);
    try self.vs.push(.{ .reg64 = reg });
}

pub fn push_returndatasize(self: *Codegen) Error!void {
    const reg = try self.vs.alloc();
    try self.e.load(T.a, R.ctx, lower.ctx_offset("return_len_ptr"));
    try self.e.load32(reg, T.a, 0);
    try self.vs.push(.{ .reg64 = reg });
}

/// Inline load of little-endian 160-bit address or 256-bit word limbs from JitContext.
pub fn push_env(self: *Codegen, instr: Instr) Error!void {
    const shape = instr.shape(self.shapes);
    const e = &self.e;
    if (instr.kind == .env_address) {
        const r0 = try self.vs.alloc();
        errdefer self.vs.release_reg(r0);
        const r1 = try self.vs.alloc();
        errdefer self.vs.release_reg(r1);
        const r2 = try self.vs.alloc();
        errdefer self.vs.release_reg(r2);
        try e.load(r0, R.ctx, shape.helper);
        try e.load(r1, R.ctx, shape.helper + 8);
        try e.load(r2, R.ctx, shape.helper + 16);
        return self.vs.push_limbs(.{ r0, r1, r2, null });
    }
    const regs = try self.vs.alloc4();
    errdefer for (regs) |r| self.vs.release_reg(r);
    for (0..4) |k| {
        try e.load(regs[k], R.ctx, shape.helper + @as(i32, @intCast(8 * k)));
    }
    try self.vs.push_limbs(.{ regs[0], regs[1], regs[2], regs[3] });
}

comptime {
    std.debug.assert(@sizeOf(ctx_mod.JitContext) > 0);
}
