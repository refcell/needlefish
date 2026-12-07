//! AArch64 virtual-stack instruction emission: binary ops, comparisons with fused
//! compare-and-branch, constant shifts, BYTE, CLZ, inline env pushes, and pure helpers.

const std = @import("std");
const a64 = @import("arm64_emit.zig");
const analysis = @import("analysis.zig");
const lower = @import("arm64_lower.zig");
const vstack = @import("arm64_vstack.zig");
const codegen = @import("arm64_codegen.zig");
const fast = @import("arm64_fast.zig");

const Codegen = codegen.Codegen;
const Error = codegen.Error;
const Instr = analysis.Instr;
const VVal = vstack.VVal;
const Limbs = vstack.Limbs;
const R = vstack.R;
const T = vstack.T;

pub fn push_field(cg: *Codegen, offset: u32) Error!void {
    const reg = try cg.vs.alloc();
    try cg.e.ldr(reg, R.ctx, offset);
    try cg.vs.push(.{ .reg64 = reg });
}

pub fn push_returndatasize(cg: *Codegen) Error!void {
    const reg = try cg.vs.alloc();
    try cg.e.ldr(T.a, R.ctx, lower.ctx_offset("return_len_ptr"));
    try cg.e.ldr_w(reg, T.a, 0);
    try cg.vs.push(.{ .reg64 = reg });
}

pub fn push_env(cg: *Codegen, instr: Instr) Error!void {
    const vs = &cg.vs;
    const at: u32 = instr.shape(cg.shapes).helper;
    var limbs: Limbs = vstack.zero_limbs;
    const count: usize = if (instr.kind == .env_address) 3 else 4;
    for (limbs[0..count]) |*reg| reg.* = try vs.alloc();
    try cg.e.ldp(limbs[0], limbs[1], R.ctx, @intCast(at), .offset);
    if (count == 3) {
        try cg.e.ldr(limbs[2], R.ctx, at + 16);
    } else {
        try cg.e.ldp(limbs[2], limbs[3], R.ctx, @intCast(at + 16), .offset);
    }
    try vs.push_limbs(limbs);
}

pub fn power_of_two(value: u256) ?u8 {
    if (value == 0 or value & (value - 1) != 0) return null;
    return @intCast(@ctz(value));
}

fn record_mul(cg: *Codegen, a: vstack.Entry, b: vstack.Entry) void {
    std.debug.assert(cg.vs.len() > 0);
    cg.last_mul = .{
        .prod_id = cg.vs.top_id(),
        .lhs_id = a.id,
        .rhs_id = b.id,
        .lhs_const = if (a.val == .const_u256) a.val.const_u256 else null,
        .rhs_const = if (b.val == .const_u256) b.val.const_u256 else null,
    };
}

pub fn emit_binary(cg: *Codegen, instr: Instr) Error!void {
    const vs = &cg.vs;
    const a_entry = try cg.pop_entry();
    const b_entry = try cg.pop_entry();
    const a = a_entry.val;
    const b = b_entry.val;
    if (a == .const_u256 and b == .const_u256) {
        const folded = lower.fold(instr.op_byte, a.const_u256, b.const_u256) orelse
            return error.UnsupportedOpcode;
        try vs.push_const(folded);
        if (instr.kind == .mul) record_mul(cg, a_entry, b_entry);
        return;
    }
    if (a == .const_u256 or b == .const_u256) {
        if (try try_emit_binary_const(cg, instr, a, b)) {
            if (instr.kind == .mul) record_mul(cg, a_entry, b_entry);
            return;
        }
    }
    if (instr.kind == .mul and !a.is_narrow() and !b.is_narrow()) {
        try fast.mul_wide(cg, a, b);
        record_mul(cg, a_entry, b_entry);
        return;
    }
    const la = try vs.to_regs(a);
    const lb = try vs.to_regs(b);
    const out = switch (instr.kind) {
        .add => try lower.add(vs, la, lb),
        .sub => try lower.sub(vs, la, lb),
        .mul => try lower.mul(vs, la, lb),
        else => try lower.logic(vs, instr.kind, la, lb),
    };
    vs.release(la);
    vs.release(lb);
    try vs.push_limbs(out);
    if (instr.kind == .mul) record_mul(cg, a_entry, b_entry);
}

/// Fuse `DUP2; DUP2; {ADD,AND,OR,XOR}; SWAP2; POP` into an in-place second-slot update.
pub fn try_dup2_inplace(cg: *Codegen, instr: Instr, end_pc: u32) Error!?u32 {
    std.debug.assert(instr.op_byte == 0x81);
    const vs = &cg.vs;
    if (vs.len() < 2) return null;
    const pc1 = instr.next();
    if (pc1 >= end_pc) return null;
    const n1 = Instr.decode(cg.code, cg.shapes, pc1);
    if (n1.op_byte != 0x81 or n1.next() >= end_pc) return null;
    const n2 = Instr.decode(cg.code, cg.shapes, n1.next());
    const ok_op = switch (n2.kind) {
        .add, .and_, .or_, .xor => true,
        else => false,
    };
    if (!ok_op or n2.next() >= end_pc) return null;
    const n3 = Instr.decode(cg.code, cg.shapes, n2.next());
    if (n3.op_byte != 0x91 or n3.next() >= end_pc) return null;
    const n4 = Instr.decode(cg.code, cg.shapes, n3.next());
    if (n4.op_byte != 0x50 or n4.next() > end_pc) return null;
    const a = try cg.pop_val();
    const b = try cg.pop_val();
    if (a == .const_u256 and b == .const_u256) {
        const folded = lower.fold(n2.op_byte, a.const_u256, b.const_u256) orelse
            return error.UnsupportedOpcode;
        try vs.push_const(folded);
        try vs.push_const(a.const_u256);
        return n4.next();
    }
    const a_const: ?u256 = if (a == .const_u256) a.const_u256 else null;
    const la = try vs.to_regs(a);
    if (a_const == null) for (la) |r| {
        _ = vs.retain(r);
    };
    const lb = try vs.to_regs(b);
    const out = if (n2.kind == .add)
        try lower.add(vs, lb, la)
    else
        try lower.logic(vs, n2.kind, lb, la);
    vs.release(lb);
    vs.release(la);
    try vs.push_limbs(out);
    if (a_const) |c| try vs.push_const(c) else try vs.push_limbs(la);
    return n4.next();
}

fn try_emit_binary_const(cg: *Codegen, instr: Instr, a: VVal, b: VVal) Error!bool {
    const vs = &cg.vs;
    const constant = if (a == .const_u256) a.const_u256 else b.const_u256;
    const other = if (a == .const_u256) b else a;
    if (instr.kind == .and_) {
        const limbs = try vs.to_regs(other);
        const out = try lower.and_const(vs, limbs, constant);
        vs.release(limbs);
        try vs.push_limbs(out);
        return true;
    }
    if (instr.kind == .mul) {
        if (power_of_two(constant)) |shift| {
            const limbs = try vs.to_regs(other);
            const out = try lower.shl_const(vs, limbs, shift);
            vs.release(limbs);
            try vs.push_limbs(out);
            return true;
        }
    }
    const subtrahend = instr.kind == .sub and b == .const_u256;
    if ((instr.kind == .add or subtrahend) and constant != 0 and constant <= lower.max_small) {
        const limbs = try vs.to_regs(other);
        if (limbs[0] != vstack.zr) {
            const small: u32 = @intCast(constant);
            const out = if (subtrahend)
                try lower.sub_small(vs, limbs, small)
            else
                try lower.add_small(vs, limbs, small);
            vs.release(limbs);
            try vs.push_limbs(out);
            return true;
        }
        const lc = try vs.to_regs(.{ .const_u256 = constant });
        const out = if (subtrahend) try lower.sub(vs, limbs, lc) else try lower.add(vs, limbs, lc);
        vs.release(limbs);
        vs.release(lc);
        try vs.push_limbs(out);
        return true;
    }
    return false;
}

pub fn emit_not(cg: *Codegen) Error!void {
    const vs = &cg.vs;
    const a = try cg.pop_val();
    if (a == .const_u256) return vs.push_const(~a.const_u256);
    const limbs = try vs.to_regs(a);
    const out = try lower.not(vs, limbs);
    vs.release(limbs);
    try vs.push_limbs(out);
}

pub fn emit_clz(cg: *Codegen) Error!void {
    const vs = &cg.vs;
    const a = try cg.pop_val();
    if (a == .const_u256) return vs.push_const(@clz(a.const_u256));
    const limbs = try vs.to_regs(a);
    const out = try lower.clz(vs, limbs);
    vs.release(limbs);
    try vs.push_limbs(out);
}

pub fn emit_byte(cg: *Codegen, instr: Instr) Error!void {
    const vs = &cg.vs;
    const index = vs.peek(0) orelse return error.UnsupportedOpcode;
    if (index != .const_u256) return pure_helper(cg, instr);
    _ = try cg.pop_val();
    const value = try cg.pop_val();
    if (value == .const_u256) {
        const folded = lower.fold(0x1A, index.const_u256, value.const_u256) orelse
            return error.UnsupportedOpcode;
        return vs.push_const(folded);
    }
    if (index.const_u256 >= 32) {
        vs.release_val(value);
        return vs.push_const(0);
    }
    const limbs = try vs.to_regs(value);
    const out = try lower.byte_const(vs, limbs, @intCast(index.const_u256));
    vs.release(limbs);
    try vs.push_limbs(out);
}

pub fn emit_signextend(cg: *Codegen, instr: Instr) Error!void {
    const vs = &cg.vs;
    const byte_idx = vs.peek(0) orelse return error.UnsupportedOpcode;
    if (byte_idx != .const_u256) return pure_helper(cg, instr);
    _ = try cg.pop_val();
    const value = try cg.pop_val();
    if (value == .const_u256) {
        const folded = lower.fold(0x0B, byte_idx.const_u256, value.const_u256) orelse
            return error.UnsupportedOpcode;
        return vs.push_const(folded);
    }
    if (byte_idx.const_u256 >= 31) return vs.push(value);
    const limbs = try vs.to_regs(value);
    const out = try lower.signextend_const(vs, limbs, @intCast(byte_idx.const_u256));
    vs.release(limbs);
    try vs.push_limbs(out);
}

pub fn emit_shift(cg: *Codegen, instr: Instr) Error!void {
    const vs = &cg.vs;
    const shift = vs.peek(0) orelse return error.UnsupportedOpcode;
    if (shift != .const_u256) return fast.shift_dynamic(cg, instr);
    _ = try cg.pop_val();
    const value_entry = try cg.pop_entry();
    const value = value_entry.val;
    if (value == .const_u256) {
        const folded = lower.fold(instr.op_byte, shift.const_u256, value.const_u256) orelse
            return error.UnsupportedOpcode;
        return vs.push_const(folded);
    }
    if (shift.const_u256 >= 256) {
        if (instr.op_byte != 0x1D or value.is_narrow()) {
            vs.release_val(value);
            return vs.push_const(0);
        }
        const limbs = try vs.to_regs(value);
        const out = try lower.sar_const(vs, limbs, 255);
        vs.release(limbs);
        return vs.push_limbs(out);
    }
    const amount: u8 = @intCast(shift.const_u256);
    const limbs = try vs.to_regs(value);
    const out = switch (instr.op_byte) {
        0x1B => try lower.shl_const(vs, limbs, amount),
        0x1C => try lower.shr_const(vs, limbs, amount),
        else => try lower.sar_const(vs, limbs, amount),
    };
    vs.release(limbs);
    try vs.push_limbs(out);
    if (instr.op_byte == 0x1B and amount >= 1 and amount <= 63) {
        cg.last_mul = .{
            .prod_id = vs.top_id(),
            .lhs_id = 0,
            .rhs_id = value_entry.id,
            .lhs_const = @as(u256, 1) << @intCast(amount),
            .rhs_const = null,
        };
    }
}

const Fused = struct { inverted: bool, target: u256, next_pc: u32 };

pub fn fused_branch(cg: *const Codegen, start: u32, end_pc: u32) ?Fused {
    var inverted = false;
    var pc = start;
    while (pc < end_pc) {
        const instr = Instr.decode(cg.code, cg.shapes, pc);
        if (instr.kind == .iszero) {
            inverted = !inverted;
            pc = instr.next();
            continue;
        }
        if (instr.kind != .push or instr.next() >= end_pc) return null;
        const jumpi = Instr.decode(cg.code, cg.shapes, instr.next());
        if (jumpi.kind != .jumpi) return null;
        return .{
            .inverted = inverted,
            .target = instr.immediate(cg.code),
            .next_pc = jumpi.next(),
        };
    }
    return null;
}

pub fn emit_compare(cg: *Codegen, instr: Instr, end_pc: u32) Error!u32 {
    const vs = &cg.vs;
    const unary = instr.kind == .iszero;
    const a = try cg.pop_val();
    const b: VVal = if (unary) .{ .const_u256 = 0 } else try cg.pop_val();
    if (a == .const_u256 and b == .const_u256) {
        const folded = lower.fold(instr.op_byte, a.const_u256, b.const_u256) orelse
            return error.UnsupportedOpcode;
        try vs.push_const(folded);
        return instr.next();
    }
    const la = try vs.to_regs(a);
    if (unary) {
        if (fused_branch(cg, instr.next(), end_pc)) |fused| {
            if (vs.len() <= codegen.max_edge_window) {
                const combined = try fast.or_limbs(cg, &la);
                vs.release(la);
                const tail = fused.next_pc == end_pc;
                try cg.branch_zero(combined, !fused.inverted, fused.target, tail);
                return fused.next_pc;
            }
        }
    }
    const lb = try vs.to_regs(b);
    var cond: a64.Cond = .eq;
    if (unary) try lower.test_zero(vs, la) else cond = try lower.compare(vs, instr.kind, la, lb);
    vs.release(la);
    vs.release(lb);
    if (fused_branch(cg, instr.next(), end_pc)) |fused| {
        const tail = fused.next_pc == end_pc;
        try cg.branch_to(if (fused.inverted) cond.invert() else cond, fused.target, tail);
        return fused.next_pc;
    }
    try vs.push_limbs(try lower.boolean(vs, cond));
    return instr.next();
}

pub fn pure_helper(cg: *Codegen, instr: Instr) Error!void {
    const e = &cg.e;
    const shape = instr.shape(cg.shapes);
    try cg.vs.flush();
    cg.checked_growth = 0;
    switch (instr.kind) {
        .unary_helper => {
            try e.mov(0, R.sp);
            try e.mov(1, R.sp);
            try cg.call_helper(shape.helper);
        },
        .binary_helper => {
            try e.mov(0, R.sp);
            try e.add_imm(1, R.sp, 32);
            try e.mov(2, 1);
            try cg.call_helper(shape.helper);
            try e.add_imm(R.sp, R.sp, 32);
        },
        .ternary_helper => {
            try e.mov(0, R.sp);
            try e.add_imm(1, R.sp, 32);
            try e.add_imm(2, R.sp, 64);
            try e.mov(3, 2);
            try cg.call_helper(shape.helper);
            try e.add_imm(R.sp, R.sp, 64);
        },
        else => return error.UnsupportedOpcode,
    }
    if (!try cg.vs.after_call(shape.pops, shape.pushes)) return error.UnsupportedOpcode;
}
