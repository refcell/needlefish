//! Inline AArch64 fast paths with out-of-line slow-path stubs:
//! MLOAD, MSTORE, MSTORE8, CALLDATALOAD, DIV, MOD, SDIV, SMOD, and 32B/64B KECCAK256.
//!
//! Fast paths keep every virtual-stack register live and branch to out-of-line slow
//! stubs only when memory needs expansion, calldata truncates, or operands exceed 64 bits.

const std = @import("std");
const a64 = @import("arm64_emit.zig");
const analysis = @import("analysis.zig");
const lower = @import("arm64_lower.zig");
const vstack = @import("arm64_vstack.zig");
const codegen = @import("arm64_codegen.zig");
const ops = @import("arm64_ops.zig");
const ctx_mod = @import("context.zig");
const keccak_arm64 = @import("../../../common/crypto/keccak_arm64.zig");
const state_mod = @import("../state.zig");
const crypto = @import("../../../common/crypto/root.zig");
const primitives = @import("../primitives.zig");

const Codegen = codegen.Codegen;
const Error = codegen.Error;
const Label = codegen.Label;
const VVal = vstack.VVal;
const Limbs = vstack.Limbs;
const Reg = vstack.Reg;
const zr = vstack.zr;
const T = vstack.T;
const R = vstack.R;
const ctx_offset = lower.ctx_offset;

pub const Operand = union(enum) {
    limbs: Limbs,
    constant: u256,
};

pub const SlowKind = enum {
    mload,
    calldataload,
    mstore,
    mstore8,
    mcopy,
    keccak,
    sload,
    sstore,
    binary,
};

pub const Slow = struct {
    kind: SlowKind,
    helper: u32,
    entry: Label,
    done: Label,
    count: u8,
    operands: [3]Operand,
    dest: Limbs,
    top_home: i32,
    rejoin_store: ?Label = null,
    live_mask: ?u32 = null,
    is_sdiv: bool = false,
    is_div: bool = false,
};

const max_const_offset: u256 = std.math.maxInt(u32);

fn helper_offset(comptime name: []const u8) u32 {
    return @offsetOf(ctx_mod.RuntimeHelpers, name);
}

pub fn or_limbs(cg: *Codegen, regs: []const Reg) Error!Reg {
    if (regs.len == 4 and regs[0] != zr and regs[1] != zr and regs[2] != zr and regs[3] != zr) {
        try cg.e.orr(T.a, regs[0], regs[1]);
        try cg.e.orr(T.b, regs[2], regs[3]);
        try cg.e.orr(T.a, T.a, T.b);
        return T.a;
    }
    var acc: Reg = zr;
    for (regs) |reg| {
        if (reg == zr) continue;
        if (acc == zr) {
            acc = reg;
            continue;
        }
        try cg.e.orr(T.a, acc, reg);
        acc = T.a;
    }
    return acc;
}

fn operand_of(cg: *Codegen, val: VVal) Error!Operand {
    return switch (val) {
        .const_u256 => |v| .{ .constant = v },
        else => .{ .limbs = try cg.vs.to_regs(val) },
    };
}

fn offset_of(cg: *Codegen, val: VVal) Error!Operand {
    if (val == .const_u256 and val.const_u256 <= max_const_offset) {
        return .{ .constant = val.const_u256 };
    }
    return .{ .limbs = try cg.vs.to_regs(val) };
}

fn release_operand(cg: *Codegen, operand: Operand) void {
    switch (operand) {
        .limbs => |l| cg.vs.release(l),
        .constant => {},
    }
}

fn mem_in_bounds(cg: *const Codegen, offset: Operand, width: u32, len_field: u32) bool {
    if (len_field != ctx_offset("memory_len") or offset != .constant) return false;
    return @as(u64, @intCast(offset.constant)) + width <= cg.checked_mem_bytes;
}

fn bounds_check(
    cg: *Codegen,
    offset: Operand,
    width: u32,
    len_field: u32,
    slow: Label,
) Error!void {
    const e = &cg.e;
    switch (offset) {
        .constant => |v| {
            const end = @as(u64, @intCast(v)) + width;
            if (len_field == ctx_offset("memory_len") and end <= cg.checked_mem_bytes) return;
            try e.ldr(T.a, R.ctx, len_field);
            try cg.cmp_const(T.a, end);
            try cg.bcond(.lo, slow);
            if (len_field == ctx_offset("memory_len")) {
                cg.checked_mem_bytes = @max(cg.checked_mem_bytes, end);
            }
        },
        .limbs => |limbs| {
            const high = try or_limbs(cg, &.{ limbs[1], limbs[2], limbs[3] });
            if (high != zr) try cg.cbnz(high, slow);
            try e.ldr(T.a, R.ctx, len_field);
            if (width == 1) {
                try e.cmp(limbs[0], T.a);
                return cg.bcond(.hs, slow);
            }
            try e.subs_imm(T.a, T.a, width);
            try cg.bcond(.lo, slow);
            try e.cmp(limbs[0], T.a);
            try cg.bcond(.hi, slow);
        },
    }
}

fn load_mem_ptr(cg: *Codegen, dst: Reg) Error!Reg {
    if (cg.pinned_mem_ptr) |reg| return reg;
    try cg.e.ldr(dst, R.ctx, ctx_offset("memory_ptr"));
    return dst;
}

fn address(cg: *Codegen, offset: Operand, ptr_field: u32) Error!void {
    const e = &cg.e;
    const base = if (ptr_field == ctx_offset("memory_ptr"))
        try load_mem_ptr(cg, T.b)
    else blk: {
        try e.ldr(T.b, R.ctx, ptr_field);
        break :blk T.b;
    };
    switch (offset) {
        .constant => |v| {
            const delta: u64 = @intCast(v);
            if (delta < 1 << 24) return cg.vs.add_offset(T.b, base, @intCast(delta));
            try e.mov_imm64(T.a, delta);
            try e.add(T.b, base, T.a);
        },
        .limbs => |limbs| try e.add(T.b, base, limbs[0]),
    }
}

pub fn load(cg: *Codegen, kind: SlowKind) Error!void {
    const vs = &cg.vs;
    const e = &cg.e;
    const is_mem = kind == .mload;
    const offset = try offset_of(cg, try cg.pop_val());
    const len_off = if (is_mem) ctx_offset("memory_len") else ctx_offset("calldata_len");
    const ptr_off = if (is_mem) ctx_offset("memory_ptr") else ctx_offset("calldata_ptr");
    const skip_check = mem_in_bounds(cg, offset, 32, len_off);
    if (is_mem and skip_check and offset == .constant) {
        if (cg.lookup_mem_const(@intCast(offset.constant))) |val| {
            release_operand(cg, offset);
            return vs.push_const(val);
        }
    }
    const dest = try vs.alloc4();
    const slow: Label = if (skip_check) 0 else try cg.new_label();
    const done: Label = if (skip_check) 0 else try cg.new_label();
    if (!skip_check) try bounds_check(cg, offset, 32, len_off, slow);
    const read_off: Operand = if (is_mem and skip_check and offset == .constant) blk: {
        if (cg.lookup_mem_copy(@intCast(offset.constant), 32)) |aliased| {
            break :blk .{ .constant = aliased };
        }
        break :blk offset;
    } else offset;
    const inline_off: ?i32 = if (read_off == .constant and read_off.constant <= 488 and
        read_off.constant % 8 == 0) @intCast(read_off.constant) else null;
    if (inline_off) |off| {
        const base = if (is_mem) try load_mem_ptr(cg, T.b) else blk: {
            try e.ldr(T.b, R.ctx, ptr_off);
            break :blk T.b;
        };
        try e.ldp(dest[3], dest[2], base, off, .offset);
        try e.ldp(dest[1], dest[0], base, off + 16, .offset);
    } else {
        try address(cg, read_off, ptr_off);
        try e.ldp(dest[3], dest[2], T.b, 0, .offset);
        try e.ldp(dest[1], dest[0], T.b, 16, .offset);
    }
    for (dest) |reg| try e.rev(reg, reg);
    release_operand(cg, offset);
    if (!skip_check) {
        try cg.slows.append(cg.allocator, .{
            .kind = kind,
            .helper = if (is_mem) helper_offset("mload") else helper_offset("calldataload"),
            .entry = slow,
            .done = done,
            .count = 1,
            .operands = .{ offset, .{ .constant = 0 }, .{ .constant = 0 } },
            .dest = dest,
            .top_home = vs.home(vs.len()),
        });
        cg.bind(done);
    }
    try vs.push_limbs(dest);
}

fn swapped_limb(cg: *Codegen, value: Operand, index: usize, scratch: Reg) Error!Reg {
    switch (value) {
        .constant => |c| {
            const limb = vstack.limb_of(c, index);
            if (limb == 0) return zr;
            try cg.e.mov_imm64(scratch, @byteSwap(limb));
        },
        .limbs => |limbs| {
            if (limbs[index] == zr) return zr;
            try cg.e.rev(scratch, limbs[index]);
        },
    }
    return scratch;
}

pub fn store(cg: *Codegen, kind: SlowKind) Error!void {
    const vs = &cg.vs;
    const e = &cg.e;
    const is_word = kind == .mstore;
    const offset = try offset_of(cg, try cg.pop_val());
    const value = try operand_of(cg, try cg.pop_val());
    const width: u32 = if (is_word) 32 else 1;
    const skip_check = mem_in_bounds(cg, offset, width, ctx_offset("memory_len"));
    const slow: Label = if (skip_check) 0 else try cg.new_label();
    const done: Label = if (skip_check) 0 else try cg.new_label();
    const rejoin: ?Label = if (is_word and !skip_check) try cg.new_label() else null;
    if (!skip_check) try bounds_check(cg, offset, width, ctx_offset("memory_len"), slow);
    if (rejoin) |lbl| cg.bind(lbl);
    const inline_off: ?i32 = if (is_word and offset == .constant and offset.constant <= 488 and
        offset.constant % 8 == 0) @intCast(offset.constant) else null;
    const base: Reg = if (inline_off != null) try load_mem_ptr(cg, T.b) else blk: {
        try address(cg, offset, ctx_offset("memory_ptr"));
        break :blk T.b;
    };
    if (is_word) {
        const base_off: i32 = inline_off orelse 0;
        for (0..2) |half| {
            const idx = 3 - 2 * half;
            const first = try swapped_limb(cg, value, idx, T.a);
            const second = try swapped_limb(cg, value, idx - 1, T.c);
            try e.stp(first, second, base, base_off + @as(i32, @intCast(16 * half)), .offset);
        }
    } else {
        var byte: Reg = zr;
        switch (value) {
            .constant => |c| if (c & 0xFF != 0) {
                try e.mov_imm64(T.a, @intCast(c & 0xFF));
                byte = T.a;
            },
            .limbs => |limbs| byte = limbs[0],
        }
        try e.strb_indexed(byte, base, zr);
    }
    release_operand(cg, offset);
    release_operand(cg, value);
    if (is_word and offset == .constant) {
        const off_u64: u64 = @intCast(offset.constant);
        if (value == .constant) {
            cg.note_mem_const(off_u64, value.constant);
        } else {
            cg.invalidate_mem_range(off_u64, 32);
        }
    } else if (offset == .constant) {
        cg.invalidate_mem_range(@intCast(offset.constant), 1);
    } else {
        cg.clear_known_mem();
    }
    if (!skip_check) {
        try cg.slows.append(cg.allocator, .{
            .kind = kind,
            .helper = if (is_word) helper_offset("mstore") else helper_offset("mstore8"),
            .entry = slow,
            .done = done,
            .count = 2,
            .operands = .{ offset, value, .{ .constant = 0 } },
            .dest = vstack.zero_limbs,
            .top_home = vs.home(vs.len() + 1),
            .rejoin_store = rejoin,
        });
        cg.bind(done);
    }
}

const max_inline_copy: u32 = 128;

fn emit_copy_gp(cg: *Codegen, s_off: i32, d_off: i32, bytes: u32) Error!void {
    if (s_off == d_off) return;
    const e = &cg.e;
    const base = try load_mem_ptr(cg, T.b);
    const chunks: usize = bytes / 16;
    const backward = d_off > s_off and d_off < s_off + @as(i32, @intCast(bytes));
    for (0..chunks) |i| {
        const idx = if (backward) chunks - 1 - i else i;
        const delta: i32 = @intCast(16 * idx);
        try e.ldp(T.a, T.c, base, s_off + delta, .offset);
        try e.stp(T.a, T.c, base, d_off + delta, .offset);
    }
}
fn emit_copy_neon(cg: *Codegen, src: Operand, dest: Operand, bytes: u32) Error!void {
    const e = &cg.e;
    const pairs: usize = bytes / 32;
    if (dest == .constant and src == .constant and dest.constant % 16 == 0 and
        src.constant % 16 == 0 and dest.constant + bytes <= 1024 and src.constant + bytes <= 1024)
    {
        const s_off: i32 = @intCast(src.constant);
        const d_off: i32 = @intCast(dest.constant);
        try e.ldr(T.b, R.ctx, ctx_offset("memory_ptr"));
        for (0..pairs) |pair| {
            const q0: Reg = @intCast(2 * pair);
            try e.ldp_q(q0, q0 + 1, T.b, s_off + @as(i32, @intCast(32 * pair)), .offset);
        }
        for (0..pairs) |pair| {
            const q0: Reg = @intCast(2 * pair);
            try e.stp_q(q0, q0 + 1, T.b, d_off + @as(i32, @intCast(32 * pair)), .offset);
        }
        return;
    }
    try address(cg, src, ctx_offset("memory_ptr"));
    for (0..pairs) |pair| {
        const q0: Reg = @intCast(2 * pair);
        try e.ldp_q(q0, q0 + 1, T.b, @intCast(32 * pair), .offset);
    }
    try address(cg, dest, ctx_offset("memory_ptr"));
    for (0..pairs) |pair| {
        const q0: Reg = @intCast(2 * pair);
        try e.stp_q(q0, q0 + 1, T.b, @intCast(32 * pair), .offset);
    }
}

/// Inline MCOPY for constant whole-word sizes up to 128 bytes. Uses GP LDP/STP when aligned
/// and constant (avoiding NEON/GP store-to-load forwarding stalls), else NEON Q pairs.
pub fn copy(cg: *Codegen, instr: analysis.Instr) Error!void {
    const vs = &cg.vs;
    const helper = instr.shape(cg.shapes).helper;
    const size = vs.peek(2) orelse return error.UnsupportedOpcode;
    const ok_size = size == .const_u256 and size.const_u256 != 0 and
        size.const_u256 <= max_inline_copy and size.const_u256 % 32 == 0;
    if (!ok_size) return cg.ctx_call(helper, null, 3, 0);
    const bytes: u32 = @intCast(size.const_u256);
    const dest = try offset_of(cg, try cg.pop_val());
    const src = try offset_of(cg, try cg.pop_val());
    _ = try cg.pop_val();
    const both_const = dest == .constant and src == .constant;
    const max_op: Operand = if (both_const)
        .{ .constant = @max(dest.constant, src.constant) }
    else
        dest;
    const skip_check = both_const and mem_in_bounds(cg, max_op, bytes, ctx_offset("memory_len"));
    const slow: Label = if (skip_check) 0 else try cg.new_label();
    const done: Label = if (skip_check) 0 else try cg.new_label();
    if (!skip_check) {
        if (both_const) {
            try bounds_check(cg, max_op, bytes, ctx_offset("memory_len"), slow);
        } else {
            try bounds_check(cg, dest, bytes, ctx_offset("memory_len"), slow);
            try bounds_check(cg, src, bytes, ctx_offset("memory_len"), slow);
        }
    }
    if (!cg.folded_mcopy_gas) try cg.charge_gas(3 * (bytes / 32));
    const direct_gp = both_const and dest.constant % 8 == 0 and src.constant % 8 == 0 and
        dest.constant + bytes <= 512 and src.constant + bytes <= 512;
    if (direct_gp) {
        try emit_copy_gp(cg, @intCast(src.constant), @intCast(dest.constant), bytes);
    } else {
        try emit_copy_neon(cg, src, dest, bytes);
    }
    release_operand(cg, dest);
    release_operand(cg, src);
    cg.clear_known_mem();
    if (both_const and dest.constant <= max_const_offset and src.constant <= max_const_offset) {
        const s: u64 = @intCast(src.constant);
        const d: u64 = @intCast(dest.constant);
        if (s + bytes <= d or d + bytes <= s) {
            cg.note_mem_copy(@intCast(s), @intCast(d), bytes);
        }
    }
    if (!skip_check) {
        try cg.slows.append(cg.allocator, .{
            .kind = .mcopy,
            .helper = helper,
            .entry = slow,
            .done = done,
            .count = 3,
            .operands = .{ dest, src, .{ .constant = bytes } },
            .dest = vstack.zero_limbs,
            .top_home = vs.home(vs.len() + 2),
        });
        cg.bind(done);
    }
}

/// Inline zero-size fast path for CALLDATACOPY (`is_return = false`) and RETURNDATACOPY.
pub fn copy_data(cg: *Codegen, instr: analysis.Instr, is_return: bool) Error!void {
    const vs = &cg.vs;
    const size_peek = vs.peek(2) orelse return error.UnsupportedOpcode;
    if (size_peek == .const_u256 and size_peek.const_u256 != 0) {
        return cg.ctx_call(instr.shape(cg.shapes).helper, instr.op_byte, 3, 0);
    }
    const dest = try operand_of(cg, try cg.pop_val());
    const src = try operand_of(cg, try cg.pop_val());
    const size = try operand_of(cg, try cg.pop_val());
    if (size == .constant and !is_return) {
        release_operand(cg, dest);
        release_operand(cg, src);
        return;
    }
    const slow = try cg.new_label();
    const done = try cg.new_label();
    if (size == .limbs) {
        const nz = try or_limbs(cg, &size.limbs);
        if (nz != zr) try cg.cbnz(nz, slow);
    }
    if (is_return) try emit_return_offset_check(cg, src, slow);
    release_operand(cg, dest);
    release_operand(cg, src);
    release_operand(cg, size);
    if (size == .limbs) cg.clear_known_mem();
    try cg.slows.append(cg.allocator, .{
        .kind = .mcopy,
        .helper = if (is_return) helper_offset("returndatacopy") else helper_offset("calldatacopy"),
        .entry = slow,
        .done = done,
        .count = 3,
        .operands = .{ dest, src, size },
        .dest = vstack.zero_limbs,
        .top_home = vs.home(vs.len() + 2),
    });
    cg.bind(done);
}

fn emit_return_offset_check(cg: *Codegen, src: Operand, slow: Label) Error!void {
    const e = &cg.e;
    switch (src) {
        .constant => |v| {
            if (v == 0) return;
            if (v > max_const_offset) return cg.b(slow);
            try e.ldr(T.b, R.ctx, ctx_offset("return_len_ptr"));
            try e.ldr_w(T.b, T.b, 0);
            try e.mov_imm64(T.a, @intCast(v));
            try e.cmp(T.a, T.b);
            try cg.bcond(.hi, slow);
        },
        .limbs => |limbs| {
            const hi = try or_limbs(cg, limbs[1..4]);
            if (hi != zr) try cg.cbnz(hi, slow);
            try e.ldr(T.b, R.ctx, ctx_offset("return_len_ptr"));
            try e.ldr_w(T.b, T.b, 0);
            try e.cmp(limbs[0], T.b);
            try cg.bcond(.hi, slow);
        },
    }
}

fn operand_u32_reg(cg: *Codegen, op_val: Operand, scratch: Reg, slow: Label) Error!Reg {
    const e = &cg.e;
    switch (op_val) {
        .constant => |v| {
            if (v > max_const_offset) {
                try cg.b(slow);
                return zr;
            }
            if (v == 0) return zr;
            try e.mov_imm64(scratch, @intCast(v));
            return scratch;
        },
        .limbs => |limbs| {
            const hi = try or_limbs(cg, limbs[1..4]);
            if (hi != zr) try cg.cbnz(hi, slow);
            if (limbs[0] == zr) return zr;
            try e.lsr_imm(T.a, limbs[0], 32);
            try cg.cbnz(T.a, slow);
            return limbs[0];
        },
    }
}

/// Inline RETURN/REVERT fast path for zero-size or already-allocated output slices.
pub fn emit_return(cg: *Codegen, is_rev: bool) Error!void {
    const vs = &cg.vs;
    const e = &cg.e;
    const code: ctx_mod.ExitCode = if (is_rev) .revert else .return_ok;
    const offset = try cg.pop_val();
    const size = try cg.pop_val();
    if (size == .const_u256 and size.const_u256 == 0) {
        vs.release_val(offset);
        try e.str(zr, R.ctx, ctx_offset("output_offset"));
        try e.str(zr, R.ctx, ctx_offset("output_len"));
        return cg.exit_with(code);
    }
    const off = try operand_of(cg, offset);
    const sz = try operand_of(cg, size);
    const slow = try cg.new_label();
    const zero_label: ?Label = if (sz == .limbs) try cg.new_label() else null;
    if (sz == .limbs) {
        const nz = try or_limbs(cg, &sz.limbs);
        if (nz == zr) {
            try e.str(zr, R.ctx, ctx_offset("output_offset"));
            try e.str(zr, R.ctx, ctx_offset("output_len"));
            release_operand(cg, off);
            release_operand(cg, sz);
            return cg.exit_with(code);
        }
        try cg.cbz(nz, zero_label.?);
    }
    const off_reg = try operand_u32_reg(cg, off, T.c, slow);
    const sz_reg = try operand_u32_reg(cg, sz, T.d, slow);
    if (off_reg == zr) {
        try e.mov(T.a, sz_reg);
    } else {
        try e.add(T.a, off_reg, sz_reg);
    }
    try e.ldr(T.b, R.ctx, ctx_offset("memory_len"));
    try e.cmp(T.a, T.b);
    try cg.bcond(.hi, slow);
    try e.str(off_reg, R.ctx, ctx_offset("output_offset"));
    try e.str(sz_reg, R.ctx, ctx_offset("output_len"));
    try cg.exit_with(code);
    if (zero_label) |zl| {
        cg.bind(zl);
        try e.str(zr, R.ctx, ctx_offset("output_offset"));
        try e.str(zr, R.ctx, ctx_offset("output_len"));
        try cg.exit_with(code);
    }
    cg.bind(slow);
    const top_home = vs.home(vs.len() + 1);
    try store_operand(vs, off, top_home);
    try store_operand(vs, sz, top_home + 32);
    try vs.add_offset(T.b, R.sp, top_home);
    try e.str(T.b, R.ctx, ctx_offset("stack_ptr"));
    try e.str(R.gas, R.ctx, ctx_offset("gas_remaining"));
    try e.mov(0, R.ctx);
    try e.movz_w(1, @intFromBool(is_rev));
    try cg.call_helper(helper_offset("ret"));
    try e.ldr(R.sp, R.ctx, ctx_offset("stack_ptr"));
    try e.ldr(R.gas, R.ctx, ctx_offset("gas_remaining"));
    try cg.cbnz_w(0, Codegen.exit_helper_err);
    try cg.exit_with(code);
    release_operand(cg, off);
    release_operand(cg, sz);
}

fn try_fold_const_keccak(cg: *const Codegen, offset: u64, bytes: u32) ?u256 {
    const w0 = cg.lookup_mem_const(offset) orelse return null;
    if (bytes == 32) {
        var buf: [32]u8 = undefined;
        primitives.word_to_be(&buf, w0);
        return primitives.b256_to_u256(crypto.keccak.keccak256(&buf));
    }
    if (bytes == 64) {
        const w1 = cg.lookup_mem_const(offset + 32) orelse return null;
        var buf: [64]u8 = undefined;
        primitives.word_to_be(buf[0..32], w0);
        primitives.word_to_be(buf[32..64], w1);
        return primitives.b256_to_u256(crypto.keccak.keccak256(&buf));
    }
    return null;
}

/// Inline 32-byte and 64-byte KECCAK256 via hardware SHA3 helpers without flushing `VStack`.
pub fn keccak(cg: *Codegen, instr: analysis.Instr) Error!void {
    const vs = &cg.vs;
    const e = &cg.e;
    const helper = instr.shape(cg.shapes).helper;
    const size_peek = vs.peek(1) orelse return error.UnsupportedOpcode;
    const fixed = comptime keccak_arm64.supported;
    if (!fixed) return cg.ctx_call(helper, null, 2, 1);
    const const_bytes: ?u32 = if (size_peek == .const_u256) blk: {
        if (size_peek.const_u256 == 32 or size_peek.const_u256 == 64) {
            break :blk @intCast(size_peek.const_u256);
        }
        return cg.ctx_call(helper, null, 2, 1);
    } else null;
    const offset = try offset_of(cg, try cg.pop_val());
    const size_val = try cg.pop_val();
    if (const_bytes) |cb| {
        if (mem_in_bounds(cg, offset, cb, ctx_offset("memory_len"))) {
            if (try_fold_const_keccak(cg, @intCast(offset.constant), cb)) |digest| {
                try cg.charge_gas(6 * (cb / 32));
                return vs.push_const(digest);
            }
        }
    }
    const size_limbs: ?Limbs = if (const_bytes == null) try vs.to_regs(size_val) else null;
    const dest = try vs.alloc4();
    const bytes: u32 = const_bytes orelse 32;
    const skip_check = const_bytes != null and
        mem_in_bounds(cg, offset, bytes, ctx_offset("memory_len"));
    const slow: Label = if (skip_check) 0 else try cg.new_label();
    const done: Label = if (skip_check) 0 else try cg.new_label();
    if (size_limbs) |sl| {
        const hi = try or_limbs(cg, &.{ sl[1], sl[2], sl[3] });
        if (hi != zr) try cg.cbnz(hi, slow);
        try e.cmp_imm(sl[0], 32);
        try cg.bcond(.ne, slow);
    }
    if (!skip_check) try bounds_check(cg, offset, bytes, ctx_offset("memory_len"), slow);
    try cg.charge_gas(6 * (bytes / 32));
    try address(cg, offset, ctx_offset("memory_ptr"));
    const fixed_off = if (bytes == 32)
        helper_offset("keccak_word_32")
    else
        helper_offset("keccak_word_64");
    try e.ldr(R.call, R.helpers, fixed_off);
    const live_mask = keccak_live_mask(vs, dest);
    try park_masked(cg, live_mask, false);
    try e.mov(0, T.b);
    try e.add_imm(1, a64.sp, codegen.keccak_buf);
    try e.blr(R.call);
    try park_masked(cg, live_mask, true);
    try e.ldp(dest[0], dest[1], a64.sp, codegen.keccak_buf, .offset);
    try e.ldp(dest[2], dest[3], a64.sp, codegen.keccak_buf + 16, .offset);
    release_operand(cg, offset);
    if (size_limbs) |sl| vs.release(sl);
    if (!skip_check) {
        const size_op: Operand = if (size_limbs) |sl| .{ .limbs = sl } else .{ .constant = bytes };
        try cg.slows.append(cg.allocator, .{
            .kind = .keccak,
            .helper = helper,
            .entry = slow,
            .done = done,
            .count = 2,
            .operands = .{ offset, size_op, .{ .constant = 0 } },
            .dest = dest,
            .top_home = vs.home(vs.len() + 1),
        });
        cg.bind(done);
    }
    try vs.push_limbs(dest);
}

fn emit_mul_signed64(
    cg: *Codegen,
    a: Limbs,
    b: Limbs,
    dest: Limbs,
    full: Label,
) Error!void {
    const e = &cg.e;
    try e.asr_imm(T.a, a[0], 63);
    try e.cmp(a[1], T.a);
    try e.ccmp(a[2], T.a, 0, .eq);
    try e.ccmp(a[3], T.a, 0, .eq);
    try cg.bcond(.ne, full);
    try e.asr_imm(T.a, b[0], 63);
    try e.cmp(b[1], T.a);
    try e.ccmp(b[2], T.a, 0, .eq);
    try e.ccmp(b[3], T.a, 0, .eq);
    try cg.bcond(.ne, full);
    try e.mul(dest[0], a[0], b[0]);
    try e.smulh(dest[1], a[0], b[0]);
    try e.asr_imm(dest[2], dest[1], 63);
    try e.mov(dest[3], dest[2]);
}

/// Runtime narrow-operand (u64x64, 1x4, signed i64x64) fast paths for 256-bit MUL.
pub fn mul_wide(cg: *Codegen, a_val: VVal, b_val: VVal) Error!void {
    const vs = &cg.vs;
    const e = &cg.e;
    const a = try vs.to_regs(a_val);
    const b = try vs.to_regs(b_val);
    const dest = try vs.alloc4();
    const try_b = try cg.new_label();
    const try_a = try cg.new_label();
    const try_signed = try cg.new_label();
    const full = try cg.new_label();
    const done = try cg.new_label();
    const hb = try or_limbs(cg, &.{ b[1], b[2], b[3] });
    if (hb != zr) try cg.cbnz(hb, try_a);
    const ha_b = try or_limbs(cg, &.{ a[1], a[2], a[3] });
    if (ha_b != zr) try cg.cbnz(ha_b, try_b);
    try e.mul(dest[0], a[0], b[0]);
    try e.umulh(dest[1], a[0], b[0]);
    try e.movz(dest[2], 0, 0);
    try e.movz(dest[3], 0, 0);
    try cg.b(done);
    cg.bind(try_b);
    try lower.mul_1x4_into(vs, dest, b[0], a);
    try cg.b(done);
    cg.bind(try_a);
    const ha = try or_limbs(cg, &.{ a[1], a[2], a[3] });
    if (ha != zr) try cg.cbnz(ha, try_signed);
    try lower.mul_1x4_into(vs, dest, a[0], b);
    try cg.b(done);
    cg.bind(try_signed);
    try emit_mul_signed64(cg, a, b, dest, full);
    try cg.b(done);
    cg.bind(full);
    try lower.mul_into(vs, dest, a, b);
    cg.bind(done);
    vs.release(a);
    vs.release(b);
    try vs.push_limbs(dest);
}

/// One branchless Moller-Granlund 2-by-1 division step in AArch64 registers.
fn emit_preinv_step(
    e: *a64.Emitter,
    rem_reg: Reg,
    ui_reg: Reg,
    d_reg: Reg,
    d_inv_reg: Reg,
    q_out: ?Reg,
) Error!void {
    try e.umulh(T.a, rem_reg, d_inv_reg);
    try e.mul(T.b, rem_reg, d_inv_reg);
    try e.adds(T.b, T.b, ui_reg);
    try e.adc(T.a, T.a, rem_reg);
    try e.add_imm(T.a, T.a, 1);
    try e.msub(T.c, T.a, d_reg, ui_reg);
    try e.cmp(T.c, T.b);
    if (q_out != null) {
        try e.sub_imm(T.d, T.a, 1);
        try e.csel(T.a, T.d, T.a, .hi);
    }
    try e.add(T.d, T.c, d_reg);
    try e.csel(T.c, T.d, T.c, .hi);
    try e.cmp(T.c, d_reg);
    if (q_out) |q| {
        try e.add_imm(T.d, T.a, 1);
        try e.csel(q, T.d, T.a, .hs);
    }
    try e.sub(T.d, T.c, d_reg);
    try e.csel(rem_reg, T.d, T.c, .hs);
}

/// Inline 256-bit divided by constant u64 via precomputed Moller-Granlund reciprocal.
fn div_mod_const_u64(cg: *Codegen, dividend: VVal, constant: u64, modulo: bool) Error!void {
    const vs = &cg.vs;
    const e = &cg.e;
    const a = try vs.to_regs(dividend);
    errdefer vs.release(a);
    const s: u6 = @intCast(@clz(constant));
    const d: u64 = constant << s;
    const d_inv: u64 = @intCast(((@as(u128, ~d) << 64) | std.math.maxInt(u64)) / d);
    const d_reg = try vs.alloc();
    errdefer vs.release_reg(d_reg);
    const d_inv_reg = try vs.alloc();
    errdefer vs.release_reg(d_inv_reg);
    const rem_reg = try vs.alloc();
    errdefer vs.release_reg(rem_reg);
    const ui_reg: Reg = if (s > 0) try vs.alloc() else zr;
    errdefer if (ui_reg != zr) vs.release_reg(ui_reg);
    try e.mov_imm64(d_reg, d);
    try e.mov_imm64(d_inv_reg, d_inv);
    if (s == 0 or a[3] == zr) {
        try e.movz(rem_reg, 0, 0);
    } else {
        try e.lsr_imm(rem_reg, a[3], @intCast(64 - @as(u7, s)));
    }
    var dest: Limbs = vstack.zero_limbs;
    errdefer vs.release(dest);
    if (!modulo) dest = try vs.alloc4();
    var step: usize = 4;
    while (step > 0) {
        step -= 1;
        const ui = try shifted_div_limb(e, a, step, s, ui_reg);
        try emit_preinv_step(e, rem_reg, ui, d_reg, d_inv_reg, if (modulo) null else dest[step]);
    }
    if (ui_reg != zr) vs.release_reg(ui_reg);
    vs.release_reg(d_inv_reg);
    vs.release_reg(d_reg);
    vs.release(a);
    if (modulo) {
        if (s > 0) try e.lsr_imm(rem_reg, rem_reg, s);
        return vs.push(.{ .reg64 = rem_reg });
    }
    vs.release_reg(rem_reg);
    return vs.push_limbs(dest);
}

fn emit_div_u31_limb(
    e: *a64.Emitter,
    x: Reg,
    m_reg: Reg,
    shift: u6,
    c_reg: Reg,
    q_out: ?Reg,
    r_out: ?Reg,
) Error!void {
    if (x == zr) {
        if (q_out) |q| try e.movz(q, 0, 0);
        if (r_out) |r| try e.movz(r, 0, 0);
        return;
    }
    const q_dst = q_out orelse T.a;
    try e.umulh(T.a, x, m_reg);
    try e.sub(T.b, x, T.a);
    try e.add_lsr(T.a, T.a, T.b, 1);
    const q_tmp = if (r_out != null and q_dst == x) T.a else q_dst;
    if (shift == 0) {
        if (q_tmp != T.a) try e.mov(q_tmp, T.a);
    } else {
        try e.lsr_imm(q_tmp, T.a, shift);
    }
    if (r_out) |r| try e.msub(r, q_tmp, c_reg, x);
    if (q_tmp != q_dst) try e.mov(q_dst, q_tmp);
}

fn emit_add_u128_at(e: *a64.Emitter, dest: Limbs, start: usize, lo: Reg, hi: Reg) Error!void {
    switch (start) {
        0 => {
            try e.adds(dest[0], dest[0], lo);
            try e.adcs(dest[1], dest[1], hi);
            try e.adcs(dest[2], dest[2], zr);
            try e.adc(dest[3], dest[3], zr);
        },
        1 => {
            try e.adds(dest[1], dest[1], lo);
            try e.adcs(dest[2], dest[2], hi);
            try e.adc(dest[3], dest[3], zr);
        },
        else => {
            try e.adds(dest[2], dest[2], lo);
            try e.adc(dest[3], dest[3], hi);
        },
    }
}

const DivU31Params = struct {
    m_lo: u64,
    shift: u6,
    q_b: u64,
    r1: u64,
    k2: u64,
    r2: u64,
    k3: u64,
    r3: u64,
};

fn div_u31_params(c: u64) DivU31Params {
    const l: u7 = @intCast(64 - @clz(c - 1));
    const m_full = ((@as(u128, 1) << (64 + l)) + c - 1) / c;
    const base: u128 = @as(u128, 1) << 64;
    const r1: u64 = @intCast(base % c);
    const r1_sq = r1 * r1;
    const r2 = r1_sq % c;
    const r2_r1 = r2 * r1;
    return .{
        .m_lo = @truncate(m_full),
        .shift = @intCast(l - 1),
        .q_b = @intCast(base / c),
        .r1 = r1,
        .k2 = r1_sq / c,
        .r2 = r2,
        .k3 = r2_r1 / c,
        .r3 = r2_r1 % c,
    };
}

fn mod_const_u31(cg: *Codegen, dividend: VVal, c: u64, p: DivU31Params) Error!void {
    const vs = &cg.vs;
    const e = &cg.e;
    const a = try vs.to_regs(dividend);
    errdefer vs.release(a);
    const m_reg = try vs.alloc();
    errdefer vs.release_reg(m_reg);
    const c_reg = try vs.alloc();
    errdefer vs.release_reg(c_reg);
    const u0_reg = try vs.alloc();
    errdefer vs.release_reg(u0_reg);
    try e.mov_imm64(m_reg, p.m_lo);
    try e.mov_imm64(c_reg, c);
    try emit_div_u31_limb(e, a[0], m_reg, p.shift, c_reg, null, u0_reg);
    const rs = [3]u64{ p.r1, p.r2, p.r3 };
    for (0..3) |i| {
        if (a[i + 1] == zr or rs[i] == 0) continue;
        try emit_div_u31_limb(e, a[i + 1], m_reg, p.shift, c_reg, null, T.c);
        try e.mov_imm64(T.d, rs[i]);
        try e.madd(u0_reg, T.c, T.d, u0_reg);
    }
    vs.release(a);
    try emit_div_u31_limb(e, u0_reg, m_reg, p.shift, c_reg, null, u0_reg);
    vs.release_reg(c_reg);
    vs.release_reg(m_reg);
    return vs.push(.{ .reg64 = u0_reg });
}

fn emit_div_u31_combine(
    e: *a64.Emitter,
    dest: Limbs,
    p: DivU31Params,
    r1_reg: Reg,
    r2_reg: Reg,
    r3_reg: Reg,
    u0_reg: Reg,
    c_reg: Reg,
    m_reg: Reg,
) Error!void {
    try e.mov_imm64(m_reg, p.q_b);
    if (p.k2 != 0) {
        try e.mov_imm64(T.d, p.k2);
        try e.madd(u0_reg, r2_reg, T.d, u0_reg);
        try e.mul(c_reg, r3_reg, T.d);
    } else {
        try e.movz(c_reg, 0, 0);
    }
    if (p.k3 != 0) {
        try e.mov_imm64(T.d, p.k3);
        try e.madd(u0_reg, r3_reg, T.d, u0_reg);
    }
    try emit_add_u128_at(e, dest, 0, u0_reg, c_reg);
    try e.mov_imm64(T.d, p.r1);
    try e.madd(r1_reg, r2_reg, T.d, r1_reg);
    try e.madd(r2_reg, r3_reg, T.d, r2_reg);
    if (p.r2 != 0) {
        try e.mov_imm64(T.d, p.r2);
        try e.madd(r1_reg, r3_reg, T.d, r1_reg);
    }
    for ([3]Reg{ r1_reg, r2_reg, r3_reg }, 0..) |u_reg, start| {
        try e.mul(T.a, u_reg, m_reg);
        try e.umulh(T.b, u_reg, m_reg);
        try emit_add_u128_at(e, dest, start, T.a, T.b);
    }
}

/// Zero-serial-dependency parallel 256-bit constant division/modulo for `3 <= c <= 2^31 - 1`.
fn div_mod_const_u31(cg: *Codegen, dividend: VVal, c: u64, modulo: bool) Error!void {
    const p = div_u31_params(c);
    if (modulo) return mod_const_u31(cg, dividend, c, p);
    const vs = &cg.vs;
    const e = &cg.e;
    const a = try vs.to_regs(dividend);
    errdefer vs.release(a);
    const m_reg = try vs.alloc();
    errdefer vs.release_reg(m_reg);
    const c_reg = try vs.alloc();
    errdefer vs.release_reg(c_reg);
    const r1_reg = try vs.alloc();
    errdefer vs.release_reg(r1_reg);
    const r2_reg = try vs.alloc();
    errdefer vs.release_reg(r2_reg);
    const r3_reg = try vs.alloc();
    errdefer vs.release_reg(r3_reg);
    const u0_reg = try vs.alloc();
    errdefer vs.release_reg(u0_reg);
    const dest = try vs.alloc4();
    errdefer vs.release(dest);
    try e.mov_imm64(m_reg, p.m_lo);
    try e.mov_imm64(c_reg, c);
    try emit_div_u31_limb(e, a[0], m_reg, p.shift, c_reg, dest[0], u0_reg);
    try emit_div_u31_limb(e, a[1], m_reg, p.shift, c_reg, dest[1], r1_reg);
    try emit_div_u31_limb(e, a[2], m_reg, p.shift, c_reg, dest[2], r2_reg);
    try emit_div_u31_limb(e, a[3], m_reg, p.shift, c_reg, dest[3], r3_reg);
    vs.release(a);
    try e.mov_imm64(T.d, p.r1);
    try e.madd(u0_reg, r1_reg, T.d, u0_reg);
    if (p.r2 != 0) {
        try e.mov_imm64(T.d, p.r2);
        try e.madd(u0_reg, r2_reg, T.d, u0_reg);
    }
    if (p.r3 != 0) {
        try e.mov_imm64(T.d, p.r3);
        try e.madd(u0_reg, r3_reg, T.d, u0_reg);
    }
    try emit_div_u31_limb(e, u0_reg, m_reg, p.shift, c_reg, u0_reg, null);
    try emit_div_u31_combine(e, dest, p, r1_reg, r2_reg, r3_reg, u0_reg, c_reg, m_reg);
    vs.release_reg(u0_reg);
    vs.release_reg(r3_reg);
    vs.release_reg(r2_reg);
    vs.release_reg(r1_reg);
    vs.release_reg(c_reg);
    vs.release_reg(m_reg);
    return vs.push_limbs(dest);
}

const ConstDivPlan = struct {
    shr: u8,
    factors: [3]u64,
    len: u8,
};

fn plan_const_div(c: u256) ?ConstDivPlan {
    if (c < 2) return null;
    const tz: u8 = @intCast(@ctz(c));
    var rem: u256 = c >> @intCast(tz);
    if (rem == 1) return .{ .shr = tz, .factors = .{ 0, 0, 0 }, .len = 0 };
    var out: ConstDivPlan = .{ .shr = tz, .factors = .{ 0, 0, 0 }, .len = 0 };
    const five13: u256 = 1_220_703_125;
    while (rem > std.math.maxInt(u31) and out.len < 2) {
        if (rem % five13 != 0) return null;
        out.factors[out.len] = @intCast(five13);
        out.len += 1;
        rem /= five13;
    }
    if (rem > std.math.maxInt(u31) or rem < 3) return null;
    out.factors[out.len] = @intCast(rem);
    out.len += 1;
    return out;
}

fn emit_u256_shr_const(e: *a64.Emitter, src: Limbs, dest: Limbs, shift: u8) Error!void {
    const w: usize = shift / 64;
    const b: u6 = @intCast(shift % 64);
    for (0..4) |k| {
        const lo = if (k + w < 4) src[k + w] else zr;
        const hi = if (b != 0 and k + w + 1 < 4) src[k + w + 1] else zr;
        if (lo == zr and hi == zr) {
            try e.movz(dest[k], 0, 0);
        } else if (b == 0) {
            if (dest[k] != lo) try e.mov(dest[k], lo);
        } else if (hi == zr) {
            try e.lsr_imm(dest[k], lo, b);
        } else if (lo == zr) {
            try e.lsl_imm(dest[k], hi, @intCast(64 - @as(u7, b)));
        } else {
            try e.extr(dest[k], hi, lo, b);
        }
    }
}

fn emit_u256_abs_neg(e: *a64.Emitter, src: Limbs, dest: Limbs, sign: Reg, bit: Reg) Error!void {
    for (0..4) |k| try e.eor(dest[k], src[k], sign);
    try e.adds(dest[0], dest[0], bit);
    try e.adcs(dest[1], dest[1], zr);
    try e.adcs(dest[2], dest[2], zr);
    try e.adc(dest[3], dest[3], zr);
}

fn emit_div_u31_inplace(cg: *Codegen, dest: Limbs, factors: []const u64) Error!void {
    const vs = &cg.vs;
    const e = &cg.e;
    const m_reg = try vs.alloc();
    if (factors.len == 0) return;
    std.debug.assert(factors.len <= 3);
    const c_reg = try vs.alloc();
    errdefer vs.release_reg(c_reg);
    const r1_reg = try vs.alloc();
    errdefer vs.release_reg(r1_reg);
    const r2_reg = try vs.alloc();
    errdefer vs.release_reg(r2_reg);
    const r3_reg = try vs.alloc();
    errdefer vs.release_reg(r3_reg);
    const u0_reg = try vs.alloc();
    errdefer vs.release_reg(u0_reg);
    for (factors) |c| {
        const p = div_u31_params(c);
        try e.mov_imm64(m_reg, p.m_lo);
        try e.mov_imm64(c_reg, c);
        try emit_div_u31_limb(e, dest[0], m_reg, p.shift, c_reg, dest[0], u0_reg);
        try emit_div_u31_limb(e, dest[1], m_reg, p.shift, c_reg, dest[1], r1_reg);
        try emit_div_u31_limb(e, dest[2], m_reg, p.shift, c_reg, dest[2], r2_reg);
        try emit_div_u31_limb(e, dest[3], m_reg, p.shift, c_reg, dest[3], r3_reg);
        try e.mov_imm64(T.d, p.r1);
        try e.madd(u0_reg, r1_reg, T.d, u0_reg);
        if (p.r2 != 0) {
            try e.mov_imm64(T.d, p.r2);
            try e.madd(u0_reg, r2_reg, T.d, u0_reg);
        }
        if (p.r3 != 0) {
            try e.mov_imm64(T.d, p.r3);
            try e.madd(u0_reg, r3_reg, T.d, u0_reg);
        }
        try emit_div_u31_limb(e, u0_reg, m_reg, p.shift, c_reg, u0_reg, null);
        try emit_div_u31_combine(e, dest, p, r1_reg, r2_reg, r3_reg, u0_reg, c_reg, m_reg);
    }
    vs.release_reg(u0_reg);
    vs.release_reg(r3_reg);
    vs.release_reg(r2_reg);
    vs.release_reg(r1_reg);
    vs.release_reg(c_reg);
    vs.release_reg(m_reg);
}

fn div_const_plan(cg: *Codegen, dividend: VVal, plan: ConstDivPlan) Error!void {
    const vs = &cg.vs;
    const e = &cg.e;
    const a = try vs.to_regs(dividend);
    const dest = try vs.alloc4();
    if (plan.shr > 0) {
        try emit_u256_shr_const(e, a, dest, plan.shr);
    } else {
        for (0..4) |k| try e.mov(dest[k], a[k]);
    }
    vs.release(a);
    try emit_div_u31_inplace(cg, dest, plan.factors[0..plan.len]);
    return vs.push_limbs(dest);
}

fn signed_div_const_plan(cg: *Codegen, dividend: VVal, plan: ConstDivPlan) Error!void {
    const vs = &cg.vs;
    const e = &cg.e;
    const a = try vs.to_regs(dividend);
    const dest = try vs.alloc4();
    const sign = try vs.alloc();
    try e.asr_imm(sign, a[3], 63);
    try e.lsr_imm(T.a, a[3], 63);
    try emit_u256_abs_neg(e, a, dest, sign, T.a);
    vs.release(a);
    if (plan.shr > 0) try emit_u256_shr_const(e, dest, dest, plan.shr);
    try emit_div_u31_inplace(cg, dest, plan.factors[0..plan.len]);
    try e.lsr_imm(T.a, sign, 63);
    try emit_u256_abs_neg(e, dest, dest, sign, T.a);
    vs.release_reg(sign);
    return vs.push_limbs(dest);
}

fn shifted_div_limb(e: *a64.Emitter, a: Limbs, step: usize, s: u6, ui_reg: Reg) Error!Reg {
    if (s == 0) return a[step];
    const hi = a[step];
    const lo = if (step > 0) a[step - 1] else zr;
    if (hi == zr and lo == zr) return zr;
    if (lo == zr) {
        try e.lsl_imm(ui_reg, hi, s);
    } else if (hi == zr) {
        try e.lsr_imm(ui_reg, lo, @intCast(64 - @as(u7, s)));
    } else {
        try e.extr(ui_reg, hi, lo, @intCast(64 - @as(u7, s)));
    }
    return ui_reg;
}

fn div_mod_narrow_u31(cg: *Codegen, dividend: VVal, c: u64, modulo: bool) Error!void {
    const vs = &cg.vs;
    const e = &cg.e;
    const p = div_u31_params(c);
    const a = try vs.to_regs(dividend);
    const out = try vs.alloc();
    try e.mov_imm64(T.c, p.m_lo);
    if (modulo) try e.mov_imm64(T.d, c);
    try emit_div_u31_limb(
        e,
        a[0],
        T.c,
        p.shift,
        T.d,
        if (modulo) null else out,
        if (modulo) out else null,
    );
    vs.release(a);
    return vs.push(.{ .reg64 = out });
}

fn append_binary_slow(
    cg: *Codegen,
    instr: analysis.Instr,
    slow: Label,
    done: Label,
    lhs: Operand,
    rhs: Operand,
    dest: Limbs,
) Error!void {
    try cg.slows.append(cg.allocator, .{
        .kind = .binary,
        .helper = instr.shape(cg.shapes).helper,
        .entry = slow,
        .done = done,
        .count = 2,
        .operands = .{ lhs, rhs, .{ .constant = 0 } },
        .dest = dest,
        .top_home = cg.vs.home(cg.vs.len() + 1),
        .live_mask = keccak_live_mask(&cg.vs, dest),
        .is_sdiv = instr.op_byte == 0x05,
        .is_div = instr.op_byte == 0x04,
    });
}

const MulOther = union(enum) { constant: u256, stack_id: u32 };

fn match_mul_other(
    cg: *const Codegen,
    dividend_entry: vstack.Entry,
    divisor_entry: vstack.Entry,
    stack_limit: usize,
) ?MulOther {
    const lm = cg.last_mul;
    if (dividend_entry.id == 0 or dividend_entry.id != lm.prod_id) return null;
    const cand: MulOther = if (divisor_entry.id != 0 and divisor_entry.id == lm.lhs_id) blk: {
        break :blk if (lm.rhs_const) |c| .{ .constant = c } else .{ .stack_id = lm.rhs_id };
    } else if (divisor_entry.id != 0 and divisor_entry.id == lm.rhs_id) blk: {
        break :blk if (lm.lhs_const) |c| .{ .constant = c } else .{ .stack_id = lm.lhs_id };
    } else if (divisor_entry.val == .const_u256) blk: {
        const c = divisor_entry.val.const_u256;
        if (lm.lhs_const != null and lm.lhs_const.? == c) {
            break :blk if (lm.rhs_const) |rc| .{ .constant = rc } else .{ .stack_id = lm.rhs_id };
        } else if (lm.rhs_const != null and lm.rhs_const.? == c) {
            break :blk if (lm.lhs_const) |lc| .{ .constant = lc } else .{ .stack_id = lm.lhs_id };
        } else return null;
    } else return null;
    switch (cand) {
        .constant => return cand,
        .stack_id => |id| {
            if (id == 0) return null;
            for (cg.vs.items.items[0..stack_limit]) |entry| {
                if (entry.id == id) return cand;
            }
            return null;
        },
    }
}

fn retain_mul_other(vs: *vstack.VStack, other: MulOther) Error!?VVal {
    return switch (other) {
        .constant => |c| .{ .const_u256 = c },
        .stack_id => |id| try vs.find_and_retain(id),
    };
}

fn try_checked_mul_div(
    cg: *Codegen,
    instr: analysis.Instr,
    dividend_entry: vstack.Entry,
    divisor_entry: vstack.Entry,
) Error!bool {
    const vs = &cg.vs;
    const e = &cg.e;
    const other_match = match_mul_other(cg, dividend_entry, divisor_entry, vs.len()) orelse
        return false;
    const div_const: ?u256 = if (divisor_entry.val == .const_u256)
        divisor_entry.val.const_u256
    else
        null;
    if (div_const) |c| {
        if (c == 0 or c > std.math.maxInt(u128)) return false;
    }
    const other_val = try retain_mul_other(vs, other_match) orelse return false;
    if (other_val == .const_u256 and other_val.const_u256 > (@as(u256, 1) << 192) - 1) {
        return false;
    }
    const p = try vs.to_regs(dividend_entry.val);
    const b = try vs.to_regs(other_val);
    const dest = try vs.alloc4();
    const slow = try cg.new_label();
    const done = try cg.new_label();
    if (div_const) |c| {
        const hi = if (c <= std.math.maxInt(u64)) b[3] else try or_limbs(cg, &.{ b[2], b[3] });
        if (hi != zr) try cg.cbnz(hi, slow);
        for (0..4) |k| {
            if (b[k] == zr) try e.movz(dest[k], 0, 0) else try e.mov(dest[k], b[k]);
        }
        vs.release(p);
        vs.release(b);
        try append_binary_slow(cg, instr, slow, done, .{ .limbs = p }, .{ .constant = c }, dest);
    } else {
        const a = try vs.to_regs(divisor_entry.val);
        const hi = try or_limbs(cg, &.{ a[2], a[3], b[3] });
        if (hi != zr) try cg.cbnz(hi, slow);
        if (a[1] != zr and b[2] != zr) {
            const ok_wide = try cg.new_label();
            try cg.cbz(b[2], ok_wide);
            try cg.cbnz(a[1], slow);
            cg.bind(ok_wide);
        }
        const a_nz = try or_limbs(cg, &.{ a[0], a[1] });
        if (a_nz == zr) {
            for (dest) |r| try e.movz(r, 0, 0);
        } else {
            try e.cmp(a_nz, zr);
            for (0..3) |k| try e.csel(dest[k], zr, b[k], .eq);
            try e.movz(dest[3], 0, 0);
        }
        vs.release(p);
        vs.release(a);
        vs.release(b);
        try append_binary_slow(cg, instr, slow, done, .{ .limbs = p }, .{ .limbs = a }, dest);
    }
    cg.bind(done);
    try vs.push_limbs(dest);
    return true;
}

pub fn div_mod(cg: *Codegen, instr: analysis.Instr) Error!void {
    const vs = &cg.vs;
    const modulo = instr.op_byte == 0x06;
    const dividend_entry = try cg.pop_entry();
    const divisor_entry = try cg.pop_entry();
    const dividend = dividend_entry.val;
    const divisor = divisor_entry.val;
    if (dividend == .const_u256 and divisor == .const_u256) {
        const folded = lower.fold(instr.op_byte, dividend.const_u256, divisor.const_u256) orelse
            return error.UnsupportedOpcode;
        return vs.push_const(folded);
    }
    if (divisor == .const_u256) {
        const c = divisor.const_u256;
        if (c == 0) {
            vs.release_val(dividend);
            return vs.push_const(0);
        }
        if (!modulo) {
            if (try try_checked_mul_div(cg, instr, dividend_entry, divisor_entry)) return;
        }
        if (ops.power_of_two(c)) |shift| {
            const limbs = try vs.to_regs(dividend);
            const out = if (modulo)
                try lower.and_const(vs, limbs, c - 1)
            else
                try lower.shr_const(vs, limbs, shift);
            vs.release(limbs);
            return vs.push_limbs(out);
        }
        if (c >= 3 and c <= std.math.maxInt(u31)) {
            if (!dividend.is_narrow()) {
                return div_mod_const_u31(cg, dividend, @intCast(c), modulo);
            }
            return div_mod_narrow_u31(cg, dividend, @intCast(c), modulo);
        }
        if (!modulo and !dividend.is_narrow()) {
            if (plan_const_div(c)) |plan| return div_const_plan(cg, dividend, plan);
        }
        if (c <= std.math.maxInt(u64) and !dividend.is_narrow()) {
            return div_mod_const_u64(cg, dividend, @intCast(c), modulo);
        }
    }
    if (!modulo) {
        if (try try_checked_mul_div(cg, instr, dividend_entry, divisor_entry)) return;
    }
    const nonzero = divisor == .const_u256;
    const narrow = dividend.is_narrow() and divisor.is_narrow();
    const a = try vs.to_regs(dividend);
    const d = try vs.to_regs(divisor);
    if (narrow) {
        const out = try lower.div_mod64(vs, a[0], d[0], modulo, nonzero);
        vs.release(a);
        vs.release(d);
        return vs.push_limbs(out);
    }
    const dest = try vs.alloc4();
    const slow = try cg.new_label();
    const done = try cg.new_label();
    const high = try or_limbs(cg, &.{ a[1], a[2], a[3], d[1], d[2], d[3] });
    if (high != zr) try cg.cbnz(high, slow);
    try lower.div_mod64_into(vs, dest[0], a[0], d[0], modulo, nonzero);
    for (dest[1..]) |reg| try cg.e.movz(reg, 0, 0);
    vs.release(a);
    vs.release(d);
    try append_binary_slow(cg, instr, slow, done, .{ .limbs = a }, .{ .limbs = d }, dest);
    cg.bind(done);
    try vs.push_limbs(dest);
}

fn check_const_i64(value: u256) bool {
    const signed: i256 = @bitCast(value);
    return signed >= std.math.minInt(i64) and signed <= std.math.maxInt(i64);
}

fn check_signed64(cg: *Codegen, val: VVal, limbs: Limbs, slow: Label) Error!void {
    if (val == .const_u256) return;
    const e = &cg.e;
    try e.asr_imm(T.a, limbs[0], 63);
    try e.cmp(limbs[1], T.a);
    try e.ccmp(limbs[2], T.a, 0, .eq);
    try e.ccmp(limbs[3], T.a, 0, .eq);
    try cg.bcond(.ne, slow);
}

fn check_signed128(cg: *Codegen, limbs: Limbs, slow: Label) Error!void {
    const e = &cg.e;
    if (limbs[1] == zr and limbs[2] == zr and limbs[3] == zr) return;
    if (limbs[1] == zr) {
        const hi = try or_limbs(cg, &.{ limbs[2], limbs[3] });
        if (hi != zr) try cg.cbnz(hi, slow);
        return;
    }
    try e.asr_imm(T.a, limbs[1], 63);
    try e.cmp(limbs[2], T.a);
    try e.ccmp(limbs[3], T.a, 0, .eq);
    try cg.bcond(.ne, slow);
}

fn check_const_i128(value: u256) bool {
    const signed: i256 = @bitCast(value);
    return signed >= std.math.minInt(i128) and signed <= std.math.maxInt(i128);
}

fn try_checked_mul_sdiv(
    cg: *Codegen,
    instr: analysis.Instr,
    dividend_entry: vstack.Entry,
    divisor_entry: vstack.Entry,
) Error!bool {
    const vs = &cg.vs;
    const e = &cg.e;
    const other_match = match_mul_other(cg, dividend_entry, divisor_entry, vs.len()) orelse
        return false;
    const div_const: ?u256 = if (divisor_entry.val == .const_u256)
        divisor_entry.val.const_u256
    else
        null;
    if (div_const) |c| {
        if (c == 0 or !check_const_i128(c)) return false;
    }
    const other_val = try retain_mul_other(vs, other_match) orelse return false;
    if (other_val == .const_u256 and !check_const_i128(other_val.const_u256)) return false;
    const p = try vs.to_regs(dividend_entry.val);
    const b = try vs.to_regs(other_val);
    const dest = try vs.alloc4();
    const slow = try cg.new_label();
    const done = try cg.new_label();
    if (other_val != .const_u256) try check_signed128(cg, b, slow);
    if (div_const) |c| {
        for (0..4) |k| {
            if (b[k] == zr) try e.movz(dest[k], 0, 0) else try e.mov(dest[k], b[k]);
        }
        vs.release(p);
        vs.release(b);
        try append_binary_slow(cg, instr, slow, done, .{ .limbs = p }, .{ .constant = c }, dest);
    } else {
        const a = try vs.to_regs(divisor_entry.val);
        try check_signed128(cg, a, slow);
        const a_nz = try or_limbs(cg, &.{ a[0], a[1] });
        if (a_nz == zr) {
            for (dest) |r| try e.movz(r, 0, 0);
        } else {
            try e.cmp(a_nz, zr);
            for (0..4) |k| try e.csel(dest[k], zr, b[k], .eq);
        }
        vs.release(p);
        vs.release(a);
        vs.release(b);
        try append_binary_slow(cg, instr, slow, done, .{ .limbs = p }, .{ .limbs = a }, dest);
    }
    cg.bind(done);
    try vs.push_limbs(dest);
    return true;
}

const SignedDivMagic = struct {
    m: i64,
    shift: u6,
    add_self: bool,
};

fn signed_div_magic(d: u64) SignedDivMagic {
    const two63: u128 = @as(u128, 1) << 63;
    const anc: u128 = two63 - 1 - (two63 % d);
    var p: u7 = 63;
    var q1: u128 = two63 / anc;
    var r1: u128 = two63 - q1 * anc;
    var q2: u128 = two63 / d;
    var r2: u128 = two63 - q2 * d;
    while (true) {
        p += 1;
        q1 *= 2;
        r1 *= 2;
        if (r1 >= anc) {
            q1 += 1;
            r1 -= anc;
        }
        q2 *= 2;
        r2 *= 2;
        if (r2 >= d) {
            q2 += 1;
            r2 -= d;
        }
        const delta: u128 = d - r2;
        if (q1 > delta or (q1 == delta and r1 != 0)) break;
    }
    const m_u: u128 = q2 + 1;
    return .{
        .m = @bitCast(@as(u64, @truncate(m_u))),
        .shift = @intCast(p - 64),
        .add_self = m_u >= two63,
    };
}

fn emit_sdiv_const_i64(e: *a64.Emitter, a0: Reg, d: u64, dst: Reg, modulo: bool) Error!void {
    const q_reg = if (modulo) T.c else dst;
    if (ops.power_of_two(d)) |shift| {
        const k: u6 = @intCast(shift);
        try e.asr_imm(T.a, a0, 63);
        try e.add_lsr(T.b, a0, T.a, @intCast(64 - @as(u7, k)));
        try e.asr_imm(q_reg, T.b, k);
        if (modulo) {
            try e.lsl_imm(T.a, q_reg, k);
            try e.sub(dst, a0, T.a);
        }
        return;
    }
    const magic = signed_div_magic(d);
    try e.mov_imm64(T.b, @bitCast(magic.m));
    try e.smulh(T.a, a0, T.b);
    if (magic.add_self) try e.add(T.a, T.a, a0);
    if (magic.shift > 0) try e.asr_imm(T.a, T.a, magic.shift);
    try e.add_lsr(q_reg, T.a, a0, 63);
    if (modulo) {
        try e.mov_imm64(T.a, d);
        try e.msub(dst, q_reg, T.a, a0);
    }
}

fn signed_div_mod_const_pos(
    cg: *Codegen,
    instr: analysis.Instr,
    dividend: VVal,
    d: u64,
    modulo: bool,
) Error!void {
    const vs = &cg.vs;
    const e = &cg.e;
    if (d == 1) {
        if (modulo) {
            vs.release_val(dividend);
            return vs.push_const(0);
        }
        return vs.push(dividend);
    }
    const a = try vs.to_regs(dividend);
    const dest = try vs.alloc4();
    const slow = try cg.new_label();
    const done = try cg.new_label();
    try check_signed64(cg, dividend, a, slow);
    try emit_sdiv_const_i64(e, a[0], d, dest[0], modulo);
    try e.asr_imm(dest[1], dest[0], 63);
    try e.mov(dest[2], dest[1]);
    try e.mov(dest[3], dest[1]);
    vs.release(a);
    try append_binary_slow(cg, instr, slow, done, .{ .limbs = a }, .{ .constant = d }, dest);
    cg.bind(done);
    try vs.push_limbs(dest);
}

fn try_signed_div_mod_const(
    cg: *Codegen,
    instr: analysis.Instr,
    dividend: VVal,
    c: u256,
    modulo: bool,
) Error!bool {
    if (c == 0) {
        _ = try cg.pop_val();
        _ = try cg.pop_val();
        cg.vs.release_val(dividend);
        try cg.vs.push_const(0);
        return true;
    }
    if (c == 1) {
        _ = try cg.pop_val();
        _ = try cg.pop_val();
        if (modulo) {
            cg.vs.release_val(dividend);
            try cg.vs.push_const(0);
        } else {
            try cg.vs.push(dividend);
        }
        return true;
    }
    if (!modulo and c < (@as(u256, 1) << 255)) {
        if (dividend.is_narrow() and c >= 3 and c <= std.math.maxInt(u31)) {
            _ = try cg.pop_val();
            _ = try cg.pop_val();
            try div_mod_narrow_u31(cg, dividend, @intCast(c), false);
            return true;
        }
        if (!dividend.is_narrow()) {
            if (plan_const_div(c)) |plan| {
                _ = try cg.pop_val();
                _ = try cg.pop_val();
                try signed_div_const_plan(cg, dividend, plan);
                return true;
            }
        }
    }
    if (c <= std.math.maxInt(i64)) {
        _ = try cg.pop_val();
        _ = try cg.pop_val();
        try signed_div_mod_const_pos(cg, instr, dividend, @intCast(c), modulo);
        return true;
    }
    return false;
}

pub fn signed_div_mod(cg: *Codegen, instr: analysis.Instr) Error!void {
    const vs = &cg.vs;
    const e = &cg.e;
    const modulo = instr.op_byte == 0x07;
    const dividend = vs.peek(0) orelse return error.UnsupportedOpcode;
    const divisor = vs.peek(1) orelse return error.UnsupportedOpcode;
    if (!modulo and dividend != .const_u256 and vs.len() >= 2) {
        const divd_e = vstack.Entry{ .val = dividend, .synced = false, .id = vs.peek_id(0) };
        const divr_e = vstack.Entry{ .val = divisor, .synced = false, .id = vs.peek_id(1) };
        const div_ok = divisor != .const_u256 or
            (divisor.const_u256 != 0 and check_const_i128(divisor.const_u256));
        if (div_ok) {
            if (match_mul_other(cg, divd_e, divr_e, vs.len() - 2)) |m| {
                const other_ok = m != .constant or check_const_i128(m.constant);
                if (other_ok) {
                    const dividend_entry = try cg.pop_entry();
                    const divisor_entry = try cg.pop_entry();
                    if (try try_checked_mul_sdiv(cg, instr, dividend_entry, divisor_entry)) return;
                    unreachable;
                }
            }
        }
    }
    if (dividend != .const_u256 and divisor == .const_u256) {
        if (try try_signed_div_mod_const(cg, instr, dividend, divisor.const_u256, modulo)) return;
    }
    const min_i64: u256 = @bitCast(@as(i256, std.math.minInt(i64)));
    const a_ok = dividend != .const_u256 or
        (check_const_i64(dividend.const_u256) and dividend.const_u256 != min_i64);
    const d_ok = divisor != .const_u256 or
        (check_const_i64(divisor.const_u256) and divisor.const_u256 != 0);
    if (!a_ok or !d_ok or (dividend == .const_u256 and divisor == .const_u256)) {
        return ops.pure_helper(cg, instr);
    }
    const dividend_entry = try cg.pop_entry();
    const divisor_entry = try cg.pop_entry();
    if (!modulo) {
        if (try try_checked_mul_sdiv(cg, instr, dividend_entry, divisor_entry)) return;
    }
    const a = try vs.to_regs(dividend);
    const d = try vs.to_regs(divisor);
    const dest = try vs.alloc4();
    const slow = try cg.new_label();
    const done = try cg.new_label();
    try check_signed64(cg, dividend, a, slow);
    try check_signed64(cg, divisor, d, slow);
    if (dividend != .const_u256) {
        try e.subs(T.a, zr, a[0]);
        try cg.bcond(.vs, slow);
    }
    if (modulo) {
        try e.sdiv(T.a, a[0], d[0]);
        try e.msub(dest[0], T.a, d[0], a[0]);
        if (divisor != .const_u256) {
            try e.cmp(d[0], zr);
            try e.csel(dest[0], zr, dest[0], .eq);
        }
    } else {
        try e.sdiv(dest[0], a[0], d[0]);
    }
    try e.asr_imm(dest[1], dest[0], 63);
    try e.mov(dest[2], dest[1]);
    try e.mov(dest[3], dest[1]);
    vs.release(a);
    vs.release(d);
    try append_binary_slow(cg, instr, slow, done, .{ .limbs = a }, .{ .limbs = d }, dest);
    cg.bind(done);
    try vs.push_limbs(dest);
}

fn store_operand(vs: *vstack.VStack, op_val: Operand, at: i32) Error!void {
    switch (op_val) {
        .limbs => |l| try vs.store_limbs(l, at),
        .constant => |v| try vs.store_const(v, at),
    }
}

fn emit_cmp_mem256(
    cg: *Codegen,
    base: Reg,
    off: i32,
    op_val: Operand,
    branch_if_eq: bool,
    target: Label,
) Error!void {
    const e = &cg.e;
    switch (op_val) {
        .limbs => |l| {
            try e.ldp(T.a, T.b, base, off, .offset);
            if (l[0] != zr) try e.eor(T.a, T.a, l[0]);
            if (l[1] != zr) try e.eor(T.b, T.b, l[1]);
            try e.orr(T.d, T.a, T.b);
            try e.ldp(T.a, T.b, base, off + 16, .offset);
            if (l[2] != zr) try e.eor(T.a, T.a, l[2]);
            if (l[3] != zr) try e.eor(T.b, T.b, l[3]);
            try e.orr(T.a, T.a, T.b);
            try e.orr(T.d, T.d, T.a);
        },
        .constant => |v| {
            const c0: u64 = @truncate(v);
            const c1: u64 = @truncate(v >> 64);
            const c2: u64 = @truncate(v >> 128);
            const c3: u64 = @truncate(v >> 192);
            if (c2 == 0 and c3 == 0) {
                try e.ldp(T.a, T.b, base, off + 16, .offset);
                try e.orr(T.d, T.a, T.b);
            } else {
                try e.ldr(T.a, base, @intCast(off + 16));
                if (c2 != 0) {
                    try e.mov_imm64(T.b, c2);
                    try e.eor(T.a, T.a, T.b);
                }
                try e.mov(T.d, T.a);
                try e.ldr(T.a, base, @intCast(off + 24));
                if (c3 != 0) {
                    try e.mov_imm64(T.b, c3);
                    try e.eor(T.a, T.a, T.b);
                }
                try e.orr(T.d, T.d, T.a);
            }
            try e.ldr(T.a, base, @intCast(off));
            if (c0 != 0) {
                try e.mov_imm64(T.b, c0);
                try e.eor(T.a, T.a, T.b);
            }
            try e.orr(T.d, T.d, T.a);
            try e.ldr(T.a, base, @intCast(off + 8));
            if (c1 != 0) {
                try e.mov_imm64(T.b, c1);
                try e.eor(T.a, T.a, T.b);
            }
            try e.orr(T.d, T.d, T.a);
        },
    }
    if (branch_if_eq) try cg.cbz(T.d, target) else try cg.cbnz(T.d, target);
}

/// Probe `state.hot_slots` for `key`. Hit leaves `*State.Slot` in `T.c`; miss jumps to `slow`.
fn emit_hot_slot_probe(cg: *Codegen, key: Operand, slow: Label) Error!void {
    comptime std.debug.assert(state_mod.State.hot_slot_entries == 512);
    const e = &cg.e;
    try e.ldr(T.a, R.ctx, ctx_offset("frame_account"));
    switch (key) {
        .limbs => |l| {
            if (l[0] == zr) {
                try e.ubfx(T.b, T.a, 6, 9);
            } else {
                try e.eor_lsr(T.b, l[0], T.a, 6);
                try e.ubfx(T.b, T.b, 0, 9);
            }
        },
        .constant => |v| {
            const lo: u16 = @intCast(@as(u64, @truncate(v)) & 511);
            if (lo == 0) {
                try e.ubfx(T.b, T.a, 6, 9);
            } else {
                try e.ubfx(T.b, T.a, 6, 9);
                try e.movz(T.d, lo, 0);
                try e.eor(T.b, T.b, T.d);
            }
        },
    }
    try e.ldr(T.c, R.ctx, ctx_offset("hot_slots_ptr"));
    try e.add_lsl(T.c, T.c, T.b, 6);
    try e.ldp(T.d, T.b, T.c, 0, .offset);
    try e.cmp(T.b, T.a);
    try cg.bcond(.ne, slow);
    try e.ldr(T.a, R.ctx, ctx_offset("hot_epoch_ptr"));
    try e.ldr(T.a, T.a, 0);
    try e.cmp(T.d, T.a);
    try cg.bcond(.ne, slow);
    try emit_cmp_mem256(cg, T.c, 32, key, false, slow);
    try e.ldr(T.c, T.c, 16);
}

fn emit_sstore_dirty_checks(cg: *Codegen, val: Operand, slow: Label) Error!void {
    const e = &cg.e;
    const p_off: i32 = @intCast(state_mod.State.slot_present_offset);
    const o_off: i32 = @intCast(state_mod.State.slot_original_offset);
    switch (val) {
        .constant => |v| if (v == 0) return cg.b(slow),
        .limbs => |l| {
            const any = try or_limbs(cg, &l);
            if (any == zr) return cg.b(slow);
            try cg.cbz(any, slow);
        },
    }
    try e.ldr(T.a, R.ctx, ctx_offset("checkpoint_epoch_ptr"));
    try e.ldr(T.a, T.a, 0);
    try e.ldr(T.b, T.c, state_mod.State.slot_journal_epoch_offset);
    try e.cmp(T.a, T.b);
    try cg.bcond(.ne, slow);
    try e.ldp(T.a, T.b, T.c, p_off, .offset);
    try e.orr(T.d, T.a, T.b);
    try e.ldp(T.a, T.b, T.c, p_off + 16, .offset);
    try e.orr(T.a, T.a, T.b);
    try e.orr(T.d, T.d, T.a);
    try cg.cbz(T.d, slow);
    try e.movz(T.d, 0, 0);
    for (0..4) |k| {
        const off_k: u32 = @intCast(k * 8);
        try e.ldr(T.a, T.c, state_mod.State.slot_present_offset + off_k);
        try e.ldr(T.b, T.c, state_mod.State.slot_original_offset + off_k);
        try e.eor(T.a, T.a, T.b);
        try e.orr(T.d, T.d, T.a);
    }
    try cg.cbz(T.d, slow);
    try emit_cmp_mem256(cg, T.c, o_off, val, true, slow);
    switch (val) {
        .limbs => |l| {
            try e.stp(l[0], l[1], T.c, p_off, .offset);
            try e.stp(l[2], l[3], T.c, p_off + 16, .offset);
        },
        .constant => |v| {
            try e.mov_imm64(T.a, @truncate(v));
            try e.mov_imm64(T.b, @truncate(v >> 64));
            try e.stp(T.a, T.b, T.c, p_off, .offset);
            try e.mov_imm64(T.a, @truncate(v >> 128));
            try e.mov_imm64(T.b, @truncate(v >> 192));
            try e.stp(T.a, T.b, T.c, p_off + 16, .offset);
        },
    }
}

/// Inline Berlin+ warm SLOAD via `state.hot_slots`, with non-flushing `routine_ctx` slow fallback.
pub fn sload(cg: *Codegen) Error!void {
    const vs = &cg.vs;
    const key = try operand_of(cg, try cg.pop_val());
    if (!cg.is_berlin) {
        const top_home = vs.home(vs.len());
        try store_operand(vs, key, top_home);
        release_operand(cg, key);
        try vs.add_offset(T.b, R.sp, top_home);
        try cg.e.ldr(R.call, R.helpers, helper_offset("sload"));
        try cg.bl(.ctx);
        const dest = try vs.alloc4();
        try vs.load_into(dest, top_home);
        return vs.push_limbs(dest);
    }
    const dest = try vs.alloc4();
    const slow = try cg.new_label();
    const done = try cg.new_label();
    try emit_hot_slot_probe(cg, key, slow);
    const p_off: i32 = @intCast(state_mod.State.slot_present_offset);
    try cg.e.ldp(dest[0], dest[1], T.c, p_off, .offset);
    try cg.e.ldp(dest[2], dest[3], T.c, p_off + 16, .offset);
    release_operand(cg, key);
    try cg.slows.append(cg.allocator, .{
        .kind = .sload,
        .helper = helper_offset("sload"),
        .entry = slow,
        .done = done,
        .count = 1,
        .operands = .{ key, .{ .constant = 0 }, .{ .constant = 0 } },
        .dest = dest,
        .top_home = vs.home(vs.len()),
        .live_mask = keccak_live_mask(vs, dest),
    });
    cg.bind(done);
    try vs.push_limbs(dest);
}

/// Inline Berlin+ warm SSTORE (noop + dirty overwrite) via `state.hot_slots`, non-flushing slow.
pub fn sstore(cg: *Codegen) Error!void {
    const vs = &cg.vs;
    const key = try operand_of(cg, try cg.pop_val());
    const val = try operand_of(cg, try cg.pop_val());
    if (!cg.is_berlin) {
        const top_home = vs.home(vs.len() + 1);
        try store_operand(vs, key, top_home);
        try store_operand(vs, val, top_home + 32);
        release_operand(cg, key);
        release_operand(cg, val);
        try vs.add_offset(T.b, R.sp, top_home);
        try cg.e.ldr(R.call, R.helpers, helper_offset("sstore"));
        try cg.bl(.ctx);
        return;
    }
    const slow = try cg.new_label();
    const charge = try cg.new_label();
    const done = try cg.new_label();
    try cg.e.ldr_w(T.a, R.ctx, ctx_offset("is_static"));
    try cg.cbnz_w(T.a, slow);
    try cg.e.cmp_imm(R.gas, 2300);
    try cg.bcond(.le, slow);
    try emit_hot_slot_probe(cg, key, slow);
    const p_off: i32 = @intCast(state_mod.State.slot_present_offset);
    try emit_cmp_mem256(cg, T.c, p_off, val, true, charge);
    try emit_sstore_dirty_checks(cg, val, slow);
    cg.bind(charge);
    try cg.e.sub_imm(R.gas, R.gas, 100);
    release_operand(cg, key);
    release_operand(cg, val);
    try cg.slows.append(cg.allocator, .{
        .kind = .sstore,
        .helper = helper_offset("sstore"),
        .entry = slow,
        .done = done,
        .count = 2,
        .operands = .{ key, val, .{ .constant = 0 } },
        .dest = vstack.zero_limbs,
        .top_home = vs.home(vs.len() + 1),
        .live_mask = keccak_live_mask(vs, vstack.zero_limbs),
    });
    cg.bind(done);
}

fn emit_shift_limb_pair(
    e: *a64.Emitter,
    op_byte: u8,
    dst: Reg,
    hi: Reg,
    lo: Reg,
    s: Reg,
) Error!void {
    if (op_byte == 0x1B) {
        if (hi == zr and lo == zr) return e.movz(dst, 0, 0);
        if (lo == zr) return e.lslv(dst, hi, s);
        if (hi == zr) return e.lsrv(dst, lo, T.d);
        try e.lslv(T.a, hi, s);
        try e.lsrv(T.b, lo, T.d);
        return e.orr(dst, T.a, T.b);
    }
    if (hi == zr and lo == zr) return e.movz(dst, 0, 0);
    if (hi == zr) return e.lsrv(dst, lo, s);
    if (lo == zr) return e.lslv(dst, hi, T.d);
    try e.lsrv(T.a, lo, s);
    try e.lslv(T.b, hi, T.d);
    return e.orr(dst, T.a, T.b);
}

/// Inline dynamic SHL/SHR/SAR for shift in `1..63` with out-of-line slow stub (no VStack flush).
pub fn shift_dynamic(cg: *Codegen, instr: analysis.Instr) Error!void {
    const vs = &cg.vs;
    const e = &cg.e;
    const shift_val = try cg.pop_val();
    const val = try cg.pop_val();
    const s = try vs.to_regs(shift_val);
    const v = try vs.to_regs(val);
    const dest = try vs.alloc4();
    const slow = try cg.new_label();
    const done = try cg.new_label();
    const high = try or_limbs(cg, &.{ s[1], s[2], s[3] });
    if (high != zr) try cg.cbnz(high, slow);
    if (s[0] == zr) {
        for (0..4) |k| {
            if (v[k] == zr) try e.movz(dest[k], 0, 0) else try e.mov(dest[k], v[k]);
        }
    } else {
        try cg.cbz(s[0], slow);
        try e.cmp_imm(s[0], 64);
        try cg.bcond(.hs, slow);
        try e.sub(T.d, zr, s[0]);
        if (instr.op_byte == 0x1B) {
            if (v[0] == zr) try e.movz(dest[0], 0, 0) else try e.lslv(dest[0], v[0], s[0]);
            for (1..4) |k| try emit_shift_limb_pair(e, 0x1B, dest[k], v[k], v[k - 1], s[0]);
        } else {
            for (0..3) |k| {
                try emit_shift_limb_pair(e, instr.op_byte, dest[k], v[k + 1], v[k], s[0]);
            }
            if (v[3] == zr) {
                try e.movz(dest[3], 0, 0);
            } else if (instr.op_byte == 0x1D) {
                try e.asrv(dest[3], v[3], s[0]);
            } else {
                try e.lsrv(dest[3], v[3], s[0]);
            }
        }
    }
    vs.release(s);
    vs.release(v);
    try cg.slows.append(cg.allocator, .{
        .kind = .binary,
        .helper = instr.shape(cg.shapes).helper,
        .entry = slow,
        .done = done,
        .count = 2,
        .operands = .{ .{ .limbs = s }, .{ .limbs = v }, .{ .constant = 0 } },
        .dest = dest,
        .top_home = vs.home(vs.len() + 1),
    });
    cg.bind(done);
    try vs.push_limbs(dest);
}

fn emit_mstore_fast_grow(cg: *Codegen, offset: Operand, rejoin: Label, fallback: Label) Error!void {
    const e = &cg.e;
    switch (offset) {
        .constant => |v| {
            if (v % 32 != 0 or v > 128) return;
            const new_len: u64 = @intCast(v + 32);
            const nw = new_len / 32;
            const new_cost: u16 = @intCast(3 * nw + (nw * nw) / 512);
            try e.ldr(T.a, R.ctx, ctx_offset("memory_len"));
            try cg.cbnz(T.a, fallback);
            try e.ldr(T.c, R.ctx, ctx_offset("memory_cap"));
            try cg.cmp_const(T.c, new_len);
            try cg.bcond(.lo, fallback);
            try e.subs_imm(R.gas, R.gas, new_cost);
            try cg.bcond(.lt, Codegen.exit_oog);
            try e.movz(T.a, new_cost, 0);
            try e.str(T.a, R.ctx, ctx_offset("memory_cost"));
            try e.movz(T.b, @intCast(new_len), 0);
            try e.str(T.b, R.ctx, ctx_offset("memory_len"));
            if (v > 0) {
                try e.ldr(T.a, R.ctx, ctx_offset("memory_ptr"));
                const pairs: usize = @intCast(v / 16);
                for (0..pairs) |p| try e.stp(zr, zr, T.a, @intCast(16 * p), .offset);
            }
            return cg.b(rejoin);
        },
        .limbs => |limbs| {
            if (limbs[0] == zr) return;
            const high = try or_limbs(cg, &.{ limbs[1], limbs[2], limbs[3] });
            if (high != zr) try cg.cbnz(high, fallback);
            try e.ldr(T.a, R.ctx, ctx_offset("memory_len"));
            try e.subs(T.b, limbs[0], T.a);
            try cg.bcond(.lt, fallback);
            const aligned = try cg.new_label();
            try cg.cbz(T.b, aligned);
            try e.cmp_imm(T.b, 32);
            try cg.bcond(.ne, fallback);
            cg.bind(aligned);
            try e.add_imm(T.c, limbs[0], 32);
            try e.ldr(T.d, R.ctx, ctx_offset("memory_cap"));
            try e.cmp(T.c, T.d);
            try cg.bcond(.hi, fallback);
            try e.lsr_imm(T.d, T.c, 5);
            try e.mul(T.a, T.d, T.d);
            try e.lsr_imm(T.a, T.a, 9);
            try e.add(T.a, T.a, T.d);
            try e.add(T.a, T.a, T.d);
            try e.add(T.a, T.a, T.d);
            try e.ldr(T.d, R.ctx, ctx_offset("memory_cost"));
            try e.sub(T.d, T.a, T.d);
            try e.subs(R.gas, R.gas, T.d);
            try cg.bcond(.lt, Codegen.exit_oog);
            try e.str(T.a, R.ctx, ctx_offset("memory_cost"));
            try e.str(T.c, R.ctx, ctx_offset("memory_len"));
            try cg.cbz(T.b, rejoin);
            try e.ldr(T.a, R.ctx, ctx_offset("memory_ptr"));
            try e.sub_imm(T.c, limbs[0], 32);
            try e.add(T.a, T.a, T.c);
            try e.stp(zr, zr, T.a, 0, .offset);
            try e.stp(zr, zr, T.a, 16, .offset);
            return cg.b(rejoin);
        },
    }
}

pub const Routine = enum(u8) {
    ctx,
    ctx_void,
    binary,
    keccak,

    pub fn label(self: Routine) Label {
        return switch (self) {
            .ctx => Codegen.routine_ctx,
            .ctx_void => Codegen.routine_ctx_void,
            .binary => Codegen.routine_binary,
            .keccak => Codegen.routine_keccak,
        };
    }
};

fn routine_of(kind: SlowKind) Routine {
    return switch (kind) {
        .mload, .mstore, .mstore8, .mcopy, .keccak, .sload, .sstore => .ctx,
        .calldataload => .ctx_void,
        .binary => .binary,
    };
}

const link_slot = 72;

fn park(cg: *Codegen, restore: bool) Error!void {
    var reg: Reg = 0;
    while (reg < vstack.parked_count) : (reg += 2) {
        const at: i32 = @intCast(codegen.save_base + 8 * @as(u32, reg));
        if (restore) {
            try cg.e.ldp(reg, reg + 1, a64.sp, at, .offset);
        } else {
            try cg.e.stp(reg, reg + 1, a64.sp, at, .offset);
        }
    }
}

fn keccak_live_mask(vs: *const vstack.VStack, dest: Limbs) u32 {
    const parked_mask: u32 = (1 << vstack.parked_count) - 1;
    var skip: u32 = 0;
    for (dest) |r| {
        if (r < vstack.parked_count) skip |= @as(u32, 1) << @intCast(r);
    }
    return (~vs.free) & parked_mask & ~skip;
}

fn park_masked(cg: *Codegen, mask: u32, restore: bool) Error!void {
    var reg: Reg = 0;
    while (reg < vstack.parked_count) : (reg += 2) {
        if (((mask >> @intCast(reg)) & 0b11) == 0) continue;
        const at: i32 = @intCast(codegen.save_base + 8 * @as(u32, reg));
        if (restore) {
            try cg.e.ldp(reg, reg + 1, a64.sp, at, .offset);
        } else {
            try cg.e.stp(reg, reg + 1, a64.sp, at, .offset);
        }
    }
}
pub fn emit_routine(cg: *Codegen, routine: Routine) Error!void {
    const e = &cg.e;
    cg.bind(routine.label());
    try e.str(a64.lr, a64.sp, link_slot);
    try park(cg, false);
    switch (routine) {
        .binary => {
            try e.mov(0, T.b);
            try e.add_imm(1, T.b, 32);
            try e.mov(2, 1);
            try e.blr(R.call);
        },
        .ctx, .ctx_void => {
            try e.str(T.b, R.ctx, ctx_offset("stack_ptr"));
            if (routine == .ctx) try e.str(R.gas, R.ctx, ctx_offset("gas_remaining"));
            try e.mov(0, R.ctx);
            try e.blr(R.call);
            if (routine == .ctx) {
                try cg.cbnz_w(0, Codegen.exit_helper_err);
                try e.ldr(R.gas, R.ctx, ctx_offset("gas_remaining"));
            }
        },
        .keccak => {
            try e.mov(0, T.b);
            try e.add_imm(1, a64.sp, codegen.keccak_buf);
            try e.blr(R.call);
        },
    }
    try park(cg, true);
    try e.ldr(a64.lr, a64.sp, link_slot);
    try e.ret();
}

fn emit_sdiv_by_2_fast(cg: *Codegen, a: Limbs, d: Limbs, dest: Limbs, done: Label) Error!void {
    const e = &cg.e;
    if (d[0] == zr) return;
    const fallback = try cg.new_label();
    const d_hi = try or_limbs(cg, &.{ d[1], d[2], d[3] });
    if (d_hi != zr) try cg.cbnz(d_hi, fallback);
    try e.cmp_imm(d[0], 2);
    try cg.bcond(.ne, fallback);
    if (a[3] == zr) {
        for (0..3) |k| {
            const hi = a[k + 1];
            const lo = a[k];
            if (hi == zr and lo == zr) {
                try e.movz(dest[k], 0, 0);
            } else if (hi == zr) {
                try e.lsr_imm(dest[k], lo, 1);
            } else if (lo == zr) {
                try e.lsl_imm(dest[k], hi, 63);
            } else {
                try e.extr(dest[k], hi, lo, 1);
            }
        }
        try e.movz(dest[3], 0, 0);
    } else {
        try e.lsr_imm(T.a, a[3], 63);
        try e.adds(dest[0], a[0], T.a);
        try e.adcs(dest[1], a[1], zr);
        try e.adcs(dest[2], a[2], zr);
        try e.adc(dest[3], a[3], zr);
        try e.extr(dest[0], dest[1], dest[0], 1);
        try e.extr(dest[1], dest[2], dest[1], 1);
        try e.extr(dest[2], dest[3], dest[2], 1);
        try e.asr_imm(dest[3], dest[3], 1);
    }
    try cg.b(done);
    cg.bind(fallback);
}

fn emit_sdiv_i128_setup(cg: *Codegen, a: Limbs, d: Limbs, dest: Limbs, fallback: Label) Error!void {
    const e = &cg.e;
    std.debug.assert(d[0] != zr);
    std.debug.assert(dest[0] != zr and dest[3] != zr);
    if (a[1] == zr) {
        try e.movz(T.a, 0, 0);
        if (a[2] != zr) try cg.cbnz(a[2], fallback);
        if (a[3] != zr) try cg.cbnz(a[3], fallback);
    } else {
        try e.asr_imm(T.a, a[1], 63);
        if (a[2] == zr) {
            try cg.cbnz(T.a, fallback);
        } else {
            try e.cmp(a[2], T.a);
            try cg.bcond(.ne, fallback);
        }
        if (a[3] == zr) {
            try cg.cbnz(T.a, fallback);
        } else {
            try e.cmp(a[3], T.a);
            try cg.bcond(.ne, fallback);
        }
    }
    try e.asr_imm(T.b, d[0], 63);
    var checked_d_zero = false;
    inline for (.{ 1, 2, 3 }) |k| {
        if (d[k] == zr) {
            if (!checked_d_zero) {
                try cg.cbnz(T.b, fallback);
                checked_d_zero = true;
            }
        } else {
            try e.cmp(d[k], T.b);
            try cg.bcond(.ne, fallback);
        }
    }
    try e.eor(dest[3], T.a, T.b);
    try e.eor(T.c, d[0], T.b);
    try e.sub(T.c, T.c, T.b);
    try e.cmp(T.c, zr);
    try cg.bcond(.le, fallback);
    try e.eor(dest[2], a[0], T.a);
    try e.eor(dest[1], a[1], T.a);
    try e.subs(dest[2], dest[2], T.a);
    try e.sbc(dest[1], dest[1], T.a);
    try e.cmp(dest[1], T.c);
    try cg.bcond(.hs, fallback);
}

/// Exact 2-by-1 normalized quotient `((dest[1]:dest[2]) / dest[0]) -> T.a`, leaving `dest[3]`.
fn emit_norm_2by1_udiv(cg: *Codegen, dest: Limbs, fallback: Label) Error!void {
    const e = &cg.e;
    std.debug.assert(dest[0] != zr and dest[1] != zr and dest[2] != zr);
    const two_udiv = try cg.new_label();
    const do_q0 = try cg.new_label();
    const done_q0 = try cg.new_label();
    try e.lsr_imm(T.a, dest[0], 32);
    try e.ubfx(T.b, dest[0], 0, 32);
    try e.cmp(dest[1], T.a);
    try cg.bcond(.hs, two_udiv);
    try e.lsl_imm(dest[1], dest[1], 32);
    try e.add_lsr(dest[1], dest[1], dest[2], 32);
    try e.movz(T.c, 0, 0);
    try cg.b(do_q0);
    cg.bind(two_udiv);
    try e.lsr_imm(T.c, dest[1], 32);
    try e.cmp(T.c, T.a);
    try cg.bcond(.hs, fallback);
    try e.udiv(T.c, dest[1], T.a);
    try e.msub(dest[1], T.c, T.a, dest[1]);
    try e.lsl_imm(dest[1], dest[1], 32);
    try e.add_lsr(dest[1], dest[1], dest[2], 32);
    try e.mul(T.d, T.c, T.b);
    try e.subs(dest[1], dest[1], T.d);
    try cg.bcond(.hs, do_q0);
    try e.sub_imm(T.c, T.c, 1);
    try e.adds(dest[1], dest[1], dest[0]);
    try cg.bcond(.hs, do_q0);
    try e.sub_imm(T.c, T.c, 1);
    try e.add(dest[1], dest[1], dest[0]);
    cg.bind(do_q0);
    try e.lsr_imm(T.d, dest[1], 32);
    try e.cmp(T.d, T.a);
    try cg.bcond(.hs, fallback);
    try e.udiv(T.d, dest[1], T.a);
    try e.msub(dest[1], T.d, T.a, dest[1]);
    try e.lsl_imm(dest[1], dest[1], 32);
    try e.ubfx(T.a, dest[2], 0, 32);
    try e.orr(dest[1], dest[1], T.a);
    try e.mul(T.a, T.d, T.b);
    try e.subs(dest[1], dest[1], T.a);
    try cg.bcond(.hs, done_q0);
    try e.sub_imm(T.d, T.d, 1);
    try e.adds(dest[1], dest[1], dest[0]);
    try cg.bcond(.hs, done_q0);
    try e.sub_imm(T.d, T.d, 1);
    cg.bind(done_q0);
    try e.add_lsl(T.a, T.d, T.c, 32);
}

fn emit_div_u128_by_u64_fast(
    cg: *Codegen,
    a: Limbs,
    d: Limbs,
    dest: Limbs,
    done: Label,
) Error!void {
    const e = &cg.e;
    if (d[0] == zr or a[1] == zr) return;
    const fallback = try cg.new_label();
    const lt_path = try cg.new_label();
    const norm_path = try cg.new_label();
    const rem_zero = try cg.new_label();
    const hi = try or_limbs(cg, &.{ a[2], a[3], d[1], d[2], d[3] });
    if (hi != zr) try cg.cbnz(hi, fallback);
    try cg.cbz(d[0], fallback);
    try e.cmp(a[1], d[0]);
    try cg.bcond(.lo, lt_path);
    try e.udiv(dest[3], a[1], d[0]);
    try e.msub(dest[1], dest[3], d[0], a[1]);
    try cg.cbnz(dest[1], norm_path);
    cg.bind(rem_zero);
    if (a[0] == zr) try e.movz(dest[0], 0, 0) else try e.udiv(dest[0], a[0], d[0]);
    try e.mov(dest[1], dest[3]);
    try e.movz(dest[2], 0, 0);
    try e.movz(dest[3], 0, 0);
    try cg.b(done);
    cg.bind(lt_path);
    try e.movz(dest[3], 0, 0);
    try e.mov(dest[1], a[1]);
    try cg.cbz(dest[1], rem_zero);
    cg.bind(norm_path);
    try e.clz(T.a, d[0]);
    try e.lslv(dest[0], d[0], T.a);
    try e.lslv(dest[1], dest[1], T.a);
    if (a[0] == zr) {
        try e.movz(dest[2], 0, 0);
    } else {
        try e.lsr_imm(T.d, a[0], 1);
        try e.sub(T.b, zr, T.a);
        try e.sub_imm(T.b, T.b, 1);
        try e.lsrv(T.d, T.d, T.b);
        try e.orr(dest[1], dest[1], T.d);
        try e.lslv(dest[2], a[0], T.a);
    }
    try emit_norm_2by1_udiv(cg, dest, fallback);
    try e.mov(dest[0], T.a);
    try e.mov(dest[1], dest[3]);
    try e.movz(dest[2], 0, 0);
    try e.movz(dest[3], 0, 0);
    try cg.b(done);
    cg.bind(fallback);
}

fn emit_sdiv_i128_by_i64_fast(
    cg: *Codegen,
    a: Limbs,
    d: Limbs,
    dest: Limbs,
    done: Label,
) Error!void {
    const e = &cg.e;
    if (d[0] == zr) return;
    const fallback = try cg.new_label();
    try emit_sdiv_i128_setup(cg, a, d, dest, fallback);
    try e.clz(T.a, T.c);
    try e.sub(T.b, zr, T.a);
    try e.lslv(dest[0], T.c, T.a);
    try e.lslv(dest[1], dest[1], T.a);
    try e.lsrv(T.d, dest[2], T.b);
    try e.orr(dest[1], dest[1], T.d);
    try e.lslv(dest[2], dest[2], T.a);
    try emit_norm_2by1_udiv(cg, dest, fallback);
    try e.eor(dest[0], T.a, dest[3]);
    try e.subs(dest[0], dest[0], dest[3]);
    try e.sbc(dest[1], dest[3], dest[3]);
    try e.mov(dest[2], dest[1]);
    try e.mov(dest[3], dest[1]);
    try cg.b(done);
    cg.bind(fallback);
}

pub fn emit_slow(cg: *Codegen, slow: Slow) Error!void {
    const vs = &cg.vs;
    cg.bind(slow.entry);
    if (slow.rejoin_store) |rejoin| {
        const fallback = try cg.new_label();
        try emit_mstore_fast_grow(cg, slow.operands[0], rejoin, fallback);
        cg.bind(fallback);
    }
    if (slow.is_sdiv and slow.operands[0] == .limbs and slow.operands[1] == .limbs) {
        try emit_sdiv_by_2_fast(
            cg,
            slow.operands[0].limbs,
            slow.operands[1].limbs,
            slow.dest,
            slow.done,
        );
        try emit_sdiv_i128_by_i64_fast(
            cg,
            slow.operands[0].limbs,
            slow.operands[1].limbs,
            slow.dest,
            slow.done,
        );
    }
    if (slow.is_div and slow.operands[0] == .limbs and slow.operands[1] == .limbs) {
        try emit_div_u128_by_u64_fast(
            cg,
            slow.operands[0].limbs,
            slow.operands[1].limbs,
            slow.dest,
            slow.done,
        );
    }
    for (slow.operands[0..slow.count], 0..) |operand, index| {
        const at = slow.top_home + 32 * @as(i32, @intCast(index));
        try store_operand(vs, operand, at);
    }
    try vs.add_offset(T.b, R.sp, slow.top_home);
    try cg.e.ldr(R.call, R.helpers, slow.helper);
    if (slow.kind == .binary and slow.live_mask != null) {
        const mask = slow.live_mask.?;
        try park_masked(cg, mask, false);
        try cg.e.mov(0, T.b);
        try cg.e.add_imm(1, T.b, 32);
        try cg.e.mov(2, 1);
        try cg.e.blr(R.call);
        try park_masked(cg, mask, true);
    } else if ((slow.kind == .sload or slow.kind == .sstore) and slow.live_mask != null) {
        const mask = slow.live_mask.?;
        try park_masked(cg, mask, false);
        try cg.e.str(T.b, R.ctx, ctx_offset("stack_ptr"));
        try cg.e.str(R.gas, R.ctx, ctx_offset("gas_remaining"));
        try cg.e.mov(0, R.ctx);
        try cg.e.blr(R.call);
        try cg.cbnz_w(0, Codegen.exit_helper_err);
        try cg.e.ldr(R.gas, R.ctx, ctx_offset("gas_remaining"));
        try park_masked(cg, mask, true);
    } else {
        try cg.bl(routine_of(slow.kind));
    }
    switch (slow.kind) {
        .mload, .calldataload, .sload => try vs.load_into(slow.dest, slow.top_home),
        .binary, .keccak => try vs.load_into(slow.dest, slow.top_home + 32),
        .mstore, .mstore8, .mcopy, .sstore => {},
    }
    try cg.b(slow.done);
}
