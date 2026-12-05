//! Inline x86-64 fast paths and cold slow-path stubs for the Tier 2 JIT.
//!
//! Fast paths handle the hot common case completely in registers (with zero VStack
//! flush), jumping out-of-line to a cold slow-path stub that parks only live
//! caller-saved GPRs and invokes the C helper on a 32-byte-aligned stack scratch area.

const std = @import("std");
const assert = std.debug.assert;
const analysis = @import("analysis.zig");
const ctx_mod = @import("context.zig");
const state_mod = @import("../state.zig");
const gas_mod = @import("../gas.zig");
const x86 = @import("x86_64_emit.zig");
const vstack = @import("x86_64_vstack.zig");
const lower = @import("x86_64_lower.zig");
const codegen = @import("x86_64_codegen.zig");

const Codegen = codegen.Codegen;
const Error = codegen.Error;
const Label = codegen.Label;
const Instr = analysis.Instr;
const Limbs = vstack.Limbs;
const VVal = vstack.VVal;
const Reg = x86.Reg;
const R = vstack.R;
const T = vstack.T;
const ctx_offset = lower.ctx_offset;

pub const Routine = enum(u2) {
    ctx,
    ctx_void,
    binary,
    keccak,
};

pub const Slow = struct {
    kind: Routine,
    entry: Label,
    resume_at: Label,
    helper: u32,
    mask: u16,
    args: [3]Limbs = .{ vstack.zero_limbs, vstack.zero_limbs, vstack.zero_limbs },
    arg_len: u8 = 0,
    dest: ?[4]Reg = null,
};

pub fn helper_offset(comptime name: []const u8) u32 {
    return @offsetOf(ctx_mod.RuntimeHelpers, name);
}

const park_base: i32 = 0; // [rsp + 0..48) holds up to 6 caller-saved GPRs.

fn park_masked(e: *x86.Emitter, mask: u16, save: bool) Error!void {
    for (vstack.caller_saved_pool, 0..) |reg, bit| {
        if ((mask & (@as(u16, 1) << @intCast(bit))) == 0) continue;
        const off: i32 = park_base + @as(i32, @intCast(8 * bit));
        if (save) {
            try e.store(.rsp, off, reg);
        } else {
            try e.load(reg, .rsp, off);
        }
    }
}

/// Emit shared internal trampoline (`call routine_label`) that saves all 6 caller-saved
/// allocatable GPRs, keeps 16-byte stack alignment, and cleanly unwinds on error.
pub fn emit_routine(self: *Codegen, kind: Routine) Error!void {
    const e = &self.e;
    self.bind(codegen.routine_label(kind));
    // Caller had rsp%16==0, `call` pushed 8B -> sub 56 gives rsp%16==0 and 48B park space.
    try e.alu_ri(.sub, .rsp, 56);
    for (vstack.caller_saved_pool, 0..) |reg, bit| {
        try e.store(.rsp, @intCast(8 * bit), reg);
    }
    switch (kind) {
        .keccak => {
            // T.a = fn_ptr, T.c = input_ptr; writes result to caller [rsp + scratch_a].
            try e.mov_rr(.rdi, T.c);
            try e.lea(.rsi, .rsp, 64 + lower.scratch_a);
            try e.call_reg(T.a);
        },
        .binary => {
            // T.a = fn_ptr; inputs at caller scratch_a/scratch_b, out at caller scratch_a.
            try e.lea(.rdi, .rsp, 64 + lower.scratch_a);
            try e.lea(.rsi, .rsp, 64 + lower.scratch_b);
            try e.mov_rr(.rdx, .rdi);
            try e.call_reg(T.a);
        },
        .ctx, .ctx_void => {
            try e.store(R.ctx, ctx_offset("stack_ptr"), R.sp);
            try e.store(R.ctx, ctx_offset("gas_remaining"), R.gas);
            try e.mov_rr(.rdi, R.ctx);
            try e.call_reg(T.a);
            try e.load(R.sp, R.ctx, ctx_offset("stack_ptr"));
            try e.load(R.gas, R.ctx, ctx_offset("gas_remaining"));
            if (kind == .ctx) {
                try e.test_rr32(T.a, T.a);
                const ok = try e.jcc_placeholder(.e);
                try e.alu_ri(.add, .rsp, 64);
                try self.jmp(codegen.exit_helper_err);
                try e.patch(ok, e.offset());
            }
        },
    }
    for (vstack.caller_saved_pool, 0..) |reg, bit| {
        try e.load(reg, .rsp, @intCast(8 * bit));
    }
    try e.alu_ri(.add, .rsp, 56);
    try e.ret();
}

/// Emit out-of-line slow stub entered via jump (rsp is 16-byte aligned).
pub fn emit_slow(self: *Codegen, slow: Slow) Error!void {
    const e = &self.e;
    self.bind(slow.entry);
    // Compute 32-byte aligned buffer inside [rsp + 128 .. rsp + 256): fits 3 x 32B u256s.
    try e.lea(T.c, .rsp, lower.scratch_a + 16);
    try e.alu_ri(.@"and", T.c, -32);
    for (0..slow.arg_len) |i| {
        try self.vs.store_limbs_at(T.c, slow.args[i], @intCast(32 * i));
    }
    try park_masked(e, slow.mask, true);
    switch (slow.kind) {
        .binary => {
            try e.mov_rr(.rdi, T.c);
            try e.lea(.rsi, T.c, 32);
            try e.mov_rr(.rdx, T.c);
            try e.load(T.a, R.ctx, ctx_offset("helpers"));
            try e.call_mem(T.a, @intCast(slow.helper));
            try park_masked(e, slow.mask, false);
            if (slow.dest) |dest| {
                try e.lea(T.c, .rsp, lower.scratch_a + 16);
                try e.alu_ri(.@"and", T.c, -32);
                try self.vs.load_into_at(T.c, dest, 0);
            }
        },
        .ctx, .ctx_void => {
            try e.store(R.ctx, ctx_offset("stack_ptr"), T.c);
            try e.store(R.ctx, ctx_offset("gas_remaining"), R.gas);
            try e.mov_rr(.rdi, R.ctx);
            try e.load(T.a, R.ctx, ctx_offset("helpers"));
            try e.call_mem(T.a, @intCast(slow.helper));
            try e.load(R.gas, R.ctx, ctx_offset("gas_remaining"));
            if (slow.kind == .ctx) {
                try e.test_rr32(T.a, T.a);
                try self.jcc(.ne, codegen.exit_helper_err);
            }
            try park_masked(e, slow.mask, false);
            if (slow.dest) |dest| {
                try e.load(T.c, R.ctx, ctx_offset("stack_ptr"));
                try self.vs.load_into_at(T.c, dest, 0);
            }
        },
        .keccak => unreachable,
    }
    try self.jmp(slow.resume_at);
}

fn add_slow(self: *Codegen, slow: Slow) Error!void {
    try self.slows.append(self.allocator, slow);
}

fn guard_u64_offset(self: *Codegen, off: Limbs, slow: Label) Error!?Reg {
    const e = &self.e;
    if (try lower.or_limbs(e, &.{ off[1], off[2], off[3] })) |hi| {
        try e.test_rr(hi, hi);
        try self.jcc(.ne, slow);
    }
    return off[0];
}

/// Check `offset + width <= ctx.[len_field]` without 64-bit wrap; jump to `slow` if not.
fn check_bounds(
    self: *Codegen,
    off_reg: ?Reg,
    width: i32,
    len_field: i32,
    slow: Label,
) Error!void {
    const e = &self.e;
    if (off_reg) |r| {
        try e.mov_rr(T.a, r);
        try e.alu_ri(.add, T.a, width);
        try self.jcc(.b, slow);
    } else {
        try e.mov_imm(T.a, @intCast(width));
    }
    try e.alu_rm(.cmp, T.a, R.ctx, len_field);
    try self.jcc(.a, slow);
}

pub const LoadKind = enum { mload, calldataload };

pub fn load(self: *Codegen, kind: LoadKind) Error!void {
    const vs = &self.vs;
    const e = &self.e;
    const off_val = try self.pop_val();
    const off = try vs.to_regs(off_val);
    errdefer vs.release(off);
    const dest = try vs.alloc4();
    errdefer for (dest) |r| vs.release_reg(r);
    const dest_limbs: Limbs = .{ dest[0], dest[1], dest[2], dest[3] };

    const slow_lbl = try self.new_label();
    const done_lbl = try self.new_label();
    const off_reg = try guard_u64_offset(self, off, slow_lbl);
    const len_off = if (kind == .mload) ctx_offset("memory_len") else ctx_offset("calldata_len");
    const ptr_off = if (kind == .mload) ctx_offset("memory_ptr") else ctx_offset("calldata_ptr");
    try check_bounds(self, off_reg, 32, len_off, slow_lbl);
    try e.load(T.a, R.ctx, ptr_off);
    if (off_reg) |r| try e.alu_rr(.add, T.a, r);
    for (0..4) |k| {
        const dst = dest[3 - k];
        try e.load(dst, T.a, @intCast(8 * k));
        try e.bswap(dst);
    }
    self.bind(done_lbl);
    const mask = vs.live_caller_mask(dest_limbs);
    try add_slow(self, .{
        .kind = if (kind == .mload) .ctx else .ctx_void,
        .entry = slow_lbl,
        .resume_at = done_lbl,
        .helper = if (kind == .mload) helper_offset("mload") else helper_offset("calldataload"),
        .mask = mask,
        .args = .{ off, vstack.zero_limbs, vstack.zero_limbs },
        .arg_len = 1,
        .dest = dest,
    });
    vs.release(off);
    try vs.push_limbs(dest_limbs);
}

pub const StoreKind = enum { mstore, mstore8 };

pub fn store(self: *Codegen, kind: StoreKind) Error!void {
    const vs = &self.vs;
    const e = &self.e;
    const off_val = try self.pop_val();
    const val_v = try self.pop_val();
    const off = try vs.to_regs(off_val);
    errdefer vs.release(off);
    const val = try vs.to_regs(val_v);
    errdefer vs.release(val);

    const slow_lbl = try self.new_label();
    const done_lbl = try self.new_label();
    const off_reg = try guard_u64_offset(self, off, slow_lbl);
    const width: i32 = if (kind == .mstore) 32 else 1;
    try check_bounds(self, off_reg, width, ctx_offset("memory_len"), slow_lbl);
    try e.load(T.a, R.ctx, ctx_offset("memory_ptr"));
    if (off_reg) |r| try e.alu_rr(.add, T.a, r);
    if (kind == .mstore8) {
        if (val[0]) |r0| {
            try e.store8(T.a, 0, r0);
        } else {
            try e.mov_imm(T.c, 0);
            try e.store8(T.a, 0, T.c);
        }
    } else {
        for (0..4) |k| {
            if (val[3 - k]) |rk| {
                try e.mov_rr(T.c, rk);
                try e.bswap(T.c);
                try e.store(T.a, @intCast(8 * k), T.c);
            } else {
                try e.store_imm32(T.a, @intCast(8 * k), 0);
            }
        }
    }
    self.bind(done_lbl);
    try add_slow(self, .{
        .kind = .ctx,
        .entry = slow_lbl,
        .resume_at = done_lbl,
        .helper = if (kind == .mstore) helper_offset("mstore") else helper_offset("mstore8"),
        .mask = vs.live_caller_mask(vstack.zero_limbs),
        .args = .{ off, val, vstack.zero_limbs },
        .arg_len = 2,
    });
    vs.release(off);
    vs.release(val);
}

/// Inline SSE2 16-byte copy loop: T.a = dst, T.d = src, T.c = len (multiple of 16, > 0).
fn emit_memcpy_16b_aligned_len(e: *x86.Emitter) Error!void {
    // T.a = dst, T.d = src, T.c = len (multiple of 16, > 0).
    const top = e.offset();
    try e.movdqu_load(0, T.d, 0);
    try e.movdqu_store(T.a, 0, 0);
    try e.alu_ri(.add, T.d, 16);
    try e.alu_ri(.add, T.a, 16);
    try e.alu_ri(.sub, T.c, 16);
    const back = try e.jcc_placeholder(.ne);
    try e.patch(back, top);
}

pub fn copy(self: *Codegen, instr: Instr) Error!void {
    _ = instr;
    const vs = &self.vs;
    const dst_v = try self.pop_val();
    const src_v = try self.pop_val();
    const len_v = try self.pop_val();
    const dst = try vs.to_regs(dst_v);
    errdefer vs.release(dst);
    const src = try vs.to_regs(src_v);
    errdefer vs.release(src);
    const len = try vs.to_regs(len_v);
    errdefer vs.release(len);

    const slow_lbl = try self.new_label();
    const done_lbl = try self.new_label();
    // Guard all 3 operands fit in u64.
    const dst_opt = try guard_u64_offset(self, dst, slow_lbl);
    const src_opt = try guard_u64_offset(self, src, slow_lbl);
    const len_opt = try guard_u64_offset(self, len, slow_lbl);
    if (len_opt) |len_r| {
        try emit_mcopy_fast_body(self, dst_opt, src_opt, len_r, slow_lbl, done_lbl);
    }

    self.bind(done_lbl);
    try add_slow(self, .{
        .kind = .ctx,
        .entry = slow_lbl,
        .resume_at = done_lbl,
        .helper = helper_offset("mcopy"),
        .mask = vs.live_caller_mask(vstack.zero_limbs),
        .args = .{ dst, src, len },
        .arg_len = 3,
    });
    vs.release(dst);
    vs.release(src);
    vs.release(len);
}

fn emit_mcopy_fast_body(
    self: *Codegen,
    dst_opt: ?Reg,
    src_opt: ?Reg,
    len_r: Reg,
    slow_lbl: Label,
    done_lbl: Label,
) Error!void {
    const e = &self.e;
    try e.test_rr(len_r, len_r);
    try self.jcc(.e, done_lbl);
    try e.alu_ri(.cmp, len_r, 4096);
    try self.jcc(.a, slow_lbl);
    try e.mov_rr(T.c, len_r);
    try e.alu_ri(.@"and", T.c, 15);
    try self.jcc(.ne, slow_lbl);
    try check_copy_range(self, dst_opt, len_r, slow_lbl);
    try check_copy_range(self, src_opt, len_r, slow_lbl);
    try e.mov_rr(T.a, len_r);
    try e.alu_ri(.add, T.a, 31);
    try e.shift_imm(.shr, T.a, 5);
    try e.lea_sib(T.a, T.a, T.a, 2, 0);
    try e.alu_rr(.cmp, R.gas, T.a);
    try self.jcc(.l, slow_lbl);
    if (dst_opt) |dst_r| {
        if (src_opt) |src_r| {
            try e.alu_rr(.cmp, dst_r, src_r);
            const fwd_ok = try e.jcc_placeholder(.be);
            try e.mov_rr(T.d, src_r);
            try e.alu_rr(.add, T.d, len_r);
            try e.alu_rr(.cmp, dst_r, T.d);
            try self.jcc(.b, slow_lbl);
            try e.patch(fwd_ok, e.offset());
        } else {
            try e.test_rr(dst_r, dst_r);
            const fwd_ok = try e.jcc_placeholder(.e);
            try e.alu_rr(.cmp, dst_r, len_r);
            try self.jcc(.b, slow_lbl);
            try e.patch(fwd_ok, e.offset());
        }
    }
    try e.alu_rr(.sub, R.gas, T.a);
    try e.load(T.a, R.ctx, ctx_offset("memory_ptr"));
    try e.mov_rr(T.d, T.a);
    if (dst_opt) |dst_r| try e.alu_rr(.add, T.a, dst_r);
    if (src_opt) |src_r| try e.alu_rr(.add, T.d, src_r);
    try e.mov_rr(T.c, len_r);
    try emit_memcpy_16b_aligned_len(e);
}

fn check_copy_range(self: *Codegen, off_opt: ?Reg, len_r: Reg, slow_lbl: Label) Error!void {
    const e = &self.e;
    if (off_opt) |off_r| {
        try e.mov_rr(T.a, off_r);
        try e.alu_rr(.add, T.a, len_r);
        try self.jcc(.b, slow_lbl);
    } else {
        try e.mov_rr(T.a, len_r);
    }
    try e.alu_rm(.cmp, T.a, R.ctx, ctx_offset("memory_len"));
    try self.jcc(.a, slow_lbl);
}

pub fn copy_data(self: *Codegen, instr: Instr, is_returndata: bool) Error!void {
    _ = instr;
    const helper = if (is_returndata)
        helper_offset("returndatacopy")
    else
        helper_offset("calldatacopy");
    return self.ctx_call(helper, null, 3, 0);
}

pub fn emit_return(self: *Codegen, is_revert: bool) Error!void {
    const vs = &self.vs;
    const e = &self.e;
    const off_v = try self.pop_val();
    const len_v = try self.pop_val();
    const off = try vs.to_regs(off_v);
    errdefer vs.release(off);
    const len = try vs.to_regs(len_v);
    errdefer vs.release(len);

    // Check fast path: both fit u64 and (len == 0 or off + len <= memory_len).
    const slow_lbl = try self.new_label();
    const off_opt = try guard_u64_offset(self, off, slow_lbl);
    const len_opt = try guard_u64_offset(self, len, slow_lbl);
    if (len_opt) |len_r| {
        try e.test_rr(len_r, len_r);
        const zero_len = try e.jcc_placeholder(.e);
        if (off_opt) |off_r| {
            try e.mov_rr(T.a, off_r);
            try e.alu_rr(.add, T.a, len_r);
            try self.jcc(.b, slow_lbl);
        } else {
            try e.mov_rr(T.a, len_r);
        }
        try e.alu_rm(.cmp, T.a, R.ctx, ctx_offset("memory_len"));
        try self.jcc(.a, slow_lbl);
        try e.patch(zero_len, e.offset());
        if (off_opt) |off_r| {
            try e.store(R.ctx, ctx_offset("output_offset"), off_r);
        } else {
            try e.store_imm32(R.ctx, ctx_offset("output_offset"), 0);
        }
        try e.store(R.ctx, ctx_offset("output_len"), len_r);
    } else {
        if (off_opt) |off_r| {
            try e.store(R.ctx, ctx_offset("output_offset"), off_r);
        } else {
            try e.store_imm32(R.ctx, ctx_offset("output_offset"), 0);
        }
        try e.store_imm32(R.ctx, ctx_offset("output_len"), 0);
    }
    try self.exit_with(if (is_revert) .revert else .return_ok);

    // Slow path: invoke helpers.ret(ctx, is_revert) using aligned scratch.
    self.bind(slow_lbl);
    try e.lea(T.c, .rsp, lower.scratch_a + 16);
    try e.alu_ri(.@"and", T.c, -32);
    try vs.store_limbs_at(T.c, off, 0);
    try vs.store_limbs_at(T.c, len, 32);
    try e.store(R.ctx, ctx_offset("stack_ptr"), T.c);
    try e.store(R.ctx, ctx_offset("gas_remaining"), R.gas);
    try e.mov_rr(.rdi, R.ctx);
    try e.mov_imm(.rsi, @intFromBool(is_revert));
    try e.load(T.a, R.ctx, ctx_offset("helpers"));
    try e.call_mem(T.a, @intCast(helper_offset("ret")));
    try e.load(R.gas, R.ctx, ctx_offset("gas_remaining"));
    try e.test_rr32(T.a, T.a);
    try self.jcc(.ne, codegen.exit_helper_err);
    try self.exit_with(if (is_revert) .revert else .return_ok);

    vs.release(off);
    vs.release(len);
}

/// Inline KECCAK256 fast path for 32-byte and 64-byte in-bounds memory hashes
/// directly invoking `keccak_x86_64.hash_word_{32,64}` without flushing VStack.
pub fn keccak(self: *Codegen, instr: Instr) Error!void {
    _ = instr;
    const vs = &self.vs;
    const e = &self.e;
    const off_v = try self.pop_val();
    const len_v = try self.pop_val();
    const fixed_len: ?u8 = if (len_v == .const_u256 and
        (len_v.const_u256 == 32 or len_v.const_u256 == 64))
        @intCast(len_v.const_u256)
    else
        null;
    const off = try vs.to_regs(off_v);
    errdefer vs.release(off);
    const len = try vs.to_regs(len_v);
    errdefer vs.release(len);
    const dest = try vs.alloc4();
    errdefer for (dest) |r| vs.release_reg(r);
    const dest_limbs: Limbs = .{ dest[0], dest[1], dest[2], dest[3] };

    const slow_lbl = try self.new_label();
    const done_lbl = try self.new_label();
    if (fixed_len) |n| {
        const off_r = try guard_u64_offset(self, off, slow_lbl);
        try check_bounds(self, off_r, n, ctx_offset("memory_len"), slow_lbl);
        const word_gas: i32 = @intCast(gas_mod.keccak256_word * (n / 32));
        try e.alu_ri(.cmp, R.gas, word_gas);
        try self.jcc(.l, slow_lbl);
        try e.load(T.a, R.ctx, ctx_offset("helpers"));
        const fn_off: i32 = if (n == 32)
            @intCast(helper_offset("keccak_word_32"))
        else
            @intCast(helper_offset("keccak_word_64"));
        try e.load(T.a, T.a, fn_off);
        try e.test_rr(T.a, T.a);
        try self.jcc(.e, slow_lbl);
        try e.alu_ri(.sub, R.gas, word_gas);
        try e.load(T.c, R.ctx, ctx_offset("memory_ptr"));
        if (off_r) |r| try e.alu_rr(.add, T.c, r);
        self.routines[@backingInt(Routine.keccak)] = true;
        try self.call_label(codegen.routine_label(.keccak));
        try vs.load_into_at(.rsp, dest, lower.scratch_a);
    } else {
        try self.jmp(slow_lbl);
    }
    self.bind(done_lbl);
    try add_slow(self, .{
        .kind = .ctx,
        .entry = slow_lbl,
        .resume_at = done_lbl,
        .helper = helper_offset("keccak256"),
        .mask = vs.live_caller_mask(dest_limbs),
        .args = .{ off, len, vstack.zero_limbs },
        .arg_len = 2,
        .dest = dest,
    });
    vs.release(off);
    vs.release(len);
    try vs.push_limbs(dest_limbs);
}

const HotSlot = state_mod.State.HotSlot;

/// Emit inline HotSlot probe for Berlin+ SLOAD/SSTORE.
/// On hit: `T.a` = `*StorageSlot`, falls through. On miss: jumps to `slow_lbl`.
fn emit_hot_slot_probe(self: *Codegen, key: Limbs, slow_lbl: Label) Error!void {
    // Milestone 2B replaces this stub with an inline State.hot_slot_index probe.
    _ = key;
    try self.jmp(slow_lbl);
}

pub fn sload(self: *Codegen) Error!void {
    const vs = &self.vs;
    const key_v = try self.pop_val();
    const key = try vs.to_regs(key_v);
    errdefer vs.release(key);
    const dest = try vs.alloc4();
    errdefer for (dest) |r| vs.release_reg(r);
    const dest_limbs: Limbs = .{ dest[0], dest[1], dest[2], dest[3] };
    const slow_lbl = try self.new_label();
    const done_lbl = try self.new_label();
    try emit_hot_slot_probe(self, key, slow_lbl);
    self.bind(done_lbl);
    try add_slow(self, .{
        .kind = .ctx,
        .entry = slow_lbl,
        .resume_at = done_lbl,
        .helper = helper_offset("sload"),
        .mask = vs.live_caller_mask(dest_limbs),
        .args = .{ key, vstack.zero_limbs, vstack.zero_limbs },
        .arg_len = 1,
        .dest = dest,
    });
    vs.release(key);
    try vs.push_limbs(dest_limbs);
}

pub fn sstore(self: *Codegen) Error!void {
    const vs = &self.vs;
    const key_v = try self.pop_val();
    const val_v = try self.pop_val();
    const key = try vs.to_regs(key_v);
    errdefer vs.release(key);
    const val = try vs.to_regs(val_v);
    errdefer vs.release(val);
    const slow_lbl = try self.new_label();
    const done_lbl = try self.new_label();
    try emit_hot_slot_probe(self, key, slow_lbl);
    self.bind(done_lbl);
    try add_slow(self, .{
        .kind = .ctx,
        .entry = slow_lbl,
        .resume_at = done_lbl,
        .helper = helper_offset("sstore"),
        .mask = vs.live_caller_mask(vstack.zero_limbs),
        .args = .{ key, val, vstack.zero_limbs },
        .arg_len = 2,
    });
    vs.release(key);
    vs.release(val);
}

pub fn mul_wide(self: *Codegen, a_v: VVal, b_v: VVal) Error!void {
    const vs = &self.vs;
    const swap = (!a_v.uses_regs()) and b_v.uses_regs();
    const lhs_v = if (swap) b_v else a_v;
    const rhs_v = if (swap) a_v else b_v;
    const ra = try vs.to_regs(lhs_v);
    defer vs.release(ra);
    var sb = vs.to_src(rhs_v);
    defer vs.release_src(sb);
    const out = try lower.mul_src(vs, ra, &sb);
    try vs.push_limbs(out);
}

pub fn div_mod(self: *Codegen, instr: Instr) Error!void {
    const vs = &self.vs;
    const e = &self.e;
    const modulo = instr.op_byte == 0x06;
    const a_v = try self.pop_val();
    const b_v = try self.pop_val();
    if (a_v == .const_u256 and b_v == .const_u256) {
        if (lower.fold(instr.op_byte, a_v.const_u256, b_v.const_u256)) |v| {
            return vs.push_const(v);
        }
    }
    if (b_v == .const_u256) {
        if (try div_mod_const(vs, a_v, b_v.const_u256, modulo)) return;
    }
    if (a_v.is_narrow() and b_v.is_narrow()) {
        const ra = try vs.to_regs(a_v);
        defer vs.release(ra);
        const rb = try vs.to_regs(b_v);
        defer vs.release(rb);
        const nonzero = b_v == .const_u256 and b_v.const_u256 != 0;
        return vs.push_limbs(try lower.div_mod64(vs, ra[0], rb[0], modulo, nonzero));
    }
    // Wide runtime: check at runtime if both fit u64 -> fast 64-bit `div`, else binary helper!
    const ra = try vs.to_regs(a_v);
    errdefer vs.release(ra);
    const rb = try vs.to_regs(b_v);
    errdefer vs.release(rb);
    // If we don't have enough regs for dest[4], spill via pure_helper path cleanly!
    if (vs.free_count() < 4 and vs.len() == 0) {
        try vs.push_limbs(rb);
        try vs.push_limbs(ra);
        return @import("x86_64_ops.zig").pure_helper(self, instr);
    }
    // Spill args directly into scratch if needed and use non-flushing binary slow path?
    // Even cleaner: check if `ra` + `rb` leaves room for `dest`, else push back & pure_helper!
    const dest = vs.alloc4() catch {
        try vs.push_limbs(rb);
        try vs.push_limbs(ra);
        return @import("x86_64_ops.zig").pure_helper(self, instr);
    };
    errdefer for (dest) |r| vs.release_reg(r);
    const dest_limbs: Limbs = .{ dest[0], dest[1], dest[2], dest[3] };
    const slow_lbl = try self.new_label();
    const done_lbl = try self.new_label();
    if (try lower.or_limbs(e, &.{ ra[1], ra[2], ra[3], rb[1], rb[2], rb[3] })) |hi| {
        try e.test_rr(hi, hi);
        try self.jcc(.ne, slow_lbl);
    }
    if (ra[0] == null or rb[0] == null) {
        for (dest) |r| try e.mov_imm(r, 0);
    } else {
        try lower.div_mod64_into(e, dest[0], ra[0].?, rb[0].?, modulo, false);
        for (dest[1..]) |r| try e.mov_imm(r, 0);
    }
    self.bind(done_lbl);
    try add_slow(self, .{
        .kind = .binary,
        .entry = slow_lbl,
        .resume_at = done_lbl,
        .helper = instr.shape(self.shapes).helper,
        .mask = vs.live_caller_mask(dest_limbs),
        .args = .{ ra, rb, vstack.zero_limbs },
        .arg_len = 2,
        .dest = dest,
    });
    vs.release(ra);
    vs.release(rb);
    try vs.push_limbs(dest_limbs);
}

fn div_mod_const(vs: *vstack.VStack, a_v: VVal, d: u256, modulo: bool) Error!bool {
    if (d == 0) {
        vs.release_val(a_v);
        try vs.push_const(0);
        return true;
    }
    if (d == 1) {
        if (!modulo) {
            try vs.push(a_v);
        } else {
            vs.release_val(a_v);
            try vs.push_const(0);
        }
        return true;
    }
    if ((d & (d - 1)) == 0) {
        const ra = try vs.to_regs(a_v);
        defer vs.release(ra);
        const out = if (!modulo)
            try lower.shr_const(vs, ra, @intCast(@ctz(d)))
        else
            try lower.and_const(vs, ra, d - 1);
        try vs.push_limbs(out);
        return true;
    }
    return false;
}

pub fn signed_div_mod(self: *Codegen, instr: Instr) Error!void {
    const vs = &self.vs;
    const a_v = try self.pop_val();
    const b_v = try self.pop_val();
    if (a_v == .const_u256 and b_v == .const_u256) {
        if (lower.fold(instr.op_byte, a_v.const_u256, b_v.const_u256)) |v| {
            return vs.push_const(v);
        }
    }
    try vs.push(b_v);
    try vs.push(a_v);
    return @import("x86_64_ops.zig").pure_helper(self, instr);
}

pub fn shift_dynamic(self: *Codegen, instr: Instr, shift_v: VVal, val_v: VVal) Error!void {
    const vs = &self.vs;
    try vs.push(val_v);
    try vs.push(shift_v);
    return @import("x86_64_ops.zig").pure_helper(self, instr);
}

comptime {
    assert(@sizeOf(HotSlot) == 64);
}
