//! Tier 0 zero-allocation cold `preserve_none` TCO interpreter with lazy JUMPDEST
//! validation and gas-gated backward-jump On-Stack Replacement (OSR) into Tier 1.
//!
//! Dispatches directly on raw bytecode (`[*]const u8`) with TOS pinned in 4 GPR
//! limbs `(t0..t3)` and zero upfront bytecode scanning or schedule allocation.

const std = @import("std");
const assert = std.debug.assert;
const op = @import("opcode.zig");
const gas_mod = @import("gas.zig");
const primitives = @import("primitives.zig");
const memory_mod = @import("memory.zig");
const interpreter = @import("interpreter.zig");
const uint = @import("uint.zig");
const stack_module = @import("stack.zig");
const schedule_mod = @import("schedule.zig");
const abi = @import("tco_abi.zig");
const evm_module = @import("evm.zig");
const Fork = @import("fork.zig").Fork;
const crypto = @import("../../common/crypto/root.zig");

const Frame = evm_module.Frame;
const Evm = evm_module.Evm;
const Exit = evm_module.Exit;

const BackSlot = struct { edge: u64, hits: u8 };
const inline_jd_cap = 4;
const back_hits_cap = 8;
const osr_large_gas: u64 = 200_000;

const LocalValidity = enum { valid, invalid, need_scan };

/// Largest distance `d` in `1..=min(32, pos)` where `code[pos - d]` is a PUSH whose immediate
/// spans across `pos`, or 0 when `pos` is a guaranteed instruction boundary.
fn cover_backstep(code: []const u8, pos: usize) usize {
    if (pos >= 32) {
        const max_p: @Vector(16, u8) = @splat(op.PUSH32);
        const min_hi = @Vector(16, u8){
            0x7f, 0x7e, 0x7d, 0x7c, 0x7b, 0x7a, 0x79, 0x78,
            0x77, 0x76, 0x75, 0x74, 0x73, 0x72, 0x71, 0x70,
        };
        const min_lo = @Vector(16, u8){
            0x6f, 0x6e, 0x6d, 0x6c, 0x6b, 0x6a, 0x69, 0x68,
            0x67, 0x66, 0x65, 0x64, 0x63, 0x62, 0x61, 0x60,
        };
        const v_hi: @Vector(16, u8) = code[pos - 32 ..][0..16].*;
        const v_lo: @Vector(16, u8) = code[pos - 16 ..][0..16].*;
        const m_hi: u16 = @bitCast((v_hi >= min_hi) & (v_hi <= max_p));
        const m_lo: u16 = @bitCast((v_lo >= min_lo) & (v_lo <= max_p));
        const mask: u32 = (@as(u32, m_lo) << 16) | m_hi;
        return if (mask == 0) 0 else 32 - @as(usize, @ctz(mask));
    }
    var back: usize = 0;
    var d: usize = 1;
    while (d <= pos) : (d += 1) {
        const b = code[pos - d];
        if (b >= op.PUSH1 and b <= op.PUSH32 and (@as(usize, b - op.PUSH1) + 1) >= d) {
            back = d;
        }
    }
    return back;
}

/// O(1) local JUMPDEST proof: steps backward past covering PUSH bytes until an unconditional
/// instruction boundary is found, then scans forward only from that boundary to `target`.
fn validate_local(code: []const u8, target: usize) LocalValidity {
    if (target >= code.len or code[target] != op.JUMPDEST) return .invalid;
    var boundary = target;
    var steps: usize = 0;
    while (true) {
        const back = cover_backstep(code, boundary);
        if (back == 0) break;
        if (steps == 64) return .need_scan;
        boundary -= back;
        steps += 1;
    }
    var pc = boundary;
    while (pc < target) {
        const b = code[pc];
        pc += if (b >= op.PUSH1 and b <= op.PUSH32) 2 + @as(usize, b - op.PUSH1) else 1;
    }
    return if (pc == target) .valid else .invalid;
}

pub const LazyJumpDests = struct {
    bits: []u8 = &.{},
    scanned_pc: usize = 0,
    initialized: bool = false,
    inline_jd_len: u8 = 0,
    back_hits_len: u8 = 0,
    inline_jd: [inline_jd_cap]u32 = undefined,
    back_hits: [back_hits_cap]BackSlot = undefined,

    pub inline fn osr_gas_for(code_len: usize) u64 {
        return if (code_len < 1024) 0 else @min(osr_large_gas, @as(u64, code_len) * 64);
    }

    pub fn note_back_jump(
        jd: *LazyJumpDests,
        pc: usize,
        target: usize,
        code_len: usize,
        gas_spent: u64,
    ) bool {
        if (gas_spent < osr_gas_for(code_len)) return false;
        const min_hits: u8 = if (code_len < 1024) 2 else if (code_len < 8192) 8 else 16;
        const edge: u64 = (@as(u64, @as(u32, @truncate(pc))) << 32) | @as(u32, @truncate(target));
        for (jd.back_hits[0..jd.back_hits_len]) |*slot| {
            if (slot.edge == edge) {
                slot.hits +|= 1;
                return slot.hits >= min_hits;
            }
        }
        if (jd.back_hits_len < back_hits_cap) {
            jd.back_hits[jd.back_hits_len] = .{ .edge = edge, .hits = 1 };
            jd.back_hits_len += 1;
        } else {
            jd.back_hits[((target >> 2) ^ (pc >> 2)) & (back_hits_cap - 1)] = .{
                .edge = edge,
                .hits = 1,
            };
        }
        return false;
    }

    fn init_bitmap(jd: *LazyJumpDests, code: []const u8, evm: *Evm) bool {
        const need = (code.len + 7) / 8;
        const arena = &evm.arena;
        if (arena.buffer.len - arena.used < need) return false;
        jd.bits = arena.buffer[arena.used..][0..need];
        arena.used += need;
        if (need <= 512) {
            var z: usize = 0;
            while (z + 32 <= need) : (z += 32) {
                @as(*align(1) @Vector(4, u64), @ptrCast(jd.bits.ptr + z)).* = @splat(0);
            }
            while (z < need) : (z += 1) jd.bits[z] = 0;
        } else {
            @memset(jd.bits, 0);
        }
        for (jd.inline_jd[0..jd.inline_jd_len]) |prev| {
            jd.bits[prev >> 3] |= @as(u8, 1) << @intCast(prev & 7);
        }
        jd.initialized = true;
        jd.scanned_pc = 0;
        return true;
    }

    pub fn is_valid_u64(jd: *LazyJumpDests, code: []const u8, dest: u64, evm: *Evm) ?bool {
        if (dest >= code.len) return false;
        const target: usize = @intCast(dest);
        if (code[target] != op.JUMPDEST) return false;
        if (jd.initialized) {
            if (((jd.bits[target >> 3] >> @intCast(target & 7)) & 1) != 0) return true;
            if (target < jd.scanned_pc) return false;
            return switch (validate_local(code, target)) {
                .invalid => false,
                .valid => blk: {
                    jd.bits[target >> 3] |= @as(u8, 1) << @intCast(target & 7);
                    break :blk true;
                },
                .need_scan => jd.scan_to(code, target),
            };
        }
        const t32: u32 = @intCast(target);
        for (jd.inline_jd[0..jd.inline_jd_len]) |prev| {
            if (prev == t32) return true;
        }
        switch (validate_local(code, target)) {
            .invalid => return false,
            .valid => {
                if (jd.inline_jd_len < inline_jd_cap) {
                    jd.inline_jd[jd.inline_jd_len] = t32;
                    jd.inline_jd_len += 1;
                    return true;
                }
                if (!jd.init_bitmap(code, evm)) return null;
                jd.bits[target >> 3] |= @as(u8, 1) << @intCast(target & 7);
                return true;
            },
            .need_scan => {
                if (!jd.init_bitmap(code, evm)) return null;
                return jd.scan_to(code, target);
            },
        }
    }

    pub fn is_valid(jd: *LazyJumpDests, code: []const u8, dest: u256, evm: *Evm) ?bool {
        if (dest > std.math.maxInt(u64)) return false;
        return jd.is_valid_u64(code, @intCast(dest), evm);
    }

    fn scan_to(jd: *LazyJumpDests, code: []const u8, target: usize) bool {
        while (jd.scanned_pc + 16 <= code.len and jd.scanned_pc <= target) {
            const pc = jd.scanned_pc;
            const chunk: @Vector(16, u8) = code[pc..][0..16].*;
            const is_jd = chunk == @as(@Vector(16, u8), @splat(op.JUMPDEST));
            const ge_p1 = chunk >= @as(@Vector(16, u8), @splat(op.PUSH1));
            const le_p32 = chunk <= @as(@Vector(16, u8), @splat(op.PUSH32));
            const mask: u16 = @bitCast(is_jd | (ge_p1 & le_p32));
            if (mask == 0) {
                jd.scanned_pc = pc + 16;
                continue;
            }
            const hit = pc + @ctz(mask);
            if (hit > target) {
                jd.scanned_pc = hit;
                break;
            }
            const b = code[hit];
            if (b == op.JUMPDEST) {
                jd.bits[hit >> 3] |= @as(u8, 1) << @intCast(hit & 7);
                jd.scanned_pc = hit + 1;
            } else {
                jd.scanned_pc = hit + 2 + @as(usize, b - op.PUSH1);
            }
        }
        while (jd.scanned_pc <= target) {
            const pc = jd.scanned_pc;
            const b = code[pc];
            if (b == op.JUMPDEST) {
                jd.bits[pc >> 3] |= @as(u8, 1) << @intCast(pc & 7);
                jd.scanned_pc = pc + 1;
            } else if (b >= op.PUSH1 and b <= op.PUSH32) {
                jd.scanned_pc = pc + 2 + @as(usize, b - op.PUSH1);
            } else {
                jd.scanned_pc = pc + 1;
            }
        }
        return ((jd.bits[target >> 3] >> @intCast(target & 7)) & 1) == 1;
    }
};

pub const RunResult = union(enum) {
    exit: Exit,
    osr_promote: u32,
};

const ColdHandler = *const fn (
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit;

const SyncBridgeFn = *const fn (byte: u8, frame: *Frame, evm: *Evm) ?Exit;
const InlineStaticFn = *const fn (
    evm: *Evm,
    frame: *Frame,
    sp: [*]u256,
    gas_in: u64,
    gas_req: u256,
) ?evm_module.InlineStaticOutcome;
const ColdForkOps = struct {
    sync_fn: SyncBridgeFn,
    staticcall_fn: ?InlineStaticFn,
    costs: *const [256]u32,
    has_shifts: bool,
};

const ColdCtx = struct {
    stack_base: [*]u256,
    stack_limit_ptr: [*]u256,
    code_ptr: [*]const u8,
    code_end: [*]const u8,
    code_len: usize,
    jd_bits: ?[*]const u8 = null,
    osr_gas_limit: u64,
    table: *const [256]ColdHandler,
    fork_ops: *const ColdForkOps,
    frame: *Frame,
    evm: *Evm,
    jd: *LazyJumpDests,
    initial_gas: u64,
    slow_dest: u64 = 0,
    osr_target: u32 = 0,
    osr_promoted: bool = false,
    allow_osr: bool,
};

inline fn outlined_cold(comptime h: ColdHandler) ColdHandler {
    if (comptime !abi.has_preserve_none) return h;
    return switch (@import("builtin").cpu.arch) {
        .x86_64 => asm (""
            : [_] "={rax}" (-> ColdHandler),
            : [_] "{rax}" (h),
        ),
        .aarch64, .aarch64_be => asm (""
            : [_] "={x16}" (-> ColdHandler),
            : [_] "{x16}" (h),
        ),
        else => h,
    };
}

inline fn flush_state(ctx: *ColdCtx, pc: [*]const u8, sp: [*]u256, gas: u64, tos: u256) void {
    abi.spill(&sp[0], tos);
    ctx.frame.fast_sp = sp;
    ctx.frame.gas = gas;
    const off = @intFromPtr(pc) - @intFromPtr(ctx.code_ptr);
    ctx.frame.pc = @intCast(@min(off, ctx.frame.raw_code.len));
}

inline fn dispatch_limbs(
    ctx: *ColdCtx,
    next_pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) Exit {
    if (@intFromPtr(next_pc) >= @intFromPtr(ctx.code_end)) {
        @branchHint(.unlikely);
        return @call(abi.tail_mod, outlined_cold(h_exit_stop), .{
            ctx, next_pc, sp, gas, t0, t1, t2, t3,
        });
    }
    const byte = next_pc[0];
    return @call(abi.tail_mod, ctx.table[byte], .{
        ctx, next_pc + 1, sp, gas, t0, t1, t2, t3,
    });
}

inline fn dispatch_op(
    ctx: *ColdCtx,
    op_pc: [*]const u8,
    byte: u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) Exit {
    return @call(abi.tail_mod, ctx.table[byte], .{
        ctx, op_pc + 1, sp, gas, t0, t1, t2, t3,
    });
}

inline fn dispatch_word(
    ctx: *ColdCtx,
    next_pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    word: u256,
) Exit {
    const l = abi.to_limbs(word);
    return dispatch_limbs(ctx, next_pc, sp, gas, l[0], l[1], l[2], l[3]);
}

fn exit_handler(comptime ex: Exit, comptime zero_gas: bool) ColdHandler {
    return &struct {
        fn run(
            ctx: *ColdCtx,
            pc: [*]const u8,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            @branchHint(.cold);
            flush_state(ctx, pc, sp, if (zero_gas) 0 else gas, abi.from_limbs(t0, t1, t2, t3));
            return ex;
        }
    }.run;
}

const h_exit_stop = exit_handler(.stop, false);
const h_exit_oog = exit_handler(.out_of_gas, true);
const h_exit_underflow = exit_handler(.stack_underflow, false);
const h_exit_overflow = exit_handler(.stack_overflow, false);
const h_exit_invalid_op = exit_handler(.invalid_opcode, false);
const h_exit_invalid_fe = exit_handler(.invalid_fe_opcode, false);
const h_exit_invalid_jump = exit_handler(.invalid_jump, false);

inline fn need_inputs(ctx: *ColdCtx, sp: [*]u256, comptime n: u32) bool {
    return @intFromPtr(ctx.stack_base) - @intFromPtr(sp) < n * 32;
}

inline fn is_stack_full(ctx: *ColdCtx, sp: [*]u256) bool {
    return @intFromPtr(sp) <= @intFromPtr(ctx.stack_limit_ptr);
}

inline fn fail_underflow(ctx: *ColdCtx, pc: [*]const u8, sp: [*]u256, gas: u64) Exit {
    @branchHint(.unlikely);
    return @call(abi.tail_mod, outlined_cold(h_exit_underflow), .{
        ctx, pc - 1, sp, gas, 0, 0, 0, 0,
    });
}

inline fn fail_overflow(ctx: *ColdCtx, pc: [*]const u8, sp: [*]u256, gas: u64) Exit {
    @branchHint(.unlikely);
    return @call(abi.tail_mod, outlined_cold(h_exit_overflow), .{
        ctx, pc - 1, sp, gas, 0, 0, 0, 0,
    });
}

inline fn fail_oog(ctx: *ColdCtx, pc: [*]const u8, sp: [*]u256) Exit {
    @branchHint(.unlikely);
    return @call(abi.tail_mod, outlined_cold(h_exit_oog), .{
        ctx, pc - 1, sp, 0, 0, 0, 0, 0,
    });
}

// ------------------------------------------------------------------ stack / push / dup / swap

fn h_stop(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    flush_state(ctx, pc, sp, gas, abi.from_limbs(t0, t1, t2, t3));
    return .stop;
}

fn h_jumpdest(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const sub = @subWithOverflow(gas, 1);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    return dispatch_limbs(ctx, pc, sp, sub[0], t0, t1, t2, t3);
}

fn h_pop(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    _: u64,
    _: u64,
    _: u64,
    _: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 1)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 2);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    if (@intFromPtr(pc) < @intFromPtr(ctx.code_end) and pc[0] == op.POP and
        !need_inputs(ctx, sp, 2) and sub[0] >= 2)
    {
        const next_sp = sp + 2;
        return dispatch_word(ctx, pc + 1, next_sp, sub[0] - 2, next_sp[0]);
    }
    const next_sp = sp + 1;
    return dispatch_word(ctx, pc, next_sp, sub[0], next_sp[0]);
}

fn h_push0(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (is_stack_full(ctx, sp)) return fail_overflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 2);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
    return dispatch_limbs(ctx, pc, sp - 1, sub[0], 0, 0, 0, 0);
}

inline fn run_push_jump(
    comptime imm_len: u8,
    ctx: *ColdCtx,
    pc: [*]const u8,
    next_op: u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) Exit {
    const dest: u64 = if (comptime imm_len == 1) pc[0] else std.mem.readInt(u16, pc[0..2], .big);
    const after_j = pc + imm_len + 1;
    if (is_stack_full(ctx, sp)) return fail_overflow(ctx, pc, sp, gas);
    if (next_op == op.JUMP) {
        const sub = @subWithOverflow(gas, 11);
        if (sub[1] != 0) return fail_oog(ctx, pc, sp);
        return take_jump_fused(ctx, after_j, sp, sub[0], dest, t0, t1, t2, t3);
    }
    if (gas < 3) return fail_oog(ctx, pc, sp);
    if (need_inputs(ctx, sp, 1)) return fail_underflow(ctx, after_j, sp, gas - 3);
    const sub = @subWithOverflow(gas, 13);
    if (sub[1] != 0) return fail_oog(ctx, after_j, sp);
    const next_sp = sp + 1;
    if ((t0 | t1 | t2 | t3) == 0) return dispatch_word(ctx, after_j, next_sp, sub[0], next_sp[0]);
    return take_jump(ctx, after_j, next_sp, sub[0], dest, 0);
}

inline fn run_push1_next(
    ctx: *ColdCtx,
    pc: [*]const u8,
    next_op: u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) Exit {
    const imm: u64 = pc[0];
    switch (next_op) {
        op.JUMP, op.JUMPI => return run_push_jump(1, ctx, pc, next_op, sp, gas, t0, t1, t2, t3),
        op.MLOAD => if (!is_stack_full(ctx, sp) and gas >= 6 and imm + 32 <= ctx.frame.memory.len) {
            abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
            const word = primitives.word_from_be(ctx.frame.memory.word(imm));
            return dispatch_word(ctx, pc + 2, sp - 1, gas - 6, word);
        },
        op.MSTORE => if (!is_stack_full(ctx, sp) and !need_inputs(ctx, sp, 1) and gas >= 6 and
            imm + 32 <= ctx.frame.memory.len)
        {
            primitives.word_to_be(ctx.frame.memory.word(imm), abi.from_limbs(t0, t1, t2, t3));
            const next_sp = sp + 1;
            return dispatch_word(ctx, pc + 2, next_sp, gas - 6, next_sp[0]);
        },
        op.ADD => if (!is_stack_full(ctx, sp) and !need_inputs(ctx, sp, 1) and gas >= 6) {
            const res = abi.from_limbs(t0, t1, t2, t3) +% imm;
            return dispatch_word(ctx, pc + 2, sp, gas - 6, res);
        },
        op.SHL => if (ctx.fork_ops.has_shifts and !is_stack_full(ctx, sp) and
            !need_inputs(ctx, sp, 1) and gas >= 6)
        {
            const res = abi.from_limbs(t0, t1, t2, t3) << @as(u8, @intCast(imm));
            return dispatch_word(ctx, pc + 2, sp, gas - 6, res);
        },
        op.SHR => if (ctx.fork_ops.has_shifts and !is_stack_full(ctx, sp) and
            !need_inputs(ctx, sp, 1) and gas >= 6)
        {
            const res = abi.from_limbs(t0, t1, t2, t3) >> @as(u8, @intCast(imm));
            return dispatch_word(ctx, pc + 2, sp, gas - 6, res);
        },
        else => {},
    }
    if (is_stack_full(ctx, sp)) return fail_overflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
    return dispatch_op(ctx, pc + 1, next_op, sp - 1, sub[0], imm, 0, 0, 0);
}

inline fn run_push2_next(
    ctx: *ColdCtx,
    pc: [*]const u8,
    next_op: u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) Exit {
    if (next_op == op.JUMP or next_op == op.JUMPI) {
        return run_push_jump(2, ctx, pc, next_op, sp, gas, t0, t1, t2, t3);
    }
    if (is_stack_full(ctx, sp)) return fail_overflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
    const v = std.mem.readInt(u16, pc[0..2], .big);
    return dispatch_op(ctx, pc + 2, next_op, sp - 1, sub[0], v, 0, 0, 0);
}

fn push_handler(comptime imm_len: u8) ColdHandler {
    comptime assert(imm_len >= 1 and imm_len <= 32);
    return &struct {
        fn run(
            ctx: *ColdCtx,
            pc: [*]const u8,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            const avail = @intFromPtr(ctx.code_end) - @intFromPtr(pc);
            if (comptime imm_len == 1) {
                if (avail > 1) return run_push1_next(ctx, pc, pc[1], sp, gas, t0, t1, t2, t3);
            } else if (comptime imm_len == 2) {
                if (avail > 2) return run_push2_next(ctx, pc, pc[2], sp, gas, t0, t1, t2, t3);
            }
            if (is_stack_full(ctx, sp)) return fail_overflow(ctx, pc, sp, gas);
            const sub = @subWithOverflow(gas, 3);
            if (sub[1] != 0) return fail_oog(ctx, pc, sp);
            abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
            const next_sp = sp - 1;
            if (avail >= imm_len) {
                const next_pc = pc + imm_len;
                if (comptime imm_len == 1) {
                    return dispatch_limbs(ctx, next_pc, next_sp, sub[0], pc[0], 0, 0, 0);
                } else if (comptime imm_len == 2) {
                    const v = std.mem.readInt(u16, pc[0..2], .big);
                    return dispatch_limbs(ctx, next_pc, next_sp, sub[0], v, 0, 0, 0);
                } else if (comptime imm_len == 4) {
                    const v = std.mem.readInt(u32, pc[0..4], .big);
                    return dispatch_limbs(ctx, next_pc, next_sp, sub[0], v, 0, 0, 0);
                } else if (comptime imm_len <= 8) {
                    const v = if (avail >= 8)
                        std.mem.readInt(u64, pc[0..8], .big) >> @intCast((8 - imm_len) * 8)
                    else
                        read_exact_u64(pc, imm_len);
                    return dispatch_limbs(ctx, next_pc, next_sp, sub[0], v, 0, 0, 0);
                } else if (comptime imm_len == 20) {
                    const hi: u256 = std.mem.readInt(u128, pc[0..16], .big);
                    const lo: u256 = std.mem.readInt(u32, pc[16..20], .big);
                    return dispatch_word(ctx, next_pc, next_sp, sub[0], (hi << 32) | lo);
                } else if (comptime imm_len == 32) {
                    const v = std.mem.readInt(u256, pc[0..32], .big);
                    return dispatch_word(ctx, next_pc, next_sp, sub[0], v);
                } else {
                    const v = if (avail >= 32)
                        std.mem.readInt(u256, pc[0..32], .big) >> @intCast((32 - imm_len) * 8)
                    else
                        read_exact_u256(pc, imm_len);
                    return dispatch_word(ctx, next_pc, next_sp, sub[0], v);
                }
            } else {
                @branchHint(.unlikely);
                return @call(abi.tail_mod, outlined_cold(push_eof_handler(imm_len)), .{
                    ctx, pc, next_sp, sub[0], 0, 0, 0, 0,
                });
            }
        }
    }.run;
}

fn push_eof_handler(comptime imm_len: u8) ColdHandler {
    return &struct {
        fn run(
            ctx: *ColdCtx,
            pc: [*]const u8,
            next_sp: [*]u256,
            gas: u64,
            _: u64,
            _: u64,
            _: u64,
            _: u64,
        ) callconv(abi.handler_cc) Exit {
            const off = @intFromPtr(pc) - @intFromPtr(ctx.code_ptr);
            const v = schedule_mod.read_push_imm(ctx.frame.raw_code, off, imm_len);
            return dispatch_word(ctx, ctx.code_end, next_sp, gas, v);
        }
    }.run;
}

inline fn read_exact_u64(pc: [*]const u8, comptime len: u8) u64 {
    var v: u64 = 0;
    inline for (0..len) |i| v = (v << 8) | pc[i];
    return v;
}

inline fn read_exact_u256(pc: [*]const u8, comptime len: u8) u256 {
    var buf: [32]u8 = @splat(0);
    @memcpy(buf[32 - len ..][0..len], pc[0..len]);
    return std.mem.readInt(u256, &buf, .big);
}

const op_dup2: u8 = op.DUP1 + 1;
const op_dup3: u8 = op.DUP1 + 2;
const op_dup5: u8 = op.DUP1 + 4;
const op_swap2: u8 = op.SWAP1 + 1;
const checked_mul_tail = [_]u8{
    op_dup3, op.MUL, op_dup2, op.ISZERO, op_dup3, op_dup3, op.DIV, op_dup5, op.EQ, op.OR, op.PUSH2,
};
const checked_add_tail = [_]u8{ op_dup3, op.ADD, op.DUP1, op_dup3, op.GT, op.ISZERO, op.PUSH2 };
const checked_sub_tail = [_]u8{ op_dup2, op.SUB, op_dup2, op_dup2, op.GT, op.ISZERO, op.PUSH2 };
const swap3_ret_tail = [_]u8{ op_swap2, op.POP, op.POP, op.JUMP };

inline fn finish_checked_arith(
    ctx: *ColdCtx,
    after_j: [*]const u8,
    sp: [*]u256,
    gas_left: u64,
    dest: u64,
    val: u256,
    overflow: u1,
) Exit {
    const p = abi.to_limbs(val);
    if (overflow == 0) {
        return take_jump_fused(ctx, after_j, sp - 1, gas_left, dest, p[0], p[1], p[2], p[3]);
    }
    return dispatch_limbs(ctx, after_j, sp - 1, gas_left, p[0], p[1], p[2], p[3]);
}

inline fn try_dup1_checked(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas_after_dup: u64,
    tos: u256,
) ?Exit {
    const avail = @intFromPtr(ctx.code_end) - @intFromPtr(pc);
    if (avail >= 10 and pc[0] == op_dup3 and !need_inputs(ctx, sp, 2)) {
        const headroom = @intFromPtr(sp) - @intFromPtr(ctx.stack_limit_ptr);
        if (pc[1] == op.MUL and avail >= 14 and pc[13] == op.JUMPI and gas_after_dup >= 47 and
            headroom >= 4 * 32 and std.mem.eql(u8, pc[0..11], &checked_mul_tail))
        {
            const r = @mulWithOverflow(sp[1], tos);
            const dest: u64 = std.mem.readInt(u16, pc[11..13], .big);
            return finish_checked_arith(ctx, pc + 14, sp, gas_after_dup - 47, dest, r[0], r[1]);
        }
        if (pc[1] == op.ADD and pc[9] == op.JUMPI and gas_after_dup >= 31 and
            headroom >= 3 * 32 and std.mem.eql(u8, pc[0..7], &checked_add_tail))
        {
            const r = @addWithOverflow(sp[1], tos);
            const dest: u64 = std.mem.readInt(u16, pc[7..9], .big);
            return finish_checked_arith(ctx, pc + 10, sp, gas_after_dup - 31, dest, r[0], r[1]);
        }
    }
    return null;
}
fn dup_handler(comptime n: u32) ColdHandler {
    comptime assert(n >= 1 and n <= 16);
    return &struct {
        fn run(
            ctx: *ColdCtx,
            pc: [*]const u8,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            if (need_inputs(ctx, sp, n)) return fail_underflow(ctx, pc, sp, gas);
            if (is_stack_full(ctx, sp)) return fail_overflow(ctx, pc, sp, gas);
            const sub = @subWithOverflow(gas, 3);
            if (sub[1] != 0) return fail_oog(ctx, pc, sp);
            const tos = abi.from_limbs(t0, t1, t2, t3);
            abi.spill(&sp[0], tos);
            if (comptime n == 1) {
                if (try_dup1_checked(ctx, pc, sp, sub[0], tos)) |ex| return ex;
                return dispatch_limbs(ctx, pc, sp - 1, sub[0], t0, t1, t2, t3);
            } else if (comptime n == 2) {
                const avail = @intFromPtr(ctx.code_end) - @intFromPtr(pc);
                const headroom = @intFromPtr(sp) - @intFromPtr(ctx.stack_limit_ptr);
                if (avail >= 10 and pc[0] == op_dup2 and pc[1] == op.SUB and pc[9] == op.JUMPI and
                    sub[0] >= 31 and headroom >= 3 * 32 and
                    std.mem.eql(u8, pc[0..7], &checked_sub_tail))
                {
                    const r = @subWithOverflow(tos, sp[1]);
                    const dest: u64 = std.mem.readInt(u16, pc[7..9], .big);
                    return finish_checked_arith(ctx, pc + 10, sp, sub[0] - 31, dest, r[0], r[1]);
                }
            }
            return dispatch_word(ctx, pc, sp - 1, sub[0], sp[n - 1]);
        }
    }.run;
}

fn swap_handler(comptime n: u32) ColdHandler {
    comptime assert(n >= 1 and n <= 16);
    return &struct {
        fn run(
            ctx: *ColdCtx,
            pc: [*]const u8,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            if (need_inputs(ctx, sp, n + 1)) return fail_underflow(ctx, pc, sp, gas);
            const sub = @subWithOverflow(gas, 3);
            if (sub[1] != 0) return fail_oog(ctx, pc, sp);
            if (comptime n == 1) {
                if (@intFromPtr(pc) < @intFromPtr(ctx.code_end)) {
                    if (pc[0] == op.POP and sub[0] >= 2) {
                        return dispatch_limbs(ctx, pc + 1, sp + 1, sub[0] - 2, t0, t1, t2, t3);
                    }
                    if (pc[0] == op.JUMP and sub[0] >= 8) {
                        const ret = sp[1];
                        const dest: u64 = if ((ret >> 64) == 0) @truncate(ret) else ctx.code_len;
                        return take_jump_fused(
                            ctx,
                            pc + 1,
                            sp + 1,
                            sub[0] - 8,
                            dest,
                            t0,
                            t1,
                            t2,
                            t3,
                        );
                    }
                }
            } else if (comptime n == 2) {
                if (@intFromPtr(pc) < @intFromPtr(ctx.code_end) and pc[0] == op.SWAP1 and
                    sub[0] >= 3)
                {
                    const b = sp[1];
                    const c = sp[2];
                    abi.spill(&sp[2], abi.from_limbs(t0, t1, t2, t3));
                    abi.spill(&sp[1], c);
                    return dispatch_word(ctx, pc + 1, sp, sub[0] - 3, b);
                }
            } else if (comptime n == 3) {
                const avail = @intFromPtr(ctx.code_end) - @intFromPtr(pc);
                if (avail >= 4 and sub[0] >= 15 and std.mem.eql(u8, pc[0..4], &swap3_ret_tail)) {
                    const ret = sp[3];
                    const dest: u64 = if ((ret >> 64) == 0) @truncate(ret) else ctx.code_len;
                    return take_jump_fused(ctx, pc + 4, sp + 3, sub[0] - 15, dest, t0, t1, t2, t3);
                }
            }
            const other = sp[n];
            abi.spill(&sp[n], abi.from_limbs(t0, t1, t2, t3));
            return dispatch_word(ctx, pc, sp, sub[0], other);
        }
    }.run;
}

// ------------------------------------------------------------------ arithmetic / bitwise

fn binop_handler(comptime cost: u64, comptime func: fn (u256, u256) u256) ColdHandler {
    return &struct {
        fn run(
            ctx: *ColdCtx,
            pc: [*]const u8,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            if (need_inputs(ctx, sp, 2)) return fail_underflow(ctx, pc, sp, gas);
            const sub = @subWithOverflow(gas, cost);
            if (sub[1] != 0) return fail_oog(ctx, pc, sp);
            const res = func(abi.from_limbs(t0, t1, t2, t3), sp[1]);
            return dispatch_word(ctx, pc, sp + 1, sub[0], res);
        }
    }.run;
}

fn ternop_handler(comptime cost: u64, comptime func: fn (u256, u256, u256) u256) ColdHandler {
    return &struct {
        fn run(
            ctx: *ColdCtx,
            pc: [*]const u8,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            if (need_inputs(ctx, sp, 3)) return fail_underflow(ctx, pc, sp, gas);
            const sub = @subWithOverflow(gas, cost);
            if (sub[1] != 0) return fail_oog(ctx, pc, sp);
            const res = func(abi.from_limbs(t0, t1, t2, t3), sp[1], sp[2]);
            return dispatch_word(ctx, pc, sp + 2, sub[0], res);
        }
    }.run;
}

inline fn dispatch_cond_jump(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    cond: bool,
    comptime check_overflow: bool,
) Exit {
    const avail = @intFromPtr(ctx.code_end) - @intFromPtr(pc);
    if (avail >= 4 and pc[0] == op.PUSH2 and pc[3] == op.JUMPI) {
        if ((!check_overflow or !is_stack_full(ctx, sp)) and gas >= 13) {
            const after_j = pc + 4;
            const next_sp = sp + 1;
            if (!cond) return dispatch_word(ctx, after_j, next_sp, gas - 13, next_sp[0]);
            const dest: u64 = std.mem.readInt(u16, pc[1..3], .big);
            return take_jump(ctx, after_j, next_sp, gas - 13, dest, 0);
        }
    }
    return dispatch_limbs(ctx, pc, sp, gas, @intFromBool(cond), 0, 0, 0);
}

fn h_iszero(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 1)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    return dispatch_cond_jump(ctx, pc, sp, sub[0], (t0 | t1 | t2 | t3) == 0, true);
}

fn h_not(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 1)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    return dispatch_limbs(ctx, pc, sp, sub[0], ~t0, ~t1, ~t2, ~t3);
}

fn h_clz(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 1)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 5);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    const r: u64 = @clz(abi.from_limbs(t0, t1, t2, t3));
    return dispatch_limbs(ctx, pc, sp, sub[0], r, 0, 0, 0);
}

fn h_eq(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 2)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    const eq = abi.from_limbs(t0, t1, t2, t3) == sp[1];
    return dispatch_cond_jump(ctx, pc, sp + 1, sub[0], eq, false);
}

fn h_lt(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 2)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    const r = abi.from_limbs(t0, t1, t2, t3) < sp[1];
    return dispatch_cond_jump(ctx, pc, sp + 1, sub[0], r, false);
}

fn h_gt(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 2)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    const r = abi.from_limbs(t0, t1, t2, t3) > sp[1];
    return dispatch_cond_jump(ctx, pc, sp + 1, sub[0], r, false);
}

fn h_and(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 2)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    const b = abi.to_limbs(sp[1]);
    return dispatch_limbs(ctx, pc, sp + 1, sub[0], t0 & b[0], t1 & b[1], t2 & b[2], t3 & b[3]);
}

fn h_or(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 2)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    const b = abi.to_limbs(sp[1]);
    return dispatch_limbs(ctx, pc, sp + 1, sub[0], t0 | b[0], t1 | b[1], t2 | b[2], t3 | b[3]);
}

fn h_xor(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 2)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    const b = abi.to_limbs(sp[1]);
    return dispatch_limbs(ctx, pc, sp + 1, sub[0], t0 ^ b[0], t1 ^ b[1], t2 ^ b[2], t3 ^ b[3]);
}

// ------------------------------------------------------------------ jumps

fn h_jump_slow(
    ctx: *ColdCtx,
    pc: [*]const u8,
    next_sp: [*]u256,
    gas: u64,
    t0: u64,
    hi_or: u64,
    _: u64,
    _: u64,
) callconv(abi.handler_cc) Exit {
    if (hi_or != 0) {
        return @call(abi.tail_mod, outlined_cold(h_exit_invalid_jump), .{
            ctx, pc - 1, next_sp, gas, 0, 0, 0, 0,
        });
    }
    const valid = ctx.jd.is_valid_u64(ctx.frame.raw_code, t0, ctx.evm) orelse {
        flush_state(ctx, pc - 1, next_sp, gas, next_sp[0]);
        return ctx.evm.fail(error.CodeArenaFull);
    };
    if (!valid) {
        return @call(abi.tail_mod, outlined_cold(h_exit_invalid_jump), .{
            ctx, pc - 1, next_sp, gas, 0, 0, 0, 0,
        });
    }
    if (ctx.jd.initialized) ctx.jd_bits = ctx.jd.bits.ptr;
    const target: u32 = @intCast(t0);
    const cur_pc = @intFromPtr(pc) - @intFromPtr(ctx.code_ptr);
    if (ctx.allow_osr and target < cur_pc) {
        const spent = ctx.initial_gas -| gas;
        if (ctx.jd.note_back_jump(cur_pc, target, ctx.frame.raw_code.len, spent)) {
            ctx.osr_target = target;
            ctx.osr_promoted = true;
            flush_state(ctx, ctx.code_ptr + target, next_sp, gas, next_sp[0]);
            return .stop;
        }
    }
    const jd_sub = @subWithOverflow(gas, 1);
    if (jd_sub[1] != 0) {
        return @call(abi.tail_mod, outlined_cold(h_exit_oog), .{
            ctx, ctx.code_ptr + target, next_sp, 0, 0, 0, 0, 0,
        });
    }
    return dispatch_word(ctx, ctx.code_ptr + target + 1, next_sp, jd_sub[0], next_sp[0]);
}

inline fn take_jump(
    ctx: *ColdCtx,
    pc: [*]const u8,
    next_sp: [*]u256,
    gas: u64,
    t0: u64,
    hi_or: u64,
) Exit {
    if (hi_or == 0 and t0 < ctx.code_len) {
        if (ctx.jd_bits) |bits| {
            const target: usize = @intCast(t0);
            if (((bits[target >> 3] >> @intCast(target & 7)) & 1) != 0) {
                if (gas > ctx.osr_gas_limit) {
                    return dispatch_word(
                        ctx,
                        ctx.code_ptr + target + 1,
                        next_sp,
                        gas - 1,
                        next_sp[0],
                    );
                }
                const cur_pc = @intFromPtr(pc) - @intFromPtr(ctx.code_ptr);
                if (target >= cur_pc and gas >= 1) {
                    return dispatch_word(
                        ctx,
                        ctx.code_ptr + target + 1,
                        next_sp,
                        gas - 1,
                        next_sp[0],
                    );
                }
            }
        }
    }
    return @call(abi.tail_mod, outlined_cold(h_jump_slow), .{
        ctx, pc, next_sp, gas, t0, hi_or, 0, 0,
    });
}

fn h_jump_fused_slow(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const dest = ctx.slow_dest;
    const valid = ctx.jd.is_valid_u64(ctx.frame.raw_code, dest, ctx.evm) orelse {
        flush_state(ctx, pc - 1, sp, gas, abi.from_limbs(t0, t1, t2, t3));
        return ctx.evm.fail(error.CodeArenaFull);
    };
    if (!valid) {
        return @call(abi.tail_mod, outlined_cold(h_exit_invalid_jump), .{
            ctx, pc - 1, sp, gas, t0, t1, t2, t3,
        });
    }
    if (ctx.jd.initialized) ctx.jd_bits = ctx.jd.bits.ptr;
    const target: u32 = @intCast(dest);
    const cur_pc = @intFromPtr(pc) - @intFromPtr(ctx.code_ptr);
    if (ctx.allow_osr and target < cur_pc) {
        const spent = ctx.initial_gas -| gas;
        if (ctx.jd.note_back_jump(cur_pc, target, ctx.frame.raw_code.len, spent)) {
            ctx.osr_target = target;
            ctx.osr_promoted = true;
            flush_state(ctx, ctx.code_ptr + target, sp, gas, abi.from_limbs(t0, t1, t2, t3));
            return .stop;
        }
    }
    const jd_sub = @subWithOverflow(gas, 1);
    if (jd_sub[1] != 0) {
        return @call(abi.tail_mod, outlined_cold(h_exit_oog), .{
            ctx, ctx.code_ptr + target, sp, 0, t0, t1, t2, t3,
        });
    }
    return dispatch_limbs(ctx, ctx.code_ptr + target + 1, sp, jd_sub[0], t0, t1, t2, t3);
}

inline fn take_jump_fused(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    dest: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) Exit {
    if (dest < ctx.code_len) {
        if (ctx.jd_bits) |bits| {
            const target: usize = @intCast(dest);
            if (((bits[target >> 3] >> @intCast(target & 7)) & 1) != 0) {
                if (gas > ctx.osr_gas_limit) {
                    return dispatch_limbs(
                        ctx,
                        ctx.code_ptr + target + 1,
                        sp,
                        gas - 1,
                        t0,
                        t1,
                        t2,
                        t3,
                    );
                }
                const cur_pc = @intFromPtr(pc) - @intFromPtr(ctx.code_ptr);
                if (target >= cur_pc and gas >= 1) {
                    return dispatch_limbs(
                        ctx,
                        ctx.code_ptr + target + 1,
                        sp,
                        gas - 1,
                        t0,
                        t1,
                        t2,
                        t3,
                    );
                }
            }
        }
    }
    ctx.slow_dest = dest;
    return @call(abi.tail_mod, outlined_cold(h_jump_fused_slow), .{
        ctx, pc, sp, gas, t0, t1, t2, t3,
    });
}

fn h_jump(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 1)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 8);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    return take_jump(ctx, pc, sp + 1, sub[0], t0, t1 | t2 | t3);
}

fn h_jumpi(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 2)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 10);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    const cond = sp[1];
    const next_sp = sp + 2;
    if (cond == 0) return dispatch_word(ctx, pc, next_sp, sub[0], next_sp[0]);
    return take_jump(ctx, pc, next_sp, sub[0], t0, t1 | t2 | t3);
}

// ------------------------------------------------------------------ memory / calldata / return

inline fn expand_mem(mem: *memory_mod.Memory, gas_left: *u64, end: u64) bool {
    const cost = mem.expansion_cost(0, end) orelse return false;
    if (gas_left.* < cost) return false;
    gas_left.* -= cost;
    mem.grow(end);
    return true;
}

fn h_mload(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 1)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    var g = sub[0];
    const mem = &ctx.frame.memory;
    if ((t1 | t2 | t3) == 0 and t0 <= std.math.maxInt(u32)) {
        const end = t0 + 32;
        if (end <= mem.len or expand_mem(mem, &g, end)) {
            return dispatch_word(ctx, pc, sp, g, primitives.word_from_be(mem.word(t0)));
        }
    }
    return fail_oog(ctx, pc, sp);
}

fn h_mstore(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 2)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    var g = sub[0];
    const val = sp[1];
    const next_sp = sp + 2;
    const mem = &ctx.frame.memory;
    if ((t1 | t2 | t3) == 0 and t0 <= std.math.maxInt(u32)) {
        const end = t0 + 32;
        if (end <= mem.len or expand_mem(mem, &g, end)) {
            primitives.word_to_be(mem.word(t0), val);
            return dispatch_word(ctx, pc, next_sp, g, next_sp[0]);
        }
    }
    return fail_oog(ctx, pc, next_sp);
}

fn h_mstore8(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 2)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    var g = sub[0];
    const val = sp[1];
    const next_sp = sp + 2;
    const mem = &ctx.frame.memory;
    if ((t1 | t2 | t3) == 0 and t0 <= std.math.maxInt(u32)) {
        const end = t0 + 1;
        if (end <= mem.len or expand_mem(mem, &g, end)) {
            mem.bytes.ptr[@intCast(t0)] = @truncate(val);
            return dispatch_word(ctx, pc, next_sp, g, next_sp[0]);
        }
    }
    return fail_oog(ctx, pc, next_sp);
}

fn h_mcopy(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 3)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    var g = sub[0];
    const src_w = sp[1];
    const size_w = sp[2];
    const next_sp = sp + 3;
    if (size_w != 0) {
        if ((t1 | t2 | t3) != 0 or t0 > std.math.maxInt(u32) or src_w > std.math.maxInt(u32) or
            size_w > std.math.maxInt(u32)) return fail_oog(ctx, pc, sp);
        const dst: u64 = t0;
        const src: u64 = @intCast(src_w);
        const count: u64 = @intCast(size_w);
        const end = @max(dst, src) + count;
        if (end > ctx.frame.memory.len and !expand_mem(&ctx.frame.memory, &g, end)) {
            return fail_oog(ctx, pc, sp);
        }
        const copy_gas = gas_mod.copy_cost(count);
        if (g < copy_gas) return fail_oog(ctx, pc, sp);
        g -= copy_gas;
        const bytes = ctx.frame.memory.bytes;
        const n: usize = @intCast(count);
        const dst_slice = bytes[@intCast(dst)..][0..n];
        const src_slice = bytes[@intCast(src)..][0..n];
        if (dst + count <= src or src + count <= dst) {
            @memcpy(dst_slice, src_slice);
        } else if (n <= 64) {
            var tmp: [64]u8 = undefined;
            @memcpy(tmp[0..n], src_slice);
            @memcpy(dst_slice, tmp[0..n]);
        } else if (dst <= src) {
            std.mem.copyForwards(u8, dst_slice, src_slice);
        } else {
            std.mem.copyBackwards(u8, dst_slice, src_slice);
        }
    }
    return dispatch_word(ctx, pc, next_sp, g, next_sp[0]);
}

fn h_calldatacopy(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 3)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    var g = sub[0];
    const src_off = sp[1];
    const size_w = sp[2];
    const next_sp = sp + 3;
    if (size_w != 0) {
        if ((t1 | t2 | t3) != 0 or t0 > std.math.maxInt(u32) or size_w > std.math.maxInt(u32)) {
            return fail_oog(ctx, pc, sp);
        }
        const m_off: u64 = t0;
        const size: u64 = @intCast(size_w);
        const end = m_off + size;
        if (end > ctx.frame.memory.len and !expand_mem(&ctx.frame.memory, &g, end)) {
            return fail_oog(ctx, pc, sp);
        }
        const copy_gas = gas_mod.copy_cost(size);
        if (g < copy_gas) return fail_oog(ctx, pc, sp);
        g -= copy_gas;
        memory_mod.copy_padded(ctx.frame.memory.slice(m_off, size), ctx.frame.input, src_off);
    }
    return dispatch_word(ctx, pc, next_sp, g, next_sp[0]);
}

fn h_returndatacopy(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 3)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    var g = sub[0];
    const src_off = sp[1];
    const size_w = sp[2];
    const next_sp = sp + 3;
    const data = ctx.evm.return_data();
    if (@as(u257, src_off) + size_w > data.len) {
        flush_state(ctx, pc - 1, next_sp, g, next_sp[0]);
        return .return_data_out_of_bounds;
    }
    if (size_w != 0) {
        if ((t1 | t2 | t3) != 0 or t0 > std.math.maxInt(u32) or size_w > std.math.maxInt(u32)) {
            return fail_oog(ctx, pc, sp);
        }
        const m_off: u64 = t0;
        const size: u64 = @intCast(size_w);
        const end = m_off + size;
        if (end > ctx.frame.memory.len and !expand_mem(&ctx.frame.memory, &g, end)) {
            return fail_oog(ctx, pc, sp);
        }
        const copy_gas = gas_mod.copy_cost(size);
        if (g < copy_gas) return fail_oog(ctx, pc, sp);
        g -= copy_gas;
        const start: usize = @intCast(src_off);
        @memcpy(ctx.frame.memory.slice(m_off, size), data[start..][0..@intCast(size)]);
    }
    return dispatch_word(ctx, pc, next_sp, g, next_sp[0]);
}

fn h_calldataload(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 1)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    const input = ctx.frame.input;
    const in_bounds = (t1 | t2 | t3) == 0 and t0 < input.len and
        input.len - @as(usize, @intCast(t0)) >= 32;
    const word = if (in_bounds)
        primitives.word_from_be(input[@intCast(t0)..][0..32])
    else blk: {
        var w: [32]u8 = undefined;
        memory_mod.copy_padded(&w, input, abi.from_limbs(t0, t1, t2, t3));
        break :blk primitives.word_from_be(&w);
    };
    return dispatch_word(ctx, pc, sp, sub[0], word);
}

fn return_handler(comptime exit_kind: Exit) ColdHandler {
    return &struct {
        fn run(
            ctx: *ColdCtx,
            pc: [*]const u8,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            if (need_inputs(ctx, sp, 2)) return fail_underflow(ctx, pc, sp, gas);
            var g = gas;
            const size = sp[1];
            const next_sp = sp + 2;
            if (size == 0) {
                ctx.frame.output_offset = 0;
                ctx.frame.output_size = 0;
                flush_state(ctx, pc, next_sp, g, next_sp[0]);
                return exit_kind;
            }
            if ((t1 | t2 | t3) != 0 or t0 > std.math.maxInt(u32) or size > std.math.maxInt(u32)) {
                return fail_oog(ctx, pc, next_sp);
            }
            const o: u64 = t0;
            const sz: u64 = @intCast(size);
            if (o + sz > ctx.frame.memory.len and !expand_mem(&ctx.frame.memory, &g, o + sz)) {
                return fail_oog(ctx, pc, next_sp);
            }
            ctx.frame.output_offset = o;
            ctx.frame.output_size = sz;
            flush_state(ctx, pc, next_sp, g, next_sp[0]);
            return exit_kind;
        }
    }.run;
}

fn h_keccak256(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 2)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 30);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    var g = sub[0];
    const size = sp[1];
    const next_sp = sp + 1;
    if (size == 0) {
        const empty = primitives.b256_to_u256(crypto.keccak.empty_digest);
        return dispatch_word(ctx, pc, next_sp, g, empty);
    }
    if ((t1 | t2 | t3) == 0 and t0 <= std.math.maxInt(u32) and size <= std.math.maxInt(u32)) {
        const sz: u64 = @intCast(size);
        const words = (sz + 31) >> 5;
        const word_cost = words * 6;
        if (g >= word_cost) {
            g -= word_cost;
            const mem = &ctx.frame.memory;
            if (t0 + sz <= mem.len or expand_mem(mem, &g, t0 + sz)) {
                const slice = mem.bytes[@intCast(t0)..][0..@intCast(sz)];
                const word: u256 = if (comptime crypto.keccak.arm64.supported) blk: {
                    if (ctx.evm.keccak_memo.entries.len == 0) {
                        var out: u256 = undefined;
                        if (sz == 32) {
                            _ = crypto.keccak.arm64.hash_word_32(slice[0..32], &out);
                            break :blk out;
                        } else if (sz == 64) {
                            _ = crypto.keccak.arm64.hash_word_64(slice[0..64], &out);
                            break :blk out;
                        }
                    }
                    break :blk primitives.b256_to_u256(ctx.evm.keccak_memo.hash(slice));
                } else primitives.b256_to_u256(ctx.evm.keccak_memo.hash(slice));
                return dispatch_word(ctx, pc, next_sp, g, word);
            }
        }
    }
    return fail_oog(ctx, pc, next_sp);
}

// ------------------------------------------------------------------ env / storage / fallback

fn push_u64_env(
    comptime cost: u64,
    comptime getter: fn (*ColdCtx, [*]const u8, u64) u64,
) ColdHandler {
    return &struct {
        fn run(
            ctx: *ColdCtx,
            pc: [*]const u8,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            if (is_stack_full(ctx, sp)) return fail_overflow(ctx, pc, sp, gas);
            const sub = @subWithOverflow(gas, cost);
            if (sub[1] != 0) return fail_oog(ctx, pc, sp);
            abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
            const v = getter(ctx, pc, sub[0]);
            return dispatch_limbs(ctx, pc, sp - 1, sub[0], v, 0, 0, 0);
        }
    }.run;
}

fn push_u256_env(comptime cost: u64, comptime getter: fn (*ColdCtx) u256) ColdHandler {
    return &struct {
        fn run(
            ctx: *ColdCtx,
            pc: [*]const u8,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            if (is_stack_full(ctx, sp)) return fail_overflow(ctx, pc, sp, gas);
            const sub = @subWithOverflow(gas, cost);
            if (sub[1] != 0) return fail_oog(ctx, pc, sp);
            abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
            return dispatch_word(ctx, pc, sp - 1, sub[0], getter(ctx));
        }
    }.run;
}

fn get_pc(ctx: *ColdCtx, pc: [*]const u8, _: u64) u64 {
    return @intFromPtr(pc) - @intFromPtr(ctx.code_ptr) - 1;
}
fn get_msize(ctx: *ColdCtx, _: [*]const u8, _: u64) u64 {
    return ctx.frame.memory.len;
}
fn get_gas(_: *ColdCtx, _: [*]const u8, g: u64) u64 {
    return g;
}
fn get_calldatasize(ctx: *ColdCtx, _: [*]const u8, _: u64) u64 {
    return ctx.frame.input.len;
}
fn get_codesize(ctx: *ColdCtx, _: [*]const u8, _: u64) u64 {
    return ctx.frame.raw_code.len;
}
fn get_returndatasize(ctx: *ColdCtx, _: [*]const u8, _: u64) u64 {
    return ctx.evm.return_len;
}
fn get_timestamp(ctx: *ColdCtx, _: [*]const u8, _: u64) u64 {
    return ctx.evm.block.timestamp;
}
fn get_number(ctx: *ColdCtx, _: [*]const u8, _: u64) u64 {
    return ctx.evm.block.number;
}
fn get_gaslimit(ctx: *ColdCtx, _: [*]const u8, _: u64) u64 {
    return ctx.evm.block.gas_limit;
}
fn get_chainid(ctx: *ColdCtx, _: [*]const u8, _: u64) u64 {
    return ctx.evm.config.chain_id;
}
fn get_address(ctx: *ColdCtx) u256 {
    return primitives.address_to_u256(ctx.frame.address);
}
fn get_origin(ctx: *ColdCtx) u256 {
    return primitives.address_to_u256(ctx.evm.tx.origin);
}
fn get_caller(ctx: *ColdCtx) u256 {
    return primitives.address_to_u256(ctx.frame.caller);
}
fn get_callvalue(ctx: *ColdCtx) u256 {
    return ctx.frame.value;
}
fn get_gasprice(ctx: *ColdCtx) u256 {
    return ctx.evm.tx.gas_price;
}
fn get_coinbase(ctx: *ColdCtx) u256 {
    return primitives.address_to_u256(ctx.evm.block.coinbase);
}
fn get_prevrandao(ctx: *ColdCtx) u256 {
    return primitives.b256_to_u256(ctx.evm.block.prevrandao);
}
fn get_difficulty(ctx: *ColdCtx) u256 {
    return ctx.evm.block.difficulty;
}
fn get_basefee(ctx: *ColdCtx) u256 {
    return ctx.evm.block.base_fee;
}
fn get_blobbasefee(ctx: *ColdCtx) u256 {
    return ctx.evm.block.blob_base_fee;
}

fn h_blobhash(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 1)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, 3);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    const hashes = ctx.evm.tx.blob_hashes;
    const v: u256 = if ((t1 | t2 | t3) == 0 and t0 < hashes.len)
        primitives.b256_to_u256(hashes[@intCast(t0)])
    else
        0;
    return dispatch_word(ctx, pc, sp, sub[0], v);
}

fn h_sload_berlin_miss(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const key = abi.from_limbs(t0, t1, t2, t3);
    if (gas >= gas_mod.cold_sload_extra) {
        const access = ctx.evm.state.storage_access_uncached(ctx.frame.account, key) catch |err| {
            flush_state(ctx, pc - 1, sp, gas, key);
            return ctx.evm.fail(err);
        };
        const g_out = if (access.is_cold) gas - gas_mod.cold_sload_extra else gas;
        return dispatch_word(ctx, pc, sp, g_out, access.slot.present);
    }
    return run_sync(op.SLOAD, ctx, pc, sp, gas, key);
}

fn h_sload_berlin(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 1)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, gas_mod.warm_storage_read);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    const key = abi.from_limbs(t0, t1, t2, t3);
    if (ctx.evm.state.hot_slot_value(ctx.frame.account, key)) |val| {
        return dispatch_word(ctx, pc, sp, sub[0], val);
    }
    return @call(abi.tail_mod, outlined_cold(h_sload_berlin_miss), .{
        ctx, pc, sp, sub[0], t0, t1, t2, t3,
    });
}

fn cold_wide_binop(comptime func: anytype) ColdHandler {
    return &struct {
        fn run(
            ctx: *ColdCtx,
            pc: [*]const u8,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            const a = abi.from_limbs(t0, t1, t2, t3);
            return dispatch_word(ctx, pc, sp + 1, gas, func(a, sp[1]));
        }
    }.run;
}

fn cold_divide_handler(
    comptime func: anytype,
    comptime is_mod: bool,
) ColdHandler {
    const wide = cold_wide_binop(func);
    return &struct {
        fn run(
            ctx: *ColdCtx,
            pc: [*]const u8,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            if (need_inputs(ctx, sp, 2)) return fail_underflow(ctx, pc, sp, gas);
            const sub = @subWithOverflow(gas, 5);
            if (sub[1] != 0) return fail_oog(ctx, pc, sp);
            const b = sp[1];
            if ((b >> 64) != 0) {
                if (b & (b - 1) == 0) {
                    const a = abi.from_limbs(t0, t1, t2, t3);
                    const shift: u8 = @intCast(@ctz(b));
                    const res = if (is_mod) a & (b - 1) else a >> shift;
                    return dispatch_word(ctx, pc, sp + 1, sub[0], res);
                }
                return @call(abi.tail_mod, outlined_cold(wide), .{
                    ctx, pc, sp, sub[0], t0, t1, t2, t3,
                });
            }
            const y: u64 = @truncate(b);
            if (y == 0) return dispatch_limbs(ctx, pc, sp + 1, sub[0], 0, 0, 0, 0);
            if ((t1 | t2 | t3) == 0) {
                const res: u64 = if (is_mod) t0 % y else t0 / y;
                return dispatch_limbs(ctx, pc, sp + 1, sub[0], res, 0, 0, 0);
            }
            if (comptime !is_mod) {
                if ((t2 | t3) == 0) {
                    const q = uint.div_u128_by_u64(t1, t0, y);
                    return dispatch_limbs(ctx, pc, sp + 1, sub[0], q.q0, q.q1, 0, 0);
                }
                return @call(abi.tail_mod, outlined_cold(wide), .{
                    ctx, pc, sp, sub[0], t0, t1, t2, t3,
                });
            }
            const dr = uint.div_rem_u256_by_u64(.{ t0, t1, t2, t3 }, y);
            return dispatch_limbs(ctx, pc, sp + 1, sub[0], dr.r, 0, 0, 0);
        }
    }.run;
}

fn h_sstore_berlin(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 2)) return fail_underflow(ctx, pc, sp, gas);
    const key = abi.from_limbs(t0, t1, t2, t3);
    if (!ctx.frame.is_static and gas > gas_mod.call_stipend) {
        const done = ctx.evm.state.warm_sstore_dirty(ctx.frame.account, key, sp[1]) catch
            return .fatal;
        if (done) {
            const next_sp = sp + 2;
            return dispatch_word(
                ctx,
                pc,
                next_sp,
                gas - gas_mod.warm_storage_read,
                next_sp[0],
            );
        }
    }
    return run_sync(op.SSTORE, ctx, pc, sp, gas, key);
}

fn h_staticcall_berlin(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 6)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, gas_mod.warm_storage_read);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    const gas_req = abi.from_limbs(t0, t1, t2, t3);
    if (ctx.fork_ops.staticcall_fn) |sc_fn| {
        if (sc_fn(ctx.evm, ctx.frame, sp, sub[0], gas_req)) |res| {
            if (res.exit) |ex| {
                flush_state(ctx, pc - 1, sp, res.gas_out, gas_req);
                return ex;
            }
            return dispatch_limbs(ctx, pc, sp + 5, res.gas_out, res.success, 0, 0, 0);
        }
    }
    return run_sync(op.STATICCALL, ctx, pc, sp, sub[0], gas_req);
}

fn h_delegatecall_berlin(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (need_inputs(ctx, sp, 6)) return fail_underflow(ctx, pc, sp, gas);
    const sub = @subWithOverflow(gas, gas_mod.warm_storage_read);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    if (ctx.evm.try_inline_empty_delegatecall(ctx.frame, sp, sub[0])) |res| {
        if (res.exit) |ex| {
            flush_state(ctx, pc - 1, sp, res.gas_out, abi.from_limbs(t0, t1, t2, t3));
            return ex;
        }
        return dispatch_limbs(ctx, pc, sp + 5, res.gas_out, res.success, 0, 0, 0);
    }
    return run_sync(op.DELEGATECALL, ctx, pc, sp, sub[0], abi.from_limbs(t0, t1, t2, t3));
}

inline fn run_sync(
    byte: u8,
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    tos: u256,
) Exit {
    flush_state(ctx, pc, sp, gas, tos);
    if (ctx.fork_ops.sync_fn(byte, ctx.frame, ctx.evm)) |halt| return halt;
    const next_sp = ctx.frame.fast_sp;
    return dispatch_word(ctx, pc, next_sp, ctx.frame.gas, next_sp[0]);
}

fn h_sync_op(
    ctx: *ColdCtx,
    pc: [*]const u8,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const byte = (pc - 1)[0];
    const info = op.table[byte];
    const len = (@intFromPtr(ctx.stack_base) - @intFromPtr(sp)) >> 5;
    if (len < info.inputs) return fail_underflow(ctx, pc, sp, gas);
    if (len - info.inputs + info.outputs > stack_module.limit) {
        return fail_overflow(ctx, pc, sp, gas);
    }
    const cost = ctx.fork_ops.costs[byte];
    const sub = @subWithOverflow(gas, cost);
    if (sub[1] != 0) return fail_oog(ctx, pc, sp);
    return run_sync(byte, ctx, pc, sp, sub[0], abi.from_limbs(t0, t1, t2, t3));
}

fn sync_bridge_for(comptime fork: Fork) SyncBridgeFn {
    return &struct {
        fn call(byte: u8, frame: *Frame, evm: *Evm) ?Exit {
            return interpreter.execute_downward_runtime(fork, byte, frame, evm);
        }
    }.call;
}

fn staticcall_bridge_for(comptime fork: Fork) ?InlineStaticFn {
    if (comptime !fork.at_least(.berlin)) return null;
    return &struct {
        fn call(
            evm: *Evm,
            frame: *Frame,
            sp: [*]u256,
            gas_in: u64,
            gas_req: u256,
        ) ?evm_module.InlineStaticOutcome {
            return evm.try_inline_staticcall(fork, frame, sp, gas_in, gas_req);
        }
    }.call;
}

fn cold_fork_ops_ptr(comptime fork: Fork) *const ColdForkOps {
    return &struct {
        const ops: ColdForkOps = .{
            .sync_fn = sync_bridge_for(fork),
            .staticcall_fn = staticcall_bridge_for(fork),
            .costs = &schedule_mod.all_fork_tables[@backingInt(fork)].costs,
            .has_shifts = fork.at_least(.constantinople),
        };
    }.ops;
}

// ------------------------------------------------------------------ comptime dispatch tables

fn build_cold_table(comptime fork: Fork) [256]ColdHandler {
    var t: [256]ColdHandler = @splat(&h_sync_op);
    fill_arith_bitwise(&t);
    fill_stack_mem_env(fork, &t);
    t[op.STOP] = &h_stop;
    t[op.KECCAK256] = &h_keccak256;
    if (fork.at_least(.berlin)) {
        t[op.SLOAD] = &h_sload_berlin;
        t[op.SSTORE] = &h_sstore_berlin;
        t[op.STATICCALL] = &h_staticcall_berlin;
        t[op.DELEGATECALL] = &h_delegatecall_berlin;
    }
    t[op.JUMP] = &h_jump;
    t[op.JUMPI] = &h_jumpi;
    t[op.JUMPDEST] = &h_jumpdest;
    t[op.RETURN] = return_handler(.return_);
    t[op.REVERT] = return_handler(.revert);
    const defined = schedule_mod.all_fork_tables[@backingInt(fork)].defined;
    inline for (0..256) |i| {
        if (!defined[i]) t[i] = h_exit_invalid_op;
    }
    t[op.INVALID] = h_exit_invalid_fe;
    return t;
}

fn fill_arith_bitwise(t: *[256]ColdHandler) void {
    t[op.ADD] = binop_handler(3, interpreter.add);
    t[op.MUL] = binop_handler(5, interpreter.mul);
    t[op.SUB] = binop_handler(3, interpreter.sub);
    t[op.DIV] = cold_divide_handler(uint.div, false);
    t[op.SDIV] = binop_handler(5, interpreter.sdiv);
    t[op.MOD] = cold_divide_handler(uint.rem, true);
    t[op.SMOD] = binop_handler(5, interpreter.smod);
    t[op.ADDMOD] = ternop_handler(8, interpreter.addmod);
    t[op.MULMOD] = ternop_handler(8, interpreter.mulmod);
    t[op.SIGNEXTEND] = binop_handler(5, interpreter.signextend);
    t[op.LT] = &h_lt;
    t[op.GT] = &h_gt;
    t[op.SLT] = binop_handler(3, interpreter.slt);
    t[op.SGT] = binop_handler(3, interpreter.sgt);
    t[op.EQ] = &h_eq;
    t[op.ISZERO] = &h_iszero;
    t[op.AND] = &h_and;
    t[op.OR] = &h_or;
    t[op.XOR] = &h_xor;
    t[op.NOT] = &h_not;
    t[op.BYTE] = binop_handler(3, interpreter.byte);
    t[op.SHL] = binop_handler(3, interpreter.shl);
    t[op.SHR] = binop_handler(3, interpreter.shr);
    t[op.SAR] = binop_handler(3, interpreter.sar);
    t[op.CLZ] = &h_clz;
}

fn fill_stack_mem_env(comptime fork: Fork, t: *[256]ColdHandler) void {
    t[op.POP] = &h_pop;
    t[op.MLOAD] = &h_mload;
    t[op.MSTORE] = &h_mstore;
    t[op.MSTORE8] = &h_mstore8;
    t[op.MCOPY] = &h_mcopy;
    t[op.CALLDATACOPY] = &h_calldatacopy;
    t[op.RETURNDATACOPY] = &h_returndatacopy;
    t[op.CALLDATALOAD] = &h_calldataload;
    t[op.CALLDATASIZE] = push_u64_env(2, get_calldatasize);
    t[op.CODESIZE] = push_u64_env(2, get_codesize);
    t[op.PC] = push_u64_env(2, get_pc);
    t[op.MSIZE] = push_u64_env(2, get_msize);
    t[op.GAS] = push_u64_env(2, get_gas);
    t[op.ADDRESS] = push_u256_env(2, get_address);
    t[op.ORIGIN] = push_u256_env(2, get_origin);
    t[op.CALLER] = push_u256_env(2, get_caller);
    t[op.CALLVALUE] = push_u256_env(2, get_callvalue);
    t[op.GASPRICE] = push_u256_env(2, get_gasprice);
    t[op.RETURNDATASIZE] = push_u64_env(2, get_returndatasize);
    t[op.COINBASE] = push_u256_env(2, get_coinbase);
    t[op.TIMESTAMP] = push_u64_env(2, get_timestamp);
    t[op.NUMBER] = push_u64_env(2, get_number);
    t[op.PREVRANDAO] = push_u256_env(
        2,
        if (fork.at_least(.merge)) get_prevrandao else get_difficulty,
    );
    t[op.GASLIMIT] = push_u64_env(2, get_gaslimit);
    t[op.CHAINID] = push_u64_env(2, get_chainid);
    t[op.BASEFEE] = push_u256_env(2, get_basefee);
    t[op.BLOBBASEFEE] = push_u256_env(2, get_blobbasefee);
    t[op.BLOBHASH] = &h_blobhash;
    t[op.PUSH0] = &h_push0;
    inline for (0..32) |i| t[op.PUSH1 + i] = push_handler(@intCast(i + 1));
    inline for (1..17) |n| {
        t[op.DUP1 + n - 1] = dup_handler(n);
        t[op.SWAP1 + n - 1] = swap_handler(n);
    }
}

fn cold_table_ptr(comptime fork: Fork) *const [256]ColdHandler {
    return &struct {
        const table: [256]ColdHandler = blk: {
            @setEvalBranchQuota(100_000);
            break :blk build_cold_table(fork);
        };
    }.table;
}

/// Run `frame` on raw `frame.raw_code` via `preserve_none` TCO without schedule allocation.
pub fn run(comptime fork: Fork, evm: *Evm, frame: *Frame, allow_osr: bool) RunResult {
    const code = frame.raw_code;
    if (frame.pc >= code.len) return .{ .exit = .stop };
    const arena_mark = evm.arena.mark();
    var jd = LazyJumpDests{};
    defer if (jd.initialized) evm.arena.release(arena_mark);
    var ctx = ColdCtx{
        .stack_base = frame.fast_base,
        .stack_limit_ptr = frame.fast_base - stack_module.limit,
        .code_ptr = code.ptr,
        .code_end = code.ptr + code.len,
        .code_len = code.len,
        .osr_gas_limit = if (!allow_osr) 0 else frame.gas -| LazyJumpDests.osr_gas_for(code.len),
        .table = cold_table_ptr(fork),
        .fork_ops = cold_fork_ops_ptr(fork),
        .frame = frame,
        .evm = evm,
        .jd = &jd,
        .initial_gas = frame.gas,
        .allow_osr = allow_osr,
    };
    const sp = frame.fast_sp;
    const tos = abi.to_limbs(sp[0]);
    const start_pc = code.ptr + frame.pc;
    const exit = ctx.table[start_pc[0]](
        &ctx,
        start_pc + 1,
        sp,
        frame.gas,
        tos[0],
        tos[1],
        tos[2],
        tos[3],
    );
    if (ctx.osr_promoted) return .{ .osr_promote = ctx.osr_target };
    return .{ .exit = exit };
}

test "tco_cold: zero-size KECCAK256 with huge offset returns empty digest without OOG" {
    const testing = std.testing;
    const MemoryDatabase = @import("memory_db.zig").MemoryDatabase;
    const State = @import("state.zig").State;
    const state_mod = @import("state.zig");
    const transaction = @import("transaction.zig");
    var db = MemoryDatabase.init(testing.allocator);
    defer db.deinit();
    const code = [_]u8{
        0x60, 0x00, 0x64, 0xff, 0xff, 0xff, 0xff, 0xff, 0x20,
        0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    };
    var target: [20]u8 = @splat(0);
    target[19] = 0x42;
    var caller: [20]u8 = @splat(0);
    caller[19] = 0x01;
    try db.put_account(target, 0, 0, &code);
    try db.put_account(caller, 1_000_000_000, 0, &.{});
    const limits = state_mod.Limits.for_block_gas(100_000);
    var state = try State.init(testing.allocator, db.interface(), limits);
    defer state.deinit(testing.allocator);
    var machine = try Evm.init(testing.allocator, .{ .tier_mode = .cold_only }, &state);
    defer machine.deinit(testing.allocator);
    machine.block = .{ .base_fee = 0, .gas_limit = 100_000 };
    const tx = transaction.TxEnv{
        .caller = caller,
        .to = target,
        .gas_limit = 100_000,
    };
    const res = try transaction.transact(&machine, .cancun, &tx);
    try testing.expect(res == .executed);
    try testing.expect(res.executed.exit == .return_);
    try testing.expectEqualSlices(u8, &crypto.keccak.empty_digest, res.executed.output);
}

fn run_cold_vs_interp(code: []const u8, input: []const u8, gas_limit: u64) !void {
    const testing = std.testing;
    const MemoryDatabase = @import("memory_db.zig").MemoryDatabase;
    const State = @import("state.zig").State;
    const state_mod = @import("state.zig");
    const transaction = @import("transaction.zig");
    var target: [20]u8 = @splat(0);
    target[19] = 0x42;
    var caller: [20]u8 = @splat(0);
    caller[19] = 0x01;
    const TierMode = @import("env.zig").TierMode;
    const tiers = [_]TierMode{ .cold_only, .interpreter };
    var exits: [2]Exit = undefined;
    var gas_used: [2]u64 = undefined;
    var outs: [2][64]u8 = @splat(@splat(0));
    var out_lens: [2]usize = undefined;
    for (tiers, 0..) |tier, i| {
        var db = MemoryDatabase.init(testing.allocator);
        defer db.deinit();
        try db.put_account(target, 0, 0, code);
        try db.put_account(caller, 1_000_000_000, 0, &.{});
        const limits = state_mod.Limits.for_block_gas(gas_limit);
        var state = try State.init(testing.allocator, db.interface(), limits);
        defer state.deinit(testing.allocator);
        var machine = try Evm.init(testing.allocator, .{ .tier_mode = tier }, &state);
        defer machine.deinit(testing.allocator);
        machine.block = .{ .base_fee = 0, .gas_limit = gas_limit };
        const tx = transaction.TxEnv{
            .caller = caller,
            .to = target,
            .data = input,
            .gas_limit = gas_limit,
        };
        const res = try transaction.transact(&machine, .cancun, &tx);
        try testing.expect(res == .executed);
        exits[i] = res.executed.exit;
        gas_used[i] = res.executed.gas_used;
        out_lens[i] = res.executed.output.len;
        @memcpy(outs[i][0..out_lens[i]], res.executed.output);
    }
    try testing.expectEqual(exits[1], exits[0]);
    try testing.expectEqual(gas_used[1], gas_used[0]);
    try testing.expectEqualSlices(u8, outs[1][0..out_lens[1]], outs[0][0..out_lens[0]]);
}

test "tco_cold: solidity checked arith and stack superinstructions match reference" {
    // Tests checked_mul, checked_add, checked_sub, swap3_ret, swap1_jump, swap1_pop, swap2_swap1,
    // pop_pop, push1+{mstore,mload,add,shl,shr}, and {iszero,eq,lt,gt}+push2+jumpi vs interpreter.
    const mul_code = [_]u8{
        // 00: push ret=0x001f, calldata[0], calldata[32], jump 0x000e
        0x61, 0x00, 0x25, 0x60, 0x00, 0x35, 0x60, 0x20, 0x35, 0x61, 0x00, 0x0d, 0x56,
        // 0d: JUMPDEST; checked_mul -> ok=0x001e, overflow -> REVERT(0,0)
        0x5b, 0x80, 0x82, 0x02, 0x81, 0x15, 0x82, 0x82, 0x04, 0x84, 0x14, 0x17, 0x61,
        0x00, 0x1f, 0x57, 0x5f, 0x5f, 0xfd,
        // 1f: JUMPDEST; SWAP3; SWAP2; POP; POP; JUMP
        0x5b, 0x92, 0x91, 0x50, 0x50, 0x56,
        // 25: JUMPDEST; PUSH1 0; MSTORE; PUSH1 0; MLOAD; PUSH1 3; ADD; PUSH1 4; SHL; PUSH1 2; SHR;
        //     PUSH1 0; MSTORE; PUSH1 0x20; PUSH1 0; RETURN
        0x5b,
        0x60, 0x00, 0x52, 0x60, 0x00, 0x51, 0x60, 0x03, 0x01, 0x60, 0x04, 0x1b, 0x60,
        0x02, 0x1c, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    };
    const add_sub_code = [_]u8{
        // 00: call checked_add(a, b) -> 0x001a, then checked_sub(sum, b) -> 0x0033
        0x61, 0x00, 0x21, 0x60, 0x00, 0x35, 0x60, 0x20, 0x35, 0x61, 0x00, 0x0d, 0x56,
        // 0d: JUMPDEST; checked_add -> ok=0x001b
        0x5b, 0x80, 0x82, 0x01, 0x80, 0x82, 0x11, 0x15, 0x61, 0x00, 0x1b, 0x57, 0x5f,
        0x5f, 0xfd,
        // 1b: JUMPDEST; SWAP3; SWAP2; POP; POP; JUMP
        0x5b, 0x92, 0x91, 0x50, 0x50, 0x56,
        // 21: JUMPDEST; [sum] -> push ret=0x0038, sum, calldata[32], jump 0x002d
        0x5b, 0x61, 0x00, 0x3a, 0x90,
        0x60, 0x20, 0x35, 0x90, 0x61, 0x00, 0x2c, 0x56,
        // 2c: JUMPDEST; checked_sub(tos=sum, sp[1]=b) -> ok=0x001b
        0x5b, 0x81, 0x81, 0x03, 0x81,
        0x81, 0x11, 0x15, 0x61, 0x00, 0x1b, 0x57, 0x5f, 0x5f, 0xfd,
        // 3a: JUMPDEST; exercise swap2+swap1, swap1+pop, pop+pop, swap1+jump, cmp+push2+jumpi
        0x5b, 0x60, 0x01,
        0x60, 0x02, 0x91, 0x90, 0x90, 0x50, 0x60, 0x07, 0x60, 0x08, 0x50, 0x50, 0x60,
        0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    };
    var inputs: [4][64]u8 = @splat(@splat(0));
    // [0]: normal small (7, 9)
    inputs[0][31] = 7;
    inputs[0][63] = 9;
    // [1]: b == 0 (7, 0)
    inputs[1][31] = 7;
    // [2]: overflow mul & add (max u256, 2)
    @memset(inputs[2][0..32], 0xff);
    inputs[2][63] = 2;
    // [3]: large non-overflow (10^18, 10^18)
    std.mem.writeInt(u64, inputs[3][24..32], 1_000_000_000_000_000_000, .big);
    std.mem.writeInt(u64, inputs[3][56..64], 1_000_000_000_000_000_000, .big);
    for (inputs) |in| {
        try run_cold_vs_interp(&mul_code, &in, 100_000);
        try run_cold_vs_interp(&add_sub_code, &in, 100_000);
    }
    // Low-gas boundary checks around exact superinstruction thresholds.
    for ([_]u64{ 21_300, 21_320, 21_350, 21_380 }) |g| {
        try run_cold_vs_interp(&mul_code, &inputs[0], g);
        try run_cold_vs_interp(&add_sub_code, &inputs[0], g);
    }
}
