//! C-ABI runtime helpers called by Tier 2 native JIT machine code.
//!
//! Covers wide 256-bit division/shifts, memory expansion slow paths, KECCAK256
//! (with direct ARMv8.2 SHA3 32B/64B fast paths), single-probe warm SLOAD,
//! SSTORE, and fork-accurate stateful host opcodes.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const ctx_mod = @import("context.zig");
const op = @import("../opcode.zig");
const gas_mod = @import("../gas.zig");
const uint = @import("../uint.zig");
const primitives = @import("../primitives.zig");
const memory_mod = @import("../memory.zig");
const interpreter = @import("../interpreter.zig");
const evm_module = @import("../evm.zig");
const state_mod = @import("../state.zig");
const Fork = @import("../fork.zig").Fork;
const bytecode = @import("../bytecode.zig");
const stack_module = @import("../stack.zig");
const tco_abi = @import("../tco_abi.zig");
const precompiles = @import("../precompiles.zig");
const native = @import("../native.zig");
const jit_cache = @import("cache.zig");
const crypto = @import("../../../common/crypto/root.zig");

const JitContext = ctx_mod.JitContext;
const ExitCode = ctx_mod.ExitCode;
const RuntimeHelpers = ctx_mod.RuntimeHelpers;
const Frame = evm_module.Frame;
const Evm = evm_module.Evm;

pub const HostState = struct {
    evm: *Evm,
    frame: *Frame,
};

inline fn host_of(ctx: *JitContext) *HostState {
    return @ptrCast(@alignCast(ctx.host_ctx));
}

pub fn exit_to_code(exit: evm_module.Exit) ExitCode {
    return switch (exit) {
        .stop => .stop,
        .return_ => .return_ok,
        .revert => .revert,
        .out_of_gas => .out_of_gas,
        .stack_underflow => .stack_underflow,
        .stack_overflow => .stack_overflow,
        .invalid_jump => .invalid_jump,
        .invalid_opcode => .invalid_opcode,
        .invalid_fe_opcode => .invalid_fe_opcode,
        .static_violation => .static_violation,
        .return_data_out_of_bounds => .return_data_out_of_bounds,
        .call => .call,
        .create => .create,
        .self_destruct => .self_destruct,
        .fatal => .fatal,
        else => .invalid_opcode,
    };
}

pub fn code_to_exit(code: ExitCode) evm_module.Exit {
    return switch (code) {
        .stop => .stop,
        .return_ok => .return_,
        .revert => .revert,
        .out_of_gas => .out_of_gas,
        .stack_underflow => .stack_underflow,
        .stack_overflow => .stack_overflow,
        .invalid_jump => .invalid_jump,
        .invalid_opcode => .invalid_opcode,
        .invalid_fe_opcode => .invalid_fe_opcode,
        .static_violation => .static_violation,
        .return_data_out_of_bounds => .return_data_out_of_bounds,
        .call => .call,
        .create => .create,
        .self_destruct => .self_destruct,
        .fatal => .fatal,
        .fallback => .fatal,
    };
}

// ------------------------------------------------------------------ pure math
const tail_call: std.builtin.CallModifier = if (builtin.zig_backend == .stage2_llvm)
    .always_tail
else
    .never_inline;

fn div_wide_tail(a: *const u256, b: *const u256, out: *u256) callconv(.c) void {
    const av = a.*;
    const bv = b.*;
    const al: [4]u64 = @bitCast(av);
    const bl: [4]u64 = @bitCast(bv);
    if ((bl[1] | bl[2] | bl[3]) == 0) {
        out.* = @bitCast(uint.div_u256_by_u64_quotient(al, bl[0]));
        return;
    }
    if ((bl[2] | bl[3]) == 0 and al[3] == 0) {
        const res = uint.div_u192_by_u128(al[0], al[1], al[2], bl[0], bl[1]);
        out.* = @bitCast([4]u64{ res.q0, res.q1, 0, 0 });
        return;
    }
    out.* = uint.div(av, bv);
}

noinline fn mod_wide_slow(a: u256, b: u256, out: *u256) void {
    out.* = uint.rem(a, b);
}

fn sdiv_wide_tail(a: *const u256, b: *const u256, out: *u256) callconv(.c) void {
    const av = a.*;
    const bv = b.*;
    const neg_a = @as(i256, @bitCast(av)) < 0;
    const neg_b = @as(i256, @bitCast(bv)) < 0;
    const abs_a: u256 = if (neg_a) 0 -% av else av;
    const abs_b: u256 = if (neg_b) 0 -% bv else bv;
    const al: [4]u64 = @bitCast(abs_a);
    const bl: [4]u64 = @bitCast(abs_b);
    const q: u256 = if ((bl[1] | bl[2] | bl[3]) == 0)
        @bitCast(uint.div_u256_by_u64_quotient(al, bl[0]))
    else if ((bl[2] | bl[3]) == 0 and al[3] == 0) blk: {
        const res = uint.div_u192_by_u128(al[0], al[1], al[2], bl[0], bl[1]);
        break :blk @bitCast([4]u64{ res.q0, res.q1, 0, 0 });
    } else uint.div(abs_a, abs_b);
    out.* = if (neg_a != neg_b) 0 -% q else q;
}

noinline fn smod_wide_slow(abs_a: u256, abs_b: u256, neg_a: bool, out: *u256) void {
    const r = uint.rem(abs_a, abs_b);
    out.* = if (neg_a) 0 -% r else r;
}

fn div_u192_by_u128_tail(a: *const u256, b: *const u256, out: *u256) callconv(.c) void {
    const al: [4]u64 = @bitCast(a.*);
    const bl: [4]u64 = @bitCast(b.*);
    assert(bl[1] != 0 and (bl[2] | bl[3]) == 0 and al[3] == 0);
    const res = uint.div_u192_by_u128_leaf(al[0], al[1], al[2], bl[0], bl[1]);
    out.* = @bitCast([4]u64{ res.q0, res.q1, 0, 0 });
}

fn h_div(a: *const u256, b: *const u256, out: *u256) callconv(.c) void {
    const bv = b.*;
    if (bv == 0) {
        out.* = 0;
        return;
    }
    const av = a.*;
    const al: [4]u64 = @bitCast(av);
    const bl: [4]u64 = @bitCast(bv);
    if ((bl[1] | bl[2] | bl[3]) == 0) {
        if ((al[2] | al[3]) == 0) {
            if (al[1] < bl[0]) {
                out.* = uint.div_u128_lt_by_u64(al[1], al[0], bl[0]);
                return;
            }
            const q1 = al[1] / bl[0];
            const rem_hi = al[1] - q1 * bl[0];
            const q0 = uint.div_u128_lt_by_u64(rem_hi, al[0], bl[0]);
            out.* = @bitCast([4]u64{ q0, q1, 0, 0 });
            return;
        }
        return @call(tail_call, div_wide_tail, .{ a, b, out });
    }
    if ((bl[2] | bl[3]) == 0 and al[3] == 0) {
        if (al[2] == 0) {
            out.* = uint.div_u128_by_u128_leaf(al[0], al[1], bl[0], bl[1]);
            return;
        }
        if (al[2] < bl[1] or (al[2] == bl[1] and al[1] < bl[0])) {
            out.* = uint.div_u192_lt_by_u128_leaf(al[0], al[1], al[2], bl[0], bl[1]);
            return;
        }
        return @call(tail_call, div_u192_by_u128_tail, .{ a, b, out });
    }
    return @call(tail_call, div_wide_tail, .{ a, b, out });
}

fn h_sdiv(a: *const u256, b: *const u256, out: *u256) callconv(.c) void {
    const bv = b.*;
    if (bv == 0) {
        out.* = 0;
        return;
    }
    const av = a.*;
    const neg_a = @as(i256, @bitCast(av)) < 0;
    const neg_b = @as(i256, @bitCast(bv)) < 0;
    const abs_a: u256 = if (neg_a) 0 -% av else av;
    const abs_b: u256 = if (neg_b) 0 -% bv else bv;
    const al: [4]u64 = @bitCast(abs_a);
    const bl: [4]u64 = @bitCast(abs_b);
    if ((bl[1] | bl[2] | bl[3]) == 0) {
        if ((al[2] | al[3]) == 0) {
            const q: u256 = if (al[1] < bl[0])
                uint.div_u128_lt_by_u64(al[1], al[0], bl[0])
            else blk: {
                const q1 = al[1] / bl[0];
                const rem_hi = al[1] - q1 * bl[0];
                const q0 = uint.div_u128_lt_by_u64(rem_hi, al[0], bl[0]);
                break :blk @bitCast([4]u64{ q0, q1, 0, 0 });
            };
            out.* = if (neg_a != neg_b) 0 -% q else q;
            return;
        }
        return @call(tail_call, sdiv_wide_tail, .{ a, b, out });
    }
    if ((bl[2] | bl[3]) == 0 and al[3] == 0) {
        if (al[2] == 0) {
            const q: u256 = uint.div_u128_by_u128_leaf(al[0], al[1], bl[0], bl[1]);
            out.* = if (neg_a != neg_b) 0 -% q else q;
            return;
        }
        if (al[2] < bl[1] or (al[2] == bl[1] and al[1] < bl[0])) {
            const q: u256 = uint.div_u192_lt_by_u128_leaf(al[0], al[1], al[2], bl[0], bl[1]);
            out.* = if (neg_a != neg_b) 0 -% q else q;
            return;
        }
    }
    return @call(tail_call, sdiv_wide_tail, .{ a, b, out });
}

fn h_mod(a: *const u256, b: *const u256, out: *u256) callconv(.c) void {
    const bv = b.*;
    if (bv == 0) {
        out.* = 0;
        return;
    }
    const av = a.*;
    const al: [4]u64 = @bitCast(av);
    const bl: [4]u64 = @bitCast(bv);
    if ((bl[1] | bl[2] | bl[3]) == 0) {
        out.* = if ((al[2] | al[3]) == 0)
            uint.div_rem_u128_by_u64(al[1], al[0], bl[0]).r
        else
            uint.div_rem_u256_by_u64(al, bl[0]).r;
        return;
    }
    return @call(.never_inline, mod_wide_slow, .{ av, bv, out });
}

fn h_smod(a: *const u256, b: *const u256, out: *u256) callconv(.c) void {
    const bv = b.*;
    if (bv == 0) {
        out.* = 0;
        return;
    }
    const av = a.*;
    const neg_a = @as(i256, @bitCast(av)) < 0;
    const neg_b = @as(i256, @bitCast(bv)) < 0;
    const abs_a: u256 = if (neg_a) 0 -% av else av;
    const abs_b: u256 = if (neg_b) 0 -% bv else bv;
    const al: [4]u64 = @bitCast(abs_a);
    const bl: [4]u64 = @bitCast(abs_b);
    if ((bl[1] | bl[2] | bl[3]) == 0) {
        const r: u256 = if ((al[2] | al[3]) == 0)
            uint.div_rem_u128_by_u64(al[1], al[0], bl[0]).r
        else
            uint.div_rem_u256_by_u64(al, bl[0]).r;
        out.* = if (neg_a) 0 -% r else r;
        return;
    }
    return @call(.never_inline, smod_wide_slow, .{ abs_a, abs_b, neg_a, out });
}
fn h_addmod(a: *const u256, b: *const u256, n: *const u256, out: *u256) callconv(.c) void {
    out.* = interpreter.addmod(a.*, b.*, n.*);
}
fn h_mulmod(a: *const u256, b: *const u256, n: *const u256, out: *u256) callconv(.c) void {
    out.* = interpreter.mulmod(a.*, b.*, n.*);
}
fn h_signextend(a: *const u256, b: *const u256, out: *u256) callconv(.c) void {
    out.* = interpreter.signextend(a.*, b.*);
}
fn h_byte(a: *const u256, b: *const u256, out: *u256) callconv(.c) void {
    out.* = interpreter.byte(a.*, b.*);
}
fn h_shl(a: *const u256, b: *const u256, out: *u256) callconv(.c) void {
    out.* = interpreter.shl(a.*, b.*);
}
fn h_shr(a: *const u256, b: *const u256, out: *u256) callconv(.c) void {
    out.* = interpreter.shr(a.*, b.*);
}
fn h_sar(a: *const u256, b: *const u256, out: *u256) callconv(.c) void {
    out.* = interpreter.sar(a.*, b.*);
}
fn h_clz(a: *const u256, out: *u256) callconv(.c) void {
    out.* = @clz(a.*);
}

fn h_exp(ctx: *JitContext, byte_gas: u32) callconv(.c) u32 {
    const base = ctx.stack_ptr[0];
    const power = ctx.stack_ptr[1];
    ctx.stack_ptr += 1;
    const bits: u64 = 256 - @as(u64, @clz(power));
    const cost: u64 = @as(u64, byte_gas) * ((bits + 7) / 8);
    if (ctx.gas_remaining < @as(i64, @intCast(cost))) return @backingInt(ExitCode.out_of_gas);
    ctx.gas_remaining -= @intCast(cost);
    ctx.stack_ptr[0] = interpreter.exponent(base, power);
    return 0;
}

// ------------------------------------------------------------------ memory & calldata

fn expand_ctx_mem(ctx: *JitContext, end: u64) bool {
    const hs = host_of(ctx);
    const mem = &hs.frame.memory;
    mem.len = @intCast(ctx.memory_len);
    const cost = mem.expansion_cost(0, end) orelse return false;
    if (ctx.gas_remaining < 0 or @as(u64, @intCast(ctx.gas_remaining)) < cost) return false;
    ctx.gas_remaining -= @intCast(cost);
    mem.grow(end);
    ctx.memory_len = mem.len;
    ctx.memory_cost = gas_mod.memory_cost(mem.len >> 5);
    return true;
}

fn h_mload(ctx: *JitContext) callconv(.c) u32 {
    const off_w = ctx.stack_ptr[0];
    if (off_w > std.math.maxInt(u32)) return @backingInt(ExitCode.out_of_gas);
    const off: u64 = @intCast(off_w);
    if (off + 32 > ctx.memory_len and !expand_ctx_mem(ctx, off + 32)) {
        return @backingInt(ExitCode.out_of_gas);
    }
    const word_ptr: *const [32]u8 = @ptrCast(ctx.memory_ptr[@intCast(off)..][0..32]);
    ctx.stack_ptr[0] = primitives.word_from_be(word_ptr);
    return 0;
}

fn h_mstore(ctx: *JitContext) callconv(.c) u32 {
    const off_w = ctx.stack_ptr[0];
    const val = ctx.stack_ptr[1];
    ctx.stack_ptr += 2;
    if (off_w > std.math.maxInt(u32)) return @backingInt(ExitCode.out_of_gas);
    const off: u64 = @intCast(off_w);
    if (off + 32 > ctx.memory_len and !expand_ctx_mem(ctx, off + 32)) {
        return @backingInt(ExitCode.out_of_gas);
    }
    const word_ptr: *[32]u8 = @ptrCast(ctx.memory_ptr[@intCast(off)..][0..32]);
    primitives.word_to_be(word_ptr, val);
    return 0;
}

fn h_mstore8(ctx: *JitContext) callconv(.c) u32 {
    const off_w = ctx.stack_ptr[0];
    const val = ctx.stack_ptr[1];
    ctx.stack_ptr += 2;
    if (off_w > std.math.maxInt(u32)) return @backingInt(ExitCode.out_of_gas);
    const off: u64 = @intCast(off_w);
    if (off + 1 > ctx.memory_len and !expand_ctx_mem(ctx, off + 1)) {
        return @backingInt(ExitCode.out_of_gas);
    }
    ctx.memory_ptr[@intCast(off)] = @truncate(val);
    return 0;
}

fn h_mcopy(ctx: *JitContext) callconv(.c) u32 {
    const dst_w = ctx.stack_ptr[0];
    const src_w = ctx.stack_ptr[1];
    const size_w = ctx.stack_ptr[2];
    ctx.stack_ptr += 3;
    if (size_w == 0) return 0;
    if (dst_w > std.math.maxInt(u32) or src_w > std.math.maxInt(u32) or
        size_w > std.math.maxInt(u32))
    {
        return @backingInt(ExitCode.out_of_gas);
    }
    const dst: u64 = @intCast(dst_w);
    const src: u64 = @intCast(src_w);
    const count: u64 = @intCast(size_w);
    const end = @max(dst, src) + count;
    if (end > ctx.memory_len and !expand_ctx_mem(ctx, end)) {
        return @backingInt(ExitCode.out_of_gas);
    }
    const copy_gas = gas_mod.copy_cost(count);
    if (ctx.gas_remaining < 0 or @as(u64, @intCast(ctx.gas_remaining)) < copy_gas) {
        return @backingInt(ExitCode.out_of_gas);
    }
    ctx.gas_remaining -= @intCast(copy_gas);
    const n: usize = @intCast(count);
    if (dst <= src) {
        std.mem.copyForwards(
            u8,
            ctx.memory_ptr[@intCast(dst)..][0..n],
            ctx.memory_ptr[@intCast(src)..][0..n],
        );
    } else {
        std.mem.copyBackwards(
            u8,
            ctx.memory_ptr[@intCast(dst)..][0..n],
            ctx.memory_ptr[@intCast(src)..][0..n],
        );
    }
    return 0;
}

fn h_calldataload(ctx: *JitContext) callconv(.c) void {
    const off = ctx.stack_ptr[0];
    const input = ctx.calldata_ptr[0..ctx.calldata_len];
    var word: [32]u8 = undefined;
    memory_mod.copy_padded(&word, input, off);
    ctx.stack_ptr[0] = primitives.word_from_be(&word);
}

fn h_ret(ctx: *JitContext, _: u32) callconv(.c) u32 {
    const off_w = ctx.stack_ptr[0];
    const size_w = ctx.stack_ptr[1];
    ctx.stack_ptr += 2;
    if (size_w == 0) {
        ctx.output_offset = 0;
        ctx.output_len = 0;
        return 0;
    }
    if (off_w > std.math.maxInt(u32) or size_w > std.math.maxInt(u32)) {
        return @backingInt(ExitCode.out_of_gas);
    }
    const off: u64 = @intCast(off_w);
    const size: u64 = @intCast(size_w);
    if (off + size > ctx.memory_len and !expand_ctx_mem(ctx, off + size)) {
        return @backingInt(ExitCode.out_of_gas);
    }
    ctx.output_offset = @intCast(off);
    ctx.output_len = @intCast(size);
    return 0;
}

fn h_keccak256(ctx: *JitContext) callconv(.c) u32 {
    const off_w = ctx.stack_ptr[0];
    const size_w = ctx.stack_ptr[1];
    ctx.stack_ptr += 1;
    if (size_w == 0) {
        ctx.stack_ptr[0] = primitives.b256_to_u256(crypto.keccak.empty_digest);
        return 0;
    }
    if (off_w > std.math.maxInt(u32) or size_w > std.math.maxInt(u32)) {
        return @backingInt(ExitCode.out_of_gas);
    }
    const off: u64 = @intCast(off_w);
    const size: u64 = @intCast(size_w);
    if (off + size > ctx.memory_len and !expand_ctx_mem(ctx, off + size)) {
        return @backingInt(ExitCode.out_of_gas);
    }
    const word_gas = gas_mod.keccak256_word * gas_mod.words_for(size);
    if (ctx.gas_remaining < 0 or @as(u64, @intCast(ctx.gas_remaining)) < word_gas) {
        return @backingInt(ExitCode.out_of_gas);
    }
    ctx.gas_remaining -= @intCast(word_gas);
    const data = ctx.memory_ptr[@intCast(off)..][0..@intCast(size)];
    const evm = host_of(ctx).evm;
    const has_fast_keccak = comptime (crypto.keccak.arm64.supported or
        crypto.keccak.x86_64.supported);
    if (comptime has_fast_keccak) {
        if (evm.keccak_memo.entries.len == 0) {
            if (size == 32) return h_keccak_word_32(data.ptr, &ctx.stack_ptr[0]);
            if (size == 64) return h_keccak_word_64(data.ptr, &ctx.stack_ptr[0]);
        }
    }
    ctx.stack_ptr[0] = primitives.b256_to_u256(evm.keccak_memo.hash(data));
    return 0;
}

fn h_keccak_word_32(input: [*]const u8, out: *u256) callconv(.c) u32 {
    if (comptime crypto.keccak.arm64.supported) {
        return crypto.keccak.arm64.hash_word_32(input[0..32], out);
    }
    if (comptime crypto.keccak.x86_64.supported) {
        return crypto.keccak.x86_64.hash_word_32(input[0..32], out);
    }
    unreachable;
}

fn h_keccak_word_64(input: [*]const u8, out: *u256) callconv(.c) u32 {
    if (comptime crypto.keccak.arm64.supported) {
        return crypto.keccak.arm64.hash_word_64(input[0..64], out);
    }
    if (comptime crypto.keccak.x86_64.supported) {
        return crypto.keccak.x86_64.hash_word_64(input[0..64], out);
    }
    unreachable;
}

// ------------------------------------------------------------------ fork-specific host

fn sync_in(ctx: *JitContext, hs: *HostState) void {
    hs.frame.fast_sp = ctx.stack_ptr;
    hs.frame.gas = if (ctx.gas_remaining > 0) @intCast(ctx.gas_remaining) else 0;
    hs.frame.memory.len = @intCast(ctx.memory_len);
}

fn sync_out(ctx: *JitContext, hs: *HostState) void {
    ctx.stack_ptr = @alignCast(hs.frame.fast_sp);
    ctx.gas_remaining = @intCast(hs.frame.gas);
    ctx.memory_len = hs.frame.memory.len;
    ctx.memory_cost = gas_mod.memory_cost(hs.frame.memory.len >> 5);
}

const slot_victim_sets: usize = 512;
const slot_victim_mask: usize = slot_victim_sets - 1;
const slot_victim_scan_max: usize = 1024;
const slot_victim_empty: u64 = std.math.maxInt(u64);
var slot_victim: [slot_victim_sets]u64 = @splat(slot_victim_empty);

inline fn victim_slot_set(account: *const state_mod.Account, key: u256) usize {
    const s: [4]u64 = @bitCast(key);
    const addr_lo = std.mem.readInt(u64, account.address[12..20], .little);
    const h = s[0] ^ (s[1] >> 3) ^ (s[2] >> 7) ^ addr_lo;
    return @as(usize, @truncate(h ^ (h >> 11))) & slot_victim_mask;
}

inline fn lookup_slot_victim(
    state: *const state_mod.State,
    account: *const state_mod.Account,
    key: u256,
) ?*state_mod.Slot {
    const touched = state.touched_slots();
    const packed_pair = @atomicLoad(u64, &slot_victim[victim_slot_set(account, key)], .monotonic);
    const pair: [2]u32 = .{ @truncate(packed_pair), @truncate(packed_pair >> 32) };
    inline for (0..2) |way| {
        const idx = pair[way];
        if (idx < touched.len) {
            const entry = touched[idx];
            const slot = entry.slot;
            if (entry.key.slot == key and
                slot.warm_tx == state.tx_id and
                slot.original_tx == state.tx_id and
                slot.epoch == account.storage_epoch and
                std.mem.eql(u8, &entry.key.address, &account.address))
            {
                return slot;
            }
        }
    }
    return null;
}

fn remember_slot_victim(
    state: *const state_mod.State,
    account: *const state_mod.Account,
    key: u256,
    target: *const state_mod.Slot,
    prev_len: usize,
) void {
    const touched = state.touched_slots();
    assert(touched.len >= prev_len);
    const idx: u32 = if (touched.len == prev_len + 1 and touched[prev_len].slot == target)
        @intCast(prev_len)
    else blk: {
        if (touched.len > slot_victim_scan_max) return;
        var i: usize = touched.len;
        while (i > 0) {
            i -= 1;
            if (touched[i].slot == target) break :blk @intCast(i);
        }
        return;
    };
    const set = victim_slot_set(account, key);
    const prev = @atomicLoad(u64, &slot_victim[set], .monotonic);
    const prev0: u32 = @truncate(prev);
    if (prev0 == idx) return;
    const next: u64 = @as(u64, idx) | (@as(u64, prev0) << 32);
    @atomicStore(u64, &slot_victim[set], next, .monotonic);
}

fn sload_slow(comptime fork: Fork) ctx_mod.CtxFn {
    return &struct {
        noinline fn run(ctx: *JitContext) callconv(.c) u32 {
            @branchHint(.cold);
            const hs = host_of(ctx);
            if (comptime fork.at_least(.berlin)) {
                if (ctx.gas_remaining >= gas_mod.cold_sload_extra) {
                    const key = ctx.stack_ptr[0];
                    const prev_len = hs.evm.state.touched_slots().len;
                    const access = hs.evm.state.storage_access_uncached(
                        hs.frame.account,
                        key,
                    ) catch |err| {
                        _ = hs.evm.fail(err);
                        return @backingInt(ExitCode.fatal);
                    };
                    if (access.is_cold) ctx.gas_remaining -= gas_mod.cold_sload_extra;
                    remember_slot_victim(
                        hs.evm.state,
                        hs.frame.account,
                        key,
                        access.slot,
                        prev_len,
                    );
                    ctx.stack_ptr[0] = access.slot.present;
                    return 0;
                }
            }
            sync_in(ctx, hs);
            const res = interpreter.execute_downward(fork, op.SLOAD, hs.frame, hs.evm);
            sync_out(ctx, hs);
            return if (res) |ex| @backingInt(exit_to_code(ex)) else 0;
        }
    }.run;
}

fn sload_fn(comptime fork: Fork) ctx_mod.CtxFn {
    return &struct {
        fn run(ctx: *JitContext) callconv(.c) u32 {
            if (comptime fork.at_least(.berlin)) {
                const hs = host_of(ctx);
                if (lookup_slot_victim(hs.evm.state, hs.frame.account, ctx.stack_ptr[0])) |slot| {
                    ctx.stack_ptr[0] = slot.present;
                    return 0;
                }
            }
            return sload_slow(fork)(ctx);
        }
    }.run;
}

fn sstore_fn(comptime fork: Fork) ctx_mod.CtxFn {
    return &struct {
        fn run(ctx: *JitContext) callconv(.c) u32 {
            const hs = host_of(ctx);
            if (comptime fork.at_least(.berlin)) {
                if (!hs.frame.is_static and ctx.gas_remaining > gas_mod.call_stipend) {
                    const key = ctx.stack_ptr[0];
                    const val = ctx.stack_ptr[1];
                    const done = hs.evm.state.warm_sstore_dirty(hs.frame.account, key, val) catch
                        return @backingInt(ExitCode.fatal);
                    if (done) {
                        ctx.stack_ptr += 2;
                        ctx.gas_remaining -= gas_mod.warm_storage_read;
                        return 0;
                    }
                }
            }
            sync_in(ctx, hs);
            const res = interpreter.execute_downward(fork, op.SSTORE, hs.frame, hs.evm);
            sync_out(ctx, hs);
            return if (res) |ex| @backingInt(exit_to_code(ex)) else 0;
        }
    }.run;
}

fn push_env_u256(ctx: *JitContext, val: u256) u32 {
    ctx.stack_ptr -= 1;
    ctx.stack_ptr[0] = val;
    return 0;
}

fn fast_copy_to_mem(ctx: *JitContext, src: []const u8, is_returndata: bool) u32 {
    const dst_w = ctx.stack_ptr[0];
    const src_w = ctx.stack_ptr[1];
    const size_w = ctx.stack_ptr[2];
    ctx.stack_ptr += 3;
    if (is_returndata) {
        if (src_w > src.len or size_w > src.len - src_w) {
            return @backingInt(ExitCode.return_data_out_of_bounds);
        }
    }
    if (size_w == 0) return 0;
    if (dst_w > std.math.maxInt(u32) or size_w > std.math.maxInt(u32)) {
        return @backingInt(ExitCode.out_of_gas);
    }
    const dst: u64 = @intCast(dst_w);
    const size: u64 = @intCast(size_w);
    if (dst + size > ctx.memory_len and !expand_ctx_mem(ctx, dst + size)) {
        return @backingInt(ExitCode.out_of_gas);
    }
    const copy_gas = gas_mod.copy_cost(size);
    if (ctx.gas_remaining < 0 or @as(u64, @intCast(ctx.gas_remaining)) < copy_gas) {
        return @backingInt(ExitCode.out_of_gas);
    }
    ctx.gas_remaining -= @intCast(copy_gas);
    const out = ctx.memory_ptr[@intCast(dst)..][0..@intCast(size)];
    if (is_returndata) {
        @memcpy(out, src[@intCast(src_w)..][0..@intCast(size)]);
    } else {
        memory_mod.copy_padded(out, src, src_w);
    }
    return 0;
}

fn fast_log(ctx: *JitContext, hs: *HostState, topic_count: u8) u32 {
    if (ctx.is_static != 0) return @backingInt(ExitCode.static_violation);
    const offset_w = ctx.stack_ptr[0];
    const size_w = ctx.stack_ptr[1];
    var topics: [4]primitives.B256 = undefined;
    for (0..topic_count) |i| topics[i] = primitives.u256_to_b256(ctx.stack_ptr[2 + i]);
    ctx.stack_ptr += 2 + @as(usize, topic_count);
    var data: []const u8 = &.{};
    if (size_w != 0) {
        if (offset_w > std.math.maxInt(u32) or size_w > std.math.maxInt(u32)) {
            return @backingInt(ExitCode.out_of_gas);
        }
        const off: u64 = @intCast(offset_w);
        const size: u64 = @intCast(size_w);
        if (off + size > ctx.memory_len and !expand_ctx_mem(ctx, off + size)) {
            return @backingInt(ExitCode.out_of_gas);
        }
        const data_gas = gas_mod.log_data_byte * size;
        if (ctx.gas_remaining < 0 or @as(u64, @intCast(ctx.gas_remaining)) < data_gas) {
            return @backingInt(ExitCode.out_of_gas);
        }
        ctx.gas_remaining -= @intCast(data_gas);
        data = ctx.memory_ptr[@intCast(off)..][0..@intCast(size)];
    }
    hs.evm.state.log(hs.frame.address, topics[0..topic_count], data) catch |err| {
        _ = hs.evm.fail(err);
        return @backingInt(ExitCode.fatal);
    };
    return 0;
}

fn fast_tstore(ctx: *JitContext, hs: *HostState) u32 {
    if (ctx.is_static != 0) return @backingInt(ExitCode.static_violation);
    const key = ctx.stack_ptr[0];
    const val = ctx.stack_ptr[1];
    ctx.stack_ptr += 2;
    hs.evm.state.transient_store(hs.frame.address, key, val) catch |err| {
        _ = hs.evm.fail(err);
        return @backingInt(ExitCode.fatal);
    };
    return 0;
}

fn host_op_fn(comptime fork: Fork) ctx_mod.HostOpFn {
    return &struct {
        fn run(ctx: *JitContext, opcode_u32: u32) callconv(.c) u32 {
            const hs = host_of(ctx);
            const evm = hs.evm;
            const opcode: u8 = @intCast(opcode_u32);
            switch (opcode) {
                op.ORIGIN => return push_env_u256(ctx, primitives.address_to_u256(evm.tx.origin)),
                op.GASPRICE => return push_env_u256(ctx, evm.tx.gas_price),
                op.RETURNDATASIZE => return push_env_u256(ctx, evm.return_len),
                op.COINBASE => {
                    return push_env_u256(ctx, primitives.address_to_u256(evm.block.coinbase));
                },
                op.TIMESTAMP => return push_env_u256(ctx, evm.block.timestamp),
                op.NUMBER => return push_env_u256(ctx, evm.block.number),
                op.PREVRANDAO => return push_env_u256(ctx, if (fork.at_least(.merge))
                    primitives.b256_to_u256(evm.block.prevrandao)
                else
                    evm.block.difficulty),
                op.GASLIMIT => return push_env_u256(ctx, evm.block.gas_limit),
                op.CHAINID => return push_env_u256(ctx, evm.config.chain_id),
                op.BASEFEE => return push_env_u256(ctx, evm.block.base_fee),
                op.BLOBBASEFEE => return push_env_u256(ctx, evm.block.blob_base_fee),
                op.BLOBHASH => {
                    const idx = ctx.stack_ptr[0];
                    const hashes = evm.tx.blob_hashes;
                    ctx.stack_ptr[0] = if (idx < hashes.len)
                        primitives.b256_to_u256(hashes[@intCast(idx)])
                    else
                        0;
                    return 0;
                },
                op.CALLDATACOPY => return fast_copy_to_mem(
                    ctx,
                    ctx.calldata_ptr[0..ctx.calldata_len],
                    false,
                ),
                op.RETURNDATACOPY => return fast_copy_to_mem(
                    ctx,
                    evm.return_buffer[0..evm.return_len],
                    true,
                ),
                op.TLOAD => {
                    ctx.stack_ptr[0] = evm.state.transient_load(hs.frame.address, ctx.stack_ptr[0]);
                    return 0;
                },
                op.TSTORE => return fast_tstore(ctx, hs),
                op.LOG0...op.LOG4 => if (evm.tracer == null) {
                    return fast_log(ctx, hs, opcode - op.LOG0);
                },
                op.STATICCALL => if (comptime fork.at_least(.berlin)) {
                    if (try_fast_staticcall(fork, ctx, hs)) |rc| return rc;
                },
                op.DELEGATECALL => if (comptime fork.at_least(.berlin)) {
                    if (try_fast_empty_delegatecall(fork, ctx, hs)) |rc| return rc;
                },
                else => {},
            }
            sync_in(ctx, hs);
            const res = interpreter.execute_downward_runtime(fork, opcode, hs.frame, evm);
            sync_out(ctx, hs);
            if (res) |ex| {
                // SELFDESTRUCT success returns 0 so `ctx_call` preserves gas and exits cleanly.
                if (ex == .self_destruct) return 0;
                return @backingInt(exit_to_code(ex));
            }
            return 0;
        }
    }.run;
}

fn h_calldatacopy(ctx: *JitContext) callconv(.c) u32 {
    return fast_copy_to_mem(ctx, ctx.calldata_ptr[0..ctx.calldata_len], false);
}

fn h_returndatacopy(ctx: *JitContext) callconv(.c) u32 {
    const hs: *HostState = @ptrCast(@alignCast(ctx.host_ctx));
    const evm = hs.evm;
    return fast_copy_to_mem(ctx, evm.return_buffer[0..evm.return_len], true);
}

pub fn helpers_for(comptime fork: Fork) RuntimeHelpers {
    return .{
        .div = &h_div,
        .sdiv = &h_sdiv,
        .mod = &h_mod,
        .smod = &h_smod,
        .addmod = &h_addmod,
        .mulmod = &h_mulmod,
        .exp = &h_exp,
        .signextend = &h_signextend,
        .byte = &h_byte,
        .shl = &h_shl,
        .shr = &h_shr,
        .sar = &h_sar,
        .clz = &h_clz,
        .mload = &h_mload,
        .mstore = &h_mstore,
        .mstore8 = &h_mstore8,
        .mcopy = &h_mcopy,
        .calldatacopy = &h_calldatacopy,
        .returndatacopy = &h_returndatacopy,
        .calldataload = &h_calldataload,
        .ret = &h_ret,
        .keccak256 = &h_keccak256,
        .keccak_word_32 = if (comptime crypto.keccak.arm64.supported or
            crypto.keccak.x86_64.supported)
            &h_keccak_word_32
        else
            null,
        .keccak_word_64 = if (comptime crypto.keccak.arm64.supported or
            crypto.keccak.x86_64.supported)
            &h_keccak_word_64
        else
            null,
        .sload = sload_fn(fork),
        .sstore = sstore_fn(fork),
        .host_op = host_op_fn(fork),
    };
}

const fork_count = @typeInfo(Fork).@"enum".field_names.len;

pub const all_helpers: [fork_count]RuntimeHelpers = blk: {
    @setEvalBranchQuota(500_000);
    var table: [fork_count]RuntimeHelpers = undefined;
    for (0..fork_count) |i| {
        const f: Fork = @fromBackingInt(@intCast(i));
        table[i] = helpers_for(f);
    }
    break :blk table;
};

/// Inline fast path for warm empty DELEGATECALL (zero transfer, zero frame push/pop).
fn try_fast_empty_delegatecall(comptime fork: Fork, ctx: *JitContext, hs: *HostState) ?u32 {
    const evm = hs.evm;
    const frame = hs.frame;
    if (evm.tracer != null or frame.depth >= evm.config.depth_max) return null;
    const target = primitives.u256_to_address(ctx.stack_ptr[1]);
    if (!evm.state.is_ordinary(target)) {
        if (precompiles.lookup_with_features(
            fork,
            evm.op_upgrade(),
            evm.precompile_features(),
            target,
        ) != null or native.lookup(evm.op_upgrade(), target) != null) return null;
    }
    const in_off_w = ctx.stack_ptr[2];
    const in_size_w = ctx.stack_ptr[3];
    const out_off_w = ctx.stack_ptr[4];
    const out_size_w = ctx.stack_ptr[5];
    if (in_off_w > std.math.maxInt(u32) or in_size_w > std.math.maxInt(u32) or
        out_off_w > std.math.maxInt(u32) or out_size_w > std.math.maxInt(u32)) return null;
    const accessed = (evm.state.access_if_no_code(target) catch return null) orelse return null;
    if (accessed.is_cold) {
        const extra: i64 = gas_mod.cold_account_access_extra;
        if (ctx.gas_remaining < extra) return @backingInt(ExitCode.out_of_gas);
        ctx.gas_remaining -= extra;
    }
    const in_end: u64 = @as(u64, @intCast(in_off_w)) + @as(u64, @intCast(in_size_w));
    const out_end: u64 = @as(u64, @intCast(out_off_w)) + @as(u64, @intCast(out_size_w));
    if (in_size_w != 0 and in_end > ctx.memory_len and !expand_ctx_mem(ctx, in_end)) {
        return @backingInt(ExitCode.out_of_gas);
    }
    if (out_size_w != 0 and out_end > ctx.memory_len and !expand_ctx_mem(ctx, out_end)) {
        return @backingInt(ExitCode.out_of_gas);
    }
    evm.return_len = 0;
    ctx.stack_ptr += 5;
    ctx.stack_ptr[0] = 1;
    return 0;
}

/// Resolves a warm leaf STATICCALL target from the 1-entry cache or state+JitCache.
fn lookup_leaf_static(
    comptime fork: Fork,
    evm: *Evm,
    target: primitives.Address,
) ?evm_module.StaticCalleeCache {
    const tx_id = evm.state.tx_id;
    if (evm.last_static) |cached| {
        if (cached.fork == fork and cached.tx_id == tx_id and
            cached.reset_epoch == evm.state.reset_epoch and
            cached.jit_epoch == evm.jit_cache.eviction_epoch and
            std.mem.eql(u8, &cached.address, &target) and
            cached.account.warm_tx == tx_id and
            std.mem.eql(u8, &cached.account.info.code_hash, &cached.code_hash))
        {
            return cached;
        }
    }
    const acc = evm.state.accounts.getPtr(target) orelse return null;
    if (acc.warm_tx != tx_id) return null;
    if (!evm.state.is_ordinary(target)) {
        if (precompiles.lookup_with_features(
            fork,
            evm.op_upgrade(),
            evm.precompile_features(),
            target,
        ) != null or native.lookup(evm.op_upgrade(), target) != null) return null;
    }
    const code = acc.info.code orelse return null;
    if (code.len == 0) return null;
    if (comptime fork.at_least(.prague)) {
        if (bytecode.delegation_target(code) != null) return null;
    }
    const prog = evm.jit_cache.lookup(
        &acc.info.code_hash,
        fork,
        code,
        false,
        false,
    ) orelse return null;
    if (!prog.is_leaf) return null;
    const entry = evm_module.StaticCalleeCache{
        .address = target,
        .account = acc,
        .code_hash = acc.info.code_hash,
        .code = code,
        .fork = fork,
        .program = prog,
        .tx_id = tx_id,
        .reset_epoch = evm.state.reset_epoch,
        .jit_epoch = evm.jit_cache.eviction_epoch,
    };
    evm.last_static = entry;
    return entry;
}

/// Inline execution of a warm leaf STATICCALL directly on the child JIT program without
/// suspending/resuming the parent JIT frame.
fn try_fast_staticcall(comptime fork: Fork, ctx: *JitContext, hs: *HostState) ?u32 {
    const evm = hs.evm;
    const frame = hs.frame;
    if (evm.tracer != null or frame.depth >= evm.config.depth_max) return null;
    const target = primitives.u256_to_address(ctx.stack_ptr[1]);
    const cached = lookup_leaf_static(fork, evm, target) orelse return null;
    const gas_req = ctx.stack_ptr[0];
    const in_off_w = ctx.stack_ptr[2];
    const in_size_w = ctx.stack_ptr[3];
    const out_off_w = ctx.stack_ptr[4];
    const out_size_w = ctx.stack_ptr[5];
    if (in_off_w > std.math.maxInt(u32) or in_size_w > std.math.maxInt(u32) or
        out_off_w > std.math.maxInt(u32) or out_size_w > std.math.maxInt(u32)) return null;
    const in_off: usize = @intCast(in_off_w);
    const in_size: usize = @intCast(in_size_w);
    const out_off: usize = @intCast(out_off_w);
    const out_size: usize = @intCast(out_size_w);
    if (in_size != 0 and in_off + in_size > ctx.memory_len and
        !expand_ctx_mem(ctx, in_off + in_size)) return @backingInt(ExitCode.out_of_gas);
    if (out_size != 0 and out_off + out_size > ctx.memory_len and
        !expand_ctx_mem(ctx, out_off + out_size)) return @backingInt(ExitCode.out_of_gas);
    const rem: u64 = if (ctx.gas_remaining > 0) @intCast(ctx.gas_remaining) else 0;
    const cap = rem - rem / 64;
    const child_gas: u64 = if (gas_req > cap) cap else @intCast(gas_req);
    ctx.gas_remaining -= @intCast(child_gas);
    const child_input: []const u8 = if (in_size > 0) ctx.memory_ptr[in_off..][0..in_size] else &.{};
    return run_leaf_staticcall(ctx, hs, cached, child_gas, child_input, out_off, out_size);
}

fn run_leaf_staticcall(
    ctx: *JitContext,
    hs: *HostState,
    cached: evm_module.StaticCalleeCache,
    child_gas: u64,
    child_input: []const u8,
    out_off: usize,
    out_size: usize,
) u32 {
    const evm = hs.evm;
    const frame = hs.frame;
    const cp = evm.state.checkpoint();
    const child_depth = frame.depth + 1;
    const child_base: u32 = @intCast((@intFromPtr(ctx.memory_ptr) -
        @intFromPtr(evm.shared_memory.buffer.ptr)) + ctx.memory_len);
    const child_mem = evm.shared_memory.frame(child_base);
    const child_frame = &evm.frames[child_depth];
    const child_stack = &evm.stacks[child_depth];
    const c_base: [*]align(32) u256 = @ptrCast(@alignCast(&child_stack[stack_module.limit]));
    const c_limit: [*]align(32) u256 = @ptrCast(@alignCast(&child_stack[0]));
    child_frame.* = init_leaf_child_frame(
        cached,
        c_base,
        child_gas,
        child_stack,
        child_mem,
        child_base,
        child_input,
        frame.address,
        child_depth,
        cp,
        evm.arena.used,
    );
    evm.return_len = 0;
    var child_hs = HostState{ .evm = evm, .frame = child_frame };
    var child_ctx = JitContext{
        .stack_ptr = c_base,
        .stack_base = c_base,
        .stack_limit = c_limit,
        .gas_remaining = @intCast(child_gas),
        .memory_ptr = child_mem.bytes.ptr,
        .memory_len = 0,
        .memory_cap = child_mem.bytes.len,
        .memory_cost = 0,
        .calldata_ptr = child_input.ptr,
        .calldata_len = child_input.len,
        .output_offset = 0,
        .output_len = 0,
        .exit_code = 0,
        .helpers = ctx.helpers,
        .host_ctx = &child_hs,
        .resume_offset = 0,
        .address = tco_abi.to_limbs(primitives.address_to_u256(cached.address)),
        .caller = tco_abi.to_limbs(primitives.address_to_u256(frame.address)),
        .callvalue = .{ 0, 0, 0, 0 },
        .timestamp = ctx.timestamp,
        .number = ctx.number,
        .chain_id = ctx.chain_id,
        .gas_limit = ctx.gas_limit,
        .return_len_ptr = ctx.return_len_ptr,
        .hot_slots_ptr = ctx.hot_slots_ptr,
        .hot_epoch_ptr = ctx.hot_epoch_ptr,
        .checkpoint_epoch_ptr = ctx.checkpoint_epoch_ptr,
        .frame_account = @intFromPtr(cached.account),
        .is_static = 1,
    };
    return finish_leaf_staticcall(ctx, evm, cp, cached.program, &child_ctx, out_off, out_size);
}

fn init_leaf_child_frame(
    cached: evm_module.StaticCalleeCache,
    c_base: [*]align(32) u256,
    child_gas: u64,
    child_stack: *[stack_module.limit + 1]u256,
    child_mem: memory_mod.Memory,
    child_base: u32,
    child_input: []const u8,
    caller: primitives.Address,
    child_depth: u16,
    cp: @import("../state.zig").Checkpoint,
    arena_mark: usize,
) Frame {
    return .{
        .analyzed = .{
            .code = cached.code,
            .ops = cached.code,
            .len = @intCast(cached.code.len),
            .jumpdests = &.{},
        },
        .raw_code = cached.code,
        .code_hash = cached.code_hash,
        .fast_base = c_base,
        .fast_sp = c_base,
        .gas = child_gas,
        .stack = stack_module.Stack.init(child_stack[0..stack_module.limit]),
        .memory = child_mem,
        .memory_base = child_base,
        .input = child_input,
        .address = cached.address,
        .account = cached.account,
        .caller = caller,
        .value = 0,
        .is_static = true,
        .depth = child_depth,
        .kind = .call,
        .checkpoint = cp,
        .arena_mark = arena_mark,
    };
}

fn finish_leaf_staticcall(
    ctx: *JitContext,
    evm: *Evm,
    cp: @import("../state.zig").Checkpoint,
    program: *const jit_cache.Program,
    child_ctx: *JitContext,
    out_off: usize,
    out_size: usize,
) u32 {
    const rc = program.entry(child_ctx);
    const code: ExitCode = @fromBackingInt(@intCast(rc));
    const ok = code == .stop or code == .return_ok;
    if (!ok) evm.state.revert(cp);
    if (ok or code == .revert) {
        if (child_ctx.gas_remaining > 0) ctx.gas_remaining += child_ctx.gas_remaining;
        const out_len: usize = if (code == .return_ok or code == .revert)
            @intCast(child_ctx.output_len)
        else
            0;
        if (out_len > 0) {
            const src = child_ctx.memory_ptr[@intCast(child_ctx.output_offset)..][0..out_len];
            @memcpy(evm.return_buffer[0..out_len], src);
            const copy_len = @min(out_len, out_size);
            if (copy_len > 0) @memcpy(ctx.memory_ptr[out_off..][0..copy_len], src[0..copy_len]);
        }
        evm.return_len = @intCast(out_len);
    } else {
        evm.return_len = 0;
    }
    evm.jit_cache.native_frames += 1;
    ctx.stack_ptr += 5;
    ctx.stack_ptr[0] = @intFromBool(ok);
    return 0;
}
