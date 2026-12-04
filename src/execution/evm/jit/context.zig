//! Shared C-ABI runtime context, exit codes, and helper function tables for Tier 2 JIT.
//!
//! All structs here are `extern struct` with compile-time offset assertions so both
//! the AArch64 and x86_64 code generators emit exact loads/stores with zero drift.

const std = @import("std");
const assert = std.debug.assert;
const stack_module = @import("../stack.zig");
const state_mod = @import("../state.zig");

pub const stack_capacity: usize = stack_module.limit;

pub const ExitCode = enum(u32) {
    stop = 0,
    return_ok = 1,
    revert = 2,
    out_of_gas = 3,
    stack_underflow = 4,
    stack_overflow = 5,
    invalid_jump = 6,
    invalid_opcode = 7,
    invalid_fe_opcode = 8,
    static_violation = 9,
    return_data_out_of_bounds = 10,
    call = 11,
    create = 12,
    self_destruct = 13,
    fatal = 14,
    fallback = 15,

    pub fn is_exceptional(code: ExitCode) bool {
        return switch (code) {
            .stop, .return_ok, .revert, .call, .create, .self_destruct => false,
            else => true,
        };
    }
};

pub const BinaryFn = *const fn (a: *const u256, b: *const u256, out: *u256) callconv(.c) void;
pub const TernaryFn = *const fn (
    a: *const u256,
    b: *const u256,
    n: *const u256,
    out: *u256,
) callconv(.c) void;
pub const UnaryFn = *const fn (a: *const u256, out: *u256) callconv(.c) void;
pub const CtxFn = *const fn (ctx: *JitContext) callconv(.c) u32;
pub const CtxVoidFn = *const fn (ctx: *JitContext) callconv(.c) void;
pub const ExpFn = *const fn (ctx: *JitContext, byte_gas: u32) callconv(.c) u32;
pub const RetFn = *const fn (ctx: *JitContext, is_revert: u32) callconv(.c) u32;
pub const HostOpFn = *const fn (ctx: *JitContext, opcode: u32) callconv(.c) u32;
pub const KeccakFixedFn = *const fn (input: [*]const u8, out: *u256) callconv(.c) u32;

pub const RuntimeHelpers = extern struct {
    div: BinaryFn,
    sdiv: BinaryFn,
    mod: BinaryFn,
    smod: BinaryFn,
    addmod: TernaryFn,
    mulmod: TernaryFn,
    exp: ExpFn,
    signextend: BinaryFn,
    byte: BinaryFn,
    shl: BinaryFn,
    shr: BinaryFn,
    sar: BinaryFn,
    clz: UnaryFn,
    mload: CtxFn,
    mstore: CtxFn,
    mstore8: CtxFn,
    mcopy: CtxFn,
    calldatacopy: CtxFn,
    returndatacopy: CtxFn,
    calldataload: CtxVoidFn,
    ret: RetFn,
    keccak256: CtxFn,
    keccak_word_32: ?KeccakFixedFn,
    keccak_word_64: ?KeccakFixedFn,
    sload: CtxFn,
    sstore: CtxFn,
    host_op: HostOpFn,
};

pub const JitContext = extern struct {
    /// Top of downward-growing stack (`stack_base` when empty).
    stack_ptr: [*]align(32) u256,
    /// One past deepest slot (`buf + 1024`, sentinel word).
    stack_base: [*]align(32) u256,
    /// Lowest slot (`buf`).
    stack_limit: [*]align(32) u256,
    /// Signed remaining gas so negative after subtraction signals OOG.
    gas_remaining: i64,
    memory_ptr: [*]u8,
    memory_len: usize,
    memory_cap: usize,
    memory_cost: u64,
    calldata_ptr: [*]const u8,
    calldata_len: usize,
    output_offset: usize,
    output_len: usize,
    exit_code: u32,
    _pad: u32 = 0,
    helpers: *const RuntimeHelpers,
    host_ctx: *anyopaque,
    /// Non-zero resume byte offset into compiled machine code after a nested CALL/CREATE.
    resume_offset: u64 = 0,
    /// Inline frame constants as little-endian 64-bit limbs.
    address: [4]u64 = @splat(0),
    caller: [4]u64 = @splat(0),
    callvalue: [4]u64 = @splat(0),
    timestamp: u64 = 0,
    number: u64 = 0,
    chain_id: u64 = 0,
    gas_limit: u64 = 0,
    return_len_ptr: *const u32,
    hot_slots_ptr: [*]const state_mod.State.HotSlot,
    hot_epoch_ptr: *const u64,
    checkpoint_epoch_ptr: *const u64,
    frame_account: usize,
    is_static: u32 = 0,
    _pad2: u32 = 0,
};

pub const EntryFn = *const fn (ctx: *JitContext) callconv(.c) u32;

comptime {
    assert(@offsetOf(JitContext, "stack_ptr") == 0);
    assert(@offsetOf(JitContext, "stack_base") == 8);
    assert(@offsetOf(JitContext, "stack_limit") == 16);
    assert(@offsetOf(JitContext, "gas_remaining") == 24);
    assert(@offsetOf(JitContext, "memory_ptr") == 32);
    assert(@offsetOf(JitContext, "memory_len") == 40);
    assert(@sizeOf(JitContext) % 8 == 0);
}
