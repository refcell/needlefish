//! Tier 2 zero-LLVM native JIT module and `Evm` execution bridge.

const std = @import("std");
const assert = std.debug.assert;
pub const mem = @import("mem.zig");
pub const context = @import("context.zig");
pub const analysis = @import("analysis.zig");
pub const arm64_emit = @import("arm64_emit.zig");
pub const arm64_vstack = @import("arm64_vstack.zig");
pub const arm64_lower = @import("arm64_lower.zig");
pub const arm64_ops = @import("arm64_ops.zig");
pub const arm64_fast = @import("arm64_fast.zig");
pub const arm64_codegen = @import("arm64_codegen.zig");
pub const helpers = @import("helpers.zig");
pub const cache = @import("cache.zig");

const evm_module = @import("../evm.zig");
const primitives = @import("../primitives.zig");
const tco_abi = @import("../tco_abi.zig");
const stack_module = @import("../stack.zig");
const gas_mod = @import("../gas.zig");
const Fork = @import("../fork.zig").Fork;

pub const Program = cache.Program;
pub const JitCache = cache.JitCache;
pub const native_supported = cache.native_supported;

/// Run `frame` on compiled native `program`, starting at `frame.jit_resume_offset`
/// (0 for fresh entry, non-zero when resuming after a nested CALL/CREATE).
pub fn execute_frame(
    comptime fork: Fork,
    evm: *evm_module.Evm,
    frame: *evm_module.Frame,
    program: *const Program,
) evm_module.Exit {
    assert(frame.gas <= std.math.maxInt(i64));
    var hs = helpers.HostState{ .evm = evm, .frame = frame };
    const stack_limit_ptr: [*]align(32) u256 = @alignCast(frame.fast_base - stack_module.limit);
    var ctx = context.JitContext{
        .stack_ptr = @alignCast(frame.fast_sp),
        .stack_base = @alignCast(frame.fast_base),
        .stack_limit = stack_limit_ptr,
        .gas_remaining = @intCast(frame.gas),
        .memory_ptr = frame.memory.bytes.ptr,
        .memory_len = frame.memory.len,
        .memory_cap = frame.memory.bytes.len,
        .memory_cost = gas_mod.memory_cost(frame.memory.len >> 5),
        .calldata_ptr = frame.input.ptr,
        .calldata_len = frame.input.len,
        .output_offset = 0,
        .output_len = 0,
        .exit_code = 0,
        .helpers = &helpers.all_helpers[@backingInt(fork)],
        .host_ctx = &hs,
        .resume_offset = frame.jit_resume_offset,
        .address = tco_abi.to_limbs(primitives.address_to_u256(frame.address)),
        .caller = tco_abi.to_limbs(primitives.address_to_u256(frame.caller)),
        .callvalue = tco_abi.to_limbs(frame.value),
        .timestamp = evm.block.timestamp,
        .number = evm.block.number,
        .chain_id = evm.config.chain_id,
        .gas_limit = evm.block.gas_limit,
        .return_len_ptr = &evm.return_len,
        .hot_slots_ptr = &evm.state.hot_slots,
        .hot_epoch_ptr = &evm.state.hot_epoch,
        .checkpoint_epoch_ptr = &evm.state.checkpoint_epoch,
        .frame_account = @intFromPtr(frame.account),
        .is_static = @intFromBool(frame.is_static),
    };
    const rc = program.entry(&ctx);
    const code: context.ExitCode = @fromBackingInt(@intCast(rc));
    frame.fast_sp = ctx.stack_ptr;
    frame.gas = if (ctx.gas_remaining > 0) @intCast(ctx.gas_remaining) else 0;
    frame.memory.len = @intCast(ctx.memory_len);
    frame.output_offset = ctx.output_offset;
    frame.output_size = ctx.output_len;
    frame.jit_resume_offset = ctx.resume_offset;
    frame.jit_program = program;
    evm.jit_cache.native_frames += 1;
    return helpers.code_to_exit(code);
}

test {
    _ = mem;
    _ = context;
    _ = analysis;
    _ = arm64_emit;
}
