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
pub const x86_64_emit = @import("x86_64_emit.zig");
pub const x86_64_vstack = @import("x86_64_vstack.zig");
pub const x86_64_lower = @import("x86_64_lower.zig");
pub const x86_64_ops = @import("x86_64_ops.zig");
pub const x86_64_fast = @import("x86_64_fast.zig");
pub const x86_64_codegen = @import("x86_64_codegen.zig");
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

fn expect_jit_matches_interp(code: []const u8, calldata: []const u8) !void {
    const evm_test = @import("../evm_test.zig");
    const target = primitives.address_from_int(0xc0de_1234);
    var h_ref: evm_test.Harness = undefined;
    try h_ref.init(std.testing.allocator);
    defer h_ref.deinit(std.testing.allocator);
    h_ref.evm.config.tier_mode = .interpreter;
    try h_ref.database.put_account(target, 0, 0, code);
    const ref_out = try h_ref.call(.cancun, target, calldata, 5_000_000);

    var h_jit: evm_test.Harness = undefined;
    try h_jit.init(std.testing.allocator);
    defer h_jit.deinit(std.testing.allocator);
    h_jit.evm.config.tier_mode = .jit_eager;
    try h_jit.database.put_account(target, 0, 0, code);
    const jit_out = try h_jit.call(.cancun, target, calldata, 5_000_000);

    try std.testing.expectEqual(ref_out.status, jit_out.status);
    try std.testing.expectEqual(ref_out.gas_remaining, jit_out.gas_remaining);
    try std.testing.expectEqualSlices(u8, ref_out.output, jit_out.output);
    try std.testing.expectEqual(h_ref.state.logs_len, h_jit.state.logs_len);
}

test "jit: M3B/M3C signed mul, const div/sdiv, u128 sdiv, mcopy, tload/log match interpreter" {
    const op = @import("../opcode.zig");
    // Contract computes:
    //   out[0] = SDIV(MUL(arg0, arg1), 10^30)
    //   out[1] = SDIV(MUL(arg0, arg1), 1_000_000)
    //   out[2] = SDIV(arg0, 2)
    //   out[3] = DIV(arg0, 10^18)
    //   out[4] = SDIV(arg0, arg1)  (dynamic u128/u64 + INT256_MIN/-1)
    //   out[5] = TLOAD(7) after TSTORE(7, arg0) + overlapping MCOPY + LOG1
    const push3 = op.PUSH1 + 2;
    const push8 = op.PUSH1 + 7;
    const push13 = op.PUSH1 + 12;
    const log1 = op.LOG0 + 1;
    const cdl = op.CALLDATALOAD;
    const code = [_]u8{
        // slot 0: SDIV(MUL(arg0, arg1), 10^30)
        push13, 0x0c, 0x9f, 0x2c, 0x9c, 0xd0, 0x46, 0x74,
        0xed,   0xea, 0x40, 0x00, 0x00, 0x00,
    } ++ [_]u8{ op.PUSH1, 0x20, cdl, op.PUSH0, cdl, op.MUL, op.SDIV, op.PUSH0, op.MSTORE } ++
        // slot 1: SDIV(MUL(arg0, arg1), 1_000_000)
        [_]u8{ push3, 0x0f, 0x42, 0x40, op.PUSH1, 0x20, cdl, op.PUSH0, cdl, op.MUL, op.SDIV } ++
        [_]u8{ op.PUSH1, 0x20, op.MSTORE } ++
        // slot 2: SDIV(arg0, 2)
        [_]u8{ op.PUSH1, 0x02, op.PUSH0, cdl, op.SDIV, op.PUSH1, 0x40, op.MSTORE } ++
        // slot 3: DIV(arg0, 10^18)
        [_]u8{ push8, 0x0d, 0xe0, 0xb6, 0xb3, 0xa7, 0x64, 0x00, 0x00 } ++
        [_]u8{ op.PUSH0, cdl, op.DIV, op.PUSH1, 0x60, op.MSTORE } ++
        // slot 4: dynamic SDIV(arg0, arg1) xor SMOD(arg0, 1_000_000)
        [_]u8{ op.PUSH1, 0x20, cdl, op.PUSH0, cdl, op.SDIV } ++
        [_]u8{ push3, 0x0f, 0x42, 0x40, op.PUSH0, cdl, op.SMOD, op.XOR } ++
        [_]u8{ op.PUSH1, 0x80, op.MSTORE } ++
        // TSTORE(7, arg0) -> TLOAD(7) -> MSTORE(0xa0)
        [_]u8{ op.PUSH0, cdl, op.PUSH1, 0x07, op.TSTORE, op.PUSH1, 0x07, op.TLOAD } ++
        [_]u8{ op.PUSH1, 0xa0, op.MSTORE } ++
        // Overlapping 8B-aligned GP MCOPY: copy 64B from 0x00 to 0x08
        [_]u8{ op.PUSH1, 0x40, op.PUSH0, op.PUSH1, 0x08, op.MCOPY } ++
        // LOG1(offset=0, size=0x40, topic0=arg1) and RETURN(0, 0xc0)
        [_]u8{ op.PUSH1, 0x20, cdl, op.PUSH1, 0x40, op.PUSH0, log1 } ++
        [_]u8{ op.PUSH1, 0xc0, op.PUSH0, op.RETURN };
    const min_i256: u256 = @as(u256, 1) << 255;
    const min_i64: u256 = @bitCast(@as(i256, std.math.minInt(i64)));
    const inputs = [_][2]u256{
        .{ 0, 0 },
        .{ 0 -% @as(u256, 987_654_321_000), 1_000_000 },
        .{ 0 -% (@as(u256, 1) << 90), 0 -% @as(u256, 1_234_567) },
        .{ min_i64, min_i64 },
        .{ min_i256, std.math.maxInt(u256) },
        .{ (@as(u256, 10) << 80) + 12345, 999_983 },
    };
    for (inputs) |pair| {
        var calldata: [64]u8 = undefined;
        std.mem.writeInt(u256, calldata[0..32], pair[0], .big);
        std.mem.writeInt(u256, calldata[32..64], pair[1], .big);
        try expect_jit_matches_interp(&code, &calldata);
    }
}
