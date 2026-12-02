//! End-to-end, differential, and fuzz tests for EIP-8355 ML-DSA verification precompiles
//! (`0x12` ML-DSA-44, `0x13` ML-DSA-65, `0x14` ML-DSA-87).

const std = @import("std");
const assert = std.debug.assert;
const primitives = @import("primitives.zig");
const op = @import("opcode.zig");
const env = @import("env.zig");
const evm_module = @import("evm.zig");
const precompiles = @import("precompiles.zig");
const transaction = @import("transaction.zig");
const Fork = @import("fork.zig").Fork;
const Harness = @import("evm_test.zig").Harness;
const crypto = @import("../../common/crypto/root.zig");
const pq = crypto.pq;
const Prng = @import("../../testing/prng.zig").Prng;
const fuzz = @import("../../testing/fuzz.zig");

const Address = primitives.Address;
const std_mldsa = std.crypto.sign.mldsa;

const caller = primitives.address_from_int(0xca11e7);
const probe_contract = primitives.address_from_int(0xc0de_8355);

const Scheme = struct {
    name: []const u8,
    Dsa: type,
    StdImpl: type,
    address_num: u8,
    base_gas: u64,
    c_tilde_len: usize,
    z_len: usize,
    h_len: usize,
};

const schemes = [_]Scheme{
    .{
        .name = "ML-DSA-44",
        .Dsa = pq.MlDsa44,
        .StdImpl = std_mldsa.MLDSA44,
        .address_num = @intCast(precompiles.mldsa44_address),
        .base_gas = precompiles.mldsa44_base_gas,
        .c_tilde_len = 32,
        .z_len = 2304,
        .h_len = 84,
    },
    .{
        .name = "ML-DSA-65",
        .Dsa = pq.MlDsa65,
        .StdImpl = std_mldsa.MLDSA65,
        .address_num = @intCast(precompiles.mldsa65_address),
        .base_gas = precompiles.mldsa65_base_gas,
        .c_tilde_len = 48,
        .z_len = 3200,
        .h_len = 61,
    },
    .{
        .name = "ML-DSA-87",
        .Dsa = pq.MlDsa87,
        .StdImpl = std_mldsa.MLDSA87,
        .address_num = @intCast(precompiles.mldsa87_address),
        .base_gas = precompiles.mldsa87_base_gas,
        .c_tilde_len = 64,
        .z_len = 4480,
        .h_len = 83,
    },
};

comptime {
    for (schemes) |s| {
        assert(s.c_tilde_len + s.z_len + s.h_len == s.Dsa.signature_length);
        assert(s.Dsa.public_key_length == s.StdImpl.PublicKey.encoded_length);
        assert(s.Dsa.signature_length == s.StdImpl.Signature.encoded_length);
    }
}

const staticcall_overhead: u64 = 19;
const call_overhead: u64 = 21;
const warm_access_gas: u64 = 100;
const cold_access_gas: u64 = 2600;

/// Bytecode that forwards calldata to `target` via STATICCALL with gas from slot 0.
/// Returns 128 bytes: [call_ok, returndatasize, word0, gas_delta].
fn probe_staticcall_code(comptime target: u8) [40]u8 {
    return .{
        op.CALLDATASIZE, op.PUSH0,        op.PUSH1,          128,       op.CALLDATACOPY,
        op.PUSH0,        op.PUSH1,        96,                op.MSTORE, op.PUSH0,
        op.SLOAD,        op.GAS,          op.PUSH1,          32,        op.PUSH1,
        64,              op.CALLDATASIZE, op.PUSH1,          128,       op.PUSH1,
        target,          op.DUP1 + 6,     op.STATICCALL,     op.GAS,    op.SWAP1 + 1,
        op.SWAP1,        op.PUSH0,        op.MSTORE,         op.SUB,    op.PUSH1,
        96,              op.MSTORE,       op.RETURNDATASIZE, op.PUSH1,  32,
        op.MSTORE,       op.PUSH1,        128,               op.PUSH0,  op.RETURN,
    };
}

/// Bytecode that forwards calldata to `target` via CALL (value = 0) with gas from slot 0.
/// Returns 128 bytes: [call_ok, returndatasize, word0, gas_delta].
fn probe_call_code(comptime target: u8) [41]u8 {
    return .{
        op.CALLDATASIZE, op.PUSH0,        op.PUSH1,    128,               op.CALLDATACOPY,
        op.PUSH0,        op.PUSH1,        96,          op.MSTORE,         op.PUSH0,
        op.SLOAD,        op.GAS,          op.PUSH1,    32,                op.PUSH1,
        64,              op.CALLDATASIZE, op.PUSH1,    128,               op.PUSH0,
        op.PUSH1,        target,          op.DUP1 + 7, op.CALL,           op.GAS,
        op.SWAP1 + 1,    op.SWAP1,        op.PUSH0,    op.MSTORE,         op.SUB,
        op.PUSH1,        96,              op.MSTORE,   op.RETURNDATASIZE, op.PUSH1,
        32,              op.MSTORE,       op.PUSH1,    128,               op.PUSH0,
        op.RETURN,
    };
}

const ProbeOutcome = struct {
    call_ok: u256,
    returndata_size: u64,
    word: [32]u8,
    call_gas_used: u64,
};

fn run_probe(
    h: *Harness,
    comptime fork: Fork,
    comptime target: u8,
    comptime is_static: bool,
    call_gas: u64,
    input: []const u8,
) !ProbeOutcome {
    assert(call_gas > 0);
    const code = comptime if (is_static)
        probe_staticcall_code(target)
    else
        probe_call_code(target);
    const overhead = if (is_static) staticcall_overhead else call_overhead;
    try h.database.put_account(caller, 1 << 90, 0, &.{});
    try h.database.put_account(probe_contract, 0, 1, &code);
    try h.database.put_storage(probe_contract, 0, call_gas);
    h.state.reset(h.database.interface());
    const tx = transaction.TxEnv{
        .tx_type = .eip1559,
        .caller = caller,
        .gas_limit = 10_000_000,
        .gas_price = 1,
        .gas_priority_fee = 0,
        .to = probe_contract,
        .data = input,
    };
    const res = try transaction.transact(&h.evm, fork, &tx);
    try std.testing.expectEqual(evm_module.Status.success, res.executed.status);
    try std.testing.expectEqual(@as(usize, 128), res.executed.output.len);
    const out = res.executed.output;
    const raw_delta: u64 = @intCast(primitives.b256_to_u256(out[96..128].*));
    assert(raw_delta >= overhead);
    return .{
        .call_ok = primitives.b256_to_u256(out[0..32].*),
        .returndata_size = @intCast(primitives.b256_to_u256(out[32..64].*)),
        .word = out[64..96].*,
        .call_gas_used = raw_delta - overhead,
    };
}

fn word_one() [32]u8 {
    var w: [32]u8 = @splat(0);
    w[31] = 1;
    return w;
}

fn word_zero() [32]u8 {
    return @splat(0);
}

fn build_signed_input(
    comptime Dsa: type,
    allocator: std.mem.Allocator,
    seed: [32]u8,
    msg: []const u8,
) ![]u8 {
    const kp = Dsa.keygen_deterministic(&seed);
    const sig = try Dsa.sign(&kp.secret_key, msg, null);
    const total = Dsa.public_key_length + Dsa.signature_length + msg.len;
    const buf = try allocator.alloc(u8, total);
    buf[0..Dsa.public_key_length].* = kp.public_key;
    buf[Dsa.public_key_length..][0..Dsa.signature_length].* = sig;
    @memcpy(buf[Dsa.public_key_length + Dsa.signature_length ..], msg);
    assert(buf.len == total);
    return buf;
}

fn expect_valid_call(
    h: *Harness,
    comptime s: Scheme,
    comptime is_static: bool,
    input: []const u8,
    expected_cost: u64,
) !void {
    const p = try run_probe(h, .osaka, s.address_num, is_static, 500_000, input);
    try std.testing.expectEqual(@as(u256, 1), p.call_ok);
    try std.testing.expectEqual(@as(u64, 32), p.returndata_size);
    try std.testing.expectEqualSlices(u8, &word_one(), &p.word);
    try std.testing.expectEqual(warm_access_gas + expected_cost, p.call_gas_used);
}

fn expect_invalid_call(
    h: *Harness,
    comptime s: Scheme,
    comptime is_static: bool,
    input: []const u8,
    expected_cost: u64,
) !void {
    const p = try run_probe(h, .osaka, s.address_num, is_static, 500_000, input);
    try std.testing.expectEqual(@as(u256, 1), p.call_ok);
    try std.testing.expectEqual(@as(u64, 32), p.returndata_size);
    try std.testing.expectEqualSlices(u8, &word_zero(), &p.word);
    try std.testing.expectEqual(warm_access_gas + expected_cost, p.call_gas_used);
}

test "eip8355: valid ML-DSA-44/65/87 signatures via STATICCALL and CALL with exact gas" {
    var h: Harness = undefined;
    try h.init(std.testing.allocator);
    defer h.deinit(std.testing.allocator);
    h.evm.block = .{ .post_quantum_precompiles = true };

    var msg_32: [32]u8 = undefined;
    var msg_33: [33]u8 = undefined;
    var msg_4k: [4096]u8 = undefined;
    for (&msg_32, 0..) |*b, i| b.* = @truncate(i + 1);
    for (&msg_33, 0..) |*b, i| b.* = @truncate(i + 7);
    for (&msg_4k, 0..) |*b, i| b.* = @truncate(i *% 31 +% 3);

    const cases = [_]struct { msg: []const u8, words: u64 }{
        .{ .msg = "", .words = 0 },
        .{ .msg = "Hello world", .words = 1 },
        .{ .msg = &msg_32, .words = 1 },
        .{ .msg = &msg_33, .words = 2 },
        .{ .msg = &msg_4k, .words = 128 },
    };

    inline for (schemes, 0..) |s, si| {
        const seed: [32]u8 = @splat(@as(u8, @intCast(0x40 + si)));
        for (cases) |c| {
            const input = try build_signed_input(s.Dsa, std.testing.allocator, seed, c.msg);
            defer std.testing.allocator.free(input);
            const expected_cost = s.base_gas + precompiles.mldsa_word_gas * c.words;
            try std.testing.expectEqual(
                expected_cost,
                precompiles.mldsa_gas(s.Dsa, s.base_gas, input.len),
            );
            try expect_valid_call(&h, s, true, input, expected_cost);
            try expect_valid_call(&h, s, false, input, expected_cost);
        }
    }
}

test "eip8355: single-bit mutations in pk, c_tilde, z, h, and message return 0 without revert" {
    var h: Harness = undefined;
    try h.init(std.testing.allocator);
    defer h.deinit(std.testing.allocator);
    h.evm.block = .{ .post_quantum_precompiles = true };

    const msg = "Hello world";
    inline for (schemes, 0..) |s, si| {
        const seed: [32]u8 = @splat(@as(u8, @intCast(0x80 + si)));
        const input = try build_signed_input(s.Dsa, std.testing.allocator, seed, msg);
        defer std.testing.allocator.free(input);

        const pk_len = s.Dsa.public_key_length;
        const sig_len = s.Dsa.signature_length;
        const expected_cost = s.base_gas + 6;
        const offsets = [_]usize{
            0, // pubkey start
            pk_len - 1, // pubkey end
            pk_len, // c_tilde start
            pk_len + s.c_tilde_len, // z start
            pk_len + s.c_tilde_len + s.z_len, // h start
            pk_len + sig_len - 1, // h end
            pk_len + sig_len, // message start
        };
        for (offsets) |offset| {
            input[offset] ^= 0x01;
            try expect_invalid_call(&h, s, true, input, expected_cost);
            try expect_invalid_call(&h, s, false, input, expected_cost);
            input[offset] ^= 0x01;
        }
        // Restored input verifies again.
        try expect_valid_call(&h, s, true, input, expected_cost);
    }
}

test "eip8355: short and malformed inputs succeed with 32 zero bytes and base gas" {
    var h: Harness = undefined;
    try h.init(std.testing.allocator);
    defer h.deinit(std.testing.allocator);
    h.evm.block = .{ .post_quantum_precompiles = true };

    const short_literal = "This is invalid input";
    try std.testing.expectEqual(@as(usize, 21), short_literal.len);

    inline for (schemes) |s| {
        try expect_invalid_call(&h, s, true, "", s.base_gas);
        try expect_invalid_call(&h, s, true, short_literal, s.base_gas);
        try expect_invalid_call(&h, s, false, short_literal, s.base_gas);

        const min_minus_one = s.Dsa.public_key_length + s.Dsa.signature_length - 1;
        const almost = try std.testing.allocator.alloc(u8, min_minus_one);
        defer std.testing.allocator.free(almost);
        @memset(almost, 0xaa);
        try expect_invalid_call(&h, s, true, almost, s.base_gas);
    }
}

test "eip8355: exact out-of-gas boundary (cost - 1 fails OOG, cost succeeds)" {
    var h: Harness = undefined;
    try h.init(std.testing.allocator);
    defer h.deinit(std.testing.allocator);
    h.evm.block = .{ .post_quantum_precompiles = true };

    const msg = "Hello world";
    inline for (schemes, 0..) |s, si| {
        const seed: [32]u8 = @splat(@as(u8, @intCast(0x20 + si)));
        const input = try build_signed_input(s.Dsa, std.testing.allocator, seed, msg);
        defer std.testing.allocator.free(input);
        const cost = s.base_gas + 6;

        // Inner STATICCALL with gas = cost - 1: OOG (ok = 0, returndata = 0, consumes cost - 1).
        const oog = try run_probe(&h, .osaka, s.address_num, true, cost - 1, input);
        try std.testing.expectEqual(@as(u256, 0), oog.call_ok);
        try std.testing.expectEqual(@as(u64, 0), oog.returndata_size);
        try std.testing.expectEqual(warm_access_gas + cost - 1, oog.call_gas_used);

        // Inner STATICCALL with gas = cost: succeeds with 0x00..01.
        const ok = try run_probe(&h, .osaka, s.address_num, true, cost, input);
        try std.testing.expectEqual(@as(u256, 1), ok.call_ok);
        try std.testing.expectEqual(@as(u64, 32), ok.returndata_size);
        try std.testing.expectEqualSlices(u8, &word_one(), &ok.word);
        try std.testing.expectEqual(warm_access_gas + cost, ok.call_gas_used);

        // Direct top-level call checks precompile_out_of_gas exit directly.
        const addr = primitives.address_from_int(s.address_num);
        const direct_oog = try h.call(.osaka, addr, input, cost - 1);
        try std.testing.expectEqual(evm_module.Status.halt, direct_oog.status);
        try std.testing.expectEqual(evm_module.Exit.precompile_out_of_gas, direct_oog.exit);
        try std.testing.expectEqual(@as(u64, 0), direct_oog.gas_remaining);

        const direct_ok = try h.call(.osaka, addr, input, cost);
        try std.testing.expectEqual(evm_module.Status.success, direct_ok.status);
        try std.testing.expectEqual(@as(u64, 0), direct_ok.gas_remaining);
        try std.testing.expectEqualSlices(u8, &word_one(), direct_ok.output);
    }
}

test "eip8355: fork and flag isolation on Osaka and Base Zenith with EIP-2929 warm/cold gas" {
    var h: Harness = undefined;
    try h.init(std.testing.allocator);
    defer h.deinit(std.testing.allocator);

    const blocks = [_]env.BlockEnv{
        .{ .post_quantum_precompiles = false },
        .{ .op = .{ .upgrade = .zenith }, .post_quantum_precompiles = false },
    };

    // Flag disabled: 0x12/0x13/0x14 are cold empty accounts (2600 access gas, 0 bytes returned).
    for (blocks) |blk| {
        h.evm.block = blk;
        h.state.begin_transaction();
        try transaction.warm_system_addresses(.osaka, &h.evm);
        inline for (schemes) |s| {
            const addr = primitives.address_from_int(s.address_num);
            try std.testing.expect(!h.state.is_warm(addr));
            try std.testing.expect(!precompiles.is_precompile(.osaka, h.evm.op_upgrade(), addr));
            const p = try run_probe(&h, .osaka, s.address_num, true, 500_000, "This is invalid");
            try std.testing.expectEqual(@as(u256, 1), p.call_ok);
            try std.testing.expectEqual(@as(u64, 0), p.returndata_size);
            try std.testing.expectEqual(cold_access_gas, p.call_gas_used);
        }
    }

    // Toggle flag on the SAME Evm instance: StaticWarmCache must invalidate and warm 0x12..0x14.
    const enabled_blocks = [_]env.BlockEnv{
        .{ .post_quantum_precompiles = true },
        .{ .op = .{ .upgrade = .zenith }, .post_quantum_precompiles = true },
    };
    for (enabled_blocks) |blk| {
        h.evm.block = blk;
        h.state.reset(h.database.interface());
        h.state.begin_transaction();
        try transaction.warm_system_addresses(.osaka, &h.evm);
        try std.testing.expectEqual(@as(u32, 0), h.state.accounts.count());
        inline for (schemes) |s| {
            const addr = primitives.address_from_int(s.address_num);
            try std.testing.expect(h.state.is_warm(addr));
            const p = try run_probe(&h, .osaka, s.address_num, true, 500_000, "This is invalid");
            try std.testing.expectEqual(@as(u256, 1), p.call_ok);
            try std.testing.expectEqual(@as(u64, 32), p.returndata_size);
            try std.testing.expectEqualSlices(u8, &word_zero(), &p.word);
            try std.testing.expectEqual(warm_access_gas + s.base_gas, p.call_gas_used);
        }
    }

    // Toggle back to disabled on the same Evm: must become cold again.
    h.evm.block = .{ .post_quantum_precompiles = false };
    h.state.begin_transaction();
    try transaction.warm_system_addresses(.osaka, &h.evm);
    inline for (schemes) |s| {
        try std.testing.expect(!h.state.is_warm(primitives.address_from_int(s.address_num)));
    }
}

test "eip8355: RPC state override on 0x12 runs override bytecode instead of precompile" {
    var h: Harness = undefined;
    try h.init(std.testing.allocator);
    defer h.deinit(std.testing.allocator);
    h.evm.block = .{ .post_quantum_precompiles = true };

    const addr_12 = primitives.address_from_int(precompiles.mldsa44_address);
    const override_code = [_]u8{
        op.PUSH1, 0x42, op.PUSH0, op.MSTORE, op.PUSH1, 32, op.PUSH0, op.RETURN,
    };
    const caller_code = comptime probe_staticcall_code(@intCast(precompiles.mldsa44_address));

    try h.database.put_account(caller, 1 << 90, 0, &.{});
    try h.database.put_account(probe_contract, 0, 1, &caller_code);
    try h.database.put_storage(probe_contract, 0, 500_000);
    try h.database.put_account(addr_12, 0, 1, &override_code);
    h.state.reset(h.database.interface());
    h.state.make_ordinary(addr_12);

    const tx = transaction.TxEnv{
        .tx_type = .eip1559,
        .caller = caller,
        .gas_limit = 1_000_000,
        .gas_price = 1,
        .gas_priority_fee = 0,
        .to = probe_contract,
        .data = "short",
    };
    const res = try transaction.transact(&h.evm, .osaka, &tx);
    try std.testing.expectEqual(evm_module.Status.success, res.executed.status);
    try std.testing.expectEqual(@as(usize, 128), res.executed.output.len);
    const word = res.executed.output[64..96].*;
    try std.testing.expectEqual(@as(u256, 0x42), primitives.b256_to_u256(word));
}

fn stdlib_verify_oracle(comptime Impl: type, input: []const u8) bool {
    const pk_len = Impl.PublicKey.encoded_length;
    const sig_len = Impl.Signature.encoded_length;
    const min_len = pk_len + sig_len;
    if (input.len < min_len) return false;
    const pk = Impl.PublicKey.fromBytes(input[0..pk_len].*) catch return false;
    const sig = Impl.Signature.fromBytes(input[pk_len..min_len].*) catch return false;
    sig.verifyWithContext(input[min_len..], pk, "") catch return false;
    return true;
}

fn diff_one_scheme(h: *Harness, comptime s: Scheme, prng: *Prng, rounds: u32) !void {
    assert(rounds >= 15);
    var round: u32 = 0;
    while (round < rounds) : (round += 1) {
        var seed: [32]u8 = undefined;
        prng.fill(&seed);
        const msg_len: usize = @intCast(prng.below(256));
        const msg = try std.testing.allocator.alloc(u8, msg_len);
        defer std.testing.allocator.free(msg);
        prng.fill(msg);

        const mode = round % 5;
        const input = switch (mode) {
            0 => try build_signed_input(s.Dsa, std.testing.allocator, seed, msg),
            1, 2 => mutated: {
                const buf = try build_signed_input(s.Dsa, std.testing.allocator, seed, msg);
                const pos: usize = @intCast(prng.below(buf.len));
                buf[pos] ^= @as(u8, 1) << @intCast(prng.below(8));
                break :mutated buf;
            },
            3 => truncated: {
                const min_len = s.Dsa.public_key_length + s.Dsa.signature_length;
                const trunc_len: usize = @intCast(prng.below(min_len));
                const buf = try std.testing.allocator.alloc(u8, trunc_len);
                prng.fill(buf);
                break :truncated buf;
            },
            else => garbage: {
                const min_len = s.Dsa.public_key_length + s.Dsa.signature_length;
                const buf = try std.testing.allocator.alloc(u8, min_len + msg_len);
                prng.fill(buf);
                break :garbage buf;
            },
        };
        defer std.testing.allocator.free(input);

        const oracle_ok = stdlib_verify_oracle(s.StdImpl, input);
        if (mode == 0) try std.testing.expect(oracle_ok);

        const expected_cost = precompiles.mldsa_gas(s.Dsa, s.base_gas, input.len);
        const p = try run_probe(h, .osaka, s.address_num, true, 1_000_000, input);
        try std.testing.expectEqual(@as(u256, 1), p.call_ok);
        try std.testing.expectEqual(@as(u64, 32), p.returndata_size);
        try std.testing.expectEqual(warm_access_gas + expected_cost, p.call_gas_used);
        const expected_word = if (oracle_ok) word_one() else word_zero();
        try std.testing.expectEqualSlices(u8, &expected_word, &p.word);
    }
}

test "eip8355: differential against std.crypto.sign.mldsa across 60 randomized EVM calls" {
    var h: Harness = undefined;
    try h.init(std.testing.allocator);
    defer h.deinit(std.testing.allocator);
    h.evm.block = .{ .post_quantum_precompiles = true };

    var prng = Prng.init(0x8355_d1ff_0001);
    inline for (schemes) |s| {
        try diff_one_scheme(&h, s, &prng, 20);
    }
}

fn fuzz_precompile_invariants(_: void, raw: []const u8) anyerror!void {
    const gas_limit: u64 = if (raw.len >= 8)
        std.mem.readInt(u64, raw[0..8], .little) % 100_000
    else
        50_000;
    const calldata = if (raw.len >= 8) raw[8..] else raw;
    const features: precompiles.Features = .{ .post_quantum_precompiles = true };
    var out: [32]u8 = @splat(0xfe);

    inline for (schemes) |s| {
        const addr = primitives.address_from_int(s.address_num);
        const run = precompiles.lookup_with_features(.osaka, null, features, addr).?;
        const min_len: u64 = s.Dsa.public_key_length + s.Dsa.signature_length;
        const msg_len: u64 = @as(u64, @intCast(calldata.len)) -| min_len;
        const expected_cost: u64 = s.base_gas +| (6 *| ((msg_len +| 31) / 32));

        @memset(&out, 0xfe);
        const res = run(calldata, gas_limit, .{ .out = &out, .scratch = &.{} });
        if (gas_limit < expected_cost) {
            try std.testing.expectEqual(precompiles.Status.out_of_gas, res.status);
            try std.testing.expectEqual(gas_limit, res.gas_used);
            try std.testing.expectEqual(@as(u32, 0), res.output_len);
        } else {
            try std.testing.expectEqual(precompiles.Status.success, res.status);
            try std.testing.expectEqual(expected_cost, res.gas_used);
            try std.testing.expectEqual(@as(u32, 32), res.output_len);
            for (out[0..31]) |byte| try std.testing.expectEqual(@as(u8, 0), byte);
            try std.testing.expect(out[31] == 0 or out[31] == 1);
        }
    }
}

test "eip8355 fuzz: arbitrary calldata and gas limits preserve EIP-8355 invariants" {
    const corpus = [_][]const u8{
        "",
        "This is invalid input",
        "\x00\x00\x00\x00\x00\x00\x00\x00short",
        "\x63\x19\x00\x00\x00\x00\x00\x00boundary",
    };
    try fuzz.run_bytes({}, fuzz_precompile_invariants, .{
        .seed = 0x8355_f022_0001,
        .iterations = 64,
        .input_size_max = 8192,
        .corpus = &corpus,
    });
}
