//! Transaction-level execution: validation, intrinsic gas, fee purchase and refund,
//! access-list warming, EIP-7702 authorizations, beneficiary payment, finalization.
//!
//! `TxEnv` is the EVM's own flat view of a transaction (like revm's `TxEnv`); the node
//! converts consensus envelopes into it after recovering signers.

const std = @import("std");
const assert = std.debug.assert;
const primitives = @import("primitives.zig");
const gas = @import("gas.zig");
const env = @import("env.zig");
const bytecode = @import("bytecode.zig");
const state_module = @import("state.zig");
const evm_module = @import("evm.zig");
const precompiles = @import("precompiles.zig");
const Fork = @import("fork.zig").Fork;
const eip8130_execute = @import("eip8130_execute.zig");
const eip8130 = @import("../../common/consensus/eip8130.zig");
const op = @import("op.zig");
const native = @import("native.zig");
const Address = primitives.Address;
const B256 = primitives.B256;
const Evm = evm_module.Evm;

pub const TxType = enum(u8) {
    legacy = 0,
    eip2930 = 1,
    eip1559 = 2,
    eip4844 = 3,
    eip7702 = 4,
    /// Base EIP-8130 account abstraction (Everest); runs in `eip8130_execute`.
    eip8130 = 0x79,
    /// Algorithm-agile native post-quantum transaction.
    pq = 0x7a,
    deposit = 0x7e,
};

pub const AccessListItem = struct {
    address: Address,
    storage_keys: []const B256 = &.{},
};

pub const Authorization = struct {
    chain_id: u256,
    address: Address,
    nonce: u64,
    /// Recovered signer, or null when the signature is invalid.
    authority: ?Address,
};

pub const TxEnv = struct {
    tx_type: TxType = .legacy,
    caller: Address,
    gas_limit: u64,
    /// Legacy/EIP-2930 gas price, or EIP-1559 max fee per gas.
    gas_price: u256 = 0,
    /// EIP-1559 max priority fee per gas; null for legacy pricing.
    gas_priority_fee: ?u256 = null,
    /// Callee; null creates a contract.
    to: ?Address = null,
    value: u256 = 0,
    data: []const u8 = &.{},
    nonce: u64 = 0,
    chain_id: ?u64 = null,
    access_list: []const AccessListItem = &.{},
    blob_hashes: []const B256 = &.{},
    max_fee_per_blob_gas: u256 = 0,
    authorization_list: []const Authorization = &.{},
    /// OP Stack: the EIP-2718 encoded transaction, priced for the L1 data fee.
    envelope: []const u8 = &.{},
    /// OP Stack: `flz.compress_length(envelope)` when the caller computed it (the block
    /// executor, which also needs it for the Jovian DA footprint); null computes it here.
    envelope_fastlz_size: ?u32 = null,
    /// Deposit (0x7e): wei minted to the caller from L1, kept even if execution fails.
    mint: u128 = 0,
    /// Deposit: legacy system-transaction flag, rejected since Regolith.
    is_system_transaction: bool = false,
    /// EIP-8130: the signed transaction; `envelope` must carry its EIP-2718 encoding.
    eip8130: ?*const eip8130.Signed = null,
    /// Native PQ transaction (0x7a): EIP-8355-aligned signature verification surcharge.
    pq_verify_gas: u64 = 0,
    /// An unsigned call (eth_call, eth_simulateV1): a sender with code may call, as geth
    /// and reth allow. EIP-3607 rejects it only for signed transactions.
    skip_sender_code_check: bool = false,
    /// An unvalidated RPC call (eth_call, eth_estimateGas, eth_simulateV1): no base-fee
    /// check, no balance check, no fee charged or paid (revm's `disable_base_fee` and
    /// `disable_fee_charge`, which reth sets for calls). A balance short of `value` halts
    /// the call (`out_of_funds`) as revm's first frame does.
    disable_fee_charge: bool = false,
    /// An unvalidated RPC call other than eth_simulateV1's: a sender at nonce 2^64 - 1 still
    /// runs, its nonce wrapping to zero (Nethermind, like geth, checks no nonce for a call).
    wrap_max_nonce: bool = false,
    /// An RPC call: no EIP-7825 per-transaction gas cap (reth lifts it for calls).
    disable_tx_gas_cap: bool = false,
    /// An RPC call: its gas may exceed the block's (revm `disable_block_gas_limit`, which
    /// reth's `prepare_call_env` sets; the RPC gas cap bounds it instead).
    disable_block_gas_limit: bool = false,
};

pub const Invalid = enum {
    type_not_supported,
    gas_limit_too_high,
    gas_cap_exceeded,
    chain_id_mismatch,
    fee_below_base_fee,
    priority_fee_above_max_fee,
    initcode_too_large,
    intrinsic_gas_too_low,
    floor_gas_too_low,
    sender_has_code,
    nonce_too_low,
    nonce_too_high,
    nonce_overflow,
    insufficient_funds,
    blob_create,
    blob_empty,
    blob_too_many,
    blob_version,
    blob_fee_too_low,
    authorization_empty,
    authorization_create,
    /// EIP-8130 pre-call rejection (authorization, nonce, intrinsic gas, fees, payer).
    eip8130_rejected,
};

pub const Executed = struct {
    status: evm_module.Status,
    exit: evm_module.Exit,
    gas_used: u64,
    /// Refund applied (after the cap).
    gas_refunded: u64,
    /// Gas spent before the refund, at least the EIP-7623 floor (revm
    /// `max(total_gas_spent, floor_gas)`, eth_simulateV1's `maxUsedGas`).
    gas_max_used: u64,
    output: []const u8,
    created: ?Address,
    logs: []const state_module.Log,
    /// EIP-8130: call phases committed (reported on the receipt).
    committed_phases: u64 = 0,
};

pub const Result = union(enum) {
    invalid: Invalid,
    executed: Executed,
};

pub const blob_version_kzg: u8 = 0x01;
/// EIP-7825 (Osaka): per-transaction gas limit cap.
pub const tx_gas_limit_cap: u64 = 1 << 24;

pub fn blobs_per_tx_max(comptime fork: Fork) u64 {
    if (fork.at_least(.osaka)) return 6;
    if (fork.at_least(.prague)) return 9;
    return 6;
}

pub const Intrinsic = struct { gas: u64, floor: u64 };

pub fn intrinsic_gas(comptime fork: Fork, tx: *const TxEnv) Intrinsic {
    if (tx.data.len == 0 and tx.to != null and tx.access_list.len == 0 and
        tx.authorization_list.len == 0 and tx.tx_type != .pq)
    {
        return .{
            .gas = gas.tx_base,
            .floor = if (fork.at_least(.prague)) gas.tx_base else 0,
        };
    }
    const zero_bytes = if (tx.data.len == 0) 0 else count_zero_bytes(tx.data);
    const nonzero_bytes: u64 = tx.data.len - zero_bytes;
    var total: u64 = gas.tx_base;
    total += zero_bytes * gas.tx_data_zero + nonzero_bytes * gas.tx_data_nonzero(fork);
    if (tx.to == null) {
        if (fork.at_least(.homestead)) total += gas.tx_create;
        if (fork.at_least(.shanghai)) total += gas.initcode_cost(tx.data.len);
    }
    for (tx.access_list) |item| {
        total += gas.access_list_address;
        total += gas.access_list_storage_key * @as(u64, item.storage_keys.len);
    }
    total += gas.per_empty_account * @as(u64, tx.authorization_list.len);
    if (tx.tx_type == .pq) {
        assert(tx.pq_verify_gas >= 6_500);
        total += tx.pq_verify_gas;
    }
    var floor: u64 = 0;
    if (fork.at_least(.prague)) {
        const tokens = zero_bytes + nonzero_bytes * gas.floor_tokens_per_nonzero_byte;
        floor = gas.tx_base + gas.total_cost_floor_per_token * tokens;
    }
    return .{ .gas = total, .floor = floor };
}

/// Zero bytes in `data`, 32 at a time (calldata is often kilobytes).
fn count_zero_bytes(data: []const u8) u64 {
    const lanes = 32;
    var zero_bytes: u64 = 0;
    var index: usize = 0;
    while (index + lanes <= data.len) : (index += lanes) {
        const chunk: @Vector(lanes, u8) = data[index..][0..lanes].*;
        const zeros: @Vector(lanes, u8) = @intFromBool(chunk == @as(@Vector(lanes, u8), @splat(0)));
        zero_bytes += @reduce(.Add, @as(@Vector(lanes, u16), zeros));
    }
    for (data[index..]) |byte| zero_bytes += @intFromBool(byte == 0);
    assert(zero_bytes <= data.len);
    return zero_bytes;
}

test "transaction: vector zero-byte count matches the byte loop" {
    var prng = @import("../../testing/prng.zig").Prng.init(0x2e20_0001);
    var buffer: [300]u8 = undefined;
    var round: u32 = 0;
    while (round < 500) : (round += 1) {
        const len: usize = @intCast(prng.below(buffer.len + 1));
        for (buffer[0..len]) |*byte| {
            byte.* = if (prng.below(3) == 0) 0 else @truncate(prng.int(u64));
        }
        var expected: u64 = 0;
        for (buffer[0..len]) |byte| expected += @intFromBool(byte == 0);
        try std.testing.expectEqual(expected, count_zero_bytes(buffer[0..len]));
    }
}

/// `min(fee cap, base fee + tip)`, the sum saturating as revm's `saturating_add` (an RPC base
/// fee override can make it overflow; Nethermind then takes the fee cap, the same price).
pub fn effective_gas_price(tx: *const TxEnv, base_fee: u256) u256 {
    const priority = tx.gas_priority_fee orelse return tx.gas_price;
    return @min(tx.gas_price, base_fee +| priority);
}

fn type_supported(comptime fork: Fork, tx_type: TxType) bool {
    return switch (tx_type) {
        .legacy => true,
        .eip2930 => fork.at_least(.berlin),
        .eip1559 => fork.at_least(.london),
        .eip4844 => fork.at_least(.cancun),
        .eip7702 => fork.at_least(.prague),
        .eip8130 => false, // Never validated here: dispatched to `eip8130_execute`.
        .pq => fork.at_least(.london),
        .deposit => true, // Gated on `BlockEnv.op` in `transact_deposit`.
    };
}

const EnvValidation = union(enum) {
    ok: Intrinsic,
    invalid: Invalid,
};

/// Checks that need no state.
fn validate_env(comptime fork: Fork, evm: *const Evm, tx: *const TxEnv) EnvValidation {
    if (!type_supported(fork, tx.tx_type)) return .{ .invalid = .type_not_supported };
    if (tx.tx_type == .pq and !evm.block.post_quantum_precompiles) {
        return .{ .invalid = .type_not_supported };
    }
    if (fork.at_least(.osaka) and !tx.disable_tx_gas_cap and tx.gas_limit > tx_gas_limit_cap) {
        return .{ .invalid = .gas_cap_exceeded };
    }
    if (tx.chain_id) |chain_id| {
        if (fork.before(.spurious_dragon)) return .{ .invalid = .chain_id_mismatch };
        if (chain_id != evm.config.chain_id) return .{ .invalid = .chain_id_mismatch };
    }
    if (!tx.disable_block_gas_limit and tx.gas_limit > evm.block.gas_limit) {
        return .{ .invalid = .gas_limit_too_high };
    }
    if (tx.gas_priority_fee) |priority| {
        if (priority > tx.gas_price) return .{ .invalid = .priority_fee_above_max_fee };
    }
    if (fork.at_least(.london) and !tx.disable_fee_charge and tx.gas_price < evm.block.base_fee) {
        return .{ .invalid = .fee_below_base_fee };
    }
    if (fork.at_least(.shanghai) and tx.to == null) {
        if (tx.data.len > evm.config.initcode_size_max) return .{ .invalid = .initcode_too_large };
    }
    if (tx.tx_type == .eip4844) {
        if (validate_blobs(fork, evm, tx)) |invalid| return .{ .invalid = invalid };
    }
    if (tx.tx_type == .eip7702) {
        if (tx.to == null) return .{ .invalid = .authorization_create };
        if (tx.authorization_list.len == 0) return .{ .invalid = .authorization_empty };
    }
    const intrinsic = intrinsic_gas(fork, tx);
    if (intrinsic.gas > tx.gas_limit) return .{ .invalid = .intrinsic_gas_too_low };
    if (intrinsic.floor > tx.gas_limit) return .{ .invalid = .floor_gas_too_low };
    return .{ .ok = intrinsic };
}

fn validate_blobs(comptime fork: Fork, evm: *const Evm, tx: *const TxEnv) ?Invalid {
    // revm `validate_eip4844_tx`'s order: the fee cap, then emptiness, versions, count.
    if (tx.max_fee_per_blob_gas < evm.block.blob_base_fee) return .blob_fee_too_low;
    if (tx.blob_hashes.len == 0) return .blob_empty;
    for (tx.blob_hashes) |hash| {
        if (hash[0] != blob_version_kzg) return .blob_version;
    }
    if (tx.blob_hashes.len > blobs_per_tx_max(fork)) return .blob_too_many;
    // A type-3 envelope cannot create; revm leaves that to decoding, so it comes last.
    if (tx.to == null) return .blob_create;
    return null;
}

fn blob_gas(tx: *const TxEnv) u64 {
    return gas.blob_gas_per_blob * @as(u64, tx.blob_hashes.len);
}

const BuyGasResult = union(enum) {
    ok: *state_module.Account,
    invalid: Invalid,
};

/// Checks against the sender account, then buys gas and bumps the nonce.
/// Writes `evm.tx.gas_price` directly to avoid returning a `u256` inside a tagged union.
fn validate_and_buy_gas(
    comptime fork: Fork,
    evm: *Evm,
    tx: *const TxEnv,
    fees: ?*const op.Fees,
) state_module.Error!BuyGasResult {
    const sender = try evm.state.load(tx.caller);
    if (sender.info.has_code() and !tx.skip_sender_code_check) {
        @branchHint(.cold);
        const code = try evm.state.code(sender);
        const delegated = fork.at_least(.prague) and bytecode.delegation_target(code) != null;
        if (!delegated) return .{ .invalid = .sender_has_code };
    }
    // A wrong nonce is reported before a sender's nonce of 2^64 - 1 (revm, Nethermind).
    if (tx.nonce != sender.info.nonce) {
        @branchHint(.cold);
        const reason: Invalid = if (tx.nonce < sender.info.nonce)
            .nonce_too_low
        else
            .nonce_too_high;
        return .{ .invalid = reason };
    }
    assert(!tx.wrap_max_nonce or tx.disable_fee_charge);
    const nonce_max = sender.info.nonce == std.math.maxInt(u64);
    if (nonce_max and !tx.wrap_max_nonce) return .{ .invalid = .nonce_overflow };
    if (tx.disable_fee_charge) {
        @branchHint(.cold);
        if (tx.to != null) state_module.State.set_nonce_unjournaled(sender, sender.info.nonce +% 1);
        if (sender.info.nonce != 0)
            evm.state.touch_tx_sender(sender)
        else
            try evm.state.touch(sender);
        evm.tx.gas_price = effective_gas_price(tx, evm.block.base_fee);
        return .{ .ok = sender };
    }
    const price = if (fees == null and tx.blob_hashes.len == 0 and
        tx.gas_price <= std.math.maxInt(u64))
    blk: {
        if (tx.gas_price == 0) {
            if (tx.value > sender.info.balance) return .{ .invalid = .insufficient_funds };
            break :blk @as(u256, 0);
        }
        const max_gas: u128 = @as(u128, tx.gas_limit) * @as(u128, @truncate(tx.gas_price));
        if (tx.value > sender.info.balance or @as(u256, max_gas) > sender.info.balance - tx.value) {
            return .{ .invalid = .insufficient_funds };
        }
        const eff = effective_gas_price(tx, evm.block.base_fee);
        const upfront: u256 = @as(u128, tx.gas_limit) * @as(u128, @truncate(eff));
        if (upfront != 0) {
            state_module.State.set_balance_unjournaled(sender, sender.info.balance - upfront);
        }
        break :blk eff;
    } else switch (buy_gas_slow(evm, tx, fees, sender)) {
        .ok => |eff| eff,
        .invalid => |inv| return .{ .invalid = inv },
    };
    if (tx.to != null) state_module.State.set_nonce_unjournaled(sender, sender.info.nonce + 1);
    if (sender.info.nonce != 0)
        evm.state.touch_tx_sender(sender)
    else
        try evm.state.touch(sender);
    evm.tx.gas_price = price;
    return .{ .ok = sender };
}

const BuyGasSlowResult = union(enum) { ok: u256, invalid: Invalid };

noinline fn buy_gas_slow(
    evm: *Evm,
    tx: *const TxEnv,
    fees: ?*const op.Fees,
    sender: *state_module.Account,
) BuyGasSlowResult {
    @branchHint(.cold);
    // OP Stack: the L1 data fee and the upfront operator fee count toward the balance.
    const op_cost: u512 = if (fees) |f| @as(u512, f.l1) + f.operator_charge else 0;
    const max_cost = @as(u512, tx.gas_limit) * tx.gas_price + tx.value +
        @as(u512, blob_gas(tx)) * tx.max_fee_per_blob_gas + op_cost;
    if (max_cost > sender.info.balance) return .{ .invalid = .insufficient_funds };
    const price = effective_gas_price(tx, evm.block.base_fee);
    const gas_cost = @as(u512, tx.gas_limit) * price + blob_gas(tx) * evm.block.blob_base_fee;
    const upfront: u256 = @intCast(gas_cost + op_cost);
    if (upfront != 0) {
        state_module.State.set_balance_unjournaled(sender, sender.info.balance - upfront);
    }
    return .{ .ok = price };
}

inline fn warm_addresses(
    comptime fork: Fork,
    evm: *Evm,
    tx: *const TxEnv,
    sender: *state_module.Account,
) state_module.Error!?*state_module.Account {
    if (!fork.at_least(.berlin)) return null;
    evm.state.warm_tx_account(sender);
    const callee = if (tx.to) |to| blk: {
        const account = try evm.state.load(to);
        evm.state.warm_tx_account(account);
        break :blk account;
    } else null;
    try warm_system_addresses(fork, evm);
    if (tx.access_list.len != 0) try warm_access_list(evm, tx.access_list);
    return callee;
}

noinline fn warm_access_list(
    evm: *Evm,
    access_list: []const AccessListItem,
) state_module.Error!void {
    @branchHint(.cold);
    assert(access_list.len > 0);
    for (access_list) |item| {
        try evm.state.warm_listed_account(item.address);
        for (item.storage_keys) |key| {
            try evm.state.warm_listed_slot(item.address, primitives.b256_to_u256(key));
        }
    }
}

/// The coinbase (EIP-3651), the precompiles, and the implemented native singletons.
/// Precompiles and natives are warm by predicate (`State.static_warm`), not loaded per tx.
pub fn warm_system_addresses(comptime fork: Fork, evm: *Evm) state_module.Error!void {
    if (!fork.at_least(.berlin)) {
        evm.state.static_warm = .{};
        return;
    }
    if (evm.block.op == null and !evm.block.post_quantum_precompiles) {
        evm.state.static_warm = comptime static_warm_set(fork, null, .{});
        if (fork.at_least(.shanghai)) evm.state.static_warm.coinbase = evm.block.coinbase;
        return;
    }
    warm_system_addresses_custom(fork, evm);
}

noinline fn warm_system_addresses_custom(comptime fork: Fork, evm: *Evm) void {
    @branchHint(.cold);
    const op_upgrade = evm.op_upgrade();
    const features = evm.precompile_features();
    const cached = if (evm.static_warm_cache) |cache|
        cache.fork == fork and
            cache.upgrade == op_upgrade and
            cache.post_quantum_precompiles == features.post_quantum_precompiles
    else
        false;
    if (!cached) {
        const warm = static_warm_set(fork, op_upgrade, features);
        evm.static_warm_cache = .{
            .fork = fork,
            .upgrade = op_upgrade,
            .post_quantum_precompiles = features.post_quantum_precompiles,
            .warm = warm,
        };
    }
    evm.state.static_warm = evm.static_warm_cache.?.warm;
    assert(evm.state.static_warm.coinbase == null);
    if (fork.at_least(.shanghai)) evm.state.static_warm.coinbase = evm.block.coinbase;
}

fn static_warm_set(
    comptime fork: Fork,
    op_upgrade: ?op.Upgrade,
    features: precompiles.Features,
) state_module.StaticWarm {
    var warm: state_module.StaticWarm = .{ .natives = native.warm_addresses(op_upgrade) };
    var number: u32 = 1;
    while (number <= precompiles.low_address_max) : (number += 1) {
        const address = primitives.address_from_int(number);
        if (precompiles.is_precompile_with_features(fork, op_upgrade, features, address)) {
            warm.precompiles |= @as(u32, 1) << @intCast(number);
        }
    }
    warm.p256 = precompiles.is_precompile_with_features(
        fork,
        op_upgrade,
        features,
        primitives.address_from_int(0x100),
    );
    assert(warm.precompiles & 1 == 0);
    assert(warm.natives.len <= 16);
    return warm;
}

/// EIP-7702: apply valid authorizations. Returns the refund for existing authorities.
noinline fn apply_authorizations(evm: *Evm, tx: *const TxEnv) state_module.Error!u64 {
    @branchHint(.cold);
    var refund: u64 = 0;
    for (tx.authorization_list) |auth| {
        if (auth.chain_id != 0 and auth.chain_id != evm.config.chain_id) continue;
        if (auth.nonce == std.math.maxInt(u64)) continue;
        const authority_address = auth.authority orelse continue;
        const access = try evm.state.access(authority_address);
        const authority = access.account;
        const code = try evm.state.code(authority);
        if (code.len != 0 and bytecode.delegation_target(code) == null) continue;
        if (authority.info.nonce != auth.nonce) continue;
        if (!authority.info.is_empty() or authority.in_database) {
            refund += gas.per_empty_account - gas.per_auth_base;
        }
        if (state_module.address_eql(&auth.address, &primitives.address_zero)) {
            try evm.state.set_code_unjournaled(authority, &.{});
        } else {
            var designator: [bytecode.delegation_len]u8 = undefined;
            designator[0..3].* = bytecode.delegation_prefix;
            designator[3..23].* = auth.address;
            try evm.state.set_code_unjournaled(authority, &designator);
        }
        try evm.state.set_nonce(authority, authority.info.nonce + 1);
        try evm.state.touch(authority);
    }
    return refund;
}

/// Validate and execute one transaction against the current block state.
pub fn transact(evm: *Evm, fork: Fork, tx: *const TxEnv) evm_module.Error!Result {
    return switch (fork) {
        inline else => |comptime_fork| transact_fork(comptime_fork, evm, tx),
    };
}

const checkpoint_zero = state_module.Checkpoint{
    .journal_len = 0,
    .logs_len = 0,
    .log_data_len = 0,
};

pub fn transact_fork(comptime fork: Fork, evm: *Evm, tx: *const TxEnv) evm_module.Error!Result {
    if (tx.tx_type == .deposit) return transact_deposit(fork, evm, tx);
    if (tx.tx_type == .eip8130) return eip8130_execute.transact(fork, evm, tx);
    if (evm.block.op != null) return transact_fork_op(fork, evm, tx);
    return transact_fork_core(fork, evm, tx, null);
}

noinline fn transact_fork_op(
    comptime fork: Fork,
    evm: *Evm,
    tx: *const TxEnv,
) evm_module.Error!Result {
    @branchHint(.cold);
    const context = evm.block.op.?;
    const intrinsic = switch (validate_env(fork, evm, tx)) {
        .ok => |value| value,
        .invalid => |invalid| return .{ .invalid = invalid },
    };
    evm.state.begin_transaction();
    const params = try op.load_params(evm.state, context.rules());
    const fees = op.Fees.compute(
        params,
        context.rules(),
        tx.envelope,
        tx.envelope_fastlz_size,
        tx.gas_limit,
    );
    return transact_fork_after_begin(fork, evm, tx, intrinsic, &fees);
}

fn transact_fork_core(
    comptime fork: Fork,
    evm: *Evm,
    tx: *const TxEnv,
    fees: ?*const op.Fees,
) evm_module.Error!Result {
    const intrinsic = switch (validate_env(fork, evm, tx)) {
        .ok => |value| value,
        .invalid => |invalid| return .{ .invalid = invalid },
    };
    evm.state.begin_transaction();
    return transact_fork_after_begin(fork, evm, tx, intrinsic, fees);
}

fn transact_fork_after_begin(
    comptime fork: Fork,
    evm: *Evm,
    tx: *const TxEnv,
    intrinsic: Intrinsic,
    fees: ?*const op.Fees,
) evm_module.Error!Result {
    const sender = switch (try validate_and_buy_gas(fork, evm, tx, fees)) {
        .ok => |acc| acc,
        .invalid => |invalid| {
            @branchHint(.cold);
            evm.state.revert(checkpoint_zero);
            return .{ .invalid = invalid };
        },
    };
    evm.tx.origin = tx.caller;
    evm.tx.blob_hashes = tx.blob_hashes;
    evm.tx.wrap_max_nonce = tx.wrap_max_nonce;
    const callee = try warm_addresses(fork, evm, tx, sender);
    var authorization_refund: u64 = 0;
    if (fork.at_least(.prague) and tx.authorization_list.len != 0) {
        authorization_refund = try apply_authorizations(evm, tx);
    }
    const outcome = try execute_top(fork, evm, tx, intrinsic, sender, callee);
    const accounted = account_gas(fork, tx, outcome, intrinsic, authorization_refund);
    try pay_fees(fork, evm, tx, accounted.gas_used, evm.tx.gas_price, fees, sender);
    return .{ .executed = finish(fork, evm, outcome, accounted) };
}

fn execute_top(
    comptime fork: Fork,
    evm: *Evm,
    tx: *const TxEnv,
    intrinsic: Intrinsic,
    sender: *state_module.Account,
    callee: ?*state_module.Account,
) evm_module.Error!evm_module.Outcome {
    assert(intrinsic.gas <= tx.gas_limit);
    if (tx.disable_fee_charge and sender.info.balance < tx.value) {
        return execute_top_out_of_funds(fork, evm, tx, intrinsic);
    }
    const msg = evm_module.Message{
        .kind = if (tx.to == null) .create else .call,
        .caller = tx.caller,
        .target = tx.to orelse primitives.address_zero,
        .caller_account = sender,
        .target_account = callee,
        .value = tx.value,
        .input = tx.data,
        .gas_limit = tx.gas_limit - intrinsic.gas,
    };
    return evm.execute_fork_ptr(fork, &msg);
}

noinline fn execute_top_out_of_funds(
    comptime fork: Fork,
    evm: *Evm,
    tx: *const TxEnv,
    intrinsic: Intrinsic,
) evm_module.Error!evm_module.Outcome {
    @branchHint(.cold);
    assert(tx.disable_fee_charge);
    // The tracer sees the frame, as geth's EVM.Call enters it before the balance
    // check; revm's call frame loads the callee (and its delegate) before the
    // transfer fails, a create frame checks the balance first.
    if (tx.to) |to| _ = try evm.resolve_code_address(fork, to);
    if (evm.tracer != null) evm.trace_failed_top(fork, .{
        .kind = if (tx.to == null) .create else .call,
        .caller = tx.caller,
        .target = tx.to orelse primitives.address_zero,
        .value = tx.value,
        .input = tx.data,
        .gas_limit = tx.gas_limit - intrinsic.gas,
    }, tx.nonce, .out_of_funds);
    return .{
        .status = .halt,
        .exit = .out_of_funds,
        .gas_remaining = tx.gas_limit - intrinsic.gas,
        .gas_refund = 0,
        .output = &.{},
    };
}

/// OP Stack deposit (0x7e): no signature, nonce, or fee checks; the mint is credited
/// first. A halt reverts everything except the mint and nonce bump and consumes the
/// whole gas limit (base/base `handler.rs` `catch_error`).
fn transact_deposit(comptime fork: Fork, evm: *Evm, tx: *const TxEnv) evm_module.Error!Result {
    assert(tx.tx_type == .deposit);
    const context = evm.block.op orelse return .{ .invalid = .type_not_supported };
    evm.state.begin_transaction();
    // base/base `validate_env` rejects a system deposit since Regolith, and `catch_error`
    // turns that transaction error into a failed deposit like any other.
    if (context.rules().at_least(.regolith) and tx.is_system_transaction) {
        trace_failed_deposit(fork, evm, tx, tx.gas_limit, .deposit_system_tx);
        return .{ .executed = try fail_deposit(fork, evm, tx, .revert) };
    }
    const intrinsic = intrinsic_gas(fork, tx);
    if (intrinsic.gas > tx.gas_limit or intrinsic.floor > tx.gas_limit) {
        trace_failed_deposit(fork, evm, tx, tx.gas_limit, .deposit_intrinsic_gas);
        return .{ .executed = try fail_deposit(fork, evm, tx, .out_of_gas) };
    }
    const sender = try evm.state.load(tx.caller);
    try evm.state.set_balance(sender, sender.info.balance +| tx.mint);
    // A value the sender cannot pay after the mint is a top-level OutOfFunds, which revm
    // reports as a halt, so the deposit fails and consumes its whole gas limit (base/base
    // `catch_error`). A nested call's failed transfer only fails that frame.
    if (sender.info.balance < tx.value) {
        // revm's first frame loads the callee (and its EIP-7702 delegate) before the transfer
        // fails, and the failed deposit keeps them loaded.
        if (tx.to) |to| _ = try evm.resolve_code_address(fork, to);
        trace_failed_deposit(fork, evm, tx, tx.gas_limit - intrinsic.gas, .out_of_funds);
        return .{ .executed = try fail_deposit(fork, evm, tx, .revert) };
    }
    if (tx.to != null) try evm.state.set_nonce(sender, sender.info.nonce +| 1);
    try evm.state.touch(sender);
    evm.tx = .{ .origin = tx.caller, .gas_price = 0, .blob_hashes = &.{} };
    const callee = try warm_addresses(fork, evm, tx, sender);
    const outcome = try execute_top(fork, evm, tx, intrinsic, sender, callee);
    if (outcome.status == .halt) {
        return .{ .executed = try fail_deposit(fork, evm, tx, outcome.exit) };
    }
    const accounted = account_gas(fork, tx, outcome, intrinsic, 0);
    return .{ .executed = finish(fork, evm, outcome, accounted) };
}

/// Gives the tracer a failed deposit's top frame (tracer-only: reads no state; a created
/// address uses the nonce `deposit_env` already loaded).
fn trace_failed_deposit(
    comptime fork: Fork,
    evm: *Evm,
    tx: *const TxEnv,
    gas_limit: u64,
    exit: evm_module.Exit,
) void {
    assert(tx.tx_type == .deposit);
    if (evm.tracer == null) return;
    evm.trace_failed_top(fork, .{
        .kind = if (tx.to == null) .create else .call,
        .caller = tx.caller,
        .target = tx.to orelse primitives.address_zero,
        .value = tx.value,
        .input = tx.data,
        .gas_limit = gas_limit,
    }, tx.nonce, exit);
}

fn fail_deposit(
    comptime fork: Fork,
    evm: *Evm,
    tx: *const TxEnv,
    exit: evm_module.Exit,
) evm_module.Error!Executed {
    assert(tx.tx_type == .deposit);
    evm.state.revert(checkpoint_zero);
    const sender = try evm.state.load(tx.caller);
    try evm.state.set_nonce(sender, sender.info.nonce +| 1);
    try evm.state.set_balance(sender, sender.info.balance +| tx.mint);
    try evm.state.touch(sender);
    assert(evm.state.transaction_logs().len == 0);
    evm.state.finalize_transaction(fork);
    return .{
        .status = .halt,
        .exit = exit,
        .gas_used = tx.gas_limit,
        .gas_refunded = 0,
        .gas_max_used = tx.gas_limit,
        .output = &.{},
        .created = null,
        .logs = &.{},
    };
}

const Accounted = struct { gas_used: u64, refund: u64, max_used: u64 };

/// Apply the refund cap and the calldata floor.
fn account_gas(
    comptime fork: Fork,
    tx: *const TxEnv,
    outcome: evm_module.Outcome,
    intrinsic: Intrinsic,
    authorization_refund: u64,
) Accounted {
    assert(outcome.gas_remaining <= tx.gas_limit - intrinsic.gas);
    const gas_spent = tx.gas_limit - outcome.gas_remaining;
    const refund_counter: i64 = outcome.gas_refund + @as(i64, @intCast(authorization_refund));
    const refund_requested: u64 = if (refund_counter > 0) @intCast(refund_counter) else 0;
    const refund = @min(refund_requested, gas_spent / gas.max_refund_quotient(fork));
    var gas_used = gas_spent - refund;
    // revm's floor gas is zero before Prague.
    const floor: u64 = if (fork.at_least(.prague)) intrinsic.floor else 0;
    gas_used = @max(gas_used, floor);
    assert(gas_used <= tx.gas_limit);
    const max_used = @max(gas_spent, floor);
    assert(max_used >= gas_used and max_used <= tx.gas_limit);
    return .{ .gas_used = gas_used, .refund = refund, .max_used = max_used };
}

/// Reimburse unused gas and pay the tip; on the OP Stack also refund the unused operator
/// fee and credit the base fee, L1 fee, and operator fee vaults (the base fee is not
/// burned). A call without fee charge pays nobody.
fn pay_fees(
    comptime fork: Fork,
    evm: *Evm,
    tx: *const TxEnv,
    gas_used: u64,
    price: u256,
    fees: ?*const op.Fees,
    sender: *state_module.Account,
) evm_module.Error!void {
    assert(gas_used <= tx.gas_limit);
    if (tx.disable_fee_charge) {
        @branchHint(.cold);
        // Nethermind skips the OP rollup fees of an unvalidated call, collects no base fee
        // at a zero price and credits the coinbase nothing, which still reads it: its
        // prestateTracer lists the coinbase, not the fee vaults.
        _ = try evm.state.load(evm.block.coinbase);
        return;
    }
    if (fees) |f| {
        return pay_fees_op(fork, evm, tx, gas_used, price, f, sender);
    }
    if (price == 0) {
        const coinbase = try evm.state.load(evm.block.coinbase);
        try evm.state.finalize_touch_immediate(fork, coinbase);
        return;
    }
    const gas_left = tx.gas_limit - gas_used;
    const reimbursement: u256 = if (price <= std.math.maxInt(u64))
        @as(u128, gas_left) * @as(u128, @truncate(price))
    else
        @as(u256, gas_left) * price;
    if (reimbursement != 0) {
        state_module.State.set_balance_unjournaled(sender, sender.info.balance + reimbursement);
    }
    const tip_per_gas = if (fork.at_least(.london)) price - evm.block.base_fee else price;
    const tip: u256 = if (tip_per_gas == 0)
        0
    else if (tip_per_gas <= std.math.maxInt(u64))
        @as(u128, gas_used) * @as(u128, @truncate(tip_per_gas))
    else
        @as(u256, gas_used) * tip_per_gas;
    try credit_post_exec(fork, evm, evm.block.coinbase, tip, true);
}

noinline fn pay_fees_op(
    comptime fork: Fork,
    evm: *Evm,
    tx: *const TxEnv,
    gas_used: u64,
    price: u256,
    f: *const op.Fees,
    sender: *state_module.Account,
) evm_module.Error!void {
    @branchHint(.cold);
    const operator_used = f.operator_used(evm.block.op.?.rules(), tx.envelope, gas_used);
    const reimbursement = @as(u256, tx.gas_limit - gas_used) * price +
        (f.operator_charge - operator_used);
    if (reimbursement != 0) {
        state_module.State.set_balance_unjournaled(sender, sender.info.balance + reimbursement);
    }
    const tip_per_gas = if (fork.at_least(.london)) price - evm.block.base_fee else price;
    try credit_post_exec(fork, evm, evm.block.coinbase, @as(u256, gas_used) * tip_per_gas, true);
    try credit_vault_post_exec(fork, evm, op.l1_fee_vault, f.l1);
    try credit_vault_post_exec(fork, evm, op.base_fee_vault, evm.block.base_fee * gas_used);
    try credit_vault_post_exec(fork, evm, op.operator_fee_vault, operator_used);
}

fn credit_post_exec(
    comptime fork: Fork,
    evm: *Evm,
    address: Address,
    amount: u256,
    touch: bool,
) evm_module.Error!void {
    const account = try evm.state.load(address);
    if (amount != 0) {
        state_module.State.set_balance_unjournaled(account, account.info.balance + amount);
    }
    if (touch) try evm.state.finalize_touch_immediate(fork, account);
}

/// Credits an OP fee vault. A zero credit leaves the vault unseen by the transaction (the
/// state change is the same): Nethermind's prestateTracer lists a vault only when the
/// transaction credits it something (or its execution read it).
fn credit_vault_post_exec(
    comptime fork: Fork,
    evm: *Evm,
    address: Address,
    amount: u256,
) evm_module.Error!void {
    const account = if (amount == 0)
        try evm.state.load_unseen(address)
    else
        try evm.state.load(address);
    assert(state_module.address_eql(&account.address, &address));
    state_module.State.set_balance_unjournaled(account, account.info.balance + amount);
    try evm.state.finalize_touch_immediate(fork, account);
}

fn finish(
    comptime fork: Fork,
    evm: *Evm,
    outcome: evm_module.Outcome,
    accounted: Accounted,
) Executed {
    const logs = evm.state.transaction_logs();
    evm.state.finalize_transaction(fork);
    return .{
        .status = outcome.status,
        .exit = outcome.exit,
        .gas_used = accounted.gas_used,
        .gas_refunded = accounted.refund,
        .gas_max_used = accounted.max_used,
        .output = outcome.output,
        .created = outcome.created,
        .logs = logs,
    };
}

test "transaction: intrinsic gas" {
    const tx = TxEnv{
        .caller = primitives.address_zero,
        .gas_limit = 100_000,
        .to = primitives.address_from_int(1),
        .data = &.{ 0, 1, 0, 2 },
    };
    try std.testing.expectEqual(@as(u64, 21000 + 8 + 32), intrinsic_gas(.cancun, &tx).gas);
    try std.testing.expectEqual(@as(u64, 21000 + 8 + 136), intrinsic_gas(.byzantium, &tx).gas);
    try std.testing.expectEqual(@as(u64, 21000 + 10 * (2 + 8)), intrinsic_gas(.prague, &tx).floor);
    var create = tx;
    create.to = null;
    const shanghai = intrinsic_gas(.shanghai, &create).gas;
    try std.testing.expectEqual(@as(u64, 21000 + 40 + 32000 + 2), shanghai);
    try std.testing.expectEqual(@as(u64, 21000 + 8 + 136), intrinsic_gas(.frontier, &create).gas);
}
