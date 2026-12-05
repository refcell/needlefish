//! Ethereum L1 block rules: EIP-6110 deposit log parsing, pre-merge block/ommer rewards,
//! and consensus header/body/post-execution validation across Frontier through Osaka/BPO.

const std = @import("std");
const assert = std.debug.assert;
const primitives = @import("../../common/primitives/root.zig");
const consensus = @import("../../common/consensus/root.zig");
const chainspec = @import("../chainspec/root.zig");
const evm = @import("../evm/root.zig");

const Address = [20]u8;
const B256 = primitives.B256;
const Header = consensus.Header;
const Block = consensus.Block;
const Receipt = consensus.Receipt;
const ChainSpec = chainspec.ChainSpec;

/// keccak256("DepositEvent(bytes,bytes,bytes,bytes,bytes)").
pub const deposit_event_topic: B256 = B256.comptime_hex(
    "649bbc62d0e31342afea4e5cd82d4049e7e1ee912fc0889aa790803be39038c5",
);

/// EIP-6110: exact ABI-encoded DepositEvent data size and extracted request record size.
pub const deposit_log_data_len: usize = 576;
pub const deposit_request_len: usize = 192;

/// EIP-7934 (Osaka): maximum RLP-encoded execution block size (10 MiB - 2 MiB margin).
pub const max_rlp_block_size: usize = 8_388_608;

/// Yellow Paper minimum block gas limit and maximum 63-bit gas limit (EIP-1985 / geth).
pub const min_gas_limit: u64 = 5_000;
pub const max_gas_limit: u64 = std.math.maxInt(u63);
pub const max_extra_data_len: usize = 32;
pub const max_ommers: usize = 2;

/// EIP-1559 initial base fee on the London transition block (1 gwei).
pub const london_initial_base_fee: u64 = 1_000_000_000;

/// Minimal ommer descriptor needed by the block executor for pre-merge mining rewards.
pub const Ommer = struct {
    beneficiary: Address,
    number: u64,
};

pub const DepositError = error{
    InvalidDepositLog,
    ScratchFull,
};

/// EIP-6110: extracts all deposit requests from `receipts` emitted by `deposit_contract` with
/// `deposit_event_topic`. Returns `0x00 || dep_0 || ...`, or null when no deposits occurred.
pub fn extract_deposit_requests(
    allocator: std.mem.Allocator,
    receipts: []const Receipt,
    deposit_contract: Address,
) DepositError!?[]const u8 {
    var count: usize = 0;
    for (receipts) |receipt| {
        var it = receipt.logs.iterator();
        while (it.next()) |log| {
            if (!is_deposit_log(&log, deposit_contract)) continue;
            if (!is_valid_deposit_layout(log.data)) return error.InvalidDepositLog;
            count += 1;
        }
    }
    if (count == 0) return null;
    const total = 1 + count * deposit_request_len;
    const out = allocator.alloc(u8, total) catch return error.ScratchFull;
    out[0] = 0x00;
    var offset: usize = 1;
    for (receipts) |receipt| {
        var it = receipt.logs.iterator();
        while (it.next()) |log| {
            if (!is_deposit_log(&log, deposit_contract)) continue;
            copy_deposit_record(out[offset..][0..deposit_request_len], log.data);
            offset += deposit_request_len;
        }
    }
    assert(offset == total);
    return out;
}

fn is_deposit_log(log: *const consensus.Log, deposit_contract: Address) bool {
    if (!std.mem.eql(u8, &log.address.bytes, &deposit_contract)) return false;
    if (log.topics.count() == 0) return false;
    return log.topics.get(0).eql(deposit_event_topic);
}

/// Verifies exact EIP-6110 ABI layout: 576 bytes, 5 canonical offsets, 5 canonical sizes.
pub fn is_valid_deposit_layout(data: []const u8) bool {
    if (data.len != deposit_log_data_len) return false;
    const expected = [_][2]usize{
        .{ 0, 160 },  .{ 32, 256 }, .{ 64, 320 }, .{ 96, 384 }, .{ 128, 512 },
        .{ 160, 48 }, .{ 256, 32 }, .{ 320, 8 },  .{ 384, 96 }, .{ 512, 8 },
    };
    for (expected) |pair| {
        if (!word_equals_u64(data[pair[0]..][0..32], pair[1])) return false;
    }
    return true;
}

fn word_equals_u64(word: *const [32]u8, value: u64) bool {
    for (word[0..24]) |byte| {
        if (byte != 0) return false;
    }
    return std.mem.readInt(u64, word[24..32], .big) == value;
}

fn copy_deposit_record(dest: *[deposit_request_len]u8, data: []const u8) void {
    assert(data.len == deposit_log_data_len);
    @memcpy(dest[0..48], data[192..240]); // pubkey
    @memcpy(dest[48..80], data[288..320]); // withdrawal_credentials
    @memcpy(dest[80..88], data[352..360]); // amount
    @memcpy(dest[88..184], data[416..512]); // signature
    @memcpy(dest[184..192], data[544..552]); // index
}

/// Pre-merge static block reward in wei (5 ETH -> 3 ETH at Byzantium -> 2 ETH at Constantinople).
pub fn block_reward_wei(fork: evm.Fork) u256 {
    if (fork.at_least(.merge)) return 0;
    if (fork.at_least(.constantinople)) return 2_000_000_000_000_000_000;
    if (fork.at_least(.byzantium)) return 3_000_000_000_000_000_000;
    return 5_000_000_000_000_000_000;
}

/// Credits pre-merge block, nephew, and ommer rewards into `state` (no-op from Merge onward).
pub fn apply_block_rewards(
    state: *evm.State,
    fork: evm.Fork,
    block_number: u64,
    beneficiary: Address,
    ommers: []const Ommer,
) evm.state.Error!void {
    const base_reward = block_reward_wei(fork);
    if (base_reward == 0) return;
    assert(ommers.len <= max_ommers);
    state.begin_transaction();
    const nephew_reward = (base_reward / 32) * @as(u256, ommers.len);
    const total_beneficiary = base_reward + nephew_reward;
    const coinbase = try state.load(beneficiary);
    try state.set_balance(coinbase, coinbase.info.balance + total_beneficiary);
    try state.touch(coinbase);
    for (ommers) |ommer| {
        assert(ommer.number < block_number and block_number - ommer.number <= 6);
        const factor: u256 = (ommer.number + 8) - block_number;
        const reward = (factor * base_reward) / 8;
        const account = try state.load(ommer.beneficiary);
        try state.set_balance(account, account.info.balance + reward);
        try state.touch(account);
    }
    switch (fork) {
        inline else => |comptime_fork| state.finalize_transaction(comptime_fork),
    }
}

pub const HeaderValidationError = error{
    InvalidBlockNumber,
    InvalidParentHash,
    InvalidTimestamp,
    ExtraDataTooLong,
    InvalidGasLimit,
    GasUsedExceedsLimit,
    InvalidBaseFee,
    UnexpectedPostMergeField,
    MissingPostMergeField,
    InvalidPostMergeHeader,
    InvalidWithdrawalsRoot,
    InvalidBlobGas,
    InvalidExcessBlobGas,
    InvalidRequestsHash,
    InvalidOmmersHash,
    TooManyOmmers,
    InvalidTransactionsRoot,
    BlockSizeExceeded,
};

/// Validates an Ethereum L1 block header against its parent header and `spec` (pre-execution).
pub fn validate_header(
    spec: *const ChainSpec,
    parent: *const Header,
    parent_hash: B256,
    header: *const Header,
    raw_block_len: ?usize,
) HeaderValidationError!void {
    assert(spec.mode == .l1);
    if (header.number != parent.number + 1) return error.InvalidBlockNumber;
    if (!header.parent_hash.eql(parent_hash)) return error.InvalidParentHash;
    if (header.timestamp <= parent.timestamp) return error.InvalidTimestamp;
    if (header.extra_data.len > max_extra_data_len) return error.ExtraDataTooLong;
    if (header.gas_used > header.gas_limit) return error.GasUsedExceedsLimit;

    const parent_spec = spec.spec_at_block(parent.number, parent.timestamp);
    const child_spec = spec.spec_at_block(header.number, header.timestamp);

    try validate_gas_limit(parent, header, parent_spec, child_spec);
    try validate_base_fee(spec, parent, header, parent_spec, child_spec);
    try validate_post_merge_fields(spec, parent, header, child_spec, raw_block_len);
}

fn validate_gas_limit(
    parent: *const Header,
    header: *const Header,
    parent_spec: chainspec.Spec,
    child_spec: chainspec.Spec,
) HeaderValidationError!void {
    if (header.gas_limit < min_gas_limit or header.gas_limit > max_gas_limit) {
        return error.InvalidGasLimit;
    }
    const london_transition = @backingInt(parent_spec) < @backingInt(chainspec.Spec.london) and
        @backingInt(child_spec) >= @backingInt(chainspec.Spec.london);
    const target: u64 = if (london_transition)
        std.math.mul(u64, parent.gas_limit, 2) catch return error.InvalidGasLimit
    else
        parent.gas_limit;
    const bound = target / 1024;
    const diff = if (header.gas_limit >= target)
        header.gas_limit - target
    else
        target - header.gas_limit;
    if (diff >= bound) return error.InvalidGasLimit;
}

fn validate_base_fee(
    spec: *const ChainSpec,
    parent: *const Header,
    header: *const Header,
    parent_spec: chainspec.Spec,
    child_spec: chainspec.Spec,
) HeaderValidationError!void {
    const child_london = @backingInt(child_spec) >= @backingInt(chainspec.Spec.london);
    if (!child_london) {
        if (header.base_fee_per_gas != null) return error.InvalidBaseFee;
        return;
    }
    const actual = header.base_fee_per_gas orelse return error.InvalidBaseFee;
    const parent_london = @backingInt(parent_spec) >= @backingInt(chainspec.Spec.london);
    const expected: u64 = if (!parent_london)
        london_initial_base_fee
    else
        chainspec.basefee.next_base_fee(
            parent.gas_used,
            parent.gas_limit,
            parent.base_fee_per_gas orelse return error.InvalidBaseFee,
            spec.base_fee_params_at(header.timestamp),
        );
    if (actual != expected) return error.InvalidBaseFee;
}

fn validate_post_merge_fields(
    spec: *const ChainSpec,
    parent: *const Header,
    header: *const Header,
    child_spec: chainspec.Spec,
    raw_block_len: ?usize,
) HeaderValidationError!void {
    const is_paris = @backingInt(child_spec) >= @backingInt(chainspec.Spec.paris);
    if (is_paris) {
        if (header.difficulty != 0) return error.InvalidPostMergeHeader;
        if (!header.nonce.eql(primitives.B64.zero)) return error.InvalidPostMergeHeader;
        if (!header.ommers_hash.eql(primitives.empty_ommers_hash)) {
            return error.InvalidOmmersHash;
        }
    }
    const is_shanghai = @backingInt(child_spec) >= @backingInt(chainspec.Spec.shanghai);
    if (is_shanghai and header.withdrawals_root == null) return error.MissingPostMergeField;
    if (!is_shanghai and header.withdrawals_root != null) return error.UnexpectedPostMergeField;

    const is_cancun = @backingInt(child_spec) >= @backingInt(chainspec.Spec.cancun);
    if (is_cancun) {
        const blob_used = header.blob_gas_used orelse return error.MissingPostMergeField;
        const excess = header.excess_blob_gas orelse return error.MissingPostMergeField;
        if (header.parent_beacon_block_root == null) return error.MissingPostMergeField;
        const params = spec.blob_params_at(header.timestamp) orelse return error.InvalidBlobGas;
        if (blob_used > params.max_blob_gas() or blob_used % chainspec.blob.gas_per_blob != 0) {
            return error.InvalidBlobGas;
        }
        const expected_excess = expected_excess_blob_gas(spec, parent, header, params);
        if (excess != expected_excess) return error.InvalidExcessBlobGas;
    } else {
        if (header.blob_gas_used != null or header.excess_blob_gas != null or
            header.parent_beacon_block_root != null)
        {
            return error.UnexpectedPostMergeField;
        }
    }

    const is_prague = @backingInt(child_spec) >= @backingInt(chainspec.Spec.prague);
    if (is_prague and header.requests_hash == null) return error.MissingPostMergeField;
    if (!is_prague and header.requests_hash != null) return error.UnexpectedPostMergeField;

    const is_osaka = @backingInt(child_spec) >= @backingInt(chainspec.Spec.osaka);
    if (is_osaka) {
        if (raw_block_len) |size| {
            if (size > max_rlp_block_size) return error.BlockSizeExceeded;
        }
    }
}

fn expected_excess_blob_gas(
    spec: *const ChainSpec,
    parent: *const Header,
    header: *const Header,
    params: chainspec.BlobParams,
) u64 {
    const parent_spec = spec.spec_at_block(parent.number, parent.timestamp);
    if (@backingInt(parent_spec) < @backingInt(chainspec.Spec.cancun)) return 0;
    const parent_excess = parent.excess_blob_gas orelse 0;
    const parent_used = parent.blob_gas_used orelse 0;
    const parent_base_fee = parent.base_fee_per_gas orelse 0;
    _ = header;
    return params.next_excess_blob_gas(parent_excess, parent_used, parent_base_fee);
}

/// Validates block body roots (`transactions_root`, `ommers_hash`, `withdrawals_root`) and
/// structural constraints (ommer count, Shanghai withdrawals presence).
pub fn validate_block_body(
    spec: *const ChainSpec,
    block: *const Block,
    scratch: consensus.block.RootScratch,
) HeaderValidationError!void {
    assert(spec.mode == .l1);
    const child_spec = spec.spec_at_block(block.header.number, block.header.timestamp);
    const is_paris = @backingInt(child_spec) >= @backingInt(chainspec.Spec.paris);
    if (is_paris and block.body.ommers.count != 0) return error.TooManyOmmers;
    if (block.body.ommers.count > max_ommers) return error.TooManyOmmers;

    const ommers_digest = hash_ommers(block.body.ommers.payload);
    if (!ommers_digest.eql(block.header.ommers_hash)) return error.InvalidOmmersHash;

    const tx_root = consensus.block.transactions_root(block.body.transactions, scratch);
    if (!tx_root.eql(block.header.transactions_root)) return error.InvalidTransactionsRoot;

    const is_shanghai = @backingInt(child_spec) >= @backingInt(chainspec.Spec.shanghai);
    if (is_shanghai) {
        const withdrawals = block.body.withdrawals orelse return error.InvalidWithdrawalsRoot;
        const want = block.header.withdrawals_root orelse return error.InvalidWithdrawalsRoot;
        const actual = consensus.block.withdrawals_root(withdrawals, scratch);
        if (!actual.eql(want)) return error.InvalidWithdrawalsRoot;
    } else {
        if (block.body.withdrawals != null) return error.InvalidWithdrawalsRoot;
    }
}

fn hash_ommers(payload: []const u8) B256 {
    const rlp = @import("../../common/rlp/root.zig");
    var header_buf: [9]u8 = undefined;
    var encoder = rlp.Encoder.init(&header_buf);
    encoder.list_header(payload.len);
    const prefix = encoder.written();
    assert(prefix.len >= 1 and prefix.len <= header_buf.len);
    var hasher = std.crypto.hash.sha3.Keccak256.init(.{});
    hasher.update(prefix);
    hasher.update(payload);
    var out: B256 = undefined;
    hasher.final(&out.bytes);
    return out;
}

const testing = std.testing;

test "executor_l1: EIP-6110 deposit layout valid and invalid cases" {
    var data: [deposit_log_data_len]u8 = @splat(0);
    std.mem.writeInt(u64, data[24..32], 160, .big);
    std.mem.writeInt(u64, data[56..64], 256, .big);
    std.mem.writeInt(u64, data[88..96], 320, .big);
    std.mem.writeInt(u64, data[120..128], 384, .big);
    std.mem.writeInt(u64, data[152..160], 512, .big);
    std.mem.writeInt(u64, data[184..192], 48, .big);
    std.mem.writeInt(u64, data[280..288], 32, .big);
    std.mem.writeInt(u64, data[344..352], 8, .big);
    std.mem.writeInt(u64, data[408..416], 96, .big);
    std.mem.writeInt(u64, data[536..544], 8, .big);
    data[192] = 0xaa;
    data[288] = 0xbb;
    data[352] = 0xcc;
    data[416] = 0xdd;
    data[544] = 0xee;

    try testing.expect(is_valid_deposit_layout(&data));
    var out: [deposit_request_len]u8 = undefined;
    copy_deposit_record(&out, &data);
    try testing.expectEqual(@as(u8, 0xaa), out[0]);
    try testing.expectEqual(@as(u8, 0xbb), out[48]);
    try testing.expectEqual(@as(u8, 0xcc), out[80]);
    try testing.expectEqual(@as(u8, 0xdd), out[88]);
    try testing.expectEqual(@as(u8, 0xee), out[184]);

    // Wrong length rejected.
    try testing.expect(!is_valid_deposit_layout(data[0 .. deposit_log_data_len - 1]));
    // Non-zero high byte in offset rejected.
    data[0] = 0xff;
    try testing.expect(!is_valid_deposit_layout(&data));
}

test "executor_l1: pre-merge block reward schedule" {
    const eth: u256 = 1_000_000_000_000_000_000;
    try testing.expectEqual(5 * eth, block_reward_wei(.frontier));
    try testing.expectEqual(5 * eth, block_reward_wei(.spurious_dragon));
    try testing.expectEqual(3 * eth, block_reward_wei(.byzantium));
    try testing.expectEqual(2 * eth, block_reward_wei(.constantinople));
    try testing.expectEqual(2 * eth, block_reward_wei(.london));
    try testing.expectEqual(@as(u256, 0), block_reward_wei(.merge));
    try testing.expectEqual(@as(u256, 0), block_reward_wei(.osaka));
}

test "executor_l1: pre-merge rewards credit beneficiary, nephew, and ommer" {
    var mem = evm.MemoryDatabase.init(testing.allocator);
    defer mem.deinit();
    var state = try evm.State.init(testing.allocator, mem.interface(), .{});
    defer state.deinit(testing.allocator);
    const miner: Address = @splat(0x11);
    const ommer_addr: Address = @splat(0x22);
    try apply_block_rewards(&state, .frontier, 10, miner, &.{.{
        .beneficiary = ommer_addr,
        .number = 9,
    }});
    const base: u256 = 5_000_000_000_000_000_000;
    try testing.expectEqual(base + base / 32, (try state.load(miner)).info.balance);
    try testing.expectEqual((base * 7) / 8, (try state.load(ommer_addr)).info.balance);
}

test "executor_l1: validate_header checks Osaka EIP-7934 RLP size limit" {
    const l1 = ChainSpec.presets.ethereum_mainnet;
    const osaka_time = l1.ethereum_forks[@backingInt(chainspec.EthereumFork.osaka)].?;
    const parent: Header = .{
        .parent_hash = B256.zero,
        .ommers_hash = primitives.empty_ommers_hash,
        .beneficiary = primitives.Address.zero,
        .state_root = B256.zero,
        .transactions_root = B256.zero,
        .receipts_root = B256.zero,
        .logs_bloom = primitives.Bloom.zero,
        .difficulty = 0,
        .number = 24_000_000,
        .gas_limit = 36_000_000,
        .gas_used = 18_000_000,
        .timestamp = osaka_time,
        .extra_data = &.{},
        .mix_hash = B256.zero,
        .nonce = primitives.B64.zero,
        .base_fee_per_gas = 1_000_000_000,
        .withdrawals_root = B256.zero,
        .blob_gas_used = 0,
        .excess_blob_gas = 0,
        .parent_beacon_block_root = B256.zero,
        .requests_hash = consensus.block.empty_requests_hash,
    };
    const parent_hash = parent.hash();
    var child = parent;
    child.parent_hash = parent_hash;
    child.number = parent.number + 1;
    child.timestamp = parent.timestamp + 12;

    try validate_header(&l1, &parent, parent_hash, &child, max_rlp_block_size);
    try testing.expectError(
        error.BlockSizeExceeded,
        validate_header(&l1, &parent, parent_hash, &child, max_rlp_block_size + 1),
    );
}
