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
    InvalidDaoExtraData,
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
    if (spec.dao_fork_block) |dao_block| {
        if (header.number >= dao_block and header.number < dao_block + dao_fork_extra_range) {
            if (!std.mem.eql(u8, header.extra_data, dao_fork_extra_data)) {
                return error.InvalidDaoExtraData;
            }
        }
    }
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

/// EIP-779 DAO hard-fork extra-data ("dao-hard-fork") required on blocks `[dao, dao + 10)`.
pub const dao_fork_extra_data = "dao-hard-fork";
pub const dao_fork_extra_range: u64 = 10;

/// EIP-779 DAO refund contract destination (`0xbf4ed7b27f1d666546e30d74d50d173d20bca754`).
pub const dao_refund_contract: Address = primitives.Address.comptime_hex(
    "bf4ed7b27f1d666546e30d74d50d173d20bca754",
).bytes;

/// Canonical EIP-779 DAO hard-fork drain list (116 mainnet accounts).
pub const dao_drain_list: [116]Address = blk: {
    @setEvalBranchQuota(20_000);
    break :blk .{
        primitives.Address.comptime_hex("d4fe7bc31cedb7bfb8a345f31e668033056b2728").bytes,
        primitives.Address.comptime_hex("b3fb0e5aba0e20e5c49d252dfd30e102b171a425").bytes,
        primitives.Address.comptime_hex("2c19c7f9ae8b751e37aeb2d93a699722395ae18f").bytes,
        primitives.Address.comptime_hex("ecd135fa4f61a655311e86238c92adcd779555d2").bytes,
        primitives.Address.comptime_hex("1975bd06d486162d5dc297798dfc41edd5d160a7").bytes,
        primitives.Address.comptime_hex("a3acf3a1e16b1d7c315e23510fdd7847b48234f6").bytes,
        primitives.Address.comptime_hex("319f70bab6845585f412ec7724b744fec6095c85").bytes,
        primitives.Address.comptime_hex("06706dd3f2c9abf0a21ddcc6941d9b86f0596936").bytes,
        primitives.Address.comptime_hex("5c8536898fbb74fc7445814902fd08422eac56d0").bytes,
        primitives.Address.comptime_hex("6966ab0d485353095148a2155858910e0965b6f9").bytes,
        primitives.Address.comptime_hex("779543a0491a837ca36ce8c635d6154e3c4911a6").bytes,
        primitives.Address.comptime_hex("2a5ed960395e2a49b1c758cef4aa15213cfd874c").bytes,
        primitives.Address.comptime_hex("5c6e67ccd5849c0d29219c4f95f1a7a93b3f5dc5").bytes,
        primitives.Address.comptime_hex("9c50426be05db97f5d64fc54bf89eff947f0a321").bytes,
        primitives.Address.comptime_hex("200450f06520bdd6c527622a273333384d870efb").bytes,
        primitives.Address.comptime_hex("be8539bfe837b67d1282b2b1d61c3f723966f049").bytes,
        primitives.Address.comptime_hex("6b0c4d41ba9ab8d8cfb5d379c69a612f2ced8ecb").bytes,
        primitives.Address.comptime_hex("f1385fb24aad0cd7432824085e42aff90886fef5").bytes,
        primitives.Address.comptime_hex("d1ac8b1ef1b69ff51d1d401a476e7e612414f091").bytes,
        primitives.Address.comptime_hex("8163e7fb499e90f8544ea62bbf80d21cd26d9efd").bytes,
        primitives.Address.comptime_hex("51e0ddd9998364a2eb38588679f0d2c42653e4a6").bytes,
        primitives.Address.comptime_hex("627a0a960c079c21c34f7612d5d230e01b4ad4c7").bytes,
        primitives.Address.comptime_hex("f0b1aa0eb660754448a7937c022e30aa692fe0c5").bytes,
        primitives.Address.comptime_hex("24c4d950dfd4dd1902bbed3508144a54542bba94").bytes,
        primitives.Address.comptime_hex("9f27daea7aca0aa0446220b98d028715e3bc803d").bytes,
        primitives.Address.comptime_hex("a5dc5acd6a7968a4554d89d65e59b7fd3bff0f90").bytes,
        primitives.Address.comptime_hex("d9aef3a1e38a39c16b31d1ace71bca8ef58d315b").bytes,
        primitives.Address.comptime_hex("63ed5a272de2f6d968408b4acb9024f4cc208ebf").bytes,
        primitives.Address.comptime_hex("6f6704e5a10332af6672e50b3d9754dc460dfa4d").bytes,
        primitives.Address.comptime_hex("77ca7b50b6cd7e2f3fa008e24ab793fd56cb15f6").bytes,
        primitives.Address.comptime_hex("492ea3bb0f3315521c31f273e565b868fc090f17").bytes,
        primitives.Address.comptime_hex("0ff30d6de14a8224aa97b78aea5388d1c51c1f00").bytes,
        primitives.Address.comptime_hex("9ea779f907f0b315b364b0cfc39a0fde5b02a416").bytes,
        primitives.Address.comptime_hex("ceaeb481747ca6c540a000c1f3641f8cef161fa7").bytes,
        primitives.Address.comptime_hex("cc34673c6c40e791051898567a1222daf90be287").bytes,
        primitives.Address.comptime_hex("579a80d909f346fbfb1189493f521d7f48d52238").bytes,
        primitives.Address.comptime_hex("e308bd1ac5fda103967359b2712dd89deffb7973").bytes,
        primitives.Address.comptime_hex("4cb31628079fb14e4bc3cd5e30c2f7489b00960c").bytes,
        primitives.Address.comptime_hex("ac1ecab32727358dba8962a0f3b261731aad9723").bytes,
        primitives.Address.comptime_hex("4fd6ace747f06ece9c49699c7cabc62d02211f75").bytes,
        primitives.Address.comptime_hex("440c59b325d2997a134c2c7c60a8c61611212bad").bytes,
        primitives.Address.comptime_hex("4486a3d68fac6967006d7a517b889fd3f98c102b").bytes,
        primitives.Address.comptime_hex("9c15b54878ba618f494b38f0ae7443db6af648ba").bytes,
        primitives.Address.comptime_hex("27b137a85656544b1ccb5a0f2e561a5703c6a68f").bytes,
        primitives.Address.comptime_hex("21c7fdb9ed8d291d79ffd82eb2c4356ec0d81241").bytes,
        primitives.Address.comptime_hex("23b75c2f6791eef49c69684db4c6c1f93bf49a50").bytes,
        primitives.Address.comptime_hex("1ca6abd14d30affe533b24d7a21bff4c2d5e1f3b").bytes,
        primitives.Address.comptime_hex("b9637156d330c0d605a791f1c31ba5890582fe1c").bytes,
        primitives.Address.comptime_hex("6131c42fa982e56929107413a9d526fd99405560").bytes,
        primitives.Address.comptime_hex("1591fc0f688c81fbeb17f5426a162a7024d430c2").bytes,
        primitives.Address.comptime_hex("542a9515200d14b68e934e9830d91645a980dd7a").bytes,
        primitives.Address.comptime_hex("c4bbd073882dd2add2424cf47d35213405b01324").bytes,
        primitives.Address.comptime_hex("782495b7b3355efb2833d56ecb34dc22ad7dfcc4").bytes,
        primitives.Address.comptime_hex("58b95c9a9d5d26825e70a82b6adb139d3fd829eb").bytes,
        primitives.Address.comptime_hex("3ba4d81db016dc2890c81f3acec2454bff5aada5").bytes,
        primitives.Address.comptime_hex("b52042c8ca3f8aa246fa79c3feaa3d959347c0ab").bytes,
        primitives.Address.comptime_hex("e4ae1efdfc53b73893af49113d8694a057b9c0d1").bytes,
        primitives.Address.comptime_hex("3c02a7bc0391e86d91b7d144e61c2c01a25a79c5").bytes,
        primitives.Address.comptime_hex("0737a6b837f97f46ebade41b9bc3e1c509c85c53").bytes,
        primitives.Address.comptime_hex("97f43a37f595ab5dd318fb46e7a155eae057317a").bytes,
        primitives.Address.comptime_hex("52c5317c848ba20c7504cb2c8052abd1fde29d03").bytes,
        primitives.Address.comptime_hex("4863226780fe7c0356454236d3b1c8792785748d").bytes,
        primitives.Address.comptime_hex("5d2b2e6fcbe3b11d26b525e085ff818dae332479").bytes,
        primitives.Address.comptime_hex("5f9f3392e9f62f63b8eac0beb55541fc8627f42c").bytes,
        primitives.Address.comptime_hex("057b56736d32b86616a10f619859c6cd6f59092a").bytes,
        primitives.Address.comptime_hex("9aa008f65de0b923a2a4f02012ad034a5e2e2192").bytes,
        primitives.Address.comptime_hex("304a554a310c7e546dfe434669c62820b7d83490").bytes,
        primitives.Address.comptime_hex("914d1b8b43e92723e64fd0a06f5bdb8dd9b10c79").bytes,
        primitives.Address.comptime_hex("4deb0033bb26bc534b197e61d19e0733e5679784").bytes,
        primitives.Address.comptime_hex("07f5c1e1bc2c93e0402f23341973a0e043f7bf8a").bytes,
        primitives.Address.comptime_hex("35a051a0010aba705c9008d7a7eff6fb88f6ea7b").bytes,
        primitives.Address.comptime_hex("4fa802324e929786dbda3b8820dc7834e9134a2a").bytes,
        primitives.Address.comptime_hex("9da397b9e80755301a3b32173283a91c0ef6c87e").bytes,
        primitives.Address.comptime_hex("8d9edb3054ce5c5774a420ac37ebae0ac02343c6").bytes,
        primitives.Address.comptime_hex("0101f3be8ebb4bbd39a2e3b9a3639d4259832fd9").bytes,
        primitives.Address.comptime_hex("5dc28b15dffed94048d73806ce4b7a4612a1d48f").bytes,
        primitives.Address.comptime_hex("bcf899e6c7d9d5a215ab1e3444c86806fa854c76").bytes,
        primitives.Address.comptime_hex("12e626b0eebfe86a56d633b9864e389b45dcb260").bytes,
        primitives.Address.comptime_hex("a2f1ccba9395d7fcb155bba8bc92db9bafaeade7").bytes,
        primitives.Address.comptime_hex("ec8e57756626fdc07c63ad2eafbd28d08e7b0ca5").bytes,
        primitives.Address.comptime_hex("d164b088bd9108b60d0ca3751da4bceb207b0782").bytes,
        primitives.Address.comptime_hex("6231b6d0d5e77fe001c2a460bd9584fee60d409b").bytes,
        primitives.Address.comptime_hex("1cba23d343a983e9b5cfd19496b9a9701ada385f").bytes,
        primitives.Address.comptime_hex("a82f360a8d3455c5c41366975bde739c37bfeb8a").bytes,
        primitives.Address.comptime_hex("9fcd2deaff372a39cc679d5c5e4de7bafb0b1339").bytes,
        primitives.Address.comptime_hex("005f5cee7a43331d5a3d3eec71305925a62f34b6").bytes,
        primitives.Address.comptime_hex("0e0da70933f4c7849fc0d203f5d1d43b9ae4532d").bytes,
        primitives.Address.comptime_hex("d131637d5275fd1a68a3200f4ad25c71a2a9522e").bytes,
        primitives.Address.comptime_hex("bc07118b9ac290e4622f5e77a0853539789effbe").bytes,
        primitives.Address.comptime_hex("47e7aa56d6bdf3f36be34619660de61275420af8").bytes,
        primitives.Address.comptime_hex("acd87e28b0c9d1254e868b81cba4cc20d9a32225").bytes,
        primitives.Address.comptime_hex("adf80daec7ba8dcf15392f1ac611fff65d94f880").bytes,
        primitives.Address.comptime_hex("5524c55fb03cf21f549444ccbecb664d0acad706").bytes,
        primitives.Address.comptime_hex("40b803a9abce16f50f36a77ba41180eb90023925").bytes,
        primitives.Address.comptime_hex("fe24cdd8648121a43a7c86d289be4dd2951ed49f").bytes,
        primitives.Address.comptime_hex("17802f43a0137c506ba92291391a8a8f207f487d").bytes,
        primitives.Address.comptime_hex("253488078a4edf4d6f42f113d1e62836a942cf1a").bytes,
        primitives.Address.comptime_hex("86af3e9626fce1957c82e88cbf04ddf3a2ed7915").bytes,
        primitives.Address.comptime_hex("b136707642a4ea12fb4bae820f03d2562ebff487").bytes,
        primitives.Address.comptime_hex("dbe9b615a3ae8709af8b93336ce9b477e4ac0940").bytes,
        primitives.Address.comptime_hex("f14c14075d6c4ed84b86798af0956deef67365b5").bytes,
        primitives.Address.comptime_hex("ca544e5c4687d109611d0f8f928b53a25af72448").bytes,
        primitives.Address.comptime_hex("aeeb8ff27288bdabc0fa5ebb731b6f409507516c").bytes,
        primitives.Address.comptime_hex("cbb9d3703e651b0d496cdefb8b92c25aeb2171f7").bytes,
        primitives.Address.comptime_hex("6d87578288b6cb5549d5076a207456a1f6a63dc0").bytes,
        primitives.Address.comptime_hex("b2c6f0dfbb716ac562e2d85d6cb2f8d5ee87603e").bytes,
        primitives.Address.comptime_hex("accc230e8a6e5be9160b8cdf2864dd2a001c28b6").bytes,
        primitives.Address.comptime_hex("2b3455ec7fedf16e646268bf88846bd7a2319bb2").bytes,
        primitives.Address.comptime_hex("4613f3bca5c44ea06337a9e439fbc6d42e501d0a").bytes,
        primitives.Address.comptime_hex("d343b217de44030afaa275f54d31a9317c7f441e").bytes,
        primitives.Address.comptime_hex("84ef4b2357079cd7a7c69fd7a37cd0609a679106").bytes,
        primitives.Address.comptime_hex("da2fef9e4a3230988ff17df2165440f37e8b1708").bytes,
        primitives.Address.comptime_hex("f4c64518ea10f995918a454158c6b61407ea345c").bytes,
        primitives.Address.comptime_hex("7602b46df5390e432ef1c307d4f2c9ff6d65cc97").bytes,
        primitives.Address.comptime_hex("bb9bc244d798123fde783fcc1c72d3bb8c189413").bytes,
        primitives.Address.comptime_hex("807640a13483f8ac783c557fcdf27be11ea4ac7a").bytes,
    };
};

/// EIP-779 irregular state transition at block `dao_fork_block`: drains every account in
/// `dao_drain_list` into `dao_refund_contract`.
pub fn apply_dao_fork(state: *evm.State) evm.state.Error!void {
    assert(dao_drain_list.len == 116);
    state.begin_transaction();
    var total: u256 = 0;
    for (dao_drain_list) |addr| {
        const account = try state.load(addr);
        if (account.info.balance > 0) {
            total += account.info.balance;
            try state.set_balance(account, 0);
            try state.touch(account);
        }
    }
    const refund = try state.load(dao_refund_contract);
    try state.set_balance(refund, refund.info.balance + total);
    try state.touch(refund);
    state.finalize_transaction(.homestead);
    assert(refund.info.balance >= total);
}

test "executor_l1: EIP-779 DAO fork drain and header extra_data rule" {
    var mem = evm.MemoryDatabase.init(testing.allocator);
    defer mem.deinit();
    try mem.put_account(dao_drain_list[0], 100, 0, &.{});
    try mem.put_account(dao_drain_list[115], 250, 0, &.{});
    var state = try evm.State.init(testing.allocator, mem.interface(), .{});
    defer state.deinit(testing.allocator);
    try apply_dao_fork(&state);
    try testing.expectEqual(@as(u256, 0), (try state.load(dao_drain_list[0])).info.balance);
    try testing.expectEqual(@as(u256, 0), (try state.load(dao_drain_list[115])).info.balance);
    try testing.expectEqual(@as(u256, 350), (try state.load(dao_refund_contract)).info.balance);

    const l1 = ChainSpec.presets.ethereum_mainnet;
    const dao_block = l1.dao_fork_block.?;
    const parent: Header = .{
        .parent_hash = B256.zero,
        .ommers_hash = primitives.empty_ommers_hash,
        .beneficiary = primitives.Address.zero,
        .state_root = B256.zero,
        .transactions_root = B256.zero,
        .receipts_root = B256.zero,
        .logs_bloom = primitives.Bloom.zero,
        .difficulty = 1,
        .number = dao_block - 1,
        .gas_limit = 4_712_388,
        .gas_used = 0,
        .timestamp = 1_469_020_840,
        .extra_data = &.{},
        .mix_hash = B256.zero,
        .nonce = primitives.B64.zero,
    };
    const parent_hash = parent.hash();
    var child = parent;
    child.parent_hash = parent_hash;
    child.number = dao_block;
    child.timestamp = parent.timestamp + 12;
    try testing.expectError(
        error.InvalidDaoExtraData,
        validate_header(&l1, &parent, parent_hash, &child, null),
    );
    child.extra_data = dao_fork_extra_data;
    try validate_header(&l1, &parent, parent_hash, &child, null);
}
