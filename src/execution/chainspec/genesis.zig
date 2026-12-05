//! ChainSpec from a geth-style genesis `config` object (the `--chain` file). OP chains
//! (Bedrock/Regolith keys present) run in L2 mode with their upgrade schedule; others
//! run in Ethereum L1 mode (Frontier through Osaka/BPO, including `blobSchedule`).

const std = @import("std");
const assert = std.debug.assert;
const genesis = @import("../../common/genesis/root.zig");
const root = @import("root.zig");

const ChainSpec = root.ChainSpec;
const BaseFeeParams = root.BaseFeeParams;

pub const Error = error{
    PreMergeGenesis,
    InvalidForkOrder,
    InvalidBaseFeeParams,
    InvalidBlockTime,
    InvalidBlobSchedule,
    /// Beryl is scheduled without a non-zero `activationAdminAddress` (base/base
    /// `validate_beryl_activation_admin`).
    MissingActivationAdmin,
};

pub fn from_genesis(parsed: *const genesis.Genesis) Error!ChainSpec {
    const config = parsed.config;
    const is_l2 = config.is_optimism();
    if (is_l2 and config.london_block != 0) return error.PreMergeGenesis;
    var spec: ChainSpec = .{
        .chain_id = config.chain_id,
        .mode = if (is_l2) .l2 else .l1,
        .base_fee_params = BaseFeeParams.ethereum,
        .base_fee_params_canyon = BaseFeeParams.ethereum,
        .gas_limit = if (parsed.gas_limit > 0) parsed.gas_limit else 30_000_000,
        .genesis_base_fee = parsed.base_fee_per_gas orelse genesis.initial_base_fee,
    };
    switch (spec.mode) {
        .l1 => try set_l1_forks(&spec, config),
        .l2 => try set_upgrades(&spec, config),
    }
    try spec.validate();
    assert(spec.chain_id == config.chain_id);
    assert(spec.gas_limit > 0);
    return spec;
}

fn has_explicit_pre_merge(config: genesis.Config) bool {
    return config.homestead_block != null or
        config.eip150_block != null or
        config.eip155_block != null or
        config.eip158_block != null or
        config.byzantium_block != null or
        config.constantinople_block != null or
        config.petersburg_block != null or
        config.istanbul_block != null or
        config.muir_glacier_block != null or
        config.berlin_block != null or
        config.arrow_glacier_block != null or
        config.gray_glacier_block != null or
        config.merge_netsplit_block != null;
}

fn set_l1_forks(spec: *ChainSpec, config: genesis.Config) Error!void {
    assert(spec.mode == .l1);
    const use_explicit_pre_merge = has_explicit_pre_merge(config) or config.london_block != 0;
    if (use_explicit_pre_merge) {
        var pre: root.PreMergeSchedule = @splat(null);
        pre[@backingInt(root.PreMergeFork.homestead)] = config.homestead_block;
        pre[@backingInt(root.PreMergeFork.tangerine)] = config.eip150_block;
        pre[@backingInt(root.PreMergeFork.spurious_dragon)] =
            config.eip155_block orelse config.eip158_block;
        pre[@backingInt(root.PreMergeFork.byzantium)] = config.byzantium_block;
        pre[@backingInt(root.PreMergeFork.constantinople)] = config.constantinople_block;
        pre[@backingInt(root.PreMergeFork.petersburg)] = config.petersburg_block;
        pre[@backingInt(root.PreMergeFork.istanbul)] = config.istanbul_block;
        pre[@backingInt(root.PreMergeFork.muir_glacier)] = config.muir_glacier_block;
        pre[@backingInt(root.PreMergeFork.berlin)] = config.berlin_block;
        pre[@backingInt(root.PreMergeFork.london)] = config.london_block;
        pre[@backingInt(root.PreMergeFork.arrow_glacier)] = config.arrow_glacier_block;
        pre[@backingInt(root.PreMergeFork.gray_glacier)] = config.gray_glacier_block;
        pre[@backingInt(root.PreMergeFork.paris)] = config.merge_netsplit_block;
        spec.pre_merge_forks = pre;
    }
    if (config.dao_fork_support) spec.dao_fork_block = config.dao_fork_block;
    const forks = &spec.ethereum_forks;
    const pairs = .{
        .{ root.EthereumFork.shanghai, config.shanghai_time },
        .{ root.EthereumFork.cancun, config.cancun_time },
        .{ root.EthereumFork.prague, config.prague_time },
        .{ root.EthereumFork.osaka, config.osaka_time },
        .{ root.EthereumFork.bpo1, config.bpo1_time },
        .{ root.EthereumFork.bpo2, config.bpo2_time },
        .{ root.EthereumFork.bpo3, config.bpo3_time },
        .{ root.EthereumFork.bpo4, config.bpo4_time },
        .{ root.EthereumFork.bpo5, config.bpo5_time },
    };
    inline for (pairs) |pair| forks[@backingInt(pair[0])] = pair[1];
    if (config.deposit_contract_address) |addr| spec.deposit_contract_address = addr.bytes;
    try set_blob_schedule(spec, config);
    assert(spec.mode == .l1);
}

fn set_blob_schedule(spec: *ChainSpec, config: genesis.Config) Error!void {
    assert(spec.blob_schedule.len == config.blob_schedule.len);
    for (config.blob_schedule, 0..) |maybe_entry, index| {
        const entry = maybe_entry orelse continue;
        if (entry.target == 0 or entry.max < entry.target or entry.base_fee_update_fraction == 0) {
            return error.InvalidBlobSchedule;
        }
        const fork: root.BlobFork = @fromBackingInt(@intCast(index));
        spec.blob_schedule[index] = .{
            .target_blob_count = entry.target,
            .max_blob_count = entry.max,
            .update_fraction = entry.base_fee_update_fraction,
            .reserve_price = @backingInt(fork) >= @backingInt(root.BlobFork.osaka),
        };
    }
    assert(spec.mode == .l1);
}

fn set_upgrades(spec: *ChainSpec, config: genesis.Config) Error!void {
    const upgrades = &spec.upgrades;
    const pairs = .{
        .{ root.Upgrade.regolith, config.regolith_time },
        .{ root.Upgrade.canyon, config.canyon_time },
        .{ root.Upgrade.delta, config.delta_time },
        .{ root.Upgrade.ecotone, config.ecotone_time },
        .{ root.Upgrade.fjord, config.fjord_time },
        .{ root.Upgrade.granite, config.granite_time },
        .{ root.Upgrade.holocene, config.holocene_time },
        .{ root.Upgrade.isthmus, config.isthmus_time },
        .{ root.Upgrade.jovian, config.jovian_time },
    };
    inline for (pairs) |pair| upgrades[@backingInt(pair[0])] = pair[1];
    // Base upgrades from `config.base`; Zenith (`future`) has no execution rules here.
    const base_pairs = .{
        .{ root.Upgrade.azul, genesis.BaseUpgrade.azul },
        .{ root.Upgrade.beryl, genesis.BaseUpgrade.beryl },
        .{ root.Upgrade.cobalt, genesis.BaseUpgrade.cobalt },
        .{ root.Upgrade.denim, genesis.BaseUpgrade.denim },
        .{ root.Upgrade.everest, genesis.BaseUpgrade.everest },
    };
    inline for (base_pairs) |pair| {
        upgrades[@backingInt(pair[0])] = config.base_upgrade_time(pair[1]);
    }
    if (config.activation_admin_address) |address| spec.activation_admin = address.bytes;
    if (upgrades[@backingInt(root.Upgrade.beryl)] != null) {
        const address = spec.activation_admin orelse return error.MissingActivationAdmin;
        if (std.mem.allEqual(u8, &address, 0)) return error.MissingActivationAdmin;
    }
    if (config.block_time) |seconds| {
        if (seconds == 0) return error.InvalidBlockTime;
        spec.block_time_seconds = seconds;
    } else if (upgrades[@backingInt(root.Upgrade.denim)] != null) {
        // base/base anchors the Denim schedule on `blockTime` and rejects blocks without it.
        return error.InvalidBlockTime;
    }
    const elasticity = config.eip1559_elasticity orelse 6;
    const denominator = config.eip1559_denominator orelse 50;
    const denominator_canyon = config.eip1559_denominator_canyon orelse denominator;
    if (elasticity == 0 or denominator == 0 or denominator_canyon == 0) {
        return error.InvalidBaseFeeParams;
    }
    spec.base_fee_params = BaseFeeParams.init(denominator, elasticity);
    spec.base_fee_params_canyon = BaseFeeParams.init(denominator_canyon, elasticity);
}

const testing = std.testing;

test "chainspec: from L1 and L2 genesis configs" {
    var l1: genesis.Genesis = .{
        .config = .{
            .chain_id = 900,
            .london_block = 0,
            .shanghai_time = 0,
            .cancun_time = 0,
            .prague_time = 0,
        },
        .gas_limit = 60_000_000,
    };
    const l1_spec = try from_genesis(&l1);
    try testing.expectEqual(root.Mode.l1, l1_spec.mode);
    try testing.expectEqual(root.Spec.prague, l1_spec.spec_at(0));
    try testing.expect(l1_spec.blob_params_at(0) != null);
    try testing.expectEqual(@as(u64, 60_000_000), l1_spec.gas_limit);
    const l2: genesis.Genesis = .{ .config = .{
        .chain_id = 901,
        .london_block = 0,
        .bedrock_block = 0,
        .regolith_time = 0,
        .canyon_time = 0,
        .delta_time = 0,
        .ecotone_time = 0,
        .fjord_time = 0,
        .granite_time = 0,
        .holocene_time = 0,
        .isthmus_time = 0,
        .eip1559_elasticity = 6,
        .eip1559_denominator = 50,
        .eip1559_denominator_canyon = 250,
    } };
    const l2_spec = try from_genesis(&l2);
    try testing.expectEqual(root.Mode.l2, l2_spec.mode);
    try testing.expectEqual(root.Spec.prague, l2_spec.spec_at(0));
    try testing.expect(l2_spec.blob_params_at(0) == null);
    try testing.expectEqual(@as(u64, 250), l2_spec.base_fee_params_at(0).max_change_denominator);
    var l2_pre = l2;
    l2_pre.config.london_block = null;
    try testing.expectError(error.PreMergeGenesis, from_genesis(&l2_pre));
}

test "chainspec: pre-merge Ethereum L1 genesis with BPO and blobSchedule" {
    const raw =
        \\{
        \\  "config": {
        \\    "chainId": 1,
        \\    "homesteadBlock": 1150000,
        \\    "daoForkBlock": 1920000,
        \\    "daoForkSupport": true,
        \\    "eip150Block": 2463000,
        \\    "eip155Block": 2675000,
        \\    "eip158Block": 2675000,
        \\    "byzantiumBlock": 4370000,
        \\    "constantinopleBlock": 7280000,
        \\    "petersburgBlock": 7280000,
        \\    "istanbulBlock": 9069000,
        \\    "berlinBlock": 12244000,
        \\    "londonBlock": 12965000,
        \\    "mergeNetsplitBlock": 15537394,
        \\    "shanghaiTime": 1681338455,
        \\    "cancunTime": 1710338135,
        \\    "pragueTime": 1746612311,
        \\    "osakaTime": 1764798551,
        \\    "bpo1Time": 1765290071,
        \\    "bpo2Time": 1767747671,
        \\    "depositContractAddress": "0x00000000219ab540356cbb839cbe05303d7705fa",
        \\    "blobSchedule": {
        \\      "cancun": { "target": 3, "max": 6, "baseFeeUpdateFraction": 3338477 },
        \\      "bpo2": { "target": 14, "max": 21, "baseFeeUpdateFraction": 11684671 }
        \\    }
        \\  },
        \\  "gasLimit": "0x1c9c380"
        \\}
    ;
    const parsed = try genesis.parse(testing.allocator, raw);
    defer parsed.deinit();
    const spec = try from_genesis(&parsed.value);
    try testing.expectEqual(root.Mode.l1, spec.mode);
    try testing.expectEqual(root.Spec.frontier, spec.spec_at_block(0, 0));
    try testing.expectEqual(root.Spec.homestead, spec.spec_at_block(1_150_000, 0));
    try testing.expect(spec.is_dao_fork_block(1_920_000));
    try testing.expectEqual(root.Spec.london, spec.spec_at_block(12_965_000, 0));
    try testing.expectEqual(root.Spec.osaka, spec.spec_at_block(24_000_000, 1_764_798_551));
    const bpo2 = spec.blob_params_at(1_767_747_671).?;
    try testing.expectEqual(@as(u64, 14), bpo2.target_blob_count);
    try testing.expectEqual(@as(u64, 21), bpo2.max_blob_count);
    try testing.expect(bpo2.reserve_price);
}

test "chainspec: Base upgrades and block time from config.base and blockTime" {
    var l2: genesis.Genesis = .{ .config = .{
        .chain_id = 901,
        .london_block = 0,
        .bedrock_block = 0,
        .regolith_time = 0,
        .canyon_time = 0,
        .delta_time = 0,
        .ecotone_time = 0,
        .fjord_time = 0,
        .granite_time = 0,
        .holocene_time = 0,
        .isthmus_time = 0,
        .jovian_time = 0,
        .block_time = 2,
    } };
    l2.config.base_upgrade_times[@backingInt(genesis.BaseUpgrade.azul)] = 0;
    l2.config.base_upgrade_times[@backingInt(genesis.BaseUpgrade.beryl)] = 0;
    l2.config.base_upgrade_times[@backingInt(genesis.BaseUpgrade.cobalt)] = 0;
    l2.config.base_upgrade_times[@backingInt(genesis.BaseUpgrade.denim)] = 10;
    try testing.expectError(error.MissingActivationAdmin, from_genesis(&l2));
    l2.config.activation_admin_address = .{ .bytes = @splat(0) };
    try testing.expectError(error.MissingActivationAdmin, from_genesis(&l2));
    l2.config.activation_admin_address = .{ .bytes = @splat(0x18) };
    const spec = try from_genesis(&l2);
    try testing.expectEqual(@as(?[20]u8, @splat(0x18)), spec.activation_admin);
    try testing.expect(spec.is_upgrade_active(.azul, 0));
    try testing.expect(spec.is_ethereum_fork_active(.osaka, 0));
    try testing.expect(!spec.is_upgrade_active(.denim, 9));
    try testing.expect(spec.is_upgrade_active(.denim, 10));
    try testing.expect(!spec.is_upgrade_active(.everest, 1 << 40));
    try testing.expectEqual(@as(u64, 2), spec.block_time_seconds);
    try testing.expect(spec.timestamp_follows(10, 10));
    try testing.expect(!spec.timestamp_follows(9, 9));
    l2.config.block_time = 0;
    try testing.expectError(error.InvalidBlockTime, from_genesis(&l2));
    // Denim anchors its schedule on `blockTime`; base/base rejects blocks without it.
    l2.config.block_time = null;
    try testing.expectError(error.InvalidBlockTime, from_genesis(&l2));
}
