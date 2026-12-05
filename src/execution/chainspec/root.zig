//! Chain specification: fork schedule, EIP-1559 parameters, blob parameters and gas
//! limits for both node modes. L1 mode is plain post-merge Ethereum (the `--dev-l1`
//! chain); L2 mode is Base / OP Stack, whose Ethereum forks are implied by Base
//! upgrades (Shanghai=Canyon, Cancun=Ecotone, Prague=Isthmus, Osaka=Azul).
//!
//! Mirrors base/base `crates/execution/chainspec` and `crates/common/chains`.

const std = @import("std");
const assert = std.debug.assert;

pub const basefee = @import("basefee.zig");
pub const blob = @import("blob.zig");
pub const BaseFeeParams = basefee.BaseFeeParams;
pub const BlobParams = blob.BlobParams;
pub const from_genesis_module = @import("genesis.zig");
pub const from_genesis = from_genesis_module.from_genesis;

pub const Mode = enum { l1, l2 };

/// EVM rule set in activation order (Frontier through Osaka).
pub const Spec = enum(u8) {
    frontier,
    homestead,
    tangerine,
    spurious_dragon,
    byzantium,
    constantinople,
    petersburg,
    istanbul,
    berlin,
    london,
    paris,
    shanghai,
    cancun,
    prague,
    osaka,

    pub fn at_least(spec: Spec, other: Spec) bool {
        return @backingInt(spec) >= @backingInt(other);
    }

    pub fn before(spec: Spec, other: Spec) bool {
        return @backingInt(spec) < @backingInt(other);
    }
};

/// Pre-merge Ethereum forks activated by block number, in activation order.
pub const PreMergeFork = enum(u8) {
    homestead,
    tangerine,
    spurious_dragon,
    byzantium,
    constantinople,
    petersburg,
    istanbul,
    muir_glacier,
    berlin,
    london,
    arrow_glacier,
    gray_glacier,
    paris,
};

/// Ethereum forks after the merge, plus the blob-parameter-only forks (timestamps).
pub const EthereumFork = enum(u8) {
    shanghai,
    cancun,
    prague,
    osaka,
    bpo1,
    bpo2,
    bpo3,
    bpo4,
    bpo5,
};

/// Forks that carry EIP-4844+ blob parameters.
pub const BlobFork = enum(u8) {
    cancun,
    prague,
    osaka,
    bpo1,
    bpo2,
    bpo3,
    bpo4,
    bpo5,
};

/// Base upgrades in activation order. Bedrock is genesis for every chain we run.
pub const Upgrade = enum(u8) {
    regolith,
    canyon,
    delta,
    ecotone,
    fjord,
    granite,
    holocene,
    pectra_blob_schedule,
    isthmus,
    jovian,
    azul,
    beryl,
    cobalt,
    denim,
    everest,
};

pub const pre_merge_fork_count = @typeInfo(PreMergeFork).@"enum".field_names.len;
pub const ethereum_fork_count = @typeInfo(EthereumFork).@"enum".field_names.len;
pub const blob_fork_count = @typeInfo(BlobFork).@"enum".field_names.len;
const upgrade_count = @typeInfo(Upgrade).@"enum".field_names.len;

/// Activation block numbers (pre-merge) or timestamps (post-merge); `null` means never.
pub const PreMergeSchedule = [pre_merge_fork_count]?u64;
pub const EthereumSchedule = [ethereum_fork_count]?u64;
pub const BlobSchedule = [blob_fork_count]?BlobParams;
pub const UpgradeSchedule = [upgrade_count]?u64;

pub const ChainSpec = struct {
    chain_id: u64,
    mode: Mode,
    /// L1 mode only.
    ethereum_forks: EthereumSchedule = @splat(null),
    /// Pre-merge block-number forks. Defaults to all active at block 0 (post-merge genesis).
    pre_merge_forks: PreMergeSchedule = @splat(0),
    /// Mainnet DAO irregular state transition block (block 1_920_000); `null` disables it.
    dao_fork_block: ?u64 = null,
    /// Merge terminal total difficulty (informational / PoW transition); `null` if post-merge.
    terminal_total_difficulty: ?u128 = null,
    /// Optional per-fork EIP-4844/7691/7918/BPO blob parameter overrides.
    blob_schedule: BlobSchedule = @splat(null),
    /// L2 mode only.
    upgrades: UpgradeSchedule = @splat(null),
    /// L1 params, and L2 params before Canyon.
    base_fee_params: BaseFeeParams,
    /// L2 legacy (pre-Denim) block interval in seconds; anchors the Denim timestamp
    /// schedule (base/base `block_time`).
    block_time_seconds: u64 = 2,
    /// L2 params from Canyon on (ignored in L1 mode).
    base_fee_params_canyon: BaseFeeParams,
    /// Default block gas limit for locally built blocks.
    gas_limit: u64,
    /// Base fee of the genesis block (London active at genesis).
    genesis_base_fee: u64 = 1_000_000_000,
    /// L2: the ActivationRegistry admin the EVM falls back to (Beryl+; base/base
    /// `activation_admin_address`: the built-in chain's Beryl admin, or a genesis file's
    /// `config.activationAdminAddress`).
    activation_admin: ?[20]u8 = null,
    /// Activation timestamp for post-quantum transactions (0x7a) and EIP-8355 precompiles
    /// (0x12..0x14); `null` means disabled.
    post_quantum_time: ?u64 = null,
    /// EIP-6110 deposit contract address (L1 Prague+). Mainnet and Hoodi share the canonical
    /// address; Sepolia overrides it.
    deposit_contract_address: [20]u8 = presets.mainnet_deposit_contract_address,
    /// Require EIP-7002/7251 system contracts to be deployed in Prague+ blocks (real L1 chains).
    require_system_contracts: bool = false,

    pub const presets = @import("presets.zig");

    /// Schedules must activate in order; a later fork never precedes an earlier one.
    pub fn validate(spec: *const ChainSpec) error{InvalidForkOrder}!void {
        assert(spec.gas_limit > 0);
        try check_order(&spec.ethereum_forks);
        try check_order(&spec.pre_merge_forks);
        try check_order(&spec.upgrades);
        if (spec.mode == .l1) assert(std.mem.allEqual(?u64, &spec.upgrades, null));
        if (spec.mode == .l2) assert(std.mem.allEqual(?u64, &spec.ethereum_forks, null));
    }

    pub fn is_upgrade_active(spec: *const ChainSpec, upgrade: Upgrade, timestamp: u64) bool {
        if (spec.mode != .l2) return false;
        const at = spec.upgrades[@backingInt(upgrade)] orelse return false;
        return timestamp >= at;
    }

    pub fn is_post_quantum_active(spec: *const ChainSpec, timestamp: u64) bool {
        const at = spec.post_quantum_time orelse return false;
        return timestamp >= at;
    }

    /// Subsecond blocks (Denim) let a child share its parent's timestamp in seconds when
    /// both are subsecond blocks; otherwise timestamps strictly increase.
    pub fn timestamp_follows(spec: *const ChainSpec, parent: u64, child: u64) bool {
        if (child > parent) return true;
        if (child < parent or spec.mode != .l2) return false;
        return spec.is_upgrade_active(.denim, parent) and spec.is_upgrade_active(.denim, child);
    }

    pub fn is_ethereum_fork_active(
        spec: *const ChainSpec,
        fork: EthereumFork,
        timestamp: u64,
    ) bool {
        return switch (spec.mode) {
            .l1 => if (spec.ethereum_forks[@backingInt(fork)]) |at| timestamp >= at else false,
            .l2 => switch (fork) {
                .shanghai => spec.is_upgrade_active(.canyon, timestamp),
                .cancun => spec.is_upgrade_active(.ecotone, timestamp),
                .prague => spec.is_upgrade_active(.isthmus, timestamp),
                .osaka => spec.is_upgrade_active(.azul, timestamp),
                // BPO forks only change blob params; L2 has no blob transactions.
                .bpo1, .bpo2, .bpo3, .bpo4, .bpo5 => false,
            },
        };
    }

    pub fn is_pre_merge_fork_active(
        spec: *const ChainSpec,
        fork: PreMergeFork,
        block_number: u64,
    ) bool {
        const at = spec.pre_merge_forks[@backingInt(fork)] orelse return false;
        return block_number >= at;
    }

    pub fn is_dao_fork_block(spec: *const ChainSpec, block_number: u64) bool {
        const at = spec.dao_fork_block orelse return false;
        return block_number == at;
    }

    pub fn spec_at_block(spec: *const ChainSpec, block_number: u64, timestamp: u64) Spec {
        if (spec.is_ethereum_fork_active(.osaka, timestamp)) return .osaka;
        if (spec.is_ethereum_fork_active(.prague, timestamp)) return .prague;
        if (spec.is_ethereum_fork_active(.cancun, timestamp)) return .cancun;
        if (spec.is_ethereum_fork_active(.shanghai, timestamp)) return .shanghai;
        if (spec.is_pre_merge_fork_active(.paris, block_number)) return .paris;
        if (spec.is_pre_merge_fork_active(.london, block_number)) return .london;
        if (spec.is_pre_merge_fork_active(.berlin, block_number)) return .berlin;
        if (spec.is_pre_merge_fork_active(.istanbul, block_number)) return .istanbul;
        if (spec.is_pre_merge_fork_active(.petersburg, block_number)) return .petersburg;
        if (spec.is_pre_merge_fork_active(.constantinople, block_number)) return .constantinople;
        if (spec.is_pre_merge_fork_active(.byzantium, block_number)) return .byzantium;
        if (spec.is_pre_merge_fork_active(.spurious_dragon, block_number)) return .spurious_dragon;
        if (spec.is_pre_merge_fork_active(.tangerine, block_number)) return .tangerine;
        if (spec.is_pre_merge_fork_active(.homestead, block_number)) return .homestead;
        return .frontier;
    }

    pub fn spec_at(spec: *const ChainSpec, timestamp: u64) Spec {
        return spec.spec_at_block(std.math.maxInt(u64), timestamp);
    }

    pub fn base_fee_params_at(spec: *const ChainSpec, timestamp: u64) BaseFeeParams {
        if (spec.is_upgrade_active(.canyon, timestamp)) return spec.base_fee_params_canyon;
        return spec.base_fee_params;
    }

    /// Blob parameters at `timestamp`; null before Cancun and always null on L2 (OP
    /// chains reject blob transactions and keep the blob header fields at zero).
    pub fn blob_params_at(spec: *const ChainSpec, timestamp: u64) ?BlobParams {
        if (spec.mode == .l2) return null;
        return spec.blob_schedule_at(timestamp);
    }

    /// The Ethereum blob schedule at `timestamp`, on L2 too: base/base's RPC prices blob
    /// gas from it (eth_blobBaseFee, eth_feeHistory) although OP blocks carry no blobs.
    pub fn blob_schedule_at(spec: *const ChainSpec, timestamp: u64) ?BlobParams {
        const entries = [_]struct { EthereumFork, BlobFork, ?BlobParams }{
            .{ .bpo5, .bpo5, null },
            .{ .bpo4, .bpo4, null },
            .{ .bpo3, .bpo3, null },
            .{ .bpo2, .bpo2, BlobParams.bpo2 },
            .{ .bpo1, .bpo1, BlobParams.bpo1 },
            .{ .osaka, .osaka, BlobParams.osaka },
            .{ .prague, .prague, BlobParams.prague },
            .{ .cancun, .cancun, BlobParams.cancun },
        };
        inline for (entries) |entry| {
            if (spec.is_ethereum_fork_active(entry[0], timestamp)) {
                if (spec.blob_schedule[@backingInt(entry[1])]) |custom| return custom;
                if (entry[2]) |default_params| return default_params;
            }
        }
        return null;
    }

    /// Base fee of a block at `timestamp` built on `parent`. On L2 the parent's
    /// extra data carries Holocene/Jovian EIP-1559 overrides once active at the parent.
    pub fn next_base_fee(
        spec: *const ChainSpec,
        parent: ParentFees,
        timestamp: u64,
    ) basefee.ExtraDataError!u64 {
        assert(timestamp >= parent.timestamp);
        const defaults = spec.base_fee_params_at(timestamp);
        if (spec.is_upgrade_active(.jovian, parent.timestamp)) {
            const extra = try basefee.decode_jovian(parent.extra_data);
            const params = try extra.resolve(defaults);
            // Jovian prices the DA footprint stored in blob_gas_used as block gas.
            const used = @max(parent.gas_used, parent.blob_gas_used);
            const next = basefee.next_base_fee(used, parent.gas_limit, parent.base_fee, params);
            return @max(next, extra.min_base_fee);
        }
        if (spec.is_upgrade_active(.holocene, parent.timestamp)) {
            const extra = try basefee.decode_holocene(parent.extra_data);
            const params = try extra.resolve(defaults);
            const fee = parent.base_fee;
            return basefee.next_base_fee(parent.gas_used, parent.gas_limit, fee, params);
        }
        return basefee.next_base_fee(parent.gas_used, parent.gas_limit, parent.base_fee, defaults);
    }
};

/// The parent header fields that determine the next block's fees.
pub const ParentFees = struct {
    timestamp: u64,
    gas_used: u64,
    gas_limit: u64,
    base_fee: u64,
    blob_gas_used: u64 = 0,
    excess_blob_gas: u64 = 0,
    extra_data: []const u8 = &.{},
};

fn check_order(schedule: []const ?u64) error{InvalidForkOrder}!void {
    // Unscheduled forks are skipped: base/base leaves contract-only upgrades such as
    // the Pectra blob schedule unset on some chains while later forks are scheduled.
    var previous: u64 = 0;
    for (schedule) |entry| {
        const at = entry orelse continue;
        if (at < previous) return error.InvalidForkOrder;
        previous = at;
    }
}

test {
    std.testing.refAllDecls(@This());
}

const testing = std.testing;

test "chainspec: base mainnet fork schedule" {
    const spec = ChainSpec.presets.base_mainnet;
    try spec.validate();
    try testing.expectEqual(Spec.paris, spec.spec_at(1_686_789_347));
    try testing.expectEqual(Spec.shanghai, spec.spec_at(1_704_992_401));
    try testing.expectEqual(Spec.cancun, spec.spec_at(1_710_374_401));
    try testing.expectEqual(Spec.prague, spec.spec_at(1_746_806_401));
    try testing.expect(!spec.is_upgrade_active(.azul, 1_779_991_199));
    try testing.expectEqual(Spec.osaka, spec.spec_at(1_779_991_200));
    try testing.expect(spec.is_upgrade_active(.jovian, 1_764_691_201));
    try testing.expect(!spec.is_upgrade_active(.jovian, 1_764_691_200));
    try testing.expect(!spec.is_upgrade_active(.everest, std.math.maxInt(u64)));
    try testing.expectEqual(@as(?BlobParams, null), spec.blob_params_at(std.math.maxInt(u64)));
}

test "chainspec: ethereum mainnet, sepolia and hoodi schedules" {
    const mainnet = ChainSpec.presets.ethereum_mainnet;
    try mainnet.validate();
    try testing.expectEqual(Spec.frontier, mainnet.spec_at_block(0, 0));
    try testing.expectEqual(Spec.frontier, mainnet.spec_at_block(1_149_999, 0));
    try testing.expectEqual(Spec.homestead, mainnet.spec_at_block(1_150_000, 0));
    try testing.expect(mainnet.is_dao_fork_block(1_920_000));
    try testing.expect(!mainnet.is_dao_fork_block(1_920_001));
    try testing.expectEqual(Spec.tangerine, mainnet.spec_at_block(2_463_000, 0));
    try testing.expectEqual(Spec.spurious_dragon, mainnet.spec_at_block(2_675_000, 0));
    try testing.expectEqual(Spec.byzantium, mainnet.spec_at_block(4_370_000, 0));
    try testing.expectEqual(Spec.petersburg, mainnet.spec_at_block(7_280_000, 0));
    try testing.expectEqual(Spec.istanbul, mainnet.spec_at_block(9_069_000, 0));
    try testing.expectEqual(Spec.berlin, mainnet.spec_at_block(12_244_000, 0));
    try testing.expectEqual(Spec.london, mainnet.spec_at_block(12_965_000, 0));
    try testing.expectEqual(Spec.paris, mainnet.spec_at_block(15_537_394, 1_663_224_162));
    try testing.expectEqual(Spec.shanghai, mainnet.spec_at_block(17_034_870, 1_681_338_455));
    try testing.expectEqual(Spec.cancun, mainnet.spec_at_block(19_426_587, 1_710_338_135));
    try testing.expectEqual(Spec.prague, mainnet.spec_at_block(22_431_084, 1_746_612_311));
    try testing.expectEqual(Spec.osaka, mainnet.spec_at_block(24_000_000, 1_764_798_551));
    try testing.expectEqual(@as(?BlobParams, null), mainnet.blob_params_at(1_710_338_134));
    try testing.expectEqual(BlobParams.cancun, mainnet.blob_params_at(1_710_338_135).?);
    try testing.expectEqual(BlobParams.prague, mainnet.blob_params_at(1_746_612_311).?);
    try testing.expectEqual(BlobParams.osaka, mainnet.blob_params_at(1_764_798_551).?);
    try testing.expectEqual(BlobParams.bpo1, mainnet.blob_params_at(1_765_290_071).?);
    try testing.expectEqual(BlobParams.bpo2, mainnet.blob_params_at(1_767_747_671).?);

    const sepolia = ChainSpec.presets.ethereum_sepolia;
    try sepolia.validate();
    try testing.expectEqual(Spec.london, sepolia.spec_at_block(0, 0));
    try testing.expectEqual(Spec.paris, sepolia.spec_at_block(1_450_409, 1_660_000_000));
    try testing.expectEqual(Spec.osaka, sepolia.spec_at_block(10_000_000, 1_760_427_360));
    try testing.expectEqual(BlobParams.bpo2, sepolia.blob_params_at(1_761_607_008).?);

    const hoodi = ChainSpec.presets.ethereum_hoodi;
    try hoodi.validate();
    try testing.expectEqual(Spec.cancun, hoodi.spec_at_block(0, 0));
    try testing.expectEqual(Spec.prague, hoodi.spec_at_block(60_412, 1_742_999_832));
    try testing.expectEqual(BlobParams.bpo1, hoodi.blob_params_at(1_762_365_720).?);
}

test "chainspec: custom blob schedule overrides bpo forks" {
    var spec = ChainSpec.presets.ethereum_mainnet;
    spec.ethereum_forks[@backingInt(EthereumFork.bpo3)] = 1_800_000_000;
    const custom: BlobParams = .{
        .target_blob_count = 21,
        .max_blob_count = 32,
        .update_fraction = 17_527_006,
        .reserve_price = true,
    };
    spec.blob_schedule[@backingInt(BlobFork.bpo3)] = custom;
    try spec.validate();
    try testing.expectEqual(BlobParams.bpo2, spec.blob_params_at(1_799_999_999).?);
    try testing.expectEqual(custom, spec.blob_params_at(1_800_000_000).?);
}

test "chainspec: canyon switches base fee denominator" {
    const spec = ChainSpec.presets.base_sepolia;
    try spec.validate();
    try testing.expectEqual(@as(u64, 50), spec.base_fee_params_at(0).max_change_denominator);
    const canyon = spec.upgrades[@backingInt(Upgrade.canyon)].?;
    try testing.expectEqual(@as(u64, 250), spec.base_fee_params_at(canyon).max_change_denominator);
    try testing.expectEqual(@as(u64, 10), spec.base_fee_params_at(canyon).elasticity_multiplier);
}

test "chainspec: jovian base fee uses blob gas and min base fee" {
    const spec = ChainSpec.presets.base_devnet;
    try spec.validate();
    const defaults = spec.base_fee_params_at(1);
    const zero = @as([8]u8, @splat(0));
    var extra = basefee.encode_jovian(zero, defaults, 100_000_000);
    var parent: ParentFees = .{
        .timestamp = 0,
        .gas_used = 1_000_000_000,
        .gas_limit = 10_000_000_000,
        .base_fee = 1_000_000_000,
        .blob_gas_used = 5_000_000_000,
        .extra_data = &extra,
    };
    const expected = basefee.next_base_fee(5_000_000_000, 10_000_000_000, 1e9, defaults);
    try testing.expectEqual(expected, try spec.next_base_fee(parent, 2));
    extra = basefee.encode_jovian(zero, defaults, 5_000_000_000);
    parent.blob_gas_used = 100_000_000;
    try testing.expectEqual(@as(u64, 5_000_000_000), try spec.next_base_fee(parent, 2));
    parent.extra_data = &.{};
    try testing.expectError(error.InvalidExtraDataLength, spec.next_base_fee(parent, 2));
}

test "chainspec: post_quantum_time defaults off and activates at timestamp" {
    const max_ts = std.math.maxInt(u64);
    try testing.expect(!ChainSpec.presets.base_mainnet.is_post_quantum_active(max_ts));
    try testing.expect(!ChainSpec.presets.base_sepolia.is_post_quantum_active(max_ts));
    try testing.expect(!ChainSpec.presets.base_devnet.is_post_quantum_active(max_ts));
    try testing.expect(!ChainSpec.presets.l1_dev.is_post_quantum_active(max_ts));
    var spec = ChainSpec.presets.l1_dev;
    spec.post_quantum_time = 100;
    try testing.expect(!spec.is_post_quantum_active(0));
    try testing.expect(!spec.is_post_quantum_active(99));
    try testing.expect(spec.is_post_quantum_active(100));
    try testing.expect(spec.is_post_quantum_active(1_000));
}

test "chainspec: l1 dev schedule" {
    const spec = ChainSpec.presets.l1_dev;
    try spec.validate();
    try testing.expectEqual(Spec.prague, spec.spec_at(0));
    try testing.expectEqual(BlobParams.prague, spec.blob_params_at(0).?);
    try testing.expect(!spec.is_upgrade_active(.canyon, 0));
    const parent: ParentFees = .{ .timestamp = 0, .gas_used = 0, .gas_limit = 30e6, .base_fee = 8 };
    try testing.expectEqual(@as(u64, 7), try spec.next_base_fee(parent, 12));
}

test "chainspec: fork order validation" {
    var spec = ChainSpec.presets.base_devnet;
    spec.upgrades[@backingInt(Upgrade.canyon)] = 10;
    try testing.expectError(error.InvalidForkOrder, spec.validate());
    spec = ChainSpec.presets.base_devnet;
    spec.upgrades[@backingInt(Upgrade.delta)] = null;
    try spec.validate();
}

test "chainspec: seeded fuzz spec_at is monotone" {
    var prng = @import("../../testing/prng.zig").Prng.init(0xc4a1);
    const specs = [_]ChainSpec{
        ChainSpec.presets.base_mainnet,
        ChainSpec.presets.base_sepolia,
        ChainSpec.presets.l1_dev,
    };
    for (0..10_000) |_| {
        const spec = specs[prng.below(specs.len)];
        const a = prng.below(2_000_000_000);
        const b = a + prng.below(100_000_000);
        try testing.expect(@backingInt(spec.spec_at(a)) <= @backingInt(spec.spec_at(b)));
    }
}
