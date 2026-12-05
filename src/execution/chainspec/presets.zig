//! Built-in chain specs. Timestamps and parameters come from the public base/base
//! `crates/common/chains/src/config.rs`.

const std = @import("std");
const root = @import("root.zig");
const ChainSpec = root.ChainSpec;
const BaseFeeParams = root.BaseFeeParams;

/// A Beryl activation admin from base/base `crates/common/chains/src/config.rs`.
fn admin(comptime text: *const [40]u8) [20]u8 {
    var out: [20]u8 = undefined;
    // Proof: comptime literal of valid hex digits.
    _ = std.fmt.hexToBytes(&out, text) catch unreachable;
    return out;
}

/// Base upgrades in `root.Upgrade` order.
fn upgrades(values: [15]?u64) root.UpgradeSchedule {
    return values;
}

/// Pre-merge Ethereum block-number forks in `root.PreMergeFork` order.
fn pre_merge_forks(values: [13]?u64) root.PreMergeSchedule {
    return values;
}

/// Post-merge Ethereum timestamp forks in `root.EthereumFork` order.
fn ethereum_forks(values: [9]?u64) root.EthereumSchedule {
    return values;
}

pub const base_mainnet: ChainSpec = .{
    .chain_id = 8453,
    .mode = .l2,
    .upgrades = upgrades(.{
        1_686_789_347, // regolith
        1_704_992_401, // canyon
        1_708_560_000, // delta
        1_710_374_401, // ecotone
        1_720_627_201, // fjord
        1_726_070_401, // granite
        1_736_445_601, // holocene
        null, // pectra blob schedule (not scheduled on mainnet)
        1_746_806_401, // isthmus
        1_764_691_201, // jovian
        1_779_991_200, // azul
        1_782_410_400, // beryl
        1_790_791_200, // cobalt
        1_793_901_600, // denim
        null, // everest
    }),
    .base_fee_params = .{ .max_change_denominator = 50, .elasticity_multiplier = 6 },
    .base_fee_params_canyon = .{ .max_change_denominator = 250, .elasticity_multiplier = 6 },
    .gas_limit = 30_000_000,
    .activation_admin = admin("cE3a3bEE7E72E2A24079f3c0Cb3b97740ED425A9"),
};

pub const base_sepolia: ChainSpec = .{
    .chain_id = 84532,
    .mode = .l2,
    .upgrades = upgrades(.{
        1_695_768_288, // regolith
        1_699_981_200, // canyon
        1_703_203_200, // delta
        1_708_534_800, // ecotone
        1_716_998_400, // fjord
        1_723_478_400, // granite
        1_732_633_200, // holocene
        1_742_486_400, // pectra blob schedule
        1_744_905_600, // isthmus
        1_763_568_001, // jovian
        1_776_708_000, // azul
        1_781_805_600, // beryl
        1_790_186_400, // cobalt
        1_792_605_600, // denim
        null, // everest
    }),
    .base_fee_params = .{ .max_change_denominator = 50, .elasticity_multiplier = 10 },
    .base_fee_params_canyon = .{ .max_change_denominator = 250, .elasticity_multiplier = 10 },
    .gas_limit = 25_000_000,
    .activation_admin = admin("5F43072722f59964d886CBb507F6a85ca0759D42"),
};

/// Local devnet L2: every upgrade through Azul active at genesis.
pub const base_devnet: ChainSpec = .{
    .chain_id = 84538453,
    .mode = .l2,
    .upgrades = upgrades(.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, null, null, null, null }),
    .base_fee_params = .{ .max_change_denominator = 50, .elasticity_multiplier = 6 },
    .base_fee_params_canyon = .{ .max_change_denominator = 250, .elasticity_multiplier = 6 },
    .gas_limit = 30_000_000,
    .activation_admin = admin("9965507D1a55bcC2695C58ba16FB37d819B0A4dc"),
};

/// `--dev-l1` chain: Shanghai, Cancun and Prague at genesis. Osaka stays off by default
/// because it requires EIP-7594 cell-proof blob sidecars from the batcher.
pub const l1_dev: ChainSpec = .{
    .chain_id = 1337,
    .mode = .l1,
    .ethereum_forks = ethereum_forks(.{ 0, 0, 0, null, null, null, null, null, null }),
    .base_fee_params = BaseFeeParams.ethereum,
    .base_fee_params_canyon = BaseFeeParams.ethereum,
    .gas_limit = 30_000_000,
};

/// Ethereum Mainnet (chain id 1): full Frontier-through-Osaka + BPO1/BPO2 schedule.
pub const ethereum_mainnet: ChainSpec = .{
    .chain_id = 1,
    .mode = .l1,
    .pre_merge_forks = pre_merge_forks(.{
        1_150_000, // homestead
        2_463_000, // tangerine (EIP-150)
        2_675_000, // spurious_dragon (EIP-158)
        4_370_000, // byzantium
        7_280_000, // constantinople
        7_280_000, // petersburg
        9_069_000, // istanbul
        9_200_000, // muir_glacier
        12_244_000, // berlin
        12_965_000, // london
        13_773_000, // arrow_glacier
        15_050_000, // gray_glacier
        15_537_394, // paris
    }),
    .dao_fork_block = 1_920_000,
    .terminal_total_difficulty = 58_750_000_000_000_000_000_000,
    .ethereum_forks = ethereum_forks(.{
        1_681_338_455, // shanghai
        1_710_338_135, // cancun
        1_746_612_311, // prague
        1_764_798_551, // osaka
        1_765_290_071, // bpo1
        1_767_747_671, // bpo2
        null, // bpo3
        null, // bpo4
        null, // bpo5
    }),
    .base_fee_params = BaseFeeParams.ethereum,
    .base_fee_params_canyon = BaseFeeParams.ethereum,
    .gas_limit = 36_000_000,
    .require_system_contracts = true,
};

/// Ethereum Sepolia testnet (chain id 11155111).
pub const ethereum_sepolia: ChainSpec = .{
    .chain_id = 11_155_111,
    .mode = .l1,
    .pre_merge_forks = pre_merge_forks(.{
        0, // homestead
        0, // tangerine
        0, // spurious_dragon
        0, // byzantium
        0, // constantinople
        0, // petersburg
        0, // istanbul
        0, // muir_glacier
        0, // berlin
        0, // london
        null, // arrow_glacier
        null, // gray_glacier
        1_450_409, // paris
    }),
    .terminal_total_difficulty = 17_000_000_000_000_000,
    .ethereum_forks = ethereum_forks(.{
        1_677_557_088, // shanghai
        1_706_655_072, // cancun
        1_741_159_776, // prague
        1_760_427_360, // osaka
        1_761_017_184, // bpo1
        1_761_607_008, // bpo2
        null, // bpo3
        null, // bpo4
        null, // bpo5
    }),
    .base_fee_params = BaseFeeParams.ethereum,
    .base_fee_params_canyon = BaseFeeParams.ethereum,
    .gas_limit = 36_000_000,
    .deposit_contract_address = sepolia_deposit_contract_address,
    .require_system_contracts = true,
};

/// Ethereum Hoodi testnet (chain id 560048): Cancun active at genesis.
pub const ethereum_hoodi: ChainSpec = .{
    .chain_id = 560_048,
    .mode = .l1,
    .ethereum_forks = ethereum_forks(.{
        0, // shanghai
        0, // cancun
        1_742_999_832, // prague
        1_761_677_592, // osaka
        1_762_365_720, // bpo1
        1_762_955_544, // bpo2
        null, // bpo3
        null, // bpo4
        null, // bpo5
    }),
    .base_fee_params = BaseFeeParams.ethereum,
    .base_fee_params_canyon = BaseFeeParams.ethereum,
    .gas_limit = 36_000_000,
    .require_system_contracts = true,
};

pub const mainnet_deposit_contract_address: [20]u8 = .{
    0x00, 0x00, 0x00, 0x00, 0x21, 0x9a, 0xb5, 0x40, 0x35, 0x6c,
    0xbb, 0x83, 0x9c, 0xbe, 0x05, 0x30, 0x3d, 0x77, 0x05, 0xfa,
};

pub const sepolia_deposit_contract_address: [20]u8 = .{
    0x7f, 0x02, 0xc3, 0xe3, 0xc9, 0x8b, 0x13, 0x30, 0x55, 0xb8,
    0xb3, 0x48, 0xb2, 0xac, 0x62, 0x56, 0x69, 0xed, 0x29, 0x5d,
};
