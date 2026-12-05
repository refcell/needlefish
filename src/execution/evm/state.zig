//! Journaled world state: a block-lifetime cache over a `Database` backend.
//!
//! - Every map is sized at init; inserting past capacity is `error.StateFull`, a fatal
//!   block error (never a silent consensus difference). No rehash ever happens, so
//!   `*Account` and `*Slot` pointers are stable for the lifetime of the state.
//! - Warmth (EIP-2929) and tx-start storage values (EIP-2200) are stamped with the
//!   transaction id, so starting a transaction is O(1).
//! - Storage incarnations: wiping storage (SELFDESTRUCT, contract creation) bumps the
//!   account's `storage_epoch`; slots cached for an older epoch are stale. Epoch 0
//!   means storage is backed by the database.
//! - Every revertible change appends a 64-byte journal entry; `revert` undoes them.

const std = @import("std");
const assert = std.debug.assert;
const primitives = @import("primitives.zig");
const Fork = @import("fork.zig").Fork;
const Address = primitives.Address;
const B256 = primitives.B256;

pub const Error = error{ DatabaseFailure, StateFull };

pub const AccountInfo = struct {
    balance: u256 = 0,
    nonce: u64 = 0,
    code_hash: B256 = primitives.keccak_empty,
    /// Code if already known; otherwise loaded through `Database.code_by_hash`.
    code: ?[]const u8 = null,
    /// The database holds non-empty storage for this account (storage root is not the
    /// empty root). Needed for the EIP-7610 creation collision rule.
    has_storage: bool = false,

    pub inline fn is_empty(info: *const AccountInfo) bool {
        return info.nonce == 0 and info.balance == 0 and
            b256_eql(&info.code_hash, &primitives.keccak_empty);
    }

    pub inline fn has_code(info: *const AccountInfo) bool {
        return !b256_eql(&info.code_hash, &primitives.keccak_empty);
    }
};

/// The storage backend (trie-db lane, or `MemoryDatabase` in tests). Returned code
/// slices must stay valid for the lifetime of the `State`.
pub const Database = struct {
    context: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        basic: *const fn (context: *anyopaque, address: Address) Error!?AccountInfo,
        code_by_hash: *const fn (context: *anyopaque, code_hash: B256) Error![]const u8,
        storage: *const fn (context: *anyopaque, address: Address, slot: u256) Error!u256,
        block_hash: *const fn (context: *anyopaque, number: u64) Error!B256,
    };

    pub fn basic(database: Database, address: Address) Error!?AccountInfo {
        return database.vtable.basic(database.context, address);
    }
    pub fn code_by_hash(database: Database, code_hash: B256) Error![]const u8 {
        return database.vtable.code_by_hash(database.context, code_hash);
    }
    pub fn storage(database: Database, address: Address, slot: u256) Error!u256 {
        return database.vtable.storage(database.context, address, slot);
    }
    pub fn block_hash(database: Database, number: u64) Error!B256 {
        return database.vtable.block_hash(database.context, number);
    }
};

pub const Account = struct {
    address: Address,
    info: AccountInfo,
    /// Present in the database (or committed by an earlier transaction this block).
    in_database: bool,
    /// Touched in the current transaction (EIP-161). Journaled.
    touched: bool = false,
    self_destructed: bool = false,
    /// Changed during this block; part of the commit output.
    dirty: bool = false,
    /// Storage was wiped this block; the database must drop its old storage.
    storage_cleared: bool = false,
    warm_tx: u32 = 0,
    created_tx: u32 = 0,
    storage_epoch: u32 = 0,
    /// The last transaction that loaded the account (not reverted, unlike `warm_tx`);
    /// system reads such as the L1 fee parameters do not count. The accounts a
    /// transaction loads are revm's post-transaction state (prestateTracer).
    seen_tx: u32 = 0,
    /// The transaction whose SELFDESTRUCT destroyed the account.
    destroyed_tx: u32 = 0,
    /// The last transaction that ran a SELFDESTRUCT destroying the account, kept when a
    /// frame reverts (prestateTracer: Nethermind's and geth's deleted accounts).
    self_destruct_tx: u32 = 0,

    /// Whether the account counts as "empty/non-existent" for the given fork:
    /// EIP-161 empty from Spurious Dragon, otherwise absent from the state.
    pub fn is_empty_for(account: *const Account, comptime fork: Fork) bool {
        if (fork.at_least(.spurious_dragon)) return account.info.is_empty();
        return !account.in_database and !account.touched;
    }
};

pub const StorageKey = struct { address: Address, slot: u256 };

/// An address as three little-endian words (bytes 0..8, 8..16 and 16..20), each read with one
/// load. Bit-casting `[20]u8` to `u160` compiled to twenty byte loads per hash and compare.
const AddressWords = struct {
    low: u64,
    middle: u64,
    high: u32,

    inline fn of(address: *const Address) AddressWords {
        return .{
            .low = std.mem.readInt(u64, address[0..8], .little),
            .middle = std.mem.readInt(u64, address[8..16], .little),
            .high = std.mem.readInt(u32, address[16..20], .little),
        };
    }

    inline fn fold(words: AddressWords) u64 {
        const multiplier = StorageKeyContext.multiplier;
        const folded = (words.low ^ words.middle) *% multiplier;
        return (folded ^ words.high) *% multiplier;
    }

    inline fn eql(a: AddressWords, b: AddressWords) bool {
        return a.low == b.low and a.middle == b.middle and a.high == b.high;
    }
};

/// Word-wise equality for 20-byte addresses; avoids out-of-line `_mem.eqlBytes` calls.
pub inline fn address_eql(a: *const Address, b: *const Address) bool {
    return AddressWords.of(a).eql(AddressWords.of(b));
}

/// Whether bytes 0..18 of an address are all zero (necessary for every Ethereum precompile).
pub inline fn address_top18_zero(address: *const Address) bool {
    const low = std.mem.readInt(u64, address[0..8], .little);
    const middle = std.mem.readInt(u64, address[8..16], .little);
    const tail = std.mem.readInt(u16, address[16..18], .little);
    return (low | middle | tail) == 0;
}

/// Branchless word-wise equality for 32-byte hashes; avoids out-of-line `_mem.eqlBytes` calls.
pub inline fn b256_eql(a: *const B256, b: *const B256) bool {
    const d0 = std.mem.readInt(u64, a[0..8], .little) ^ std.mem.readInt(u64, b[0..8], .little);
    const d1 = std.mem.readInt(u64, a[8..16], .little) ^ std.mem.readInt(u64, b[8..16], .little);
    const d2 = std.mem.readInt(u64, a[16..24], .little) ^ std.mem.readInt(u64, b[16..24], .little);
    const d3 = std.mem.readInt(u64, a[24..32], .little) ^ std.mem.readInt(u64, b[24..32], .little);
    return (d0 | d1 | d2 | d3) == 0;
}

/// Storage-slot map context. `AutoContext` streams the key's fields through wyhash and
/// compares bytes element-wise; together that was ~40% of an SSTORE/SLOAD loop. This
/// folds the key's 64-bit limbs and finishes with the murmur3 `fmix64` avalanche, and
/// compares the key as words. Like the unseeded wyhash it replaces, it is not
/// keyed: probe lengths stay bounded by the gas needed to create each slot.
pub const StorageKeyContext = struct {
    const multiplier: u64 = 0x9e37_79b9_7f4a_7c15;

    pub inline fn hash(_: StorageKeyContext, key: StorageKey) u64 {
        const s: [4]u64 = @bitCast(key.slot);
        const a = AddressWords.of(&key.address).fold();
        const h0 = (a ^ s[0]) *% multiplier;
        const h1 = (s[1] *% 0xbf58_476d_1ce4_e5b9) ^ (s[2] *% 0x94d0_49bb_1331_11eb);
        const h2 = s[3] *% 0xff51_afd7_ed55_8ccd;
        return fmix64(h0 ^ h1 ^ h2);
    }

    pub inline fn eql(_: StorageKeyContext, a: StorageKey, b: StorageKey) bool {
        if (a.slot != b.slot) return false;
        return AddressWords.of(&a.address).eql(AddressWords.of(&b.address));
    }

    fn fmix64(value: u64) u64 {
        var x = value;
        x ^= x >> 33;
        x *%= 0xff51_afd7_ed55_8ccd;
        x ^= x >> 33;
        x *%= 0xc4ce_b9fe_1a85_ec53;
        x ^= x >> 33;
        return x;
    }
};

pub inline fn u256_to_address_fast(value: u256) Address {
    var out: Address = undefined;
    std.mem.writeInt(u32, out[0..4], @truncate(value >> 128), .big);
    std.mem.writeInt(u64, out[4..12], @truncate(value >> 64), .big);
    std.mem.writeInt(u64, out[12..20], @truncate(value), .big);
    return out;
}

/// Account map context: the 20-byte address folded into one 64-bit word and avalanched,
/// compared as words. `AutoContext` hashes the bytes through wyhash and compares them
/// element-wise.
pub const AddressContext = struct {
    pub inline fn hash(_: AddressContext, address: Address) u64 {
        return StorageKeyContext.fmix64(AddressWords.of(&address).fold());
    }

    pub inline fn eql(_: AddressContext, a: Address, b: Address) bool {
        return AddressWords.of(&a).eql(AddressWords.of(&b));
    }
};

pub fn AddressMap(comptime V: type) type {
    return std.HashMapUnmanaged(
        Address,
        V,
        AddressContext,
        std.hash_map.default_max_load_percentage,
    );
}

pub fn StorageKeyMap(comptime V: type) type {
    return std.HashMapUnmanaged(
        StorageKey,
        V,
        StorageKeyContext,
        std.hash_map.default_max_load_percentage,
    );
}

pub const Slot = struct {
    present: u256,
    /// Value at the start of the transaction `original_tx` (EIP-2200 "original").
    original: u256,
    original_tx: u32,
    warm_tx: u32 = 0,
    epoch: u32,
    /// Changed this block relative to the database.
    dirty: bool = false,
    /// Checkpoint epoch in which `.slot_value` was last journaled (avoids duplicate undo writes).
    journal_epoch: u64 = 0,
    comptime {
        assert(@sizeOf(u256) == 32);
        assert(@alignOf(u256) >= 8);
        assert(@import("builtin").cpu.arch.endian() == .little);
    }
};

pub const Log = struct {
    address: Address,
    topics: [4]B256,
    topic_count: u8,
    data: []const u8,

    pub fn topic_slice(log: *const Log) []const B256 {
        return log.topics[0..log.topic_count];
    }
};

pub const Limits = struct {
    accounts_max: u32 = 1 << 16,
    slots_max: u32 = 1 << 18,
    /// TSTORE costs 100 gas, so a 2^24-gas transaction can write ~2^17 slots.
    transient_slots_max: u32 = 1 << 18,
    journal_entries_max: u32 = 1 << 20,
    logs_max: u32 = 1 << 14,
    /// Log data per transaction; LOG costs 8 gas per byte, so this bounds gas / 8.
    log_data_bytes_max: u32 = 64 << 20,
    /// Bytes of contract code deployed within one block.
    code_bytes_max: u32 = 1 << 24,

    /// Headroom for entries no transaction pays for: system calls (beacon root, history
    /// storage), the L1 attributes deposit, fee vaults, and unmetered EIP-8130 writes.
    pub const unmetered_headroom: u32 = 1 << 13;

    /// Account and slot tables sized for one block of `gas_limit`, for a `State` that is
    /// reset at least once per block. Every distinct slot costs at least 1900 gas (an
    /// EIP-2930 storage key; a cold SLOAD/SSTORE costs more) and every distinct account at
    /// least 2400 (an EIP-2930 address; cold access and intrinsic gas cost more). Smaller
    /// tables than the defaults keep lookups in cache. Never exceeds the defaults.
    pub fn for_block_gas(gas_limit: u64) Limits {
        const defaults = Limits{};
        const slots = gas_limit / 1900 + unmetered_headroom;
        const accounts = gas_limit / 2400 + unmetered_headroom;
        const limits = Limits{
            .slots_max = @intCast(@min(
                std.math.ceilPowerOfTwoAssert(u64, slots),
                defaults.slots_max,
            )),
            .accounts_max = @intCast(@min(
                std.math.ceilPowerOfTwoAssert(u64, accounts),
                defaults.accounts_max,
            )),
        };
        assert(limits.slots_max >= @min(slots, defaults.slots_max));
        assert(limits.accounts_max >= @min(accounts, defaults.accounts_max));
        return limits;
    }
};

test "state: limits for a block cover its gas and never exceed the defaults" {
    const base_block = Limits.for_block_gas(37_500_000);
    try std.testing.expect(base_block.slots_max >= 37_500_000 / 1900);
    try std.testing.expectEqual(@as(u32, 1 << 15), base_block.slots_max);
    try std.testing.expectEqual(@as(u32, 1 << 15), base_block.accounts_max);
    const huge = Limits.for_block_gas(1 << 40);
    try std.testing.expectEqual(Limits{}, huge);
    const empty = Limits.for_block_gas(0);
    try std.testing.expectEqual(Limits.unmetered_headroom, empty.slots_max);
}

/// Zero-length placeholder while a `replace_code` undo pair is half applied.
const undo_code_placeholder = [_]u8{0};

const EntryKind = enum(u8) {
    account_warmed,
    account_touched,
    balance,
    nonce,
    code_set,
    /// `replace_code` undo pair: `code_restore_pointer` (old hash, old pointer) is recorded
    /// first, `code_restore_length` (old length) second, so undo sees the length first.
    code_restore_pointer,
    code_restore_length,
    account_created,
    self_destructed,
    slot_value,
    slot_incarnation,
    slot_warmed,
    transient,
};

/// One undo record. `target` is a stable `*Account`, `*Slot`, or `*u256`.
const Entry = struct {
    word: u256,
    target: usize,
    extra: u64,
    kind: EntryKind,
};

comptime {
    assert(@sizeOf(Entry) <= 64);
}

pub const Checkpoint = struct {
    journal_len: u32,
    logs_len: u32,
    log_data_len: u32,
};

/// Addresses that are warm in every transaction of a fork without a state load: active
/// precompiles (0x01..0x1f by bit, P256 at 0x100) and the implemented native singletons.
pub const StaticWarm = struct {
    /// Bit `n` set: the precompile at address `n` is active.
    precompiles: u32 = 0,
    p256: bool = false,
    natives: []const Address = &.{},
    /// EIP-3651's warm coinbase, warm without being loaded (as in revm): a block of
    /// deposits never reads the fee recipient, so a stateless witness need not hold it.
    coinbase: ?Address = null,

    /// Whether `address` is a precompile or native contract (excludes EIP-3651 coinbase).
    pub inline fn is_builtin(warm: *const StaticWarm, address: Address) bool {
        return warm.is_builtin_ptr(&address);
    }

    pub inline fn is_builtin_ptr(warm: *const StaticWarm, address: *const Address) bool {
        if (address_top18_zero(address)) {
            const number = std.mem.readInt(u16, address[18..20], .big);
            if (number < 32) return (warm.precompiles >> @intCast(number)) & 1 == 1;
            if (number == 0x100) return warm.p256;
        }
        if (warm.natives.len == 0) return false;
        return warm.contains_native(address);
    }

    noinline fn contains_native(warm: *const StaticWarm, address: *const Address) bool {
        @branchHint(.cold);
        assert(warm.natives.len <= 16);
        for (warm.natives) |*native| {
            if (address_eql(native, address)) return true;
        }
        return false;
    }

    pub inline fn contains(warm: *const StaticWarm, address: Address) bool {
        return warm.contains_ptr(&address);
    }

    pub inline fn contains_ptr(warm: *const StaticWarm, address: *const Address) bool {
        if (warm.coinbase) |*coinbase| {
            if (address_eql(coinbase, address)) return true;
        }
        return warm.is_builtin_ptr(address);
    }
};

/// A cached slot and its key (`State.touched_slots`).
pub const SlotEntry = struct { key: *const StorageKey, slot: *Slot };

const transient_keys_max = 64;

pub const State = struct {
    database: Database,
    limits: Limits,
    accounts: AddressMap(Account) = .empty,
    slots: StorageKeyMap(Slot) = .empty,
    /// The cached accounts and slots in insertion order: entry `i` is the `i`th inserted,
    /// and the tables' counts are the lists' lengths, so clearing a table empties its list.
    /// The tables never grow (capacity is reserved at init) and never remove, so the
    /// pointers stay valid until they are cleared. A block commit walks these instead of
    /// iterating the tables, whose capacity follows the gas limit (65,536 entries each at
    /// the production basis), not what the block touched.
    account_list: []*Account,
    slot_list: []SlotEntry,
    transient: StorageKeyMap(u256) = .empty,
    /// The transient keys inserted this transaction, so `begin_transaction` removes those
    /// instead of clearing the whole table's metadata (`transient_slots_max` bytes, 256 KiB
    /// at the default). Past `transient_keys_max` keys it falls back to the full clear.
    transient_keys: [transient_keys_max]StorageKey = undefined,
    transient_keys_len: u32 = 0,
    /// Tombstones left by per-key removal since the last full clear; they lengthen probes,
    /// so a full clear runs once they pass an eighth of the capacity.
    transient_removed: u32 = 0,
    /// EIP-2930 storage keys of the current transaction: warm without being read (as in
    /// revm), so a stateless witness need not hold a listed slot the EVM never reads.
    listed_slots: StorageKeyMap(void) = .empty,
    /// EIP-2930 addresses of the current transaction: warm without being loaded (as in
    /// revm), so a stateless witness need not hold a listed account the EVM never reads.
    listed_accounts: AddressMap(void) = .empty,
    journal: []Entry,
    journal_len: u32 = 0,
    /// Exclusive end index in `journal` of the last `.account_touched` or `.self_destructed`.
    finalize_end: u32 = 0,
    /// Non-empty sender/callee touched without a 64-byte journal entry; cleared on finalize.
    tx_sender_touched: ?*Account = null,
    top_callee_touched: ?*Account = null,
    logs: []Log,
    logs_len: u32 = 0,
    log_data: []u8,
    log_data_len: u32 = 0,
    code_store: []u8,
    code_store_len: u32 = 0,
    /// Current transaction id; starts at 1 so a zero stamp is never current.
    tx_id: u32 = 1,
    /// Addresses warm in the current transaction without being loaded (precompiles and
    /// native singletons, EIP-2929); consulted only when an account's stamp is stale.
    static_warm: StaticWarm = .{},
    /// Precompile and native-contract addresses an RPC state override made ordinary
    /// accounts: geth's override `Apply` drops any overridden address from the call's
    /// precompiles, so the EVM runs the account's code (they stay warm: EIP-2929 warms the
    /// fork's precompiles). Block execution never sets it; a session or reset clears it.
    ordinary: [ordinary_max]Address = undefined,
    ordinary_count: u32 = 0,
    /// Addresses CREATE and CREATE2 of the current transaction paid for but never loaded,
    /// failing first (depth, balance, nonce). geth's and Nethermind's prestateTracer look
    /// the created address up once the instruction's gas is paid; execution never reads it.
    unborn: [unborn_max]Address = undefined,
    unborn_count: u32 = 0,
    /// More than `unborn_max` were noted: the list is incomplete.
    unborn_overflow: bool = false,
    /// Monotonic epoch bumped on every checkpoint/revert/tx boundary for journal dedup.
    checkpoint_epoch: u64 = 1,
    /// Monotonic counter bumped on `reset`/`begin_transaction` so external caches stay valid.
    reset_epoch: u64 = 1,
    /// Monotonic counter bumped whenever any warm/stamped slot in `hot_slots` may be invalidated.
    hot_epoch: u64 = 1,
    /// 512-entry direct-mapped hot storage slot cache (invalidated O(1) by `hot_epoch`).
    hot_slots: [hot_slot_entries]HotSlot = @splat(.{}),

    pub const hot_slot_entries: usize = 512;
    pub const slot_present_offset: u32 = @offsetOf(Slot, "present");
    pub const slot_original_offset: u32 = @offsetOf(Slot, "original");
    pub const slot_journal_epoch_offset: u32 = @offsetOf(Slot, "journal_epoch");
    pub const HotSlot = extern struct {
        epoch: u64 = 0,
        account: usize = 0,
        slot: ?*Slot = null,
        _pad: u64 = 0,
        key: [4]u64 = @splat(0),

        comptime {
            assert(@sizeOf(HotSlot) == 64);
            assert(@offsetOf(HotSlot, "epoch") == 0);
            assert(@offsetOf(HotSlot, "account") == 8);
            assert(@offsetOf(HotSlot, "slot") == 16);
            assert(@offsetOf(HotSlot, "key") == 32);
        }
    };

    inline fn hot_slot_index(account: *const Account, slot: u256) usize {
        const lo: usize = @truncate(slot);
        return (lo ^ (@intFromPtr(account) >> 6)) & (hot_slot_entries - 1);
    }

    fn cache_hot_slot(state: *State, account: *const Account, key: u256, ptr: *Slot) void {
        assert(ptr.epoch == account.storage_epoch);
        assert(ptr.warm_tx == state.tx_id);
        assert(ptr.original_tx == state.tx_id);
        state.hot_slots[hot_slot_index(account, key)] = .{
            .epoch = state.hot_epoch,
            .account = @intFromPtr(account),
            .slot = ptr,
            .key = @bitCast(key),
        };
    }

    pub const ordinary_max = 64;
    pub const unborn_max = 1024;

    /// Records the address of a create that failed before loading it (prestateTracer).
    pub fn note_unborn(state: *State, address: Address) void {
        if (state.unborn_count == unborn_max) {
            state.unborn_overflow = true;
            return;
        }
        state.unborn[state.unborn_count] = address;
        state.unborn_count += 1;
        assert(state.unborn_count <= unborn_max);
    }

    /// Makes `address` an ordinary account for the EVM (an RPC state override names it).
    pub fn make_ordinary(state: *State, address: Address) void {
        if (state.is_ordinary(address)) return;
        assert(state.ordinary_count < ordinary_max);
        state.ordinary[state.ordinary_count] = address;
        state.ordinary_count += 1;
        assert(state.is_ordinary(address));
    }

    pub inline fn is_ordinary(state: *const State, address: Address) bool {
        if (state.ordinary_count == 0) return false;
        return state.is_ordinary_slow(&address);
    }

    noinline fn is_ordinary_slow(state: *const State, address: *const Address) bool {
        @branchHint(.cold);
        assert(state.ordinary_count <= ordinary_max);
        for (state.ordinary[0..state.ordinary_count]) |*other| {
            if (address_eql(other, address)) return true;
        }
        return false;
    }

    pub fn init(allocator: std.mem.Allocator, database: Database, limits: Limits) !State {
        var state = State{
            .database = database,
            .limits = limits,
            .journal = try allocator.alloc(Entry, limits.journal_entries_max),
            .logs = try allocator.alloc(Log, limits.logs_max),
            .log_data = try allocator.alloc(u8, limits.log_data_bytes_max),
            .code_store = try allocator.alloc(u8, limits.code_bytes_max),
            .account_list = try allocator.alloc(*Account, limits.accounts_max),
            .slot_list = try allocator.alloc(SlotEntry, limits.slots_max),
        };
        errdefer state.deinit(allocator);
        try state.accounts.ensureTotalCapacity(allocator, limits.accounts_max);
        try state.slots.ensureTotalCapacity(allocator, limits.slots_max);
        try state.transient.ensureTotalCapacity(allocator, limits.transient_slots_max);
        try state.listed_slots.ensureTotalCapacity(allocator, limits.slots_max);
        try state.listed_accounts.ensureTotalCapacity(allocator, limits.accounts_max);
        return state;
    }

    pub fn deinit(state: *State, allocator: std.mem.Allocator) void {
        state.accounts.deinit(allocator);
        state.slots.deinit(allocator);
        state.transient.deinit(allocator);
        state.listed_slots.deinit(allocator);
        state.listed_accounts.deinit(allocator);
        allocator.free(state.journal);
        allocator.free(state.logs);
        allocator.free(state.log_data);
        allocator.free(state.code_store);
        allocator.free(state.account_list);
        allocator.free(state.slot_list);
        state.* = undefined;
    }

    /// Drop every cached account and slot and point at a new database (new block or
    /// test case), keeping all allocations.
    pub fn reset(state: *State, database: Database) void {
        state.database = database;
        state.accounts.clearRetainingCapacity();
        state.slots.clearRetainingCapacity();
        state.clear_transient();
        if (state.listed_slots.count() > 0) state.listed_slots.clearRetainingCapacity();
        if (state.listed_accounts.count() > 0) state.listed_accounts.clearRetainingCapacity();
        state.journal_len = 0;
        state.finalize_end = 0;
        state.tx_sender_touched = null;
        state.top_callee_touched = null;
        state.logs_len = 0;
        state.log_data_len = 0;
        state.code_store_len = 0;
        state.tx_id = 1;
        state.static_warm = .{};
        state.ordinary_count = 0;
        state.checkpoint_epoch +%= 1;
        state.bump_reset_epoch();
        assert(state.accounts.count() == 0);
    }

    noinline fn clear_hot_slots(state: *State) void {
        @branchHint(.cold);
        state.hot_epoch = 1;
        state.hot_slots = @splat(.{});
    }

    inline fn bump_hot_epoch(state: *State) void {
        state.hot_epoch +%= 1;
        if (state.hot_epoch == 0) state.clear_hot_slots();
    }

    inline fn bump_reset_epoch(state: *State) void {
        state.reset_epoch +%= 1;
        if (state.reset_epoch == 0) state.reset_epoch = 1;
        state.bump_hot_epoch();
    }

    // ---------------------------------------------------------------- transactions

    pub fn begin_transaction(state: *State) void {
        assert(state.tx_id < std.math.maxInt(u32));
        state.tx_id += 1;
        state.checkpoint_epoch +%= 1;
        state.bump_reset_epoch();
        state.static_warm = .{};
        state.unborn_count = 0;
        state.unborn_overflow = false;
        state.journal_len = 0;
        state.finalize_end = 0;
        state.tx_sender_touched = null;
        state.top_callee_touched = null;
        state.logs_len = 0;
        state.log_data_len = 0;
        if (state.transient.count() | state.listed_slots.count() |
            state.listed_accounts.count() != 0)
        {
            state.clear_tx_maps();
        }
        assert(state.transient.count() == 0);
        assert(state.listed_slots.count() == 0);
        assert(state.listed_accounts.count() == 0);
    }

    noinline fn clear_tx_maps(state: *State) void {
        @branchHint(.cold);
        state.clear_transient();
        if (state.listed_slots.count() > 0) state.listed_slots.clearRetainingCapacity();
        if (state.listed_accounts.count() > 0) state.listed_accounts.clearRetainingCapacity();
    }

    /// Empties transient storage. Entries are removed only here (reverts restore values in
    /// place), so the keys recorded since the last clear are every entry.
    fn clear_transient(state: *State) void {
        const count = state.transient.count();
        defer state.transient_keys_len = 0;
        if (count == 0) return;
        const listed = state.transient_keys_len <= transient_keys_max;
        const tombstones = state.transient_removed + count;
        if (listed and tombstones <= state.transient.capacity() / 8) {
            assert(count == state.transient_keys_len);
            for (state.transient_keys[0..count]) |key| assert(state.transient.remove(key));
            state.transient_removed = tombstones;
        } else {
            state.transient.clearRetainingCapacity();
            state.transient_removed = 0;
        }
        assert(state.transient.count() == 0);
    }

    /// Warm an EIP-2930 storage key for the current transaction without reading it.
    pub fn warm_listed_slot(state: *State, address: Address, slot: u256) Error!void {
        if (state.listed_slots.count() >= state.limits.slots_max) return error.StateFull;
        state.listed_slots.putAssumeCapacity(.{ .address = address, .slot = slot }, {});
        assert(state.listed_slots.count() <= state.limits.slots_max);
    }

    fn is_listed(state: *const State, address: Address, slot: u256) bool {
        if (state.listed_slots.count() == 0) return false;
        return state.listed_slots.contains(.{ .address = address, .slot = slot });
    }

    pub fn checkpoint(state: *State) Checkpoint {
        state.checkpoint_epoch +%= 1;
        return .{
            .journal_len = state.journal_len,
            .logs_len = state.logs_len,
            .log_data_len = state.log_data_len,
        };
    }

    /// Undo every change made since `point`, newest first.
    pub fn revert(state: *State, point: Checkpoint) void {
        assert(point.journal_len <= state.journal_len);
        assert(point.logs_len <= state.logs_len);
        while (state.journal_len > point.journal_len) {
            state.journal_len -= 1;
            undo(state, state.journal[state.journal_len]);
        }
        state.finalize_end = @min(state.finalize_end, state.journal_len);
        state.logs_len = point.logs_len;
        state.log_data_len = point.log_data_len;
        state.checkpoint_epoch +%= 1;
        state.bump_hot_epoch();
    }

    fn undo(state: *State, entry: Entry) void {
        switch (entry.kind) {
            .account_warmed => account_at(entry).warm_tx = 0,
            .account_touched => account_at(entry).touched = false,
            .balance => account_at(entry).info.balance = entry.word,
            .nonce => account_at(entry).info.nonce = entry.extra,
            .code_set => {
                const account = account_at(entry);
                account.info.code_hash = primitives.keccak_empty;
                account.info.code = &.{};
            },
            .code_restore_length => {
                const account = account_at(entry);
                // Stash the length in the slice until the pointer entry restores it; the
                // placeholder is never read.
                const length: usize = @intCast(entry.extra);
                account.info.code = @as([*]const u8, &undo_code_placeholder)[0..length];
            },
            .code_restore_pointer => {
                const account = account_at(entry);
                const stash = account.info.code.?;
                const length = stash.len;
                assert(length == 0 or stash.ptr == @as([*]const u8, &undo_code_placeholder));
                account.info.code = if (length == 0)
                    &.{}
                else
                    @as([*]const u8, @ptrFromInt(@as(usize, @intCast(entry.extra))))[0..length];
                account.info.code_hash = primitives.u256_to_b256(entry.word);
            },
            .account_created => {
                const account = account_at(entry);
                account.created_tx = @truncate(entry.extra);
                account.storage_epoch = @truncate(entry.extra >> 32);
            },
            .self_destructed => account_at(entry).self_destructed = false,
            .slot_value => slot_at(entry).present = entry.word,
            .slot_incarnation => {
                const slot = slot_at(entry);
                slot.original = entry.word;
                slot.original_tx = @truncate(entry.extra);
                slot.epoch = @truncate(entry.extra >> 32);
            },
            .slot_warmed => slot_at(entry).warm_tx = 0,
            .transient => @as(*u256, @ptrFromInt(entry.target)).* = entry.word,
        }
        _ = state;
    }

    fn account_at(entry: Entry) *Account {
        return @ptrFromInt(entry.target);
    }

    fn slot_at(entry: Entry) *Slot {
        return @ptrFromInt(entry.target);
    }

    fn record(state: *State, kind: EntryKind, target: usize, word: u256, extra: u64) Error!void {
        if (state.journal_len == state.journal.len) return error.StateFull;
        state.journal[state.journal_len] = .{
            .kind = kind,
            .target = target,
            .word = word,
            .extra = extra,
        };
        state.journal_len += 1;
    }

    // ---------------------------------------------------------------- accounts

    /// Every cached account, in the order it was first loaded.
    pub fn touched_accounts(state: *const State) []const *Account {
        assert(state.accounts.count() <= state.account_list.len);
        return state.account_list[0..state.accounts.count()];
    }

    /// Every cached slot, in the order it was first read.
    pub fn touched_slots(state: *const State) []const SlotEntry {
        assert(state.slots.count() <= state.slot_list.len);
        return state.slot_list[0..state.slots.count()];
    }

    /// The cached account, loading it from the database on first use, and marked as seen
    /// by the current transaction. Does not warm.
    pub fn load(state: *State, address: Address) Error!*Account {
        const account = try state.load_unseen(address);
        account.seen_tx = state.tx_id;
        return account;
    }

    /// `load` for system reads, which leave the account unseen by the transaction (an
    /// account the transaction already read stays seen).
    pub fn load_unseen(state: *State, address: Address) Error!*Account {
        if (state.accounts.count() < state.limits.accounts_max) {
            const entry = state.accounts.getOrPutAssumeCapacity(address);
            if (entry.found_existing) return entry.value_ptr;
            return state.populate_new_account(address, entry.value_ptr);
        }
        return state.load_unseen_full(address);
    }

    noinline fn populate_new_account(
        state: *State,
        address: Address,
        slot: *Account,
    ) Error!*Account {
        const info = state.database.basic(address) catch |err| {
            @branchHint(.cold);
            _ = state.accounts.remove(address);
            return err;
        };
        const index = state.accounts.count() - 1;
        assert(index < state.account_list.len);
        state.account_list[index] = slot;
        slot.* = .{
            .address = address,
            .info = info orelse .{},
            .in_database = info != null,
        };
        return slot;
    }

    noinline fn load_unseen_full(state: *State, address: Address) Error!*Account {
        @branchHint(.cold);
        assert(state.accounts.count() >= state.limits.accounts_max);
        return state.accounts.getPtr(address) orelse error.StateFull;
    }

    pub const Access = struct {
        account: *Account,
        is_cold: bool,
        /// The transaction had read the account before this access (prestateTracer).
        seen: bool = true,
    };

    /// Load and warm an account (EIP-2929), reporting whether it was cold.
    pub fn access(state: *State, address: Address) Error!Access {
        const account = try state.load_unseen(address);
        const seen = account.seen_tx == state.tx_id;
        account.seen_tx = state.tx_id;
        var result = try state.warm(account);
        result.seen = seen;
        return result;
    }

    /// Mark an already-loaded account seen and warm (EIP-2929) without another map lookup.
    pub fn access_loaded(state: *State, account: *Account) Error!Access {
        const seen = account.seen_tx == state.tx_id;
        account.seen_tx = state.tx_id;
        var result = try state.warm(account);
        result.seen = seen;
        return result;
    }

    /// Load and warm `address` only if it has no bytecode; returns null when code is present.
    /// Avoids double `accounts`/`database.basic` probes on inline empty-target calls.
    pub fn access_if_no_code(state: *State, address: Address) Error!?Access {
        if (state.accounts.count() < state.limits.accounts_max) {
            const entry = state.accounts.getOrPutAssumeCapacity(address);
            if (entry.found_existing) {
                const account = entry.value_ptr;
                if (account.info.has_code()) return null;
                const seen = account.seen_tx == state.tx_id;
                account.seen_tx = state.tx_id;
                var result = try state.warm(account);
                result.seen = seen;
                return result;
            }
            const info = state.database.basic(address) catch |err| {
                @branchHint(.cold);
                _ = state.accounts.remove(address);
                return err;
            };
            const index = state.accounts.count() - 1;
            assert(index < state.account_list.len);
            state.account_list[index] = entry.value_ptr;
            const has_code = info != null and info.?.has_code();
            entry.value_ptr.* = .{
                .address = address,
                .info = info orelse .{},
                .in_database = info != null,
                .seen_tx = if (has_code) 0 else state.tx_id,
            };
            if (has_code) return null;
            const is_cold = !state.static_warm.contains_ptr(&address) and
                !state.is_listed_account(address);
            if (is_cold) {
                try state.record(.account_warmed, @intFromPtr(entry.value_ptr), 0, 0);
                entry.value_ptr.warm_tx = state.tx_id;
            }
            return .{ .account = entry.value_ptr, .is_cold = is_cold, .seen = false };
        }
        return state.access_if_no_code_full(address);
    }

    noinline fn access_if_no_code_full(state: *State, address: Address) Error!?Access {
        @branchHint(.cold);
        assert(state.accounts.count() >= state.limits.accounts_max);
        const account = state.accounts.getPtr(address) orelse return error.StateFull;
        if (account.info.has_code()) return null;
        const seen = account.seen_tx == state.tx_id;
        account.seen_tx = state.tx_id;
        var result = try state.warm(account);
        result.seen = seen;
        return result;
    }

    /// Takes back the transaction's first read of an account whose instruction then failed
    /// before it ran (out of gas for the access, its memory or the call): geth's and
    /// Nethermind's prestateTracer do not look such an account up. Execution is unaffected.
    pub fn unsee(state: *State, account_access: Access) void {
        assert(account_access.account.seen_tx == state.tx_id);
        if (account_access.seen) return;
        // No transaction has id 0 (`tx_id` starts at 1).
        account_access.account.seen_tx = 0;
    }

    /// `access` leaving the account unseen (`seen_tx`, prestateTracer only) unless the
    /// transaction already read it.
    pub fn access_unseen(state: *State, address: Address) Error!Access {
        return state.warm(try state.load_unseen(address));
    }

    /// Warm an EIP-2930 access list address without reading it (revm warms listed
    /// addresses; only a later use loads them).
    pub fn warm_listed_account(state: *State, address: Address) Error!void {
        if (state.listed_accounts.count() >= state.limits.accounts_max) return error.StateFull;
        state.listed_accounts.putAssumeCapacity(address, {});
        assert(state.listed_accounts.contains(address));
    }

    fn is_listed_account(state: *const State, address: Address) bool {
        if (state.listed_accounts.count() == 0) return false;
        return state.listed_accounts.contains(address);
    }

    inline fn warm(state: *State, account: *Account) Error!Access {
        if (account.warm_tx == state.tx_id) return .{ .account = account, .is_cold = false };
        return state.warm_cold(account);
    }

    noinline fn warm_cold(state: *State, account: *Account) Error!Access {
        assert(account.warm_tx != state.tx_id);
        const is_cold = !state.static_warm.contains_ptr(&account.address) and
            !state.is_listed_account(account.address);
        if (is_cold) {
            try state.record(.account_warmed, @intFromPtr(account), 0, 0);
            account.warm_tx = state.tx_id;
        }
        return .{ .account = account, .is_cold = is_cold };
    }

    /// Mark an account seen and warm for the whole transaction without a journal entry.
    /// Valid only for transaction-level warmings (sender, callee) that no frame revert can undo.
    pub inline fn warm_tx_account(state: *State, account: *Account) void {
        assert(state.journal_len <= state.journal.len);
        account.seen_tx = state.tx_id;
        account.warm_tx = state.tx_id;
    }

    /// Update balance outside any revertible frame (tx upfront gas buy and post-exec fee payouts).
    pub inline fn set_balance_unjournaled(account: *Account, balance: u256) void {
        account.info.balance = balance;
        account.dirty = true;
    }

    /// Update nonce outside any revertible frame (tx sender nonce increment).
    pub inline fn set_nonce_unjournaled(account: *Account, nonce: u64) void {
        account.info.nonce = nonce;
        account.dirty = true;
    }

    /// Apply EIP-161 / pre-Spurious Dragon touch finalization immediately after execution.
    /// Equivalent to `touch(account)` followed by `finalize_transaction`, without a journal write.
    pub fn finalize_touch_immediate(
        state: *State,
        comptime fork: Fork,
        account: *Account,
    ) Error!void {
        if (account.self_destructed) {
            @branchHint(.cold);
            try state.touch(account);
            return;
        }
        if (account.touched) return;
        if (fork.at_least(.spurious_dragon) and account.info.is_empty()) {
            if (account.in_database or account.dirty) state.destroy(account);
        } else {
            account.in_database = true;
            account.dirty = true;
        }
    }

    pub fn is_warm(state: *State, address: Address) bool {
        if (state.static_warm.contains_ptr(&address)) return true;
        if (state.is_listed_account(address)) return true;
        const account = state.accounts.getPtr(address) orelse return false;
        return account.warm_tx == state.tx_id;
    }

    /// Whether a slot of `account` is warm in the current transaction, without loading it.
    pub fn is_slot_warm(state: *State, account: *const Account, slot: u256) bool {
        if (state.is_listed(account.address, slot)) return true;
        const key = StorageKey{ .address = account.address, .slot = slot };
        const cached = state.slots.getPtr(key) orelse return false;
        return cached.warm_tx == state.tx_id;
    }

    pub fn code(state: *State, account: *Account) Error![]const u8 {
        if (account.info.code) |bytes| return bytes;
        const bytes: []const u8 = if (account.info.has_code())
            try state.database.code_by_hash(account.info.code_hash)
        else
            &.{};
        account.info.code = bytes;
        return bytes;
    }

    pub inline fn touch(state: *State, account: *Account) Error!void {
        if (account.touched) return;
        try state.record(.account_touched, @intFromPtr(account), 0, 0);
        state.finalize_end = state.journal_len;
        account.touched = true;
    }

    /// Touch a guaranteed non-empty sender before checkpoint 0 without a journal entry.
    pub inline fn touch_tx_sender(state: *State, account: *Account) void {
        assert(!account.touched);
        assert(!account.info.is_empty());
        assert(state.tx_sender_touched == null);
        account.touched = true;
        state.tx_sender_touched = account;
    }

    /// Touch a guaranteed non-empty, in-database top-level callee without a journal entry.
    pub inline fn touch_top_callee(state: *State, account: *Account) void {
        assert(!account.touched);
        assert(account.in_database);
        assert(!account.info.is_empty());
        assert(state.top_callee_touched == null);
        account.touched = true;
        state.top_callee_touched = account;
    }

    pub inline fn clear_top_callee_touched(state: *State) void {
        if (state.top_callee_touched) |callee| {
            callee.touched = false;
            state.top_callee_touched = null;
        }
    }

    pub fn set_balance(state: *State, account: *Account, balance: u256) Error!void {
        try state.record(.balance, @intFromPtr(account), account.info.balance, 0);
        account.info.balance = balance;
        account.dirty = true;
    }

    pub fn set_nonce(state: *State, account: *Account, nonce: u64) Error!void {
        try state.record(.nonce, @intFromPtr(account), 0, account.info.nonce);
        account.info.nonce = nonce;
        account.dirty = true;
    }

    /// Move `value` wei. Returns false (and changes nothing) if `from` cannot pay.
    pub fn transfer(state: *State, from: *Account, to: *Account, value: u256) Error!bool {
        if (value == 0) {
            try state.touch(from);
            try state.touch(to);
            return true;
        }
        if (from.info.balance < value) return false;
        try state.touch(from);
        try state.touch(to);
        if (from == to) return true;
        try state.set_balance(from, from.info.balance - value);
        // Total supply is far below 2^256, so the receiving balance cannot overflow.
        try state.set_balance(to, to.info.balance + value);
        return true;
    }

    /// Mark `account` as created by CREATE/CREATE2 in this transaction: fresh storage,
    /// EIP-6780 "created in same transaction", and nonce 1 from Spurious Dragon.
    pub fn create_account(state: *State, account: *Account, comptime fork: Fork) Error!void {
        assert(!account.info.has_code());
        const extra = @as(u64, account.created_tx) | (@as(u64, account.storage_epoch) << 32);
        try state.record(.account_created, @intFromPtr(account), 0, extra);
        account.created_tx = state.tx_id;
        account.storage_epoch = state.next_epoch(account);
        state.bump_hot_epoch();
        account.dirty = true;
        try state.touch(account);
        if (fork.at_least(.spurious_dragon)) try state.set_nonce(account, 1);
    }

    fn next_epoch(state: *const State, account: *const Account) u32 {
        _ = state;
        assert(account.storage_epoch < std.math.maxInt(u32));
        return account.storage_epoch + 1;
    }

    /// Store deployed code for a contract created in this transaction.
    pub fn set_code(state: *State, account: *Account, bytes: []const u8) Error!void {
        assert(!account.info.has_code());
        const stored = try state.store_code(bytes);
        try state.record(.code_set, @intFromPtr(account), 0, 0);
        account.info.code = stored;
        account.info.code_hash = primitives.keccak256(stored);
        account.dirty = true;
    }

    /// Journaled overwrite of existing code (EIP-8130 delegation installs, which may
    /// replace an earlier delegation indicator or clear it).
    pub fn replace_code(state: *State, account: *Account, bytes: []const u8) Error!void {
        const previous = try state.code(account);
        const previous_pointer: u64 = if (previous.len == 0) 0 else @intFromPtr(previous.ptr);
        const previous_hash = primitives.b256_to_u256(account.info.code_hash);
        const target = @intFromPtr(account);
        try state.record(.code_restore_pointer, target, previous_hash, previous_pointer);
        try state.record(.code_restore_length, @intFromPtr(account), 0, previous.len);
        try state.set_code_unjournaled(account, bytes);
        assert(account.info.code.?.len == bytes.len);
    }

    /// Set code outside the journal (EIP-7702 delegations at transaction start).
    pub fn set_code_unjournaled(state: *State, account: *Account, bytes: []const u8) Error!void {
        const stored = try state.store_code(bytes);
        account.info.code = stored;
        account.info.code_hash = if (stored.len == 0)
            primitives.keccak_empty
        else
            primitives.keccak256(stored);
        account.dirty = true;
    }

    fn store_code(state: *State, bytes: []const u8) Error![]const u8 {
        if (state.code_store.len - state.code_store_len < bytes.len) return error.StateFull;
        const stored = state.code_store[state.code_store_len..][0..bytes.len];
        @memcpy(stored, bytes);
        state.code_store_len += @intCast(bytes.len);
        return stored;
    }

    pub const SelfDestruct = struct {
        had_value: bool,
        target_empty: bool,
        target_cold: bool,
        previously_destroyed: bool,
        /// Whether the account is destroyed (before Cancun, or created in the transaction).
        destroys: bool,
        /// The target's access (`unsee` it when the instruction then fails).
        target_access: Access,
    };

    /// SELFDESTRUCT `address` sending its balance to `target`. From Cancun (EIP-6780)
    /// the account is only destroyed when it was created in this transaction.
    pub fn self_destruct(
        state: *State,
        comptime fork: Fork,
        address: Address,
        target: Address,
    ) Error!SelfDestruct {
        const target_access = try state.access(target);
        const target_account = target_access.account;
        const account = try state.load(address);
        const balance = account.info.balance;
        const result = SelfDestruct{
            .had_value = balance != 0,
            .target_empty = target_account.is_empty_for(fork),
            .target_cold = target_access.is_cold,
            .previously_destroyed = account.self_destructed,
            .destroys = fork.before(.cancun) or account.created_tx == state.tx_id,
            .target_access = target_access,
        };
        const destroys = result.destroys;
        if (account != target_account) {
            try state.touch(target_account);
            try state.set_balance(target_account, target_account.info.balance + balance);
        }
        if (destroys or account != target_account) try state.set_balance(account, 0);
        if (destroys and !account.self_destructed) {
            try state.record(.self_destructed, @intFromPtr(account), 0, 0);
            state.finalize_end = state.journal_len;
            account.self_destructed = true;
        }
        try state.touch(account);
        return result;
    }

    // ---------------------------------------------------------------- storage

    /// The cached slot for the current incarnation and transaction. Does not warm. Sets
    /// `stamped` to whether the transaction had already read the slot (`original_tx`).
    fn slot_for(state: *State, account: *Account, slot: u256, stamped: *bool) Error!*Slot {
        stamped.* = false;
        const hot = &state.hot_slots[hot_slot_index(account, slot)];
        if (hot.epoch == state.hot_epoch and hot.account == @intFromPtr(account) and
            @as(u256, @bitCast(hot.key)) == slot)
        {
            const cached = hot.slot.?;
            assert(cached.epoch == account.storage_epoch);
            assert(cached.original_tx == state.tx_id);
            stamped.* = true;
            return cached;
        }
        return state.slot_for_uncached(account, slot, stamped);
    }

    fn slot_for_uncached(
        state: *State,
        account: *Account,
        slot: u256,
        stamped: *bool,
    ) Error!*Slot {
        stamped.* = false;
        const key = StorageKey{ .address = account.address, .slot = slot };
        if (state.slots.count() < state.limits.slots_max) {
            const entry = state.slots.getOrPutAssumeCapacity(key);
            if (entry.found_existing) {
                const cached = entry.value_ptr;
                stamped.* = cached.original_tx == state.tx_id;
                if (cached.epoch != account.storage_epoch) {
                    try state.reincarnate(account, cached, slot);
                } else if (cached.original_tx != state.tx_id) {
                    cached.original = cached.present;
                    cached.original_tx = state.tx_id;
                }
                return cached;
            }
            errdefer _ = state.slots.remove(key);
            const value = if (account.storage_epoch == 0)
                try state.database.storage(account.address, slot)
            else
                0;
            const index = state.slots.count() - 1;
            state.slot_list[index] = .{ .key = entry.key_ptr, .slot = entry.value_ptr };
            entry.value_ptr.* = .{
                .present = value,
                .original = value,
                .original_tx = state.tx_id,
                .epoch = account.storage_epoch,
            };
            return entry.value_ptr;
        }
        const cached = state.slots.getPtr(key) orelse return error.StateFull;
        stamped.* = cached.original_tx == state.tx_id;
        if (cached.epoch != account.storage_epoch) {
            try state.reincarnate(account, cached, slot);
        } else if (cached.original_tx != state.tx_id) {
            cached.original = cached.present;
            cached.original_tx = state.tx_id;
        }
        return cached;
    }

    /// Re-read a slot cached for another storage incarnation. Journaled, because
    /// reverting a creation restores the older incarnation.
    fn reincarnate(state: *State, account: *Account, slot: *Slot, key_slot: u256) Error!void {
        const extra = @as(u64, slot.original_tx) | (@as(u64, slot.epoch) << 32);
        try state.record(.slot_incarnation, @intFromPtr(slot), slot.original, extra);
        try state.record(.slot_value, @intFromPtr(slot), slot.present, 0);
        const value = if (account.storage_epoch == 0)
            try state.database.storage(account.address, key_slot)
        else
            0;
        slot.present = value;
        slot.original = value;
        slot.original_tx = state.tx_id;
        slot.epoch = account.storage_epoch;
    }

    /// Present value of a slot without warming it, for system reads (OP L1Block fees).
    /// The account stays unseen and the slot unstamped (`original_tx`), so neither counts
    /// as read by the transaction; the value is the transaction's start value either way.
    pub fn storage_value(state: *State, address: Address, slot: u256) Error!u256 {
        const account = try state.load_unseen(address);
        const key = StorageKey{ .address = address, .slot = slot };
        if (state.slots.getPtr(key)) |cached| {
            if (cached.epoch == account.storage_epoch) return cached.present;
        }
        var stamped: bool = undefined;
        const cached = try state.slot_for(account, slot, &stamped);
        assert(cached.epoch == account.storage_epoch);
        assert(cached.original == cached.present);
        // No transaction has id 0: the next read in the transaction stamps it.
        cached.original_tx = 0;
        return cached.present;
    }

    pub const SlotAccess = struct {
        slot: *Slot,
        is_cold: bool,
        /// The transaction had read the slot before this access.
        stamped: bool = true,
    };

    /// Load and warm a storage slot of `account`.
    pub fn storage_access(state: *State, account: *Account, slot: u256) Error!SlotAccess {
        var stamped: bool = undefined;
        const cached = try state.slot_for(account, slot, &stamped);
        return state.finish_storage_access(account, slot, cached, stamped);
    }

    /// Load and warm a storage slot after the caller already missed `hot_slots`.
    pub fn storage_access_uncached(state: *State, account: *Account, slot: u256) Error!SlotAccess {
        var stamped: bool = undefined;
        const cached = try state.slot_for_uncached(account, slot, &stamped);
        return state.finish_storage_access(account, slot, cached, stamped);
    }

    inline fn finish_storage_access(
        state: *State,
        account: *Account,
        slot: u256,
        cached: *Slot,
        stamped: bool,
    ) Error!SlotAccess {
        const is_cold = cached.warm_tx != state.tx_id and
            !state.is_listed(account.address, slot);
        if (is_cold) {
            try state.record(.slot_warmed, @intFromPtr(cached), 0, 0);
            cached.warm_tx = state.tx_id;
        } else if (cached.warm_tx != state.tx_id) {
            cached.warm_tx = state.tx_id;
        }
        state.cache_hot_slot(account, slot, cached);
        return .{ .slot = cached, .is_cold = is_cold, .stamped = stamped };
    }

    /// Direct-mapped hot slot cache lookup only (zero hash-map probe on cold misses).
    pub inline fn hot_slot_value(state: *const State, account: *const Account, slot: u256) ?u256 {
        const hot = &state.hot_slots[hot_slot_index(account, slot)];
        if (hot.epoch == state.hot_epoch and hot.account == @intFromPtr(account) and
            @as(u256, @bitCast(hot.key)) == slot)
        {
            const cached = hot.slot.?;
            assert(cached.epoch == account.storage_epoch);
            assert(cached.warm_tx == state.tx_id);
            assert(cached.original_tx == state.tx_id);
            return cached.present;
        }
        return null;
    }

    /// Fast path for Berlin+ SLOAD: returns the cached value when already warm and stamped
    /// for the current incarnation and transaction (one hash-map lookup, zero journal work).
    pub inline fn warm_slot_value(state: *State, account: *const Account, slot: u256) ?u256 {
        if (state.hot_slot_value(account, slot)) |val| return val;
        const key = StorageKey{ .address = account.address, .slot = slot };
        const cached = state.slots.getPtr(key) orelse return null;
        if (cached.epoch == account.storage_epoch and
            cached.warm_tx == state.tx_id and
            cached.original_tx == state.tx_id)
        {
            state.cache_hot_slot(account, slot, cached);
            return cached.present;
        }
        return null;
    }

    /// Leaf fast path for Berlin+ warm SSTORE (noop or already-journaled dirty non-zero
    /// overwrite, 100 gas, 0 refund). Never calls `record` and never fails.
    pub inline fn warm_sstore_leaf(
        state: *State,
        account: *Account,
        slot_key: u256,
        value: u256,
    ) bool {
        const hot = &state.hot_slots[hot_slot_index(account, slot_key)];
        if (hot.epoch != state.hot_epoch or hot.account != @intFromPtr(account) or
            @as(u256, @bitCast(hot.key)) != slot_key)
        {
            return false;
        }
        const cached = hot.slot.?;
        assert(cached.epoch == account.storage_epoch);
        assert(cached.warm_tx == state.tx_id);
        assert(cached.original_tx == state.tx_id);
        if (cached.present == value) return true;
        if (cached.present == cached.original or cached.present == 0 or
            value == 0 or value == cached.original or
            cached.journal_epoch != state.checkpoint_epoch)
        {
            return false;
        }
        cached.present = value;
        cached.dirty = true;
        account.dirty = true;
        return true;
    }

    /// Fast path for Berlin+ warm SSTORE (noop or dirty non-zero overwrite, 100 gas, 0 refund).
    /// Checks the direct-mapped hot slot cache so cold writes pay zero extra hash-map probes.
    pub inline fn warm_sstore_dirty(
        state: *State,
        account: *Account,
        slot_key: u256,
        value: u256,
    ) Error!bool {
        const hot = &state.hot_slots[hot_slot_index(account, slot_key)];
        if (hot.epoch != state.hot_epoch or hot.account != @intFromPtr(account) or
            @as(u256, @bitCast(hot.key)) != slot_key)
        {
            return false;
        }
        const cached = hot.slot.?;
        assert(cached.epoch == account.storage_epoch);
        assert(cached.warm_tx == state.tx_id);
        assert(cached.original_tx == state.tx_id);
        if (cached.present == value) return true;
        if (cached.present == cached.original or cached.present == 0 or
            value == 0 or value == cached.original)
        {
            return false;
        }
        if (cached.journal_epoch != state.checkpoint_epoch) {
            try state.record(.slot_value, @intFromPtr(cached), cached.present, 0);
            cached.journal_epoch = state.checkpoint_epoch;
        }
        cached.present = value;
        cached.dirty = true;
        account.dirty = true;
        return true;
    }

    /// Takes back the transaction's first read of a slot whose instruction then failed
    /// (an SSTORE out of gas): Nethermind's prestateTracer drops the slot. Execution is
    /// unaffected: nothing was written, so the next read restamps the same original.
    pub fn unstamp_slot(state: *State, slot_access: SlotAccess) void {
        assert(slot_access.slot.original_tx == state.tx_id);
        if (slot_access.stamped) return;
        assert(slot_access.slot.original == slot_access.slot.present);
        // No transaction has id 0, as in `storage_value`.
        slot_access.slot.original_tx = 0;
        state.bump_hot_epoch();
    }

    pub fn storage_write(state: *State, account: *Account, slot: *Slot, value: u256) Error!void {
        if (slot.present == value) return;
        try state.record(.slot_value, @intFromPtr(slot), slot.present, 0);
        slot.journal_epoch = state.checkpoint_epoch;
        slot.present = value;
        slot.dirty = true;
        account.dirty = true;
    }

    pub fn transient_load(state: *State, address: Address, slot: u256) u256 {
        return state.transient.get(.{ .address = address, .slot = slot }) orelse 0;
    }

    pub fn transient_store(state: *State, address: Address, slot: u256, value: u256) Error!void {
        const key = StorageKey{ .address = address, .slot = slot };
        const existing = state.transient.getPtr(key);
        if (existing == null and value == 0) return;
        const pointer = existing orelse blk: {
            if (state.transient.count() >= state.limits.transient_slots_max) {
                return error.StateFull;
            }
            const entry = state.transient.getOrPutAssumeCapacity(key);
            assert(!entry.found_existing);
            entry.value_ptr.* = 0;
            // Saturates one past the list: too many keys, `clear_transient` clears it all.
            if (state.transient_keys_len < transient_keys_max) {
                state.transient_keys[state.transient_keys_len] = key;
            }
            state.transient_keys_len = @min(state.transient_keys_len + 1, transient_keys_max + 1);
            break :blk entry.value_ptr;
        };
        try state.record(.transient, @intFromPtr(pointer), pointer.*, 0);
        pointer.* = value;
    }

    // ---------------------------------------------------------------- logs

    pub fn log(
        state: *State,
        address: Address,
        topics: []const B256,
        data: []const u8,
    ) Error!void {
        assert(topics.len <= 4);
        if (state.logs_len == state.logs.len) return error.StateFull;
        if (state.log_data.len - state.log_data_len < data.len) return error.StateFull;
        const stored = state.log_data[state.log_data_len..][0..data.len];
        @memcpy(stored, data);
        state.log_data_len += @intCast(data.len);
        var entry = Log{
            .address = address,
            .topics = undefined,
            .topic_count = @intCast(topics.len),
            .data = stored,
        };
        @memcpy(entry.topics[0..topics.len], topics);
        state.logs[state.logs_len] = entry;
        state.logs_len += 1;
    }

    pub fn transaction_logs(state: *const State) []const Log {
        return state.logs[0..state.logs_len];
    }

    // ---------------------------------------------------------------- finalize

    /// End-of-transaction rules: destroy self-destructed accounts, clear touched empty
    /// accounts (EIP-161) or persist touched ones (pre-Spurious Dragon).
    pub fn finalize_transaction(state: *State, comptime fork: Fork) void {
        assert(state.finalize_end <= state.journal_len);
        if (state.tx_sender_touched) |sender| {
            sender.touched = false;
            if (!sender.self_destructed) {
                sender.in_database = true;
                sender.dirty = true;
            }
            state.tx_sender_touched = null;
        }
        if (state.top_callee_touched) |callee| {
            callee.touched = false;
            if (!callee.self_destructed) {
                callee.in_database = true;
                callee.dirty = true;
            }
            state.top_callee_touched = null;
        }
        if (state.finalize_end != 0) state.finalize_journal(fork);
        state.journal_len = 0;
        state.finalize_end = 0;
    }

    noinline fn finalize_journal(state: *State, comptime fork: Fork) void {
        @branchHint(.cold);
        for (state.journal[0..state.finalize_end]) |entry| {
            switch (entry.kind) {
                .self_destructed => {
                    @branchHint(.cold);
                    account_at(entry).destroyed_tx = state.tx_id;
                    state.destroy(account_at(entry));
                },
                .account_touched => {
                    const account = account_at(entry);
                    account.touched = false;
                    if (account.self_destructed) continue;
                    if (fork.at_least(.spurious_dragon) and account.info.is_empty()) {
                        if (account.in_database or account.dirty) state.destroy(account);
                    } else {
                        account.in_database = true;
                        account.dirty = true;
                    }
                },
                else => {},
            }
        }
    }

    noinline fn destroy(state: *State, account: *Account) void {
        @branchHint(.cold);
        account.info = .{ .code = &.{} };
        account.self_destructed = false;
        account.touched = false;
        account.in_database = false;
        account.dirty = true;
        account.storage_cleared = true;
        account.storage_epoch = state.next_epoch(account);
    }

    pub fn block_hash(state: *State, number: u64) Error!B256 {
        return state.database.block_hash(number);
    }
};

test "state: static warm set by address" {
    const natives = [_]Address{@splat(0x42)};
    const warm = StaticWarm{ .precompiles = 0b110, .p256 = true, .natives = &natives };
    var address: Address = @splat(0);
    try std.testing.expect(!warm.contains(address));
    address[19] = 1;
    try std.testing.expect(warm.contains(address));
    address[19] = 3;
    try std.testing.expect(!warm.contains(address));
    address[18] = 1;
    address[19] = 0;
    try std.testing.expect(warm.contains(address)); // 0x100.
    address[0] = 1;
    try std.testing.expect(!warm.contains(address)); // Not a small address.
    try std.testing.expect(warm.contains(natives[0]));
    const empty = StaticWarm{};
    try std.testing.expect(!empty.contains(natives[0]));
}

test "state: entry is compact" {
    try std.testing.expect(@sizeOf(Entry) <= 64);
}

test "state: storage key context agrees with byte equality and spreads keys" {
    var prng = std.Random.DefaultPrng.init(0x5107);
    const context = StorageKeyContext{};
    var buckets: [64]u32 = @splat(0);
    var iteration: u32 = 0;
    while (iteration < 4096) : (iteration += 1) {
        var address: Address = undefined;
        prng.random().bytes(&address);
        const key = StorageKey{ .address = address, .slot = prng.random().int(u256) };
        var other = key;
        switch (prng.random().uintLessThan(u8, 3)) {
            0 => {},
            1 => other.address[prng.random().uintLessThan(usize, 20)] +%= 1,
            else => other.slot +%= @as(u256, 1) << prng.random().int(u8),
        }
        const same = std.mem.eql(u8, &key.address, &other.address) and key.slot == other.slot;
        try std.testing.expectEqual(same, context.eql(key, other));
        if (same) try std.testing.expectEqual(context.hash(key), context.hash(other));
        // Sequential slots of one contract (the common layout) must not cluster.
        const sequential = StorageKey{ .address = address, .slot = iteration };
        buckets[context.hash(sequential) >> 58] += 1;
    }
    for (buckets) |count| try std.testing.expect(count > 16 and count < 128);
}
