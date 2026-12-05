//! EEST and ethereum/tests `BlockchainTests` runner (`zig build blockchaintest -- <dir>`).
//!
//! Executes full Ethereum L1 blocks (RLP decoding, parent-child header validation, body root
//! validation, EVM execution, pre-Byzantium receipt roots, pre-merge rewards, EIP-4895/4788/2935
//! /6110/7002/7251/7685/7934, fork transitions, BPO blob schedules, `expectException`, reorgs,
//! `lastblockhash`, and `postState` verification) over `StateDb` + `Executor`.

const std = @import("std");
const assert = std.debug.assert;
const primitives = @import("../../common/primitives/root.zig");
const consensus = @import("../../common/consensus/root.zig");
const chainspec = @import("../chainspec/root.zig");
const evm = @import("../evm/root.zig");
const payload = @import("../payload/root.zig");
const state_db = @import("state_db.zig");
const executor_module = @import("executor.zig");
const l1_rules = @import("executor_l1.zig");
const chain_module = @import("chain.zig");

const B256 = primitives.B256;
const Header = consensus.Header;
const Block = consensus.Block;
const ChainSpec = chainspec.ChainSpec;
const BlobParams = chainspec.BlobParams;
const StateDb = state_db.StateDb;
const Executor = executor_module.Executor;
const Value = std.json.Value;
const state_test = evm.state_test;

pub const Options = struct {
    network_filter: ?[]const u8 = null,
    name_filter: ?[]const u8 = null,
};

pub const Summary = struct {
    passed: u32 = 0,
    failed: u32 = 0,
    skipped: u32 = 0,

    pub fn add(summary: *Summary, other: Summary) void {
        summary.passed += other.passed;
        summary.failed += other.failed;
        summary.skipped += other.skipped;
    }
};

pub const Failure = struct {
    name: []const u8,
    network: []const u8,
    reason: []const u8,
};

pub const Runner = struct {
    db: *StateDb,
    executor: *Executor,
    spec: ChainSpec = ChainSpec.presets.ethereum_mainnet,
    on_failure: ?*const fn (context: *anyopaque, failure: Failure) void = null,
    context: *anyopaque = undefined,
};

pub const Error = error{
    InvalidFixture,
    OutOfMemory,
} || std.json.ParseError(std.json.Scanner);

const AcceptedBlock = struct {
    hash: B256,
    header: Header,
    raw_rlp: []const u8,
    parent_index: ?usize,
    total_difficulty: u256,
};

/// Runs every blockchain test case in one JSON fixture file.
pub fn run_file(
    runner: *Runner,
    gpa: std.mem.Allocator,
    json_bytes: []const u8,
    options: Options,
) Error!Summary {
    assert(runner.executor.backend.context == @as(*anyopaque, @ptrCast(runner.db)));
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const root = try std.json.parseFromSliceLeaky(Value, arena, json_bytes, .{});
    if (root != .object) return error.InvalidFixture;

    var summary = Summary{};
    var it = root.object.iterator();
    while (it.next()) |entry| {
        const name = entry.key_ptr.*;
        if (options.name_filter) |filter| {
            if (std.mem.indexOf(u8, name, filter) == null) continue;
        }
        const fixture = entry.value_ptr.*;
        const net_val = state_test.field(fixture, "network") orelse return error.InvalidFixture;
        if (net_val != .string) return error.InvalidFixture;
        const network = net_val.string;
        if (options.network_filter) |only| {
            if (!std.mem.eql(u8, network, only)) continue;
        }
        const spec = build_spec(network, state_test.field(fixture, "config")) orelse {
            summary.skipped += 1;
            continue;
        };
        const reason: ?[]const u8 = run_case(runner, arena, &spec, fixture) catch |err|
            @as([]const u8, std.fmt.allocPrint(
                arena,
                "internal error: {t}",
                .{err},
            ) catch "internal error");
        if (reason) |msg| {
            summary.failed += 1;
            if (runner.on_failure) |report| report(runner.context, .{
                .name = name,
                .network = network,
                .reason = msg,
            });
        } else {
            summary.passed += 1;
        }
    }
    return summary;
}

fn run_case(
    runner: *Runner,
    arena: std.mem.Allocator,
    spec: *const ChainSpec,
    fixture: Value,
) !?[]const u8 {
    runner.spec = spec.*;
    runner.executor.spec = &runner.spec;

    const pre = state_test.field(fixture, "pre") orelse return error.InvalidFixture;
    const genesis = try decode_genesis_header(arena, fixture);
    const genesis_hash = genesis.hash();

    try reset_to_genesis(runner.db, arena, pre, &genesis, genesis_hash);

    var accepted: std.ArrayList(AcceptedBlock) = .empty;
    try accepted.append(arena, .{
        .hash = genesis_hash,
        .header = genesis,
        .raw_rlp = &.{},
        .parent_index = null,
        .total_difficulty = genesis.difficulty,
    });
    var head_index: usize = 0;

    const blocks_val = state_test.field(fixture, "blocks") orelse return error.InvalidFixture;
    if (blocks_val != .array) return error.InvalidFixture;
    for (blocks_val.array.items, 0..) |block_json, block_idx| {
        const expected_exc = optional_string(block_json, "expectException");
        const rlp_hex = optional_string(block_json, "rlp") orelse {
            if (expected_exc != null) continue;
            return try std.fmt.allocPrint(arena, "block {d}: missing rlp", .{block_idx});
        };
        const raw_rlp = decode_hex_alloc(arena, rlp_hex) catch {
            if (expected_exc != null) continue;
            return try std.fmt.allocPrint(arena, "block {d}: invalid hex rlp", .{block_idx});
        };
        const step = apply_one_block(
            runner,
            arena,
            pre,
            &accepted,
            &head_index,
            raw_rlp,
        );
        if (step) |_| {
            if (expected_exc) |exc| {
                return try std.fmt.allocPrint(
                    arena,
                    "block {d}: expected {s}, but succeeded",
                    .{ block_idx, exc },
                );
            }
        } else |err| {
            if (expected_exc == null) {
                return try std.fmt.allocPrint(
                    arena,
                    "block {d}: unexpected failure {t}",
                    .{ block_idx, err },
                );
            }
        }
    }

    return verify_post_conditions(runner.db, arena, fixture, &accepted.items[head_index]);
}

const BlockApplyError = error{
    InvalidRlp,
    UnknownParent,
    GasUsedMismatch,
    LogsBloomMismatch,
    ReceiptsRootMismatch,
    StateRootMismatch,
    BlobGasUsedMismatch,
    RequestsHashMismatch,
    OutOfMemory,
} || l1_rules.HeaderValidationError || executor_module.Error || state_db.Error;

fn apply_one_block(
    runner: *Runner,
    arena: std.mem.Allocator,
    pre: Value,
    accepted: *std.ArrayList(AcceptedBlock),
    head_index: *usize,
    raw_rlp: []const u8,
) BlockApplyError!void {
    const block = Block.decode(raw_rlp) catch return error.InvalidRlp;
    const head = accepted.items[head_index.*];
    const on_head = block.header.parent_hash.eql(head.hash);
    const parent_idx = if (on_head)
        head_index.*
    else
        find_accepted(accepted.items, block.header.parent_hash) orelse return error.UnknownParent;

    if (!on_head) {
        try rebuild_branch(runner, arena, pre, accepted.items, parent_idx);
    }
    errdefer if (!on_head) {
        rebuild_branch(runner, arena, pre, accepted.items, head_index.*) catch {};
    };

    const parent = accepted.items[parent_idx];
    try execute_and_check(runner, arena, &parent.header, parent.hash, &block, raw_rlp.len);

    const new_hash = block.header.hash();
    const new_td = parent.total_difficulty +| block.header.difficulty;
    const new_idx = accepted.items.len;
    try accepted.append(arena, .{
        .hash = new_hash,
        .header = block.header,
        .raw_rlp = raw_rlp,
        .parent_index = parent_idx,
        .total_difficulty = new_td,
    });

    const beats_head = on_head or is_better_head(&runner.spec, &block.header, new_td, &head);
    if (beats_head) {
        head_index.* = new_idx;
        runner.db.set_block_hash(block.header.number, new_hash.bytes);
    } else {
        try rebuild_branch(runner, arena, pre, accepted.items, head_index.*);
    }
}

fn is_better_head(
    spec: *const ChainSpec,
    child: *const Header,
    child_td: u256,
    head: *const AcceptedBlock,
) bool {
    const fork = spec.spec_at_block(child.number, child.timestamp);
    if (@backingInt(fork) >= @backingInt(chainspec.Spec.paris)) {
        return child.number > head.header.number;
    }
    return child_td > head.total_difficulty;
}

fn execute_and_check(
    runner: *Runner,
    arena: std.mem.Allocator,
    parent: *const Header,
    parent_hash: B256,
    block: *const Block,
    raw_rlp_len: usize,
) BlockApplyError!void {
    try l1_rules.validate_header(&runner.spec, parent, parent_hash, &block.header, raw_rlp_len);

    const tx_count = block.body.transactions.count;
    const wd_count: usize = if (block.body.withdrawals) |w| w.count else 0;
    const scratch_items = try arena.alloc([]const u8, @max(@max(tx_count, wd_count), 1));
    const scratch_bytes = try arena.alloc(u8, raw_rlp_len + tx_count * 64 + wd_count * 64 + 1024);
    const scratch: consensus.block.RootScratch = .{
        .bytes = scratch_bytes,
        .items = scratch_items,
    };
    try l1_rules.validate_block_body(&runner.spec, block, scratch);

    const txs = try extract_transactions(arena, block.body.transactions, raw_rlp_len);
    const withdrawals = try extract_withdrawals(arena, block.body.withdrawals);
    const ommers = try extract_ommers(arena, block.body.ommers);

    var env = chain_module.env_of(&block.header);
    env.ommers = ommers;
    const executed = try runner.executor.execute_block(&env, txs, withdrawals);

    verify_executed(&block.header, &executed) catch |err| {
        try runner.db.rollback();
        return err;
    };
}

fn verify_executed(
    header: *const Header,
    executed: *const executor_module.Executed,
) BlockApplyError!void {
    if (executed.gas_used != header.gas_used) return error.GasUsedMismatch;
    if (!executed.logs_bloom.eql(header.logs_bloom)) return error.LogsBloomMismatch;
    if (!std.mem.eql(u8, &executed.receipts_root, &header.receipts_root.bytes)) {
        return error.ReceiptsRootMismatch;
    }
    if (!std.mem.eql(u8, &executed.state_root, &header.state_root.bytes)) {
        return error.StateRootMismatch;
    }
    if (header.blob_gas_used) |expected_blob| {
        if (executed.blob_gas_used != expected_blob) return error.BlobGasUsedMismatch;
    }
    if (header.requests_hash) |expected_req| {
        const actual_req = consensus.block.requests_hash(executed.requests);
        if (!actual_req.eql(expected_req)) return error.RequestsHashMismatch;
    }
}

fn rebuild_branch(
    runner: *Runner,
    arena: std.mem.Allocator,
    pre: Value,
    accepted: []const AcceptedBlock,
    target_idx: usize,
) BlockApplyError!void {
    var path: std.ArrayList(usize) = .empty;
    var cur: ?usize = target_idx;
    while (cur) |idx| {
        try path.append(arena, idx);
        cur = accepted[idx].parent_index;
    }
    const genesis = accepted[0];
    reset_to_genesis(runner.db, arena, pre, &genesis.header, genesis.hash) catch
        return error.InvalidRlp;

    var i = path.items.len;
    while (i > 1) {
        i -= 1;
        const idx = path.items[i - 1];
        const parent = accepted[accepted[idx].parent_index.?];
        const block = Block.decode(accepted[idx].raw_rlp) catch return error.InvalidRlp;
        try execute_and_check(
            runner,
            arena,
            &parent.header,
            parent.hash,
            &block,
            accepted[idx].raw_rlp.len,
        );
        runner.db.set_block_hash(block.header.number, accepted[idx].hash.bytes);
    }
}

fn find_accepted(accepted: []const AcceptedBlock, hash: B256) ?usize {
    for (accepted, 0..) |entry, idx| {
        if (entry.hash.eql(hash)) return idx;
    }
    return null;
}

fn extract_transactions(
    arena: std.mem.Allocator,
    txs: consensus.block.Transactions,
    hint_bytes: usize,
) error{OutOfMemory}![]const []const u8 {
    if (txs.count == 0) return &.{};
    const out = try arena.alloc([]const u8, txs.count);
    const buf = try arena.alloc(u8, hint_bytes + txs.count * 64 + 1024);
    var pos: usize = 0;
    var it = txs.iterator();
    var idx: usize = 0;
    while (it.next()) |env| : (idx += 1) {
        const encoded = env.encode_to(buf[pos..]);
        out[idx] = encoded;
        pos += encoded.len;
    }
    assert(idx == txs.count);
    return out;
}

fn extract_withdrawals(
    arena: std.mem.Allocator,
    list: ?consensus.block.Withdrawals,
) error{OutOfMemory}!?[]const payload.Withdrawal {
    const wds = list orelse return null;
    if (wds.count == 0) return &.{};
    const out = try arena.alloc(payload.Withdrawal, wds.count);
    var it = wds.iterator();
    var idx: usize = 0;
    while (it.next()) |w| : (idx += 1) {
        out[idx] = .{
            .index = w.index,
            .validator_index = w.validator_index,
            .address = w.address,
            .amount_gwei = w.amount,
        };
    }
    assert(idx == wds.count);
    return out;
}

fn extract_ommers(
    arena: std.mem.Allocator,
    list: consensus.block.Ommers,
) error{OutOfMemory}![]const l1_rules.Ommer {
    if (list.count == 0) return &.{};
    const out = try arena.alloc(l1_rules.Ommer, list.count);
    var it = list.iterator();
    var idx: usize = 0;
    while (it.next()) |ommer| : (idx += 1) {
        out[idx] = .{ .beneficiary = ommer.beneficiary.bytes, .number = ommer.number };
    }
    assert(idx == list.count);
    return out;
}

fn reset_to_genesis(
    db: *StateDb,
    arena: std.mem.Allocator,
    pre: Value,
    genesis: *const Header,
    genesis_hash: B256,
) !void {
    db.clear();
    if (pre != .object) return error.InvalidFixture;
    var accounts = pre.object.iterator();
    while (accounts.next()) |entry| {
        const address = try parse_address(entry.key_ptr.*);
        const acc = entry.value_ptr.*;
        if (acc != .object) return error.InvalidFixture;
        const balance = try parse_field_u256(acc, "balance");
        const nonce = try parse_field_u64(acc, "nonce");
        const code_hex = optional_string(acc, "code") orelse "";
        const code = try decode_hex_alloc(arena, code_hex);
        try db.put_account(address, balance, nonce, code);
        if (state_test.field(acc, "storage")) |storage| {
            if (storage != .object) return error.InvalidFixture;
            var slots = storage.object.iterator();
            while (slots.next()) |slot_entry| {
                const slot = try state_test.parse_u256(slot_entry.key_ptr.*);
                if (slot_entry.value_ptr.* != .string) return error.InvalidFixture;
                const val = try state_test.parse_u256(slot_entry.value_ptr.string);
                if (val != 0) try db.put_storage(address, slot, val);
            }
        }
    }
    db.set_block_hash(genesis.number, genesis_hash.bytes);
}

fn verify_post_conditions(
    db: *StateDb,
    arena: std.mem.Allocator,
    fixture: Value,
    head: *const AcceptedBlock,
) !?[]const u8 {
    if (optional_string(fixture, "lastblockhash")) |want_hex| {
        const want_hash = try parse_b256(want_hex);
        if (!head.hash.eql(want_hash)) {
            return try std.fmt.allocPrint(
                arena,
                "lastblockhash mismatch: got {x} want {x}",
                .{ head.hash.bytes, want_hash.bytes },
            );
        }
    }
    const actual_root = try db.root();
    if (!std.mem.eql(u8, &actual_root, &head.header.state_root.bytes)) {
        return try std.fmt.allocPrint(
            arena,
            "head state_root mismatch: got {x} want {x}",
            .{ actual_root, head.header.state_root.bytes },
        );
    }
    const post = state_test.field(fixture, "postState") orelse return null;
    if (post != .object) return error.InvalidFixture;
    return verify_post_state(db, arena, post);
}

fn verify_post_state(db: *const StateDb, arena: std.mem.Allocator, post: Value) !?[]const u8 {
    var it = post.object.iterator();
    while (it.next()) |entry| {
        const address = try parse_address(entry.key_ptr.*);
        const expected = entry.value_ptr.*;
        const actual = db.get_account(address) orelse {
            return try std.fmt.allocPrint(
                arena,
                "postState missing account {s}",
                .{entry.key_ptr.*},
            );
        };
        const want_bal = try parse_field_u256(expected, "balance");
        const want_nonce = try parse_field_u64(expected, "nonce");
        const code_bytes = try decode_hex_alloc(arena, optional_string(expected, "code") orelse "");
        const want_code_hash = if (code_bytes.len == 0)
            evm.primitives.keccak_empty
        else
            evm.primitives.keccak256(code_bytes);
        if (actual.balance != want_bal or actual.nonce != want_nonce or
            !std.mem.eql(u8, &actual.code_hash, &want_code_hash))
        {
            return try std.fmt.allocPrint(
                arena,
                "postState account mismatch {s}",
                .{entry.key_ptr.*},
            );
        }
        if (state_test.field(expected, "storage")) |storage| {
            if (storage != .object) return error.InvalidFixture;
            var slots = storage.object.iterator();
            while (slots.next()) |s| {
                const slot = try state_test.parse_u256(s.key_ptr.*);
                const want = try state_test.parse_u256(s.value_ptr.string);
                const got = db.get_storage(address, slot);
                if (got != want) {
                    return try std.fmt.allocPrint(
                        arena,
                        "postState slot mismatch {s}[{s}]",
                        .{ entry.key_ptr.*, s.key_ptr.* },
                    );
                }
            }
        }
    }
    return null;
}

fn decode_genesis_header(arena: std.mem.Allocator, fixture: Value) !Header {
    if (optional_string(fixture, "genesisRLP")) |rlp_hex| {
        const raw = try decode_hex_alloc(arena, rlp_hex);
        const block = Block.decode(raw) catch return error.InvalidFixture;
        return block.header;
    }
    return error.InvalidFixture;
}

/// Maps an EEST / ethereum/tests network name and optional `config` to an L1 `ChainSpec`.
pub fn build_spec(network: []const u8, config: ?Value) ?ChainSpec {
    var spec: ChainSpec = .{
        .chain_id = parse_config_chain_id(config),
        .gas_limit = 30_000_000,
        .mode = .l1,
        .pre_merge_forks = @splat(null),
        .ethereum_forks = @splat(null),
        .base_fee_params = chainspec.BaseFeeParams.ethereum,
        .base_fee_params_canyon = chainspec.BaseFeeParams.ethereum,
        .require_system_contracts = true,
    };
    if (!apply_network_forks(&spec, network)) return null;
    if (config) |cfg| apply_blob_schedule(&spec, cfg);
    spec.validate() catch return null;
    return spec;
}

fn apply_network_forks(spec: *ChainSpec, network: []const u8) bool {
    const pre = &spec.pre_merge_forks;
    const post = &spec.ethereum_forks;
    const P = chainspec.PreMergeFork;
    const E = chainspec.EthereumFork;

    if (std.mem.eql(u8, network, "Frontier")) return true;
    if (std.mem.eql(u8, network, "Homestead")) {
        activate_pre_through(pre, .homestead);
        return true;
    }
    if (std.mem.eql(u8, network, "EIP150") or std.mem.eql(u8, network, "TangerineWhistle")) {
        activate_pre_through(pre, .tangerine);
        return true;
    }
    if (std.mem.eql(u8, network, "EIP158") or std.mem.eql(u8, network, "SpuriousDragon")) {
        activate_pre_through(pre, .spurious_dragon);
        return true;
    }
    if (std.mem.eql(u8, network, "Byzantium")) {
        activate_pre_through(pre, .byzantium);
        return true;
    }
    if (std.mem.eql(u8, network, "Constantinople")) {
        activate_pre_through(pre, .constantinople);
        return true;
    }
    if (std.mem.eql(u8, network, "ConstantinopleFix") or std.mem.eql(u8, network, "Petersburg")) {
        activate_pre_through(pre, .petersburg);
        return true;
    }
    if (std.mem.eql(u8, network, "Istanbul")) {
        activate_pre_through(pre, .istanbul);
        return true;
    }
    if (std.mem.eql(u8, network, "Berlin")) {
        activate_pre_through(pre, .berlin);
        return true;
    }
    if (std.mem.eql(u8, network, "London")) {
        activate_pre_through(pre, .london);
        return true;
    }
    if (std.mem.eql(u8, network, "Paris") or std.mem.eql(u8, network, "Merge")) {
        activate_pre_through(pre, .paris);
        return true;
    }
    return apply_post_merge_or_transition(pre, post, P, E, network);
}

fn apply_post_merge_or_transition(
    pre: *[chainspec.pre_merge_fork_count]?u64,
    post: *[chainspec.ethereum_fork_count]?u64,
    comptime P: type,
    comptime E: type,
    network: []const u8,
) bool {
    _ = P;
    activate_pre_through(pre, .paris);
    if (std.mem.eql(u8, network, "Shanghai")) {
        activate_post_through(post, .shanghai);
        return true;
    }
    if (std.mem.eql(u8, network, "Cancun")) {
        activate_post_through(post, .cancun);
        return true;
    }
    if (std.mem.eql(u8, network, "Prague")) {
        activate_post_through(post, .prague);
        return true;
    }
    if (std.mem.eql(u8, network, "Osaka")) {
        activate_post_through(post, .osaka);
        return true;
    }
    if (std.mem.eql(u8, network, "ParisToShanghaiAtTime15k")) {
        post[@backingInt(E.shanghai)] = 15_000;
        return true;
    }
    if (std.mem.eql(u8, network, "ShanghaiToCancunAtTime15k")) {
        activate_post_through(post, .shanghai);
        post[@backingInt(E.cancun)] = 15_000;
        return true;
    }
    if (std.mem.eql(u8, network, "CancunToPragueAtTime15k")) {
        activate_post_through(post, .cancun);
        post[@backingInt(E.prague)] = 15_000;
        return true;
    }
    if (std.mem.eql(u8, network, "PragueToOsakaAtTime15k")) {
        activate_post_through(post, .prague);
        post[@backingInt(E.osaka)] = 15_000;
        return true;
    }
    if (std.mem.eql(u8, network, "OsakaToBPO1AtTime15k")) {
        activate_post_through(post, .osaka);
        post[@backingInt(E.bpo1)] = 15_000;
        return true;
    }
    if (std.mem.eql(u8, network, "BPO1ToBPO2AtTime15k")) {
        activate_post_through(post, .bpo1);
        post[@backingInt(E.bpo2)] = 15_000;
        return true;
    }
    if (std.mem.eql(u8, network, "BPO2ToBPO3AtTime15k")) {
        activate_post_through(post, .bpo2);
        post[@backingInt(E.bpo3)] = 15_000;
        return true;
    }
    if (std.mem.eql(u8, network, "BPO3ToBPO4AtTime15k")) {
        activate_post_through(post, .bpo3);
        post[@backingInt(E.bpo4)] = 15_000;
        return true;
    }
    return false;
}

fn activate_pre_through(
    pre: *[chainspec.pre_merge_fork_count]?u64,
    last: chainspec.PreMergeFork,
) void {
    const end = @backingInt(last);
    for (0..end + 1) |i| pre[i] = 0;
}

fn activate_post_through(
    post: *[chainspec.ethereum_fork_count]?u64,
    last: chainspec.EthereumFork,
) void {
    const end = @backingInt(last);
    for (0..end + 1) |i| post[i] = 0;
}

fn apply_blob_schedule(spec: *ChainSpec, config: Value) void {
    const sched = state_test.field(config, "blobSchedule") orelse return;
    if (sched != .object) return;
    const mapping = [_]struct { []const u8, chainspec.BlobFork, bool }{
        .{ "Cancun", .cancun, false },
        .{ "Prague", .prague, false },
        .{ "Osaka", .osaka, true },
        .{ "BPO1", .bpo1, true },
        .{ "BPO2", .bpo2, true },
        .{ "BPO3", .bpo3, true },
        .{ "BPO4", .bpo4, true },
        .{ "BPO5", .bpo5, true },
    };
    for (mapping) |m| {
        const entry = sched.object.get(m[0]) orelse continue;
        const target = parse_field_u64(entry, "target") catch continue;
        const max = parse_field_u64(entry, "max") catch continue;
        const frac = parse_field_u64(entry, "baseFeeUpdateFraction") catch continue;
        spec.blob_schedule[@backingInt(m[1])] = .{
            .target_blob_count = target,
            .max_blob_count = max,
            .update_fraction = frac,
            .reserve_price = m[2],
        };
    }
}

fn parse_config_chain_id(config: ?Value) u64 {
    const cfg = config orelse return 1;
    const hex = optional_string(cfg, "chainid") orelse return 1;
    return state_test.parse_u64(hex) catch 1;
}

fn optional_string(obj: Value, key: []const u8) ?[]const u8 {
    const v = state_test.field(obj, key) orelse return null;
    return if (v == .string) v.string else null;
}

fn parse_field_u256(obj: Value, key: []const u8) !u256 {
    const s = optional_string(obj, key) orelse return 0;
    return state_test.parse_u256(s);
}

fn parse_field_u64(obj: Value, key: []const u8) !u64 {
    const s = optional_string(obj, key) orelse return 0;
    return state_test.parse_u64(s);
}

fn parse_address(text: []const u8) ![20]u8 {
    const hex = state_test.strip_hex(text);
    if (hex.len != 40) return error.InvalidFixture;
    return primitives.hex.decode_array(20, hex) catch error.InvalidFixture;
}

fn parse_b256(text: []const u8) !B256 {
    const hex = state_test.strip_hex(text);
    if (hex.len != 64) return error.InvalidFixture;
    const bytes = primitives.hex.decode_array(32, hex) catch return error.InvalidFixture;
    return .{ .bytes = bytes };
}

fn decode_hex_alloc(arena: std.mem.Allocator, text: []const u8) ![]u8 {
    const hex = state_test.strip_hex(text);
    if (hex.len == 0) return &.{};
    if (hex.len % 2 != 0) return error.InvalidFixture;
    const out = try arena.alloc(u8, hex.len / 2);
    _ = primitives.hex.decode(out, hex) catch return error.InvalidFixture;
    return out;
}

const testing = std.testing;

test "blockchain_test: build_spec covers all 20 EEST networks and transitions" {
    const names = [_][]const u8{
        "Frontier",                 "Homestead",
        "Byzantium",                "ConstantinopleFix",
        "Istanbul",                 "Berlin",
        "London",                   "Paris",
        "Shanghai",                 "Cancun",
        "Prague",                   "Osaka",
        "ParisToShanghaiAtTime15k", "ShanghaiToCancunAtTime15k",
        "CancunToPragueAtTime15k",  "PragueToOsakaAtTime15k",
        "OsakaToBPO1AtTime15k",     "BPO1ToBPO2AtTime15k",
        "BPO2ToBPO3AtTime15k",      "BPO3ToBPO4AtTime15k",
    };
    for (names) |name| {
        const spec = build_spec(name, null) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(chainspec.Mode.l1, spec.mode);
        try testing.expect(spec.require_system_contracts);
    }
    const trans = build_spec("PragueToOsakaAtTime15k", null).?;
    try testing.expectEqual(chainspec.Spec.prague, trans.spec_at_block(1, 14_999));
    try testing.expectEqual(chainspec.Spec.osaka, trans.spec_at_block(2, 15_000));
}
