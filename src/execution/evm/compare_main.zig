//! Cross-EVM apples-to-apples benchmark runner for Kingfisher (needlefish's 3-tier EVM).
//!
//! Reads a canonical JSON workload (`bench/compare/workloads/*.json`) and emits
//! standardized JSON timing and verification results to stdout.

const std = @import("std");
const base = @import("base");
const evm = base.execution.evm;
const primitives = evm.primitives;
const transaction = evm.transaction;
const Io = std.Io;
const assert = std.debug.assert;

const JsonBlock = struct {
    number: []const u8,
    timestamp: []const u8,
    coinbase: []const u8,
    basefee: []const u8,
    prevrandao: []const u8,
    gas_limit: []const u8,
    chain_id: []const u8,
};

const JsonAccount = struct {
    address: []const u8,
    balance: []const u8,
    nonce: u64,
    code: []const u8,
    storage: [][]const []const u8,
};

const JsonAccessListEntry = struct {
    address: []const u8,
    storage_keys: [][]const u8,
};

const JsonTx = struct {
    caller: []const u8,
    to: []const u8,
    value: []const u8,
    input: []const u8,
    gas_limit: []const u8,
    gas_price: []const u8,
    nonce: u64,
    access_list: []JsonAccessListEntry = &.{},
};

const JsonWorkload = struct {
    name: []const u8,
    category: []const u8 = "",
    hardfork: []const u8,
    block: JsonBlock,
    accounts: []JsonAccount,
    tx: JsonTx,
};

const CliOptions = struct {
    workload_path: []const u8 = "",
    engine: []const u8 = "needlefish",
    mode: []const u8 = "warm",
    warmup: usize = 20,
    min_samples: usize = 15,
    max_samples: usize = 200,
    target_ms: u64 = 1500,
    keccak_memo: bool = false,
};

const Prepared = struct {
    fork: evm.Fork,
    block: evm.env.BlockEnv,
    tx: transaction.TxEnv,
    chain_id: u64,
    database: evm.MemoryDatabase,
    state: evm.State,
    machine: evm.Evm,
};

const SampleStats = struct {
    median_ns: f64,
    mean_ns: f64,
    min_ns: f64,
    max_ns: f64,
    p25_ns: f64,
    p75_ns: f64,
    iqr_ns: f64,
    p95_ns: f64,
    mgas_per_sec: f64,
};

pub fn main(init: std.process.Init) !u8 {
    run(init) catch |err| {
        var buf: [2048]u8 = undefined;
        var stderr = Io.File.stderr().writer(init.io, &buf);
        stderr.interface.print("evm-compare: {s}\n", .{@errorName(err)}) catch {};
        stderr.interface.flush() catch {};
        return 1;
    };
    return 0;
}

fn parse_args(arena: std.mem.Allocator, args: []const []const u8) !CliOptions {
    var opts = CliOptions{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--keccak-memo")) {
            opts.keccak_memo = true;
            continue;
        }
        if (i + 1 >= args.len) return error.MissingArgument;
        i += 1;
        const val = args[i];
        if (std.mem.eql(u8, arg, "--workload")) {
            opts.workload_path = try arena.dupe(u8, val);
        } else if (std.mem.eql(u8, arg, "--engine")) {
            opts.engine = try arena.dupe(u8, val);
        } else if (std.mem.eql(u8, arg, "--mode")) {
            opts.mode = try arena.dupe(u8, val);
        } else if (std.mem.eql(u8, arg, "--warmup")) {
            opts.warmup = try std.fmt.parseInt(usize, val, 10);
        } else if (std.mem.eql(u8, arg, "--min-samples")) {
            opts.min_samples = try std.fmt.parseInt(usize, val, 10);
        } else if (std.mem.eql(u8, arg, "--max-samples")) {
            opts.max_samples = try std.fmt.parseInt(usize, val, 10);
        } else if (std.mem.eql(u8, arg, "--iterations")) {
            opts.min_samples = try std.fmt.parseInt(usize, val, 10);
            opts.max_samples = opts.min_samples;
        } else if (std.mem.eql(u8, arg, "--target-ms")) {
            opts.target_ms = try std.fmt.parseInt(u64, val, 10);
        } else {
            return error.UnknownArgument;
        }
    }
    if (opts.workload_path.len == 0) return error.MissingWorkload;
    if (opts.max_samples == 0) return error.InvalidSampleCount;
    return opts;
}

fn trim_hex(s: []const u8) []const u8 {
    var t = std.mem.trim(u8, s, " \t\n\r");
    if (std.mem.startsWith(u8, t, "0x") or std.mem.startsWith(u8, t, "0X")) t = t[2..];
    return t;
}

fn parse_hex_u64(s: []const u8) !u64 {
    const h = trim_hex(s);
    if (h.len == 0) return 0;
    return std.fmt.parseInt(u64, h, 16);
}

fn parse_hex_u256(s: []const u8) !u256 {
    const h = trim_hex(s);
    if (h.len == 0) return 0;
    return std.fmt.parseInt(u256, h, 16);
}

fn parse_hex_bytes(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    const h = trim_hex(s);
    if (h.len == 0) return allocator.alloc(u8, 0);
    if (h.len % 2 != 0) return error.OddHexLength;
    const out = try allocator.alloc(u8, h.len / 2);
    errdefer allocator.free(out);
    _ = try std.fmt.hexToBytes(out, h);
    return out;
}

fn parse_address(s: []const u8) !primitives.Address {
    const h = trim_hex(s);
    var out: primitives.Address = @splat(0);
    if (h.len == 0) return out;
    if (h.len > 40) return error.InvalidAddress;
    var padded: [40]u8 = @splat('0');
    @memcpy(padded[40 - h.len ..], h);
    _ = try std.fmt.hexToBytes(&out, &padded);
    return out;
}

fn parse_b256(s: []const u8) !primitives.B256 {
    const h = trim_hex(s);
    var out: primitives.B256 = @splat(0);
    if (h.len == 0) return out;
    if (h.len > 64) return error.InvalidBytes32;
    var padded: [64]u8 = @splat('0');
    @memcpy(padded[64 - h.len ..], h);
    _ = try std.fmt.hexToBytes(&out, &padded);
    return out;
}

fn parse_fork(name: []const u8) !evm.Fork {
    if (std.mem.eql(u8, name, "OSAKA")) return .osaka;
    if (std.mem.eql(u8, name, "PRAGUE")) return .prague;
    if (std.mem.eql(u8, name, "CANCUN")) return .cancun;
    if (std.mem.eql(u8, name, "SHANGHAI")) return .shanghai;
    if (std.mem.eql(u8, name, "MERGE") or std.mem.eql(u8, name, "PARIS")) return .merge;
    if (std.mem.eql(u8, name, "LONDON")) return .london;
    if (std.mem.eql(u8, name, "BERLIN")) return .berlin;
    return evm.Fork.from_test_name(name) orelse error.UnsupportedHardfork;
}

fn load_database(
    arena: std.mem.Allocator,
    accounts: []const JsonAccount,
) !evm.MemoryDatabase {
    var database = evm.MemoryDatabase.init(arena);
    for (accounts) |acc| {
        const addr = try parse_address(acc.address);
        const balance = try parse_hex_u256(acc.balance);
        const code = try parse_hex_bytes(arena, acc.code);
        try database.put_account(addr, balance, acc.nonce, code);
        for (acc.storage) |kv| {
            if (kv.len != 2) return error.InvalidStorageEntry;
            try database.put_storage(addr, try parse_hex_u256(kv[0]), try parse_hex_u256(kv[1]));
        }
    }
    return database;
}

fn parse_access_list(
    arena: std.mem.Allocator,
    entries: []const JsonAccessListEntry,
) ![]const transaction.AccessListItem {
    if (entries.len == 0) return &.{};
    const items = try arena.alloc(transaction.AccessListItem, entries.len);
    for (entries, 0..) |entry, idx| {
        const keys = try arena.alloc(primitives.B256, entry.storage_keys.len);
        for (entry.storage_keys, 0..) |k, j| keys[j] = try parse_b256(k);
        items[idx] = .{
            .address = try parse_address(entry.address),
            .storage_keys = keys,
        };
    }
    return items;
}

fn prepare_workload(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    w: JsonWorkload,
    opts: CliOptions,
) !Prepared {
    const fork = try parse_fork(w.hardfork);
    const chain_id = try parse_hex_u64(w.block.chain_id);
    const gas_limit = try parse_hex_u64(w.tx.gas_limit);
    const block = evm.env.BlockEnv{
        .number = try parse_hex_u64(w.block.number),
        .timestamp = try parse_hex_u64(w.block.timestamp),
        .coinbase = try parse_address(w.block.coinbase),
        .base_fee = try parse_hex_u256(w.block.basefee),
        .prevrandao = try parse_b256(w.block.prevrandao),
        .gas_limit = try parse_hex_u64(w.block.gas_limit),
    };
    const tx = transaction.TxEnv{
        .tx_type = if (w.tx.access_list.len > 0) .eip2930 else .legacy,
        .caller = try parse_address(w.tx.caller),
        .to = try parse_address(w.tx.to),
        .value = try parse_hex_u256(w.tx.value),
        .data = try parse_hex_bytes(arena, w.tx.input),
        .gas_limit = gas_limit,
        .gas_price = try parse_hex_u256(w.tx.gas_price),
        .nonce = w.tx.nonce,
        .access_list = try parse_access_list(arena, w.tx.access_list),
    };
    var database = try load_database(arena, w.accounts);
    const limits = evm.state.Limits.for_block_gas(gas_limit);
    var state = try evm.State.init(gpa, database.interface(), limits);
    errdefer state.deinit(gpa);
    const memo_default = (evm.env.Config{}).keccak_memo_entries;
    const is_jit = std.mem.eql(u8, opts.mode, "jit") or
        std.mem.eql(u8, opts.engine, "needlefish-jit") or
        std.mem.eql(u8, opts.engine, "kingfisher-jit");
    const is_adaptive = std.mem.eql(u8, opts.engine, "needlefish-adaptive") or
        std.mem.eql(u8, opts.engine, "kingfisher-adaptive");
    const tier_mode: evm.env.TierMode = if (is_jit)
        .jit_eager
    else if (is_adaptive)
        .adaptive
    else
        .interpreter;
    var machine = try evm.Evm.init(gpa, .{
        .chain_id = chain_id,
        .keccak_memo_entries = if (opts.keccak_memo) memo_default else 0,
        .tier_mode = tier_mode,
    }, &state);
    machine.block = block;
    return .{
        .fork = fork,
        .block = block,
        .tx = tx,
        .chain_id = chain_id,
        .database = database,
        .state = state,
        .machine = machine,
    };
}

fn now_ns(io: Io) u64 {
    return @intCast(Io.Clock.awake.now(io).nanoseconds);
}

const RunSample = struct {
    ok: bool,
    gas_used: u64,
    output: []const u8,
    elapsed_ns: u64,
};

fn run_once(io: Io, prepared: *Prepared, is_cold: bool) !RunSample {
    prepared.state.reset(prepared.database.interface());
    prepared.machine.state = &prepared.state;
    if (is_cold) {
        prepared.machine.code_cache.reset();
        prepared.machine.schedules.reset();
        prepared.machine.jit_cache.reset();
        prepared.machine.static_warm_cache = null;
    }
    const start = now_ns(io);
    const result = switch (prepared.fork) {
        .cancun => try transaction.transact_fork(.cancun, &prepared.machine, &prepared.tx),
        .prague => try transaction.transact_fork(.prague, &prepared.machine, &prepared.tx),
        .osaka => try transaction.transact_fork(.osaka, &prepared.machine, &prepared.tx),
        else => return error.UnsupportedHardfork,
    };
    const elapsed = now_ns(io) - start;
    return switch (result) {
        .invalid => .{ .ok = false, .gas_used = 0, .output = &.{}, .elapsed_ns = elapsed },
        .executed => |exec| .{
            .ok = exec.status == .success,
            .gas_used = exec.gas_used,
            .output = exec.output,
            .elapsed_ns = elapsed,
        },
    };
}

fn measure_jit_compile(io: Io, prepared: *Prepared) ?u64 {
    if (prepared.machine.config.tier_mode != .jit_eager) return null;
    const to = prepared.tx.to orelse return null;
    const acc = prepared.database.accounts.get(to) orelse return null;
    const code = acc.code orelse return null;
    if (code.len == 0) return null;
    const c0 = now_ns(io);
    const compiled = prepared.machine.jit_cache.lookup(
        &acc.code_hash,
        prepared.fork,
        code,
        true,
        true,
    );
    if (compiled != null) {
        return now_ns(io) - c0;
    }
    return null;
}

fn run(init: std.process.Init) !void {
    const gpa = std.heap.smp_allocator;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    const opts = try parse_args(arena, args);
    const bytes = try Io.Dir.cwd().readFileAlloc(
        init.io,
        opts.workload_path,
        arena,
        .limited(64 << 20),
    );
    const parsed = try std.json.parseFromSliceLeaky(
        JsonWorkload,
        arena,
        bytes,
        .{ .ignore_unknown_fields = true },
    );
    var prepared = try prepare_workload(gpa, arena, parsed, opts);
    defer prepared.machine.deinit(gpa);
    defer prepared.state.deinit(gpa);
    const compile_ns = measure_jit_compile(init.io, &prepared);
    const is_cold = std.mem.eql(u8, opts.mode, "cold");
    const preflight = try run_once(init.io, &prepared, is_cold);
    if (!preflight.ok) {
        try emit_failure(init.io, opts, parsed, preflight.gas_used, "preflight failed");
        return;
    }
    const ref_gas = preflight.gas_used;
    const ref_out = try arena.dupe(u8, preflight.output);
    const warmup_count: usize = if (opts.warmup == 0) 0 else @max(
        @as(usize, 2),
        @min(opts.warmup, @as(usize, @intCast(500_000_000 / @max(preflight.elapsed_ns, 1)))),
    );
    for (0..warmup_count) |_| {
        const w = try run_once(init.io, &prepared, is_cold);
        if (!w.ok or w.gas_used != ref_gas or !std.mem.eql(u8, w.output, ref_out)) {
            try emit_failure(init.io, opts, parsed, w.gas_used, "warmup non-determinism");
            return;
        }
    }
    const samples = try collect_samples(
        init.io,
        arena,
        &prepared,
        opts,
        parsed,
        is_cold,
        ref_gas,
        ref_out,
    ) orelse return;
    try emit_success(
        init.io,
        arena,
        opts,
        parsed,
        ref_gas,
        ref_out,
        warmup_count,
        samples,
        compile_ns,
    );
}

fn collect_samples(
    io: Io,
    arena: std.mem.Allocator,
    prepared: *Prepared,
    opts: CliOptions,
    w: JsonWorkload,
    is_cold: bool,
    ref_gas: u64,
    ref_out: []const u8,
) !?[]u64 {
    assert(opts.max_samples > 0);
    const samples = try arena.alloc(u64, opts.max_samples);
    var count: usize = 0;
    const target_ns = opts.target_ms * 1_000_000;
    var elapsed_ns: u64 = 0;
    while (count < opts.max_samples) {
        if (count >= opts.min_samples and elapsed_ns >= target_ns) break;
        const sample = try run_once(io, prepared, is_cold);
        if (!sample.ok or sample.gas_used != ref_gas or
            !std.mem.eql(u8, sample.output, ref_out))
        {
            try emit_failure(io, opts, w, sample.gas_used, "sample non-determinism");
            return null;
        }
        samples[count] = sample.elapsed_ns;
        count += 1;
        elapsed_ns += sample.elapsed_ns;
    }
    assert(count >= 1);
    return samples[0..count];
}

fn compute_stats(
    arena: std.mem.Allocator,
    samples: []const u64,
    gas_used: u64,
) !SampleStats {
    assert(samples.len > 0);
    const sorted = try arena.dupe(u64, samples);
    std.mem.sort(u64, sorted, {}, std.sort.asc(u64));
    const n = sorted.len;
    const median_ns: f64 = if (n % 2 == 1)
        @floatFromInt(sorted[n / 2])
    else
        (@as(f64, @floatFromInt(sorted[n / 2 - 1])) +
            @as(f64, @floatFromInt(sorted[n / 2]))) / 2.0;
    var sum: u128 = 0;
    for (sorted) |s| sum += s;
    const p25_ns: f64 = @floatFromInt(sorted[n / 4]);
    const p75_ns: f64 = @floatFromInt(sorted[(n * 3) / 4]);
    const p95_idx = @min(n - 1, (n * 95 + 99) / 100 - 1);
    return .{
        .median_ns = median_ns,
        .mean_ns = @as(f64, @floatFromInt(sum)) / @as(f64, @floatFromInt(n)),
        .min_ns = @floatFromInt(sorted[0]),
        .max_ns = @floatFromInt(sorted[n - 1]),
        .p25_ns = p25_ns,
        .p75_ns = p75_ns,
        .iqr_ns = p75_ns - p25_ns,
        .p95_ns = @floatFromInt(sorted[p95_idx]),
        .mgas_per_sec = if (median_ns > 0)
            (@as(f64, @floatFromInt(gas_used)) * 1000.0) / median_ns
        else
            0.0,
    };
}

fn emit_failure(
    io: Io,
    opts: CliOptions,
    w: JsonWorkload,
    gas_used: u64,
    reason: []const u8,
) !void {
    var buf: [4096]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &buf);
    const out = &stdout.interface;
    try out.print(
        "{{\"engine\":\"{s}\",\"workload\":\"{s}\",\"mode\":\"{s}\",\"status\":\"failed\"," ++
            "\"hardfork\":\"{s}\",\"success\":false,\"gas_used\":{d},\"reason\":\"{s}\"}}\n",
        .{ opts.engine, w.name, opts.mode, w.hardfork, gas_used, reason },
    );
    try out.flush();
}

fn emit_success(
    io: Io,
    arena: std.mem.Allocator,
    opts: CliOptions,
    w: JsonWorkload,
    gas_used: u64,
    output: []const u8,
    warmup_runs: usize,
    samples: []const u64,
    compile_ns: ?u64,
) !void {
    const stats = try compute_stats(arena, samples, gas_used);
    const hex_chars = "0123456789abcdef";
    const out_hex = try arena.alloc(u8, 2 + output.len * 2);
    out_hex[0] = '0';
    out_hex[1] = 'x';
    for (output, 0..) |b, idx| {
        out_hex[2 + idx * 2] = hex_chars[b >> 4];
        out_hex[2 + idx * 2 + 1] = hex_chars[b & 0x0f];
    }
    var buf: [65536]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &buf);
    const out = &stdout.interface;
    try out.print(
        "{{\"engine\":\"{s}\",\"workload\":\"{s}\",\"mode\":\"{s}\",\"status\":\"ok\"," ++
            "\"hardfork\":\"{s}\",\"success\":true,\"gas_used\":{d},\"output_hex\":\"{s}\"," ++
            "\"jit_compiled\":{s},\"compile_ns\":",
        .{
            opts.engine, w.name,  opts.mode,                                   w.hardfork,
            gas_used,    out_hex, if (compile_ns != null) "true" else "false",
        },
    );
    if (compile_ns) |cns| {
        try out.print("{d},", .{cns});
    } else {
        try out.writeAll("null,");
    }
    try out.print(
        "\"warmup_runs\":{d},\"sample_count\":{d},\"median_ns\":{d:.2},\"mean_ns\":{d:.2}," ++
            "\"min_ns\":{d:.2},\"max_ns\":{d:.2},\"p25_ns\":{d:.2},\"p75_ns\":{d:.2}," ++
            "\"iqr_ns\":{d:.2},\"p95_ns\":{d:.2},\"mgas_per_sec\":{d:.2},\"samples_ns\":[",
        .{
            warmup_runs,  samples.len,  stats.median_ns,    stats.mean_ns,
            stats.min_ns, stats.max_ns, stats.p25_ns,       stats.p75_ns,
            stats.iqr_ns, stats.p95_ns, stats.mgas_per_sec,
        },
    );
    for (samples, 0..) |s, idx| {
        if (idx > 0) try out.writeByte(',');
        try out.print("{d}", .{s});
    }
    try out.writeAll("]}\n");
    try out.flush();
}
