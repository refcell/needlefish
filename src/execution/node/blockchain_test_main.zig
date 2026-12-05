//! `zig build blockchaintest -- <file-or-dir>... [--network N] [--filter S]
//!     [--tier adaptive|interpreter|cold_only|jit_eager] [--quiet] [--max-failures N]`
//!
//! Runs EEST / ethereum/tests BlockchainTests fixtures through the full L1 block execution and
//! header/body validation stack. Exits non-zero if any case fails or an unknown network is skipped.

const std = @import("std");
const base = @import("base");
const Io = std.Io;
const assert = std.debug.assert;

const evm = base.execution.evm;
const node = base.execution.node;
const chainspec = base.execution.chainspec;
const bt = node.blockchain_test;

const Context = struct {
    quiet: bool = false,
    max_failures: u32 = 50,
    printed_failures: u32 = 0,
    tier_mode: evm.env.TierMode = .adaptive,
    path: []const u8 = "",
};

fn report(context_opaque: *anyopaque, failure: bt.Failure) void {
    const context: *Context = @ptrCast(@alignCast(context_opaque));
    if (context.quiet) return;
    if (context.printed_failures >= context.max_failures) return;
    context.printed_failures += 1;
    std.debug.print("FAIL {s} {s} [{s}]: {s}\n", .{
        context.path,
        failure.name,
        failure.network,
        failure.reason,
    });
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const gpa = std.heap.smp_allocator;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 2) {
        std.debug.print(
            "usage: blockchaintest <file-or-dir>... [--network N] [--filter S] " ++
                "[--tier adaptive|interpreter|cold_only|jit_eager] [--quiet] [--max-failures N]\n",
            .{},
        );
        return 2;
    }
    var context = Context{};
    const parsed = try parse_arguments(init.arena.allocator(), args[1..], &context) orelse
        return 2;

    var db = try node.StateDb.init(gpa, db_config);
    defer db.deinit(gpa);

    var exec_cfg = executor_config;
    exec_cfg.evm.tier_mode = context.tier_mode;
    var executor = try node.Executor.init(
        gpa,
        &chainspec.ChainSpec.presets.ethereum_mainnet,
        &db,
        exec_cfg,
    );
    defer executor.deinit(gpa);

    var runner = bt.Runner{
        .db = &db,
        .executor = &executor,
        .on_failure = report,
        .context = &context,
    };

    const start = Io.Clock.awake.now(io);
    var summary = bt.Summary{};
    for (parsed.paths) |path| {
        summary.add(try run_path(io, gpa, &runner, &context, path, parsed.options));
    }
    const elapsed_ns = @max(start.durationTo(Io.Clock.awake.now(io)).nanoseconds, 0);
    const elapsed_ms = @divTrunc(elapsed_ns, std.time.ns_per_ms);
    const total = summary.passed + summary.failed;
    std.debug.print(
        "blockchaintest [{t}]: passed={d} total={d} failed={d} skipped={d} ({d}ms)\n",
        .{ context.tier_mode, summary.passed, total, summary.failed, summary.skipped, elapsed_ms },
    );
    return if (summary.failed == 0 and summary.skipped == 0) 0 else 1;
}

const db_config: node.state_db.Config = .{
    .trie = .{
        .accounts_max = 1 << 18,
        .account_nodes_max = 1 << 19,
        .storage_nodes_max = 1 << 19,
    },
    .storage_slots_max = 1 << 18,
    .code_bytes_max = 128 << 20,
    .codes_max = 1 << 16,
    .block_accounts_max = 1 << 17,
    .block_slots_max = 1 << 17,
    .block_codes_max = 1 << 16,
    .block_code_bytes_max = 64 << 20,
    .undo_bytes_max = 64 << 20,
    .undo_blocks_max = 512,
};

const executor_config: node.executor.Config = .{
    .scratch_bytes = 64 << 20,
    .transactions_max = 65_536,
    .evm = .{
        .memory_bytes_max = 1536 << 20,
        .code_arena_bytes = 1536 << 20,
    },
    .limits = .{
        .accounts_max = 1 << 18,
        .slots_max = 1 << 18,
        .transient_slots_max = 1 << 21,
        .journal_entries_max = 1 << 22,
        .logs_max = 1 << 16,
        .log_data_bytes_max = 32 << 20,
        .code_bytes_max = 64 << 20,
    },
};

const Arguments = struct {
    paths: []const []const u8,
    options: bt.Options,
};

fn parse_arguments(
    arena: std.mem.Allocator,
    args: []const []const u8,
    context: *Context,
) !?Arguments {
    const paths = try arena.alloc([]const u8, args.len);
    var paths_len: usize = 0;
    var options = bt.Options{};
    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        const arg = args[index];
        if (std.mem.eql(u8, arg, "--quiet")) {
            context.quiet = true;
        } else if (index + 1 < args.len and std.mem.eql(u8, arg, "--network")) {
            index += 1;
            options.network_filter = args[index];
        } else if (index + 1 < args.len and std.mem.eql(u8, arg, "--filter")) {
            index += 1;
            options.name_filter = args[index];
        } else if (index + 1 < args.len and std.mem.eql(u8, arg, "--tier")) {
            index += 1;
            context.tier_mode = parse_tier_mode(args[index]) orelse return null;
        } else if (index + 1 < args.len and std.mem.eql(u8, arg, "--max-failures")) {
            index += 1;
            context.max_failures = try std.fmt.parseInt(u32, args[index], 10);
        } else if (std.mem.startsWith(u8, arg, "--")) {
            std.debug.print("unknown option: {s}\n", .{arg});
            return null;
        } else {
            paths[paths_len] = arg;
            paths_len += 1;
        }
    }
    if (paths_len == 0) return null;
    assert(paths_len <= args.len);
    return .{ .paths = paths[0..paths_len], .options = options };
}

fn parse_tier_mode(s: []const u8) ?evm.env.TierMode {
    if (std.mem.eql(u8, s, "adaptive")) return .adaptive;
    if (std.mem.eql(u8, s, "interpreter")) return .interpreter;
    if (std.mem.eql(u8, s, "cold_only")) return .cold_only;
    if (std.mem.eql(u8, s, "jit_eager")) return .jit_eager;
    return null;
}

fn run_path(
    io: Io,
    gpa: std.mem.Allocator,
    runner: *bt.Runner,
    context: *Context,
    path: []const u8,
    options: bt.Options,
) !bt.Summary {
    const cwd = Io.Dir.cwd();
    if (std.mem.endsWith(u8, path, ".json")) {
        return run_file_at(io, gpa, runner, context, cwd, path, options);
    }
    var dir = try cwd.openDir(io, path, .{ .iterate = true });
    defer dir.close(io);
    var walker = try dir.walk(gpa);
    defer walker.deinit();
    var summary = bt.Summary{};
    while (try walker.next(io)) |entry| {
        if (entry.kind != .file or !std.mem.endsWith(u8, entry.basename, ".json")) continue;
        if (is_meta_path(entry.path)) continue;
        summary.add(try run_file_at(io, gpa, runner, context, dir, entry.path, options));
    }
    return summary;
}

fn run_file_at(
    io: Io,
    gpa: std.mem.Allocator,
    runner: *bt.Runner,
    context: *Context,
    dir: Io.Dir,
    path: []const u8,
    options: bt.Options,
) !bt.Summary {
    const bytes = try dir.readFileAlloc(io, path, gpa, .limited(256 << 20));
    defer gpa.free(bytes);
    context.path = path;
    return bt.run_file(runner, gpa, bytes, options) catch |err| {
        std.debug.print("ERROR {s}: {t}\n", .{ path, err });
        return .{ .failed = 1 };
    };
}

fn is_meta_path(path: []const u8) bool {
    return std.mem.startsWith(u8, path, ".meta/") or
        std.mem.indexOf(u8, path, "/.meta/") != null;
}
