//! Bounded LRU cache of Tier 2 JIT-compiled native programs keyed by `(code_hash, fork)`.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const mem_mod = @import("mem.zig");
const ctx_mod = @import("context.zig");
const analysis = @import("analysis.zig");
const arm64_codegen = @import("arm64_codegen.zig");
const x86_64_codegen = @import("x86_64_codegen.zig");
const gas_mod = @import("../gas.zig");
const Fork = @import("../fork.zig").Fork;

pub const native_supported = mem_mod.supported and
    (builtin.cpu.arch == .aarch64 or builtin.cpu.arch == .x86_64);

pub const Program = struct {
    mem: mem_mod.ExecMemory,
    entry: ctx_mod.EntryFn,
    native_len: usize,
    is_leaf: bool,

    pub fn deinit(self: *Program) void {
        self.mem.deinit();
    }
};

fn exp_byte_gas_for(fork: Fork) u8 {
    return if (fork.at_least(.spurious_dragon)) 50 else 10;
}

pub fn compile_program(
    allocator: std.mem.Allocator,
    fork: Fork,
    code: []const u8,
) !?Program {
    return compile_program_with_slab(allocator, fork, code, null);
}

pub fn compile_program_with_slab(
    allocator: std.mem.Allocator,
    fork: Fork,
    code: []const u8,
    slab: ?*mem_mod.CodeSlab,
) !?Program {
    if (comptime !native_supported) return null;
    if (code.len == 0 or code.len > analysis.max_code_size) return null;
    const shapes = &analysis.all_shape_tables[@backingInt(fork)];
    var an: analysis.Analysis = .{};
    defer an.deinit(allocator);
    if (!try analysis.analyze(allocator, code, shapes, &an)) return null;
    const Backend = if (builtin.cpu.arch == .aarch64) arm64_codegen else x86_64_codegen;
    var cg = Backend.Codegen.init(
        allocator,
        code,
        shapes,
        &an,
        exp_byte_gas_for(fork),
        fork.at_least(.berlin),
    );
    defer cg.deinit();
    const native_len = cg.generate() catch |err| switch (err) {
        error.BranchOutOfRange, error.OutOfRegisters, error.ImmediateOutOfRange => return null,
        error.UnsupportedOpcode => return null,
        else => |e| return e,
    };
    const raw = cg.e.bytes();
    const exec_mem = if (slab) |s|
        (try s.alloc(raw)) orelse try mem_mod.ExecMemory.create(raw)
    else
        try mem_mod.ExecMemory.create(raw);
    return .{
        .mem = exec_mem,
        .entry = @ptrFromInt(@intFromPtr(exec_mem.ptr())),
        .native_len = native_len,
        .is_leaf = !an.has_suspend,
    };
}

pub const JitCache = struct {
    allocator: std.mem.Allocator,
    entries: []Entry,
    mask: usize,
    slab: mem_mod.CodeSlab = .{},
    hot_threshold: u16,
    last_idx: u32 = std.math.maxInt(u32),
    tick: u64 = 0,
    native_frames: u64 = 0,
    compile_count: u64 = 0,
    eviction_epoch: u64 = 0,

    const max_probes: usize = 16;

    const Entry = struct {
        hash: [32]u8 = @splat(0),
        fork: Fork = .frontier,
        hits: u32 = 0,
        last_used: u64 = 0,
        program: ?Program = null,
        ineligible: bool = false,
        occupied: bool = false,
    };

    pub fn init(allocator: std.mem.Allocator, capacity: u32, hot_threshold: u16) !JitCache {
        const min_cap: usize = @max(@as(usize, capacity), 16);
        const cap = std.math.ceilPowerOfTwoAssert(usize, min_cap);
        const entries = try allocator.alloc(Entry, cap);
        for (entries) |*e| e.* = .{};
        var slab: mem_mod.CodeSlab = .{};
        slab.ensure() catch {};
        return .{
            .allocator = allocator,
            .entries = entries,
            .slab = slab,
            .mask = cap - 1,
            .hot_threshold = hot_threshold,
        };
    }

    pub fn deinit(self: *JitCache) void {
        for (self.entries) |*e| {
            if (e.program) |*p| p.deinit();
        }
        self.slab.deinit();
        self.allocator.free(self.entries);
        self.* = undefined;
    }

    pub fn reset(self: *JitCache) void {
        for (self.entries) |*e| {
            if (e.program) |*p| p.deinit();
            e.* = .{};
        }
        self.slab.reset();
        self.last_idx = std.math.maxInt(u32);
        self.tick = 0;
        self.native_frames = 0;
        self.compile_count = 0;
        self.eviction_epoch +%= 1;
    }

    fn slot_index(self: *const JitCache, hash: *const [32]u8, fork: Fork) usize {
        const h0 = std.mem.readInt(u64, hash[0..8], .little);
        const mixed = h0 ^ (@as(u64, @backingInt(fork)) *% 0x9E3779B97F4A7C15);
        return @as(usize, @truncate(mixed)) & self.mask;
    }

    pub fn lookup(
        self: *JitCache,
        hash: *const [32]u8,
        fork: Fork,
        code: []const u8,
        eager: bool,
        allow_evict: bool,
    ) ?*const Program {
        if (comptime !native_supported) return null;
        if (code.len == 0 or code.len > analysis.max_code_size) return null;
        if (self.last_idx < self.entries.len) {
            const last = &self.entries[self.last_idx];
            if (last.occupied and last.fork == fork and std.mem.eql(u8, &last.hash, hash)) {
                if (last.program != null) return &last.program.?;
            }
        }
        self.tick += 1;
        return self.lookup_probe(hash, fork, code, eager, allow_evict);
    }

    fn lookup_probe(
        self: *JitCache,
        hash: *const [32]u8,
        fork: Fork,
        code: []const u8,
        eager: bool,
        allow_evict: bool,
    ) ?*const Program {
        const start = self.slot_index(hash, fork);
        const limit = @min(self.entries.len, max_probes);
        var free_idx: ?usize = null;
        var lru_idx: usize = start;
        var lru_tick: u64 = std.math.maxInt(u64);
        for (0..limit) |step| {
            const idx = (start + step) & self.mask;
            const e = &self.entries[idx];
            if (!e.occupied) {
                if (free_idx == null) free_idx = idx;
                break;
            }
            if (e.fork == fork and std.mem.eql(u8, &e.hash, hash)) {
                return self.hit_entry(e, idx, fork, code, eager);
            }
            if (e.last_used < lru_tick) {
                lru_tick = e.last_used;
                lru_idx = idx;
            }
        }
        const slot_idx = free_idx orelse blk: {
            if (!allow_evict) return null;
            break :blk lru_idx;
        };
        const slot = &self.entries[slot_idx];
        if (slot.occupied) {
            if (slot.program) |*p| p.deinit();
            self.eviction_epoch +%= 1;
        }
        slot.* = .{
            .hash = hash.*,
            .fork = fork,
            .hits = 1,
            .last_used = self.tick,
            .occupied = true,
        };
        self.last_idx = @intCast(slot_idx);
        if (!eager and self.hot_threshold > 1) return null;
        return self.compile_into(slot, fork, code);
    }

    fn hit_entry(
        self: *JitCache,
        e: *Entry,
        idx: usize,
        fork: Fork,
        code: []const u8,
        eager: bool,
    ) ?*const Program {
        e.last_used = self.tick;
        e.hits +|= 1;
        self.last_idx = @intCast(idx);
        if (e.program != null) return &e.program.?;
        if (e.ineligible) return null;
        if (!eager and e.hits < self.hot_threshold) return null;
        return self.compile_into(e, fork, code);
    }

    fn compile_into(self: *JitCache, entry: *Entry, fork: Fork, code: []const u8) ?*const Program {
        const compiled = compile_program_with_slab(
            self.allocator,
            fork,
            code,
            &self.slab,
        ) catch {
            entry.ineligible = true;
            return null;
        };
        if (compiled) |prog| {
            entry.program = prog;
            self.compile_count += 1;
            return &entry.program.?;
        }
        entry.ineligible = true;
        return null;
    }
};

test "JitCache: allow_evict false preserves active entries and eviction bumps epoch" {
    const testing = std.testing;
    if (!native_supported) return error.SkipZigTest;
    var cache = try JitCache.init(testing.allocator, 16, 1);
    defer cache.deinit();
    const code = [_]u8{ 0x60, 0x01, 0x00 };
    var h0: [32]u8 = @splat(0);
    const p0 = cache.lookup(&h0, .cancun, &code, true, true) orelse
        return error.TestUnexpectedResult;
    const orig_entry = p0.entry;
    // Fill all 16 slots + probe beyond capacity with allow_evict=false: p0 must stay intact.
    for (1..32) |i| {
        var h: [32]u8 = @splat(0);
        h[0] = @intCast(i);
        _ = cache.lookup(&h, .cancun, &code, true, false);
    }
    try testing.expectEqual(@as(u64, 0), cache.eviction_epoch);
    const p0_again = cache.lookup(&h0, .cancun, &code, true, false) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(orig_entry, p0_again.entry);
    // With allow_evict=true, inserting beyond capacity evicts and bumps eviction_epoch.
    var h_evict: [32]u8 = @splat(0);
    h_evict[0] = 0xfe;
    _ = cache.lookup(&h_evict, .cancun, &code, true, true);
    try testing.expect(cache.eviction_epoch >= 1);
}
