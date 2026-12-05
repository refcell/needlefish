//! Single-pass Tier 1 bytecode-to-dispatch-schedule compiler and bounded cache.
//!
//! Translates raw EVM bytecode for a given `Fork` into:
//! - A flat slice of 8-byte `tco_abi.Item` slots (handler pointers, pre-decoded
//!   little-endian PUSH limbs, packed `BlockMeta` headers, and resolved static jump pointers).
//! - An O(1) open-addressed `JumpTable` mapping JUMPDEST PCs to schedule cursors.
//!
//! Memory is bounded and owned by a fixed-capacity `ScheduleCache` (or a per-frame
//! scratch arena for init code / cache overflow), matching TigerStyle static bounds.

const std = @import("std");
const assert = std.debug.assert;
const lazy = @import("../../utilities/lazy_alloc/root.zig");
const abi = @import("tco_abi.zig");
const handlers = @import("tco_handlers.zig");
const op = @import("opcode.zig");
const gas_mod = @import("gas.zig");
const Fork = @import("fork.zig").Fork;

const Item = abi.Item;
const BlockMeta = abi.BlockMeta;
const JumpTable = abi.JumpTable;
const HandlerTable = handlers.HandlerTable;

pub const CompiledSchedule = struct {
    items: []const Item,
    jump_table: JumpTable,
    code_len: u32,
    is_leaf: bool = true,
};

const PendingJump = struct {
    /// Index of the jump handler item in `items` (target is at `site + 1`, meta at `site + 2`).
    site: u32,
    /// Bytecode PC destination (or `invalid_dest` if > u32).
    dest_pc: u32,
};

const invalid_dest: u32 = std.math.maxInt(u32);

const BlockAcc = struct {
    gas: u32 = 0,
    depth: i32 = 0,
    min_depth: i32 = 0,
    max_depth: i32 = 0,
    /// Slot index of the `BlockMeta` item to backpatch when this block closes.
    meta_idx: u32 = 0,
    active: bool = false,

    fn open(acc: *BlockAcc, meta_idx: u32) void {
        acc.* = .{ .meta_idx = meta_idx, .active = true };
    }

    fn min_stack(acc: BlockAcc) u16 {
        return if (acc.min_depth < 0) @intCast(-acc.min_depth) else 0;
    }

    fn max_growth(acc: BlockAcc) u16 {
        return if (acc.max_depth > 0) @intCast(acc.max_depth) else 0;
    }

    /// True when adding `(inputs, outputs, cost)` stays within BlockMeta bounds.
    fn can_fit(acc: BlockAcc, inputs: u8, outputs: u8, cost: u32) bool {
        if (@as(u64, acc.gas) + cost > std.math.maxInt(u32)) return false;
        const after_pop = acc.depth - @as(i32, inputs);
        const new_min = @min(acc.min_depth, after_pop);
        const after_push = after_pop + @as(i32, outputs);
        const new_max = @max(acc.max_depth, after_push);
        const ms: u32 = if (new_min < 0) @intCast(-new_min) else 0;
        const mg: u32 = if (new_max > 0) @intCast(new_max) else 0;
        return ms + mg <= abi.stack_limit;
    }

    fn add_op(acc: *BlockAcc, inputs: u8, outputs: u8, cost: u32) void {
        assert(acc.active);
        acc.gas += cost;
        acc.depth -= @as(i32, inputs);
        if (acc.depth < acc.min_depth) acc.min_depth = acc.depth;
        acc.depth += @as(i32, outputs);
        if (acc.depth > acc.max_depth) acc.max_depth = acc.depth;
    }

    fn finalize(acc: *BlockAcc, items: []Item) void {
        if (!acc.active) return;
        items[acc.meta_idx] = .{
            .block = BlockMeta.from_bounds(acc.gas, acc.min_stack(), acc.max_growth()),
        };
        acc.active = false;
    }
};

fn fork_static_costs(comptime fork: Fork) [256]u32 {
    @setEvalBranchQuota(50_000);
    var table: [256]u32 = @splat(0);
    inline for (0..256) |b| {
        table[b] = if (op.is_defined(fork, b)) @intCast(gas_mod.static_cost(fork, b)) else 0;
    }
    return table;
}

fn fork_defined(comptime fork: Fork) [256]bool {
    @setEvalBranchQuota(20_000);
    var table: [256]bool = @splat(false);
    inline for (0..256) |b| table[b] = op.is_defined(fork, b);
    return table;
}

pub const ForkTables = struct {
    handlers: HandlerTable,
    costs: [256]u32,
    defined: [256]bool,
};

pub fn tables_for(comptime fork: Fork) ForkTables {
    return .{
        .handlers = handlers.table_for(fork),
        .costs = fork_static_costs(fork),
        .defined = fork_defined(fork),
    };
}

/// Comptime-built tables for every Ethereum fork (indexed by `@backingInt(fork)`).
const fork_count = @typeInfo(Fork).@"enum".field_names.len;
pub const all_fork_tables: [fork_count]ForkTables = blk: {
    @setEvalBranchQuota(500_000);
    var result: [fork_count]ForkTables = undefined;
    for (0..fork_count) |i| {
        const f: Fork = @fromBackingInt(@intCast(i));
        result[i] = tables_for(f);
    }
    break :blk result;
};

pub inline fn read_push_imm(code: []const u8, imm_start: usize, size: u8) u256 {
    assert(size >= 1 and size <= 32);
    if (imm_start + @as(usize, size) <= code.len) {
        const src = code.ptr + imm_start;
        if (size <= 4) {
            return switch (size) {
                1 => src[0],
                2 => std.mem.readInt(u16, src[0..2], .big),
                3 => (@as(u256, src[0]) << 16) | std.mem.readInt(u16, src[1..3], .big),
                4 => std.mem.readInt(u32, src[0..4], .big),
                else => unreachable,
            };
        }
        if (size <= 8 and imm_start + 8 <= code.len) {
            return std.mem.readInt(u64, src[0..8], .big) >> @intCast((8 - size) * 8);
        }
        if (size == 20) {
            return (@as(u256, std.mem.readInt(u128, src[0..16], .big)) << 32) |
                std.mem.readInt(u32, src[16..20], .big);
        }
        if (size == 32) return std.mem.readInt(u256, src[0..32], .big);
        if (imm_start + 32 <= code.len) {
            return std.mem.readInt(u256, src[0..32], .big) >> @intCast((32 - size) * 8);
        }
    }
    return read_push_imm_slow(code, imm_start, size);
}

fn read_push_imm_slow(code: []const u8, imm_start: usize, size: u8) u256 {
    @branchHint(.cold);
    var buf: [32]u8 = @splat(0);
    if (imm_start < code.len) {
        const avail = @min(@as(usize, size), code.len - imm_start);
        @memcpy(buf[32 - size ..][0..avail], code[imm_start..][0..avail]);
    }
    return std.mem.readInt(u256, &buf, .big);
}

inline fn read_push_u64(code: []const u8, imm_start: usize, size: u8) u64 {
    assert(size >= 1 and size <= 8);
    if (imm_start + 8 <= code.len) {
        return std.mem.readInt(u64, (code.ptr + imm_start)[0..8], .big) >> @intCast((8 - size) * 8);
    }
    return @truncate(read_push_imm(code, imm_start, size));
}

fn is_terminator(defined: *const [256]bool, byte: u8) bool {
    if (!defined[byte]) return true;
    return switch (byte) {
        op.STOP, op.JUMP, op.RETURN, op.REVERT, op.SELFDESTRUCT, op.INVALID => true,
        else => false,
    };
}

fn ends_block_fallthrough(byte: u8) bool {
    return switch (byte) {
        op.JUMPI, op.GAS, op.SSTORE, op.CREATE, op.CALL, op.CALLCODE => true,
        op.DELEGATECALL, op.CREATE2, op.STATICCALL => true,
        else => false,
    };
}

/// Scratch workspace reused by `compile` to avoid per-compile heap allocation.
pub const Scratch = struct {
    jumpdest_pcs: []u32,
    jumpdest_sites: []u32,
    pending_jumps: []PendingJump,

    pub fn init(allocator: std.mem.Allocator, max_code_bytes: usize) !Scratch {
        const cap = @max(max_code_bytes, 64);
        const pcs = try lazy.alloc(allocator, u32, cap);
        errdefer lazy.free(allocator, pcs);
        const sites = try lazy.alloc(allocator, u32, cap);
        errdefer lazy.free(allocator, sites);
        const jumps = try lazy.alloc(allocator, PendingJump, cap);
        return .{ .jumpdest_pcs = pcs, .jumpdest_sites = sites, .pending_jumps = jumps };
    }

    pub fn deinit(s: *Scratch, allocator: std.mem.Allocator) void {
        lazy.free(allocator, s.jumpdest_pcs);
        lazy.free(allocator, s.jumpdest_sites);
        lazy.free(allocator, s.pending_jumps);
        s.* = undefined;
    }
};

/// Upper bound on schedule items needed for `code_len` bytes of bytecode.
pub fn max_items_for(code_len: usize) usize {
    return code_len * 3 + 16;
}

const Builder = struct {
    code: []const u8,
    ft: *const ForkTables,
    items: []Item,
    len: u32 = 0,
    acc: BlockAcc = .{},
    scratch: *Scratch,
    jd_count: u32 = 0,
    jump_count: u32 = 0,
    invalid_slot: u32 = 0,
    is_leaf: bool = true,

    fn emit(b: *Builder, item: Item) void {
        assert(b.len < b.items.len);
        b.items[b.len] = item;
        b.len += 1;
    }

    fn ensure_block(b: *Builder, need_ops: []const u8) void {
        if (!b.acc.active) {
            b.emit(.{ .handler = b.ft.handlers.block_begin });
            const meta_idx = b.len;
            b.emit(.{ .block = BlockMeta.empty });
            b.acc.open(meta_idx);
        }
        var sim = b.acc;
        for (need_ops) |code_byte| {
            const info = op.table[code_byte];
            const cost = b.ft.costs[code_byte];
            if (!sim.can_fit(info.inputs, info.outputs, cost)) {
                b.acc.finalize(b.items);
                b.emit(.{ .handler = b.ft.handlers.block_begin });
                const meta_idx = b.len;
                b.emit(.{ .block = BlockMeta.empty });
                b.acc.open(meta_idx);
                return;
            }
            sim.add_op(info.inputs, info.outputs, cost);
        }
    }

    fn charge_op(b: *Builder, byte: u8) void {
        const info = op.table[byte];
        b.acc.add_op(info.inputs, info.outputs, b.ft.costs[byte]);
    }

    fn record_jump(b: *Builder, site: u32, dest: u256) void {
        assert(b.jump_count < b.scratch.pending_jumps.len);
        const dest_pc: u32 = if (dest < b.code.len) @intCast(dest) else invalid_dest;
        b.scratch.pending_jumps[b.jump_count] = .{ .site = site, .dest_pc = dest_pc };
        b.jump_count += 1;
    }

    fn open_fallthrough_after_static_jumpi(b: *Builder, next_pc: usize, fall_meta_idx: u32) void {
        if (next_pc >= b.code.len or b.code[next_pc] == op.JUMPDEST) {
            b.items[fall_meta_idx] = .{ .block = BlockMeta.empty };
            return;
        }
        b.acc.open(fall_meta_idx);
    }

    /// Try to emit a fused static conditional jump starting at `pc`. Returns new `pc` if matched.
    fn try_fuse_cond_jump(b: *Builder, pc: usize) ?usize {
        const code = b.code;
        const b0 = code[pc];
        // Pattern 1: DUP1 + ISZERO + PUSH1..32 + JUMPI
        if (b0 == op.DUP1 and pc + 3 < code.len and code[pc + 1] == op.ISZERO) {
            if (match_push_jumpi(code, pc + 2)) |m| {
                const ops_seq = [_]u8{ op.DUP1, op.ISZERO, m.push_op, op.JUMPI };
                b.ensure_block(&ops_seq);
                for (ops_seq) |x| b.charge_op(x);
                return b.emit_cond_jump(b.ft.handlers.dup1_iszero_jumpi_static, m);
            }
        }
        // Pattern 1b: DUP1 + PUSH1..32 + JUMPI
        if (b0 == op.DUP1) {
            if (match_push_jumpi(code, pc + 1)) |m| {
                const ops_seq = [_]u8{ op.DUP1, m.push_op, op.JUMPI };
                b.ensure_block(&ops_seq);
                for (ops_seq) |x| b.charge_op(x);
                return b.emit_cond_jump(b.ft.handlers.dup1_jumpi_static, m);
            }
        }
        // Pattern 1c: DUP3 + ISZERO + PUSH1..32 + JUMPI
        if (b0 == op.DUP1 + 2 and pc + 3 < code.len and code[pc + 1] == op.ISZERO) {
            if (match_push_jumpi(code, pc + 2)) |m| {
                const ops_seq = [_]u8{ op.DUP1 + 2, op.ISZERO, m.push_op, op.JUMPI };
                b.ensure_block(&ops_seq);
                for (ops_seq) |x| b.charge_op(x);
                return b.emit_cond_jump(b.ft.handlers.dup3_iszero_jumpi_static, m);
            }
        }
        // Pattern 2: DUP2 + LT + PUSH1..32 + JUMPI
        if (b0 == op.DUP1 + 1 and pc + 3 < code.len and code[pc + 1] == op.LT) {
            if (match_push_jumpi(code, pc + 2)) |m| {
                const ops_seq = [_]u8{ op.DUP1 + 1, op.LT, m.push_op, op.JUMPI };
                b.ensure_block(&ops_seq);
                for (ops_seq) |x| b.charge_op(x);
                return b.emit_cond_jump(b.ft.handlers.dup2_lt_jumpi_static, m);
            }
        }
        // Pattern 3: ISZERO/EQ/LT/GT/SLT/SGT + PUSH1..32 + JUMPI
        const cmp_handler: ?abi.HandlerFn = switch (b0) {
            op.ISZERO => b.ft.handlers.iszero_jumpi_static,
            op.EQ => b.ft.handlers.eq_jumpi_static,
            op.LT => b.ft.handlers.lt_jumpi_static,
            op.GT => b.ft.handlers.gt_jumpi_static,
            op.SLT => b.ft.handlers.slt_jumpi_static,
            op.SGT => b.ft.handlers.sgt_jumpi_static,
            else => null,
        };
        if (cmp_handler) |h| {
            if (match_push_jumpi(code, pc + 1)) |m| {
                const ops_seq = [_]u8{ b0, m.push_op, op.JUMPI };
                b.ensure_block(&ops_seq);
                for (ops_seq) |x| b.charge_op(x);
                return b.emit_cond_jump(h, m);
            }
        }
        return null;
    }

    fn emit_cond_jump(b: *Builder, handler: abi.HandlerFn, m: PushJumpMatch) usize {
        const site = b.len;
        b.emit(.{ .handler = handler });
        b.emit(.{ .target = b.items.ptr });
        b.emit(.{ .block = BlockMeta.empty });
        const fall_meta_idx = b.len;
        b.emit(.{ .block = BlockMeta.empty });
        b.record_jump(site, m.dest);
        b.acc.finalize(b.items);
        b.open_fallthrough_after_static_jumpi(m.next_pc, fall_meta_idx);
        return m.next_pc;
    }

    /// Try to emit a PUSH-led fusion (static jump, const-fold, PUSH+op, PUSH+PUSH).
    fn try_fuse_push(b: *Builder, pc: usize) ?usize {
        const p0 = match_push(b.code, &b.ft.defined, pc) orelse return null;
        if (p0.next_pc >= b.code.len) return null;
        const b1 = b.code[p0.next_pc];
        if (b1 == op.JUMP or b1 == op.JUMPI) {
            return b.emit_push_jump(pc, p0.push_op, b1, p0.imm_len, p0.next_pc);
        }
        if (b.try_fold_const_shift(p0)) |end_pc| return end_pc;
        if (p0.push_op == op.PUSH1 + 19 and b1 == op.AND) {
            if (p0.val == (@as(u256, 1) << 160) - 1) {
                return b.emit_pair(p0.push_op, op.AND, b.ft.handlers.and_mask160, p0.next_pc + 1);
            }
        }
        if (p0.imm_len <= 8) {
            if (b.try_fuse_push_push(p0)) |end_pc| return end_pc;
            if (!b.ft.defined[b1]) return null;
            return b.try_fuse_push_imm64(pc, p0.push_op, b1, p0.imm_len, p0.next_pc);
        }
        return null;
    }

    fn emit_const_push(b: *Builder, val: u256) void {
        if (val == 0 and b.ft.defined[op.PUSH0]) {
            b.emit(.{ .handler = b.ft.handlers.ops[op.PUSH0] });
            return;
        }
        const limbs = abi.to_limbs(val);
        const count: u8 = if (limbs[3] != 0)
            4
        else if (limbs[2] != 0)
            3
        else if (limbs[1] != 0)
            2
        else
            1;
        const push_op: u8 = op.PUSH1 + (count - 1) * 8;
        b.emit(.{ .handler = b.ft.handlers.ops[push_op] });
        for (0..count) |k| b.emit(.{ .imm = limbs[k] });
    }

    fn emit_const_and(b: *Builder, val: u256) void {
        if (val == (@as(u256, 1) << 160) - 1) {
            b.emit(.{ .handler = b.ft.handlers.and_mask160 });
            return;
        }
        if (val <= std.math.maxInt(u64)) {
            b.emit(.{ .handler = b.ft.handlers.push_and_1 });
            b.emit(.{ .imm = @intCast(val) });
            return;
        }
        const limbs = abi.to_limbs(val);
        b.emit(.{ .handler = b.ft.handlers.push_and_4 });
        for (limbs) |limb| b.emit(.{ .imm = limb });
    }

    /// Fold compile-time shift/mask idioms:
    /// - `PUSH a; PUSH b; PUSH c; SHL; SUB [; NOT] [; AND]`
    /// - `PUSH a; PUSH b; SHL|SHR [; AND]`
    fn try_fold_const_shift(b: *Builder, p0: PushMatch) ?usize {
        const code = b.code;
        const p1 = match_push(code, &b.ft.defined, p0.next_pc) orelse return null;
        if (p1.next_pc >= code.len) return null;
        if (match_push(code, &b.ft.defined, p1.next_pc)) |p2| {
            if (p2.next_pc + 1 < code.len and
                code[p2.next_pc] == op.SHL and code[p2.next_pc + 1] == op.SUB and
                b.ft.defined[op.SHL])
            {
                const shifted: u256 = if (p2.val >= 256) 0 else p1.val << @intCast(p2.val);
                var val: u256 = shifted -% p0.val;
                var ops_buf: [7]u8 = .{ p0.push_op, p1.push_op, p2.push_op, op.SHL, op.SUB, 0, 0 };
                var ops_len: usize = 5;
                var end_pc = p2.next_pc + 2;
                if (end_pc < code.len and code[end_pc] == op.NOT) {
                    val = ~val;
                    ops_buf[ops_len] = op.NOT;
                    ops_len += 1;
                    end_pc += 1;
                }
                const fold_and = end_pc < code.len and code[end_pc] == op.AND;
                if (fold_and) {
                    ops_buf[ops_len] = op.AND;
                    ops_len += 1;
                    end_pc += 1;
                }
                b.ensure_block(ops_buf[0..ops_len]);
                for (ops_buf[0..ops_len]) |x| b.charge_op(x);
                if (fold_and) b.emit_const_and(val) else b.emit_const_push(val);
                return end_pc;
            }
        }
        const sh_op = code[p1.next_pc];
        if ((sh_op != op.SHL and sh_op != op.SHR) or !b.ft.defined[sh_op]) return null;
        const val: u256 = if (p1.val >= 256)
            0
        else if (sh_op == op.SHL)
            p0.val << @intCast(p1.val)
        else
            p0.val >> @intCast(p1.val);
        var ops_buf: [4]u8 = .{ p0.push_op, p1.push_op, sh_op, 0 };
        var ops_len: usize = 3;
        var end_pc = p1.next_pc + 1;
        const fold_and = end_pc < code.len and code[end_pc] == op.AND;
        if (fold_and) {
            ops_buf[ops_len] = op.AND;
            ops_len += 1;
            end_pc += 1;
        }
        b.ensure_block(ops_buf[0..ops_len]);
        for (ops_buf[0..ops_len]) |x| b.charge_op(x);
        if (fold_and) b.emit_const_and(val) else b.emit_const_push(val);
        return end_pc;
    }

    fn try_fuse_push_push(b: *Builder, p0: PushMatch) ?usize {
        const code = b.code;
        const p1 = match_push(code, &b.ft.defined, p0.next_pc) orelse return null;
        // Pattern: `PUSH0..8(ret); PUSH1..32(dest); JUMP` -> fused internal call.
        if (p1.next_pc < code.len and code[p1.next_pc] == op.JUMP) {
            const ops_seq = [_]u8{ p0.push_op, p1.push_op, op.JUMP };
            b.ensure_block(&ops_seq);
            for (ops_seq) |x| b.charge_op(x);
            const site = b.len;
            b.emit(.{ .handler = b.ft.handlers.push_jump_static });
            b.emit(.{ .target = b.items.ptr });
            b.emit(.{ .block = BlockMeta.empty });
            b.emit(.{ .imm = @intCast(p0.val) });
            b.record_jump(site, p1.val);
            b.acc.finalize(b.items);
            return p1.next_pc + 1;
        }
        // Never steal `p1` if `p1` leads a static JUMPI, PUSH-op, or stronger fusion.
        if (p1.imm_len > 8) return null;
        if (p1_has_better_fusion(code, &b.ft.defined, p1)) return null;
        const ops_seq = [_]u8{ p0.push_op, p1.push_op };
        b.ensure_block(&ops_seq);
        b.charge_op(p0.push_op);
        b.charge_op(p1.push_op);
        if (p0.push_op == op.PUSH1 and p1.push_op == op.PUSH1) {
            b.emit(.{ .handler = b.ft.handlers.push1_push1 });
            b.emit(.{ .imm = @as(u64, @intCast(p0.val)) | (@as(u64, @intCast(p1.val)) << 8) });
        } else {
            b.emit(.{ .handler = b.ft.handlers.push_push_1 });
            b.emit(.{ .imm = @intCast(p0.val) });
            b.emit(.{ .imm = @intCast(p1.val) });
        }
        return p1.next_pc;
    }

    fn emit_push_jump(b: *Builder, pc: usize, b0: u8, b1: u8, imm_len: u8, next_idx: usize) usize {
        const dest: u256 = if (imm_len == 0) 0 else read_push_imm(b.code, pc + 1, imm_len);
        const ops_seq = [_]u8{ b0, b1 };
        b.ensure_block(&ops_seq);
        b.charge_op(b0);
        b.charge_op(b1);
        if (b1 == op.JUMP) {
            const site = b.len;
            b.emit(.{ .handler = b.ft.handlers.jump_static });
            b.emit(.{ .target = b.items.ptr });
            b.emit(.{ .block = BlockMeta.empty });
            b.record_jump(site, dest);
            b.acc.finalize(b.items);
            return next_idx + 1;
        }
        return b.emit_cond_jump(
            b.ft.handlers.jumpi_static,
            .{ .push_op = b0, .dest = dest, .next_pc = next_idx + 1 },
        );
    }

    fn emit_pair(b: *Builder, b0: u8, b1: u8, handler: abi.HandlerFn, ret_pc: usize) usize {
        const ops_seq = [_]u8{ b0, b1 };
        b.ensure_block(&ops_seq);
        b.charge_op(b0);
        b.charge_op(b1);
        b.emit(.{ .handler = handler });
        return ret_pc;
    }

    fn try_fuse_push_imm64(
        b: *Builder,
        pc: usize,
        b0: u8,
        b1: u8,
        imm_len: u8,
        next_idx: usize,
    ) ?usize {
        const imm64: u64 = if (imm_len == 0) 0 else read_push_u64(b.code, pc + 1, imm_len);
        if (b.try_fuse_push_cmp_jumpi(b0, b1, imm64, next_idx)) |end_pc| return end_pc;
        // Pattern: `PUSH0..8 + DUP3 + ADD + MSTORE`.
        if (b1 == op.DUP1 + 2 and next_idx + 2 < b.code.len and
            b.code[next_idx + 1] == op.ADD and b.code[next_idx + 2] == op.MSTORE)
        {
            const ops_seq = [_]u8{ b0, op.DUP1 + 2, op.ADD, op.MSTORE };
            b.ensure_block(&ops_seq);
            for (ops_seq) |x| b.charge_op(x);
            b.emit(.{ .handler = b.ft.handlers.push_dup3_add_mstore });
            b.emit(.{ .imm = imm64 });
            return next_idx + 3;
        }
        if (b1 == op.ADD and next_idx + 1 < b.code.len and b.code[next_idx + 1] == op.DUP1) {
            const ops_seq = [_]u8{ b0, op.ADD, op.DUP1 };
            b.ensure_block(&ops_seq);
            for (ops_seq) |x| b.charge_op(x);
            b.emit(.{ .handler = b.ft.handlers.push_add_dup1 });
            b.emit(.{ .imm = imm64 });
            return next_idx + 2;
        }
        if (b1 == op.SWAP1 and next_idx + 1 < b.code.len and b.code[next_idx + 1] == op.SUB) {
            const ops_seq = [_]u8{ b0, op.SWAP1, op.SUB };
            b.ensure_block(&ops_seq);
            for (ops_seq) |x| b.charge_op(x);
            b.emit(.{ .handler = b.ft.handlers.push_swap1_sub });
            b.emit(.{ .imm = imm64 });
            return next_idx + 2;
        }
        const h: ?abi.HandlerFn = switch (b1) {
            op.ADD => b.ft.handlers.push_add_1,
            op.SUB => b.ft.handlers.push_sub_1,
            op.MUL => b.ft.handlers.push_mul_1,
            op.DIV => b.ft.handlers.push_div_1,
            op.AND => b.ft.handlers.push_and_1,
            op.OR => b.ft.handlers.push_or_1,
            op.XOR => b.ft.handlers.push_xor_1,
            op.SHL => b.ft.handlers.push_shl_1,
            op.SHR => b.ft.handlers.push_shr_1,
            op.EQ => b.ft.handlers.push_eq_1,
            op.LT => b.ft.handlers.push_lt_1,
            op.GT => b.ft.handlers.push_gt_1,
            op.MLOAD => b.ft.handlers.push_mload_1,
            op.MSTORE => b.ft.handlers.push_mstore_1,
            else => null,
        };
        const handler = h orelse return null;
        _ = b.emit_pair(b0, b1, handler, next_idx + 1);
        b.emit(.{ .imm = imm64 });
        return next_idx + 1;
    }

    fn try_fuse_push_cmp_jumpi(
        b: *Builder,
        b0: u8,
        b1: u8,
        imm64: u64,
        next_idx: usize,
    ) ?usize {
        const cmp_j: abi.HandlerFn = switch (b1) {
            op.EQ => b.ft.handlers.push_eq_jumpi_static,
            op.LT => b.ft.handlers.push_lt_jumpi_static,
            op.GT => b.ft.handlers.push_gt_jumpi_static,
            else => return null,
        };
        const m = match_push_jumpi(b.code, next_idx + 1) orelse return null;
        const ops_seq = [_]u8{ b0, b1, m.push_op, op.JUMPI };
        b.ensure_block(&ops_seq);
        for (ops_seq) |x| b.charge_op(x);
        const site = b.len;
        b.emit(.{ .handler = cmp_j });
        b.emit(.{ .target = b.items.ptr });
        b.emit(.{ .block = BlockMeta.empty });
        const fall_meta_idx = b.len;
        b.emit(.{ .block = BlockMeta.empty });
        b.emit(.{ .imm = imm64 });
        b.record_jump(site, m.dest);
        b.acc.finalize(b.items);
        b.open_fallthrough_after_static_jumpi(m.next_pc, fall_meta_idx);
        return m.next_pc;
    }

    fn try_fuse_misc(b: *Builder, pc: usize) ?usize {
        const code = b.code;
        if (pc + 1 >= code.len) return null;
        const b0 = code[pc];
        const b1 = code[pc + 1];
        if (b0 == op.SWAP1) {
            if (b.try_fuse_swap1(pc, b1)) |end_pc| return end_pc;
        }
        if (b0 == op.DUP1 + 1 and b1 == op.MSTORE) {
            if (match_push(code, &b.ft.defined, pc + 2)) |pm| {
                if (pm.imm_len <= 8 and pm.next_pc < code.len and code[pm.next_pc] == op.ADD) {
                    const ops_seq = [_]u8{ op.DUP1 + 1, op.MSTORE, pm.push_op, op.ADD };
                    b.ensure_block(&ops_seq);
                    for (ops_seq) |x| b.charge_op(x);
                    b.emit(.{ .handler = b.ft.handlers.dup2_mstore_push_add });
                    b.emit(.{ .imm = @intCast(pm.val) });
                    return pm.next_pc + 1;
                }
            }
        }
        if (b0 == op.POP and b1 == op.POP and pc + 2 < code.len and code[pc + 2] == op.POP) {
            var count: usize = 3;
            while (count < 16 and pc + count < code.len and code[pc + count] == op.POP) {
                count += 1;
            }
            var ops_buf: [16]u8 = @splat(op.POP);
            b.ensure_block(ops_buf[0..count]);
            for (0..count) |_| b.charge_op(op.POP);
            b.emit(.{ .handler = b.ft.handlers.pop_n });
            b.emit(.{ .imm = count });
            return pc + count;
        }
        const pair_handler = match_pair_handler(&b.ft.handlers, b0, b1) orelse return null;
        return b.emit_pair(b0, b1, pair_handler, pc + 2);
    }

    fn try_fuse_swap1(b: *Builder, pc: usize, b1: u8) ?usize {
        if (b1 == op.JUMP) {
            const ops_seq = [_]u8{ op.SWAP1, op.JUMP };
            b.ensure_block(&ops_seq);
            b.charge_op(op.SWAP1);
            b.charge_op(op.JUMP);
            b.emit(.{ .handler = b.ft.handlers.swap1_jump });
            b.acc.finalize(b.items);
            return pc + 2;
        }
        const pm = match_push(b.code, &b.ft.defined, pc + 1) orelse return null;
        if (pm.next_pc >= b.code.len or b.code[pm.next_pc] != op.JUMP) return null;
        const ops_seq = [_]u8{ op.SWAP1, pm.push_op, op.JUMP };
        b.ensure_block(&ops_seq);
        for (ops_seq) |x| b.charge_op(x);
        const site = b.len;
        b.emit(.{ .handler = b.ft.handlers.swap1_jump_static });
        b.emit(.{ .target = b.items.ptr });
        b.emit(.{ .block = BlockMeta.empty });
        b.record_jump(site, pm.val);
        b.acc.finalize(b.items);
        return pm.next_pc + 1;
    }

    fn emit_single(b: *Builder, pc: usize) usize {
        const byte = b.code[pc];
        if (byte == op.JUMPDEST) {
            b.acc.finalize(b.items);
            const site = b.len;
            assert(b.jd_count < b.scratch.jumpdest_pcs.len);
            b.scratch.jumpdest_pcs[b.jd_count] = @intCast(pc);
            b.scratch.jumpdest_sites[b.jd_count] = site;
            b.jd_count += 1;
            b.emit(.{ .handler = b.ft.handlers.ops[op.JUMPDEST] });
            const meta_idx = b.len;
            b.emit(.{ .block = BlockMeta.empty });
            b.acc.open(meta_idx);
            b.charge_op(op.JUMPDEST);
            return pc + 1;
        }
        const info = op.table[byte];
        const cost = b.ft.costs[byte];
        if (!b.acc.active or !b.acc.can_fit(info.inputs, info.outputs, cost)) {
            if (b.acc.active) b.acc.finalize(b.items);
            b.emit(.{ .handler = b.ft.handlers.block_begin });
            const meta_idx = b.len;
            b.emit(.{ .block = BlockMeta.empty });
            b.acc.open(meta_idx);
        }
        if (!b.ft.defined[byte]) {
            b.emit(.{ .handler = b.ft.handlers.ops[byte] });
            b.acc.finalize(b.items);
            return pc + 1;
        }
        b.acc.add_op(info.inputs, info.outputs, cost);
        b.emit(.{ .handler = b.ft.handlers.ops[byte] });
        switch (byte) {
            op.CALL,
            op.CALLCODE,
            op.DELEGATECALL,
            op.STATICCALL,
            op.CREATE,
            op.CREATE2,
            op.SELFDESTRUCT,
            => b.is_leaf = false,
            else => {},
        }
        if (byte >= op.PUSH1 and byte <= op.PUSH32) {
            const imm_len: u8 = byte - op.PUSH1 + 1;
            const val = read_push_imm(b.code, pc + 1, imm_len);
            const limbs = abi.to_limbs(val);
            const count: u8 = (imm_len + 7) / 8;
            for (0..count) |k| b.emit(.{ .imm = limbs[k] });
            return @min(b.code.len, pc + 1 + imm_len);
        }
        if (byte == op.PC) b.emit(.{ .pc = pc });
        if (is_terminator(&b.ft.defined, byte) or ends_block_fallthrough(byte)) {
            b.acc.finalize(b.items);
        }
        return pc + 1;
    }
};

const PushMatch = struct { push_op: u8, imm_len: u8, val: u256, next_pc: usize };

fn match_push(code: []const u8, defined: *const [256]bool, pc: usize) ?PushMatch {
    if (pc >= code.len) return null;
    const b0 = code[pc];
    if (b0 == op.PUSH0 and defined[op.PUSH0]) {
        return .{ .push_op = op.PUSH0, .imm_len = 0, .val = 0, .next_pc = pc + 1 };
    }
    if (b0 >= op.PUSH1 and b0 <= op.PUSH32) {
        const imm_len: u8 = b0 - op.PUSH1 + 1;
        const next_pc = @min(code.len, pc + 1 + imm_len);
        return .{
            .push_op = b0,
            .imm_len = imm_len,
            .val = read_push_imm(code, pc + 1, imm_len),
            .next_pc = next_pc,
        };
    }
    return null;
}

fn match_pair_handler(h: *const handlers.HandlerTable, b0: u8, b1: u8) ?abi.HandlerFn {
    if (b0 == op.SWAP1 and b1 == op.POP) return h.swap1_pop;
    if (b0 == op.SWAP1 + 1 and b1 == op.SWAP1) return h.swap2_swap1;
    if (b0 == op.POP and b1 == op.POP) return h.pop_pop;
    if (b0 == op.DUP1 and b1 == op.ISZERO) return h.dup1_iszero;
    if (b0 == op.DUP1 + 1 and b1 == op.MSTORE) return h.dup2_mstore;
    if (b0 == op.ADD and b1 == op.MSTORE) return h.add_mstore;
    if (b0 == op.ADD and b1 == op.MLOAD) return h.add_mload;
    if (b0 == op.DUP1 and b1 == op.ADD) return h.dup_add_1;
    if (b0 == op.DUP1 + 1 and b1 == op.ADD) return h.dup_add_2;
    if (b0 == op.DUP1 + 2 and b1 == op.ADD) return h.dup_add_3;
    if (b0 == op.DUP1 + 3 and b1 == op.ADD) return h.dup_add_4;
    return null;
}

fn p1_has_better_fusion(code: []const u8, defined: *const [256]bool, p1: PushMatch) bool {
    if (p1.next_pc >= code.len) return false;
    const nxt = code[p1.next_pc];
    switch (nxt) {
        op.JUMP,
        op.JUMPI,
        op.ADD,
        op.SUB,
        op.MUL,
        op.DIV,
        op.AND,
        op.OR,
        op.XOR,
        op.SHL,
        op.SHR,
        op.EQ,
        op.LT,
        op.GT,
        op.MLOAD,
        op.MSTORE,
        op.SWAP1,
        => return true,
        op.DUP1 + 2 => return p1.next_pc + 2 < code.len and
            code[p1.next_pc + 1] == op.ADD and code[p1.next_pc + 2] == op.MSTORE,
        else => {},
    }
    const p2 = match_push(code, defined, p1.next_pc) orelse return false;
    if (p2.next_pc >= code.len) return false;
    const after_p2 = code[p2.next_pc];
    if (after_p2 == op.JUMP or after_p2 == op.SHL or after_p2 == op.SHR) return true;
    const p3 = match_push(code, defined, p2.next_pc) orelse return false;
    return p3.next_pc + 1 < code.len and code[p3.next_pc] == op.SHL and
        code[p3.next_pc + 1] == op.SUB;
}

const PushJumpMatch = struct { push_op: u8, dest: u256, next_pc: usize };

fn match_push_jumpi(code: []const u8, pc: usize) ?PushJumpMatch {
    if (pc >= code.len) return null;
    const b0 = code[pc];
    if (b0 < op.PUSH1 or b0 > op.PUSH32) return null;
    const imm_len: u8 = b0 - op.PUSH1 + 1;
    const j_pc = pc + 1 + imm_len;
    if (j_pc >= code.len or code[j_pc] != op.JUMPI) return null;
    return .{
        .push_op = b0,
        .dest = read_push_imm(code, pc + 1, imm_len),
        .next_pc = j_pc + 1,
    };
}

/// Compile `code` for `fork` into `item_buf` and `bucket_buf`.
/// Returns the compiled schedule plus the counts of items and buckets consumed.
pub const CompileResult = struct {
    schedule: CompiledSchedule,
    items_used: usize,
    buckets_used: usize,
};

pub fn compile(
    fork: Fork,
    code: []const u8,
    item_buf: []Item,
    bucket_buf: []JumpTable.Bucket,
    scratch: *Scratch,
) CompileResult {
    assert(code.len <= std.math.maxInt(u32));
    assert(item_buf.len >= max_items_for(code.len));
    const ft = &all_fork_tables[@backingInt(fork)];
    var b = Builder{
        .code = code,
        .ft = ft,
        .items = item_buf,
        .scratch = scratch,
    };
    var pc: usize = 0;
    while (pc < code.len) {
        const byte = code[pc];
        const fused: ?usize = switch (byte) {
            op.PUSH0, op.PUSH1...op.PUSH32 => b.try_fuse_push(pc),
            op.DUP1, op.DUP1 + 1, op.DUP1 + 2 => b.try_fuse_cond_jump(pc) orelse
                b.try_fuse_misc(pc),
            op.DUP1 + 3, op.ADD => b.try_fuse_misc(pc),
            op.ISZERO, op.EQ, op.LT, op.GT, op.SLT, op.SGT => b.try_fuse_cond_jump(pc),
            op.SWAP1, op.SWAP1 + 1, op.POP => b.try_fuse_misc(pc),
            else => null,
        };
        pc = fused orelse b.emit_single(pc);
    }
    b.emit(.{ .handler = ft.handlers.ops[op.STOP] });
    b.acc.finalize(b.items);
    b.invalid_slot = b.len;
    b.emit(.{ .handler = ft.handlers.invalid_jump_target });
    const jt_res = build_jump_table(b.items, scratch, b.jd_count, bucket_buf);
    resolve_static_jumps(&b, &jt_res.table);
    return .{
        .schedule = .{
            .items = b.items[0..b.len],
            .jump_table = jt_res.table,
            .code_len = @intCast(code.len),
            .is_leaf = b.is_leaf,
        },
        .items_used = b.len,
        .buckets_used = jt_res.used,
    };
}

const BuiltJumpTable = struct { table: JumpTable, used: usize };

pub fn jump_table_buckets_for(jd_count: usize) usize {
    if (jd_count == 0) return 0;
    return std.math.ceilPowerOfTwoAssert(usize, @max(jd_count * 2, 4));
}

fn build_jump_table(
    items: []const Item,
    scratch: *const Scratch,
    jd_count: u32,
    bucket_buf: []JumpTable.Bucket,
) BuiltJumpTable {
    if (jd_count == 0) return .{ .table = .{ .buckets = &.{}, .shift = 0 }, .used = 0 };
    const cap2 = jump_table_buckets_for(jd_count);
    const cap4 = std.math.ceilPowerOfTwoAssert(usize, @max(jd_count * 4, 4));
    const cap = if (cap4 <= bucket_buf.len) cap4 else cap2;
    assert(bucket_buf.len >= cap);
    const buckets = bucket_buf[0..cap];
    const invalid_ptr = items.ptr;
    for (buckets) |*bk| bk.* = .{ .pc = JumpTable.empty_pc, .cursor = invalid_ptr };
    const shift: u5 = @intCast(32 - @ctz(cap));
    const mask = cap - 1;
    for (0..jd_count) |i| {
        const pc = scratch.jumpdest_pcs[i];
        const site = scratch.jumpdest_sites[i];
        var idx: usize = @intCast((pc *% JumpTable.hash_mult) >> shift);
        while (buckets[idx].pc != JumpTable.empty_pc) idx = (idx + 1) & mask;
        buckets[idx] = .{ .pc = pc, .cursor = items.ptr + site };
    }
    return .{ .table = .{ .buckets = buckets, .shift = shift }, .used = cap };
}

fn resolve_static_jumps(b: *Builder, table: *const JumpTable) void {
    const invalid_cursor = b.items.ptr + b.invalid_slot;
    for (b.scratch.pending_jumps[0..b.jump_count]) |pj| {
        if (pj.dest_pc != invalid_dest) {
            if (table.find(pj.dest_pc)) |jd_cursor| {
                // Skip the JUMPDEST handler itself: fold its BlockMeta into the jump site.
                b.items[pj.site + 1] = .{ .target = jd_cursor + 2 };
                b.items[pj.site + 2] = jd_cursor[1];
                continue;
            }
        }
        b.items[pj.site + 1] = .{ .target = invalid_cursor };
        b.items[pj.site + 2] = .{ .block = BlockMeta.empty };
    }
}

/// Bounded process-lifetime Tier 1 schedule cache keyed by `(code_hash, fork)`.
pub const ScheduleCache = struct {
    items: []Item,
    items_used: usize = 0,
    buckets: []JumpTable.Bucket,
    buckets_used: usize = 0,
    entries: []Entry,
    count: u32 = 0,
    full: bool = false,
    scratch: Scratch,
    /// Direct-mapped seen-once table for Tier 0 -> Tier 1 promotion (Call #1 runs Tier 0,
    /// Call #2 compiles Tier 1). Collisions only shift promotion by one call.
    seen: [1024]u64 = @splat(0),

    const Entry = struct {
        hash: [32]u8,
        fork: Fork,
        schedule: CompiledSchedule,
        occupied: bool,
    };

    pub fn init(
        allocator: std.mem.Allocator,
        items_cap: usize,
        buckets_cap: usize,
        entries_cap: u32,
        max_code_bytes: usize,
    ) !ScheduleCache {
        assert(std.math.isPowerOfTwo(entries_cap) and entries_cap >= 4);
        const items = try lazy.alloc(allocator, Item, items_cap);
        errdefer lazy.free(allocator, items);
        const buckets = try lazy.alloc(allocator, JumpTable.Bucket, buckets_cap);
        errdefer lazy.free(allocator, buckets);
        const entries = try allocator.alloc(Entry, entries_cap);
        errdefer allocator.free(entries);
        for (entries) |*e| e.occupied = false;
        const scratch = try Scratch.init(allocator, max_code_bytes);
        return .{
            .items = items,
            .buckets = buckets,
            .entries = entries,
            .scratch = scratch,
        };
    }

    pub fn deinit(c: *ScheduleCache, allocator: std.mem.Allocator) void {
        lazy.free(allocator, c.items);
        lazy.free(allocator, c.buckets);
        allocator.free(c.entries);
        c.scratch.deinit(allocator);
        c.* = undefined;
    }

    pub fn reset(c: *ScheduleCache) void {
        for (c.entries) |*e| e.occupied = false;
        c.items_used = 0;
        c.buckets_used = 0;
        c.count = 0;
        c.full = false;
        @memset(&c.seen, 0);
    }

    /// Returns true if `hash` was seen before (so caller should promote to Tier 1);
    /// otherwise records it and returns false (Call #1 runs Tier 0).
    pub fn mark_seen(c: *ScheduleCache, hash: *const [32]u8) bool {
        const tag = std.mem.readInt(u64, hash[0..8], .little) | 1;
        const idx: usize = @intCast((tag >> 10) & (c.seen.len - 1));
        if (c.seen[idx] == tag) return true;
        c.seen[idx] = tag;
        return false;
    }

    /// Size-aware Tier 0 -> Tier 1 promotion gate: short contracts (<512 B) promote on call #2,
    /// larger contracts on call #3 so 2-call cold transactions (e.g. token A + token B) avoid
    /// compiling a multi-KB schedule mid-transaction.
    pub fn mark_seen_code(c: *ScheduleCache, hash: *const [32]u8, code_len: usize) bool {
        if (code_len < 512) return c.mark_seen(hash);
        const base = std.mem.readInt(u64, hash[0..8], .little) & ~@as(u64, 3);
        const idx: usize = @intCast((base >> 10) & (c.seen.len - 1));
        const cur = c.seen[idx];
        if (cur == (base | 2)) return true;
        c.seen[idx] = if (cur == (base | 1)) (base | 2) else (base | 1);
        return false;
    }

    fn slot_index(c: *const ScheduleCache, hash: *const [32]u8, fork: Fork) usize {
        const tag = @as(u64, @backingInt(fork)) *% 0x9E37_79B9;
        const raw = std.mem.readInt(u64, hash[0..8], .little) ^ tag;
        return @as(usize, @truncate(raw)) & (c.entries.len - 1);
    }

    inline fn hash_eql(a: *const [32]u8, b: *const [32]u8) bool {
        const d0 = std.mem.readInt(u64, a[0..8], .little) ^
            std.mem.readInt(u64, b[0..8], .little);
        const d1 = std.mem.readInt(u64, a[8..16], .little) ^
            std.mem.readInt(u64, b[8..16], .little);
        const d2 = std.mem.readInt(u64, a[16..24], .little) ^
            std.mem.readInt(u64, b[16..24], .little);
        const d3 = std.mem.readInt(u64, a[24..32], .little) ^
            std.mem.readInt(u64, b[24..32], .little);
        return (d0 | d1 | d2 | d3) == 0;
    }

    pub fn get(c: *const ScheduleCache, hash: *const [32]u8, fork: Fork) ?*const CompiledSchedule {
        if (c.count == 0) return null;
        var idx = c.slot_index(hash, fork);
        var probes: usize = 0;
        while (probes < c.entries.len) : (probes += 1) {
            const e = &c.entries[idx];
            if (!e.occupied) return null;
            if (e.fork == fork and hash_eql(&e.hash, hash)) return &e.schedule;
            idx = (idx + 1) & (c.entries.len - 1);
        }
        unreachable; // Table stays <= 3/4 full.
    }

    pub fn put(
        c: *ScheduleCache,
        hash: *const [32]u8,
        fork: Fork,
        code: []const u8,
    ) ?*const CompiledSchedule {
        if (code.len > c.scratch.jumpdest_pcs.len) return null;
        const need_items = max_items_for(code.len);
        const need_buckets = jump_table_buckets_for(code.len);
        const table_full = (c.count + 1) * 4 > c.entries.len * 3;
        if (table_full or c.items.len - c.items_used < need_items or
            c.buckets.len - c.buckets_used < need_buckets)
        {
            c.full = true;
            return null;
        }
        const res = compile(
            fork,
            code,
            c.items[c.items_used..],
            c.buckets[c.buckets_used..],
            &c.scratch,
        );
        c.items_used += res.items_used;
        c.buckets_used += res.buckets_used;
        var idx = c.slot_index(hash, fork);
        while (c.entries[idx].occupied) idx = (idx + 1) & (c.entries.len - 1);
        c.entries[idx] = .{
            .hash = hash.*,
            .fork = fork,
            .schedule = res.schedule,
            .occupied = true,
        };
        c.count += 1;
        return &c.entries[idx].schedule;
    }
};
