//! Compile-time virtual stack and register allocator for AArch64 Tier 2 JIT.
//!
//! Inside a basic block the top of the EVM stack stays in a virtual value list:
//! `const_u256`, `reg64` (known 64-bit value with upper 3 limbs statically zero),
//! `reg256` (4 register limbs where `zr` denotes a known-zero limb), or `mem_slot`.
//! PUSH, DUP, SWAP, and POP emit zero instructions; arithmetic operates directly on
//! register limbs and reuses dead operand registers (`alloc_over`).

const std = @import("std");
const assert = std.debug.assert;
const a64 = @import("arm64_emit.zig");
const analysis = @import("analysis.zig");

const Emitter = a64.Emitter;
pub const Reg = a64.Reg;
pub const zr: Reg = a64.xzr;
pub const Error = a64.Error || error{OutOfRegisters};

/// Pinned run-state registers (all callee-saved on AAPCS64).
pub const R = struct {
    pub const ctx: Reg = 19;
    pub const sp: Reg = 20;
    pub const gas: Reg = 21;
    pub const base: Reg = 22;
    pub const limit: Reg = 23;
    pub const helpers: Reg = 24;
    pub const code_base: Reg = 25;
    pub const call: Reg = a64.ip0;
};

/// Scratch registers never allocated to virtual values.
pub const T = struct {
    pub const a: Reg = 16;
    pub const b: Reg = 17;
    pub const c: Reg = 15;
    pub const d: Reg = 14;
};

pub const parked_count = 14;
pub const preserved = [_]Reg{ 26, 27, 28 };
pub const alloc_count = parked_count + preserved.len;
pub const alloc_mask: u32 = ((1 << parked_count) - 1) | (1 << 26) | (1 << 27) | (1 << 28);

pub const Limbs = [4]Reg;
pub const zero_limbs: Limbs = @splat(zr);
pub const max_carry = analysis.max_carry;

comptime {
    assert(4 * max_carry <= alloc_count);
}

pub fn limb_of(value: u256, index: usize) u64 {
    return @truncate(value >> @intCast(index * 64));
}

pub fn carry_regs(position: usize) Limbs {
    assert(position < max_carry);
    const first: Reg = @intCast(4 * position);
    return .{ first, first + 1, first + 2, first + 3 };
}

pub const VVal = union(enum) {
    const_u256: u256,
    reg64: Reg,
    reg256: Limbs,
    mem_slot: i32,

    pub fn from_limbs(limbs: Limbs) VVal {
        if (limbs[1] == zr and limbs[2] == zr and limbs[3] == zr) {
            return if (limbs[0] == zr) .{ .const_u256 = 0 } else .{ .reg64 = limbs[0] };
        }
        return .{ .reg256 = limbs };
    }

    pub fn is_narrow(self: VVal) bool {
        return switch (self) {
            .const_u256 => |v| v <= std.math.maxInt(u64),
            .reg64 => true,
            .reg256 => |l| l[1] == zr and l[2] == zr and l[3] == zr,
            .mem_slot => false,
        };
    }
};

pub const Entry = struct {
    val: VVal,
    synced: bool,
    id: u32 = 0,
};

pub const VStack = struct {
    e: *Emitter,
    allocator: std.mem.Allocator,
    items: std.ArrayList(Entry) = .empty,
    depth: i32 = 0,
    refs: [32]u32 = @splat(0),
    free: u32 = alloc_mask,
    next: u8 = 0,
    first_reg: usize = 0,
    next_id: u32 = 1,

    fn fresh_id(self: *VStack) u32 {
        const id = self.next_id;
        self.next_id +%= 1;
        if (self.next_id == 0) self.next_id = 1;
        return id;
    }

    pub fn init(allocator: std.mem.Allocator, e: *Emitter) VStack {
        return .{ .e = e, .allocator = allocator };
    }

    pub fn deinit(self: *VStack) void {
        self.items.deinit(self.allocator);
    }

    pub fn begin(self: *VStack, min_stack: u16) Error!void {
        self.items.clearRetainingCapacity();
        self.refs = @splat(0);
        self.free = alloc_mask;
        try self.items.ensureTotalCapacity(self.allocator, min_stack);
        self.items.items.len = min_stack;
        self.rebase();
    }

    pub fn begin_carried(self: *VStack, min_stack: u16, carry: u8) Error!void {
        assert(carry <= min_stack and carry <= max_carry);
        try self.begin(min_stack);
        for (0..carry) |position| {
            const limbs = carry_regs(position);
            for (limbs) |reg| {
                self.refs[reg] = 1;
                self.free &= ~(@as(u32, 1) << @intCast(reg));
            }
            self.items.items[min_stack - 1 - position] = .{
                .val = .{ .reg256 = limbs },
                .synced = false,
                .id = self.fresh_id(),
            };
        }
        self.first_reg = min_stack - carry;
    }

    pub fn begin_carried_narrow64(self: *VStack, min_stack: u16, pin_reg: ?Reg) Error!void {
        assert(min_stack == 1);
        try self.begin(min_stack);
        const reg = carry_regs(0)[0];
        assert(reg < parked_count);
        self.refs[reg] = 1;
        self.free &= ~(@as(u32, 1) << @intCast(reg));
        if (pin_reg) |pin| {
            assert((self.free & (@as(u32, 1) << @intCast(pin))) != 0);
            self.refs[pin] = 1;
            self.free &= ~(@as(u32, 1) << @intCast(pin));
        }
        self.items.items[0] = .{
            .val = .{ .reg64 = reg },
            .synced = false,
            .id = self.fresh_id(),
        };
        self.first_reg = 0;
    }

    pub fn extend(self: *VStack, extra: usize) Error!void {
        if (extra == 0) return;
        const old = self.items.items.len;
        try self.items.ensureUnusedCapacity(self.allocator, extra);
        self.items.items.len = old + extra;
        const items = self.items.items;
        @memmove(items[extra..], items[0..old]);
        self.depth += @intCast(extra);
        for (items[0..extra], 0..) |*entry, index| {
            entry.* = .{
                .val = .{ .mem_slot = self.home(index) },
                .synced = true,
                .id = self.fresh_id(),
            };
        }
        self.first_reg += extra;
    }

    pub fn is_flushed(self: *const VStack) bool {
        if (self.depth != self.items.items.len) return false;
        for (self.items.items) |entry| {
            if (!entry.synced) return false;
        }
        return true;
    }

    fn rebase(self: *VStack) void {
        self.depth = @intCast(self.items.items.len);
        self.first_reg = self.items.items.len;
        for (self.items.items, 0..) |*entry, index| {
            entry.* = .{
                .val = .{ .mem_slot = self.home(index) },
                .synced = true,
                .id = self.fresh_id(),
            };
        }
    }

    pub fn len(self: *const VStack) usize {
        return self.items.items.len;
    }

    pub fn home(self: *const VStack, index: usize) i32 {
        return 32 * (self.depth - 1 - @as(i32, @intCast(index)));
    }

    pub fn alloc(self: *VStack) Error!Reg {
        while (self.free == 0) try self.spill_deepest();
        const from_next = self.free & ~((@as(u32, 1) << @intCast(self.next)) - 1);
        const reg: u8 = @ctz(if (from_next != 0) from_next else self.free);
        self.free &= ~(@as(u32, 1) << @intCast(reg));
        self.refs[reg] = 1;
        self.next = (reg + 1) % 32;
        return @intCast(reg);
    }

    pub fn alloc_over(self: *VStack, x: Reg, y: Reg) Error!Reg {
        for ([_]Reg{ x, y }) |reg| {
            if (reg != zr and self.refs[reg] == 1) return self.retain(reg);
        }
        return self.alloc();
    }

    pub fn alloc4(self: *VStack) Error!Limbs {
        var limbs: Limbs = zero_limbs;
        errdefer self.release(limbs);
        for (&limbs) |*reg| reg.* = try self.alloc();
        return limbs;
    }

    pub fn retain(self: *VStack, reg: Reg) Reg {
        if (reg != zr) self.refs[reg] += 1;
        return reg;
    }

    pub fn release_reg(self: *VStack, reg: Reg) void {
        if (reg == zr) return;
        assert(self.refs[reg] > 0);
        self.refs[reg] -= 1;
        if (self.refs[reg] == 0) self.free |= @as(u32, 1) << @intCast(reg);
    }

    pub fn release(self: *VStack, limbs: Limbs) void {
        for (limbs) |reg| self.release_reg(reg);
    }

    pub fn release_val(self: *VStack, val: VVal) void {
        switch (val) {
            .reg64 => |reg| self.release_reg(reg),
            .reg256 => |limbs| self.release(limbs),
            .const_u256, .mem_slot => {},
        }
    }

    fn holds_register(val: VVal) bool {
        return switch (val) {
            .reg64 => true,
            .reg256 => |limbs| for (limbs) |reg| {
                if (reg != zr) break true;
            } else false,
            .const_u256, .mem_slot => false,
        };
    }

    fn spill_deepest(self: *VStack) Error!void {
        var index = self.first_reg;
        while (index < self.items.items.len) : (index += 1) {
            if (!holds_register(self.items.items[index].val)) continue;
            self.first_reg = index + 1;
            return self.spill(index);
        }
        self.first_reg = self.items.items.len;
        return error.OutOfRegisters;
    }

    fn note_register(self: *VStack, index: usize) void {
        self.first_reg = @min(self.first_reg, index);
    }

    fn spill(self: *VStack, index: usize) Error!void {
        const entry = &self.items.items[index];
        if (!entry.synced) try self.store(entry.val, self.home(index));
        self.release_val(entry.val);
        entry.* = .{ .val = .{ .mem_slot = self.home(index) }, .synced = true, .id = entry.id };
    }

    pub fn add_offset(self: *VStack, rd: Reg, rn: Reg, delta: i64) Error!void {
        const e = self.e;
        if (delta == 0) {
            if (rd != rn) try e.mov(rd, rn);
            return;
        }
        const mag: u32 = std.math.cast(u32, @abs(delta)) orelse return error.ImmediateOutOfRange;
        if (mag >> 24 != 0) return error.ImmediateOutOfRange;
        var src = rn;
        for ([_]u32{ mag & 0xFFF000, mag & 0xFFF }) |part| {
            if (part == 0) continue;
            if (delta > 0) try e.add_imm(rd, src, part) else try e.sub_imm(rd, src, part);
            src = rd;
        }
    }

    const Slot = struct { base: Reg, offset: i32 };

    fn slot(self: *VStack, offset: i32) Error!Slot {
        if (offset >= -512 and offset + 16 <= 504) return .{ .base = R.sp, .offset = offset };
        try self.add_offset(T.c, R.sp, offset);
        return .{ .base = T.c, .offset = 0 };
    }

    pub fn store_limbs(self: *VStack, limbs: Limbs, offset: i32) Error!void {
        const at = try self.slot(offset);
        try self.e.stp(limbs[0], limbs[1], at.base, at.offset, .offset);
        try self.e.stp(limbs[2], limbs[3], at.base, at.offset + 16, .offset);
    }

    pub fn store_const(self: *VStack, value: u256, offset: i32) Error!void {
        const at = try self.slot(offset);
        for (0..2) |half| {
            var regs = [2]Reg{ zr, zr };
            for (0..2) |k| {
                const limb = limb_of(value, half * 2 + k);
                if (limb == 0) continue;
                regs[k] = if (k == 0) T.a else T.b;
                try self.e.mov_imm64(regs[k], limb);
            }
            const off = at.offset + @as(i32, @intCast(half * 16));
            try self.e.stp(regs[0], regs[1], at.base, off, .offset);
        }
    }

    pub fn store(self: *VStack, val: VVal, offset: i32) Error!void {
        switch (val) {
            .const_u256 => |v| try self.store_const(v, offset),
            .reg64 => |reg| try self.store_limbs(.{ reg, zr, zr, zr }, offset),
            .reg256 => |limbs| try self.store_limbs(limbs, offset),
            .mem_slot => {},
        }
    }

    pub fn load_into(self: *VStack, limbs: Limbs, offset: i32) Error!void {
        const at = try self.slot(offset);
        try self.e.ldp(limbs[0], limbs[1], at.base, at.offset, .offset);
        try self.e.ldp(limbs[2], limbs[3], at.base, at.offset + 16, .offset);
    }

    pub fn to_regs(self: *VStack, val: VVal) Error!Limbs {
        switch (val) {
            .const_u256 => |value| {
                var limbs: Limbs = zero_limbs;
                errdefer self.release(limbs);
                for (&limbs, 0..) |*reg, index| {
                    const limb = limb_of(value, index);
                    if (limb == 0) continue;
                    reg.* = try self.alloc();
                    try self.e.mov_imm64(reg.*, limb);
                }
                return limbs;
            },
            .reg64 => |reg| return .{ reg, zr, zr, zr },
            .reg256 => |limbs| return limbs,
            .mem_slot => |offset| {
                const limbs = try self.alloc4();
                errdefer self.release(limbs);
                try self.load_into(limbs, offset);
                return limbs;
            },
        }
    }

    pub fn push(self: *VStack, val: VVal) Error!void {
        const normal: VVal = switch (val) {
            .reg256 => |limbs| VVal.from_limbs(limbs),
            else => val,
        };
        try self.items.append(self.allocator, .{
            .val = normal,
            .synced = false,
            .id = self.fresh_id(),
        });
        self.note_register(self.items.items.len - 1);
    }

    pub fn push_limbs(self: *VStack, limbs: Limbs) Error!void {
        try self.push(VVal.from_limbs(limbs));
    }

    pub fn push_const(self: *VStack, value: u256) Error!void {
        try self.push(.{ .const_u256 = value });
    }

    pub fn pop(self: *VStack) ?VVal {
        const entry = self.items.pop() orelse return null;
        return entry.val;
    }

    pub fn peek(self: *const VStack, n: usize) ?VVal {
        const count = self.items.items.len;
        if (n >= count) return null;
        return self.items.items[count - 1 - n].val;
    }

    pub fn pop_entry(self: *VStack) ?Entry {
        return self.items.pop();
    }

    pub fn top_id(self: *const VStack) u32 {
        const count = self.items.items.len;
        return if (count == 0) 0 else self.items.items[count - 1].id;
    }

    pub fn peek_id(self: *const VStack, n: usize) u32 {
        const count = self.items.items.len;
        if (n >= count) return 0;
        return self.items.items[count - 1 - n].id;
    }

    pub fn find_and_retain(self: *VStack, id: u32) Error!?VVal {
        if (id == 0) return null;
        var idx = self.items.items.len;
        while (idx > 0) {
            idx -= 1;
            if (self.items.items[idx].id != id) continue;
            try self.materialize(idx);
            const val = self.items.items[idx].val;
            switch (val) {
                .reg64 => |reg| _ = self.retain(reg),
                .reg256 => |limbs| for (limbs) |reg| {
                    _ = self.retain(reg);
                },
                .const_u256, .mem_slot => {},
            }
            return val;
        }
        return null;
    }

    fn materialize(self: *VStack, index: usize) Error!void {
        const offset = switch (self.items.items[index].val) {
            .mem_slot => |o| o,
            else => return,
        };
        const limbs = try self.alloc4();
        errdefer self.release(limbs);
        try self.load_into(limbs, offset);
        const id = self.items.items[index].id;
        self.items.items[index] = .{ .val = .{ .reg256 = limbs }, .synced = true, .id = id };
        self.note_register(index);
    }

    pub fn dup(self: *VStack, n: usize) Error!bool {
        const count = self.items.items.len;
        if (n == 0 or n > count) return false;
        const index = count - n;
        try self.materialize(index);
        const entry = self.items.items[index];
        const val = entry.val;
        switch (val) {
            .reg64 => |reg| _ = self.retain(reg),
            .reg256 => |limbs| for (limbs) |reg| {
                _ = self.retain(reg);
            },
            .const_u256, .mem_slot => {},
        }
        errdefer self.release_val(val);
        try self.items.append(self.allocator, .{ .val = val, .synced = false, .id = entry.id });
        self.note_register(count);
        return true;
    }

    pub fn swap(self: *VStack, n: usize) Error!bool {
        const count = self.items.items.len;
        if (n == 0 or n >= count) return false;
        const top = count - 1;
        const other = top - n;
        while (self.items.items[top].val == .mem_slot or
            self.items.items[other].val == .mem_slot)
        {
            try self.materialize(top);
            try self.materialize(other);
        }
        const items = self.items.items;
        const moved = items[top];
        items[top] = .{ .val = items[other].val, .synced = false, .id = items[other].id };
        items[other] = .{ .val = moved.val, .synced = false, .id = moved.id };
        self.note_register(other);
        return true;
    }

    pub fn flush(self: *VStack) Error!void {
        return self.transfer(0);
    }

    pub fn transfer(self: *VStack, carry: usize) Error!void {
        try self.emit_edge(self.items.items, self.depth, carry);
        for (self.items.items) |entry| self.release_val(entry.val);
        self.rebase();
    }
    pub fn edge_is_noop(self: *const VStack, carry: usize) bool {
        const items = self.items.items;
        if (self.depth != @as(i32, @intCast(items.len))) return false;
        const stored = items.len - carry;
        for (items[0..stored]) |entry| {
            if (!entry.synced) return false;
        }
        for (0..carry) |pos| {
            const dest = carry_regs(pos);
            switch (items[items.len - 1 - pos].val) {
                .reg256 => |limbs| {
                    for (dest, limbs) |d, s| {
                        if (d != s) return false;
                    }
                },
                else => return false,
            }
        }
        return true;
    }

    pub fn emit_edge(self: *VStack, items: []const Entry, depth: i32, carry: usize) Error!void {
        const stored = items.len - carry;
        for (items[0..stored], 0..) |entry, index| {
            if (!entry.synced) try self.store(entry.val, edge_home(depth, index));
        }
        try self.move_carried(items, carry);
        for (0..carry) |pos| {
            const index = items.len - 1 - pos;
            const dest = carry_regs(pos);
            switch (items[index].val) {
                .const_u256 => |v| for (dest, 0..) |r, k| try self.e.mov_imm64(r, limb_of(v, k)),
                .reg64 => for (dest[1..]) |r| try self.e.movz(r, 0, 0),
                .reg256 => |limbs| for (dest, limbs) |r, src| {
                    if (src == zr) try self.e.movz(r, 0, 0);
                },
                .mem_slot => |off| try self.load_into(dest, off),
            }
        }
        const delta = 32 * (@as(i64, depth) - @as(i64, @intCast(items.len)));
        try self.add_offset(R.sp, R.sp, delta);
    }

    fn edge_home(depth: i32, index: usize) i32 {
        return 32 * (depth - 1 - @as(i32, @intCast(index)));
    }

    fn move_carried(self: *VStack, items: []const Entry, carry: usize) Error!void {
        const count = 4 * max_carry;
        var source: [count]Reg = @splat(zr);
        var pending: usize = 0;
        for (0..carry) |pos| {
            const limbs: Limbs = switch (items[items.len - 1 - pos].val) {
                .reg64 => |reg| .{ reg, zr, zr, zr },
                .reg256 => |l| l,
                .const_u256, .mem_slot => continue,
            };
            for (carry_regs(pos), limbs) |dest, reg| {
                if (reg == zr or reg == dest) continue;
                source[dest] = reg;
                pending += 1;
            }
        }
        while (pending > 0) {
            var moved = false;
            for (0..count) |dest| {
                if (source[dest] == zr or is_source(&source, @intCast(dest))) continue;
                try self.e.mov(@intCast(dest), source[dest]);
                source[dest] = zr;
                pending -= 1;
                moved = true;
            }
            if (moved) continue;
            const saved: Reg = for (0..count) |dest| {
                if (source[dest] != zr) break @intCast(dest);
            } else return;
            try self.e.mov(T.a, saved);
            for (&source) |*reg| {
                if (reg.* == saved) reg.* = T.a;
            }
        }
    }

    fn is_source(source: []const Reg, reg: Reg) bool {
        for (source) |other| {
            if (other == reg) return true;
        }
        return false;
    }

    pub fn after_call(self: *VStack, pops: usize, pushes: usize) Error!bool {
        const count = self.items.items.len;
        if (pops > count) return false;
        const new_len = count - pops + pushes;
        try self.items.ensureTotalCapacity(self.allocator, new_len);
        self.items.items.len = new_len;
        self.rebase();
        return true;
    }
};
