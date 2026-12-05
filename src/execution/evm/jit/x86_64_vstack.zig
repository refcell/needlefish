//! Virtual register-cached EVM stack for the x86-64 Tier 2 JIT.
//!
//! Pinned registers (all callee-saved):
//!   r12 = *JitContext (`R.ctx`)
//!   r13 = EVM stack top pointer (`R.sp`, downward-growing `[u256]`)
//!   r14 = remaining gas (`R.gas`, signed i64)
//!
//! Scratch registers (never allocated):
//!   rax = `T.a`, rcx = `T.c`, rdx = `T.d`
//!
//! Allocatable pool (9 GPRs; callee-saved allocated first so hot narrow values
//! and carry-0 limbs survive helper calls with zero parking):
//!   pool[0..3] = { rbx, rbp, r15, r8  }  (carry slot 0)
//!   pool[4..7] = { r9,  r10, r11, rsi }  (carry slot 1)
//!   pool[8]    = rdi
//!
//! Every `flush`, `transfer`, `emit_edge`, and `store` uses only MOV/LEA so
//! EFLAGS remain intact across flushes before conditional jumps.

const std = @import("std");
const assert = std.debug.assert;
const x86 = @import("x86_64_emit.zig");

pub const Reg = x86.Reg;
pub const Limbs = [4]?Reg;
pub const zero_limbs: Limbs = .{ null, null, null, null };

pub const R = struct {
    pub const ctx: Reg = .r12;
    pub const sp: Reg = .r13;
    pub const gas: Reg = .r14;
};

pub const T = struct {
    pub const a: Reg = .rax;
    pub const c: Reg = .rcx;
    pub const d: Reg = .rdx;
};

pub const pool = [_]Reg{ .rbx, .rbp, .r15, .r8, .r9, .r10, .r11, .rsi, .rdi };
pub const caller_saved_pool = [_]Reg{ .r8, .r9, .r10, .r11, .rsi, .rdi };
pub const pool_len: usize = pool.len;
pub const max_carry: usize = 2;

const all_free: u16 = (@as(u16, 1) << pool_len) - 1;

pub const Error = x86.Error || error{ OutOfRegisters, ImmediateOutOfRange };

pub fn pool_index(reg: Reg) ?u4 {
    return switch (reg) {
        .rbx => 0,
        .rbp => 1,
        .r15 => 2,
        .r8 => 3,
        .r9 => 4,
        .r10 => 5,
        .r11 => 6,
        .rsi => 7,
        .rdi => 8,
        else => null,
    };
}

pub fn carry_regs(pos: usize) [4]Reg {
    assert(pos < max_carry);
    const base = pos * 4;
    return .{ pool[base], pool[base + 1], pool[base + 2], pool[base + 3] };
}

pub fn carry_limbs(pos: usize) Limbs {
    const regs = carry_regs(pos);
    return .{ regs[0], regs[1], regs[2], regs[3] };
}

pub fn limb_of(value: u256, limb: usize) u64 {
    assert(limb < 4);
    return @truncate(value >> @intCast(64 * limb));
}

pub fn simm32(value: u64) ?i32 {
    return std.math.cast(i32, @as(i64, @bitCast(value)));
}

pub const VVal = union(enum) {
    const_u256: u256,
    reg64: Reg,
    reg256: Limbs,
    mem_slot: i32,

    pub fn from_limbs(limbs: Limbs) VVal {
        if (limbs[1] == null and limbs[2] == null and limbs[3] == null) {
            if (limbs[0]) |r0| return .{ .reg64 = r0 };
            return .{ .const_u256 = 0 };
        }
        return .{ .reg256 = limbs };
    }

    pub fn is_narrow(self: VVal) bool {
        return switch (self) {
            .const_u256 => |v| v <= std.math.maxInt(u64),
            .reg64 => true,
            .reg256 => |l| l[1] == null and l[2] == null and l[3] == null,
            .mem_slot => false,
        };
    }

    pub fn uses_regs(self: VVal) bool {
        return self == .reg64 or self == .reg256;
    }
};

/// Operand source that may live in registers, memory (`[base + disp]`), or a constant.
pub const Src = union(enum) {
    limbs: Limbs,
    mem: struct { base: Reg, disp: i32 },
    constant: u256,
};

pub const Entry = struct {
    val: VVal,
    synced: bool = false,
};

pub const VStack = struct {
    e: *x86.Emitter,
    allocator: std.mem.Allocator,
    items: std.ArrayList(Entry) = .empty,
    depth: i32 = 0,
    free: u16 = all_free,
    refs: [pool_len]u16 = @splat(0),
    first_reg: usize = 0,

    pub fn init(allocator: std.mem.Allocator) VStack {
        return .{ .e = undefined, .allocator = allocator };
    }

    pub fn deinit(self: *VStack) void {
        self.items.deinit(self.allocator);
    }

    pub fn len(self: *const VStack) usize {
        return self.items.items.len;
    }

    pub fn home(self: *const VStack, index: usize) i32 {
        return 32 * (self.depth - 1 - @as(i32, @intCast(index)));
    }

    pub fn is_flushed(self: *const VStack) bool {
        if (self.depth != @as(i32, @intCast(self.items.items.len))) return false;
        for (self.items.items) |entry| {
            if (!entry.synced) return false;
        }
        return true;
    }

    fn reset_regs(self: *VStack) void {
        self.free = all_free;
        self.refs = @splat(0);
    }

    fn note_register(self: *VStack, index: usize) void {
        if (index < self.first_reg and self.items.items[index].val.uses_regs()) {
            self.first_reg = index;
        }
    }

    pub fn begin(self: *VStack, min_stack: usize) Error!void {
        self.items.clearRetainingCapacity();
        self.reset_regs();
        self.depth = @intCast(min_stack);
        self.first_reg = min_stack;
        try self.items.ensureTotalCapacity(self.allocator, min_stack + 16);
        for (0..min_stack) |index| {
            self.items.appendAssumeCapacity(.{
                .val = .{ .mem_slot = self.home(index) },
                .synced = true,
            });
        }
    }

    pub fn begin_carried(self: *VStack, min_stack: usize, carry: usize) Error!void {
        assert(carry <= max_carry);
        const total = @max(min_stack, carry);
        self.items.clearRetainingCapacity();
        self.reset_regs();
        self.depth = @intCast(total);
        const mem_count = total - carry;
        self.first_reg = mem_count;
        try self.items.ensureTotalCapacity(self.allocator, total + 16);
        for (0..mem_count) |index| {
            self.items.appendAssumeCapacity(.{
                .val = .{ .mem_slot = self.home(index) },
                .synced = true,
            });
        }
        var pos = carry;
        while (pos > 0) : (pos -= 1) {
            const limbs = carry_limbs(pos - 1);
            for (limbs) |mreg| {
                const idx = pool_index(mreg.?).?;
                self.free &= ~(@as(u16, 1) << idx);
                self.refs[idx] = 1;
            }
            self.items.appendAssumeCapacity(.{
                .val = .{ .reg256 = limbs },
                .synced = false,
            });
        }
    }

    pub fn extend(self: *VStack, extra: usize) Error!void {
        if (extra == 0) return;
        const old_len = self.items.items.len;
        try self.items.resize(self.allocator, old_len + extra);
        std.mem.copyBackwards(Entry, self.items.items[extra..], self.items.items[0..old_len]);
        self.depth += @intCast(extra);
        self.first_reg += extra;
        for (0..extra) |index| {
            self.items.items[index] = .{
                .val = .{ .mem_slot = self.home(index) },
                .synced = true,
            };
        }
    }

    pub fn rebase(self: *VStack) void {
        self.depth = @intCast(self.items.items.len);
        self.first_reg = self.items.items.len;
        for (self.items.items, 0..) |*entry, index| {
            entry.* = .{ .val = .{ .mem_slot = self.home(index) }, .synced = true };
        }
    }

    pub fn after_call(self: *VStack, pops: usize, pushes: usize) Error!bool {
        if (pops > self.items.items.len) return false;
        self.items.shrinkRetainingCapacity(self.items.items.len - pops);
        try self.items.appendNTimes(
            self.allocator,
            .{ .val = .{ .mem_slot = 0 }, .synced = true },
            pushes,
        );
        self.rebase();
        return true;
    }

    pub fn free_count(self: *const VStack) usize {
        return @popCount(self.free);
    }

    pub fn live_caller_mask(self: *const VStack, exclude: Limbs) u16 {
        var mask: u16 = 0;
        for (caller_saved_pool, 0..) |reg, bit| {
            const idx = pool_index(reg).?;
            if ((self.free & (@as(u16, 1) << idx)) != 0) continue;
            var skip = false;
            for (exclude) |ex| {
                if (ex == reg) skip = true;
            }
            if (!skip) mask |= @as(u16, 1) << @intCast(bit);
        }
        return mask;
    }

    pub fn retain(self: *VStack, mreg: ?Reg) ?Reg {
        const reg = mreg orelse return null;
        if (pool_index(reg)) |idx| {
            assert(self.refs[idx] > 0);
            self.refs[idx] += 1;
        }
        return reg;
    }

    pub fn release_reg(self: *VStack, mreg: ?Reg) void {
        const reg = mreg orelse return;
        const idx = pool_index(reg) orelse return;
        assert(self.refs[idx] > 0);
        self.refs[idx] -= 1;
        if (self.refs[idx] == 0) self.free |= @as(u16, 1) << idx;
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

    pub fn alloc_pinned(self: *VStack, pin: ?usize) Error!Reg {
        while (self.free == 0) {
            if (!try self.spill_one(pin)) return error.OutOfRegisters;
        }
        const idx: u4 = @intCast(@ctz(self.free));
        self.free &= ~(@as(u16, 1) << idx);
        self.refs[idx] = 1;
        return pool[idx];
    }

    pub fn alloc(self: *VStack) Error!Reg {
        return self.alloc_pinned(null);
    }

    pub fn alloc4_pinned(self: *VStack, pin: ?usize) Error![4]Reg {
        var out: [4]Reg = undefined;
        var count: usize = 0;
        errdefer for (out[0..count]) |reg| self.release_reg(reg);
        while (count < 4) : (count += 1) out[count] = try self.alloc_pinned(pin);
        return out;
    }

    pub fn alloc4(self: *VStack) Error![4]Reg {
        return self.alloc4_pinned(null);
    }

    pub fn alloc4_limbs(self: *VStack) Error!Limbs {
        const regs = try self.alloc4();
        return .{ regs[0], regs[1], regs[2], regs[3] };
    }

    /// Reuse `first` or `second` if its refcount is 1 (dead after current op).
    pub fn alloc_over(self: *VStack, first: ?Reg, second: ?Reg) Error!Reg {
        for ([_]?Reg{ first, second }) |cand| {
            const reg = cand orelse continue;
            if (pool_index(reg)) |idx| {
                if (self.refs[idx] == 1) {
                    self.refs[idx] += 1;
                    return reg;
                }
            }
        }
        return self.alloc();
    }

    pub fn is_dead(self: *const VStack, mreg: ?Reg) bool {
        const reg = mreg orelse return false;
        const idx = pool_index(reg) orelse return false;
        return self.refs[idx] == 1;
    }

    fn spill_one(self: *VStack, pin: ?usize) Error!bool {
        const items = self.items.items;
        var index = self.first_reg;
        while (index < items.len) : (index += 1) {
            if (pin != null and index == pin.?) continue;
            if (!items[index].val.uses_regs()) continue;
            const at = self.home(index);
            if (!items[index].synced) try self.store(items[index].val, at);
            const old = items[index].val;
            items[index] = .{ .val = .{ .mem_slot = at }, .synced = true };
            self.release_val(old);
            if (pin == null) self.first_reg = index + 1;
            return true;
        }
        if (pin == null) self.first_reg = items.len;
        return false;
    }

    pub fn store_limbs_at(self: *VStack, base: Reg, limbs: Limbs, offset: i32) Error!void {
        for (limbs, 0..) |mreg, k| {
            const off = offset + @as(i32, @intCast(8 * k));
            if (mreg) |reg| {
                try self.e.store(base, off, reg);
            } else {
                try self.e.store_imm32(base, off, 0);
            }
        }
    }

    pub fn store_limbs(self: *VStack, limbs: Limbs, offset: i32) Error!void {
        return self.store_limbs_at(R.sp, limbs, offset);
    }

    pub fn store_const_at(self: *VStack, base: Reg, value: u256, offset: i32) Error!void {
        for (0..4) |k| {
            const off = offset + @as(i32, @intCast(8 * k));
            const word = limb_of(value, k);
            if (simm32(word)) |imm| {
                try self.e.store_imm32(base, off, imm);
            } else {
                try self.e.mov_imm(T.a, word);
                try self.e.store(base, off, T.a);
            }
        }
    }

    pub fn store_const(self: *VStack, value: u256, offset: i32) Error!void {
        return self.store_const_at(R.sp, value, offset);
    }

    pub fn store(self: *VStack, val: VVal, offset: i32) Error!void {
        switch (val) {
            .const_u256 => |v| try self.store_const(v, offset),
            .reg64 => |reg| try self.store_limbs(.{ reg, null, null, null }, offset),
            .reg256 => |limbs| try self.store_limbs(limbs, offset),
            .mem_slot => {},
        }
    }

    pub fn load_into_at(self: *VStack, base: Reg, limbs: [4]Reg, offset: i32) Error!void {
        for (limbs, 0..) |reg, k| {
            try self.e.load(reg, base, offset + @as(i32, @intCast(8 * k)));
        }
    }

    pub fn load_into(self: *VStack, limbs: [4]Reg, offset: i32) Error!void {
        return self.load_into_at(R.sp, limbs, offset);
    }

    pub fn load_limbs(self: *VStack, limbs: Limbs, offset: i32) Error!void {
        for (limbs, 0..) |mreg, k| {
            if (mreg) |reg| try self.e.load(reg, R.sp, offset + @as(i32, @intCast(8 * k)));
        }
    }

    pub fn to_regs(self: *VStack, val: VVal) Error!Limbs {
        switch (val) {
            .const_u256 => |value| {
                var limbs: Limbs = zero_limbs;
                errdefer self.release(limbs);
                for (&limbs, 0..) |*slot, k| {
                    const word = limb_of(value, k);
                    if (word == 0) continue;
                    const reg = try self.alloc();
                    try self.e.mov_imm(reg, word);
                    slot.* = reg;
                }
                return limbs;
            },
            .reg64 => |reg| return .{ reg, null, null, null },
            .reg256 => |limbs| return limbs,
            .mem_slot => |offset| {
                const regs = try self.alloc4();
                errdefer for (regs) |r| self.release_reg(r);
                try self.load_into(regs, offset);
                return .{ regs[0], regs[1], regs[2], regs[3] };
            },
        }
    }

    /// Convert `val` to a `Src` without allocating GPRs for `.mem_slot` or `.const_u256`.
    pub fn to_src(self: *const VStack, val: VVal) Src {
        _ = self;
        return switch (val) {
            .const_u256 => |v| .{ .constant = v },
            .reg64 => |reg| .{ .limbs = .{ reg, null, null, null } },
            .reg256 => |limbs| .{ .limbs = limbs },
            .mem_slot => |off| .{ .mem = .{ .base = R.sp, .disp = off } },
        };
    }

    pub fn release_src(self: *VStack, src: Src) void {
        switch (src) {
            .limbs => |l| self.release(l),
            .mem, .constant => {},
        }
    }

    /// Spill `limbs` into `[base + disp]` and release its GPR references.
    pub fn spill_to_scratch(self: *VStack, limbs: Limbs, base: Reg, disp: i32) Error!Src {
        try self.store_limbs_at(base, limbs, disp);
        self.release(limbs);
        return .{ .mem = .{ .base = base, .disp = disp } };
    }

    pub fn push(self: *VStack, val: VVal) Error!void {
        const normal: VVal = switch (val) {
            .reg256 => |limbs| VVal.from_limbs(limbs),
            else => val,
        };
        try self.items.append(self.allocator, .{ .val = normal, .synced = false });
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

    fn materialize(self: *VStack, index: usize, pin: ?usize) Error!void {
        const offset = switch (self.items.items[index].val) {
            .mem_slot => |o| o,
            else => return,
        };
        const regs = try self.alloc4_pinned(pin);
        errdefer for (regs) |r| self.release_reg(r);
        try self.load_into(regs, offset);
        self.items.items[index] = .{
            .val = .{ .reg256 = .{ regs[0], regs[1], regs[2], regs[3] } },
            .synced = true,
        };
        self.note_register(index);
    }

    pub fn dup(self: *VStack, n: usize) Error!bool {
        const count = self.items.items.len;
        if (n == 0 or n > count) return false;
        const index = count - n;
        try self.materialize(index, null);
        const val = self.items.items[index].val;
        switch (val) {
            .reg64 => |reg| _ = self.retain(reg),
            .reg256 => |limbs| for (limbs) |reg| {
                _ = self.retain(reg);
            },
            .const_u256, .mem_slot => {},
        }
        errdefer self.release_val(val);
        try self.items.append(self.allocator, .{ .val = val, .synced = false });
        self.note_register(count);
        return true;
    }

    pub fn swap(self: *VStack, n: usize) Error!bool {
        const count = self.items.items.len;
        if (n == 0 or n >= count) return false;
        const top = count - 1;
        const other = top - n;
        if (self.items.items[top].val == .mem_slot) try self.materialize(top, other);
        if (self.items.items[other].val == .mem_slot) try self.materialize(other, top);
        const items = self.items.items;
        const moved = items[top].val;
        items[top] = .{ .val = items[other].val, .synced = false };
        items[other] = .{ .val = moved, .synced = false };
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
                        if (s != d) return false;
                    }
                },
                else => return false,
            }
        }
        return true;
    }

    pub fn emit_edge(self: *VStack, items: []const Entry, depth: i32, carry: usize) Error!void {
        assert(carry <= max_carry and carry <= items.len);
        const stored = items.len - carry;
        for (items[0..stored], 0..) |entry, index| {
            if (!entry.synced) try self.store(entry.val, edge_home(depth, index));
        }
        try self.move_carried(items, carry);
        for (0..carry) |pos| {
            const index = items.len - 1 - pos;
            const dest = carry_regs(pos);
            switch (items[index].val) {
                .const_u256 => |v| for (dest, 0..) |r, k| try self.e.mov_imm(r, limb_of(v, k)),
                .reg64 => for (dest[1..]) |r| try self.e.mov_imm(r, 0),
                .reg256 => |limbs| for (dest, limbs) |r, src| {
                    if (src == null) try self.e.mov_imm(r, 0);
                },
                .mem_slot => |off| try self.load_into(dest, off),
            }
        }
        const delta: i32 = 32 * (depth - @as(i32, @intCast(items.len)));
        if (delta != 0) try self.e.lea(R.sp, R.sp, delta);
    }

    fn edge_home(depth: i32, index: usize) i32 {
        return 32 * (depth - 1 - @as(i32, @intCast(index)));
    }

    fn move_carried(self: *VStack, items: []const Entry, carry: usize) Error!void {
        const count = 4 * max_carry;
        var source: [count]?Reg = @splat(null);
        var pending: usize = 0;
        for (0..carry) |pos| {
            const limbs: Limbs = switch (items[items.len - 1 - pos].val) {
                .reg64 => |reg| .{ reg, null, null, null },
                .reg256 => |l| l,
                .const_u256, .mem_slot => continue,
            };
            for (0..4) |k| {
                const dst_idx = pos * 4 + k;
                const src = limbs[k] orelse continue;
                if (src == pool[dst_idx]) continue;
                source[dst_idx] = src;
                pending += 1;
            }
        }
        while (pending > 0) {
            var moved = false;
            for (0..count) |dst_idx| {
                const src = source[dst_idx] orelse continue;
                if (is_source(&source, pool[dst_idx])) continue;
                try self.e.mov_rr(pool[dst_idx], src);
                source[dst_idx] = null;
                pending -= 1;
                moved = true;
            }
            if (moved) continue;
            const cycle_idx: usize = for (0..count) |dst_idx| {
                if (source[dst_idx] != null) break dst_idx;
            } else return;
            const saved = pool[cycle_idx];
            try self.e.mov_rr(T.a, saved);
            for (&source) |*entry| {
                if (entry.* == saved) entry.* = T.a;
            }
        }
    }

    fn is_source(source: []const ?Reg, target: Reg) bool {
        for (source) |entry| {
            if (entry == target) return true;
        }
        return false;
    }
};
