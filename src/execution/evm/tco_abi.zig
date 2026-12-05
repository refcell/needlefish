//! Canonical `preserve_none` tail-call handler ABI for Tier 0 and Tier 1 interpreters.
//!
//! Every handler takes `(ctx, cursor, sp, gas, t0, t1, t2, t3)` pinned in registers
//! and tail-calls the next handler with zero prologue/epilogue spills.
//!
//! Stack invariant (downward-growing 1024-slot buffer with sentinel at `base[0]`):
//!   size == (@intFromPtr(base) - @intFromPtr(sp)) / 32
//!   size >= 1: t0..t3 hold top item (sp[0] is its stale spill slot), sp[1] is second item.
//!   size == 0: sp == base (sentinel word); sp[0] is safely addressable so spill/reload
//!              are branch-free at every depth 0..1024.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const stack_module = @import("stack.zig");
const evm_module = @import("evm.zig");

pub const Exit = evm_module.Exit;
pub const stack_limit: u32 = stack_module.limit;

pub const has_preserve_none: bool = blk: {
    if (builtin.zig_backend != .stage2_llvm) break :blk false;
    break :blk switch (builtin.cpu.arch) {
        .x86_64 => @hasField(std.builtin.CallingConvention, "x86_64_preserve_none"),
        .aarch64, .aarch64_be => @hasField(std.builtin.CallingConvention, "aarch64_preserve_none"),
        else => false,
    };
};

pub const handler_cc: std.builtin.CallingConvention = if (!has_preserve_none)
    .c
else switch (builtin.cpu.arch) {
    .x86_64 => .{ .x86_64_preserve_none = .{} },
    .aarch64, .aarch64_be => .{ .aarch64_preserve_none = .{} },
    else => .c,
};

pub const tail_mod: std.builtin.CallModifier =
    if (builtin.cpu.arch == .wasm32 or builtin.cpu.arch == .wasm64 or
    builtin.zig_backend != .stage2_llvm)
        .auto
    else
        .always_tail;

/// Per-frame execution context passed in register 0 to every TCO handler.
/// Hot read-only bounds sit in cache line 0.
pub const ExecCtx = struct {
    stack_base: [*]u256,
    stack_limit_ptr: [*]u256,
    frame: *evm_module.Frame,
    evm: *evm_module.Evm,
    jt_buckets: [*]const JumpTable.Bucket,
    jt_mask: u32,
    jt_shift: u5,
    code_ptr: [*]const u8,
    code_len: u32,
    fork_index: u8,
};

/// O(1) open-addressed JUMPDEST lookup table for dynamic JUMP/JUMPI.
pub const JumpTable = struct {
    buckets: []const Bucket,
    shift: u5,

    pub const empty_pc: u32 = std.math.maxInt(u32);
    pub const hash_mult: u32 = 0x9E37_79B1;

    pub const Bucket = struct {
        pc: u32,
        cursor: [*]const Item,
    };

    pub const empty_bucket: [1]Bucket = .{.{ .pc = empty_pc, .cursor = undefined }};

    pub inline fn find_fast(
        buckets: [*]const Bucket,
        mask: u32,
        shift: u5,
        lo: u64,
        hi_or: u64,
    ) ?[*]const Item {
        if (hi_or != 0 or lo >= empty_pc) return null;
        const pc: u32 = @intCast(lo);
        var idx: usize = @intCast((pc *% hash_mult) >> shift);
        const first = buckets[idx];
        if (first.pc == pc) return first.cursor;
        if (first.pc == empty_pc) return null;
        while (true) {
            idx = (idx + 1) & mask;
            const b = buckets[idx];
            if (b.pc == pc) return b.cursor;
            if (b.pc == empty_pc) return null;
        }
    }

    pub inline fn find(table: *const JumpTable, dest: u256) ?[*]const Item {
        if (table.buckets.len == 0 or dest >= empty_pc) return null;
        const pc: u32 = @intCast(dest);
        const mask = table.buckets.len - 1;
        var idx: usize = @intCast((pc *% hash_mult) >> table.shift);
        while (true) {
            const b = table.buckets[idx];
            if (b.pc == pc) return b.cursor;
            if (b.pc == empty_pc) return null;
            idx = (idx + 1) & mask;
        }
    }

    pub inline fn find_u64(table: *const JumpTable, lo: u64, hi_or: u64) ?[*]const Item {
        if (table.buckets.len == 0 or hi_or != 0 or lo >= empty_pc) return null;
        const pc: u32 = @intCast(lo);
        const mask = table.buckets.len - 1;
        var idx: usize = @intCast((pc *% hash_mult) >> table.shift);
        while (true) {
            const b = table.buckets[idx];
            if (b.pc == pc) return b.cursor;
            if (b.pc == empty_pc) return null;
            idx = (idx + 1) & mask;
        }
    }
};

/// Basic-block entry check metadata (8 bytes): static gas and stack bounds.
/// Invariant: `min_stack + max_growth <= 1024`, so `entry_span = 1024 - max_growth - min_stack`.
pub const BlockMeta = extern struct {
    gas: u32,
    min_bytes: u16,
    span_bytes: u16,

    pub const empty: BlockMeta = .{
        .gas = 0,
        .min_bytes = 0,
        .span_bytes = stack_limit * @sizeOf(u256),
    };

    pub inline fn from_bounds(gas_cost: u32, min_stack: u16, max_growth: u16) BlockMeta {
        assert(@as(u32, min_stack) + @as(u32, max_growth) <= stack_limit);
        const span_slots: u32 = stack_limit - @as(u32, max_growth) - @as(u32, min_stack);
        return .{
            .gas = gas_cost,
            .min_bytes = @intCast(@as(u32, min_stack) * @sizeOf(u256)),
            .span_bytes = @intCast(span_slots * @sizeOf(u256)),
        };
    }
};

/// Handler signature for Tier 1 direct-threaded dispatch.
pub const HandlerFn = *const fn (
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(handler_cc) Exit;

/// One 8-byte slot in a compiled Tier 1 dispatch schedule.
pub const Item = extern union {
    handler: HandlerFn,
    block: BlockMeta,
    imm: u64,
    target: [*]const Item,
    pc: u64,
};

comptime {
    assert(@sizeOf(BlockMeta) == 8);
    assert(@sizeOf(Item) == 8);
    assert(@sizeOf(u256) == 32);
}

/// Prevents LLVM from inlining cold exits or wide slow paths into hot handlers,
/// keeping hot handlers free of stack frames and prologues.
pub inline fn outlined(comptime h: HandlerFn) HandlerFn {
    if (comptime !has_preserve_none) return h;
    return switch (builtin.cpu.arch) {
        .x86_64 => asm (""
            : [_] "={rax}" (-> HandlerFn),
            : [_] "{rax}" (h),
        ),
        .aarch64, .aarch64_be => asm (""
            : [_] "={x16}" (-> HandlerFn),
            : [_] "{x16}" (h),
        ),
        else => h,
    };
}

pub inline fn to_limbs(word: u256) [4]u64 {
    return .{
        @truncate(word),
        @truncate(word >> 64),
        @truncate(word >> 128),
        @truncate(word >> 192),
    };
}

pub inline fn from_limbs(t0: u64, t1: u64, t2: u64, t3: u64) u256 {
    return @as(u256, t0) |
        (@as(u256, t1) << 64) |
        (@as(u256, t2) << 128) |
        (@as(u256, t3) << 192);
}

/// Spill top-of-stack from 4 GPR limbs to memory with scalar stores so LLVM does
/// not emit GPR-to-SIMD shuffles or `vzeroupper` on x86_64.
pub inline fn spill(slot: *u256, value: u256) void {
    if (comptime builtin.cpu.arch != .x86_64) {
        slot.* = value;
        return;
    }
    const limbs: *volatile [4]u64 = @ptrCast(slot);
    const parts = to_limbs(value);
    inline for (0..4) |i| limbs[i] = parts[i];
}

/// Live register view of the downward-growing EVM operand stack.
pub const StackView = struct {
    sp: [*]u256,
    tos: u256,

    pub inline fn init(sp: [*]u256, t0: u64, t1: u64, t2: u64, t3: u64) StackView {
        return .{ .sp = sp, .tos = from_limbs(t0, t1, t2, t3) };
    }

    pub inline fn size(s: StackView, base: [*]u256) u32 {
        assert(@intFromPtr(base) >= @intFromPtr(s.sp));
        return @intCast((@intFromPtr(base) - @intFromPtr(s.sp)) >> 5);
    }

    pub inline fn byte_depth(s: StackView, base: [*]u256) u32 {
        assert(@intFromPtr(base) >= @intFromPtr(s.sp));
        return @intCast(@intFromPtr(base) - @intFromPtr(s.sp));
    }

    pub inline fn push(s: *StackView, value: u256) void {
        spill(&s.sp[0], s.tos);
        s.sp -= 1;
        s.tos = value;
    }

    pub inline fn pop(s: *StackView) u256 {
        const top = s.tos;
        s.sp += 1;
        s.tos = s.sp[0];
        return top;
    }

    pub inline fn drop(s: *StackView) void {
        s.sp += 1;
        s.tos = s.sp[0];
    }

    pub inline fn peek(s: StackView) u256 {
        return s.tos;
    }

    pub inline fn set_top(s: *StackView, value: u256) void {
        s.tos = value;
    }

    pub inline fn second(s: StackView) u256 {
        return s.sp[1];
    }

    pub inline fn dup(s: *StackView, comptime n: u32) void {
        comptime assert(n >= 1 and n <= 16);
        spill(&s.sp[0], s.tos);
        const value = if (n == 1) s.tos else s.sp[n - 1];
        s.sp -= 1;
        s.tos = value;
    }

    pub inline fn swap(s: *StackView, comptime n: u32) void {
        comptime assert(n >= 1 and n <= 16);
        const other = s.sp[n];
        spill(&s.sp[n], s.tos);
        s.tos = other;
    }

    pub inline fn flush(s: StackView, frame: *evm_module.Frame, gas_left: u64) void {
        spill(&s.sp[0], s.tos);
        frame.fast_sp = s.sp;
        frame.gas = gas_left;
    }
};

pub inline fn dispatch_next(
    ctx: *ExecCtx,
    next_cursor: [*]const Item,
    s: StackView,
    gas: u64,
) Exit {
    const limbs = to_limbs(s.tos);
    return @call(
        tail_mod,
        next_cursor[0].handler,
        .{ ctx, next_cursor, s.sp, gas, limbs[0], limbs[1], limbs[2], limbs[3] },
    );
}

pub inline fn dispatch_limbs(
    ctx: *ExecCtx,
    next_cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) Exit {
    return @call(
        tail_mod,
        next_cursor[0].handler,
        .{ ctx, next_cursor, sp, gas, t0, t1, t2, t3 },
    );
}

pub inline fn dispatch_word(
    ctx: *ExecCtx,
    next_cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    word: u256,
) Exit {
    const limbs = to_limbs(word);
    return dispatch_limbs(ctx, next_cursor, sp, gas, limbs[0], limbs[1], limbs[2], limbs[3]);
}

fn make_exit(comptime exit: Exit) HandlerFn {
    return &struct {
        fn run(
            ctx: *ExecCtx,
            _: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(handler_cc) Exit {
            @branchHint(.cold);
            const s = StackView.init(sp, t0, t1, t2, t3);
            s.flush(ctx.frame, gas);
            return exit;
        }
    }.run;
}

pub const exit_stop = make_exit(.stop);
pub const exit_out_of_gas = make_exit(.out_of_gas);
pub const exit_stack_underflow = make_exit(.stack_underflow);
pub const exit_stack_overflow = make_exit(.stack_overflow);
pub const exit_invalid_jump = make_exit(.invalid_jump);
pub const exit_invalid_opcode = make_exit(.invalid_opcode);
pub const exit_invalid_fe = make_exit(.invalid_fe_opcode);

/// Outlined cold path to classify a failed basic-block stack guard.
pub fn fail_block_stack(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(handler_cc) Exit {
    @branchHint(.cold);
    const s = StackView.init(sp, t0, t1, t2, t3);
    const meta = cursor[1].block;
    s.flush(ctx.frame, gas);
    return if (s.byte_depth(ctx.stack_base) < meta.min_bytes) .stack_underflow else .stack_overflow;
}

test "tco_abi: block meta and stack view invariants" {
    var buf: [stack_limit + 1]u256 = undefined;
    const base: [*]u256 = @ptrCast(&buf[stack_limit]);
    var s = StackView.init(base, 0, 0, 0, 0);
    try std.testing.expectEqual(@as(u32, 0), s.size(base));
    s.push(11);
    s.push(22);
    try std.testing.expectEqual(@as(u32, 2), s.size(base));
    s.dup(2);
    try std.testing.expectEqual(@as(u256, 11), s.peek());
    s.swap(1);
    try std.testing.expectEqual(@as(u256, 22), s.pop());
    try std.testing.expectEqual(@as(u256, 11), s.pop());
    try std.testing.expectEqual(@as(u256, 11), s.pop());
    try std.testing.expectEqual(@as(u32, 0), s.size(base));
    const meta = BlockMeta.from_bounds(25, 2, 3);
    try std.testing.expectEqual(@as(u16, 1019 * 32), meta.span_bytes);
    try std.testing.expectEqual(@as(u16, 2 * 32), meta.min_bytes);
}
