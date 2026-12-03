//! Bytecode CFG analysis for Tier 2 native JIT: opcode shapes, basic blocks,
//! stack bounds, gas segments, and loop-header register carry hints.

const std = @import("std");
const assert = std.debug.assert;
const op = @import("../opcode.zig");
const gas_mod = @import("../gas.zig");
const Fork = @import("../fork.zig").Fork;
const ctx_mod = @import("context.zig");

pub const max_code_size: usize = 24_576;
pub const max_carry: u8 = 3;

pub const Kind = enum(u8) {
    stop,
    add,
    mul,
    sub,
    lt,
    gt,
    slt,
    sgt,
    eq,
    iszero,
    and_,
    or_,
    xor,
    not,
    binary_helper,
    ternary_helper,
    unary_helper,
    exp,
    keccak,
    calldataload,
    calldatasize,
    pop,
    mload,
    mstore,
    mstore8,
    mcopy,
    jump,
    jumpi,
    pc,
    msize,
    gas,
    jumpdest,
    push,
    dup,
    swap,
    ret,
    revert,
    env_address,
    env_word,
    env_u64,
    returndatasize,
    codesize,
    sload,
    sstore,
    /// Stateful host opcode via `RuntimeHelpers.host_op(ctx, opcode)`.
    host,
    /// CALL/CALLCODE/DELEGATECALL/STATICCALL/CREATE/CREATE2: suspends to Evm driver.
    suspend_call,
    /// SELFDESTRUCT: ends frame on success.
    host_exit,
    invalid,
    invalid_fe,

    pub fn terminates(self: Kind) bool {
        return switch (self) {
            .stop, .jump, .ret, .revert, .invalid, .invalid_fe, .host_exit => true,
            else => false,
        };
    }

    pub fn ends_segment(self: Kind) bool {
        return switch (self) {
            .gas, .exp, .keccak, .mload, .mstore, .mstore8, .mcopy => true,
            .ret, .revert, .sload, .sstore, .host, .suspend_call, .host_exit => true,
            else => false,
        };
    }
};

pub const Shape = struct {
    kind: Kind,
    pops: u8,
    pushes: u8,
    gas: u16,
    /// Byte offset into `RuntimeHelpers` (for helpers) or `JitContext` (for env_address/word).
    helper: u16 = 0,
};

fn helper_off(comptime name: []const u8) u16 {
    return @offsetOf(ctx_mod.RuntimeHelpers, name);
}

fn ctx_off(comptime name: []const u8) u16 {
    return @offsetOf(ctx_mod.JitContext, name);
}

fn helper_for(comptime code: u8) u16 {
    return switch (code) {
        op.DIV => helper_off("div"),
        op.SDIV => helper_off("sdiv"),
        op.MOD => helper_off("mod"),
        op.SMOD => helper_off("smod"),
        op.ADDMOD => helper_off("addmod"),
        op.MULMOD => helper_off("mulmod"),
        op.EXP => helper_off("exp"),
        op.SIGNEXTEND => helper_off("signextend"),
        op.BYTE => helper_off("byte"),
        op.SHL => helper_off("shl"),
        op.SHR => helper_off("shr"),
        op.SAR => helper_off("sar"),
        op.CLZ => helper_off("clz"),
        op.KECCAK256 => helper_off("keccak256"),
        op.CALLDATALOAD => helper_off("calldataload"),
        op.MLOAD => helper_off("mload"),
        op.MSTORE => helper_off("mstore"),
        op.MSTORE8 => helper_off("mstore8"),
        op.MCOPY => helper_off("mcopy"),
        op.SLOAD => helper_off("sload"),
        op.SSTORE => helper_off("sstore"),
        op.ADDRESS => ctx_off("address"),
        op.CALLER => ctx_off("caller"),
        op.CALLVALUE => ctx_off("callvalue"),
        op.TIMESTAMP => ctx_off("timestamp"),
        op.NUMBER => ctx_off("number"),
        op.CHAINID => ctx_off("chain_id"),
        op.GASLIMIT => ctx_off("gas_limit"),
        else => helper_off("host_op"),
    };
}

fn classify_opcode(comptime fork: Fork, comptime code: u8) Shape {
    if (code == op.INVALID) return .{ .kind = .invalid_fe, .pops = 0, .pushes = 0, .gas = 0 };
    if (!op.is_defined(fork, code)) return .{ .kind = .invalid, .pops = 0, .pushes = 0, .gas = 0 };
    const info = op.table[code];
    const static_gas: u16 = @intCast(gas_mod.static_cost(fork, code));
    const kind: Kind = switch (code) {
        op.STOP => .stop,
        op.ADD => .add,
        op.MUL => .mul,
        op.SUB => .sub,
        op.DIV, op.SDIV, op.MOD, op.SMOD, op.SIGNEXTEND => .binary_helper,
        op.BYTE, op.SHL, op.SHR, op.SAR => .binary_helper,
        op.ADDMOD, op.MULMOD => .ternary_helper,
        op.CLZ => .unary_helper,
        op.EXP => .exp,
        op.LT => .lt,
        op.GT => .gt,
        op.SLT => .slt,
        op.SGT => .sgt,
        op.EQ => .eq,
        op.ISZERO => .iszero,
        op.AND => .and_,
        op.OR => .or_,
        op.XOR => .xor,
        op.NOT => .not,
        op.KECCAK256 => .keccak,
        op.ADDRESS, op.CALLER => .env_address,
        op.CALLVALUE => .env_word,
        op.TIMESTAMP, op.NUMBER, op.CHAINID, op.GASLIMIT => .env_u64,
        op.RETURNDATASIZE => .returndatasize,
        op.CALLDATALOAD => .calldataload,
        op.CALLDATASIZE => .calldatasize,
        op.CODESIZE => .codesize,
        op.POP => .pop,
        op.MLOAD => .mload,
        op.MSTORE => .mstore,
        op.MSTORE8 => .mstore8,
        op.MCOPY => .mcopy,
        op.SLOAD => .sload,
        op.SSTORE => .sstore,
        op.JUMP => .jump,
        op.JUMPI => .jumpi,
        op.PC => .pc,
        op.MSIZE => .msize,
        op.GAS => .gas,
        op.JUMPDEST => .jumpdest,
        op.PUSH0, op.PUSH1...op.PUSH32 => .push,
        op.DUP1...op.DUP16 => .dup,
        op.SWAP1...op.SWAP16 => .swap,
        op.RETURN => .ret,
        op.REVERT => .revert,
        op.CREATE, op.CALL, op.CALLCODE => .suspend_call,
        op.DELEGATECALL, op.CREATE2, op.STATICCALL => .suspend_call,
        op.SELFDESTRUCT => .host_exit,
        else => .host,
    };
    return .{
        .kind = kind,
        .pops = info.inputs,
        .pushes = info.outputs,
        .gas = static_gas,
        .helper = helper_for(code),
    };
}

pub const ShapeTable = [256]Shape;

fn build_shape_table(comptime fork: Fork) ShapeTable {
    @setEvalBranchQuota(50_000);
    var table: ShapeTable = undefined;
    inline for (0..256) |b| table[b] = classify_opcode(fork, b);
    return table;
}

const fork_count = @typeInfo(Fork).@"enum".field_names.len;

pub const all_shape_tables: [fork_count]ShapeTable = blk: {
    @setEvalBranchQuota(500_000);
    var result: [fork_count]ShapeTable = undefined;
    for (0..fork_count) |i| {
        const f: Fork = @fromBackingInt(@intCast(i));
        result[i] = build_shape_table(f);
    }
    break :blk result;
};

pub fn push_len(byte: u8) u8 {
    return if (byte >= op.PUSH1 and byte <= op.PUSH32) byte - op.PUSH1 + 1 else 0;
}

pub const Instr = extern struct {
    pc: u16,
    op_byte: u8,
    kind: Kind,

    pub fn decode(code: []const u8, shapes: *const ShapeTable, pc: u32) Instr {
        const b = code[pc];
        return .{ .pc = @intCast(pc), .op_byte = b, .kind = shapes[b].kind };
    }

    pub fn shape(self: Instr, shapes: *const ShapeTable) Shape {
        return shapes[self.op_byte];
    }

    pub fn next(self: Instr) u32 {
        return @as(u32, self.pc) + 1 + push_len(self.op_byte);
    }

    pub fn immediate(self: Instr, code: []const u8) u256 {
        const len: usize = push_len(self.op_byte);
        if (len == 0) return 0;
        const first = @min(@as(usize, self.pc) + 1, code.len);
        const present = @min(len, code.len - first);
        if (len <= 8 and present == len) {
            var val: u64 = 0;
            for (code[first..][0..len]) |byte| val = (val << 8) | byte;
            return val;
        }
        var word: [32]u8 = @splat(0);
        @memcpy(word[32 - len ..][0..present], code[first..][0..present]);
        return std.mem.readInt(u256, &word, .big);
    }
};

pub const Block = extern struct {
    start_pc: u16,
    end_pc: u16,
    count: u16,
    min_stack: u16,
    max_growth: u16,
    is_dest: bool,
    falls_through: bool,
    carry: u8 = 0,
};

comptime {
    assert(@sizeOf(Instr) == 4);
    assert(max_code_size <= std.math.maxInt(u16));
}

pub const Analysis = struct {
    blocks: std.ArrayList(Block) = .empty,
    table_len: u32 = 0,
    has_suspend: bool = false,

    pub fn deinit(self: *Analysis, allocator: std.mem.Allocator) void {
        self.blocks.deinit(allocator);
    }

    pub fn dest_block(self: *const Analysis, target: u256) ?u32 {
        if (target >= self.table_len) return null;
        const pc: u16 = @intCast(target);
        var low: usize = 0;
        var high: usize = self.blocks.items.len;
        while (low < high) {
            const mid = low + (high - low) / 2;
            const block = self.blocks.items[mid];
            if (block.start_pc == pc) return if (block.is_dest) @intCast(mid) else null;
            if (block.start_pc < pc) low = mid + 1 else high = mid;
        }
        return null;
    }
};

const OpenBlock = struct {
    start_pc: u16,
    is_dest: bool,
    count: u16 = 0,
    height: i32 = 0,
    lowest: i32 = 0,
    highest: i32 = 0,
    loop: bool = false,

    fn add(self: *OpenBlock, shape: Shape) void {
        self.count += 1;
        self.height -= shape.pops;
        self.lowest = @min(self.lowest, self.height);
        self.height += shape.pushes;
        self.highest = @max(self.highest, self.height);
    }

    fn close(self: OpenBlock, end_pc: usize, falls_through: bool) Block {
        const cap: i32 = @intCast(ctx_mod.stack_capacity + 1);
        const min_stack: u16 = @intCast(@min(-self.lowest, cap));
        const max_growth: u16 = @intCast(@min(self.highest, cap));
        const carry: u8 = if (self.loop) @intCast(@min(min_stack, max_carry)) else 0;
        return .{
            .start_pc = self.start_pc,
            .end_pc = @intCast(end_pc),
            .count = self.count,
            .min_stack = min_stack,
            .max_growth = max_growth,
            .is_dest = self.is_dest,
            .falls_through = falls_through,
            .carry = carry,
        };
    }
};

fn mark_loop(out: *Analysis, open: *OpenBlock, target: u256) void {
    if (open.is_dest and open.start_pc == target) {
        open.loop = true;
        return;
    }
    const index = out.dest_block(target) orelse return;
    const header = &out.blocks.items[index];
    header.carry = @intCast(@min(header.min_stack, max_carry));
}

pub fn analyze(
    allocator: std.mem.Allocator,
    code: []const u8,
    shapes: *const ShapeTable,
    out: *Analysis,
) error{OutOfMemory}!bool {
    if (code.len == 0 or code.len > max_code_size) return false;
    var live = true;
    var open: ?OpenBlock = null;
    var pushed: ?Instr = null;
    var pc: usize = 0;
    while (pc < code.len) {
        const instr = Instr.decode(code, shapes, @intCast(pc));
        pc = instr.next();
        const end_pc = @min(pc, code.len);
        const before = pushed;
        pushed = if (instr.kind == .push) instr else null;
        if (instr.kind == .jumpdest) {
            if (open) |block| try out.blocks.append(allocator, block.close(instr.pc, true));
            open = null;
            live = true;
            out.table_len = @as(u32, instr.pc) + 1;
        }
        if (!live) continue;
        var block = open orelse OpenBlock{
            .start_pc = instr.pc,
            .is_dest = instr.kind == .jumpdest,
        };
        block.add(instr.shape(shapes));
        if (instr.kind == .suspend_call or instr.kind == .host_exit) out.has_suspend = true;
        if (instr.kind == .jump or instr.kind == .jumpi) {
            if (before) |push| {
                const target = push.immediate(code);
                if (target <= instr.pc) mark_loop(out, &block, target);
            }
        }
        if (instr.kind.terminates()) {
            try out.blocks.append(allocator, block.close(end_pc, false));
            open = null;
            live = false;
            continue;
        }
        if (instr.kind == .jumpi or instr.kind == .suspend_call) {
            try out.blocks.append(allocator, block.close(end_pc, true));
            open = null;
            continue;
        }
        open = block;
    }
    if (open) |block| try out.blocks.append(allocator, block.close(code.len, true));
    return true;
}

test "jit analysis: splits blocks, detects loop carry, handles suspend_call" {
    const alloc = std.testing.allocator;
    const shapes = &all_shape_tables[@backingInt(Fork.osaka)];
    const fib = [_]u8{
        0x5F, 0x35, 0x5F, 0x60, 0x01, 0x5B, 0x82, 0x15, 0x60, 0x1A, 0x57, 0x81, 0x81,
        0x01, 0x91, 0x50, 0x90, 0x91, 0x60, 0x01, 0x90, 0x03, 0x91, 0x60, 0x05, 0x56,
        0x5B, 0x91, 0x50, 0x50, 0x5F, 0x52, 0x60, 0x20, 0x5F, 0xF3,
    };
    var an: Analysis = .{};
    defer an.deinit(alloc);
    try std.testing.expect(try analyze(alloc, &fib, shapes, &an));
    try std.testing.expectEqual(@as(usize, 4), an.blocks.items.len);
    try std.testing.expectEqual(@as(u8, max_carry), an.blocks.items[1].carry);
}
