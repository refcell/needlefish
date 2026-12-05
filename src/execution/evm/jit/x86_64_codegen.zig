//! x86-64 Tier 2 native EVM code generator.
//!
//! Compiles an analyzed `analysis.Analysis` CFG into System V AMD64 machine code with:
//!   - 3 pinned callee-saved GPRs (`r12=ctx, r13=sp, r14=gas`),
//!   - 9-GPR virtual register stack with loop-header carry (`max_carry = 2`),
//!   - loop-header rotation + 16-byte loop alignment,
//!   - fused compare+JUMPI branches with inverted backedges,
//!   - RIP-relative dynamic jump table and CALL/CREATE suspend/resume.

const std = @import("std");
const assert = std.debug.assert;
const x86 = @import("x86_64_emit.zig");
const analysis = @import("analysis.zig");
const ctx_mod = @import("context.zig");
const vstack = @import("x86_64_vstack.zig");
const lower = @import("x86_64_lower.zig");
const ops = @import("x86_64_ops.zig");
const fast = @import("x86_64_fast.zig");

const Reg = x86.Reg;
const Cond = x86.Cond;
const ExitCode = ctx_mod.ExitCode;
const Instr = analysis.Instr;
const Kind = analysis.Kind;
const Shape = analysis.Shape;
const Limbs = vstack.Limbs;
const VVal = vstack.VVal;
const VStack = vstack.VStack;
const R = vstack.R;
const T = vstack.T;
const ctx_offset = lower.ctx_offset;

pub const Error = lower.Error;
pub const Label = u32;

const unbound: u32 = std.math.maxInt(u32);

/// Prologue pushes 6 callee-saved GPRs (48B) + 8B return address = 56B.
/// `frame_size = 264` => 56 + 264 = 320 (320 % 16 == 0).
/// Layout: [0..48) caller-save park, [64..128) reserved, [128..256) 4x32B aligned scratch.
const frame_size: i32 = 264;

const max_edge_window: usize = 32;
const max_continued_window: usize = 48;

pub const entry_start: Label = 0;
pub const epilogue: Label = 1;
pub const exit_oof: Label = 2;
pub const exit_underflow: Label = 3;
pub const exit_overflow: Label = 4;
pub const exit_invalid_jump: Label = 5;
pub const exit_invalid_opcode: Label = 6;
pub const exit_invalid_fe: Label = 7;
pub const exit_helper_err: Label = 8;
pub const jump_table: Label = 9;
const routine_base: Label = 10;
const fixed_labels: Label = 14;

pub fn routine_label(kind: fast.Routine) Label {
    return routine_base + @backingInt(kind);
}

fn block_label(index: usize) Label {
    return fixed_labels + @as(Label, @intCast(index));
}

const Fixup = struct {
    at: u32,
    label: Label,
};

const Edge = struct {
    entry: Label,
    target: Label,
    start: u32,
    len: u32,
    depth: i32,
    carry: u8 = 0,
};

const Header = struct {
    index: u32,
    body: Label,
};

const RotatedHeader = struct {
    header: u32,
    body: Label,
};

pub const Fused = struct {
    target: u256,
    negated: bool,
    next_pc: u32,
};

pub const Codegen = struct {
    allocator: std.mem.Allocator,
    code: []const u8,
    shapes: *const [256]Shape,
    an: *const analysis.Analysis,
    exp_byte_gas: u8,
    berlin_plus: bool,
    e: x86.Emitter,
    vs: VStack,
    labels: std.ArrayList(u32) = .empty,
    fixups: std.ArrayList(Fixup) = .empty,
    edges: std.ArrayList(Edge) = .empty,
    edge_entries: std.ArrayList(vstack.Entry) = .empty,
    headers: std.ArrayList(Header) = .empty,
    rotated: std.ArrayList(RotatedHeader) = .empty,
    pending_align_label: ?Label = null,
    rotate_body_label: ?Label = null,
    slows: std.ArrayList(fast.Slow) = .empty,
    routines: [4]bool = @splat(false),
    uses_jump_table: bool = false,
    checked_growth: i64 = 0,
    cur_block: usize = 0,
    prev_inverted: bool = false,
    inverted_this_block: bool = false,

    pub fn init(
        allocator: std.mem.Allocator,
        code: []const u8,
        shapes: *const [256]Shape,
        an: *const analysis.Analysis,
        exp_byte_gas: u8,
        berlin_plus: bool,
    ) Codegen {
        return .{
            .allocator = allocator,
            .code = code,
            .shapes = shapes,
            .an = an,
            .exp_byte_gas = exp_byte_gas,
            .berlin_plus = berlin_plus,
            .e = x86.Emitter.init(allocator),
            .vs = VStack.init(allocator),
        };
    }

    pub fn deinit(self: *Codegen) void {
        self.e.deinit();
        self.vs.deinit();
        self.labels.deinit(self.allocator);
        self.fixups.deinit(self.allocator);
        self.edges.deinit(self.allocator);
        self.edge_entries.deinit(self.allocator);
        self.headers.deinit(self.allocator);
        self.rotated.deinit(self.allocator);
        self.slows.deinit(self.allocator);
    }

    fn effective_carry(self: *const Codegen, index: usize) u8 {
        return @min(self.an.blocks.items[index].carry, @as(u8, vstack.max_carry));
    }

    fn carry_label(self: *const Codegen, index: usize) Label {
        return fixed_labels + @as(Label, @intCast(self.an.blocks.items.len + index));
    }

    fn carry_checked_label(self: *const Codegen, index: usize) Label {
        return fixed_labels + @as(Label, @intCast(2 * self.an.blocks.items.len + index));
    }

    pub fn new_label(self: *Codegen) Error!Label {
        const id: Label = @intCast(self.labels.items.len);
        try self.labels.append(self.allocator, unbound);
        return id;
    }

    pub fn bind(self: *Codegen, label: Label) void {
        assert(self.labels.items[label] == unbound);
        self.labels.items[label] = self.e.offset();
    }

    fn add_fixup(self: *Codegen, at: u32, label: Label) Error!void {
        try self.fixups.append(self.allocator, .{ .at = at, .label = label });
    }

    pub fn jmp(self: *Codegen, label: Label) Error!void {
        try self.add_fixup(try self.e.jmp_placeholder(), label);
    }

    pub fn jcc(self: *Codegen, cond: Cond, label: Label) Error!void {
        try self.add_fixup(try self.e.jcc_placeholder(cond), label);
    }

    pub fn call_label(self: *Codegen, label: Label) Error!void {
        try self.add_fixup(try self.e.call_placeholder(), label);
    }

    fn lea_rip_label(self: *Codegen, dst: Reg, label: Label) Error!void {
        try self.add_fixup(try self.e.lea_rip_placeholder(dst), label);
    }

    fn cmp_const(self: *Codegen, reg: Reg, value: u64) Error!void {
        if (vstack.simm32(value)) |imm| {
            try self.e.alu_ri(.cmp, reg, imm);
            return;
        }
        try self.e.mov_imm(T.c, value);
        try self.e.alu_rr(.cmp, reg, T.c);
    }

    fn charge_gas(self: *Codegen, gas: u64) Error!void {
        if (gas == 0) return;
        if (vstack.simm32(gas)) |imm| {
            try self.e.alu_ri(.sub, R.gas, imm);
        } else {
            try self.e.mov_imm(T.a, gas);
            try self.e.alu_rr(.sub, R.gas, T.a);
        }
        try self.jcc(.l, exit_oof);
    }

    fn segment_gas(self: *const Codegen, start: u32, end: u32) u64 {
        var total: u64 = 0;
        var pc = start;
        while (pc < end) {
            const ins = Instr.decode(self.code, self.shapes, pc);
            total += ins.shape(self.shapes).gas;
            if (ins.kind.ends_segment()) break;
            pc = ins.next();
        }
        return total;
    }

    fn prologue(self: *Codegen) Error!void {
        const e = &self.e;
        self.bind(entry_start);
        for ([_]Reg{ .rbx, .rbp, .r12, .r13, .r14, .r15 }) |reg| try e.push(reg);
        try e.alu_ri(.sub, .rsp, frame_size);
        try e.mov_rr(R.ctx, .rdi);
        try e.load(R.sp, R.ctx, ctx_offset("stack_ptr"));
        try e.load(R.gas, R.ctx, ctx_offset("gas_remaining"));
        if (self.an.has_suspend) {
            try e.load(T.a, R.ctx, ctx_offset("resume_offset"));
            try e.test_rr(T.a, T.a);
            const normal = try e.jcc_placeholder(.e);
            try e.store_imm32(R.ctx, ctx_offset("resume_offset"), 0);
            try self.lea_rip_label(T.c, entry_start);
            try e.alu_rr(.add, T.c, T.a);
            try e.jmp_reg(T.c);
            try e.patch(normal, e.offset());
        }
    }

    fn exits(self: *Codegen) Error!void {
        const e = &self.e;
        const stubs = [_]struct { label: Label, code: ExitCode }{
            .{ .label = exit_oof, .code = .out_of_gas },
            .{ .label = exit_underflow, .code = .stack_underflow },
            .{ .label = exit_overflow, .code = .stack_overflow },
            .{ .label = exit_invalid_jump, .code = .invalid_jump },
            .{ .label = exit_invalid_opcode, .code = .invalid_opcode },
            .{ .label = exit_invalid_fe, .code = .invalid_fe_opcode },
        };
        for (stubs) |stub| {
            self.bind(stub.label);
            try e.mov_imm(T.a, @backingInt(stub.code));
            try e.mov_imm(R.gas, 0);
            try self.jmp(epilogue);
        }
        self.bind(exit_helper_err);
        try e.mov_imm(R.gas, 0);
        self.bind(epilogue);
        try e.store(R.ctx, ctx_offset("stack_ptr"), R.sp);
        try e.store(R.ctx, ctx_offset("gas_remaining"), R.gas);
        try e.store32(R.ctx, ctx_offset("exit_code"), T.a);
        try e.alu_ri(.add, .rsp, frame_size);
        for ([_]Reg{ .r15, .r14, .r13, .r12, .rbp, .rbx }) |reg| try e.pop(reg);
        try e.ret();
    }

    pub fn exit_with(self: *Codegen, code: ExitCode) Error!void {
        try self.e.mov_imm(T.a, @backingInt(code));
        try self.jmp(epilogue);
    }

    pub fn pop_val(self: *Codegen) Error!VVal {
        return self.vs.pop() orelse error.UnsupportedOpcode;
    }

    pub fn ctx_call(
        self: *Codegen,
        offset: u32,
        arg: ?u16,
        pops: usize,
        pushes: usize,
    ) Error!void {
        const e = &self.e;
        try self.vs.flush();
        self.checked_growth = 0;
        try e.store(R.ctx, ctx_offset("stack_ptr"), R.sp);
        try e.store(R.ctx, ctx_offset("gas_remaining"), R.gas);
        try e.mov_rr(.rdi, R.ctx);
        if (arg) |val| try e.mov_imm(.rsi, val);
        try e.load(T.a, R.ctx, ctx_offset("helpers"));
        try e.call_mem(T.a, @intCast(offset));
        try e.load(R.sp, R.ctx, ctx_offset("stack_ptr"));
        try e.load(R.gas, R.ctx, ctx_offset("gas_remaining"));
        try e.test_rr32(T.a, T.a);
        try self.jcc(.ne, exit_helper_err);
        if (!try self.vs.after_call(pops, pushes)) return error.UnsupportedOpcode;
    }

    fn emit_host(self: *Codegen, instr: Instr) Error!void {
        const shape = instr.shape(self.shapes);
        try self.ctx_call(shape.helper, instr.op_byte, shape.pops, shape.pushes);
        if (instr.kind == .host_exit) try self.exit_with(.self_destruct);
    }

    fn emit_suspend_call(self: *Codegen, instr: Instr, block_index: usize) Error!void {
        const e = &self.e;
        const shape = instr.shape(self.shapes);
        try self.vs.flush();
        self.checked_growth = 0;
        try e.store(R.ctx, ctx_offset("stack_ptr"), R.sp);
        try e.store(R.ctx, ctx_offset("gas_remaining"), R.gas);
        try e.mov_rr(.rdi, R.ctx);
        try e.mov_imm(.rsi, instr.op_byte);
        try e.load(T.a, R.ctx, ctx_offset("helpers"));
        try e.call_mem(T.a, @intCast(shape.helper));
        try e.load(R.sp, R.ctx, ctx_offset("stack_ptr"));
        try e.load(R.gas, R.ctx, ctx_offset("gas_remaining"));
        const resume_lbl = if (block_index + 1 < self.an.blocks.items.len)
            block_label(block_index + 1)
        else
            try self.emit_stop_stub();
        try e.test_rr32(T.a, T.a);
        try self.jcc(.e, resume_lbl);
        const want: i32 = if (instr.op_byte == 0xF0 or instr.op_byte == 0xF5)
            @backingInt(ExitCode.create)
        else
            @backingInt(ExitCode.call);
        try e.alu_ri(.cmp, T.a, want);
        try self.jcc(.ne, exit_helper_err);
        try self.lea_rip_label(T.c, resume_lbl);
        try self.lea_rip_label(T.d, entry_start);
        try e.alu_rr(.sub, T.c, T.d);
        try e.store(R.ctx, ctx_offset("resume_offset"), T.c);
        try self.jmp(epilogue);
    }

    fn emit_stop_stub(self: *Codegen) Error!Label {
        const lbl = try self.new_label();
        try self.edges.append(self.allocator, .{
            .entry = lbl,
            .target = epilogue,
            .start = 0,
            .len = 0,
            .depth = 0,
            .carry = 0xFF,
        });
        return lbl;
    }

    fn dynamic_jump(self: *Codegen, dest: Limbs) Error!void {
        const e = &self.e;
        if (self.an.table_len == 0) return self.jmp(exit_invalid_jump);
        self.uses_jump_table = true;
        if (try lower.or_limbs(e, &.{ dest[1], dest[2], dest[3] })) |hi| {
            try e.test_rr(hi, hi);
            try self.jcc(.ne, exit_invalid_jump);
        }
        const index = dest[0] orelse blk: {
            try e.mov_imm(T.c, 0);
            break :blk T.c;
        };
        try self.cmp_const(index, self.an.table_len);
        try self.jcc(.ae, exit_invalid_jump);
        try self.lea_rip_label(T.a, jump_table);
        try e.load_s32_idx4(T.d, T.a, index);
        try e.test_rr(T.d, T.d);
        try self.jcc(.e, exit_invalid_jump);
        try e.alu_rr(.add, T.a, T.d);
        try e.jmp_reg(T.a);
    }

    fn carry_to(self: *const Codegen, index: usize) u8 {
        const carry = self.effective_carry(index);
        return if (self.vs.len() >= carry) carry else 0;
    }

    fn rotated_body(self: *const Codegen, index: usize) ?Label {
        for (self.rotated.items) |entry| {
            if (entry.header == index) return entry.body;
        }
        return null;
    }

    fn is_rotatable_header(self: *const Codegen, index: usize) bool {
        const blocks = self.an.blocks.items;
        const block = blocks[index];
        const carry = self.effective_carry(index);
        if (carry == 0 or !block.falls_through or index + 1 >= blocks.len) return false;
        if (blocks[index + 1].is_dest or block.min_stack > carry) return false;
        if (block.count == 0 or block.count > 8) return false;
        var pc: u32 = block.start_pc;
        var prev_push: ?u256 = null;
        while (pc < block.end_pc) {
            const ins = Instr.decode(self.code, self.shapes, pc);
            if (ins.kind.ends_segment()) return false;
            const at_end = ins.next() == block.end_pc;
            switch (ins.kind) {
                .jumpdest, .dup, .swap, .pop, .iszero, .eq, .lt, .gt, .slt, .sgt => {
                    prev_push = null;
                },
                .push => prev_push = ins.immediate(self.code),
                .jumpi => {
                    if (!at_end) return false;
                    const dest = prev_push orelse return false;
                    const dest_idx = self.an.dest_block(dest) orelse return false;
                    return dest_idx != index and dest_idx != index + 1;
                },
                else => return false,
            }
            pc = ins.next();
        }
        return false;
    }

    fn emit_rotated_backedge(self: *Codegen, index: usize, carry: u8, body: Label) Error!void {
        const block = self.an.blocks.items[index];
        try self.vs.transfer(carry);
        try self.vs.begin_carried(block.min_stack, carry);
        self.checked_growth = block.max_growth;
        try self.charge_gas(self.segment_gas(block.start_pc, block.end_pc));
        self.rotate_body_label = body;
        defer self.rotate_body_label = null;
        var pc: u32 = block.start_pc;
        while (pc < block.end_pc) {
            const ins = Instr.decode(self.code, self.shapes, pc);
            pc = try self.emit_instr(ins, block.end_pc, index);
        }
        try self.vs.begin(0);
        self.checked_growth = 0;
    }

    fn leave_to(self: *Codegen, index: usize, adjacent: bool) Error!void {
        const carry = self.carry_to(index);
        const sp_growth: i64 = @as(i64, @intCast(self.vs.len())) - @as(i64, self.vs.depth);
        const skip_ovf = carry > 0 and !adjacent and
            self.checked_growth - sp_growth >= @as(i64, self.an.blocks.items[index].max_growth);
        if (skip_ovf and carry == self.effective_carry(index)) {
            if (self.rotated_body(index)) |body| {
                return self.emit_rotated_backedge(index, carry, body);
            }
        }
        try self.vs.transfer(carry);
        self.checked_growth = 0;
        if (carry > 0) {
            if (!adjacent) {
                const target = if (skip_ovf)
                    self.carry_checked_label(index)
                else
                    self.carry_label(index);
                try self.jmp(target);
            }
            return;
        }
        if (self.effective_carry(index) > 0 or !adjacent) try self.jmp(block_label(index));
    }

    fn emit_edge_stub(self: *Codegen, edge: Edge) Error!void {
        self.bind(edge.entry);
        if (edge.carry == 0xFF) return self.exit_with(.stop);
        const slice = self.edge_entries.items[edge.start..][0..edge.len];
        try self.vs.emit_edge(slice, edge.depth, edge.carry);
        try self.jmp(edge.target);
    }

    fn emit_header_entry(self: *Codegen, header: Header) Error!void {
        const block = self.an.blocks.items[header.index];
        const carry = self.effective_carry(header.index);
        self.bind(block_label(header.index));
        try self.block_checks(block, @max(block.min_stack, carry), block.max_growth);
        for (0..carry) |pos| {
            try self.vs.load_into(vstack.carry_regs(pos), @intCast(32 * pos));
        }
        try self.jmp(header.body);
    }

    pub fn fused_jumpi(self: *const Codegen, pc: u32, end_pc: u32) ?Fused {
        if (pc >= end_pc) return null;
        var cursor = pc;
        var negated = false;
        while (cursor < end_pc) {
            const ins = Instr.decode(self.code, self.shapes, cursor);
            if (ins.kind != .iszero) break;
            negated = !negated;
            cursor = ins.next();
        }
        if (cursor >= end_pc) return null;
        const push_ins = Instr.decode(self.code, self.shapes, cursor);
        if (push_ins.kind != .push) return null;
        const jumpi_pc = push_ins.next();
        if (jumpi_pc >= end_pc) return null;
        const jumpi_ins = Instr.decode(self.code, self.shapes, jumpi_pc);
        if (jumpi_ins.kind != .jumpi) return null;
        return .{
            .target = push_ins.immediate(self.code),
            .negated = negated,
            .next_pc = jumpi_ins.next(),
        };
    }

    pub fn branch_to(self: *Codegen, cond: Cond, dest: u256, is_tail: bool) Error!void {
        const vs = &self.vs;
        const index = self.an.dest_block(dest) orelse return self.jcc(cond, exit_invalid_jump);
        if (self.rotate_body_label) |body| {
            const target = try self.edge_target(index);
            if (target.direct) {
                try self.jcc(cond, target.label);
                return self.jmp(body);
            }
            const skip = try self.new_label();
            try self.jcc(cond.invert(), skip);
            try self.jmp(target.label);
            self.bind(skip);
            return self.jmp(body);
        }
        if (self.can_invert_backedge(index, is_tail)) {
            self.inverted_this_block = true;
            try self.jcc(cond.invert(), block_label(self.cur_block + 1));
            return self.leave_to(index, false);
        }
        if (vs.len() > max_edge_window) {
            try vs.flush();
            self.checked_growth = 0;
            return self.jcc(cond, block_label(index));
        }
        const target = try self.edge_target(index);
        try self.jcc(cond, target.label);
    }

    pub fn branch_zero(
        self: *Codegen,
        reg: ?Reg,
        when_zero: bool,
        dest: u256,
        is_tail: bool,
    ) Error!void {
        if (reg) |r| {
            try self.e.test_rr(r, r);
            return self.branch_to(if (when_zero) .e else .ne, dest, is_tail);
        }
        if (when_zero) {
            const index = self.an.dest_block(dest) orelse return self.jmp(exit_invalid_jump);
            return self.leave_to(index, false);
        }
        if (self.rotate_body_label) |body| return self.jmp(body);
    }

    fn can_invert_backedge(self: *const Codegen, target_index: usize, is_tail: bool) bool {
        if (!is_tail) return false;
        const blocks = self.an.blocks.items;
        const cur = self.cur_block;
        if (cur + 1 >= blocks.len or !blocks[cur].falls_through) return false;
        if (!blocks[cur + 1].is_dest or self.effective_carry(cur + 1) > 0) return false;
        if (target_index > cur or self.carry_to(target_index) == 0) return false;
        return self.vs.is_flushed();
    }

    const EdgeTarget = struct { label: Label, direct: bool };

    fn edge_target(self: *Codegen, index: usize) Error!EdgeTarget {
        const vs = &self.vs;
        const carry = self.carry_to(index);
        const dest_lbl = if (carry > 0) self.carry_label(index) else block_label(index);
        if (vs.edge_is_noop(carry)) return .{ .label = dest_lbl, .direct = true };
        const start: u32 = @intCast(self.edge_entries.items.len);
        try self.edge_entries.appendSlice(self.allocator, vs.items.items);
        const entry = try self.new_label();
        try self.edges.append(self.allocator, .{
            .entry = entry,
            .target = dest_lbl,
            .start = start,
            .len = @intCast(vs.items.items.len),
            .depth = vs.depth,
            .carry = carry,
        });
        return .{ .label = entry, .direct = false };
    }

    fn block_checks(self: *Codegen, block: analysis.Block, items: u64, growth: i64) Error!void {
        const e = &self.e;
        try self.charge_gas(self.segment_gas(block.start_pc, block.end_pc));
        if (items > 0) {
            try e.load(T.a, R.ctx, ctx_offset("stack_base"));
            try e.alu_rr(.sub, T.a, R.sp);
            try self.cmp_const(T.a, items * 32);
            try self.jcc(.b, exit_underflow);
        }
        if (growth > 0) {
            try e.mov_rr(T.a, R.sp);
            try e.alu_rm(.sub, T.a, R.ctx, ctx_offset("stack_limit"));
            try self.cmp_const(T.a, @as(u64, @intCast(growth)) * 32);
            try self.jcc(.b, exit_overflow);
        }
    }

    fn enter_block(self: *Codegen, index: usize) Error!void {
        const vs = &self.vs;
        const blocks = self.an.blocks.items;
        const block = blocks[index];
        const was_inverted = self.prev_inverted;
        self.prev_inverted = false;
        self.cur_block = index;
        self.inverted_this_block = false;
        const carry = self.effective_carry(index);
        if (carry > 0) {
            try self.e.align_to(16);
            self.bind(self.carry_label(index));
            if (block.max_growth > 0) {
                try self.e.mov_rr(T.a, R.sp);
                try self.e.alu_rm(.sub, T.a, R.ctx, ctx_offset("stack_limit"));
                try self.cmp_const(T.a, @as(u64, block.max_growth) * 32);
                try self.jcc(.b, exit_overflow);
            }
            self.bind(self.carry_checked_label(index));
            const need: u64 = if (block.min_stack > carry) block.min_stack else 0;
            try self.block_checks(block, need, 0);
            self.checked_growth = block.max_growth;
            const body = try self.new_label();
            self.bind(body);
            try self.headers.append(self.allocator, .{ .index = @intCast(index), .body = body });
            return vs.begin_carried(block.min_stack, carry);
        }
        self.bind(block_label(index));
        const prev_suspended = index > 0 and blocks[index - 1].count > 0 and blk: {
            var p: u32 = blocks[index - 1].start_pc;
            var last_kind: Kind = .stop;
            while (p < blocks[index - 1].end_pc) {
                const ins = Instr.decode(self.code, self.shapes, p);
                last_kind = ins.kind;
                p = ins.next();
            }
            break :blk last_kind == .suspend_call;
        };
        const continues = index > 0 and !block.is_dest and !was_inverted and
            blocks[index - 1].falls_through and !prev_suspended;
        if (!continues or vs.len() > max_continued_window) {
            if (continues) try vs.flush();
            try self.block_checks(block, block.min_stack, block.max_growth);
            self.checked_growth = block.max_growth;
            return vs.begin(block.min_stack);
        }
        const length: i64 = @intCast(vs.len());
        const extra: u64 = @intCast(@max(0, @as(i64, block.min_stack) - length));
        const items = if (extra > 0) @as(u64, @intCast(vs.depth)) + extra else 0;
        const needed: i64 = @as(i64, block.max_growth) + length - vs.depth;
        const growth: i64 = if (needed <= self.checked_growth) 0 else needed;
        try self.block_checks(block, items, growth);
        if (needed > self.checked_growth) self.checked_growth = needed;
        try vs.extend(extra);
    }

    fn emit_block(self: *Codegen, index: usize) Error!void {
        const blocks = self.an.blocks.items;
        const block = blocks[index];
        if (self.pending_align_label) |lbl| {
            self.pending_align_label = null;
            try self.e.align_to(16);
            self.bind(lbl);
        }
        try self.enter_block(index);
        var pc: u32 = block.start_pc;
        var segment_ended = false;
        var ended_with_suspend = false;
        while (pc < block.end_pc) {
            if (segment_ended) try self.charge_gas(self.segment_gas(pc, block.end_pc));
            const instr = Instr.decode(self.code, self.shapes, pc);
            segment_ended = instr.kind.ends_segment();
            ended_with_suspend = instr.kind == .suspend_call;
            pc = try self.emit_instr(instr, block.end_pc, index);
        }
        self.prev_inverted = self.inverted_this_block;
        if (self.inverted_this_block or !block.falls_through or ended_with_suspend) return;
        if (index + 1 == blocks.len) {
            try self.vs.flush();
            return self.exit_with(.stop);
        }
        const carry = self.effective_carry(index);
        if (blocks[index + 1].is_dest) {
            try self.leave_to(index + 1, true);
        } else if (self.is_rotatable_header(index) and
            self.vs.len() == carry and self.vs.edge_is_noop(carry))
        {
            const body_lbl = try self.new_label();
            try self.rotated.append(self.allocator, .{
                .header = @intCast(index),
                .body = body_lbl,
            });
            self.pending_align_label = body_lbl;
        }
    }

    fn emit_instr(self: *Codegen, instr: Instr, end_pc: u32, block_index: usize) Error!u32 {
        const vs = &self.vs;
        switch (instr.kind) {
            .push => try vs.push_const(instr.immediate(self.code)),
            .pc => try vs.push_const(instr.pc),
            .pop => vs.release_val(try self.pop_val()),
            .dup => if (!try vs.dup(instr.op_byte - 0x7F)) return error.UnsupportedOpcode,
            .swap => if (!try vs.swap(instr.op_byte - 0x8F)) return error.UnsupportedOpcode,
            .calldatasize => try ops.push_field(self, ctx_offset("calldata_len")),
            .codesize => try vs.push_const(self.code.len),
            .env_address, .env_word => try ops.push_env(self, instr),
            .env_u64 => try ops.push_field(self, instr.shape(self.shapes).helper),
            .returndatasize => try ops.push_returndatasize(self),
            .msize => try ops.push_field(self, ctx_offset("memory_len")),
            .gas => {
                const reg = try vs.alloc();
                try self.e.mov_rr(reg, R.gas);
                try vs.push(.{ .reg64 = reg });
            },
            .add, .sub, .mul, .and_, .or_, .xor => try ops.emit_binary(self, instr),
            .lt, .gt, .slt, .sgt, .eq, .iszero => return ops.emit_compare(self, instr, end_pc),
            .not => try ops.emit_not(self),
            .binary_helper => switch (instr.op_byte) {
                0x04, 0x06 => try fast.div_mod(self, instr),
                0x05, 0x07 => try fast.signed_div_mod(self, instr),
                0x0B => try ops.emit_signextend(self, instr),
                0x1A => try ops.emit_byte(self, instr),
                0x1B, 0x1C, 0x1D => try ops.emit_shift(self, instr),
                else => try ops.pure_helper(self, instr),
            },
            .unary_helper => try ops.emit_clz(self),
            .ternary_helper => try ops.pure_helper(self, instr),
            .calldataload => try fast.load(self, .calldataload),
            .mload => try fast.load(self, .mload),
            .mstore => try fast.store(self, .mstore),
            .mstore8 => try fast.store(self, .mstore8),
            .exp => try self.ctx_call(instr.shape(self.shapes).helper, self.exp_byte_gas, 2, 1),
            .keccak => try fast.keccak(self, instr),
            .mcopy => try fast.copy(self, instr),
            .sload => try fast.sload(self),
            .sstore => try fast.sstore(self),
            .host, .host_exit => switch (instr.op_byte) {
                0x37 => try fast.copy_data(self, instr, false),
                0x3E => try fast.copy_data(self, instr, true),
                else => try self.emit_host(instr),
            },
            .suspend_call => try self.emit_suspend_call(instr, block_index),
            .stop, .invalid, .invalid_fe, .jumpdest, .ret, .revert, .jump, .jumpi => {
                try self.emit_control(instr.kind, instr.next() == end_pc);
            },
        }
        return instr.next();
    }

    fn emit_control(self: *Codegen, kind: Kind, is_tail: bool) Error!void {
        const vs = &self.vs;
        switch (kind) {
            .stop => {
                try vs.flush();
                try self.exit_with(.stop);
            },
            .invalid => try self.jmp(exit_invalid_opcode),
            .invalid_fe => try self.jmp(exit_invalid_fe),
            .jumpdest => {},
            .ret, .revert => try fast.emit_return(self, kind == .revert),
            .jump => try self.emit_jump(try self.pop_val()),
            .jumpi => try self.emit_jumpi(is_tail),
            else => return error.UnsupportedOpcode,
        }
    }

    fn emit_jumpi(self: *Codegen, is_tail: bool) Error!void {
        const vs = &self.vs;
        const dest = try self.pop_val();
        const condition = try self.pop_val();
        if (condition == .const_u256) {
            if (condition.const_u256 != 0) return self.emit_jump(dest);
            vs.release_val(dest);
            return;
        }
        const target: ?Limbs = if (dest == .const_u256) null else try vs.to_regs(dest);
        const flag = try vs.to_regs(condition);
        if (target == null and vs.len() <= max_edge_window) {
            const combined = try lower.or_limbs(&self.e, &flag);
            vs.release(flag);
            return self.branch_zero(combined, false, dest.const_u256, is_tail);
        }
        try lower.test_zero(&self.e, flag);
        vs.release(flag);
        const limbs = target orelse return self.branch_to(.ne, dest.const_u256, is_tail);
        try vs.flush();
        self.checked_growth = 0;
        const skip = try self.new_label();
        try self.jcc(.e, skip);
        try self.dynamic_jump(limbs);
        self.bind(skip);
        vs.release(limbs);
    }

    fn emit_jump(self: *Codegen, dest: VVal) Error!void {
        const vs = &self.vs;
        if (dest == .const_u256) {
            const index = self.an.dest_block(dest.const_u256) orelse
                return self.jmp(exit_invalid_jump);
            return self.leave_to(index, false);
        }
        const limbs = try vs.to_regs(dest);
        try vs.flush();
        try self.dynamic_jump(limbs);
        vs.release(limbs);
    }

    pub fn generate(self: *Codegen) Error!usize {
        self.vs.e = &self.e;
        const blocks = self.an.blocks.items;
        try self.e.buf.ensureTotalCapacity(self.allocator, self.code.len * 20 + 1024);
        try self.labels.ensureTotalCapacity(self.allocator, fixed_labels + blocks.len * 3 + 64);
        try self.fixups.ensureTotalCapacity(self.allocator, blocks.len * 8 + 64);
        try self.labels.appendNTimes(self.allocator, unbound, fixed_labels + 3 * blocks.len);
        try self.prologue();
        for (0..blocks.len) |index| try self.emit_block(index);
        for (self.edges.items) |edge| try self.emit_edge_stub(edge);
        for (self.headers.items) |header| try self.emit_header_entry(header);
        for (self.slows.items) |slow| try fast.emit_slow(self, slow);
        for ([_]fast.Routine{ .ctx, .ctx_void, .binary, .keccak }) |routine| {
            if (self.routines[@backingInt(routine)]) try fast.emit_routine(self, routine);
        }
        try self.exits();
        const native_len = self.e.offset();
        if (self.uses_jump_table) try self.emit_jump_table();
        for (self.fixups.items) |f| {
            const target = self.labels.items[f.label];
            if (target == unbound) return error.UnboundLabel;
            try self.e.patch(f.at, target);
        }
        return native_len;
    }

    fn emit_jump_table(self: *Codegen) Error!void {
        try self.e.align_to(4);
        self.bind(jump_table);
        const table_off: i64 = self.e.offset();
        const start = self.e.buf.items.len;
        const byte_len = self.an.table_len * 4;
        try self.e.buf.ensureTotalCapacityPrecise(self.allocator, start + byte_len);
        self.e.buf.appendNTimesAssumeCapacity(0, byte_len);
        for (self.an.blocks.items, 0..) |block, index| {
            if (!block.is_dest) continue;
            const target: i64 = self.labels.items[block_label(index)];
            const rel = std.math.cast(i32, target - table_off) orelse return error.BranchOutOfRange;
            const pos = start + block.start_pc * 4;
            std.mem.writeInt(i32, self.e.buf.items[pos..][0..4], rel, .little);
        }
    }
};
