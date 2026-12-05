//! AArch64 direct code generator for Tier 2 native JIT.
//!
//! Compiles analyzed EVM bytecode into position-independent AArch64 machine code with:
//! - Intra-block virtual register stack + loop-header register carry (`arm64_vstack`)
//! - 64-bit narrow-word fast paths and fused compare-and-branch (`arm64_lower`, `arm64_ops`)
//! - Inline memory, calldata, and division fast paths (`arm64_fast`)
//! - Non-recursive CALL/CREATE suspension and resumption via `JitContext.resume_offset`

const std = @import("std");
const assert = std.debug.assert;
const a64 = @import("arm64_emit.zig");
const analysis = @import("analysis.zig");
const lower = @import("arm64_lower.zig");
const vstack = @import("arm64_vstack.zig");
const fast = @import("arm64_fast.zig");
const ops = @import("arm64_ops.zig");
const ctx_mod = @import("context.zig");

const ExitCode = ctx_mod.ExitCode;
const Emitter = a64.Emitter;
const Analysis = analysis.Analysis;
const Instr = analysis.Instr;
const Kind = analysis.Kind;
const VStack = vstack.VStack;
const VVal = vstack.VVal;
const Limbs = vstack.Limbs;
const Reg = vstack.Reg;
const zr = vstack.zr;
const T = vstack.T;
const R = vstack.R;
const ctx_offset = lower.ctx_offset;

pub const Error = a64.Error || error{ UnsupportedOpcode, UnboundLabel, OutOfRegisters };
pub const Label = u32;
const unbound = std.math.maxInt(u32);

const Fixup = struct { at: u32, label: Label, kind: a64.FixupKind };
const Edge = struct { entry: Label, target: Label, start: u32, len: u32, depth: i32, carry: u8 };
const HeaderEntry = struct { index: u32, body: Label };
const RotatedHeader = struct { header: u32, body: Label };
pub const LastMul = struct { prod_id: u32 = 0, lhs_id: u32 = 0, rhs_id: u32 = 0 };
pub const MemConst = struct { valid: bool = false, offset: u64 = 0, value: u256 = 0 };

const max_continued_window = 64;
pub const max_edge_window = 8;
pub const frame_size = 256;
pub const save_base = 80;
const preserved_base = 192;
pub const keccak_buf: u32 = 224;

fn helper_offset(comptime name: []const u8) u32 {
    return @offsetOf(ctx_mod.RuntimeHelpers, name);
}

pub const Codegen = struct {
    allocator: std.mem.Allocator,
    e: Emitter,
    code: []const u8,
    shapes: *const analysis.ShapeTable,
    an: *const Analysis,
    exp_byte_gas: u8,
    is_berlin: bool,
    labels: std.ArrayList(u32) = .empty,
    fixups: std.ArrayList(Fixup) = .empty,
    uses_jump_table: bool = false,
    vs: VStack,
    slows: std.ArrayList(fast.Slow) = .empty,
    routines: [4]bool = @splat(false),
    edges: std.ArrayList(Edge) = .empty,
    saved: std.ArrayList(vstack.Entry) = .empty,
    headers: std.ArrayList(HeaderEntry) = .empty,
    rotated: std.ArrayList(RotatedHeader) = .empty,
    pending_align_label: ?Label = null,
    rotate_body_label: ?Label = null,
    checked_growth: i64 = 0,
    checked_mem_bytes: u64 = 0,
    cur_block: usize = 0,
    prev_inverted: bool = false,
    inverted_this_block: bool = false,
    last_mul: LastMul = .{},
    known_mem: [2]MemConst = @splat(.{}),

    pub const entry_base: Label = 0;
    pub const epilogue: Label = 1;
    pub const exit_oog: Label = 2;
    pub const exit_underflow: Label = 3;
    pub const exit_overflow: Label = 4;
    pub const exit_invalid_jump: Label = 5;
    pub const exit_invalid_opcode: Label = 6;
    pub const exit_invalid_fe: Label = 7;
    pub const exit_helper_err: Label = 8;
    pub const jump_table: Label = 9;
    pub const routine_ctx: Label = 10;
    pub const routine_ctx_void: Label = 11;
    pub const routine_binary: Label = 12;
    pub const routine_keccak: Label = 13;
    const fixed_labels = 14;

    pub fn init(
        allocator: std.mem.Allocator,
        code: []const u8,
        shapes: *const analysis.ShapeTable,
        an: *const Analysis,
        exp_byte_gas: u8,
        is_berlin: bool,
    ) Codegen {
        return .{
            .allocator = allocator,
            .e = Emitter.init(allocator),
            .code = code,
            .shapes = shapes,
            .an = an,
            .exp_byte_gas = exp_byte_gas,
            .is_berlin = is_berlin,
            .vs = .{ .e = undefined, .allocator = allocator },
        };
    }

    pub fn deinit(self: *Codegen) void {
        self.e.deinit();
        self.labels.deinit(self.allocator);
        self.fixups.deinit(self.allocator);
        self.vs.deinit();
        self.slows.deinit(self.allocator);
        self.edges.deinit(self.allocator);
        self.saved.deinit(self.allocator);
        self.headers.deinit(self.allocator);
        self.rotated.deinit(self.allocator);
    }

    fn block_label(index: usize) Label {
        return @intCast(fixed_labels + index);
    }

    fn carry_label(self: *const Codegen, index: usize) Label {
        return @intCast(fixed_labels + self.an.blocks.items.len + index);
    }

    fn carry_checked_label(self: *const Codegen, index: usize) Label {
        return @intCast(fixed_labels + 2 * self.an.blocks.items.len + index);
    }

    pub fn new_label(self: *Codegen) error{OutOfMemory}!Label {
        try self.labels.append(self.allocator, unbound);
        return @intCast(self.labels.items.len - 1);
    }

    pub fn bind(self: *Codegen, label: Label) void {
        self.labels.items[label] = self.e.offset();
    }

    fn fixup(self: *Codegen, label: Label, kind: a64.FixupKind) Error!void {
        try self.fixups.append(self.allocator, .{
            .at = self.e.offset(),
            .label = label,
            .kind = kind,
        });
    }

    pub fn b(self: *Codegen, label: Label) Error!void {
        try self.fixup(label, .b26);
        try self.e.b_placeholder();
    }

    pub fn bl(self: *Codegen, routine: fast.Routine) Error!void {
        self.routines[@backingInt(routine)] = true;
        try self.fixup(routine.label(), .b26);
        try self.e.bl_placeholder();
    }

    pub fn bcond(self: *Codegen, cond: a64.Cond, label: Label) Error!void {
        try self.fixup(label, .imm19);
        try self.e.bcond_placeholder(cond);
    }

    pub fn cbz(self: *Codegen, reg: Reg, label: Label) Error!void {
        try self.fixup(label, .imm19);
        try self.e.cbz_placeholder(reg);
    }

    pub fn cbnz(self: *Codegen, reg: Reg, label: Label) Error!void {
        try self.fixup(label, .imm19);
        try self.e.cbnz_placeholder(reg);
    }

    pub fn cbnz_w(self: *Codegen, reg: Reg, label: Label) Error!void {
        try self.fixup(label, .imm19);
        try self.e.cbnz_w_placeholder(reg);
    }

    pub fn cmp_const(self: *Codegen, reg: Reg, value: u64) Error!void {
        if (value < 4096) return self.e.cmp_imm(reg, @intCast(value));
        try self.e.mov_imm64(T.b, value);
        try self.e.cmp(reg, T.b);
    }

    fn subs_const(self: *Codegen, reg: Reg, amount: u64) Error!void {
        if (amount < 4096) return self.e.subs_imm(reg, reg, @intCast(amount));
        try self.e.mov_imm64(T.a, amount);
        try self.e.subs(reg, reg, T.a);
    }

    pub fn charge_gas(self: *Codegen, amount: u64) Error!void {
        if (amount == 0) return;
        try self.subs_const(R.gas, amount);
        try self.bcond(.lt, exit_oog);
    }

    fn prologue(self: *Codegen) Error!void {
        const e = &self.e;
        self.bind(entry_base);
        try e.stp(a64.fp, a64.lr, a64.sp, -frame_size, .pre);
        try e.mov_sp(a64.fp, a64.sp);
        try e.stp(19, 20, a64.sp, 16, .offset);
        try e.stp(21, 22, a64.sp, 32, .offset);
        try e.stp(23, 24, a64.sp, 48, .offset);
        try e.stp(R.code_base, a64.xzr, a64.sp, 64, .offset);
        try e.stp(26, 27, a64.sp, preserved_base, .offset);
        try e.str(28, a64.sp, preserved_base + 16);
        try e.mov(R.ctx, 0);
        try e.ldr(R.sp, R.ctx, ctx_offset("stack_ptr"));
        try e.ldr(R.base, R.ctx, ctx_offset("stack_base"));
        try e.ldr(R.limit, R.ctx, ctx_offset("stack_limit"));
        try e.ldr(R.gas, R.ctx, ctx_offset("gas_remaining"));
        try e.ldr(R.helpers, R.ctx, ctx_offset("helpers"));
        // Capture exact base address of this compiled function (works at any 4-byte slab offset).
        try self.fixup(entry_base, .adr);
        try e.adr_placeholder(R.code_base);
        // Non-recursive CALL/CREATE resume: jump straight to `code_base + resume_offset`.
        const start_label = try self.new_label();
        try e.ldr(T.a, R.ctx, ctx_offset("resume_offset"));
        try self.cbz(T.a, start_label);
        try e.str(zr, R.ctx, ctx_offset("resume_offset"));
        try e.add(T.a, R.code_base, T.a);
        try e.br(T.a);
        self.bind(start_label);
        if (self.an.blocks.items.len > 0 and self.an.blocks.items[0].carry > 0) {
            try self.b(block_label(0));
        }
    }

    fn exits(self: *Codegen) Error!void {
        const e = &self.e;
        const stubs = [_]struct { label: Label, code: ExitCode }{
            .{ .label = exit_oog, .code = .out_of_gas },
            .{ .label = exit_underflow, .code = .stack_underflow },
            .{ .label = exit_overflow, .code = .stack_overflow },
            .{ .label = exit_invalid_jump, .code = .invalid_jump },
            .{ .label = exit_invalid_opcode, .code = .invalid_opcode },
            .{ .label = exit_invalid_fe, .code = .invalid_fe_opcode },
        };
        for (stubs) |stub| {
            self.bind(stub.label);
            try e.movz_w(0, @intCast(@backingInt(stub.code)));
            try e.movz(R.gas, 0, 0);
            try self.b(epilogue);
        }
        self.bind(exit_helper_err);
        try e.movz(R.gas, 0, 0);
        self.bind(epilogue);
        try e.str(R.sp, R.ctx, ctx_offset("stack_ptr"));
        try e.str(R.gas, R.ctx, ctx_offset("gas_remaining"));
        try e.str_w(0, R.ctx, ctx_offset("exit_code"));
        try e.ldr(28, a64.sp, preserved_base + 16);
        try e.ldp(26, 27, a64.sp, preserved_base, .offset);
        try e.ldp(R.code_base, a64.xzr, a64.sp, 64, .offset);
        try e.ldp(23, 24, a64.sp, 48, .offset);
        try e.ldp(21, 22, a64.sp, 32, .offset);
        try e.ldp(19, 20, a64.sp, 16, .offset);
        try e.ldp(a64.fp, a64.lr, a64.sp, frame_size, .post);
        try e.ret();
    }

    pub fn exit_with(self: *Codegen, code: ExitCode) Error!void {
        try self.e.movz_w(0, @intCast(@backingInt(code)));
        try self.b(epilogue);
    }

    pub fn call_helper(self: *Codegen, offset: u32) Error!void {
        try self.e.ldr(R.call, R.helpers, offset);
        try self.e.blr(R.call);
    }

    pub fn pop_val(self: *Codegen) Error!VVal {
        return self.vs.pop() orelse error.UnsupportedOpcode;
    }

    pub fn pop_entry(self: *Codegen) Error!vstack.Entry {
        return self.vs.pop_entry() orelse error.UnsupportedOpcode;
    }

    pub fn clear_known_mem(self: *Codegen) void {
        self.known_mem = @splat(.{});
    }

    pub fn invalidate_mem_range(self: *Codegen, offset: u64, width: u64) void {
        const end = offset +| width;
        for (&self.known_mem) |*slot| {
            if (!slot.valid) continue;
            if (slot.offset < end and offset < slot.offset +| 32) slot.valid = false;
        }
    }

    pub fn note_mem_const(self: *Codegen, offset: u64, value: u256) void {
        self.invalidate_mem_range(offset, 32);
        self.known_mem[1] = self.known_mem[0];
        self.known_mem[0] = .{ .valid = true, .offset = offset, .value = value };
    }

    pub fn lookup_mem_const(self: *const Codegen, offset: u64) ?u256 {
        for (self.known_mem) |slot| {
            if (slot.valid and slot.offset == offset) return slot.value;
        }
        return null;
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
        self.clear_known_mem();
        try e.str(R.sp, R.ctx, ctx_offset("stack_ptr"));
        try e.str(R.gas, R.ctx, ctx_offset("gas_remaining"));
        try e.mov(0, R.ctx);
        if (arg) |val| try e.movz_w(1, val);
        try self.call_helper(offset);
        try e.ldr(R.sp, R.ctx, ctx_offset("stack_ptr"));
        try e.ldr(R.gas, R.ctx, ctx_offset("gas_remaining"));
        try self.cbnz_w(0, exit_helper_err);
        if (!try self.vs.after_call(pops, pushes)) return error.UnsupportedOpcode;
    }

    fn emit_host(self: *Codegen, instr: Instr) Error!void {
        const shape = instr.shape(self.shapes);
        try self.ctx_call(shape.helper, instr.op_byte, shape.pops, shape.pushes);
        if (instr.kind == .host_exit) try self.exit_with(.self_destruct);
    }

    /// CALL/CALLCODE/DELEGATECALL/STATICCALL/CREATE/CREATE2: invokes host_op, which
    /// populates `evm.pending` and returns ExitCode.call / .create; saves the resume
    /// offset of `block_label(next_block)` and returns to `Evm.execute_fork` cleanly.
    fn emit_suspend_call(self: *Codegen, instr: Instr, block_index: usize) Error!void {
        const e = &self.e;
        const shape = instr.shape(self.shapes);
        try self.vs.flush();
        self.checked_growth = 0;
        self.checked_mem_bytes = 0;
        self.clear_known_mem();
        try e.str(R.sp, R.ctx, ctx_offset("stack_ptr"));
        try e.str(R.gas, R.ctx, ctx_offset("gas_remaining"));
        try e.mov(0, R.ctx);
        try e.movz_w(1, instr.op_byte);
        try self.call_helper(shape.helper);
        try e.ldr(R.sp, R.ctx, ctx_offset("stack_ptr"));
        try e.ldr(R.gas, R.ctx, ctx_offset("gas_remaining"));
        // Normal CALL/CREATE returns ExitCode.call (11) or .create (12); anything else halts.
        const resume_label = if (block_index + 1 < self.an.blocks.items.len)
            block_label(block_index + 1)
        else
            try self.emit_stop_stub();
        try self.cbz(0, resume_label);
        const want: u16 = if (instr.op_byte == 0xF0 or instr.op_byte == 0xF5)
            @intCast(@backingInt(ExitCode.create))
        else
            @intCast(@backingInt(ExitCode.call));
        try e.cmp_imm(0, want);
        try self.bcond(.ne, exit_helper_err);
        try self.fixup(resume_label, .adr);
        try e.adr_placeholder(T.a);
        try e.sub(T.a, T.a, R.code_base);
        try e.str(T.a, R.ctx, ctx_offset("resume_offset"));
        try self.b(epilogue);
    }

    fn emit_stop_stub(self: *Codegen) Error!Label {
        const lbl = try self.new_label();
        try self.edges.append(self.allocator, .{
            .entry = lbl,
            .target = epilogue,
            .start = 0,
            .len = 0,
            .depth = 0,
            .carry = 0xFF, // sentinel: emit movz w0, #0 ; b epilogue
        });
        return lbl;
    }

    fn dynamic_jump(self: *Codegen, dest: Limbs) Error!void {
        const e = &self.e;
        if (self.an.table_len == 0) return self.b(exit_invalid_jump);
        self.uses_jump_table = true;
        const high = try fast.or_limbs(self, &.{ dest[1], dest[2], dest[3] });
        if (high != zr) try self.cbnz(high, exit_invalid_jump);
        var index = dest[0];
        if (index == zr) {
            try e.movz(T.c, 0, 0);
            index = T.c;
        }
        try self.cmp_const(index, self.an.table_len);
        try self.bcond(.hs, exit_invalid_jump);
        try self.fixup(jump_table, .adr);
        try e.adr_placeholder(T.a);
        try e.ldrsw_indexed(T.b, T.a, index);
        try self.cbz(T.b, exit_invalid_jump);
        try e.add(T.a, T.a, T.b);
        try e.br(T.a);
    }

    fn carry_to(self: *const Codegen, index: usize) u8 {
        const carry = self.an.blocks.items[index].carry;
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
        if (block.carry == 0 or !block.falls_through or index + 1 >= blocks.len) return false;
        if (blocks[index + 1].is_dest or block.min_stack > block.carry) return false;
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
        self.checked_mem_bytes = 0;
        self.clear_known_mem();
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
        self.checked_mem_bytes = 0;
        self.clear_known_mem();
    }

    fn leave_to(self: *Codegen, index: usize, adjacent: bool) Error!void {
        const carry = self.carry_to(index);
        const sp_growth: i64 = @as(i64, @intCast(self.vs.len())) - @as(i64, self.vs.depth);
        const skip_ovf = carry > 0 and !adjacent and
            self.checked_growth - sp_growth >= @as(i64, self.an.blocks.items[index].max_growth);
        if (skip_ovf and carry == self.an.blocks.items[index].carry) {
            if (self.rotated_body(index)) |body| {
                return self.emit_rotated_backedge(index, carry, body);
            }
        }
        try self.vs.transfer(carry);
        self.checked_growth = 0;
        self.checked_mem_bytes = 0;
        self.clear_known_mem();
        if (carry > 0) {
            if (!adjacent) {
                const target = if (skip_ovf)
                    self.carry_checked_label(index)
                else
                    self.carry_label(index);
                try self.b(target);
            }
            return;
        }
        if (!adjacent or self.an.blocks.items[index].carry > 0) try self.b(block_label(index));
    }

    fn branch_carry_target(self: *const Codegen, index: usize, carry: u8) Label {
        if (carry == 0) return block_label(index);
        const sp_growth: i64 = @as(i64, @intCast(self.vs.len())) - @as(i64, self.vs.depth);
        const skip_ovf = self.checked_growth - sp_growth >=
            @as(i64, self.an.blocks.items[index].max_growth);
        return if (skip_ovf) self.carry_checked_label(index) else self.carry_label(index);
    }

    fn can_invert_backedge(self: *const Codegen, index: usize, is_tail: bool) bool {
        const blocks = self.an.blocks.items;
        return is_tail and index <= self.cur_block and
            blocks[self.cur_block].falls_through and self.cur_block + 1 < blocks.len;
    }

    fn append_edge_stub(self: *Codegen, target: Label, carry: u8) Error!Label {
        const vs = &self.vs;
        const entry = try self.new_label();
        try self.edges.append(self.allocator, .{
            .entry = entry,
            .target = target,
            .start = @intCast(self.saved.items.len),
            .len = @intCast(vs.len()),
            .depth = vs.depth,
            .carry = carry,
        });
        try self.saved.appendSlice(self.allocator, vs.items.items);
        return entry;
    }

    fn finish_inverted_backedge(self: *Codegen, carry: u8, target: Label) Error!void {
        try self.vs.transfer(carry);
        self.checked_growth = 0;
        self.checked_mem_bytes = 0;
        self.clear_known_mem();
        try self.b(target);
        self.inverted_this_block = true;
    }

    pub fn branch_zero(
        self: *Codegen,
        reg: Reg,
        zero: bool,
        target: u256,
        is_tail: bool,
    ) Error!void {
        const vs = &self.vs;
        const index = self.an.dest_block(target) orelse {
            if (reg == zr) {
                if (zero) try self.b(exit_invalid_jump);
                return;
            }
            return if (zero)
                self.cbz(reg, exit_invalid_jump)
            else
                self.cbnz(reg, exit_invalid_jump);
        };
        const carry = self.carry_to(index);
        const target_label = self.branch_carry_target(index, carry);
        const is_noop = (carry == 0 and vs.is_flushed()) or (carry > 0 and vs.edge_is_noop(carry));
        if (self.rotate_body_label) |body_lbl| {
            const dest: Label = if (is_noop)
                target_label
            else
                try self.append_edge_stub(target_label, carry);
            if (reg == zr) return self.b(if (zero) dest else body_lbl);
            if (zero) try self.cbnz(reg, body_lbl) else try self.cbz(reg, body_lbl);
            return self.b(dest);
        }
        if (reg != zr and !is_noop and self.can_invert_backedge(index, is_tail)) {
            const fall = try self.append_edge_stub(block_label(self.cur_block + 1), 0);
            if (zero) try self.cbnz(reg, fall) else try self.cbz(reg, fall);
            return self.finish_inverted_backedge(carry, target_label);
        }
        const dest: Label = if ((carry == 0 and vs.is_flushed()) or
            (carry > 0 and vs.edge_is_noop(carry)))
            target_label
        else
            try self.append_edge_stub(target_label, carry);
        if (reg == zr) {
            if (zero) try self.b(dest);
            return;
        }
        if (zero) try self.cbz(reg, dest) else try self.cbnz(reg, dest);
    }

    pub fn branch_to(self: *Codegen, cond: a64.Cond, target: u256, is_tail: bool) Error!void {
        const vs = &self.vs;
        const index = self.an.dest_block(target) orelse return self.bcond(cond, exit_invalid_jump);
        if (vs.len() > max_edge_window) {
            try vs.flush();
            self.checked_growth = 0;
            return self.bcond(cond, block_label(index));
        }
        const carry = self.carry_to(index);
        const target_label = self.branch_carry_target(index, carry);
        const is_noop = (carry == 0 and vs.is_flushed()) or (carry > 0 and vs.edge_is_noop(carry));
        if (self.rotate_body_label) |body_lbl| {
            const dest: Label = if (is_noop)
                target_label
            else
                try self.append_edge_stub(target_label, carry);
            try self.bcond(cond.invert(), body_lbl);
            return self.b(dest);
        }
        if (is_noop) {
            return self.bcond(cond, target_label);
        }
        if (self.can_invert_backedge(index, is_tail)) {
            const fall = try self.append_edge_stub(block_label(self.cur_block + 1), 0);
            try self.bcond(cond.invert(), fall);
            return self.finish_inverted_backedge(carry, target_label);
        }
        const entry = try self.append_edge_stub(target_label, carry);
        try self.bcond(cond, entry);
    }

    fn emit_edge_stub(self: *Codegen, edge: Edge) Error!void {
        self.bind(edge.entry);
        if (edge.carry == 0xFF) {
            try self.e.movz_w(0, 0);
            try self.b(epilogue);
            return;
        }
        try self.vs.emit_edge(self.saved.items[edge.start..][0..edge.len], edge.depth, edge.carry);
        try self.b(edge.target);
    }

    fn emit_header_entry(self: *Codegen, header: HeaderEntry) Error!void {
        const block = self.an.blocks.items[header.index];
        self.bind(block_label(header.index));
        try self.block_checks(block, block.min_stack, block.max_growth);
        for (0..block.carry) |pos| {
            try self.vs.load_into(vstack.carry_regs(pos), 32 * @as(i32, @intCast(pos)));
        }
        try self.b(header.body);
    }

    fn segment_gas(self: *const Codegen, start: u32, end_pc: u32) u64 {
        var total: u64 = 0;
        var pc = start;
        while (pc < end_pc) {
            const instr = Instr.decode(self.code, self.shapes, pc);
            total += instr.shape(self.shapes).gas;
            if (instr.kind.ends_segment()) break;
            pc = instr.next();
        }
        return total;
    }

    fn block_checks(self: *Codegen, block: analysis.Block, items: u64, growth: i64) Error!void {
        const e = &self.e;
        try self.charge_gas(self.segment_gas(block.start_pc, block.end_pc));
        if (items > 0) {
            try e.sub(T.a, R.base, R.sp);
            try self.cmp_const(T.a, items * 32);
            try self.bcond(.lo, exit_underflow);
        }
        if (growth > 0) {
            try e.sub(T.a, R.sp, R.limit);
            try self.cmp_const(T.a, @as(u64, @intCast(growth)) * 32);
            try self.bcond(.lo, exit_overflow);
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
        if (block.carry > 0) {
            self.bind(self.carry_label(index));
            if (block.max_growth > 0) {
                try self.e.sub(T.a, R.sp, R.limit);
                try self.cmp_const(T.a, @as(u64, block.max_growth) * 32);
                try self.bcond(.lo, exit_overflow);
            }
            self.bind(self.carry_checked_label(index));
            const need: u64 = if (block.min_stack > block.carry) block.min_stack else 0;
            try self.block_checks(block, need, 0);
            self.checked_growth = block.max_growth;
            self.checked_mem_bytes = 0;
            self.clear_known_mem();
            const body = try self.new_label();
            self.bind(body);
            try self.headers.append(self.allocator, .{ .index = @intCast(index), .body = body });
            return vs.begin_carried(block.min_stack, block.carry);
        }
        self.bind(block_label(index));
        const prev_suspended = index > 0 and blocks[index - 1].count > 0 and blk: {
            // A block resumed after CALL/CREATE enters from prologue with stack in memory.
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
            if (!continues) {
                self.checked_mem_bytes = 0;
                self.clear_known_mem();
            }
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
            while ((self.e.offset() & 15) != 0) try self.e.nop();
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
        if (blocks[index + 1].is_dest) {
            try self.leave_to(index + 1, true);
        } else if (self.is_rotatable_header(index) and
            self.vs.len() == block.carry and self.vs.edge_is_noop(block.carry))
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
                try self.e.mov(reg, R.gas);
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
            .invalid => try self.b(exit_invalid_opcode),
            .invalid_fe => try self.b(exit_invalid_fe),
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
            const combined = try fast.or_limbs(self, &flag);
            vs.release(flag);
            return self.branch_zero(combined, false, dest.const_u256, is_tail);
        }
        try lower.test_zero(vs, flag);
        vs.release(flag);
        const limbs = target orelse return self.branch_to(.ne, dest.const_u256, is_tail);
        try vs.flush();
        self.checked_growth = 0;
        const skip = try self.new_label();
        try self.bcond(.eq, skip);
        try self.dynamic_jump(limbs);
        self.bind(skip);
        vs.release(limbs);
    }

    fn emit_jump(self: *Codegen, dest: VVal) Error!void {
        const vs = &self.vs;
        if (dest == .const_u256) {
            const index = self.an.dest_block(dest.const_u256) orelse
                return self.b(exit_invalid_jump);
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
        try self.e.words.ensureTotalCapacity(self.allocator, self.code.len * 5 + 256);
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
            try self.e.patch(f.at, target, f.kind);
        }
        return native_len;
    }

    fn emit_jump_table(self: *Codegen) Error!void {
        self.bind(jump_table);
        const table_off: i64 = self.e.offset();
        const start = self.e.words.items.len;
        try self.e.words.ensureTotalCapacityPrecise(self.allocator, start + self.an.table_len);
        self.e.words.appendNTimesAssumeCapacity(0, self.an.table_len);
        for (self.an.blocks.items, 0..) |block, index| {
            if (!block.is_dest) continue;
            const target: i64 = self.labels.items[block_label(index)];
            const rel = std.math.cast(i32, target - table_off) orelse return error.BranchOutOfRange;
            self.e.words.items[start + block.start_pc] = @bitCast(rel);
        }
    }
};
