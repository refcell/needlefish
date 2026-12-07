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
pub const LastMul = struct {
    prod_id: u32 = 0,
    lhs_id: u32 = 0,
    rhs_id: u32 = 0,
    lhs_const: ?u256 = null,
    rhs_const: ?u256 = null,
};
pub const MemConst = struct { valid: bool = false, offset: u64 = 0, value: u256 = 0 };
pub const MemCopy = struct { valid: bool = false, src: u32 = 0, dest: u32 = 0, bytes: u32 = 0 };
const RotatedUnrollInfo = struct {
    header_idx: usize,
    exit_idx: usize,
    counter_pos: u8,
    sub_start_pc: u32,
    sub_end_pc: u32,
    jump_start_pc: u32,
    iter_gas: u64,
};
const SelfLoopInfo = struct { tail_pc: u32, max_mem_bytes: u64, total_gas: u64 };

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
    mem_copy: MemCopy = .{},
    pinned_mem_ptr: ?Reg = null,
    folded_mcopy_gas: bool = false,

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
        self.mem_copy = .{};
    }

    pub fn invalidate_mem_range(self: *Codegen, offset: u64, width: u64) void {
        const end = offset +| width;
        for (&self.known_mem) |*slot| {
            if (!slot.valid) continue;
            if (slot.offset < end and offset < slot.offset +| 32) slot.valid = false;
        }
        if (self.mem_copy.valid) {
            const s: u64 = self.mem_copy.src;
            const d: u64 = self.mem_copy.dest;
            const len: u64 = self.mem_copy.bytes;
            if ((s < end and offset < s +| len) or (d < end and offset < d +| len)) {
                self.mem_copy.valid = false;
            }
        }
    }

    pub fn note_mem_copy(self: *Codegen, src: u32, dest: u32, bytes: u32) void {
        assert(bytes > 0);
        assert(@as(u64, src) + bytes <= dest or @as(u64, dest) + bytes <= src);
        self.mem_copy = .{ .valid = true, .src = src, .dest = dest, .bytes = bytes };
    }

    pub fn lookup_mem_copy(self: *const Codegen, offset: u64, width: u32) ?u32 {
        if (!self.mem_copy.valid) return null;
        const d: u64 = self.mem_copy.dest;
        const len: u64 = self.mem_copy.bytes;
        if (offset >= d and offset +| width <= d + len) {
            return @intCast(@as(u64, self.mem_copy.src) + (offset - d));
        }
        return null;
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

    fn arm64_ends_segment(kind: Kind) bool {
        return switch (kind) {
            .mload, .mstore, .mstore8, .mcopy => false,
            else => kind.ends_segment(),
        };
    }

    fn segment_gas(self: *const Codegen, start: u32, end_pc: u32) u64 {
        var total: u64 = 0;
        var pc = start;
        while (pc < end_pc) {
            const instr = Instr.decode(self.code, self.shapes, pc);
            total += instr.shape(self.shapes).gas;
            if (arm64_ends_segment(instr.kind)) break;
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
            self.last_mul = .{};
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
                self.last_mul = .{};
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

    fn match_rotated_header(self: *const Codegen, header_idx: usize) ?struct {
        exit_idx: usize,
        counter_pos: u8,
    } {
        const header = self.an.blocks.items[header_idx];
        if (header.carry == 0 or header.min_stack != header.carry) return null;
        var pc: u32 = header.start_pc;
        var ins = Instr.decode(self.code, self.shapes, pc);
        if (ins.kind == .jumpdest) {
            pc = ins.next();
            if (pc >= header.end_pc) return null;
            ins = Instr.decode(self.code, self.shapes, pc);
        }
        if (ins.kind != .dup) return null;
        const dup_n = ins.op_byte - 0x7F;
        if (dup_n < 1 or dup_n > header.carry or ins.next() >= header.end_pc) return null;
        const i_iszero = Instr.decode(self.code, self.shapes, ins.next());
        if (i_iszero.kind != .iszero or i_iszero.next() >= header.end_pc) return null;
        const i_push = Instr.decode(self.code, self.shapes, i_iszero.next());
        if (i_push.kind != .push or i_push.next() >= header.end_pc) return null;
        const i_jumpi = Instr.decode(self.code, self.shapes, i_push.next());
        if (i_jumpi.kind != .jumpi or i_jumpi.next() != header.end_pc) return null;
        const exit_idx = self.an.dest_block(i_push.immediate(self.code)) orelse return null;
        if (exit_idx == header_idx or exit_idx == header_idx + 1) return null;
        return .{ .exit_idx = exit_idx, .counter_pos = @intCast(dup_n - 1) };
    }

    const RotTok = enum { other, counter, counter_dec };

    fn scan_rotated_body_stack(
        self: *const Codegen,
        start_pc: u32,
        jump_pc: u32,
        carry: u8,
        counter_pos: u8,
    ) ?struct { sub_start: u32, sub_end: u32 } {
        var stk: [32]RotTok = @splat(.other);
        var depth: usize = carry;
        stk[carry - 1 - counter_pos] = .counter;
        var sub_start: ?u32 = null;
        var sub_end: u32 = 0;
        var pc = start_pc;
        while (pc < jump_pc) {
            const ins = Instr.decode(self.code, self.shapes, pc);
            if (ins.kind == .push and ins.immediate(self.code) == 1 and depth >= 1 and
                stk[depth - 1] == .counter and ins.next() < jump_pc)
            {
                const s1 = Instr.decode(self.code, self.shapes, ins.next());
                if (s1.op_byte == 0x90 and s1.next() < jump_pc) {
                    const s2 = Instr.decode(self.code, self.shapes, s1.next());
                    if (s2.kind == .sub and s2.next() <= jump_pc) {
                        if (sub_start != null) return null;
                        sub_start = pc;
                        sub_end = s2.next();
                        stk[depth - 1] = .counter_dec;
                        pc = sub_end;
                        continue;
                    }
                }
            }
            switch (ins.kind) {
                .push => {
                    if (depth >= 32) return null;
                    stk[depth] = .other;
                    depth += 1;
                },
                .pop => {
                    if (depth == 0 or stk[depth - 1] != .other) return null;
                    depth -= 1;
                },
                .dup => {
                    const n = ins.op_byte - 0x7F;
                    if (n == 0 or n > depth or depth >= 32 or stk[depth - n] != .other) return null;
                    stk[depth] = .other;
                    depth += 1;
                },
                .swap => {
                    const n = ins.op_byte - 0x8F;
                    if (n == 0 or n >= depth) return null;
                    std.mem.swap(RotTok, &stk[depth - 1], &stk[depth - 1 - n]);
                },
                .add, .sub, .mul, .and_, .or_, .xor => {
                    if (depth < 2 or stk[depth - 1] != .other or stk[depth - 2] != .other) {
                        return null;
                    }
                    depth -= 1;
                    stk[depth - 1] = .other;
                },
                .not => if (depth == 0 or stk[depth - 1] != .other) return null,
                else => return null,
            }
            pc = ins.next();
        }
        if (sub_start == null or depth != carry) return null;
        if (stk[carry - 1 - counter_pos] != .counter_dec) return null;
        return .{ .sub_start = sub_start.?, .sub_end = sub_end };
    }

    fn match_countdown_rotated_loop(
        self: *const Codegen,
        header_idx: usize,
        body_idx: usize,
    ) ?RotatedUnrollInfo {
        const blocks = self.an.blocks.items;
        if (header_idx + 1 != body_idx or body_idx >= blocks.len) return null;
        const header = blocks[header_idx];
        const body = blocks[body_idx];
        if (body.is_dest or body.falls_through or body.count < 5 or body.count > 32) return null;
        if (body.min_stack > header.carry or self.rotated_body(header_idx) == null) return null;
        const h_info = self.match_rotated_header(header_idx) orelse return null;
        var prev_pc: u32 = body.start_pc;
        var last_pc: u32 = body.start_pc;
        var pc: u32 = body.start_pc;
        while (pc < body.end_pc) {
            prev_pc = last_pc;
            last_pc = pc;
            pc = Instr.decode(self.code, self.shapes, pc).next();
        }
        const i_push = Instr.decode(self.code, self.shapes, prev_pc);
        const i_jump = Instr.decode(self.code, self.shapes, last_pc);
        if (i_push.kind != .push or i_jump.kind != .jump) return null;
        if (self.an.dest_block(i_push.immediate(self.code)) != @as(u32, @intCast(header_idx))) {
            return null;
        }
        const sub = self.scan_rotated_body_stack(
            body.start_pc,
            prev_pc,
            header.carry,
            h_info.counter_pos,
        ) orelse return null;
        const iter_gas = self.segment_gas(header.start_pc, header.end_pc) +
            self.segment_gas(body.start_pc, body.end_pc);
        if (2 * iter_gas >= 4096) return null;
        return .{
            .header_idx = header_idx,
            .exit_idx = h_info.exit_idx,
            .counter_pos = h_info.counter_pos,
            .sub_start_pc = sub.sub_start,
            .sub_end_pc = sub.sub_end,
            .jump_start_pc = prev_pc,
            .iter_gas = iter_gas,
        };
    }

    fn emit_unroll_body_pass(
        self: *Codegen,
        body_idx: usize,
        start_pc: u32,
        info: RotatedUnrollInfo,
    ) Error!void {
        var pc = start_pc;
        while (pc < info.jump_start_pc) {
            if (pc == info.sub_start_pc) {
                pc = info.sub_end_pc;
                continue;
            }
            const slice_end = if (pc < info.sub_start_pc) info.sub_start_pc else info.jump_start_pc;
            const ins = Instr.decode(self.code, self.shapes, pc);
            pc = try self.emit_instr(ins, slice_end, body_idx);
        }
    }

    fn emit_unrolled_rotated_body(
        self: *Codegen,
        body_idx: usize,
        info: RotatedUnrollInfo,
    ) Error!void {
        const wide_body = self.pending_align_label orelse return error.UnboundLabel;
        self.pending_align_label = null;
        const header = self.an.blocks.items[info.header_idx];
        const body = self.an.blocks.items[body_idx];
        assert(self.vs.len() == header.carry and self.vs.edge_is_noop(header.carry));
        self.bind(block_label(body_idx));
        self.prev_inverted = false;
        self.cur_block = body_idx;
        self.inverted_this_block = false;
        const need_growth: i64 = @max(@as(i64, body.max_growth), @as(i64, header.max_growth));
        if (need_growth > self.checked_growth) {
            try self.e.sub(T.a, R.sp, R.limit);
            try self.cmp_const(T.a, @as(u64, @intCast(need_growth)) * 32);
            try self.bcond(.lo, exit_overflow);
            self.checked_growth = need_growth;
        }
        const exit_carry = self.carry_to(info.exit_idx);
        const exit_target = self.branch_carry_target(info.exit_idx, exit_carry);
        const fast_exit = try self.append_edge_stub(exit_target, exit_carry);
        const c_regs = vstack.carry_regs(info.counter_pos);
        const fast_2x = try self.new_label();
        const slow_1x_gas = try self.new_label();
        const restore_1x = try self.new_label();
        try self.e.orr(T.a, c_regs[1], c_regs[2]);
        try self.e.orr(T.a, T.a, c_regs[3]);
        try self.cbnz(T.a, wide_body);
        try self.e.subs_imm(c_regs[0], c_regs[0], 2);
        try self.bcond(.lo, restore_1x);
        while ((self.e.offset() & 15) != 0) try self.e.nop();
        self.bind(fast_2x);
        const pair_gas: u32 = @intCast(2 * info.iter_gas);
        try self.e.subs_imm(R.gas, R.gas, pair_gas);
        try self.bcond(.lo, slow_1x_gas);
        for (0..2) |_| try self.emit_unroll_body_pass(body_idx, body.start_pc, info);
        if (!self.vs.edge_is_noop(header.carry)) try self.vs.transfer(header.carry);
        try self.e.subs_imm(c_regs[0], c_regs[0], 2);
        try self.bcond(.hs, fast_2x);
        try self.e.add_imm(c_regs[0], c_regs[0], 2);
        try self.cbz(c_regs[0], fast_exit);
        try self.b(wide_body);
        self.bind(slow_1x_gas);
        try self.e.add_imm(R.gas, R.gas, pair_gas);
        self.bind(restore_1x);
        try self.e.add_imm(c_regs[0], c_regs[0], 2);
        while ((self.e.offset() & 15) != 0) try self.e.nop();
        self.bind(wide_body);
        try self.vs.begin_carried(header.min_stack, header.carry);
        self.checked_growth = need_growth;
        self.checked_mem_bytes = 0;
        self.clear_known_mem();
        try self.charge_gas(self.segment_gas(body.start_pc, body.end_pc));
        var pc: u32 = body.start_pc;
        while (pc < body.end_pc) {
            const ins = Instr.decode(self.code, self.shapes, pc);
            pc = try self.emit_instr(ins, body.end_pc, body_idx);
        }
        self.prev_inverted = self.inverted_this_block;
    }

    fn match_self_loop_tail(self: *const Codegen, index: usize) ?u32 {
        const block = self.an.blocks.items[index];
        if (block.count < 6 or block.count > 64) return null;
        var ring: [6]u32 = @splat(block.start_pc);
        var n: usize = 0;
        var pc: u32 = block.start_pc;
        while (pc < block.end_pc) {
            ring[n % 6] = pc;
            n += 1;
            pc = Instr.decode(self.code, self.shapes, pc).next();
        }
        if (n < 6) return null;
        const tail_pc = ring[n % 6];
        const n0 = Instr.decode(self.code, self.shapes, tail_pc);
        if (n0.kind != .push or n0.immediate(self.code) != 1) return null;
        const n1 = Instr.decode(self.code, self.shapes, n0.next());
        if (n1.op_byte != 0x90) return null;
        const n2 = Instr.decode(self.code, self.shapes, n1.next());
        if (n2.kind != .sub) return null;
        const n3 = Instr.decode(self.code, self.shapes, n2.next());
        if (n3.op_byte != 0x80) return null;
        const n4 = Instr.decode(self.code, self.shapes, n3.next());
        if (n4.kind != .push) return null;
        if (self.an.dest_block(n4.immediate(self.code)) != @as(u32, @intCast(index))) return null;
        const n5 = Instr.decode(self.code, self.shapes, n4.next());
        if (n5.kind != .jumpi or n5.next() != block.end_pc) return null;
        return tail_pc;
    }

    const SelfSlot = union(enum) { counter, constant: u256, other };

    fn step_self_loop_mem(
        kind: Kind,
        stk: *[32]SelfSlot,
        depth: *usize,
        max_mem: *u64,
        total_gas: *u64,
    ) bool {
        const d = depth.*;
        switch (kind) {
            .mload => {
                if (d < 2 or stk[d - 1] != .constant) return false;
                const off = stk[d - 1].constant;
                if (off > std.math.maxInt(u32)) return false;
                max_mem.* = @max(max_mem.*, @as(u64, @intCast(off)) + 32);
                stk[d - 1] = .other;
                return true;
            },
            .mstore, .mstore8 => {
                if (d < 3 or stk[d - 1] != .constant) return false;
                const off = stk[d - 1].constant;
                if (off > std.math.maxInt(u32)) return false;
                const w: u64 = if (kind == .mstore) 32 else 1;
                max_mem.* = @max(max_mem.*, @as(u64, @intCast(off)) + w);
                depth.* = d - 2;
                return true;
            },
            .mcopy => {
                if (d < 4 or stk[d - 1] != .constant or stk[d - 2] != .constant or
                    stk[d - 3] != .constant) return false;
                const dst = stk[d - 1].constant;
                const src = stk[d - 2].constant;
                const sz = stk[d - 3].constant;
                if (dst > std.math.maxInt(u32) or src > std.math.maxInt(u32)) return false;
                if (sz == 0 or sz > 128 or sz % 32 != 0) return false;
                const hi: u64 = @max(@as(u64, @intCast(dst)), @as(u64, @intCast(src)));
                const bytes: u64 = @intCast(sz);
                max_mem.* = @max(max_mem.*, hi + bytes);
                total_gas.* += 3 * (bytes / 32);
                depth.* = d - 3;
                return true;
            },
            else => return false,
        }
    }

    fn match_countdown_self_loop(self: *const Codegen, index: usize) ?SelfLoopInfo {
        const blocks = self.an.blocks.items;
        const block = blocks[index];
        if (block.carry != 1 or block.min_stack != 1 or !block.falls_through) return null;
        if (index + 1 >= blocks.len) return null;
        const tail_pc = self.match_self_loop_tail(index) orelse return null;
        var stk: [32]SelfSlot = undefined;
        stk[0] = .counter;
        var depth: usize = 1;
        var max_mem: u64 = 0;
        var total_gas: u64 = 0;
        var pc: u32 = block.start_pc;
        while (pc < tail_pc) {
            const ins = Instr.decode(self.code, self.shapes, pc);
            total_gas += ins.shape(self.shapes).gas;
            switch (ins.kind) {
                .jumpdest => {},
                .push, .pc => {
                    if (depth >= 32) return null;
                    const val: u256 = if (ins.kind == .push) ins.immediate(self.code) else ins.pc;
                    stk[depth] = .{ .constant = val };
                    depth += 1;
                },
                .pop => {
                    if (depth < 2) return null;
                    depth -= 1;
                },
                .dup => {
                    const n = ins.op_byte - 0x7F;
                    if (n == 0 or n > depth or depth >= 32) return null;
                    stk[depth] = stk[depth - n];
                    depth += 1;
                },
                .swap => {
                    const n = ins.op_byte - 0x8F;
                    if (n == 0 or n >= depth - 1) return null;
                    std.mem.swap(SelfSlot, &stk[depth - 1], &stk[depth - 1 - n]);
                },
                .add, .sub, .mul, .and_, .or_, .xor => {
                    if (depth < 3) return null;
                    depth -= 1;
                    stk[depth - 1] = .other;
                },
                .not => {
                    if (depth < 2) return null;
                    stk[depth - 1] = .other;
                },
                .mload, .mstore, .mstore8, .mcopy => {
                    if (!step_self_loop_mem(ins.kind, &stk, &depth, &max_mem, &total_gas)) {
                        return null;
                    }
                },
                else => return null,
            }
            var live_non_const: usize = 0;
            for (stk[1..depth]) |slot| {
                if (slot != .constant) live_non_const += 1;
            }
            if (live_non_const > 3) return null;
            pc = ins.next();
        }
        if (depth != 1 or stk[0] != .counter) return null;
        while (pc < block.end_pc) {
            const ins = Instr.decode(self.code, self.shapes, pc);
            total_gas += ins.shape(self.shapes).gas;
            pc = ins.next();
        }
        if (total_gas >= 4096) return null;
        return .{ .tail_pc = tail_pc, .max_mem_bytes = max_mem, .total_gas = total_gas };
    }

    fn emit_self_loop_wide(self: *Codegen, index: usize, wide_entry: Label) Error!void {
        const block = self.an.blocks.items[index];
        self.bind(wide_entry);
        try self.block_checks(block, 0, 0);
        const wide_body = try self.new_label();
        self.bind(wide_body);
        try self.headers.append(self.allocator, .{ .index = @intCast(index), .body = wide_body });
        try self.vs.begin_carried(block.min_stack, block.carry);
        self.checked_growth = block.max_growth;
        self.checked_mem_bytes = 0;
        self.clear_known_mem();
        var pc: u32 = block.start_pc;
        var seg_ended = false;
        while (pc < block.end_pc) {
            if (seg_ended) try self.charge_gas(self.segment_gas(pc, block.end_pc));
            const ins = Instr.decode(self.code, self.shapes, pc);
            seg_ended = arm64_ends_segment(ins.kind);
            pc = try self.emit_instr(ins, block.end_pc, index);
        }
        if (!self.inverted_this_block) try self.vs.flush();
        self.prev_inverted = true;
    }

    fn emit_countdown_self_loop(self: *Codegen, index: usize, info: SelfLoopInfo) Error!void {
        const block = self.an.blocks.items[index];
        const c_regs = vstack.carry_regs(0);
        const pin_reg: ?Reg = if (info.max_mem_bytes > 0) 28 else null;
        const narrow_loop = try self.new_label();
        const wide_entry = try self.new_label();
        self.prev_inverted = false;
        self.cur_block = index;
        self.inverted_this_block = false;
        self.bind(self.carry_label(index));
        if (block.max_growth > 0) {
            try self.e.sub(T.a, R.sp, R.limit);
            try self.cmp_const(T.a, @as(u64, block.max_growth) * 32);
            try self.bcond(.lo, exit_overflow);
        }
        self.bind(self.carry_checked_label(index));
        try self.cbz(c_regs[0], wide_entry);
        try self.e.orr(T.a, c_regs[1], c_regs[2]);
        try self.e.orr(T.a, T.a, c_regs[3]);
        try self.cbnz(T.a, wide_entry);
        if (info.max_mem_bytes > 0) {
            try self.e.ldr(T.a, R.ctx, ctx_offset("memory_len"));
            try self.cmp_const(T.a, info.max_mem_bytes);
            try self.bcond(.lo, wide_entry);
            try self.e.ldr(pin_reg.?, R.ctx, ctx_offset("memory_ptr"));
        }
        while ((self.e.offset() & 15) != 0) try self.e.nop();
        self.bind(narrow_loop);
        try self.charge_gas(info.total_gas);
        try self.vs.begin_carried_narrow64(1, pin_reg);
        self.checked_growth = block.max_growth;
        self.checked_mem_bytes = info.max_mem_bytes;
        self.pinned_mem_ptr = pin_reg;
        self.folded_mcopy_gas = true;
        self.clear_known_mem();
        defer {
            self.pinned_mem_ptr = null;
            self.folded_mcopy_gas = false;
        }
        var pc: u32 = block.start_pc;
        while (pc < info.tail_pc) {
            const ins = Instr.decode(self.code, self.shapes, pc);
            pc = try self.emit_instr(ins, info.tail_pc, index);
        }
        assert(self.vs.len() == 1 and self.vs.items.items[0].val == .reg64);
        assert(self.vs.items.items[0].val.reg64 == c_regs[0]);
        try self.e.subs_imm(c_regs[0], c_regs[0], 1);
        try self.bcond(.ne, narrow_loop);
        if (pin_reg) |r| self.vs.release_reg(r);
        self.pinned_mem_ptr = null;
        self.folded_mcopy_gas = false;
        try self.leave_to(index + 1, false);
        try self.emit_self_loop_wide(index, wide_entry);
    }

    fn emit_block(self: *Codegen, index: usize) Error!void {
        const blocks = self.an.blocks.items;
        const block = blocks[index];
        if (self.pending_align_label != null and index > 0) {
            if (self.match_countdown_rotated_loop(index - 1, index)) |info| {
                return self.emit_unrolled_rotated_body(index, info);
            }
        }
        if (self.pending_align_label == null) {
            if (self.match_countdown_self_loop(index)) |info| {
                return self.emit_countdown_self_loop(index, info);
            }
        }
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
            segment_ended = arm64_ends_segment(instr.kind);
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
            .dup => {
                if (instr.op_byte == 0x81) {
                    if (try ops.try_dup2_inplace(self, instr, end_pc)) |next_pc| return next_pc;
                }
                if (!try vs.dup(instr.op_byte - 0x7F)) return error.UnsupportedOpcode;
            },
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

fn expect_jit_eq_interp_gas(code: []const u8, calldata: []const u8, gas: u64) !void {
    const evm_test = @import("../evm_test.zig");
    const primitives = @import("../primitives.zig");
    const target = primitives.address_from_int(0xc0de_2c01);
    var h_ref: evm_test.Harness = undefined;
    try h_ref.init(std.testing.allocator);
    defer h_ref.deinit(std.testing.allocator);
    h_ref.evm.config.tier_mode = .interpreter;
    try h_ref.database.put_account(target, 0, 0, code);
    const ref_out = try h_ref.call(.cancun, target, calldata, gas);
    var h_jit: evm_test.Harness = undefined;
    try h_jit.init(std.testing.allocator);
    defer h_jit.deinit(std.testing.allocator);
    h_jit.evm.config.tier_mode = .jit_eager;
    try h_jit.database.put_account(target, 0, 0, code);
    const jit_out = try h_jit.call(.cancun, target, calldata, gas);
    try std.testing.expectEqual(ref_out.status, jit_out.status);
    try std.testing.expectEqual(ref_out.gas_remaining, jit_out.gas_remaining);
    try std.testing.expectEqualSlices(u8, ref_out.output, jit_out.output);
}

test "jit arm64_codegen: rotated 2x unroll matches interpreter on odd/even/wide/OOG" {
    const op = @import("../opcode.zig");
    const dup2 = op.DUP1 + 1;
    const dup3 = op.DUP1 + 2;
    const swap2 = op.SWAP1 + 1;
    // Fibonacci rotated loop reading N from calldata[0..32]:
    // 0: PUSH0 CALLDATALOAD PUSH0 PUSH1 1 | 6: JUMPDEST DUP3 ISZERO PUSH1 0x1b JUMPI
    // 13: DUP2 DUP2 ADD SWAP2 POP SWAP1 SWAP2 PUSH1 1 SWAP1 SUB SWAP2 PUSH1 0x06 JUMP
    // 27(0x1b): JUMPDEST POP PUSH0 MSTORE PUSH1 0x20 PUSH0 RETURN
    const code = [_]u8{
        op.PUSH0,    op.CALLDATALOAD, op.PUSH0,  op.PUSH1,  0x01,
        op.JUMPDEST, dup3,            op.ISZERO, op.PUSH1,  0x1a,
        op.JUMPI,    dup2,            dup2,      op.ADD,    swap2,
        op.POP,      op.SWAP1,        swap2,     op.PUSH1,  0x01,
        op.SWAP1,    op.SUB,          swap2,     op.PUSH1,  0x05,
        op.JUMP,     op.JUMPDEST,     op.POP,    op.PUSH0,  op.MSTORE,
        op.PUSH1,    0x20,            op.PUSH0,  op.RETURN,
    };
    const counts = [_]u256{ 0, 1, 2, 3, 4, 5, 10, 11, (@as(u256, 1) << 64) + 2 };
    for (counts) |n| {
        var cd: [32]u8 = undefined;
        std.mem.writeInt(u256, &cd, n, .big);
        const gas: u64 = if (n > 100) 4000 else 500_000;
        try expect_jit_eq_interp_gas(&code, &cd, gas);
    }
    var cd5: [32]u8 = undefined;
    std.mem.writeInt(u256, &cd5, 5, .big);
    var gas: u64 = 0;
    while (gas <= 400) : (gas += 1) {
        try expect_jit_eq_interp_gas(&code, &cd5, gas);
    }
}

test "jit arm64_codegen: self-loop narrow64, mem_copy, overlap, and OOG match interpreter" {
    const op = @import("../opcode.zig");
    // Loop: MCOPY(0x40,0,0x40); MLOAD(0x40); PUSH1 7; XOR; MSTORE(0); SUB 1; DUP1; JUMPI 0x06.
    // Cold memory on iter 1 expands in wide_body, then promotes to narrow_loop on iter 2..N.
    const code = [_]u8{
        op.PUSH0,    op.CALLDATALOAD, op.PUSH1,  0x42,     op.PUSH0, op.MSTORE,
        op.JUMPDEST, op.PUSH1,        0x40,      op.PUSH0, op.PUSH1, 0x40,
        op.MCOPY,    op.PUSH1,        0x40,      op.MLOAD, op.PUSH1, 0x07,
        op.XOR,      op.PUSH0,        op.MSTORE, op.PUSH1, 0x01,     op.SWAP1,
        op.SUB,      op.DUP1,         op.PUSH1,  0x06,     op.JUMPI, op.PUSH1,
        0x40,        op.PUSH0,        op.RETURN,
    };
    const counts = [_]u256{ 0, 1, 2, 4, 9, (@as(u256, 1) << 64) + 1 };
    for (counts) |n| {
        var cd: [32]u8 = undefined;
        std.mem.writeInt(u256, &cd, n, .big);
        const gas: u64 = if (n == 0 or n > 100) 3000 else 500_000;
        try expect_jit_eq_interp_gas(&code, &cd, gas);
    }
    var cd4: [32]u8 = undefined;
    std.mem.writeInt(u256, &cd4, 4, .big);
    var gas: u64 = 0;
    while (gas <= 300) : (gas += 1) {
        try expect_jit_eq_interp_gas(&code, &cd4, gas);
    }
    // Overlapping MCOPY + MSTORE invalidating mem_copy source before MLOAD(dest).
    const ov_code = [_]u8{
        op.PUSH0, op.CALLDATALOAD, op.PUSH0,        op.MSTORE,
        op.PUSH1, 0x20,            op.CALLDATALOAD, op.PUSH1,
        0x20,     op.MSTORE,       op.PUSH1,        0x40,
        op.PUSH0, op.PUSH1,        0x10,            op.MCOPY,
        op.PUSH1, 0x10,            op.MLOAD,        op.PUSH1,
        0x60,     op.MSTORE,       op.PUSH1,        0x40,
        op.PUSH0, op.PUSH1,        0x80,            op.MCOPY,
        op.PUSH1, 0x99,            op.PUSH0,        op.MSTORE,
        op.PUSH1, 0x80,            op.MLOAD,        op.PUSH1,
        0x40,     op.MSTORE,       op.PUSH1,        0xc0,
        op.PUSH0, op.RETURN,
    };
    var ov_cd: [64]u8 = undefined;
    std.mem.writeInt(u256, ov_cd[0..32], 0xdeadbeef_cafebabe, .big);
    std.mem.writeInt(u256, ov_cd[32..64], 0x11223344_55667788, .big);
    try expect_jit_eq_interp_gas(&ov_code, &ov_cd, 500_000);
}

test "jit arm64_codegen: dup2 inplace fusion matches interpreter" {
    const op = @import("../opcode.zig");
    const dup2 = op.DUP1 + 1;
    const swap2 = op.SWAP1 + 1;
    const code = [_]u8{
        op.PUSH0,  op.CALLDATALOAD, op.PUSH1, 0x20,     op.CALLDATALOAD,
        dup2,      dup2,            op.ADD,   swap2,    op.POP,
        dup2,      dup2,            op.XOR,   swap2,    op.POP,
        op.PUSH1,  0x3f,            dup2,     dup2,     op.AND,
        swap2,     op.POP,          op.POP,   op.PUSH1, 0x05,
        op.PUSH1,  0x0a,            dup2,     dup2,     op.OR,
        swap2,     op.POP,          op.XOR,   op.XOR,   op.PUSH0,
        op.MSTORE, op.PUSH1,        0x20,     op.PUSH0, op.RETURN,
    };
    var cd: [64]u8 = undefined;
    std.mem.writeInt(u256, cd[0..32], 0x0123456789abcdef_fedcba9876543210, .big);
    std.mem.writeInt(u256, cd[32..64], 0x8000000000000001_00000000ffffffff, .big);
    try expect_jit_eq_interp_gas(&code, &cd, 500_000);
}

test "jit arm64_codegen: checked-mul const/SHL1, inline u128/u64 DIV, and SLOAD victim cache" {
    const op = @import("../opcode.zig");
    const push3 = op.PUSH1 + 2;
    const dup2 = op.DUP1 + 1;
    const swap2 = op.SWAP1 + 1;
    // Program 1: const-factor MUL + SDIV(p, const), MUL + SDIV(p, x), SHL 1 + SDIV(p, 2), and DIV.
    const cmul_code = [_]u8{
        op.PUSH0, op.CALLDATALOAD, op.DUP1,  push3,     0x0e,     0xa6,     0x00,      op.MUL,
        push3,    0x0e,            0xa6,     0x00,      op.SWAP1, op.SDIV,  op.PUSH0,  op.MSTORE,
        op.DUP1,  push3,           0x07,     0xd5,      0xdc,     op.MUL,   dup2,      op.SWAP1,
        op.SDIV,  op.PUSH1,        0x20,     op.MSTORE, op.DUP1,  op.PUSH1, 0x01,      op.SHL,
        op.PUSH1, 0x02,            op.SWAP1, op.SDIV,   op.PUSH1, 0x40,     op.MSTORE, op.DUP1,
        push3,    0x0e,            0xa6,     0x00,      op.MUL,   push3,    0x0e,      0xa6,
        0x00,     op.SWAP1,        op.DIV,   op.POP,    op.PUSH1, 0x60,     op.PUSH0,  op.RETURN,
    };
    const neg_one = std.math.maxInt(u256);
    const i128_min: u256 = @bitCast(@as(i256, std.math.minInt(i128)));
    const i128_max: u256 = @bitCast(@as(i256, std.math.maxInt(i128)));
    const inputs = [_]u256{ 0, 1, 42, neg_one, i128_min, i128_max, (@as(u256, 1) << 250) + 7 };
    for (inputs) |x| {
        var cd: [32]u8 = undefined;
        std.mem.writeInt(u256, &cd, x, .big);
        try expect_jit_eq_interp_gas(&cmul_code, &cd, 500_000);
    }
    // Program 2: inline u128/u64 DIV across a_hi < d, a_hi >= d, a_hi % d == 0, d = 0, and wide.
    const div_code = [_]u8{
        op.PUSH1, 0x20,      op.CALLDATALOAD, op.PUSH0, op.CALLDATALOAD, op.DIV,
        op.PUSH0, op.MSTORE, op.PUSH1,        0x20,     op.PUSH0,        op.RETURN,
    };
    const max64 = std.math.maxInt(u64);
    const div_cases = [_][2]u256{
        .{ (@as(u256, 5) << 64) | 9, 0 },
        .{ (@as(u256, 5) << 64) | 9, 1 },
        .{ (@as(u256, 7) << 64) | max64, 10 },
        .{ (@as(u256, 100) << 64) | 12345, 10 },
        .{ (@as(u256, max64) << 64) | max64, (@as(u256, 1) << 63) + 1 },
        .{ (@as(u256, max64 - 1) << 64) | max64, max64 },
        .{ (@as(u256, 1) << 150) | 99, (@as(u256, 1) << 63) },
    };
    for (div_cases) |pair| {
        var cd: [64]u8 = undefined;
        std.mem.writeInt(u256, cd[0..32], pair[0], .big);
        std.mem.writeInt(u256, cd[32..64], pair[1], .big);
        try expect_jit_eq_interp_gas(&div_code, &cd, 500_000);
    }
    // Program 3: colliding SLOAD slots (mod 512) + SSTORE update + warm reload.
    const sload_code = [_]u8{
        op.PUSH1,  0x11,     op.PUSH1, 0x05,      op.SSTORE, op.PUSH1,
        0x22,      op.PUSH2, 0x02,     0x05,      op.SSTORE, op.PUSH1,
        0x05,      op.SLOAD, op.PUSH2, 0x02,      0x05,      op.SLOAD,
        op.PUSH1,  0x05,     op.SLOAD, op.ADD,    op.ADD,    op.PUSH1,
        0x33,      op.PUSH1, 0x05,     op.SSTORE, op.PUSH1,  0x05,
        op.SLOAD,  dup2,     swap2,    op.ADD,    op.POP,    op.PUSH0,
        op.MSTORE, op.PUSH1, 0x20,     op.PUSH0,  op.RETURN,
    };
    try expect_jit_eq_interp_gas(&sload_code, &.{}, 500_000);
}
