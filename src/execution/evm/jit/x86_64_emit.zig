//! x86-64 (System V AMD64) machine-code encoder for Tier 2 native EVM JIT.
//!
//! Covers baseline SSE2/SSE4.1/64-bit GP instructions plus runtime-gated BMI2 `mulx`.
//! Every function adheres to TigerStyle and emits position-independent code.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const mem_mod = @import("mem.zig");

pub const Reg = enum(u4) {
    rax = 0,
    rcx = 1,
    rdx = 2,
    rbx = 3,
    rsp = 4,
    rbp = 5,
    rsi = 6,
    rdi = 7,
    r8 = 8,
    r9 = 9,
    r10 = 10,
    r11 = 11,
    r12 = 12,
    r13 = 13,
    r14 = 14,
    r15 = 15,

    pub inline fn low(self: Reg) u8 {
        return @backingInt(self) & 7;
    }

    pub inline fn ext(self: Reg) u8 {
        return @backingInt(self) >> 3;
    }
};

pub const Xmm = u4;

pub const Cond = enum(u4) {
    o = 0,
    no = 1,
    b = 2,
    ae = 3,
    e = 4,
    ne = 5,
    be = 6,
    a = 7,
    s = 8,
    ns = 9,
    l = 12,
    ge = 13,
    le = 14,
    g = 15,

    pub fn invert(self: Cond) Cond {
        return @fromBackingInt(@backingInt(self) ^ 1);
    }
};

pub const Alu = enum(u8) {
    add = 0,
    @"or" = 1,
    adc = 2,
    sbb = 3,
    @"and" = 4,
    sub = 5,
    xor = 6,
    cmp = 7,

    inline fn rm_from_reg(self: Alu) u8 {
        return @backingInt(self) * 8 + 1;
    }
};

pub const Shift = enum(u3) {
    shl = 4,
    shr = 5,
    sar = 7,
};

pub const Error = error{ OutOfMemory, BranchOutOfRange };

pub const Emitter = struct {
    buf: std.ArrayList(u8) = .empty,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) Emitter {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Emitter) void {
        self.buf.deinit(self.allocator);
    }

    pub fn offset(self: *const Emitter) u32 {
        return @intCast(self.buf.items.len);
    }

    pub fn bytes(self: *const Emitter) []const u8 {
        return self.buf.items;
    }

    fn emit_byte(self: *Emitter, b: u8) Error!void {
        try self.buf.append(self.allocator, b);
    }

    fn emit_imm32(self: *Emitter, value: i32) Error!void {
        var raw: [4]u8 = undefined;
        std.mem.writeInt(i32, &raw, value, .little);
        try self.buf.appendSlice(self.allocator, &raw);
    }

    fn emit_imm64(self: *Emitter, value: u64) Error!void {
        var raw: [8]u8 = undefined;
        std.mem.writeInt(u64, &raw, value, .little);
        try self.buf.appendSlice(self.allocator, &raw);
    }

    fn rex(self: *Emitter, w: bool, r: u8, x: u8, b: u8) Error!void {
        const prefix: u8 = 0x40 | (@as(u8, @intFromBool(w)) << 3) |
            ((r & 1) << 2) | ((x & 1) << 1) | (b & 1);
        try self.emit_byte(prefix);
    }

    fn modrm_reg(self: *Emitter, reg: u8, rm: u8) Error!void {
        try self.emit_byte(0xC0 | ((reg & 7) << 3) | (rm & 7));
    }

    fn modrm_mem(self: *Emitter, reg: u8, base: Reg, disp: i32) Error!void {
        const r = (reg & 7) << 3;
        const needs_sib = base.low() == 4;
        const fits8 = disp >= -128 and disp <= 127;
        const mode: u8 = if (disp == 0 and base.low() != 5) 0x00 else if (fits8) 0x40 else 0x80;
        try self.emit_byte(mode | r | (if (needs_sib) @as(u8, 4) else base.low()));
        if (needs_sib) try self.emit_byte(0x24);
        switch (mode) {
            0x40 => try self.emit_byte(@bitCast(@as(i8, @intCast(disp)))),
            0x80 => try self.emit_imm32(disp),
            else => {},
        }
    }

    fn modrm_sib(
        self: *Emitter,
        reg: u8,
        base: Reg,
        index: Reg,
        scale: u8,
        disp: i32,
    ) Error!void {
        assert(index != .rsp);
        assert(scale == 1 or scale == 2 or scale == 4 or scale == 8);
        const ss: u8 = switch (scale) {
            1 => 0,
            2 => 1,
            4 => 2,
            else => 3,
        };
        const fits8 = disp >= -128 and disp <= 127;
        const mode: u8 = if (disp == 0 and base.low() != 5) 0x00 else if (fits8) 0x40 else 0x80;
        try self.emit_byte(mode | ((reg & 7) << 3) | 4);
        try self.emit_byte((ss << 6) | (index.low() << 3) | base.low());
        switch (mode) {
            0x40 => try self.emit_byte(@bitCast(@as(i8, @intCast(disp)))),
            0x80 => try self.emit_imm32(disp),
            else => {},
        }
    }

    pub fn mov_rr(self: *Emitter, dst: Reg, src: Reg) Error!void {
        if (dst == src) return;
        try self.rex(true, src.ext(), 0, dst.ext());
        try self.emit_byte(0x89);
        try self.modrm_reg(src.low(), dst.low());
    }

    /// Load 64-bit constant without modifying flags.
    pub fn mov_imm(self: *Emitter, dst: Reg, value: u64) Error!void {
        if (value <= std.math.maxInt(u32)) {
            if (dst.ext() != 0) try self.rex(false, 0, 0, 1);
            try self.emit_byte(0xB8 + dst.low());
            try self.emit_imm32(@bitCast(@as(u32, @intCast(value))));
            return;
        }
        const signed: i64 = @bitCast(value);
        if (signed >= std.math.minInt(i32) and signed <= std.math.maxInt(i32)) {
            try self.rex(true, 0, 0, dst.ext());
            try self.emit_byte(0xC7);
            try self.modrm_reg(0, dst.low());
            try self.emit_imm32(@intCast(signed));
            return;
        }
        try self.rex(true, 0, 0, dst.ext());
        try self.emit_byte(0xB8 + dst.low());
        try self.emit_imm64(value);
    }

    /// Zero a 64-bit register via `xor r32, r32` (clobbers flags).
    pub fn zero_reg(self: *Emitter, dst: Reg) Error!void {
        if (dst.ext() != 0) try self.rex(false, 1, 0, 1);
        try self.emit_byte(0x31);
        try self.modrm_reg(dst.low(), dst.low());
    }

    pub fn load(self: *Emitter, dst: Reg, base: Reg, disp: i32) Error!void {
        try self.rex(true, dst.ext(), 0, base.ext());
        try self.emit_byte(0x8B);
        try self.modrm_mem(dst.low(), base, disp);
    }

    pub fn load32(self: *Emitter, dst: Reg, base: Reg, disp: i32) Error!void {
        if (dst.ext() != 0 or base.ext() != 0) try self.rex(false, dst.ext(), 0, base.ext());
        try self.emit_byte(0x8B);
        try self.modrm_mem(dst.low(), base, disp);
    }

    pub fn load8(self: *Emitter, dst: Reg, base: Reg, disp: i32) Error!void {
        try self.rex(true, dst.ext(), 0, base.ext());
        try self.emit_byte(0x0F);
        try self.emit_byte(0xB6);
        try self.modrm_mem(dst.low(), base, disp);
    }

    pub fn load_s32_idx4(self: *Emitter, dst: Reg, base: Reg, index: Reg) Error!void {
        try self.rex(true, dst.ext(), index.ext(), base.ext());
        try self.emit_byte(0x63);
        try self.modrm_sib(dst.low(), base, index, 4, 0);
    }

    pub fn load_idx(
        self: *Emitter,
        dst: Reg,
        base: Reg,
        index: Reg,
        scale: u8,
        disp: i32,
    ) Error!void {
        try self.rex(true, dst.ext(), index.ext(), base.ext());
        try self.emit_byte(0x8B);
        try self.modrm_sib(dst.low(), base, index, scale, disp);
    }

    pub fn store(self: *Emitter, base: Reg, disp: i32, src: Reg) Error!void {
        try self.rex(true, src.ext(), 0, base.ext());
        try self.emit_byte(0x89);
        try self.modrm_mem(src.low(), base, disp);
    }

    pub fn store32(self: *Emitter, base: Reg, disp: i32, src: Reg) Error!void {
        if (src.ext() != 0 or base.ext() != 0) try self.rex(false, src.ext(), 0, base.ext());
        try self.emit_byte(0x89);
        try self.modrm_mem(src.low(), base, disp);
    }

    pub fn store8(self: *Emitter, base: Reg, disp: i32, src: Reg) Error!void {
        if (@backingInt(src) >= 4 or base.ext() != 0) {
            try self.rex(false, src.ext(), 0, base.ext());
        }
        try self.emit_byte(0x88);
        try self.modrm_mem(src.low(), base, disp);
    }

    pub fn store_imm32(self: *Emitter, base: Reg, disp: i32, value: i32) Error!void {
        try self.rex(true, 0, 0, base.ext());
        try self.emit_byte(0xC7);
        try self.modrm_mem(0, base, disp);
        try self.emit_imm32(value);
    }

    pub fn lea(self: *Emitter, dst: Reg, base: Reg, disp: i32) Error!void {
        try self.rex(true, dst.ext(), 0, base.ext());
        try self.emit_byte(0x8D);
        try self.modrm_mem(dst.low(), base, disp);
    }

    pub fn lea_sib(
        self: *Emitter,
        dst: Reg,
        base: Reg,
        index: Reg,
        scale: u8,
        disp: i32,
    ) Error!void {
        try self.rex(true, dst.ext(), index.ext(), base.ext());
        try self.emit_byte(0x8D);
        try self.modrm_sib(dst.low(), base, index, scale, disp);
    }

    pub fn lea_rip_placeholder(self: *Emitter, dst: Reg) Error!u32 {
        try self.rex(true, dst.ext(), 0, 0);
        try self.emit_byte(0x8D);
        try self.emit_byte((dst.low() << 3) | 5);
        const at = self.offset();
        try self.emit_imm32(0);
        return at;
    }

    pub fn alu_rr(self: *Emitter, op: Alu, dst: Reg, src: Reg) Error!void {
        try self.rex(true, src.ext(), 0, dst.ext());
        try self.emit_byte(op.rm_from_reg());
        try self.modrm_reg(src.low(), dst.low());
    }

    pub fn alu_rm(self: *Emitter, op: Alu, dst: Reg, base: Reg, disp: i32) Error!void {
        try self.rex(true, dst.ext(), 0, base.ext());
        try self.emit_byte(op.rm_from_reg() + 2);
        try self.modrm_mem(dst.low(), base, disp);
    }

    pub fn alu_mr(self: *Emitter, op: Alu, base: Reg, disp: i32, src: Reg) Error!void {
        try self.rex(true, src.ext(), 0, base.ext());
        try self.emit_byte(op.rm_from_reg());
        try self.modrm_mem(src.low(), base, disp);
    }

    pub fn alu_ri(self: *Emitter, op: Alu, dst: Reg, value: i32) Error!void {
        try self.rex(true, 0, 0, dst.ext());
        if (value >= -128 and value <= 127) {
            try self.emit_byte(0x83);
            try self.modrm_reg(@backingInt(op), dst.low());
            try self.emit_byte(@bitCast(@as(i8, @intCast(value))));
            return;
        }
        try self.emit_byte(0x81);
        try self.modrm_reg(@backingInt(op), dst.low());
        try self.emit_imm32(value);
    }

    pub fn test_rr(self: *Emitter, a: Reg, b: Reg) Error!void {
        try self.rex(true, b.ext(), 0, a.ext());
        try self.emit_byte(0x85);
        try self.modrm_reg(b.low(), a.low());
    }

    pub fn test_rr32(self: *Emitter, a: Reg, b: Reg) Error!void {
        if (a.ext() != 0 or b.ext() != 0) try self.rex(false, b.ext(), 0, a.ext());
        try self.emit_byte(0x85);
        try self.modrm_reg(b.low(), a.low());
    }

    pub fn neg(self: *Emitter, dst: Reg) Error!void {
        try self.rex(true, 0, 0, dst.ext());
        try self.emit_byte(0xF7);
        try self.modrm_reg(3, dst.low());
    }

    pub fn not_r(self: *Emitter, dst: Reg) Error!void {
        try self.rex(true, 0, 0, dst.ext());
        try self.emit_byte(0xF7);
        try self.modrm_reg(2, dst.low());
    }

    /// Unsigned `rdx:rax = rax * src`.
    pub fn mul_r(self: *Emitter, src: Reg) Error!void {
        try self.rex(true, 0, 0, src.ext());
        try self.emit_byte(0xF7);
        try self.modrm_reg(4, src.low());
    }

    /// Unsigned `rdx:rax = rax * [base + disp]`.
    pub fn mul_m(self: *Emitter, base: Reg, disp: i32) Error!void {
        try self.rex(true, 0, 0, base.ext());
        try self.emit_byte(0xF7);
        try self.modrm_mem(4, base, disp);
    }

    /// Signed `rdx:rax = rax * src`.
    pub fn imul_r(self: *Emitter, src: Reg) Error!void {
        try self.rex(true, 0, 0, src.ext());
        try self.emit_byte(0xF7);
        try self.modrm_reg(5, src.low());
    }

    /// Two-operand `dst = dst * src` (low 64 bits).
    pub fn imul_rr(self: *Emitter, dst: Reg, src: Reg) Error!void {
        try self.rex(true, dst.ext(), 0, src.ext());
        try self.emit_byte(0x0F);
        try self.emit_byte(0xAF);
        try self.modrm_reg(dst.low(), src.low());
    }

    /// Two-operand `dst = dst * [base + disp]` (low 64 bits).
    pub fn imul_rm(self: *Emitter, dst: Reg, base: Reg, disp: i32) Error!void {
        try self.rex(true, dst.ext(), 0, base.ext());
        try self.emit_byte(0x0F);
        try self.emit_byte(0xAF);
        try self.modrm_mem(dst.low(), base, disp);
    }

    /// BMI2 `hi:lo = rdx * src` without modifying flags.
    pub fn mulx_r(self: *Emitter, hi: Reg, lo: Reg, src: Reg) Error!void {
        try self.emit_byte(0xC4);
        const r_bit: u8 = (~hi.ext() & 1) << 7;
        const b_bit: u8 = (~src.ext() & 1) << 5;
        try self.emit_byte(r_bit | 0x40 | b_bit | 0x02);
        const vvvv: u8 = (~@as(u8, @backingInt(lo)) & 0x0F) << 3;
        try self.emit_byte(0x80 | vvvv | 0x03);
        try self.emit_byte(0xF6);
        try self.modrm_reg(hi.low(), src.low());
    }

    /// BMI2 `hi:lo = rdx * [base + disp]` without modifying flags.
    pub fn mulx_m(self: *Emitter, hi: Reg, lo: Reg, base: Reg, disp: i32) Error!void {
        try self.emit_byte(0xC4);
        const r_bit: u8 = (~hi.ext() & 1) << 7;
        const b_bit: u8 = (~base.ext() & 1) << 5;
        try self.emit_byte(r_bit | 0x40 | b_bit | 0x02);
        const vvvv: u8 = (~@as(u8, @backingInt(lo)) & 0x0F) << 3;
        try self.emit_byte(0x80 | vvvv | 0x03);
        try self.emit_byte(0xF6);
        try self.modrm_mem(hi.low(), base, disp);
    }

    pub fn div_r(self: *Emitter, src: Reg) Error!void {
        try self.rex(true, 0, 0, src.ext());
        try self.emit_byte(0xF7);
        try self.modrm_reg(6, src.low());
    }

    pub fn idiv_r(self: *Emitter, src: Reg) Error!void {
        try self.rex(true, 0, 0, src.ext());
        try self.emit_byte(0xF7);
        try self.modrm_reg(7, src.low());
    }

    pub fn cqo(self: *Emitter) Error!void {
        try self.emit_byte(0x48);
        try self.emit_byte(0x99);
    }

    pub fn bswap(self: *Emitter, dst: Reg) Error!void {
        try self.rex(true, 0, 0, dst.ext());
        try self.emit_byte(0x0F);
        try self.emit_byte(0xC8 + dst.low());
    }

    pub fn bsr(self: *Emitter, dst: Reg, src: Reg) Error!void {
        try self.rex(true, dst.ext(), 0, src.ext());
        try self.emit_byte(0x0F);
        try self.emit_byte(0xBD);
        try self.modrm_reg(dst.low(), src.low());
    }

    pub fn cmov(self: *Emitter, cond: Cond, dst: Reg, src: Reg) Error!void {
        try self.rex(true, dst.ext(), 0, src.ext());
        try self.emit_byte(0x0F);
        try self.emit_byte(0x40 + @as(u8, @backingInt(cond)));
        try self.modrm_reg(dst.low(), src.low());
    }

    pub fn setcc(self: *Emitter, cond: Cond, dst: Reg) Error!void {
        if (@backingInt(dst) >= 4) try self.rex(false, 0, 0, dst.ext());
        try self.emit_byte(0x0F);
        try self.emit_byte(0x90 + @as(u8, @backingInt(cond)));
        try self.modrm_reg(0, dst.low());
    }

    pub fn shift_imm(self: *Emitter, kind: Shift, dst: Reg, count: u6) Error!void {
        if (count == 0) return;
        try self.rex(true, 0, 0, dst.ext());
        if (count == 1) {
            try self.emit_byte(0xD1);
            try self.modrm_reg(@backingInt(kind), dst.low());
            return;
        }
        try self.emit_byte(0xC1);
        try self.modrm_reg(@backingInt(kind), dst.low());
        try self.emit_byte(count);
    }

    pub fn shift_cl(self: *Emitter, kind: Shift, dst: Reg) Error!void {
        try self.rex(true, 0, 0, dst.ext());
        try self.emit_byte(0xD3);
        try self.modrm_reg(@backingInt(kind), dst.low());
    }

    pub fn shld_imm(self: *Emitter, dst: Reg, src: Reg, count: u6) Error!void {
        try self.rex(true, src.ext(), 0, dst.ext());
        try self.emit_byte(0x0F);
        try self.emit_byte(0xA4);
        try self.modrm_reg(src.low(), dst.low());
        try self.emit_byte(count);
    }

    pub fn shrd_imm(self: *Emitter, dst: Reg, src: Reg, count: u6) Error!void {
        try self.rex(true, src.ext(), 0, dst.ext());
        try self.emit_byte(0x0F);
        try self.emit_byte(0xAC);
        try self.modrm_reg(src.low(), dst.low());
        try self.emit_byte(count);
    }

    pub fn shld_cl(self: *Emitter, dst: Reg, src: Reg) Error!void {
        try self.rex(true, src.ext(), 0, dst.ext());
        try self.emit_byte(0x0F);
        try self.emit_byte(0xA5);
        try self.modrm_reg(src.low(), dst.low());
    }

    pub fn shrd_cl(self: *Emitter, dst: Reg, src: Reg) Error!void {
        try self.rex(true, src.ext(), 0, dst.ext());
        try self.emit_byte(0x0F);
        try self.emit_byte(0xAD);
        try self.modrm_reg(src.low(), dst.low());
    }

    pub fn movdqu_load(self: *Emitter, dst: Xmm, base: Reg, disp: i32) Error!void {
        try self.emit_byte(0xF3);
        const r: u8 = dst >> 3;
        if (r != 0 or base.ext() != 0) try self.rex(false, r, 0, base.ext());
        try self.emit_byte(0x0F);
        try self.emit_byte(0x6F);
        try self.modrm_mem(dst & 7, base, disp);
    }

    pub fn movdqu_store(self: *Emitter, base: Reg, disp: i32, src: Xmm) Error!void {
        try self.emit_byte(0xF3);
        const r: u8 = src >> 3;
        if (r != 0 or base.ext() != 0) try self.rex(false, r, 0, base.ext());
        try self.emit_byte(0x0F);
        try self.emit_byte(0x7F);
        try self.modrm_mem(src & 7, base, disp);
    }

    pub fn pxor_xx(self: *Emitter, dst: Xmm, src: Xmm) Error!void {
        try self.emit_byte(0x66);
        const r: u8 = dst >> 3;
        const b: u8 = src >> 3;
        if (r != 0 or b != 0) try self.rex(false, r, 0, b);
        try self.emit_byte(0x0F);
        try self.emit_byte(0xEF);
        try self.modrm_reg(dst & 7, src & 7);
    }

    pub fn por_xx(self: *Emitter, dst: Xmm, src: Xmm) Error!void {
        try self.emit_byte(0x66);
        const r: u8 = dst >> 3;
        const b: u8 = src >> 3;
        if (r != 0 or b != 0) try self.rex(false, r, 0, b);
        try self.emit_byte(0x0F);
        try self.emit_byte(0xEB);
        try self.modrm_reg(dst & 7, src & 7);
    }

    pub fn ptest_xx(self: *Emitter, a: Xmm, b: Xmm) Error!void {
        try self.emit_byte(0x66);
        const r: u8 = a >> 3;
        const b_ext: u8 = b >> 3;
        if (r != 0 or b_ext != 0) try self.rex(false, r, 0, b_ext);
        try self.emit_byte(0x0F);
        try self.emit_byte(0x38);
        try self.emit_byte(0x17);
        try self.modrm_reg(a & 7, b & 7);
    }

    pub fn push(self: *Emitter, reg: Reg) Error!void {
        if (reg.ext() != 0) try self.rex(false, 0, 0, 1);
        try self.emit_byte(0x50 + reg.low());
    }

    pub fn pop(self: *Emitter, reg: Reg) Error!void {
        if (reg.ext() != 0) try self.rex(false, 0, 0, 1);
        try self.emit_byte(0x58 + reg.low());
    }

    pub fn jmp_placeholder(self: *Emitter) Error!u32 {
        try self.emit_byte(0xE9);
        const at = self.offset();
        try self.emit_imm32(0);
        return at;
    }

    pub fn jcc_placeholder(self: *Emitter, cond: Cond) Error!u32 {
        try self.emit_byte(0x0F);
        try self.emit_byte(0x80 + @as(u8, @backingInt(cond)));
        const at = self.offset();
        try self.emit_imm32(0);
        return at;
    }

    pub fn call_placeholder(self: *Emitter) Error!u32 {
        try self.emit_byte(0xE8);
        const at = self.offset();
        try self.emit_imm32(0);
        return at;
    }

    pub fn call_reg(self: *Emitter, reg: Reg) Error!void {
        if (reg.ext() != 0) try self.rex(false, 0, 0, 1);
        try self.emit_byte(0xFF);
        try self.modrm_reg(2, reg.low());
    }

    pub fn call_mem(self: *Emitter, base: Reg, disp: i32) Error!void {
        if (base.ext() != 0) try self.rex(false, 0, 0, 1);
        try self.emit_byte(0xFF);
        try self.modrm_mem(2, base, disp);
    }

    pub fn jmp_reg(self: *Emitter, reg: Reg) Error!void {
        if (reg.ext() != 0) try self.rex(false, 0, 0, 1);
        try self.emit_byte(0xFF);
        try self.modrm_reg(4, reg.low());
    }

    pub fn ret(self: *Emitter) Error!void {
        try self.emit_byte(0xC3);
    }

    pub fn align_to(self: *Emitter, alignment: u32) Error!void {
        assert(alignment > 0 and std.math.isPowerOfTwo(alignment));
        const rem = self.offset() & (alignment - 1);
        if (rem == 0) return;
        var need = alignment - rem;
        const nops = [_][]const u8{
            &.{0x90},
            &.{ 0x66, 0x90 },
            &.{ 0x0F, 0x1F, 0x00 },
            &.{ 0x0F, 0x1F, 0x40, 0x00 },
            &.{ 0x0F, 0x1F, 0x44, 0x00, 0x00 },
            &.{ 0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00 },
            &.{ 0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00 },
            &.{ 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00 },
            &.{ 0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00 },
        };
        while (need > 0) {
            const chunk = @min(need, @as(u32, nops.len));
            try self.buf.appendSlice(self.allocator, nops[chunk - 1]);
            need -= chunk;
        }
    }

    pub fn patch(self: *Emitter, at: u32, target: u32) Error!void {
        assert(at + 4 <= self.buf.items.len);
        const rel: i64 = @as(i64, target) - @as(i64, at + 4);
        const rel32 = std.math.cast(i32, rel) orelse return error.BranchOutOfRange;
        std.mem.writeInt(i32, self.buf.items[at..][0..4], rel32, .little);
    }
};

test "x86_64_emit: core instruction encodings" {
    var e = Emitter.init(std.testing.allocator);
    defer e.deinit();

    try e.mov_rr(.r12, .rdi);
    try std.testing.expectEqualSlices(u8, &.{ 0x49, 0x89, 0xFC }, e.bytes());
    e.buf.clearRetainingCapacity();

    try e.mulx_r(.r9, .r8, .r10);
    // VEX.LZ.F2.0F38.W1 F6 /r: r9(hi)->R=0, r10(rm)->B=0, r8(lo)->vvvv=~8=7, L=0 -> C4 42 BB F6 CA
    try std.testing.expectEqualSlices(u8, &.{ 0xC4, 0x42, 0xBB, 0xF6, 0xCA }, e.bytes());
    e.buf.clearRetainingCapacity();

    try e.shrd_imm(.rbx, .rbp, 17);
    try std.testing.expectEqualSlices(u8, &.{ 0x48, 0x0F, 0xAC, 0xEB, 17 }, e.bytes());
}

test "x86_64_emit: executes encoded function on x86_64 host" {
    if (comptime builtin.cpu.arch != .x86_64 or !mem_mod.supported) return;
    var e = Emitter.init(std.testing.allocator);
    defer e.deinit();

    // fn(rdi: u64, rsi: u64) -> (rdi + rsi) * 3 ^ bswap(rdi)
    try e.mov_rr(.rax, .rdi);
    try e.alu_rr(.add, .rax, .rsi);
    try e.lea_sib(.rax, .rax, .rax, 2, 0);
    try e.mov_rr(.rcx, .rdi);
    try e.bswap(.rcx);
    try e.alu_rr(.xor, .rax, .rcx);
    try e.ret();

    var exec = try mem_mod.ExecMemory.create(e.bytes());
    defer exec.deinit();
    const func: *const fn (u64, u64) callconv(.c) u64 = @ptrFromInt(@intFromPtr(exec.ptr()));
    const a: u64 = 0x0102_0304_0506_0708;
    const b: u64 = 0x1122_3344_5566_7788;
    const expected = ((a +% b) *% 3) ^ @byteSwap(a);
    try std.testing.expectEqual(expected, func(a, b));
}
