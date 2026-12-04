//! AArch64 (A64) instruction encoder for Tier 2 native JIT.
//!
//! Every emitter appends one 32-bit little-endian instruction word unless documented
//! otherwise. Register 31 denotes XZR in data-processing register forms and SP in
//! add/sub immediate and load/store base forms.

const std = @import("std");
const assert = std.debug.assert;

pub const Reg = u5;
pub const xzr: Reg = 31;
pub const sp: Reg = 31;
pub const ip0: Reg = 16;
pub const ip1: Reg = 17;
pub const fp: Reg = 29;
pub const lr: Reg = 30;

pub const Cond = enum(u4) {
    eq = 0,
    ne = 1,
    hs = 2,
    lo = 3,
    mi = 4,
    pl = 5,
    vs = 6,
    vc = 7,
    hi = 8,
    ls = 9,
    ge = 10,
    lt = 11,
    gt = 12,
    le = 13,
    al = 14,

    pub fn invert(self: Cond) Cond {
        return @fromBackingInt(@intCast(@backingInt(self) ^ 1));
    }
};

pub const Error = error{ OutOfMemory, ImmediateOutOfRange, BranchOutOfRange };
pub const FixupKind = enum { b26, imm19, adrp, adr };
pub const Index = enum { offset, pre, post };

pub const Emitter = struct {
    words: std.ArrayList(u32) = .empty,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) Emitter {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Emitter) void {
        self.words.deinit(self.allocator);
    }

    pub fn offset(self: *const Emitter) u32 {
        return @intCast(self.words.items.len * 4);
    }

    pub inline fn emit(self: *Emitter, word: u32) Error!void {
        if (self.words.items.len < self.words.capacity) {
            self.words.appendAssumeCapacity(word);
            return;
        }
        try self.grow(word);
    }

    pub fn nop(self: *Emitter) Error!void {
        return self.emit(0xD503_201F);
    }

    fn grow(self: *Emitter, word: u32) Error!void {
        @branchHint(.cold);
        try self.words.append(self.allocator, word);
    }

    pub fn bytes(self: *const Emitter) []const u8 {
        return std.mem.sliceAsBytes(self.words.items);
    }

    // ---------------------------------------------------------------- moves

    pub fn movz(self: *Emitter, rd: Reg, imm: u16, hw: u2) Error!void {
        try self.emit(0xD2800000 | @as(u32, hw) << 21 | @as(u32, imm) << 5 | rd);
    }

    pub fn movk(self: *Emitter, rd: Reg, imm: u16, hw: u2) Error!void {
        try self.emit(0xF2800000 | @as(u32, hw) << 21 | @as(u32, imm) << 5 | rd);
    }

    pub fn movn(self: *Emitter, rd: Reg, imm: u16, hw: u2) Error!void {
        try self.emit(0x92800000 | @as(u32, hw) << 21 | @as(u32, imm) << 5 | rd);
    }

    pub fn movz_w(self: *Emitter, rd: Reg, imm: u16) Error!void {
        try self.emit(0x52800000 | @as(u32, imm) << 5 | rd);
    }

    pub fn mov_imm64(self: *Emitter, rd: Reg, value: u64) Error!void {
        var zeros: u32 = 0;
        var ones: u32 = 0;
        for (0..4) |i| {
            const half: u16 = @truncate(value >> @intCast(i * 16));
            if (half == 0) zeros += 1;
            if (half == 0xFFFF) ones += 1;
        }
        if (ones > zeros) {
            var first = true;
            for (0..4) |i| {
                const half: u16 = @truncate(value >> @intCast(i * 16));
                if (half == 0xFFFF) continue;
                if (first) {
                    try self.movn(rd, ~half, @intCast(i));
                    first = false;
                } else {
                    try self.movk(rd, half, @intCast(i));
                }
            }
            if (first) try self.movn(rd, 0, 0);
            return;
        }
        var first = true;
        for (0..4) |i| {
            const half: u16 = @truncate(value >> @intCast(i * 16));
            if (half == 0) continue;
            if (first) {
                try self.movz(rd, half, @intCast(i));
                first = false;
            } else {
                try self.movk(rd, half, @intCast(i));
            }
        }
        if (first) try self.movz(rd, 0, 0);
    }

    pub fn mov(self: *Emitter, rd: Reg, rm: Reg) Error!void {
        try self.orr(rd, xzr, rm);
    }

    pub fn mov_sp(self: *Emitter, rd: Reg, rn: Reg) Error!void {
        try self.add_imm(rd, rn, 0);
    }

    // ------------------------------------------------------------ arithmetic

    fn add_sub_imm(self: *Emitter, base: u32, rd: Reg, rn: Reg, imm: u32) Error!void {
        if (imm < 4096) {
            try self.emit(base | imm << 10 | @as(u32, rn) << 5 | rd);
            return;
        }
        if (imm & 0xFFF == 0 and imm >> 12 < 4096) {
            try self.emit(base | 1 << 22 | (imm >> 12) << 10 | @as(u32, rn) << 5 | rd);
            return;
        }
        return error.ImmediateOutOfRange;
    }

    pub fn add_imm(self: *Emitter, rd: Reg, rn: Reg, imm: u32) Error!void {
        try self.add_sub_imm(0x91000000, rd, rn, imm);
    }
    pub fn sub_imm(self: *Emitter, rd: Reg, rn: Reg, imm: u32) Error!void {
        try self.add_sub_imm(0xD1000000, rd, rn, imm);
    }
    pub fn adds_imm(self: *Emitter, rd: Reg, rn: Reg, imm: u32) Error!void {
        try self.add_sub_imm(0xB1000000, rd, rn, imm);
    }
    pub fn subs_imm(self: *Emitter, rd: Reg, rn: Reg, imm: u32) Error!void {
        try self.add_sub_imm(0xF1000000, rd, rn, imm);
    }
    pub fn cmp_imm(self: *Emitter, rn: Reg, imm: u32) Error!void {
        try self.subs_imm(xzr, rn, imm);
    }

    fn rrr(self: *Emitter, base: u32, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.emit(base | @as(u32, rm) << 16 | @as(u32, rn) << 5 | rd);
    }

    pub fn add(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0x8B000000, rd, rn, rm);
    }
    pub fn add_lsl(self: *Emitter, rd: Reg, rn: Reg, rm: Reg, shift: u6) Error!void {
        const w = 0x8B000000 | @as(u32, rm) << 16 | @as(u32, shift) << 10 | @as(u32, rn) << 5 | rd;
        try self.emit(w);
    }
    pub fn add_lsr(self: *Emitter, rd: Reg, rn: Reg, rm: Reg, shift: u6) Error!void {
        const w = 0x8B400000 | @as(u32, rm) << 16 | @as(u32, shift) << 10 | @as(u32, rn) << 5 | rd;
        try self.emit(w);
    }
    pub fn sub(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0xCB000000, rd, rn, rm);
    }
    pub fn adds(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0xAB000000, rd, rn, rm);
    }
    pub fn subs(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0xEB000000, rd, rn, rm);
    }
    pub fn cmp(self: *Emitter, rn: Reg, rm: Reg) Error!void {
        try self.subs(xzr, rn, rm);
    }
    pub fn adc(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0x9A000000, rd, rn, rm);
    }
    pub fn adcs(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0xBA000000, rd, rn, rm);
    }
    pub fn sbc(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0xDA000000, rd, rn, rm);
    }
    pub fn sbcs(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0xFA000000, rd, rn, rm);
    }
    pub fn madd(self: *Emitter, rd: Reg, rn: Reg, rm: Reg, ra: Reg) Error!void {
        const w = 0x9B000000 | @as(u32, rm) << 16 | @as(u32, ra) << 10 | @as(u32, rn) << 5 | rd;
        try self.emit(w);
    }
    pub fn mul(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.madd(rd, rn, rm, xzr);
    }
    pub fn umulh(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0x9BC07C00, rd, rn, rm);
    }
    pub fn smulh(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0x9B407C00, rd, rn, rm);
    }
    pub fn udiv(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0x9AC00800, rd, rn, rm);
    }
    pub fn sdiv(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0x9AC00C00, rd, rn, rm);
    }
    pub fn msub(self: *Emitter, rd: Reg, rn: Reg, rm: Reg, ra: Reg) Error!void {
        const w = 0x9B008000 | @as(u32, rm) << 16 | @as(u32, ra) << 10 | @as(u32, rn) << 5 | rd;
        try self.emit(w);
    }
    pub fn rev(self: *Emitter, rd: Reg, rn: Reg) Error!void {
        try self.emit(0xDAC00C00 | @as(u32, rn) << 5 | rd);
    }
    pub fn clz(self: *Emitter, rd: Reg, rn: Reg) Error!void {
        try self.emit(0xDAC01000 | @as(u32, rn) << 5 | rd);
    }
    pub fn ccmp(self: *Emitter, rn: Reg, rm: Reg, nzcv: u4, cond: Cond) Error!void {
        const base = 0xFA400000 | @as(u32, rm) << 16 | @as(u32, @backingInt(cond)) << 12;
        try self.emit(base | @as(u32, rn) << 5 | nzcv);
    }

    // --------------------------------------------------------------- logical

    pub fn and_reg(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0x8A000000, rd, rn, rm);
    }
    pub fn orr(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0xAA000000, rd, rn, rm);
    }
    pub fn eor(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0xCA000000, rd, rn, rm);
    }
    pub fn eor_lsr(self: *Emitter, rd: Reg, rn: Reg, rm: Reg, shift: u6) Error!void {
        const w = 0xCA400000 | @as(u32, rm) << 16 | @as(u32, shift) << 10 | @as(u32, rn) << 5 | rd;
        try self.emit(w);
    }
    pub fn orn(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0xAA200000, rd, rn, rm);
    }
    pub fn tst(self: *Emitter, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0xEA000000, xzr, rn, rm);
    }
    pub fn lslv(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0x9AC02000, rd, rn, rm);
    }
    pub fn lsrv(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0x9AC02400, rd, rn, rm);
    }
    pub fn asrv(self: *Emitter, rd: Reg, rn: Reg, rm: Reg) Error!void {
        try self.rrr(0x9AC02800, rd, rn, rm);
    }
    pub fn lsl_imm(self: *Emitter, rd: Reg, rn: Reg, shift: u6) Error!void {
        const immr: u32 = (64 - @as(u32, shift)) & 63;
        const imms: u32 = 63 - @as(u32, shift);
        try self.emit(0xD3400000 | immr << 16 | imms << 10 | @as(u32, rn) << 5 | rd);
    }
    pub fn lsr_imm(self: *Emitter, rd: Reg, rn: Reg, shift: u6) Error!void {
        try self.emit(0xD3400000 | @as(u32, shift) << 16 | 63 << 10 | @as(u32, rn) << 5 | rd);
    }
    pub fn ubfx(self: *Emitter, rd: Reg, rn: Reg, lsb: u6, width: u6) Error!void {
        assert(@as(u32, lsb) + width <= 64 and width >= 1);
        const imms: u32 = @as(u32, lsb) + @as(u32, width) - 1;
        try self.emit(0xD3400000 | @as(u32, lsb) << 16 | imms << 10 | @as(u32, rn) << 5 | rd);
    }
    pub fn asr_imm(self: *Emitter, rd: Reg, rn: Reg, shift: u6) Error!void {
        try self.emit(0x93400000 | @as(u32, shift) << 16 | 63 << 10 | @as(u32, rn) << 5 | rd);
    }
    pub fn extr(self: *Emitter, rd: Reg, rn: Reg, rm: Reg, lsb: u6) Error!void {
        const w = 0x93C00000 | @as(u32, rm) << 16 | @as(u32, lsb) << 10 | @as(u32, rn) << 5 | rd;
        try self.emit(w);
    }
    pub fn csel(self: *Emitter, rd: Reg, rn: Reg, rm: Reg, cond: Cond) Error!void {
        const base = 0x9A800000 | @as(u32, rm) << 16 | @as(u32, @backingInt(cond)) << 12;
        try self.emit(base | @as(u32, rn) << 5 | rd);
    }
    pub fn cset(self: *Emitter, rd: Reg, cond: Cond) Error!void {
        const enc: u32 = 0x9A800400 |
            (@as(u32, xzr) << 16) |
            (@as(u32, @backingInt(cond.invert())) << 12) |
            (@as(u32, xzr) << 5) | rd;
        try self.emit(enc);
    }

    // ---------------------------------------------------------- load / store

    fn ldst64(self: *Emitter, base: u32, rt: Reg, rn: Reg, off: u32) Error!void {
        if (off % 8 != 0 or off / 8 >= 4096) return error.ImmediateOutOfRange;
        try self.emit(base | (off / 8) << 10 | @as(u32, rn) << 5 | rt);
    }
    pub fn ldr(self: *Emitter, rt: Reg, rn: Reg, off: u32) Error!void {
        try self.ldst64(0xF9400000, rt, rn, off);
    }
    pub fn str(self: *Emitter, rt: Reg, rn: Reg, off: u32) Error!void {
        try self.ldst64(0xF9000000, rt, rn, off);
    }
    pub fn str_w(self: *Emitter, rt: Reg, rn: Reg, off: u32) Error!void {
        if (off % 4 != 0 or off / 4 >= 4096) return error.ImmediateOutOfRange;
        try self.emit(0xB9000000 | (off / 4) << 10 | @as(u32, rn) << 5 | rt);
    }
    pub fn ldr_w(self: *Emitter, rt: Reg, rn: Reg, off: u32) Error!void {
        if (off % 4 != 0 or off / 4 >= 4096) return error.ImmediateOutOfRange;
        try self.emit(0xB9400000 | (off / 4) << 10 | @as(u32, rn) << 5 | rt);
    }
    pub fn strb_indexed(self: *Emitter, rt: Reg, rn: Reg, rm: Reg) Error!void {
        try self.emit(0x38206800 | @as(u32, rm) << 16 | @as(u32, rn) << 5 | rt);
    }
    pub fn ldrsw_indexed(self: *Emitter, rt: Reg, rn: Reg, rm: Reg) Error!void {
        try self.emit(0xB8A07800 | @as(u32, rm) << 16 | @as(u32, rn) << 5 | rt);
    }

    fn pair(
        self: *Emitter,
        opc: u32,
        rt: Reg,
        rt2: Reg,
        rn: Reg,
        off: i32,
        scale: i32,
        index: Index,
    ) Error!void {
        if (@rem(off, scale) != 0) return error.ImmediateOutOfRange;
        const scaled = @divExact(off, scale);
        if (scaled < -64 or scaled > 63) return error.ImmediateOutOfRange;
        const mode: u32 = switch (index) {
            .post => 0x00800000,
            .offset => 0x01000000,
            .pre => 0x01800000,
        };
        const imm7: u32 = @as(u32, @bitCast(scaled)) & 0x7F;
        try self.emit(opc | mode | imm7 << 15 | @as(u32, rt2) << 10 | @as(u32, rn) << 5 | rt);
    }
    pub fn stp(self: *Emitter, rt: Reg, rt2: Reg, rn: Reg, off: i32, index: Index) Error!void {
        try self.pair(0xA8000000, rt, rt2, rn, off, 8, index);
    }
    pub fn ldp(self: *Emitter, rt: Reg, rt2: Reg, rn: Reg, off: i32, index: Index) Error!void {
        try self.pair(0xA8400000, rt, rt2, rn, off, 8, index);
    }
    pub fn stp_q(self: *Emitter, qt: Reg, qt2: Reg, rn: Reg, off: i32, index: Index) Error!void {
        try self.pair(0xAC000000, qt, qt2, rn, off, 16, index);
    }
    pub fn ldp_q(self: *Emitter, qt: Reg, qt2: Reg, rn: Reg, off: i32, index: Index) Error!void {
        try self.pair(0xAC400000, qt, qt2, rn, off, 16, index);
    }

    // -------------------------------------------------------------- branches

    pub fn br(self: *Emitter, rn: Reg) Error!void {
        try self.emit(0xD61F0000 | @as(u32, rn) << 5);
    }
    pub fn blr(self: *Emitter, rn: Reg) Error!void {
        try self.emit(0xD63F0000 | @as(u32, rn) << 5);
    }
    pub fn ret(self: *Emitter) Error!void {
        try self.emit(0xD65F03C0);
    }
    pub fn b_placeholder(self: *Emitter) Error!void {
        try self.emit(0x14000000);
    }
    pub fn bl_placeholder(self: *Emitter) Error!void {
        try self.emit(0x94000000);
    }
    pub fn bcond_placeholder(self: *Emitter, cond: Cond) Error!void {
        try self.emit(0x54000000 | @as(u32, @backingInt(cond)));
    }
    pub fn cbz_placeholder(self: *Emitter, rt: Reg) Error!void {
        try self.emit(0xB4000000 | @as(u32, rt));
    }
    pub fn cbnz_placeholder(self: *Emitter, rt: Reg) Error!void {
        try self.emit(0xB5000000 | @as(u32, rt));
    }
    pub fn cbnz_w_placeholder(self: *Emitter, rt: Reg) Error!void {
        try self.emit(0x35000000 | @as(u32, rt));
    }
    pub fn adrp_placeholder(self: *Emitter, rd: Reg) Error!void {
        try self.emit(0x90000000 | @as(u32, rd));
    }
    pub fn adr_placeholder(self: *Emitter, rd: Reg) Error!void {
        try self.emit(0x10000000 | @as(u32, rd));
    }

    pub fn patch(self: *Emitter, at: u32, target: u32, kind: FixupKind) Error!void {
        assert(at % 4 == 0 and target % 4 == 0);
        const index = at / 4;
        const delta: i64 = @as(i64, target) - @as(i64, at);
        switch (kind) {
            .b26 => {
                const disp = @divExact(delta, 4);
                if (disp < -(1 << 25) or disp >= (1 << 25)) return error.BranchOutOfRange;
                const field: u32 = @as(u32, @truncate(@as(u64, @bitCast(disp)))) & 0x03FFFFFF;
                self.words.items[index] |= field;
            },
            .imm19 => {
                const disp = @divExact(delta, 4);
                if (disp < -(1 << 18) or disp >= (1 << 18)) return error.BranchOutOfRange;
                const field: u32 = @as(u32, @truncate(@as(u64, @bitCast(disp)))) & 0x7FFFF;
                self.words.items[index] |= field << 5;
            },
            .adrp => {
                const pages: i64 = @as(i64, target >> 12) - @as(i64, at >> 12);
                if (pages < -(1 << 20) or pages >= (1 << 20)) return error.BranchOutOfRange;
                const p: u32 = @as(u32, @truncate(@as(u64, @bitCast(pages)))) & 0x1FFFFF;
                self.words.items[index] |= (p & 3) << 29 | (p >> 2) << 5;
                self.words.items[index + 1] |= (target & 0xFFF) << 10;
            },
            .adr => {
                if (delta < -(1 << 20) or delta >= (1 << 20)) return error.BranchOutOfRange;
                const imm: u32 = @as(u32, @truncate(@as(u64, @bitCast(delta)))) & 0x1FFFFF;
                self.words.items[index] |= (imm & 3) << 29 | (imm >> 2) << 5;
            },
        }
    }
};

test "jit arm64_emit: branch patching and key encodings" {
    var e = Emitter.init(std.testing.allocator);
    defer e.deinit();
    try e.b_placeholder();
    try e.bcond_placeholder(.lt);
    try e.cbnz_placeholder(1);
    try e.adrp_placeholder(9);
    try e.add_imm(9, 9, 0);
    try e.patch(0, 12, .b26);
    try e.patch(4, 0, .imm19);
    try e.patch(8, 20, .imm19);
    try e.patch(12, 0x1234 + 0x3000, .adrp);
    try std.testing.expectEqual(@as(u32, 0x14000003), e.words.items[0]);
    try std.testing.expectEqual(@as(u32, 0x54FFFFEB), e.words.items[1]);
    try std.testing.expectEqual(@as(u32, 0xB5000061), e.words.items[2]);
    try std.testing.expectEqual(@as(u32, 0x90000029), e.words.items[3]);
    try std.testing.expectEqual(@as(u32, 0x9108D129), e.words.items[4]);
    try e.add_lsr(1, 2, 3, 1);
    try e.smulh(4, 5, 6);
    try std.testing.expectEqual(@as(u32, 0x8B430441), e.words.items[5]);
    try std.testing.expectEqual(@as(u32, 0x9B467CA4), e.words.items[6]);
}
