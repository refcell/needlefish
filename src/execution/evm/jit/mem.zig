//! W^X executable memory for Tier 2 native JIT machine code.
//!
//! macOS aarch64: `MAP_JIT` with per-thread `pthread_jit_write_protect_np` toggling and
//! `sys_icache_invalidate` (libSystem is always linked on macOS).
//! Linux (aarch64, x86_64) and macOS x86_64: `mmap` RW, copy, `mprotect` RX, and inline
//! aarch64 cache maintenance (`dc cvau` / `ic ivau`) with zero libc dependency.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;

const is_macos = builtin.os.tag == .macos;
const is_linux = builtin.os.tag == .linux;
const is_aarch64 = builtin.cpu.arch == .aarch64;

pub const supported = (is_macos or is_linux) and (is_aarch64 or builtin.cpu.arch == .x86_64);
const use_map_jit = is_macos and is_aarch64;

const macos_jit = struct {
    extern "c" fn pthread_jit_write_protect_np(enabled: c_int) void;
    extern "c" fn sys_icache_invalidate(start: *anyopaque, len: usize) void;
};

pub const ProtectError = error{ AccessDenied, OutOfMemory } || std.posix.UnexpectedError;
pub const Error = error{ UnsupportedPlatform, EmptyCode } || std.posix.MMapError || ProtectError;

fn protect(bytes: []align(std.heap.page_size_min) u8, prot: std.posix.PROT) ProtectError!void {
    const rc = std.posix.system.mprotect(@ptrCast(@alignCast(bytes.ptr)), bytes.len, prot);
    switch (std.posix.errno(rc)) {
        .SUCCESS => return,
        .ACCES => return error.AccessDenied,
        .NOMEM => return error.OutOfMemory,
        else => |err| return std.posix.unexpectedErrno(err),
    }
}

fn mapped_len(code_len: usize, page: usize) error{OutOfMemory}!usize {
    assert(page > 0 and std.math.isPowerOfTwo(page));
    const padded = std.math.add(usize, code_len, page - 1) catch return error.OutOfMemory;
    return padded - (padded & (page - 1));
}

pub const default_slab_bytes: usize = 2 << 20;

pub const CodeSlab = struct {
    bytes: []align(std.heap.page_size_min) u8 = &.{},
    used: usize = 0,

    pub fn ensure(self: *CodeSlab) Error!void {
        if (comptime !use_map_jit) return;
        if (self.bytes.len != 0) return;
        const page = std.heap.pageSize();
        const len = try mapped_len(default_slab_bytes, page);
        self.bytes = try std.posix.mmap(
            null,
            len,
            .{ .READ = true, .WRITE = true, .EXEC = true },
            .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .JIT = true },
            -1,
            0,
        );
        self.used = 0;
    }

    pub fn deinit(self: *CodeSlab) void {
        if (comptime !use_map_jit) return;
        if (self.bytes.len == 0) return;
        std.posix.munmap(self.bytes);
        self.bytes = &.{};
        self.used = 0;
    }

    pub fn reset(self: *CodeSlab) void {
        self.used = 0;
    }

    pub fn alloc(self: *CodeSlab, code: []const u8) Error!?ExecMemory {
        if (comptime !use_map_jit) return null;
        if (code.len == 0) return error.EmptyCode;
        try self.ensure();
        const aligned = (self.used + 15) & ~@as(usize, 15);
        if (aligned > self.bytes.len or code.len > self.bytes.len - aligned) return null;
        const dst = self.bytes[aligned..][0..code.len];
        macos_jit.pthread_jit_write_protect_np(0);
        @memcpy(dst, code);
        macos_jit.pthread_jit_write_protect_np(1);
        macos_jit.sys_icache_invalidate(dst.ptr, code.len);
        self.used = aligned + code.len;
        return .{ .ptr_base = dst.ptr, .code_len = code.len, .mapped_len = 0 };
    }
};

pub const ExecMemory = struct {
    ptr_base: [*]u8,
    code_len: usize,
    mapped_len: usize,

    pub fn create(code: []const u8) Error!ExecMemory {
        if (comptime !supported) return error.UnsupportedPlatform;
        if (code.len == 0) return error.EmptyCode;
        const page = std.heap.pageSize();
        const len = try mapped_len(code.len, page);
        if (comptime use_map_jit) {
            const bytes = try std.posix.mmap(
                null,
                len,
                .{ .READ = true, .WRITE = true, .EXEC = true },
                .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .JIT = true },
                -1,
                0,
            );
            macos_jit.pthread_jit_write_protect_np(0);
            @memcpy(bytes[0..code.len], code);
            macos_jit.pthread_jit_write_protect_np(1);
            macos_jit.sys_icache_invalidate(bytes.ptr, code.len);
            return .{ .ptr_base = bytes.ptr, .code_len = code.len, .mapped_len = bytes.len };
        }
        const bytes = try std.posix.mmap(
            null,
            len,
            .{ .READ = true, .WRITE = true },
            .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
            -1,
            0,
        );
        errdefer std.posix.munmap(bytes);
        @memcpy(bytes[0..code.len], code);
        try protect(bytes, .{ .READ = true, .EXEC = true });
        if (comptime is_aarch64) {
            clear_icache(@intFromPtr(bytes.ptr), @intFromPtr(bytes.ptr) + code.len);
        }
        return .{ .ptr_base = bytes.ptr, .code_len = code.len, .mapped_len = bytes.len };
    }

    pub fn deinit(self: *ExecMemory) void {
        if (comptime !supported) return;
        if (self.mapped_len > 0) {
            const slice: []align(std.heap.page_size_min) u8 =
                @alignCast(self.ptr_base[0..self.mapped_len]);
            std.posix.munmap(slice);
        }
        self.mapped_len = 0;
        self.code_len = 0;
    }

    pub fn ptr(self: *const ExecMemory) [*]const u8 {
        return self.ptr_base;
    }
};

fn clear_icache(start: usize, end: usize) void {
    if (comptime !(is_aarch64 and is_linux)) return;
    assert(start <= end);
    const ctr = asm volatile ("mrs %[ctr], ctr_el0"
        : [ctr] "=r" (-> u64),
    );
    const dline = @as(usize, 4) << @intCast((ctr >> 16) & 0xf);
    const iline = @as(usize, 4) << @intCast(ctr & 0xf);
    var addr = start & ~(dline - 1);
    while (addr < end) : (addr += dline) {
        asm volatile ("dc cvau, %[a]"
            :
            : [a] "r" (addr),
            : .{ .memory = true });
    }
    asm volatile ("dsb ish" ::: .{ .memory = true });
    addr = start & ~(iline - 1);
    while (addr < end) : (addr += iline) {
        asm volatile ("ic ivau, %[a]"
            :
            : [a] "r" (addr),
            : .{ .memory = true });
    }
    asm volatile ("dsb ish\nisb" ::: .{ .memory = true });
}

test "jit mem: maps, seals, and runs native function" {
    if (comptime !supported) return;
    if (comptime is_aarch64) {
        const words = [_]u32{ 0x52800540, 0xD65F03C0 }; // movz w0, #42 ; ret
        var mem = try ExecMemory.create(std.mem.sliceAsBytes(&words));
        defer mem.deinit();
        const f: *const fn () callconv(.c) u32 = @ptrFromInt(@intFromPtr(mem.ptr()));
        try std.testing.expectEqual(@as(u32, 42), f());
    } else {
        const bytes = [_]u8{ 0xB8, 42, 0, 0, 0, 0xC3 }; // mov eax, 42 ; ret
        var mem = try ExecMemory.create(&bytes);
        defer mem.deinit();
        const f: *const fn () callconv(.c) u32 = @ptrFromInt(@intFromPtr(mem.ptr()));
        try std.testing.expectEqual(@as(u32, 42), f());
    }
}
