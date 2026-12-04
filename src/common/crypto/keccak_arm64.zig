//! ARMv8.2-A SHA3 hardware-accelerated Keccak-f[1600] (`eor3`, `rax1`, `xar`, `bcax`).
//!
//! Each Keccak lane sits in a 128-bit NEON register (low 64 bits), so all 25 state
//! lanes stay resident in `v0..v31` across all 24 rounds with zero stack spills.
//! Dedicated 32-byte and 64-byte paths load inputs directly into registers and skip
//! zero-lane operations in round 0.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;

pub const supported = builtin.cpu.arch == .aarch64 and
    builtin.zig_backend == .stage2_llvm and
    builtin.cpu.has(.aarch64, .sha3);

const Lane = @Vector(2, u64);

const round_constants = [24]Lane{
    .{ 0x0000000000000001, 0 }, .{ 0x0000000000008082, 0 }, .{ 0x800000000000808A, 0 },
    .{ 0x8000000080008000, 0 }, .{ 0x000000000000808B, 0 }, .{ 0x0000000080000001, 0 },
    .{ 0x8000000080008081, 0 }, .{ 0x8000000000008009, 0 }, .{ 0x000000000000008A, 0 },
    .{ 0x0000000000000088, 0 }, .{ 0x0000000080008009, 0 }, .{ 0x000000008000000A, 0 },
    .{ 0x000000008000808B, 0 }, .{ 0x800000000000008B, 0 }, .{ 0x8000000000008089, 0 },
    .{ 0x8000000000008003, 0 }, .{ 0x8000000000008002, 0 }, .{ 0x8000000000000080, 0 },
    .{ 0x000000000000800A, 0 }, .{ 0x800000008000000A, 0 }, .{ 0x8000000080008081, 0 },
    .{ 0x8000000000008080, 0 }, .{ 0x0000000080000001, 0 }, .{ 0x8000000080008008, 0 },
};

const rho_offsets: [25]u6 = blk: {
    var r: [25]u6 = @splat(0);
    var x: usize = 1;
    var y: usize = 0;
    for (0..24) |t| {
        r[x + 5 * y] = @intCast(((t + 1) * (t + 2) / 2) % 64);
        const nx = y;
        const ny = (2 * x + 3 * y) % 5;
        x = nx;
        y = ny;
    }
    break :blk r;
};

inline fn eor3(a: Lane, b: Lane, c: Lane) Lane {
    comptime assert(supported);
    return asm ("eor3 %[out].16b, %[a].16b, %[b].16b, %[c].16b"
        : [out] "=w" (-> Lane),
        : [a] "w" (a),
          [b] "w" (b),
          [c] "w" (c),
    );
}

inline fn rax1(a: Lane, b: Lane) Lane {
    comptime assert(supported);
    return asm ("rax1 %[out].2d, %[a].2d, %[b].2d"
        : [out] "=w" (-> Lane),
        : [a] "w" (a),
          [b] "w" (b),
    );
}

inline fn xar(a: Lane, b: Lane, comptime ror_bits: u6) Lane {
    comptime assert(supported);
    return asm (std.fmt.comptimePrint("xar %[out].2d, %[a].2d, %[b].2d, #{d}", .{ror_bits})
        : [out] "=w" (-> Lane),
        : [a] "w" (a),
          [b] "w" (b),
    );
}

inline fn bcax(a: Lane, b: Lane, c: Lane) Lane {
    comptime assert(supported);
    return asm ("bcax %[out].16b, %[a].16b, %[b].16b, %[c].16b"
        : [out] "=w" (-> Lane),
        : [a] "w" (a),
          [b] "w" (b),
          [c] "w" (c),
    );
}

inline fn round_lanes(state: *[25]Lane, round: usize) void {
    var parity: [5]Lane = undefined;
    inline for (0..5) |x| {
        parity[x] = eor3(
            eor3(state[x], state[x + 5], state[x + 10]),
            state[x + 15],
            state[x + 20],
        );
    }
    var moved: [25]Lane = undefined;
    inline for (.{ 0, 2, 4, 1, 3 }) |x| {
        const d = rax1(parity[(x + 4) % 5], parity[(x + 1) % 5]);
        inline for (0..5) |y| {
            const idx = x + 5 * y;
            const dst = y + 5 * ((2 * x + 3 * y) % 5);
            const rot = rho_offsets[idx];
            moved[dst] = if (rot == 0)
                state[idx] ^ d
            else
                xar(state[idx], d, @intCast(@as(u7, 64) - rot));
        }
    }
    inline for (0..5) |y| {
        inline for (0..5) |x| {
            state[x + 5 * y] = bcax(
                moved[x + 5 * y],
                moved[(x + 2) % 5 + 5 * y],
                moved[(x + 1) % 5 + 5 * y],
            );
        }
    }
    state[0] ^= round_constants[round];
}

inline fn permute_lanes(lanes: *[25]Lane) void {
    for (0..24) |round| round_lanes(lanes, round);
}

pub fn permute(state: *[25]u64) void {
    comptime assert(supported);
    var lanes: [25]Lane = undefined;
    inline for (0..25) |i| lanes[i] = .{ state[i], 0 };
    permute_lanes(&lanes);
    inline for (0..25) |i| state[i] = lanes[i][0];
}

inline fn hash_fixed_lanes(comptime words: usize, input: *const [words * 8]u8) [4]u64 {
    comptime assert(supported);
    comptime assert(words == 4 or words == 8);
    var lanes: [25]Lane = @splat(.{ 0, 0 });
    inline for (0..words) |i| {
        lanes[i] = .{ std.mem.readInt(u64, input[i * 8 ..][0..8], .little), 0 };
    }
    lanes[words] = .{ 0x01, 0 };
    lanes[16] = .{ 0x8000_0000_0000_0000, 0 };
    permute_lanes(&lanes);
    return .{ lanes[0][0], lanes[1][0], lanes[2][0], lanes[3][0] };
}

pub fn hash_32(input: *const [32]u8) [32]u8 {
    const words = hash_fixed_lanes(4, input);
    var out: [32]u8 = undefined;
    inline for (0..4) |i| std.mem.writeInt(u64, out[i * 8 ..][0..8], words[i], .little);
    return out;
}

pub fn hash_64(input: *const [64]u8) [32]u8 {
    const words = hash_fixed_lanes(8, input);
    var out: [32]u8 = undefined;
    inline for (0..4) |i| std.mem.writeInt(u64, out[i * 8 ..][0..8], words[i], .little);
    return out;
}

/// Direct C-ABI 32-byte Keccak-256 writing the big-endian EVM `u256` word to `out`.
pub fn hash_word_32(input: *const [32]u8, out: *u256) callconv(.c) u32 {
    const words = hash_fixed_lanes(4, input);
    const limbs: *[4]u64 = @ptrCast(out);
    limbs[0] = @byteSwap(words[3]);
    limbs[1] = @byteSwap(words[2]);
    limbs[2] = @byteSwap(words[1]);
    limbs[3] = @byteSwap(words[0]);
    return 0;
}

/// Direct C-ABI 64-byte Keccak-256 writing the big-endian EVM `u256` word to `out`.
pub fn hash_word_64(input: *const [64]u8, out: *u256) callconv(.c) u32 {
    const words = hash_fixed_lanes(8, input);
    const limbs: *[4]u64 = @ptrCast(out);
    limbs[0] = @byteSwap(words[3]);
    limbs[1] = @byteSwap(words[2]);
    limbs[2] = @byteSwap(words[1]);
    limbs[3] = @byteSwap(words[0]);
    return 0;
}

test "keccak_arm64: 32B, 64B, and permute match std Keccak256" {
    if (comptime !supported) return;
    var in32: [32]u8 = undefined;
    for (&in32, 0..) |*b, i| b.* = @truncate(i *% 17 +% 3);
    var expected32: [32]u8 = undefined;
    std.crypto.hash.sha3.Keccak256.hash(&in32, &expected32, .{});
    try std.testing.expectEqual(expected32, hash_32(&in32));
    var word32: u256 = 0;
    try std.testing.expectEqual(@as(u32, 0), hash_word_32(&in32, &word32));
    try std.testing.expectEqual(std.mem.readInt(u256, &expected32, .big), word32);
    var in64: [64]u8 = undefined;
    for (&in64, 0..) |*b, i| b.* = @truncate(i *% 31 +% 9);
    var expected64: [32]u8 = undefined;
    std.crypto.hash.sha3.Keccak256.hash(&in64, &expected64, .{});
    try std.testing.expectEqual(expected64, hash_64(&in64));
    var word64: u256 = 0;
    try std.testing.expectEqual(@as(u32, 0), hash_word_64(&in64, &word64));
    try std.testing.expectEqual(std.mem.readInt(u256, &expected64, .big), word64);
    var state: [25]u64 = @splat(0);
    for (0..4) |i| state[i] = std.mem.readInt(u64, in32[i * 8 ..][0..8], .little);
    state[4] = 0x01;
    state[16] = 0x8000_0000_0000_0000;
    permute(&state);
    var got32: [32]u8 = undefined;
    for (0..4) |i| std.mem.writeInt(u64, got32[i * 8 ..][0..8], state[i], .little);
    try std.testing.expectEqual(expected32, got32);
}
