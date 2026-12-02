//! FIPS 202 SHA-3 and SHAKE (single-lane and SIMD multi-lane batch) built on
//! needlefish's own `keccak.permute`.
//!
//! Domain suffixes per FIPS 202:
//!   - SHA3-256 / SHA3-512: `0x06` (with final bit `0x80`)
//!   - SHAKE128 / SHAKE256: `0x1f` (with final bit `0x80`)
//!
//! Multi-lane `ShakeBatch(rate, lanes)` runs `lanes` independent XOF instances in
//! parallel with `@Vector(lanes, u64)` so ML-KEM and ML-DSA matrix/noise expansion
//! exploit NEON SHA3 (2-way), AVX2 (4-way), or AVX-512 (8-way) vector lanes.

const std = @import("std");
const assert = std.debug.assert;
const keccak = @import("../keccak.zig");
const Prng = @import("../../../testing/prng.zig").Prng;
const fuzz = @import("../../../testing/fuzz.zig");

/// Native SIMD batch width selected for the compilation target.
pub const default_lanes: comptime_int = keccak.batch_width;

const domain_sha3: u8 = 0x06;
const domain_shake: u8 = 0x1f;

comptime {
    assert(default_lanes == 2 or default_lanes == 4 or default_lanes == 8);
    assert(Sha3_256.rate_bytes == 136 and Sha3_256.digest_length == 32);
    assert(Sha3_512.rate_bytes == 72 and Sha3_512.digest_length == 64);
    assert(Shake128.rate_bytes == 168);
    assert(Shake256.rate_bytes == 136);
}

fn Sponge(comptime rate: usize, comptime domain: u8) type {
    comptime {
        assert(rate > 0 and rate < 200);
        assert(rate % 8 == 0);
        assert(domain == domain_sha3 or domain == domain_shake);
    }
    const rate_lanes = rate / 8;

    return struct {
        const Self = @This();
        pub const rate_bytes = rate;

        state: [25]u64 = @splat(0),
        buffer: [rate]u8 = @splat(0),
        pos: u8 = 0,
        squeezing: bool = false,

        pub fn init() Self {
            return .{};
        }

        fn absorb_block(state: *[25]u64, block: *const [rate]u8) void {
            assert(rate_lanes <= 21);
            inline for (0..rate_lanes) |lane| {
                state[lane] ^= std.mem.readInt(u64, block[lane * 8 ..][0..8], .little);
            }
            keccak.permute(u64, state);
        }

        fn extract_block(state: *const [25]u64, out: *[rate]u8) void {
            assert(rate_lanes <= 21);
            inline for (0..rate_lanes) |lane| {
                std.mem.writeInt(u64, out[lane * 8 ..][0..8], state[lane], .little);
            }
        }

        pub fn update(self: *Self, data: []const u8) void {
            assert(!self.squeezing);
            assert(self.pos < rate);
            var remaining = data;
            if (self.pos > 0) {
                const take = @min(remaining.len, rate - self.pos);
                @memcpy(self.buffer[self.pos..][0..take], remaining[0..take]);
                self.pos += @intCast(take);
                remaining = remaining[take..];
                if (self.pos < rate) return;
                absorb_block(&self.state, &self.buffer);
                self.pos = 0;
            }
            while (remaining.len >= rate) {
                absorb_block(&self.state, remaining[0..rate]);
                remaining = remaining[rate..];
            }
            @memcpy(self.buffer[0..remaining.len], remaining);
            self.pos = @intCast(remaining.len);
            assert(self.pos < rate);
        }

        fn finish_absorb(self: *Self) void {
            assert(!self.squeezing);
            assert(self.pos < rate);
            @memset(self.buffer[self.pos..], 0);
            self.buffer[self.pos] ^= domain;
            self.buffer[rate - 1] ^= 0x80;
            absorb_block(&self.state, &self.buffer);
            extract_block(&self.state, &self.buffer);
            self.pos = 0;
            self.squeezing = true;
        }

        pub fn squeeze(self: *Self, out: []u8) void {
            if (!self.squeezing) self.finish_absorb();
            assert(self.squeezing and self.pos <= rate);
            var remaining = out;
            while (remaining.len > 0) {
                if (self.pos == rate) {
                    keccak.permute(u64, &self.state);
                    extract_block(&self.state, &self.buffer);
                    self.pos = 0;
                }
                const avail = rate - self.pos;
                const take = @min(remaining.len, avail);
                @memcpy(remaining[0..take], self.buffer[self.pos..][0..take]);
                self.pos += @intCast(take);
                remaining = remaining[take..];
            }
            assert(self.pos <= rate);
        }

        /// Squeezes one full `rate`-byte block directly; requires `pos == 0` or not yet squeezing.
        pub fn squeeze_block(self: *Self, out: *[rate]u8) void {
            if (!self.squeezing) {
                self.finish_absorb();
                out.* = self.buffer;
                self.pos = rate;
                return;
            }
            assert(self.pos == 0 or self.pos == rate);
            if (self.pos == rate) {
                keccak.permute(u64, &self.state);
                extract_block(&self.state, out);
            } else {
                out.* = self.buffer;
                self.pos = rate;
            }
        }
    };
}

pub const Sha3_256 = struct {
    pub const digest_length = 32;
    pub const rate_bytes = 136;
    pub const Digest = [digest_length]u8;

    pub const Hasher = struct {
        sponge: Sponge(rate_bytes, domain_sha3) = .{},

        pub fn init() Hasher {
            return .{};
        }

        pub fn update(self: *Hasher, data: []const u8) void {
            self.sponge.update(data);
        }

        pub fn final(self: *Hasher) Digest {
            var out: Digest = undefined;
            self.sponge.squeeze(&out);
            assert(out.len == digest_length);
            return out;
        }
    };

    pub fn hash(data: []const u8) Digest {
        var hasher = Hasher.init();
        hasher.update(data);
        return hasher.final();
    }
};

pub const Sha3_512 = struct {
    pub const digest_length = 64;
    pub const rate_bytes = 72;
    pub const Digest = [digest_length]u8;

    pub const Hasher = struct {
        sponge: Sponge(rate_bytes, domain_sha3) = .{},

        pub fn init() Hasher {
            return .{};
        }

        pub fn update(self: *Hasher, data: []const u8) void {
            self.sponge.update(data);
        }

        pub fn final(self: *Hasher) Digest {
            var out: Digest = undefined;
            self.sponge.squeeze(&out);
            assert(out.len == digest_length);
            return out;
        }
    };

    pub fn hash(data: []const u8) Digest {
        var hasher = Hasher.init();
        hasher.update(data);
        return hasher.final();
    }
};

pub const Shake128 = struct {
    pub const rate_bytes = 168;
    pub const Xof = Sponge(rate_bytes, domain_shake);

    pub fn init() Xof {
        return Xof.init();
    }

    pub fn hash(data: []const u8, out: []u8) void {
        var xof = Xof.init();
        xof.update(data);
        xof.squeeze(out);
    }
};

pub const Shake256 = struct {
    pub const rate_bytes = 136;
    pub const Xof = Sponge(rate_bytes, domain_shake);

    pub fn init() Xof {
        return Xof.init();
    }

    pub fn hash(data: []const u8, out: []u8) void {
        var xof = Xof.init();
        xof.update(data);
        xof.squeeze(out);
    }
};

/// Multi-lane SIMD SHAKE XOF (`lanes` independent equal-length inputs permuted together).
pub fn ShakeBatch(comptime rate: usize, comptime lanes: usize) type {
    comptime {
        assert(rate == Shake128.rate_bytes or rate == Shake256.rate_bytes);
        assert(lanes >= 2 and lanes <= 8 and (lanes & (lanes - 1)) == 0);
    }
    const rate_lanes = rate / 8;
    const Lane = @Vector(lanes, u64);

    return struct {
        const Self = @This();
        pub const rate_bytes = rate;
        pub const lane_count = lanes;

        state: [25]Lane = @splat(@splat(0)),
        squeezed_first: bool = false,

        /// Absorbs `lanes` equal-length messages and runs the finalizing permutation so
        /// the first `rate`-byte block per lane is ready immediately.
        pub fn absorb(inputs: *const [lanes][]const u8) Self {
            const length = inputs[0].len;
            for (inputs) |input| assert(input.len == length);
            var self: Self = .{};
            var offset: usize = 0;
            while (length - offset >= rate) : (offset += rate) {
                absorb_full(&self.state, inputs, offset);
            }
            const tail = length - offset;
            assert(tail < rate);
            var padded: [lanes][rate]u8 = undefined;
            for (&padded, inputs) |*block, input| {
                @memset(block, 0);
                @memcpy(block[0..tail], input[offset..]);
                block[tail] ^= domain_shake;
                block[rate - 1] ^= 0x80;
            }
            absorb_padded(&self.state, &padded);
            return self;
        }

        fn absorb_full(
            state: *[25]Lane,
            inputs: *const [lanes][]const u8,
            offset: usize,
        ) void {
            assert(offset + rate <= inputs[0].len);
            inline for (0..rate_lanes) |word_index| {
                var words: [lanes]u64 = undefined;
                inline for (0..lanes) |lane| {
                    const src = inputs[lane][offset + word_index * 8 ..][0..8];
                    words[lane] = std.mem.readInt(u64, src, .little);
                }
                state[word_index] ^= @as(Lane, words);
            }
            keccak.permute(Lane, state);
        }

        fn absorb_padded(state: *[25]Lane, padded: *const [lanes][rate]u8) void {
            inline for (0..rate_lanes) |word_index| {
                var words: [lanes]u64 = undefined;
                inline for (0..lanes) |lane| {
                    const src = padded[lane][word_index * 8 ..][0..8];
                    words[lane] = std.mem.readInt(u64, src, .little);
                }
                state[word_index] ^= @as(Lane, words);
            }
            keccak.permute(Lane, state);
        }

        /// Extracts the next `rate`-byte block for every lane in parallel.
        pub fn squeeze_block(self: *Self, out: *[lanes][rate]u8) void {
            if (self.squeezed_first) {
                keccak.permute(Lane, &self.state);
            } else {
                self.squeezed_first = true;
            }
            inline for (0..rate_lanes) |word_index| {
                const words: [lanes]u64 = self.state[word_index];
                inline for (0..lanes) |lane| {
                    std.mem.writeInt(
                        u64,
                        out[lane][word_index * 8 ..][0..8],
                        words[lane],
                        .little,
                    );
                }
            }
        }

        /// Squeezes `out_len` equal-length bytes into every lane.
        pub fn squeeze(self: *Self, outputs: *[lanes][]u8) void {
            const out_len = outputs[0].len;
            for (outputs) |buf| assert(buf.len == out_len);
            var block: [lanes][rate]u8 = undefined;
            var offset: usize = 0;
            while (offset < out_len) {
                self.squeeze_block(&block);
                const take = @min(rate, out_len - offset);
                inline for (0..lanes) |lane| {
                    @memcpy(outputs[lane][offset..][0..take], block[lane][0..take]);
                }
                offset += take;
            }
            assert(offset == out_len);
        }
    };
}

pub fn Shake128Batch(comptime lanes: usize) type {
    return ShakeBatch(Shake128.rate_bytes, lanes);
}

pub fn Shake256Batch(comptime lanes: usize) type {
    return ShakeBatch(Shake256.rate_bytes, lanes);
}

pub fn sha3_256(data: []const u8) Sha3_256.Digest {
    return Sha3_256.hash(data);
}

pub fn sha3_512(data: []const u8) Sha3_512.Digest {
    return Sha3_512.hash(data);
}

pub fn shake128(data: []const u8, out: []u8) void {
    Shake128.hash(data, out);
}

pub fn shake256(data: []const u8, out: []u8) void {
    Shake256.hash(data, out);
}

const testing = std.testing;
const std_sha3 = std.crypto.hash.sha3;

fn hex_bytes(comptime n: usize, comptime hex: *const [n * 2]u8) [n]u8 {
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable; // Comptime constant.
    return out;
}

test "pq/shake: NIST FIPS 202 golden vectors" {
    try testing.expectEqual(
        hex_bytes(32, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
        sha3_256(""),
    );
    try testing.expectEqual(
        hex_bytes(32, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
        sha3_256("abc"),
    );
    try testing.expectEqual(
        hex_bytes(
            64,
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6" ++
                "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
        ),
        sha3_512(""),
    );
    var s128: [32]u8 = undefined;
    shake128("", &s128);
    try testing.expectEqual(
        hex_bytes(32, "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"),
        s128,
    );
    var s256: [32]u8 = undefined;
    shake256("", &s256);
    try testing.expectEqual(
        hex_bytes(32, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"),
        s256,
    );
}

test "pq/shake: differential vs std across block boundaries and streaming" {
    var prng = Prng.init(0x5348_414b_4531);
    var input: [512]u8 = undefined;
    var ours_xof: [400]u8 = undefined;
    var std_xof: [400]u8 = undefined;
    for (0..260) |length| {
        prng.fill(input[0..length]);
        const slice = input[0..length];

        var std_256: [32]u8 = undefined;
        std_sha3.Sha3_256.hash(slice, &std_256, .{});
        try testing.expectEqual(std_256, sha3_256(slice));

        var std_512: [64]u8 = undefined;
        std_sha3.Sha3_512.hash(slice, &std_512, .{});
        try testing.expectEqual(std_512, sha3_512(slice));

        const out_len = (length * 3) % ours_xof.len;
        std_sha3.Shake128.hash(slice, std_xof[0..out_len], .{});
        shake128(slice, ours_xof[0..out_len]);
        try testing.expectEqualSlices(u8, std_xof[0..out_len], ours_xof[0..out_len]);

        std_sha3.Shake256.hash(slice, std_xof[0..out_len], .{});
        var xof = Shake256.init();
        var cursor: usize = 0;
        while (cursor < length) {
            const step = @min(length - cursor, @as(usize, @intCast(prng.range(1, 77))));
            xof.update(slice[cursor..][0..step]);
            cursor += step;
        }
        var squeezed: usize = 0;
        while (squeezed < out_len) {
            const step = @min(out_len - squeezed, @as(usize, @intCast(prng.range(1, 95))));
            xof.squeeze(ours_xof[squeezed..][0..step]);
            squeezed += step;
        }
        try testing.expectEqualSlices(u8, std_xof[0..out_len], ours_xof[0..out_len]);
    }
}

fn check_batch(comptime rate: usize, comptime lanes: usize) !void {
    var prng = Prng.init(0xba7c_0000 ^ (rate * 17 + lanes));
    const Batch = ShakeBatch(rate, lanes);
    var storage: [lanes][384]u8 = undefined;
    var out_storage: [lanes][400]u8 = undefined;
    for ([_]usize{ 0, 1, 34, 66, rate - 1, rate, rate + 1, 350 }) |in_len| {
        var inputs: [lanes][]const u8 = undefined;
        for (0..lanes) |lane| {
            prng.fill(storage[lane][0..in_len]);
            inputs[lane] = storage[lane][0..in_len];
        }
        var batch = Batch.absorb(&inputs);
        const out_len = rate * 2 + 19;
        var outs: [lanes][]u8 = undefined;
        for (0..lanes) |lane| outs[lane] = out_storage[lane][0..out_len];
        batch.squeeze(&outs);
        for (0..lanes) |lane| {
            var expected: [400]u8 = undefined;
            if (rate == Shake128.rate_bytes) {
                std_sha3.Shake128.hash(inputs[lane], expected[0..out_len], .{});
            } else {
                std_sha3.Shake256.hash(inputs[lane], expected[0..out_len], .{});
            }
            try testing.expectEqualSlices(u8, expected[0..out_len], outs[lane]);
        }
    }
}

test "pq/shake: SIMD batch differential vs std (2-way and 4-way)" {
    try check_batch(Shake128.rate_bytes, 2);
    try check_batch(Shake128.rate_bytes, 4);
    try check_batch(Shake256.rate_bytes, 2);
    try check_batch(Shake256.rate_bytes, 4);
}

fn fuzz_shake(_: void, input: []const u8) anyerror!void {
    var std_256: [32]u8 = undefined;
    std_sha3.Sha3_256.hash(input, &std_256, .{});
    try testing.expectEqual(std_256, sha3_256(input));

    var ours_128: [200]u8 = undefined;
    var ref_128: [200]u8 = undefined;
    shake128(input, &ours_128);
    std_sha3.Shake128.hash(input, &ref_128, .{});
    try testing.expectEqualSlices(u8, &ref_128, &ours_128);
}

test "pq/shake: fuzz differential vs std" {
    try fuzz.run_bytes({}, fuzz_shake, .{ .input_size_max = 512, .iterations = 128 });
}
