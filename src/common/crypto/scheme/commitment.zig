//! Commonware-style composable Data Availability (DA) commitment scheme trait and
//! post-quantum SHA3-256 binary Merkle DA commitment (zero pairings, zero trusted setup).
//!
//! Replaces classical BLS12-381 KZG commitments for PQ batcher channels, derivation
//! authentication, and fault-proof preimage commitments while keeping a clean swappable
//! `CommitmentId` tag so classical KZG and PQ hash-based DA coexist cleanly.

const std = @import("std");
const assert = std.debug.assert;
const pq = @import("../pq/root.zig");
const shake = pq.shake;
const Prng = @import("../../../testing/prng.zig").Prng;
const fuzz = @import("../../../testing/fuzz.zig");

pub const Error = error{
    DataTooLarge,
    InvalidChunkIndex,
    InvalidProof,
};

pub const CommitmentId = enum(u8) {
    kzg_bls12_381 = 0x00,
    sha3_256_merkle = 0x01,

    pub fn from_byte(byte: u8) ?CommitmentId {
        return switch (byte) {
            0x00 => .kzg_bls12_381,
            0x01 => .sha3_256_merkle,
            else => null,
        };
    }

    pub fn is_post_quantum(id: CommitmentId) bool {
        return id == .sha3_256_merkle;
    }
};

/// Compile-time trait check for composable DA commitment schemes.
pub fn validate(comptime C: type) void {
    comptime {
        assert(@hasDecl(C, "commitment_id"));
        assert(@hasDecl(C, "name"));
        assert(@hasDecl(C, "is_post_quantum"));
        assert(@hasDecl(C, "chunk_bytes"));
        assert(@hasDecl(C, "max_chunks"));
        assert(@hasDecl(C, "Commitment"));
        assert(@hasDecl(C, "Proof"));
        assert(@hasDecl(C, "commit"));
        assert(@hasDecl(C, "prove_chunk"));
        assert(@hasDecl(C, "verify_chunk"));
        assert(@hasDecl(C, "verify_full"));
    }
}

/// Post-quantum FIPS 202 SHA3-256 binary Merkle DA commitment (iterative, zero heap alloc).
///
/// Supports up to 64 chunks x 4 KiB = 256 KiB per channel/blob with domain-separated
/// leaves (`0x00 || chunk_index_be32 || total_len_be32 || chunk`) and internal nodes
/// (`0x01 || left || right`), preventing second-preimage and length-extension attacks.
pub const Sha3MerkleCommitment = struct {
    pub const commitment_id: CommitmentId = .sha3_256_merkle;
    pub const name: []const u8 = "sha3-256-merkle";
    pub const is_post_quantum: bool = true;
    pub const chunk_bytes: usize = 4096;
    pub const max_chunks: usize = 64;
    pub const max_depth: usize = 6;
    pub const max_data_bytes: usize = chunk_bytes * max_chunks;

    pub const Digest = [32]u8;

    pub const Commitment = struct {
        root: Digest,
        data_length: u32,
        chunk_count: u16,

        pub const encoded_length: usize = 32 + 4 + 2;

        pub fn encode(self: *const Commitment) [encoded_length]u8 {
            var out: [encoded_length]u8 = undefined;
            out[0..32].* = self.root;
            std.mem.writeInt(u32, out[32..36], self.data_length, .big);
            std.mem.writeInt(u16, out[36..38], self.chunk_count, .big);
            assert(out.len == encoded_length);
            return out;
        }

        pub fn decode(bytes: *const [encoded_length]u8) Commitment {
            return .{
                .root = bytes[0..32].*,
                .data_length = std.mem.readInt(u32, bytes[32..36], .big),
                .chunk_count = std.mem.readInt(u16, bytes[36..38], .big),
            };
        }

        pub fn eql(a: Commitment, b: Commitment) bool {
            return a.data_length == b.data_length and
                a.chunk_count == b.chunk_count and
                std.crypto.timing_safe.eql(Digest, a.root, b.root);
        }
    };

    pub const Proof = struct {
        chunk_index: u16,
        depth: u8,
        siblings: [max_depth]Digest = @splat(@splat(0)),
    };

    comptime {
        assert((1 << max_depth) == max_chunks);
        assert(Commitment.encoded_length == 38);
    }

    fn leaf_hash(index: u32, total_len: u32, chunk: []const u8) Digest {
        assert(chunk.len <= chunk_bytes);
        var idx_be: [4]u8 = undefined;
        var len_be: [4]u8 = undefined;
        std.mem.writeInt(u32, &idx_be, index, .big);
        std.mem.writeInt(u32, &len_be, total_len, .big);
        var h = shake.Sha3_256.Hasher.init();
        h.update(&[_]u8{0x00});
        h.update(&idx_be);
        h.update(&len_be);
        h.update(chunk);
        const out = h.final();
        assert(out.len == 32);
        return out;
    }

    fn node_hash(left: *const Digest, right: *const Digest) Digest {
        var h = shake.Sha3_256.Hasher.init();
        h.update(&[_]u8{0x01});
        h.update(left);
        h.update(right);
        const out = h.final();
        assert(out.len == 32);
        return out;
    }

    fn empty_leaf_hash(index: u32, total_len: u32) Digest {
        return leaf_hash(index, total_len, &.{});
    }

    fn chunks_for_len(data_len: usize) u16 {
        if (data_len == 0) return 1;
        return @intCast((data_len + chunk_bytes - 1) / chunk_bytes);
    }

    fn next_pow2(count: u16) u16 {
        assert(count >= 1 and count <= max_chunks);
        var p: u16 = 1;
        while (p < count) : (p <<= 1) {}
        assert(p >= count and p <= max_chunks);
        return p;
    }

    fn fill_leaves(data: []const u8, leaves: *[max_chunks]Digest) u16 {
        const count = chunks_for_len(data.len);
        const width = next_pow2(count);
        const total_len: u32 = @intCast(data.len);
        var idx: u16 = 0;
        while (idx < count) : (idx += 1) {
            const start = @as(usize, idx) * chunk_bytes;
            const end = @min(data.len, start + chunk_bytes);
            leaves[idx] = leaf_hash(idx, total_len, data[start..end]);
        }
        while (idx < width) : (idx += 1) {
            leaves[idx] = empty_leaf_hash(idx, total_len);
        }
        assert(idx == width);
        return width;
    }

    pub fn commit(data: []const u8) Error!Commitment {
        if (data.len > max_data_bytes) return error.DataTooLarge;
        var level: [max_chunks]Digest = undefined;
        var width = fill_leaves(data, &level);
        while (width > 1) {
            const next_width = width / 2;
            var i: u16 = 0;
            while (i < next_width) : (i += 1) {
                level[i] = node_hash(&level[2 * i], &level[2 * i + 1]);
            }
            width = next_width;
        }
        assert(width == 1);
        return .{
            .root = level[0],
            .data_length = @intCast(data.len),
            .chunk_count = chunks_for_len(data.len),
        };
    }

    pub fn prove_chunk(data: []const u8, chunk_index: u16) Error!Proof {
        if (data.len > max_data_bytes) return error.DataTooLarge;
        const count = chunks_for_len(data.len);
        if (chunk_index >= count) return error.InvalidChunkIndex;
        var level: [max_chunks]Digest = undefined;
        var width = fill_leaves(data, &level);
        var proof: Proof = .{ .chunk_index = chunk_index, .depth = 0 };
        var pos: u16 = chunk_index;
        while (width > 1) {
            assert(proof.depth < max_depth);
            proof.siblings[proof.depth] = level[pos ^ 1];
            proof.depth += 1;
            const next_width = width / 2;
            var i: u16 = 0;
            while (i < next_width) : (i += 1) {
                level[i] = node_hash(&level[2 * i], &level[2 * i + 1]);
            }
            pos >>= 1;
            width = next_width;
        }
        assert(width == 1 and pos == 0);
        return proof;
    }

    pub fn verify_chunk(
        commitment: Commitment,
        chunk_index: u16,
        chunk_data: []const u8,
        proof: *const Proof,
    ) bool {
        if (commitment.data_length > max_data_bytes) return false;
        if (commitment.chunk_count != chunks_for_len(commitment.data_length)) return false;
        if (chunk_index >= commitment.chunk_count or proof.chunk_index != chunk_index) return false;
        if (proof.depth > max_depth) return false;
        assert(commitment.data_length == 0 or
            @as(usize, chunk_index) * chunk_bytes < commitment.data_length);
        const expected_len: usize = if (commitment.data_length == 0)
            0
        else
            @min(chunk_bytes, @as(usize, commitment.data_length) -
                @as(usize, chunk_index) * chunk_bytes);
        if (chunk_data.len != expected_len) return false;
        const expected_width = next_pow2(commitment.chunk_count);
        if ((@as(u16, 1) << @intCast(proof.depth)) != expected_width) return false;
        var current = leaf_hash(chunk_index, commitment.data_length, chunk_data);
        var pos: u16 = chunk_index;
        var d: u8 = 0;
        while (d < proof.depth) : (d += 1) {
            current = if ((pos & 1) == 0)
                node_hash(&current, &proof.siblings[d])
            else
                node_hash(&proof.siblings[d], &current);
            pos >>= 1;
        }
        assert(pos == 0);
        return std.crypto.timing_safe.eql(Digest, current, commitment.root);
    }

    pub fn verify_full(commitment: Commitment, data: []const u8) bool {
        const recomputed = commit(data) catch return false;
        return commitment.eql(recomputed);
    }
};

comptime {
    validate(Sha3MerkleCommitment);
}

const testing = std.testing;

test "scheme/commitment: SHA3-256 Merkle commits, proves every chunk, and rejects tampering" {
    var prng = Prng.init(0xda_c0_44_17);
    var data: [12_345]u8 = undefined;
    prng.fill(&data);
    for ([_]usize{ 0, 1, 4096, 4097, 8192, 12_345 }) |len| {
        const slice = data[0..len];
        const comm = try Sha3MerkleCommitment.commit(slice);
        try testing.expect(Sha3MerkleCommitment.verify_full(comm, slice));
        const encoded = comm.encode();
        try testing.expect(comm.eql(Sha3MerkleCommitment.Commitment.decode(&encoded)));
        var chunk_idx: u16 = 0;
        while (chunk_idx < comm.chunk_count) : (chunk_idx += 1) {
            const start = @as(usize, chunk_idx) * Sha3MerkleCommitment.chunk_bytes;
            const end = @min(slice.len, start + Sha3MerkleCommitment.chunk_bytes);
            const proof = try Sha3MerkleCommitment.prove_chunk(slice, chunk_idx);
            try testing.expect(Sha3MerkleCommitment.verify_chunk(
                comm,
                chunk_idx,
                slice[start..end],
                &proof,
            ));
            if (end > start) {
                var bad_chunk: [Sha3MerkleCommitment.chunk_bytes]u8 = undefined;
                @memcpy(bad_chunk[0 .. end - start], slice[start..end]);
                bad_chunk[0] ^= 0x01;
                try testing.expect(!Sha3MerkleCommitment.verify_chunk(
                    comm,
                    chunk_idx,
                    bad_chunk[0 .. end - start],
                    &proof,
                ));
            }
            if (proof.depth > 0) {
                var bad_proof = proof;
                bad_proof.siblings[0][0] ^= 0x01;
                try testing.expect(!Sha3MerkleCommitment.verify_chunk(
                    comm,
                    chunk_idx,
                    slice[start..end],
                    &bad_proof,
                ));
            }
        }
    }
}

test "scheme/commitment: verify_chunk rejects inflated chunk_count and wrong chunk_data length" {
    const len: usize = 2 * Sha3MerkleCommitment.chunk_bytes + 100;
    var data: [len]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @truncate(i *% 31 +% 7);
    const comm = try Sha3MerkleCommitment.commit(&data);
    try testing.expectEqual(@as(u16, 3), comm.chunk_count);
    const proof0 = try Sha3MerkleCommitment.prove_chunk(&data, 0);
    const proof2 = try Sha3MerkleCommitment.prove_chunk(&data, 2);
    const chunk0 = data[0..Sha3MerkleCommitment.chunk_bytes];
    const chunk2 = data[2 * Sha3MerkleCommitment.chunk_bytes ..];
    try testing.expect(Sha3MerkleCommitment.verify_chunk(comm, 0, chunk0, &proof0));
    try testing.expect(Sha3MerkleCommitment.verify_chunk(comm, 2, chunk2, &proof2));

    // Inflated chunk_count (4 instead of 3) must be rejected even with matching depth=2.
    var inflated = comm;
    inflated.chunk_count = 4;
    try testing.expect(!Sha3MerkleCommitment.verify_chunk(inflated, 0, chunk0, &proof0));
    var pad_proof = proof2;
    pad_proof.chunk_index = 3;
    try testing.expect(!Sha3MerkleCommitment.verify_chunk(inflated, 3, &.{}, &pad_proof));

    // Deflated chunk_count (2 instead of 3) must be rejected.
    var deflated = comm;
    deflated.chunk_count = 2;
    try testing.expect(!Sha3MerkleCommitment.verify_chunk(deflated, 0, chunk0, &proof0));

    // Wrong-length chunk_data (shorter than expected on full or final chunk) must be rejected.
    try testing.expect(!Sha3MerkleCommitment.verify_chunk(
        comm,
        0,
        chunk0[0 .. chunk0.len - 1],
        &proof0,
    ));
    try testing.expect(!Sha3MerkleCommitment.verify_chunk(
        comm,
        2,
        chunk2[0 .. chunk2.len - 1],
        &proof2,
    ));
    try testing.expect(!Sha3MerkleCommitment.verify_chunk(comm, 2, chunk0, &proof2));

    // Empty payload (data_length == 0) must reject non-empty chunk_data.
    const empty_comm = try Sha3MerkleCommitment.commit(&.{});
    const empty_proof = try Sha3MerkleCommitment.prove_chunk(&.{}, 0);
    try testing.expect(Sha3MerkleCommitment.verify_chunk(empty_comm, 0, &.{}, &empty_proof));
    try testing.expect(!Sha3MerkleCommitment.verify_chunk(empty_comm, 0, &.{0x00}, &empty_proof));
}

fn fuzz_commitment(_: void, input: []const u8) anyerror!void {
    const comm = try Sha3MerkleCommitment.commit(input);
    try testing.expect(Sha3MerkleCommitment.verify_full(comm, input));
    const proof = try Sha3MerkleCommitment.prove_chunk(input, 0);
    const end = @min(input.len, Sha3MerkleCommitment.chunk_bytes);
    try testing.expect(Sha3MerkleCommitment.verify_chunk(comm, 0, input[0..end], &proof));
}

test "scheme/commitment: fuzz SHA3-256 Merkle commit and chunk proof" {
    try fuzz.run_bytes({}, fuzz_commitment, .{ .input_size_max = 10_000, .iterations = 64 });
}
