//! Composable post-quantum batcher channel builder (Commonware style).
//!
//! Generic over any comptime-validated post-quantum `SignatureScheme` and `CommitmentScheme`:
//!   1. Collects batches into `ChannelOut` and compresses once on `seal`.
//!   2. Computes a post-quantum DA commitment over the compressed payload (`Commitment.commit`).
//!   3. Signs a version-1 `PqChannelEnvelope` with `Signer` under `pq_frame.channel_namespace`.
//!   4. Slices the signed envelope into bounded standard `Frame`s (`0x01 || frame*`).
//!   5. Generates per-chunk PQ DA inclusion proofs (`Commitment.prove_chunk`) so light/stateless
//!      verifiers can sample individual chunks without downloading the entire channel.
//!
//! All buffers are allocated once in `init` from `Config`; `reset` reuses them with zero
//! heap allocations on hot paths.

const std = @import("std");
const assert = std.debug.assert;
const Allocator = std.mem.Allocator;

const channel_root = @import("root.zig");
const scheme = @import("../../common/crypto/scheme/root.zig");
const protocol = @import("../../consensus/protocol/root.zig");
const pq_frame = protocol.pq_frame;
const Prng = @import("../../testing/prng.zig").Prng;

pub const ChannelOut = channel_root.ChannelOut;
pub const ChannelConfig = channel_root.Config;
pub const AddError = channel_root.AddError;
pub const Frame = pq_frame.Frame;
pub const ChannelId = pq_frame.ChannelId;
pub const PqChannelEnvelope = pq_frame.PqChannelEnvelope;

pub const SealError =
    scheme.commitment.Error ||
    pq_frame.SignError ||
    pq_frame.EncodeError ||
    pq_frame.FrameSplitError;

/// Generic composable post-quantum batcher channel builder.
pub fn PqChannelBuilder(comptime Signer: type, comptime Commitment: type) type {
    comptime {
        scheme.signature.validate(Signer);
        scheme.commitment.validate(Commitment);
        assert(Signer.is_post_quantum);
        assert(Signer.algorithm_id.is_post_quantum());
        assert(!Signer.algorithm_id.is_stateful());
        assert(Commitment.is_post_quantum);
        assert(Commitment.commitment_id.is_post_quantum());
        assert(Commitment.Commitment == pq_frame.DaCommitment);
    }

    return struct {
        const Self = @This();

        pub const SignatureScheme = Signer;
        pub const CommitmentScheme = Commitment;
        pub const DaCommitment = Commitment.Commitment;
        pub const DaProof = Commitment.Proof;

        pub const Config = struct {
            l2_chain_id: u64,
            channel: ChannelConfig,
            /// Pre-allocated buffer size for the serialized `PqChannelEnvelope`.
            envelope_bytes_max: u32 = pq_frame.max_envelope_bytes,
            /// Upper bound on frames emitted for a single channel.
            frames_max: u16 = 256,

            pub fn validate(config: Config) void {
                config.channel.validate();
                assert(config.l2_chain_id > 0);
                const min_overhead = pq_frame.envelope_overhead(Signer.algorithm_id);
                assert(config.envelope_bytes_max >= min_overhead);
                assert(config.envelope_bytes_max <= pq_frame.max_envelope_bytes);
                assert(config.frames_max >= 1);
                assert(config.frames_max <= pq_frame.max_reassembly_frames);
            }
        };

        pub const SealedChannel = struct {
            channel_id: ChannelId,
            l2_chain_id: u64,
            da_commitment: DaCommitment,
            envelope_bytes: []const u8,
            compressed_payload: []const u8,
            frame_count: u16,
            chunk_count: u16,
        };

        /// Light-client DA sample proving one chunk of the compressed channel payload.
        pub const ChunkSample = struct {
            channel_id: ChannelId,
            commitment: DaCommitment,
            chunk_index: u16,
            chunk_data: []const u8,
            proof: DaProof,
        };

        config: Config,
        channel_out: ChannelOut,
        envelope_buf: []u8,
        envelope_length: u32,
        frames_buf: []Frame,
        frame_count: u16,
        frame_cursor: u16,
        da_commitment: DaCommitment,
        signature: Signer.Signature,
        state: enum { open, sealed, done },

        pub fn init(allocator: Allocator, config: Config, id: ChannelId) !Self {
            config.validate();
            var channel_out = try ChannelOut.init(allocator, config.channel, id);
            errdefer channel_out.deinit(allocator);

            const envelope_buf = try allocator.alloc(u8, config.envelope_bytes_max);
            errdefer allocator.free(envelope_buf);

            const frames_buf = try allocator.alloc(Frame, config.frames_max);
            errdefer allocator.free(frames_buf);

            assert(envelope_buf.len == config.envelope_bytes_max);
            assert(frames_buf.len == config.frames_max);
            return .{
                .config = config,
                .channel_out = channel_out,
                .envelope_buf = envelope_buf,
                .envelope_length = 0,
                .frames_buf = frames_buf,
                .frame_count = 0,
                .frame_cursor = 0,
                .da_commitment = .{
                    .root = @splat(0),
                    .data_length = 0,
                    .chunk_count = 0,
                },
                .signature = undefined,
                .state = .open,
            };
        }

        pub fn deinit(self: *Self, allocator: Allocator) void {
            assert(self.envelope_buf.len == self.config.envelope_bytes_max);
            assert(self.frames_buf.len == self.config.frames_max);
            self.channel_out.deinit(allocator);
            allocator.free(self.envelope_buf);
            allocator.free(self.frames_buf);
            self.* = undefined;
        }

        /// Reopens the builder under a new `id`, reusing all pre-allocated memory.
        pub fn reset(self: *Self, id: ChannelId) void {
            assert(self.envelope_buf.len == self.config.envelope_bytes_max);
            self.channel_out.reset(id);
            self.envelope_length = 0;
            self.frame_count = 0;
            self.frame_cursor = 0;
            self.da_commitment = .{
                .root = @splat(0),
                .data_length = 0,
                .chunk_count = 0,
            };
            self.state = .open;
            assert(self.state == .open);
        }

        pub fn add_batch(self: *Self, batch: []const u8) AddError!void {
            assert(self.state == .open);
            assert(batch.len > 0);
            try self.channel_out.add_batch(batch);
        }

        pub fn is_full(self: *const Self) bool {
            assert(self.envelope_buf.len == self.config.envelope_bytes_max);
            assert(self.frames_buf.len == self.config.frames_max);
            return self.channel_out.is_full();
        }

        /// Compresses collected batches, commits with `Commitment`, signs `PqChannelEnvelope`
        /// with `Signer`, and slices the envelope into bounded `Frame` chunks.
        pub fn seal(
            self: *Self,
            key_pair: *const Signer.KeyPair,
            noise: ?*const [32]u8,
        ) SealError!SealedChannel {
            assert(self.state == .open);
            assert(self.channel_out.batch_count > 0);

            self.channel_out.close();
            const payload = self.channel_out.compressed();
            const comm = try Commitment.commit(payload);
            const envelope = try pq_frame.sign_envelope(
                Signer,
                self.config.l2_chain_id,
                self.channel_out.id,
                comm,
                payload,
                key_pair,
                noise,
                &self.signature,
            );
            const encoded = try envelope.encode(self.envelope_buf);
            const sliced = try pq_frame.split_envelope_into_frames(
                self.channel_out.id,
                encoded,
                self.config.channel.frame_size_max,
                self.frames_buf,
            );

            self.da_commitment = comm;
            self.envelope_length = @intCast(encoded.len);
            self.frame_count = @intCast(sliced.len);
            self.frame_cursor = 0;
            self.state = .sealed;
            assert(self.frame_count >= 1);
            return .{
                .channel_id = self.channel_out.id,
                .l2_chain_id = self.config.l2_chain_id,
                .da_commitment = comm,
                .envelope_bytes = encoded,
                .compressed_payload = payload,
                .frame_count = self.frame_count,
                .chunk_count = comm.chunk_count,
            };
        }

        pub fn frames_remaining(self: *const Self) u16 {
            assert(self.state != .open);
            assert(self.frame_cursor <= self.frame_count);
            return self.frame_count - self.frame_cursor;
        }

        pub fn frames(self: *const Self) []const Frame {
            assert(self.state != .open);
            assert(self.frame_count <= self.frames_buf.len);
            return self.frames_buf[0..self.frame_count];
        }

        pub fn next_frame(self: *Self) ?Frame {
            if (self.state == .done) return null;
            assert(self.state == .sealed);
            assert(self.frame_cursor < self.frame_count);
            const f = self.frames_buf[self.frame_cursor];
            self.frame_cursor += 1;
            if (self.frame_cursor == self.frame_count) self.state = .done;
            return f;
        }

        /// Encodes a slice of frames as a version-1 L1 batcher tx payload (`0x01 || frame*`).
        pub fn encode_tx_data(
            frame_slice: []const Frame,
            out: []u8,
        ) pq_frame.EncodeError![]u8 {
            assert(frame_slice.len > 0);
            assert(out.len > 0);
            return pq_frame.encode_pq_tx_data(frame_slice, out);
        }

        /// Consumes up to `max_frames_in_tx` remaining frames and packs them into `0x01 || frame*`.
        pub fn encode_next_tx_data(
            self: *Self,
            max_frames_in_tx: u16,
            out: []u8,
        ) pq_frame.EncodeError!?[]u8 {
            assert(max_frames_in_tx >= 1);
            if (self.state == .done) return null;
            assert(self.state == .sealed);

            const start = self.frame_cursor;
            const take: u16 = @min(max_frames_in_tx, self.frame_count - start);
            assert(take >= 1);
            const encoded = try pq_frame.encode_pq_tx_data(
                self.frames_buf[start..][0..take],
                out,
            );
            self.frame_cursor += take;
            if (self.frame_cursor == self.frame_count) self.state = .done;
            return encoded;
        }

        /// Generates a per-chunk PQ DA inclusion proof for stateless light-client sampling.
        pub fn prove_chunk(
            self: *const Self,
            chunk_index: u16,
        ) scheme.commitment.Error!ChunkSample {
            assert(self.state != .open);
            const payload = self.channel_out.compressed();
            const proof = try Commitment.prove_chunk(payload, chunk_index);
            const start = @as(usize, chunk_index) * Commitment.chunk_bytes;
            const end = @min(payload.len, start + Commitment.chunk_bytes);
            assert(start <= end and end <= payload.len);
            return .{
                .channel_id = self.channel_out.id,
                .commitment = self.da_commitment,
                .chunk_index = chunk_index,
                .chunk_data = payload[start..end],
                .proof = proof,
            };
        }

        /// Stateless verifier checking a single sampled chunk against its DA commitment.
        pub fn verify_chunk_sample(sample: *const ChunkSample) bool {
            if (sample.chunk_data.len > Commitment.chunk_bytes) return false;
            if (sample.commitment.chunk_count > Commitment.max_chunks) return false;
            assert(sample.chunk_data.len <= Commitment.chunk_bytes);
            assert(sample.commitment.chunk_count <= Commitment.max_chunks);
            return Commitment.verify_chunk(
                sample.commitment,
                sample.chunk_index,
                sample.chunk_data,
                &sample.proof,
            );
        }

        pub fn encoded_envelope(self: *const Self) []const u8 {
            assert(self.state != .open);
            assert(self.envelope_length <= self.envelope_buf.len);
            return self.envelope_buf[0..self.envelope_length];
        }

        pub fn compressed_payload(self: *const Self) []const u8 {
            assert(self.state != .open);
            const payload = self.channel_out.compressed();
            assert(payload.len == self.da_commitment.data_length);
            return payload;
        }
    };
}

/// CNSA 2.0 NIST Category 5 batcher channel builder (ML-DSA-87 + SHA3-256 Merkle DA).
pub const Cnsa2ChannelBuilder = PqChannelBuilder(
    scheme.signature.MlDsa87,
    scheme.Sha3MerkleCommitment,
);

/// Hybrid defense-in-depth batcher channel builder (Secp256k1+ML-DSA-87 + SHA3-256 Merkle DA).
pub const HybridCnsa2ChannelBuilder = PqChannelBuilder(
    scheme.signature.HybridSecp256k1MlDsa87,
    scheme.Sha3MerkleCommitment,
);

/// Low-bandwidth post-quantum batcher channel builder (ML-DSA-44 + SHA3-256 Merkle DA).
pub const FastPqChannelBuilder = PqChannelBuilder(
    scheme.signature.MlDsa44,
    scheme.Sha3MerkleCommitment,
);

const testing = std.testing;

fn test_builder_roundtrip(comptime Builder: type) !void {
    const S = Builder.SignatureScheme;
    var seed: [S.seed_length]u8 = undefined;
    for (&seed, 0..) |*b, idx| b.* = @truncate(idx *% 29 +% @backingInt(S.algorithm_id));
    const kp = S.keygen_deterministic(&seed);
    const chain_id: u64 = 8453;
    const channel_id: ChannelId = @splat(@backingInt(S.algorithm_id));

    const config: Builder.Config = .{
        .l2_chain_id = chain_id,
        .channel = .{
            .frame_size_max = 1024,
            .target_frames = 4,
            .input_bytes_max = 32 * 1024,
        },
        .envelope_bytes_max = 32 * 1024,
        .frames_max = 64,
    };
    var builder = try Builder.init(testing.allocator, config, channel_id);
    defer builder.deinit(testing.allocator);

    // Build a multi-chunk incompressible payload so DA sampling exercises multiple Merkle chunks.
    var prng = Prng.init(0x5051_4348_0001 ^ @as(u64, @backingInt(S.algorithm_id)));
    var batch: [9000]u8 = undefined;
    prng.fill(&batch);
    try builder.add_batch(&batch);

    const sealed = try builder.seal(&kp, null);
    try testing.expect(sealed.frame_count >= 10);
    try testing.expect(sealed.chunk_count >= 2);
    try testing.expectEqual(sealed.frame_count, builder.frames_remaining());

    // Pack frames into version-1 L1 txs (2 frames per tx), parse back, and reassemble.
    var all_frames: [64]Frame = undefined;
    var total_parsed: usize = 0;
    var tx_bufs: [32][2400]u8 = undefined;
    var tx_count: usize = 0;
    while (try builder.encode_next_tx_data(2, &tx_bufs[tx_count])) |tx_data| {
        try testing.expectEqual(pq_frame.derivation_version_pq, tx_data[0]);
        var tmp: [4]Frame = undefined;
        const parsed = try pq_frame.parse_pq_frames(tx_data, &tmp);
        for (parsed) |f| {
            all_frames[total_parsed] = f;
            total_parsed += 1;
        }
        tx_count += 1;
    }
    try testing.expectEqual(@as(usize, sealed.frame_count), total_parsed);
    try testing.expectEqual(@as(u16, 0), builder.frames_remaining());

    try verify_reassembled_and_samples(
        Builder,
        &builder,
        &kp,
        chain_id,
        channel_id,
        sealed,
        all_frames[0..total_parsed],
    );
}

fn verify_reassembled_and_samples(
    comptime Builder: type,
    builder: *const Builder,
    kp: *const Builder.SignatureScheme.KeyPair,
    chain_id: u64,
    channel_id: ChannelId,
    sealed: Builder.SealedChannel,
    all_frames: []const Frame,
) !void {
    const S = Builder.SignatureScheme;
    var reassembled_buf: [32 * 1024]u8 = undefined;
    const reassembled = try pq_frame.reassemble_envelope_frames(
        channel_id,
        all_frames,
        &reassembled_buf,
    );
    try testing.expectEqualSlices(u8, sealed.envelope_bytes, reassembled);

    const decoded = try PqChannelEnvelope.decode(reassembled);
    const fp = pq_frame.public_key_fingerprint(S.algorithm_id, &kp.public_key);
    try pq_frame.verify_envelope(&decoded, chain_id, &fp);
    try testing.expectEqualSlices(u8, builder.compressed_payload(), decoded.payload);

    var chunk_idx: u16 = 0;
    while (chunk_idx < sealed.chunk_count) : (chunk_idx += 1) {
        const sample = try builder.prove_chunk(chunk_idx);
        try testing.expect(Builder.verify_chunk_sample(&sample));
        var bad_sample = sample;
        if (bad_sample.proof.depth > 0) {
            bad_sample.proof.siblings[0][0] ^= 0x01;
            try testing.expect(!Builder.verify_chunk_sample(&bad_sample));
        }
    }
}

test "pq_channel: Cnsa2, HybridCnsa2, and FastPq builders seal, frame, and prove DA chunks" {
    try test_builder_roundtrip(Cnsa2ChannelBuilder);
    try test_builder_roundtrip(HybridCnsa2ChannelBuilder);
    try test_builder_roundtrip(FastPqChannelBuilder);
}

test "pq_channel: reset reuses buffers across channels without reallocating" {
    const S = FastPqChannelBuilder.SignatureScheme;
    const seed: [S.seed_length]u8 = @splat(0x21);
    const kp = S.keygen_deterministic(&seed);
    const config: FastPqChannelBuilder.Config = .{
        .l2_chain_id = 8453,
        .channel = .{
            .frame_size_max = 1024,
            .target_frames = 2,
            .input_bytes_max = 8192,
        },
        .envelope_bytes_max = 16 * 1024,
        .frames_max = 32,
    };
    var builder = try FastPqChannelBuilder.init(testing.allocator, config, @splat(0x01));
    defer builder.deinit(testing.allocator);

    const fp = pq_frame.public_key_fingerprint(S.algorithm_id, &kp.public_key);
    for (0..3) |round| {
        const cid: ChannelId = @splat(@intCast(round + 1));
        if (round > 0) builder.reset(cid);
        try builder.add_batch("batcher-channel-reuse-test-payload-0123456789");
        const sealed = try builder.seal(&kp, null);
        const decoded = try PqChannelEnvelope.decode(sealed.envelope_bytes);
        try pq_frame.verify_envelope(&decoded, 8453, &fp);
        try testing.expectEqualSlices(u8, &cid, &decoded.channel_id);
        const sample = try builder.prove_chunk(0);
        try testing.expect(FastPqChannelBuilder.verify_chunk_sample(&sample));
    }
}

test "pq_channel: verify_chunk_sample rejects oversized chunk_data and inflated chunk_count" {
    var oversized_chunk: [scheme.Sha3MerkleCommitment.chunk_bytes + 1]u8 = @splat(0xab);
    const empty_proof: FastPqChannelBuilder.DaProof = .{ .chunk_index = 0, .depth = 0 };
    const valid_commitment: FastPqChannelBuilder.DaCommitment = .{
        .root = @splat(0x11),
        .data_length = 64,
        .chunk_count = 1,
    };

    // Oversized chunk_data (> 4096 bytes) must return false without panicking.
    const oversized_sample: FastPqChannelBuilder.ChunkSample = .{
        .channel_id = @splat(0x01),
        .commitment = valid_commitment,
        .chunk_index = 0,
        .chunk_data = &oversized_chunk,
        .proof = empty_proof,
    };
    try testing.expect(!FastPqChannelBuilder.verify_chunk_sample(&oversized_sample));

    // Inflated chunk_count = 999 (> Commitment.max_chunks) must return false without panicking.
    var inflated_commitment = valid_commitment;
    inflated_commitment.chunk_count = 999;
    const inflated_sample: FastPqChannelBuilder.ChunkSample = .{
        .channel_id = @splat(0x02),
        .commitment = inflated_commitment,
        .chunk_index = 0,
        .chunk_data = oversized_chunk[0..64],
        .proof = empty_proof,
    };
    try testing.expect(!FastPqChannelBuilder.verify_chunk_sample(&inflated_sample));

    // Both oversized chunk_data and inflated chunk_count together must also return false cleanly.
    const both_bad_sample: FastPqChannelBuilder.ChunkSample = .{
        .channel_id = @splat(0x03),
        .commitment = inflated_commitment,
        .chunk_index = 0,
        .chunk_data = &oversized_chunk,
        .proof = empty_proof,
    };
    try testing.expect(!FastPqChannelBuilder.verify_chunk_sample(&both_bad_sample));
}
