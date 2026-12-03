//! Post-quantum consensus derivation batcher authenticator and Quantum-Adversary DST.
//!
//! Enforces cryptographic agility and post-quantum batcher authentication on L1 submissions:
//!   - `Policy.off`: legacy classical `v0` derivation (requires `classical_sender_matches`).
//!   - `Policy.hybrid`: accepts authenticated classical `v0` OR PQ `v1` submissions.
//!   - `Policy.require`: rejects ALL classical `v0` submissions even when the L1 classical
//!     secp256k1 sender matches (`rejected_classical_downgrade`), requiring a valid PQ
//!     `PqChannelEnvelope` signature from an authorized PQ batcher key fingerprint, matching
//!     `l2_chain_id`, non-replay `channel_id`, and valid SHA3-256 binary Merkle DA commitment.
//!
//! All scratch and multi-frame reassembly buffers are allocated once in `init` from `Config`;
//! hot-path submission verification performs zero heap allocations.

const std = @import("std");
const assert = std.debug.assert;
const Allocator = std.mem.Allocator;

const protocol = @import("../protocol/root.zig");
const frame = protocol.frame;
const pq_frame = protocol.pq_frame;
const scheme = @import("../../common/crypto/scheme/root.zig");
const shake = @import("../../common/crypto/pq/shake.zig");
const pq_channel = @import("../../batcher/channel/pq_channel.zig");
const Prng = @import("../../testing/prng.zig").Prng;
const fuzz = @import("../../testing/fuzz.zig");

pub const Frame = frame.Frame;
pub const ChannelId = frame.ChannelId;
pub const AlgorithmId = scheme.AlgorithmId;
pub const Sha3MerkleCommitment = scheme.Sha3MerkleCommitment;
pub const DaCommitment = pq_frame.DaCommitment;
pub const PqChannelEnvelope = pq_frame.PqChannelEnvelope;

pub const max_authorized_keys: u8 = 4;
pub const seen_channels_capacity: usize = 256;

comptime {
    assert(max_authorized_keys == 4);
    assert(seen_channels_capacity == 256);
    assert(std.math.isPowerOfTwo(seen_channels_capacity));
}

pub const Policy = enum(u8) {
    off = 0,
    hybrid = 1,
    require = 2,
};

pub const KeyError = error{
    KeyRingFull,
    KeyNotFound,
    CannotRevokeLastKey,
};

pub const AcceptedClassical = struct {
    frame_count: u16,
};

pub const AcceptedPq = struct {
    channel_id: ChannelId,
    alg_id: AlgorithmId,
    batcher_fingerprint: [32]u8,
    da_commitment: DaCommitment,
    payload_length: u32,
    /// Borrowed view into the authenticator's verified buffer (valid until next call).
    payload: []const u8,
};

pub const PendingFrames = struct {
    channel_id: ChannelId,
    frames_received: u16,
};

pub const Outcome = union(enum) {
    accepted_classical: AcceptedClassical,
    accepted_pq: AcceptedPq,
    pending_frames: PendingFrames,
    rejected_empty,
    rejected_unsupported_version,
    rejected_classical_unauthorized,
    rejected_classical_downgrade,
    rejected_malformed,
    rejected_chain_id_mismatch,
    rejected_unauthorized_batcher,
    rejected_invalid_signature,
    rejected_invalid_commitment,
    rejected_replay,
};

pub const Config = struct {
    l2_chain_id: u64,
    policy: Policy = .off,
    initial_batcher_fingerprints: []const [32]u8 = &.{},
    max_pending_channels: u16 = 8,
    max_envelope_bytes: u32 = pq_frame.max_envelope_bytes,
    max_frames_per_channel: u16 = 64,

    pub fn validate(config: Config) void {
        assert(config.l2_chain_id > 0);
        assert(config.initial_batcher_fingerprints.len <= max_authorized_keys);
        if (config.policy == .require) {
            assert(config.initial_batcher_fingerprints.len >= 1);
        }
        assert(config.max_pending_channels >= 1);
        assert(config.max_envelope_bytes >= pq_frame.fixed_overhead);
        assert(config.max_envelope_bytes <= pq_frame.max_envelope_bytes);
        assert(config.max_frames_per_channel >= 1);
        assert(config.max_frames_per_channel <= pq_frame.max_reassembly_frames);
    }
};

const PendingSlot = struct {
    active: bool = false,
    id: ChannelId = @splat(0),
    seq: u64 = 0,
    closed: bool = false,
    last_frame_number: u16 = 0,
    max_seen_number: u16 = 0,
    frame_count: u16 = 0,
    data_offset: u32 = 0,
};

/// Derivation-side PQ batcher submission authenticator with zero-downtime key rotation,
/// bounded replay guard, and static-memory multi-frame reassembly.
pub const PqBatchAuthenticator = struct {
    config: Config,
    l2_chain_id: u64,
    policy: Policy,
    authorized_keys: [max_authorized_keys][32]u8,
    authorized_key_count: u8,
    seen_channels: [seen_channels_capacity]ChannelId,
    seen_count: u16,
    seen_cursor: u8,
    next_slot_seq: u64,
    pending_slots: []PendingSlot,
    pending_data: []u8,
    pending_present: []bool,
    pending_offsets: []u32,
    pending_lengths: []u32,
    verified_buf: []u8,
    frame_scratch: []Frame,

    pub fn init(allocator: Allocator, config: Config) !PqBatchAuthenticator {
        config.validate();
        const slot_count: usize = config.max_pending_channels;
        const frames_cap: usize = config.max_frames_per_channel;
        const env_cap: usize = config.max_envelope_bytes;

        const pending_slots = try allocator.alloc(PendingSlot, slot_count);
        errdefer allocator.free(pending_slots);
        @memset(pending_slots, .{});

        const pending_data = try allocator.alloc(u8, slot_count * env_cap);
        errdefer allocator.free(pending_data);

        const pending_present = try allocator.alloc(bool, slot_count * frames_cap);
        errdefer allocator.free(pending_present);
        @memset(pending_present, false);

        const pending_offsets = try allocator.alloc(u32, slot_count * frames_cap);
        errdefer allocator.free(pending_offsets);

        const pending_lengths = try allocator.alloc(u32, slot_count * frames_cap);
        errdefer allocator.free(pending_lengths);

        const verified_buf = try allocator.alloc(u8, env_cap);
        errdefer allocator.free(verified_buf);

        const frame_scratch = try allocator.alloc(Frame, frames_cap);
        errdefer allocator.free(frame_scratch);

        var auth: PqBatchAuthenticator = .{
            .config = config,
            .l2_chain_id = config.l2_chain_id,
            .policy = config.policy,
            .authorized_keys = @splat(@splat(0)),
            .authorized_key_count = 0,
            .seen_channels = @splat(@splat(0)),
            .seen_count = 0,
            .seen_cursor = 0,
            .next_slot_seq = 0,
            .pending_slots = pending_slots,
            .pending_data = pending_data,
            .pending_present = pending_present,
            .pending_offsets = pending_offsets,
            .pending_lengths = pending_lengths,
            .verified_buf = verified_buf,
            .frame_scratch = frame_scratch,
        };
        for (config.initial_batcher_fingerprints) |fp| {
            auth.rotate_batcher_key(fp) catch unreachable; // Validated by config.validate().
        }
        assert(auth.authorized_key_count <= max_authorized_keys);
        assert(auth.pending_slots.len == config.max_pending_channels);
        return auth;
    }

    pub fn deinit(self: *PqBatchAuthenticator, allocator: Allocator) void {
        assert(self.pending_slots.len == self.config.max_pending_channels);
        assert(self.verified_buf.len == self.config.max_envelope_bytes);
        allocator.free(self.pending_slots);
        allocator.free(self.pending_data);
        allocator.free(self.pending_present);
        allocator.free(self.pending_offsets);
        allocator.free(self.pending_lengths);
        allocator.free(self.verified_buf);
        allocator.free(self.frame_scratch);
        self.* = undefined;
    }

    /// Adds a new authorized PQ batcher public-key fingerprint for zero-downtime key rotation.
    pub fn rotate_batcher_key(self: *PqBatchAuthenticator, new_fingerprint: [32]u8) KeyError!void {
        assert(self.authorized_key_count <= max_authorized_keys);
        if (self.is_authorized_fingerprint(new_fingerprint)) return;
        if (self.authorized_key_count >= max_authorized_keys) return error.KeyRingFull;
        self.authorized_keys[self.authorized_key_count] = new_fingerprint;
        self.authorized_key_count += 1;
        assert(self.authorized_key_count <= max_authorized_keys);
    }

    /// Revokes an authorized PQ batcher key fingerprint after rotation completes.
    pub fn revoke_batcher_key(self: *PqBatchAuthenticator, old_fingerprint: [32]u8) KeyError!void {
        assert(self.authorized_key_count <= max_authorized_keys);
        var idx: u8 = 0;
        while (idx < self.authorized_key_count) : (idx += 1) {
            if (std.crypto.timing_safe.eql([32]u8, self.authorized_keys[idx], old_fingerprint)) {
                if (self.policy == .require and self.authorized_key_count <= 1) {
                    return error.CannotRevokeLastKey;
                }
                const last = self.authorized_key_count - 1;
                self.authorized_keys[idx] = self.authorized_keys[last];
                self.authorized_keys[last] = @splat(0);
                self.authorized_key_count = last;
                assert(!self.is_authorized_fingerprint(old_fingerprint));
                return;
            }
        }
        return error.KeyNotFound;
    }

    pub fn is_authorized_fingerprint(self: *const PqBatchAuthenticator, fp: [32]u8) bool {
        assert(self.authorized_key_count <= max_authorized_keys);
        var found = false;
        var idx: u8 = 0;
        while (idx < self.authorized_key_count) : (idx += 1) {
            if (std.crypto.timing_safe.eql([32]u8, self.authorized_keys[idx], fp)) {
                found = true;
            }
        }
        assert(idx == self.authorized_key_count);
        return found;
    }

    pub fn has_seen_channel(self: *const PqBatchAuthenticator, channel_id: ChannelId) bool {
        assert(self.seen_count <= seen_channels_capacity);
        var idx: u16 = 0;
        while (idx < self.seen_count) : (idx += 1) {
            if (std.mem.eql(u8, &self.seen_channels[idx], &channel_id)) return true;
        }
        assert(idx == self.seen_count);
        return false;
    }

    fn record_seen_channel(self: *PqBatchAuthenticator, channel_id: ChannelId) void {
        assert(self.seen_count <= seen_channels_capacity);
        self.seen_channels[self.seen_cursor] = channel_id;
        self.seen_cursor = self.seen_cursor +% 1;
        if (self.seen_count < seen_channels_capacity) {
            self.seen_count += 1;
        }
        assert(self.seen_count <= seen_channels_capacity);
    }

    /// Authenticates one raw L1 batcher submission payload (`0x00 || frame*` or `0x01 || frame*`).
    pub fn authenticate_submission(
        self: *PqBatchAuthenticator,
        raw_tx_data: []const u8,
        classical_sender_matches: bool,
    ) Outcome {
        assert(self.authorized_key_count <= max_authorized_keys);
        if (raw_tx_data.len == 0) return .rejected_empty;
        const version = raw_tx_data[0];
        assert(self.verified_buf.len == self.config.max_envelope_bytes);
        return switch (version) {
            frame.derivation_version_0 => self.authenticate_classical(
                raw_tx_data,
                classical_sender_matches,
            ),
            pq_frame.derivation_version_pq => self.authenticate_pq_submission(raw_tx_data),
            else => .rejected_unsupported_version,
        };
    }

    /// Authenticates a raw, already-reassembled `PqChannelEnvelope` byte slice directly.
    pub fn authenticate_envelope(
        self: *PqBatchAuthenticator,
        encoded_envelope: []const u8,
    ) Outcome {
        assert(self.authorized_key_count <= max_authorized_keys);
        if (self.policy == .off) return .rejected_unsupported_version;
        if (encoded_envelope.len == 0) return .rejected_empty;
        if (encoded_envelope.len > self.verified_buf.len) return .rejected_malformed;
        @memcpy(self.verified_buf[0..encoded_envelope.len], encoded_envelope);
        assert(self.verified_buf[0] == encoded_envelope[0]);
        return self.verify_and_record_envelope(null, self.verified_buf[0..encoded_envelope.len]);
    }

    fn authenticate_classical(
        self: *PqBatchAuthenticator,
        raw_tx_data: []const u8,
        classical_sender_matches: bool,
    ) Outcome {
        assert(raw_tx_data.len > 0 and raw_tx_data[0] == frame.derivation_version_0);
        if (self.policy == .require) return .rejected_classical_downgrade;
        if (!classical_sender_matches) return .rejected_classical_unauthorized;
        const parsed = frame.parse_frames(raw_tx_data, self.frame_scratch) catch {
            return .rejected_malformed;
        };
        assert(parsed.len > 0);
        return .{ .accepted_classical = .{ .frame_count = @intCast(parsed.len) } };
    }

    fn authenticate_pq_submission(
        self: *PqBatchAuthenticator,
        raw_tx_data: []const u8,
    ) Outcome {
        assert(raw_tx_data.len > 0 and raw_tx_data[0] == pq_frame.derivation_version_pq);
        if (self.policy == .off) return .rejected_unsupported_version;

        const parsed = pq_frame.parse_pq_frames(raw_tx_data, self.frame_scratch) catch {
            return .rejected_malformed;
        };
        assert(parsed.len > 0);
        const channel_id = parsed[0].id;
        for (parsed[1..]) |f| {
            if (!std.mem.eql(u8, &f.id, &channel_id)) return .rejected_malformed;
        }
        if (self.has_seen_channel(channel_id)) return .rejected_replay;

        // Fast path: single-frame complete channel requires no pending slot.
        if (parsed.len == 1 and parsed[0].number == 0 and parsed[0].is_last) {
            const data = parsed[0].data;
            if (data.len > self.verified_buf.len) return .rejected_malformed;
            @memcpy(self.verified_buf[0..data.len], data);
            return self.verify_and_record_envelope(channel_id, self.verified_buf[0..data.len]);
        }
        return self.ingest_pending_frames(channel_id, parsed);
    }

    fn acquire_slot(self: *PqBatchAuthenticator, channel_id: ChannelId) usize {
        assert(self.pending_slots.len == self.config.max_pending_channels);
        var free_idx: ?usize = null;
        var oldest_idx: usize = 0;
        var oldest_seq: u64 = std.math.maxInt(u64);

        for (self.pending_slots, 0..) |*slot, i| {
            if (slot.active) {
                if (std.mem.eql(u8, &slot.id, &channel_id)) return i;
                if (slot.seq < oldest_seq) {
                    oldest_seq = slot.seq;
                    oldest_idx = i;
                }
            } else if (free_idx == null) {
                free_idx = i;
            }
        }
        const chosen = free_idx orelse oldest_idx;
        self.clear_slot(chosen);
        self.next_slot_seq += 1;
        self.pending_slots[chosen] = .{
            .active = true,
            .id = channel_id,
            .seq = self.next_slot_seq,
        };
        assert(self.pending_slots[chosen].active);
        return chosen;
    }

    fn clear_slot(self: *PqBatchAuthenticator, slot_idx: usize) void {
        assert(slot_idx < self.pending_slots.len);
        const frames_cap: usize = self.config.max_frames_per_channel;
        const present_start = slot_idx * frames_cap;
        @memset(self.pending_present[present_start..][0..frames_cap], false);
        self.pending_slots[slot_idx] = .{};
        assert(!self.pending_slots[slot_idx].active);
    }

    fn ingest_pending_frames(
        self: *PqBatchAuthenticator,
        channel_id: ChannelId,
        parsed: []const Frame,
    ) Outcome {
        assert(parsed.len > 0);
        const slot_idx = self.acquire_slot(channel_id);
        const slot = &self.pending_slots[slot_idx];
        const frames_cap: usize = self.config.max_frames_per_channel;
        const env_cap: usize = self.config.max_envelope_bytes;
        const present = self.pending_present[slot_idx * frames_cap ..][0..frames_cap];
        const offsets = self.pending_offsets[slot_idx * frames_cap ..][0..frames_cap];
        const lengths = self.pending_lengths[slot_idx * frames_cap ..][0..frames_cap];
        const data_buf = self.pending_data[slot_idx * env_cap ..][0..env_cap];

        for (parsed) |f| {
            if (f.number >= frames_cap or present[f.number]) {
                self.clear_slot(slot_idx);
                return .rejected_malformed;
            }
            if ((f.is_last and slot.closed) or
                (slot.closed and f.number >= slot.last_frame_number) or
                (f.is_last and slot.frame_count > 0 and slot.max_seen_number > f.number) or
                f.data.len > env_cap - slot.data_offset)
            {
                self.clear_slot(slot_idx);
                return .rejected_malformed;
            }
            @memcpy(data_buf[slot.data_offset..][0..f.data.len], f.data);
            present[f.number] = true;
            offsets[f.number] = slot.data_offset;
            lengths[f.number] = @intCast(f.data.len);
            slot.data_offset += @intCast(f.data.len);
            slot.frame_count += 1;
            if (f.number > slot.max_seen_number) slot.max_seen_number = f.number;
            if (f.is_last) {
                slot.closed = true;
                slot.last_frame_number = f.number;
            }
        }
        assert(slot.frame_count <= frames_cap);

        if (!slot.closed or slot.frame_count != @as(u16, slot.last_frame_number) + 1) {
            return .{ .pending_frames = .{
                .channel_id = channel_id,
                .frames_received = slot.frame_count,
            } };
        }
        return self.finalize_pending_slot(slot_idx, channel_id);
    }

    fn finalize_pending_slot(
        self: *PqBatchAuthenticator,
        slot_idx: usize,
        channel_id: ChannelId,
    ) Outcome {
        assert(slot_idx < self.pending_slots.len);
        const slot = &self.pending_slots[slot_idx];
        assert(slot.closed and slot.frame_count == @as(u16, slot.last_frame_number) + 1);

        const frames_cap: usize = self.config.max_frames_per_channel;
        const env_cap: usize = self.config.max_envelope_bytes;
        const present = self.pending_present[slot_idx * frames_cap ..][0..frames_cap];
        const offsets = self.pending_offsets[slot_idx * frames_cap ..][0..frames_cap];
        const lengths = self.pending_lengths[slot_idx * frames_cap ..][0..frames_cap];
        const data_buf = self.pending_data[slot_idx * env_cap ..][0..env_cap];

        var out_len: usize = 0;
        var num: u32 = 0;
        while (num <= slot.last_frame_number) : (num += 1) {
            assert(present[num]);
            const off = offsets[num];
            const len = lengths[num];
            if (len > self.verified_buf.len - out_len) {
                self.clear_slot(slot_idx);
                return .rejected_malformed;
            }
            @memcpy(self.verified_buf[out_len..][0..len], data_buf[off..][0..len]);
            out_len += len;
        }
        self.clear_slot(slot_idx);
        return self.verify_and_record_envelope(channel_id, self.verified_buf[0..out_len]);
    }

    fn verify_and_record_envelope(
        self: *PqBatchAuthenticator,
        outer_channel_id: ?ChannelId,
        encoded: []const u8,
    ) Outcome {
        assert(encoded.len <= self.verified_buf.len);
        const env = pq_frame.PqChannelEnvelope.decode(encoded) catch |err| {
            return switch (err) {
                error.UnsupportedVersion => .rejected_unsupported_version,
                error.NonPostQuantumAlgorithm => .rejected_invalid_signature,
                error.NonPostQuantumCommitment => .rejected_invalid_commitment,
                else => .rejected_malformed,
            };
        };
        if (outer_channel_id) |outer_id| {
            if (!std.mem.eql(u8, &outer_id, &env.channel_id)) return .rejected_malformed;
        }
        if (env.l2_chain_id != self.l2_chain_id) return .rejected_chain_id_mismatch;
        if (self.has_seen_channel(env.channel_id)) return .rejected_replay;

        const fp = pq_frame.public_key_fingerprint(env.public_key);
        if (!self.is_authorized_fingerprint(fp)) return .rejected_unauthorized_batcher;

        pq_frame.verify_envelope(&env, self.l2_chain_id, &fp) catch |err| {
            return switch (err) {
                error.UnsupportedVersion => .rejected_unsupported_version,
                error.ChainIdMismatch => .rejected_chain_id_mismatch,
                error.UnauthorizedBatcher => .rejected_unauthorized_batcher,
                error.InvalidCommitment,
                error.NonPostQuantumCommitment,
                => .rejected_invalid_commitment,
                error.InvalidPublicKey,
                error.InvalidSignature,
                error.NonPostQuantumAlgorithm,
                => .rejected_invalid_signature,
            };
        };

        self.record_seen_channel(env.channel_id);
        assert(self.has_seen_channel(env.channel_id));
        return .{ .accepted_pq = .{
            .channel_id = env.channel_id,
            .alg_id = env.alg_id,
            .batcher_fingerprint = fp,
            .da_commitment = env.da_commitment,
            .payload_length = @intCast(env.payload.len),
            .payload = env.payload,
        } };
    }
};

// ============================================================================
// Tests & Quantum-Adversary Batcher/Derivation DST
// ============================================================================

const testing = std.testing;
const MlDsa87 = scheme.signature.MlDsa87;
const Hybrid87 = scheme.signature.HybridSecp256k1MlDsa87;
const MlDsa44 = scheme.signature.MlDsa44;

const DstMetrics = struct {
    honest_submitted: u32 = 0,
    honest_accepted: u32 = 0,
    forged_attempted: u32 = 0,
    forged_accepted: u32 = 0,
    rejected_downgrade: u32 = 0,
    rejected_unauthorized: u32 = 0,
    rejected_replay: u32 = 0,
    rejected_chain_id: u32 = 0,
    rejected_corrupted: u32 = 0,
    dropped_or_truncated_rejected: u32 = 0,
    transcript_digest: [32]u8 = @splat(0),
};

fn shuffle_indices(prng: *Prng, order: []usize) void {
    for (order, 0..) |*slot, i| slot.* = i;
    var i: usize = order.len;
    while (i > 1) {
        i -= 1;
        const j: usize = @intCast(prng.below(i + 1));
        const tmp = order[i];
        order[i] = order[j];
        order[j] = tmp;
    }
}

const DstRunCtx = struct {
    allocator: Allocator,
    auth: *PqBatchAuthenticator,
    chain_id: u64,
    prng: *Prng,
    transcript: *shake.Sha3_256.Hasher,
    metrics: *DstMetrics,
    replay_buf: [1400]u8 = undefined,
    replay_len: usize = 0,
};

fn submit_honest_era(
    comptime Builder: type,
    ctx: *DstRunCtx,
    kp: *const Builder.SignatureScheme.KeyPair,
) !void {
    var channel_id: ChannelId = undefined;
    ctx.prng.fill(&channel_id);
    ctx.metrics.honest_submitted += 1;
    const cfg: Builder.Config = .{
        .l2_chain_id = ctx.chain_id,
        .channel = .{ .frame_size_max = 1200, .target_frames = 3, .input_bytes_max = 16 * 1024 },
        .envelope_bytes_max = 24 * 1024,
        .frames_max = 48,
    };
    var builder = try Builder.init(ctx.allocator, cfg, channel_id);
    defer builder.deinit(ctx.allocator);
    var raw_batch: [4200]u8 = undefined;
    ctx.prng.fill(&raw_batch);
    try builder.add_batch(&raw_batch);
    const sealed = try builder.seal(kp, null);
    const sample_idx: u16 = @intCast(ctx.prng.below(sealed.chunk_count));
    const sample = try builder.prove_chunk(sample_idx);
    try testing.expect(Builder.verify_chunk_sample(&sample));

    const frame_slice = builder.frames();
    var order: [48]usize = undefined;
    shuffle_indices(ctx.prng, order[0..frame_slice.len]);
    var tx_buf: [1400]u8 = undefined;
    for (0..frame_slice.len) |step| {
        const single = frame_slice[order[step] .. order[step] + 1];
        const tx_data = try Builder.encode_tx_data(single, &tx_buf);
        if (step == 0) {
            @memcpy(ctx.replay_buf[0..tx_data.len], tx_data);
            ctx.replay_len = tx_data.len;
        }
        const outcome = ctx.auth.authenticate_submission(tx_data, ctx.prng.chance(1, 2));
        if (step + 1 < frame_slice.len) {
            try testing.expect(outcome == .pending_frames);
        } else {
            const acc = switch (outcome) {
                .accepted_pq => |v| v,
                else => return error.UnexpectedReject,
            };
            try testing.expectEqualSlices(u8, &channel_id, &acc.channel_id);
            try testing.expectEqual(Builder.SignatureScheme.algorithm_id, acc.alg_id);
            try testing.expectEqualSlices(u8, sealed.compressed_payload, acc.payload);
            ctx.transcript.update(&acc.channel_id);
            ctx.transcript.update(&acc.da_commitment.root);
            ctx.metrics.honest_accepted += 1;
        }
    }
}

fn encode_single_frame_pq_tx(
    comptime S: type,
    chain_id: u64,
    channel_id: ChannelId,
    payload: []const u8,
    kp: *const S.KeyPair,
    env_buf: []u8,
    tx_buf: []u8,
) ![]u8 {
    const da = try Sha3MerkleCommitment.commit(payload);
    var sig: S.Signature = undefined;
    const env = try pq_frame.sign_envelope(S, chain_id, channel_id, da, payload, kp, null, &sig);
    const encoded = try env.encode(env_buf);
    const single: Frame = .{ .id = channel_id, .number = 0, .data = encoded, .is_last = true };
    return pq_frame.encode_pq_tx_data(&[_]Frame{single}, tx_buf);
}

fn attack_downgrade_wrong_key_and_replay(
    ctx: *DstRunCtx,
    adversary_kp: *const MlDsa44.KeyPair,
    revoked_kp: *const MlDsa87.KeyPair,
) !void {
    // (a) Classical v0 forged batch signed by the REAL L1 secp256k1 batcher address.
    var v0_buf: [128]u8 = undefined;
    v0_buf[0] = frame.derivation_version_0;
    const v0_f: Frame = .{ .id = @splat(0xaa), .number = 0, .data = "forged-v0", .is_last = true };
    const v0_len = 1 + v0_f.encode(v0_buf[1..]).len;
    ctx.metrics.forged_attempted += 1;
    try testing.expectEqual(
        Outcome.rejected_classical_downgrade,
        ctx.auth.authenticate_submission(v0_buf[0..v0_len], true),
    );
    ctx.metrics.rejected_downgrade += 1;

    // (b) v1 forged channel with valid SHA3-256 Merkle DA commitment + wrong PQ key.
    var env_buf: [12 * 1024]u8 = undefined;
    var tx_buf: [13 * 1024]u8 = undefined;
    var adv_cid: ChannelId = undefined;
    ctx.prng.fill(&adv_cid);
    const adv_tx = try encode_single_frame_pq_tx(
        MlDsa44,
        ctx.chain_id,
        adv_cid,
        "adversary-valid-da-wrong-pq-key",
        adversary_kp,
        &env_buf,
        &tx_buf,
    );
    ctx.metrics.forged_attempted += 1;
    try testing.expectEqual(
        Outcome.rejected_unauthorized_batcher,
        ctx.auth.authenticate_submission(adv_tx, true),
    );
    ctx.metrics.rejected_unauthorized += 1;

    // (c) v1 replay of an honest channel's L1 tx.
    ctx.metrics.forged_attempted += 1;
    try testing.expectEqual(
        Outcome.rejected_replay,
        ctx.auth.authenticate_submission(ctx.replay_buf[0..ctx.replay_len], true),
    );
    ctx.metrics.rejected_replay += 1;

    // (f) Revoked key submission (old MlDsa87 key after rotation + revocation).
    var rev_cid: ChannelId = undefined;
    ctx.prng.fill(&rev_cid);
    const rev_tx = try encode_single_frame_pq_tx(
        MlDsa87,
        ctx.chain_id,
        rev_cid,
        "stale-revoked-key-batch",
        revoked_kp,
        &env_buf,
        &tx_buf,
    );
    ctx.metrics.forged_attempted += 1;
    try testing.expectEqual(
        Outcome.rejected_unauthorized_batcher,
        ctx.auth.authenticate_submission(rev_tx, true),
    );
    ctx.metrics.rejected_unauthorized += 1;
}

fn attack_cross_chain_and_corruption(
    ctx: *DstRunCtx,
    honest_kp: *const MlDsa44.KeyPair,
) !void {
    var env_buf: [8192]u8 = undefined;
    var tx_buf: [9000]u8 = undefined;
    // (d) v1 cross-chain replay (honest PQ key signs valid channel for chain_id + 1).
    var xchain_cid: ChannelId = undefined;
    ctx.prng.fill(&xchain_cid);
    const x_tx = try encode_single_frame_pq_tx(
        MlDsa44,
        ctx.chain_id + 1,
        xchain_cid,
        "honest-channel-signed-for-sibling-chain",
        honest_kp,
        &env_buf,
        &tx_buf,
    );
    ctx.metrics.forged_attempted += 1;
    try testing.expectEqual(
        Outcome.rejected_chain_id_mismatch,
        ctx.auth.authenticate_submission(x_tx, true),
    );
    ctx.metrics.rejected_chain_id += 1;

    // (e) 1-bit flipped payload byte AND corrupted DA commitment on honest signed envelope.
    var bad_cid: ChannelId = undefined;
    ctx.prng.fill(&bad_cid);
    const payload = "honest-payload-subject-to-bitflip-tampering";
    const da = try Sha3MerkleCommitment.commit(payload);
    var sig: MlDsa44.Signature = undefined;
    const env = try pq_frame.sign_envelope(
        MlDsa44,
        ctx.chain_id,
        bad_cid,
        da,
        payload,
        honest_kp,
        null,
        &sig,
    );
    const encoded = try env.encode(&env_buf);
    var flip_buf: [8192]u8 = undefined;
    const flipped = flip_buf[0..encoded.len];
    @memcpy(flipped, encoded);
    flipped[encoded.len - 1] ^= 0x01;
    const f_flip: Frame = .{ .id = bad_cid, .number = 0, .data = flipped, .is_last = true };
    const flip_tx = try pq_frame.encode_pq_tx_data(&[_]Frame{f_flip}, &tx_buf);
    ctx.metrics.forged_attempted += 1;
    try testing.expectEqual(
        Outcome.rejected_invalid_commitment,
        ctx.auth.authenticate_submission(flip_tx, true),
    );
    ctx.metrics.rejected_corrupted += 1;

    @memcpy(flipped, encoded);
    flipped[26] ^= 0x01;
    const comm_tx = try pq_frame.encode_pq_tx_data(&[_]Frame{f_flip}, &tx_buf);
    ctx.metrics.forged_attempted += 1;
    try testing.expectEqual(
        Outcome.rejected_invalid_signature,
        ctx.auth.authenticate_submission(comm_tx, true),
    );
    ctx.metrics.rejected_corrupted += 1;
}

fn inject_network_faults(
    auth: *PqBatchAuthenticator,
    kp: *const MlDsa44.KeyPair,
    chain_id: u64,
    prng: *Prng,
    metrics: *DstMetrics,
) !void {
    // 1. Frame drop: send only frame 0 of a 2-frame channel -> stays pending, never accepted.
    var drop_cid: ChannelId = undefined;
    prng.fill(&drop_cid);
    const drop_frame: Frame = .{
        .id = drop_cid,
        .number = 0,
        .data = "partial-envelope-frame-zero",
        .is_last = false,
    };
    var tx_buf: [8192]u8 = undefined;
    const drop_tx = try pq_frame.encode_pq_tx_data(&[_]Frame{drop_frame}, &tx_buf);
    const o_drop = auth.authenticate_submission(drop_tx, true);
    try testing.expect(o_drop == .pending_frames);
    metrics.dropped_or_truncated_rejected += 1;

    // 2. Channel truncation: truncate a valid signed envelope inside a closing frame -> malformed.
    var trunc_cid: ChannelId = undefined;
    prng.fill(&trunc_cid);
    const payload = "truncated-channel-payload";
    const da = try Sha3MerkleCommitment.commit(payload);
    var sig: MlDsa44.Signature = undefined;
    const env = try pq_frame.sign_envelope(
        MlDsa44,
        chain_id,
        trunc_cid,
        da,
        payload,
        kp,
        null,
        &sig,
    );
    var env_buf: [8192]u8 = undefined;
    const encoded = try env.encode(&env_buf);
    const cut: usize = @intCast(prng.range(1, encoded.len - 1));
    const trunc_frame: Frame = .{
        .id = trunc_cid,
        .number = 0,
        .data = encoded[0..cut],
        .is_last = true,
    };
    const trunc_tx = try pq_frame.encode_pq_tx_data(&[_]Frame{trunc_frame}, &tx_buf);
    const o_trunc = auth.authenticate_submission(trunc_tx, true);
    try testing.expect(o_trunc != .accepted_pq and o_trunc != .accepted_classical);
    metrics.dropped_or_truncated_rejected += 1;
}

fn run_dst_seed(allocator: Allocator, seed: u64) !DstMetrics {
    var prng = Prng.init(seed);
    var metrics: DstMetrics = .{};
    var transcript = shake.Sha3_256.Hasher.init();
    const chain_id: u64 = 8453 + (seed % 17);

    var s87: [MlDsa87.seed_length]u8 = undefined;
    var shyb: [Hybrid87.seed_length]u8 = undefined;
    var s44: [MlDsa44.seed_length]u8 = undefined;
    var sadv: [MlDsa44.seed_length]u8 = undefined;
    prng.fill(&s87);
    prng.fill(&shyb);
    prng.fill(&s44);
    prng.fill(&sadv);
    const kp87 = MlDsa87.keygen_deterministic(&s87);
    const kphyb = Hybrid87.keygen_deterministic(&shyb);
    const kp44 = MlDsa44.keygen_deterministic(&s44);
    const kpadv = MlDsa44.keygen_deterministic(&sadv);
    const fp87 = MlDsa87.public_key_fingerprint(&kp87.public_key);
    const fphyb = Hybrid87.public_key_fingerprint(&kphyb.public_key);
    const fp44 = MlDsa44.public_key_fingerprint(&kp44.public_key);

    var auth = try PqBatchAuthenticator.init(allocator, .{
        .l2_chain_id = chain_id,
        .policy = .require,
        .initial_batcher_fingerprints = &.{fp87},
        .max_pending_channels = 8,
        .max_envelope_bytes = 24 * 1024,
        .max_frames_per_channel = 48,
    });
    defer auth.deinit(allocator);
    var ctx: DstRunCtx = .{
        .allocator = allocator,
        .auth = &auth,
        .chain_id = chain_id,
        .prng = &prng,
        .transcript = &transcript,
        .metrics = &metrics,
    };

    // Mid-stream zero-downtime key rotation: MlDsa87 -> HybridSecp256k1MlDsa87 -> MlDsa44.
    try submit_honest_era(pq_channel.Cnsa2ChannelBuilder, &ctx, &kp87);
    try auth.rotate_batcher_key(fphyb);
    try submit_honest_era(pq_channel.HybridCnsa2ChannelBuilder, &ctx, &kphyb);
    try auth.revoke_batcher_key(fp87);
    try auth.rotate_batcher_key(fp44);
    try submit_honest_era(pq_channel.FastPqChannelBuilder, &ctx, &kp44);
    try auth.revoke_batcher_key(fphyb);

    // Network faults (drops, truncation) + Quantum Adversary attacks + post-attack recovery.
    try inject_network_faults(&auth, &kp44, chain_id, &prng, &metrics);
    try attack_downgrade_wrong_key_and_replay(&ctx, &kpadv, &kp87);
    try attack_cross_chain_and_corruption(&ctx, &kp44);
    try submit_honest_era(pq_channel.FastPqChannelBuilder, &ctx, &kp44);

    metrics.transcript_digest = transcript.final();
    assert(metrics.forged_accepted == 0);
    assert(metrics.honest_accepted == metrics.honest_submitted);
    return metrics;
}

test "pq_auth: policy off, hybrid, and require enforcement plus key ring limits" {
    const seed_a: [MlDsa44.seed_length]u8 = @splat(0x11);
    const kp_a = MlDsa44.keygen_deterministic(&seed_a);
    const fp_a = MlDsa44.public_key_fingerprint(&kp_a.public_key);

    // Classical v0 payload.
    var v0_buf: [64]u8 = undefined;
    v0_buf[0] = frame.derivation_version_0;
    const f0: Frame = .{ .id = @splat(1), .number = 0, .data = "abc", .is_last = true };
    const v0 = v0_buf[0 .. 1 + f0.encode(v0_buf[1..]).len];

    // Policy .off accepts authorized classical v0, rejects unauthorized v0.
    var auth_off = try PqBatchAuthenticator.init(testing.allocator, .{
        .l2_chain_id = 8453,
        .policy = .off,
        .max_pending_channels = 2,
        .max_envelope_bytes = 8192,
        .max_frames_per_channel = 8,
    });
    defer auth_off.deinit(testing.allocator);
    try testing.expect(auth_off.authenticate_submission(v0, true) == .accepted_classical);
    try testing.expectEqual(
        Outcome.rejected_classical_unauthorized,
        auth_off.authenticate_submission(v0, false),
    );

    // Policy .hybrid accepts both classical v0 and PQ v1.
    var auth_hyb = try PqBatchAuthenticator.init(testing.allocator, .{
        .l2_chain_id = 8453,
        .policy = .hybrid,
        .initial_batcher_fingerprints = &.{fp_a},
        .max_pending_channels = 2,
        .max_envelope_bytes = 8192,
        .max_frames_per_channel = 8,
    });
    defer auth_hyb.deinit(testing.allocator);
    try testing.expect(auth_hyb.authenticate_submission(v0, true) == .accepted_classical);

    const da = try Sha3MerkleCommitment.commit("hybrid-pq-payload");
    var sig: MlDsa44.Signature = undefined;
    const env = try pq_frame.sign_envelope(
        MlDsa44,
        8453,
        @splat(0x22),
        da,
        "hybrid-pq-payload",
        &kp_a,
        null,
        &sig,
    );
    var env_buf: [8192]u8 = undefined;
    const encoded = try env.encode(&env_buf);
    try testing.expect(auth_hyb.authenticate_envelope(encoded) == .accepted_pq);
    try testing.expectEqual(Outcome.rejected_replay, auth_hyb.authenticate_envelope(encoded));

    // Policy .require blocks last-key revocation and enforces key-ring bound of 4.
    var auth_req = try PqBatchAuthenticator.init(testing.allocator, .{
        .l2_chain_id = 8453,
        .policy = .require,
        .initial_batcher_fingerprints = &.{fp_a},
        .max_pending_channels = 2,
        .max_envelope_bytes = 8192,
        .max_frames_per_channel = 8,
    });
    defer auth_req.deinit(testing.allocator);
    try testing.expectError(error.CannotRevokeLastKey, auth_req.revoke_batcher_key(fp_a));
    try auth_req.rotate_batcher_key(@splat(0x02));
    try auth_req.rotate_batcher_key(@splat(0x03));
    try auth_req.rotate_batcher_key(@splat(0x04));
    try testing.expectError(error.KeyRingFull, auth_req.rotate_batcher_key(@splat(0x05)));
}

test "pq_auth: Quantum-Adversary Batcher/Derivation DST across 16 deterministic seeds" {
    const base_seed: u64 = 0x5141_4456_4453_5400;
    for (0..16) |idx| {
        const seed = base_seed + idx;
        const m = try run_dst_seed(testing.allocator, seed);
        try testing.expectEqual(@as(u32, 0), m.forged_accepted);
        try testing.expectEqual(m.honest_submitted, m.honest_accepted);
        try testing.expectEqual(@as(u32, 4), m.honest_accepted);
        try testing.expect(m.forged_attempted >= 7);
        try testing.expect(m.rejected_downgrade >= 1);
        try testing.expect(m.rejected_unauthorized >= 2);
        try testing.expect(m.rejected_replay >= 1);
        try testing.expect(m.rejected_chain_id >= 1);
        try testing.expect(m.rejected_corrupted >= 2);
        try testing.expect(m.dropped_or_truncated_rejected >= 2);
    }

    // Verify exact seed determinism across independent runs.
    const a = try run_dst_seed(testing.allocator, base_seed + 7);
    const b = try run_dst_seed(testing.allocator, base_seed + 7);
    try testing.expectEqual(a.honest_accepted, b.honest_accepted);
    try testing.expectEqual(a.forged_accepted, b.forged_accepted);
    try testing.expectEqualSlices(u8, &a.transcript_digest, &b.transcript_digest);
}

fn fuzz_authenticate_submission(auth: *PqBatchAuthenticator, input: []const u8) anyerror!void {
    const outcome = auth.authenticate_submission(input, true);
    // Under .require with an authorized PQ key whose secret is never used here,
    // arbitrary fuzz bytes must never produce an accepted channel.
    try testing.expect(outcome != .accepted_pq);
    try testing.expect(outcome != .accepted_classical);
}

test "pq_auth: fuzz authenticate_submission never accepts arbitrary bytes" {
    const seed: [MlDsa44.seed_length]u8 = @splat(0xfe);
    const kp = MlDsa44.keygen_deterministic(&seed);
    const fp = MlDsa44.public_key_fingerprint(&kp.public_key);
    var auth = try PqBatchAuthenticator.init(testing.allocator, .{
        .l2_chain_id = 8453,
        .policy = .require,
        .initial_batcher_fingerprints = &.{fp},
        .max_pending_channels = 4,
        .max_envelope_bytes = 8192,
        .max_frames_per_channel = 16,
    });
    defer auth.deinit(testing.allocator);

    try fuzz.run_bytes(&auth, fuzz_authenticate_submission, .{
        .seed = 0x5051_4155_5448,
        .iterations = 256,
        .input_size_max = 4096,
    });
}
