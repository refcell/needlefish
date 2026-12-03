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
pub const default_channel_timeout_blocks: u64 = 50;

comptime {
    assert(max_authorized_keys == 4);
    assert(seen_channels_capacity == 256);
    assert(std.math.isPowerOfTwo(seen_channels_capacity));
    assert(default_channel_timeout_blocks >= 1);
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
    rejected_unauthorized_sender,
    rejected_channel_bank_full,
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
    channel_timeout_blocks: u64 = default_channel_timeout_blocks,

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
        assert(config.channel_timeout_blocks >= 1);
    }
};

pub const SeenChannel = struct {
    id: ChannelId = @splat(0),
    l1_block_number: u64 = 0,
};

const PendingSlot = struct {
    active: bool = false,
    id: ChannelId = @splat(0),
    opened_l1_block: u64 = 0,
    closed: bool = false,
    last_frame_number: u16 = 0,
    max_seen_number: u16 = 0,
    frame_count: u16 = 0,
    data_offset: u32 = 0,
};

const AcquiredSlot = struct {
    idx: usize,
    is_new: bool,
};

/// Derivation-side PQ batcher submission authenticator with zero-downtime key rotation,
/// bounded replay guard, and static-memory multi-frame reassembly.
pub const PqBatchAuthenticator = struct {
    config: Config,
    l2_chain_id: u64,
    policy: Policy,
    authorized_keys: [max_authorized_keys][32]u8,
    authorized_key_count: u8,
    seen_channels: [seen_channels_capacity]SeenChannel,
    seen_count: u16,
    current_l1_block: u64,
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
            .seen_channels = @splat(.{}),
            .seen_count = 0,
            .current_l1_block = 0,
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

    /// Clears all pending channels and L1-anchored seen replay entries on pipeline reset.
    pub fn reset(self: *PqBatchAuthenticator) void {
        assert(self.pending_slots.len == self.config.max_pending_channels);
        for (0..self.pending_slots.len) |i| {
            self.clear_slot(i);
        }
        self.seen_count = 0;
        self.current_l1_block = 0;
        assert(self.seen_count == 0);
    }

    /// Rewinds replay and pending state on an L1 reorg back to `l1_block_number`, evicting
    /// any `seen_channels` recorded at `> l1_block_number` and any pending slots opened at
    /// `> l1_block_number`.
    pub fn rewind_to_l1_block(self: *PqBatchAuthenticator, l1_block_number: u64) void {
        assert(self.seen_count <= seen_channels_capacity);
        assert(self.pending_slots.len == self.config.max_pending_channels);
        var write: u16 = 0;
        var read: u16 = 0;
        while (read < self.seen_count) : (read += 1) {
            const entry = self.seen_channels[read];
            if (entry.l1_block_number <= l1_block_number) {
                self.seen_channels[write] = entry;
                write += 1;
            }
        }
        self.seen_count = write;
        for (self.pending_slots, 0..) |*slot, i| {
            if (slot.active and slot.opened_l1_block > l1_block_number) {
                self.clear_slot(i);
            }
        }
        self.current_l1_block = l1_block_number;
        assert(self.seen_count <= seen_channels_capacity);
    }

    fn prune_expired_seen(self: *PqBatchAuthenticator, l1_block_number: u64) void {
        assert(self.seen_count <= seen_channels_capacity);
        const timeout = self.config.channel_timeout_blocks;
        var write: u16 = 0;
        var read: u16 = 0;
        while (read < self.seen_count) : (read += 1) {
            const entry = self.seen_channels[read];
            if (entry.l1_block_number +| timeout >= l1_block_number) {
                self.seen_channels[write] = entry;
                write += 1;
            }
        }
        self.seen_count = write;
        assert(self.seen_count <= seen_channels_capacity);
    }

    fn prune_expired_pending_slots(self: *PqBatchAuthenticator, l1_block_number: u64) void {
        assert(self.pending_slots.len == self.config.max_pending_channels);
        const timeout = self.config.channel_timeout_blocks;
        for (self.pending_slots, 0..) |*slot, i| {
            if (slot.active and l1_block_number >= slot.opened_l1_block +| timeout) {
                self.clear_slot(i);
            }
        }
        assert(timeout >= 1);
    }

    pub fn has_seen_channel(self: *const PqBatchAuthenticator, channel_id: ChannelId) bool {
        assert(self.seen_count <= seen_channels_capacity);
        var idx: u16 = 0;
        while (idx < self.seen_count) : (idx += 1) {
            if (std.mem.eql(u8, &self.seen_channels[idx].id, &channel_id)) return true;
        }
        assert(idx == self.seen_count);
        return false;
    }

    fn record_seen_channel(
        self: *PqBatchAuthenticator,
        channel_id: ChannelId,
        l1_block_number: u64,
    ) void {
        assert(self.seen_count <= seen_channels_capacity);
        self.prune_expired_seen(l1_block_number);
        if (self.seen_count == seen_channels_capacity) {
            std.mem.copyForwards(
                SeenChannel,
                self.seen_channels[0 .. seen_channels_capacity - 1],
                self.seen_channels[1..seen_channels_capacity],
            );
            self.seen_count = seen_channels_capacity - 1;
        }
        self.seen_channels[self.seen_count] = .{
            .id = channel_id,
            .l1_block_number = l1_block_number,
        };
        self.seen_count += 1;
        assert(self.seen_count >= 1 and self.seen_count <= seen_channels_capacity);
    }

    /// Authenticates one raw L1 batcher submission payload at `self.current_l1_block`.
    pub fn authenticate_submission(
        self: *PqBatchAuthenticator,
        raw_tx_data: []const u8,
        classical_sender_matches: bool,
    ) Outcome {
        assert(self.authorized_key_count <= max_authorized_keys);
        assert(self.verified_buf.len == self.config.max_envelope_bytes);
        return self.authenticate_submission_at(
            raw_tx_data,
            classical_sender_matches,
            self.current_l1_block,
        );
    }

    /// Authenticates one raw L1 batcher submission payload (`0x00 || frame*` or `0x01 || frame*`)
    /// anchored at `l1_block_number`, deterministically pruning expired replay/pending state.
    pub fn authenticate_submission_at(
        self: *PqBatchAuthenticator,
        raw_tx_data: []const u8,
        classical_sender_matches: bool,
        l1_block_number: u64,
    ) Outcome {
        assert(self.authorized_key_count <= max_authorized_keys);
        if (l1_block_number > self.current_l1_block) self.current_l1_block = l1_block_number;
        self.prune_expired_seen(l1_block_number);
        self.prune_expired_pending_slots(l1_block_number);
        if (raw_tx_data.len == 0) return .rejected_empty;
        const version = raw_tx_data[0];
        assert(self.verified_buf.len == self.config.max_envelope_bytes);
        return switch (version) {
            frame.derivation_version_0 => self.authenticate_classical(
                raw_tx_data,
                classical_sender_matches,
            ),
            pq_frame.derivation_version_pq => self.authenticate_pq_submission(
                raw_tx_data,
                classical_sender_matches,
                l1_block_number,
            ),
            else => .rejected_unsupported_version,
        };
    }

    /// Authenticates a raw, already-reassembled `PqChannelEnvelope` byte slice directly.
    pub fn authenticate_envelope(
        self: *PqBatchAuthenticator,
        encoded_envelope: []const u8,
    ) Outcome {
        assert(self.authorized_key_count <= max_authorized_keys);
        self.prune_expired_seen(self.current_l1_block);
        if (self.policy == .off) return .rejected_unsupported_version;
        if (encoded_envelope.len == 0) return .rejected_empty;
        if (encoded_envelope.len > self.verified_buf.len) return .rejected_malformed;
        @memcpy(self.verified_buf[0..encoded_envelope.len], encoded_envelope);
        assert(self.verified_buf[0] == encoded_envelope[0]);
        return self.verify_and_record_envelope(
            null,
            self.verified_buf[0..encoded_envelope.len],
            self.current_l1_block,
        );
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

    fn find_active_slot(self: *const PqBatchAuthenticator, channel_id: ChannelId) ?usize {
        assert(self.pending_slots.len == self.config.max_pending_channels);
        for (self.pending_slots, 0..) |*slot, i| {
            if (slot.active and std.mem.eql(u8, &slot.id, &channel_id)) return i;
        }
        assert(self.pending_slots.len >= 1);
        return null;
    }

    fn authenticate_pq_submission(
        self: *PqBatchAuthenticator,
        raw_tx_data: []const u8,
        classical_sender_matches: bool,
        l1_block_number: u64,
    ) Outcome {
        assert(raw_tx_data.len > 0 and raw_tx_data[0] == pq_frame.derivation_version_pq);
        if (self.policy == .off) return .rejected_unsupported_version;
        if (!classical_sender_matches) return .rejected_unauthorized_sender;

        const parsed = pq_frame.parse_pq_frames(raw_tx_data, self.frame_scratch) catch {
            return .rejected_malformed;
        };
        assert(parsed.len > 0);
        const channel_id = parsed[0].id;
        for (parsed[1..]) |f| {
            if (!std.mem.eql(u8, &f.id, &channel_id)) return .rejected_malformed;
        }
        if (self.has_seen_channel(channel_id)) return .rejected_replay;

        // Fast path: single-frame complete channel with no existing pending slot.
        if (self.find_active_slot(channel_id) == null and
            parsed.len == 1 and parsed[0].number == 0 and parsed[0].is_last)
        {
            const data = parsed[0].data;
            if (data.len > self.verified_buf.len) return .rejected_malformed;
            @memcpy(self.verified_buf[0..data.len], data);
            return self.verify_and_record_envelope(
                channel_id,
                self.verified_buf[0..data.len],
                l1_block_number,
            );
        }
        return self.ingest_pending_frames(channel_id, parsed, l1_block_number);
    }

    fn acquire_slot(
        self: *PqBatchAuthenticator,
        channel_id: ChannelId,
        l1_block_number: u64,
    ) ?AcquiredSlot {
        assert(self.pending_slots.len == self.config.max_pending_channels);
        self.prune_expired_pending_slots(l1_block_number);
        var free_idx: ?usize = null;
        for (self.pending_slots, 0..) |*slot, i| {
            if (slot.active) {
                if (std.mem.eql(u8, &slot.id, &channel_id)) {
                    return .{ .idx = i, .is_new = false };
                }
            } else if (free_idx == null) {
                free_idx = i;
            }
        }
        const chosen = free_idx orelse return null;
        self.clear_slot(chosen);
        self.pending_slots[chosen] = .{
            .active = true,
            .id = channel_id,
            .opened_l1_block = l1_block_number,
        };
        assert(self.pending_slots[chosen].active);
        return .{ .idx = chosen, .is_new = true };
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
        l1_block_number: u64,
    ) Outcome {
        assert(parsed.len > 0);
        const acquired = self.acquire_slot(channel_id, l1_block_number) orelse {
            return .rejected_channel_bank_full;
        };
        const slot_idx = acquired.idx;
        const slot = &self.pending_slots[slot_idx];
        const frames_cap: usize = self.config.max_frames_per_channel;
        const env_cap: usize = self.config.max_envelope_bytes;
        const present = self.pending_present[slot_idx * frames_cap ..][0..frames_cap];
        const offsets = self.pending_offsets[slot_idx * frames_cap ..][0..frames_cap];
        const lengths = self.pending_lengths[slot_idx * frames_cap ..][0..frames_cap];
        const data_buf = self.pending_data[slot_idx * env_cap ..][0..env_cap];

        var accepted_in_tx: u16 = 0;
        for (parsed) |f| {
            // Match OP Stack channel bank: ignore only conflicting/invalid frames; never wipe
            // already-buffered honest frames in the pending slot.
            if (f.number >= frames_cap or present[f.number]) continue;
            if ((f.is_last and slot.closed) or
                (slot.closed and f.number >= slot.last_frame_number) or
                (f.is_last and slot.frame_count > 0 and slot.max_seen_number > f.number) or
                f.data.len > env_cap - slot.data_offset) continue;
            @memcpy(data_buf[slot.data_offset..][0..f.data.len], f.data);
            present[f.number] = true;
            offsets[f.number] = slot.data_offset;
            lengths[f.number] = @intCast(f.data.len);
            slot.data_offset += @intCast(f.data.len);
            slot.frame_count += 1;
            accepted_in_tx += 1;
            if (f.number > slot.max_seen_number) slot.max_seen_number = f.number;
            if (f.is_last) {
                slot.closed = true;
                slot.last_frame_number = f.number;
            }
        }
        assert(slot.frame_count <= frames_cap);
        if (accepted_in_tx == 0) {
            if (acquired.is_new) self.clear_slot(slot_idx);
            return .rejected_malformed;
        }
        if (!slot.closed or slot.frame_count != @as(u16, slot.last_frame_number) + 1) {
            return .{ .pending_frames = .{
                .channel_id = channel_id,
                .frames_received = slot.frame_count,
            } };
        }
        return self.finalize_pending_slot(slot_idx, channel_id, l1_block_number);
    }

    fn finalize_pending_slot(
        self: *PqBatchAuthenticator,
        slot_idx: usize,
        channel_id: ChannelId,
        l1_block_number: u64,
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
        return self.verify_and_record_envelope(
            channel_id,
            self.verified_buf[0..out_len],
            l1_block_number,
        );
    }

    fn verify_and_record_envelope(
        self: *PqBatchAuthenticator,
        outer_channel_id: ?ChannelId,
        encoded: []const u8,
        l1_block_number: u64,
    ) Outcome {
        assert(encoded.len <= self.verified_buf.len);
        const env = pq_frame.PqChannelEnvelope.decode(encoded) catch |err| {
            return switch (err) {
                error.UnsupportedVersion => .rejected_unsupported_version,
                error.NonPostQuantumAlgorithm,
                error.UnsupportedAlgorithm,
                => .rejected_invalid_signature,
                error.NonPostQuantumCommitment => .rejected_invalid_commitment,
                else => .rejected_malformed,
            };
        };
        if (outer_channel_id) |outer_id| {
            if (!std.mem.eql(u8, &outer_id, &env.channel_id)) return .rejected_malformed;
        }
        if (env.l2_chain_id != self.l2_chain_id) return .rejected_chain_id_mismatch;
        if (self.has_seen_channel(env.channel_id)) return .rejected_replay;

        const fp = pq_frame.public_key_fingerprint(env.alg_id, env.public_key);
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
                error.UnsupportedAlgorithm,
                => .rejected_invalid_signature,
            };
        };

        self.record_seen_channel(env.channel_id, l1_block_number);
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
        const outcome = ctx.auth.authenticate_submission(tx_data, true);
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
    const fp87 = pq_frame.public_key_fingerprint(MlDsa87.algorithm_id, &kp87.public_key);
    const fphyb = pq_frame.public_key_fingerprint(Hybrid87.algorithm_id, &kphyb.public_key);
    const fp44 = pq_frame.public_key_fingerprint(MlDsa44.algorithm_id, &kp44.public_key);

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
    const fp_a = pq_frame.public_key_fingerprint(MlDsa44.algorithm_id, &kp_a.public_key);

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
    const fp = pq_frame.public_key_fingerprint(MlDsa44.algorithm_id, &kp.public_key);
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

fn build_test_multiframe_channel(
    allocator: Allocator,
    chain_id: u64,
    channel_id: ChannelId,
    kp: *const MlDsa44.KeyPair,
    seed: u64,
) !pq_channel.FastPqChannelBuilder {
    var prng = Prng.init(seed);
    const cfg: pq_channel.FastPqChannelBuilder.Config = .{
        .l2_chain_id = chain_id,
        .channel = .{ .frame_size_max = 900, .target_frames = 3, .input_bytes_max = 16 * 1024 },
        .envelope_bytes_max = 16 * 1024,
        .frames_max = 32,
    };
    var builder = try pq_channel.FastPqChannelBuilder.init(allocator, cfg, channel_id);
    errdefer builder.deinit(allocator);
    var raw_batch: [3200]u8 = undefined;
    prng.fill(&raw_batch);
    try builder.add_batch(&raw_batch);
    const sealed = try builder.seal(kp, null);
    assert(sealed.frame_count >= 5);
    assert(builder.frames().len == sealed.frame_count);
    return builder;
}

test "pq_auth: DST L1 reorg replay guard parity and pipeline reset" {
    const seed: [MlDsa44.seed_length]u8 = @splat(0x41);
    const kp = MlDsa44.keygen_deterministic(&seed);
    const fp = pq_frame.public_key_fingerprint(MlDsa44.algorithm_id, &kp.public_key);
    const cfg: Config = .{
        .l2_chain_id = 8453,
        .policy = .require,
        .initial_batcher_fingerprints = &.{fp},
        .max_pending_channels = 4,
        .max_envelope_bytes = 8192,
        .max_frames_per_channel = 16,
        .channel_timeout_blocks = 50,
    };
    var reorged = try PqBatchAuthenticator.init(testing.allocator, cfg);
    defer reorged.deinit(testing.allocator);
    var fresh = try PqBatchAuthenticator.init(testing.allocator, cfg);
    defer fresh.deinit(testing.allocator);

    var env_a: [8192]u8 = undefined;
    var tx_a_buf: [9000]u8 = undefined;
    const cid_a: ChannelId = @splat(0xa1);
    const tx_a = try encode_single_frame_pq_tx(
        MlDsa44,
        8453,
        cid_a,
        "canonical-pre-reorg-channel",
        &kp,
        &env_a,
        &tx_a_buf,
    );
    var env_c: [8192]u8 = undefined;
    var tx_c_buf: [9000]u8 = undefined;
    const cid_c: ChannelId = @splat(0xc3);
    const tx_c = try encode_single_frame_pq_tx(
        MlDsa44,
        8453,
        cid_c,
        "reorged-canonical-channel-c",
        &kp,
        &env_c,
        &tx_c_buf,
    );

    // Both nodes accept pre-reorg channel A at canonical L1 block 100.
    try testing.expect(reorged.authenticate_submission_at(tx_a, true, 100) == .accepted_pq);
    try testing.expect(fresh.authenticate_submission_at(tx_a, true, 100) == .accepted_pq);

    // Node `reorged` sees channel C + an orphaned pending slot in orphaned L1 block B = 102.
    try testing.expect(reorged.authenticate_submission_at(tx_c, true, 102) == .accepted_pq);
    var orphan_buf: [256]u8 = undefined;
    const orphan_cid: ChannelId = @splat(0xee);
    const orphan_f: Frame = .{ .id = orphan_cid, .number = 0, .data = "orphan", .is_last = false };
    const orphan_tx = try pq_frame.encode_pq_tx_data(&[_]Frame{orphan_f}, &orphan_buf);
    try testing.expect(reorged.authenticate_submission_at(orphan_tx, true, 102) == .pending_frames);

    // L1 reorg back to B - 1 = 101 evicts C and orphan pending slot, keeping canonical A.
    reorged.rewind_to_l1_block(101);
    try testing.expect(reorged.has_seen_channel(cid_a));
    try testing.expect(!reorged.has_seen_channel(cid_c));
    try testing.expect(reorged.find_active_slot(orphan_cid) == null);

    // Channel C is re-included in canonical L1 block B' = 103: ZERO safe-head split!
    const acc_reorged = switch (reorged.authenticate_submission_at(tx_c, true, 103)) {
        .accepted_pq => |v| v,
        else => return error.UnexpectedReject,
    };
    const acc_fresh = switch (fresh.authenticate_submission_at(tx_c, true, 103)) {
        .accepted_pq => |v| v,
        else => return error.UnexpectedReject,
    };
    try testing.expectEqualSlices(u8, &acc_reorged.channel_id, &acc_fresh.channel_id);
    try testing.expect(acc_reorged.da_commitment.eql(acc_fresh.da_commitment));
    try testing.expectEqualSlices(u8, acc_reorged.payload, acc_fresh.payload);

    // Duplicate C within the same canonical chain is rejected as replay on both nodes.
    try testing.expectEqual(
        Outcome.rejected_replay,
        reorged.authenticate_submission_at(tx_c, true, 104),
    );
    try testing.expectEqual(
        Outcome.rejected_replay,
        fresh.authenticate_submission_at(tx_c, true, 104),
    );
    // Deterministic timeout expiry: still blocked at 103 + 50 = 153, pruned at 154.
    try testing.expectEqual(
        Outcome.rejected_replay,
        fresh.authenticate_submission_at(tx_c, true, 153),
    );
    try testing.expect(fresh.authenticate_submission_at(tx_c, true, 154) == .accepted_pq);

    // Pipeline reset clears seen and pending state cleanly.
    try testing.expect(reorged.authenticate_submission_at(orphan_tx, true, 105) == .pending_frames);
    reorged.reset();
    try testing.expect(!reorged.has_seen_channel(cid_a));
    try testing.expect(!reorged.has_seen_channel(cid_c));
    try testing.expect(reorged.find_active_slot(orphan_cid) == null);
}

test "pq_auth: DST unauthenticated L1 attacker flood cannot evict or poison pending slots" {
    const seed: [MlDsa44.seed_length]u8 = @splat(0x52);
    const kp = MlDsa44.keygen_deterministic(&seed);
    const fp = pq_frame.public_key_fingerprint(MlDsa44.algorithm_id, &kp.public_key);
    var auth = try PqBatchAuthenticator.init(testing.allocator, .{
        .l2_chain_id = 8453,
        .policy = .require,
        .initial_batcher_fingerprints = &.{fp},
        .max_pending_channels = 4,
        .max_envelope_bytes = 16 * 1024,
        .max_frames_per_channel = 32,
        .channel_timeout_blocks = 50,
    });
    defer auth.deinit(testing.allocator);

    const cid1: ChannelId = @splat(0x11);
    const cid2: ChannelId = @splat(0x22);
    var b1 = try build_test_multiframe_channel(testing.allocator, 8453, cid1, &kp, 0x1001);
    defer b1.deinit(testing.allocator);
    var b2 = try build_test_multiframe_channel(testing.allocator, 8453, cid2, &kp, 0x1002);
    defer b2.deinit(testing.allocator);
    const f1 = b1.frames();
    const f2 = b2.frames();
    var tx_buf: [1400]u8 = undefined;

    // Open both honest channels at L1 block 200 with their first 2 frames.
    for (0..2) |i| {
        const t1 = try pq_frame.encode_pq_tx_data(f1[i .. i + 1], &tx_buf);
        try testing.expect(auth.authenticate_submission_at(t1, true, 200) == .pending_frames);
        const t2 = try pq_frame.encode_pq_tx_data(f2[i .. i + 1], &tx_buf);
        try testing.expect(auth.authenticate_submission_at(t2, true, 200) == .pending_frames);
    }

    // Unauthenticated L1 attacker floods 16 fake channel_ids + conflicting frames on cid1/cid2.
    for (0..16) |k| {
        var fake_cid: ChannelId = @splat(@intCast(0x80 + k));
        fake_cid[0] = @intCast(k);
        const fake_f: Frame = .{ .id = fake_cid, .number = 0, .data = "flood", .is_last = false };
        const flood_tx = try pq_frame.encode_pq_tx_data(&[_]Frame{fake_f}, &tx_buf);
        try testing.expectEqual(
            Outcome.rejected_unauthorized_sender,
            auth.authenticate_submission_at(flood_tx, false, 201),
        );
    }
    const poison_frames = [_]Frame{
        .{ .id = cid1, .number = 0, .data = "poison-dup", .is_last = false },
        .{ .id = cid1, .number = 1, .data = "poison-last", .is_last = true },
        .{ .id = cid2, .number = 0, .data = "poison-dup2", .is_last = true },
    };
    for (poison_frames) |pf| {
        const ptx = try pq_frame.encode_pq_tx_data(&[_]Frame{pf}, &tx_buf);
        try testing.expectEqual(
            Outcome.rejected_unauthorized_sender,
            auth.authenticate_submission_at(ptx, false, 201),
        );
    }

    // Both honest channels remain intact and complete cleanly at L1 block 202.
    for (2..f1.len) |i| {
        const t1 = try pq_frame.encode_pq_tx_data(f1[i .. i + 1], &tx_buf);
        const out = auth.authenticate_submission_at(t1, true, 202);
        if (i + 1 < f1.len) {
            try testing.expect(out == .pending_frames);
        } else {
            try testing.expect(out == .accepted_pq);
            try testing.expectEqualSlices(u8, b1.compressed_payload(), out.accepted_pq.payload);
        }
    }
    for (2..f2.len) |i| {
        const t2 = try pq_frame.encode_pq_tx_data(f2[i .. i + 1], &tx_buf);
        const out = auth.authenticate_submission_at(t2, true, 202);
        if (i + 1 < f2.len) {
            try testing.expect(out == .pending_frames);
        } else {
            try testing.expect(out == .accepted_pq);
            try testing.expectEqualSlices(u8, b2.compressed_payload(), out.accepted_pq.payload);
        }
    }
}

test "pq_auth: DST quantum L1 attacker frame poisoning and non-expired slot eviction protection" {
    const seed: [MlDsa44.seed_length]u8 = @splat(0x63);
    const kp = MlDsa44.keygen_deterministic(&seed);
    const fp = pq_frame.public_key_fingerprint(MlDsa44.algorithm_id, &kp.public_key);
    var auth = try PqBatchAuthenticator.init(testing.allocator, .{
        .l2_chain_id = 8453,
        .policy = .require,
        .initial_batcher_fingerprints = &.{fp},
        .max_pending_channels = 4,
        .max_envelope_bytes = 16 * 1024,
        .max_frames_per_channel = 32,
        .channel_timeout_blocks = 50,
    });
    defer auth.deinit(testing.allocator);

    const cid: ChannelId = @splat(0x77);
    var builder = try build_test_multiframe_channel(testing.allocator, 8453, cid, &kp, 0x2001);
    defer builder.deinit(testing.allocator);
    const frames = builder.frames();
    var tx_buf: [1400]u8 = undefined;

    // Honest frames 0 and 2 arrive at L1 block 300.
    const tx0 = try pq_frame.encode_pq_tx_data(frames[0..1], &tx_buf);
    try testing.expect(auth.authenticate_submission_at(tx0, true, 300) == .pending_frames);
    const tx2 = try pq_frame.encode_pq_tx_data(frames[2..3], &tx_buf);
    try testing.expect(auth.authenticate_submission_at(tx2, true, 300) == .pending_frames);

    // Quantum L1 attacker (classical_sender_matches == true) injects conflicting frames into C.
    const conflicts = [_]Frame{
        .{ .id = cid, .number = 0, .data = "dup-zero-poison", .is_last = false },
        .{ .id = cid, .number = 2, .data = "dup-two-poison", .is_last = false },
        .{ .id = cid, .number = 1, .data = "early-is-last-conflict", .is_last = true },
        .{ .id = cid, .number = 99, .data = "oob-frame-number", .is_last = false },
    };
    for (conflicts) |cf| {
        const ctx_tx = try pq_frame.encode_pq_tx_data(&[_]Frame{cf}, &tx_buf);
        try testing.expectEqual(
            Outcome.rejected_malformed,
            auth.authenticate_submission_at(ctx_tx, true, 301),
        );
    }
    try testing.expect(auth.find_active_slot(cid) != null);

    // Quantum attacker fills the remaining 3 slots and tries 8 more fake channels before timeout.
    for (0..11) |k| {
        var fake_cid: ChannelId = @splat(@intCast(0xd0 + k));
        fake_cid[1] = @intCast(k);
        const ff: Frame = .{ .id = fake_cid, .number = 0, .data = "fake-fill", .is_last = false };
        const ftx = try pq_frame.encode_pq_tx_data(&[_]Frame{ff}, &tx_buf);
        const expected: std.meta.Tag(Outcome) = if (k < 3)
            .pending_frames
        else
            .rejected_channel_bank_full;
        const got = auth.authenticate_submission_at(ftx, true, 301 + @as(u64, k));
        try testing.expectEqual(expected, std.meta.activeTag(got));
    }
    try testing.expect(auth.find_active_slot(cid) != null);

    // Honest last frame arrives, followed by attacker conflicting duplicate is_last & beyond-last.
    const last_idx = frames.len - 1;
    const tx_last = try pq_frame.encode_pq_tx_data(frames[last_idx .. last_idx + 1], &tx_buf);
    try testing.expect(auth.authenticate_submission_at(tx_last, true, 315) == .pending_frames);
    const post_close_conflicts = [_]Frame{
        .{ .id = cid, .number = @intCast(last_idx), .data = "dup-last", .is_last = true },
        .{ .id = cid, .number = @intCast(last_idx + 1), .data = "beyond-last", .is_last = false },
    };
    for (post_close_conflicts) |cf| {
        const c_tx = try pq_frame.encode_pq_tx_data(&[_]Frame{cf}, &tx_buf);
        try testing.expectEqual(
            Outcome.rejected_malformed,
            auth.authenticate_submission_at(c_tx, true, 316),
        );
    }

    // Remaining honest frames arrive and honest channel C STILL reassembles & verifies cleanly!
    var accepted_ok = false;
    for (1..last_idx) |i| {
        if (i == 2) continue;
        const ti = try pq_frame.encode_pq_tx_data(frames[i .. i + 1], &tx_buf);
        const out = auth.authenticate_submission_at(ti, true, 317);
        if (out == .accepted_pq) {
            try testing.expectEqualSlices(
                u8,
                builder.compressed_payload(),
                out.accepted_pq.payload,
            );
            accepted_ok = true;
        } else {
            try testing.expect(out == .pending_frames);
        }
    }
    try testing.expect(accepted_ok);

    // After channel_timeout_blocks (50), expired fake slots are pruned cleanly for new channels.
    const after_cid: ChannelId = @splat(0x9a);
    const after_f: Frame = .{
        .id = after_cid,
        .number = 0,
        .data = "post-timeout",
        .is_last = false,
    };
    const after_tx = try pq_frame.encode_pq_tx_data(&[_]Frame{after_f}, &tx_buf);
    try testing.expect(auth.authenticate_submission_at(after_tx, true, 355) == .pending_frames);
}
