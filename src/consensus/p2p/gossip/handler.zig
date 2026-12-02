//! Unsafe-block gossip handler: binds the gossipsub router to the four OP Stack block
//! topics of one chain, validates every received block (decode, signer, block hash,
//! version rules, seen-hash limits) before the router forwards it, queues accepted
//! blocks for consensus, and publishes blocks signed by the local sequencer.
//! Mirrors base/base `gossip/src/handler.rs` + `driver.rs` message handling.
//!
//! Memory is allocated once at `init`: one 10 MiB scratch buffer for snappy
//! decompression (message ids and validation take turns) and one buffer for publishing.
//! Accepted blocks are copied (still compressed) into their own FIFO store, which only
//! accepted blocks enter, so no amount of junk gossip cycling through the router's cache
//! can evict a block consensus has not popped yet. `pop_block` decodes from that store
//! into a caller buffer. Only a consumer that falls `accepted_bytes` (or 64 blocks)
//! behind loses blocks, counted in `accepted_evicted`/`accepted_dropped`.

const std = @import("std");
const assert = std.debug.assert;
const router_module = @import("router.zig");
const block = @import("block.zig");
const pq_block = @import("pq_block.zig");
const validity = @import("validity.zig");
const snappy = @import("snappy.zig");
const score = @import("../peers/score.zig");
const primitives = @import("../../../common/primitives/root.zig");
const pq = @import("../../../common/crypto/pq/root.zig");
const rollup_config = @import("../../protocol/rollup_config.zig");

pub const Router = router_module.Router;
pub const Id = router_module.Id;
pub const Slot = router_module.Slot;
/// Post-quantum unsafe-block gossip mode:
/// - `.off`: classical secp256k1 block topics only.
/// - `.hybrid`: transition/dual-publish mode subscribing to both classical and PQ topics;
///   classical and PQ seen-hash caches are isolated, and consensus MUST inspect
///   `envelope.pq_authenticated` for post-quantum authentication guarantees.
/// - `.require`: PQ-only mode; every accepted block passed ML-DSA-87 + secp256k1 validation
///   (`envelope.pq_authenticated == true`).
pub const PqGossipMode = enum { off, hybrid, require };

const ns_per_s = std.time.ns_per_s;
const versions = [_]block.Version{ .v1, .v2, .v3, .v4 };
const accepted_max = 64;
const mcache_module = @import("mcache.zig");
/// Largest signed message we publish (base/base `MAX_GOSSIP_SIZE`).
const publish_size_max = snappy.gossip_size_max;

pub const Config = struct {
    rollup: *const rollup_config.RollupConfig,
    unsafe_block_signer: primitives.Address,
    pq_mode: PqGossipMode = .off,
    unsafe_block_pq_signer: ?pq.MlDsa87.PublicKey = null,
    /// L2 block time (seconds) for scoring parameters.
    block_time_s: u64 = 2,
    score_level: score.Level = .light,
    topic_scoring: bool = true,
    mcache: mcache_module.Config = .{},
    /// Bytes of compressed accepted blocks held until consensus pops them (>= one
    /// largest message, `snappy.max_compressed_length(gossip_size_max)`, in production).
    accepted_bytes: u32 = 32 * (1 << 20),
    mesh: Mesh = .{},
};

/// Gossipsub mesh degrees (base/base `--p2p.gossip.mesh.*`).
pub const Mesh = struct {
    d: u32 = 8,
    d_low: u32 = 6,
    d_high: u32 = 12,
    d_lazy: u32 = 6,
    /// `--p2p.gossip.mesh.floodpublish` (`Router.Config.flood_publish`).
    flood_publish: bool = false,
    /// `Router.Config.prefer_first_deliverers`.
    prefer_first_deliverers: bool = false,
};

pub const Stats = struct {
    accepted: u64 = 0,
    /// Validations that reused the message-id hash's decompression.
    decompress_reused: u64 = 0,
    rejected: u64 = 0,
    ignored: u64 = 0,
    accepted_dropped: u64 = 0,
    /// Accepted blocks pushed out of the accepted store before consensus popped them.
    accepted_evicted: u64 = 0,
    published: u64 = 0,
    pq_accepted: u64 = 0,
    pq_rejected: u64 = 0,
    pq_published: u64 = 0,
    /// Hybrid-mode classical dual-publishes that failed after the PQ publish already succeeded.
    hybrid_classical_publish_failed: u64 = 0,
    /// Messages that did not decode as a payload envelope (rejected before validation).
    decode_failed: u64 = 0,
    /// Validation attempts per block version (base/base `block_version`).
    versions: [versions.len]u64 = @splat(0),
    /// Validation failures per reason (base/base `block_validation_failed`).
    failed: [std.meta.fieldNames(validity.Reason).len]u64 = @splat(0),
    /// Topics unsubscribed after their fork left the age window, per version.
    retirements: [versions.len]u64 = @splat(0),
    /// Local publishes refused because the version's topic is retired, per version.
    blocked_outbound: [versions.len]u64 = @splat(0),
};

pub const BlockGossip = struct {
    router: Router,
    validator: validity.Validator,
    chain_id: u64,
    /// Router topic index for each block version.
    topics: [versions.len]u8,
    pq_mode: PqGossipMode,
    /// Router topic index for each PQ block version, or null when `pq_mode == .off`.
    pq_topics: [versions.len]?u8 = @splat(null),
    scratch: []u8,
    /// The message whose decompressed bytes `scratch[0..scratch_length]` hold, so
    /// validation right after the message-id hash does not decompress it again.
    scratch_id: ?Id = null,
    scratch_length: u32 = 0,
    publish_scratch: []u8,
    publish_output: []u8,
    compressor: snappy.Compressor = .{},
    accepted: [accepted_max]Id = undefined,
    /// The payload hash validation computed for each queued id, so `pop_block` does
    /// not hash the payload a second time.
    accepted_hashes: [accepted_max]primitives.B256 = undefined,
    /// Whether each queued accepted block passed ML-DSA-87 PQ gossip validation.
    accepted_is_pq: [accepted_max]bool = @splat(false),
    /// Set by `check` for the message it just accepted.
    checked_hash: primitives.B256 = undefined,
    accepted_head: u32 = 0,
    accepted_count: u32 = 0,
    /// Compressed accepted blocks, by message id, until `pop_block` (never time-expired).
    accepted_store: mcache_module.Cache,
    stats: Stats = .{},

    /// Heap-allocates the handler: the router keeps a pointer to it for message ids.
    pub fn create(allocator: std.mem.Allocator, config: Config, random: std.Random) !*BlockGossip {
        assert(config.block_time_s > 0);
        const gossip = try allocator.create(BlockGossip);
        errdefer allocator.destroy(gossip);
        const scratch = try allocator.alloc(u8, snappy.gossip_size_max);
        errdefer allocator.free(scratch);
        const publish_scratch = try allocator.alloc(u8, publish_size_max);
        errdefer allocator.free(publish_scratch);
        const output_length: usize = @intCast(snappy.max_compressed_length(publish_size_max));
        const publish_output = try allocator.alloc(u8, output_length);
        errdefer allocator.free(publish_output);
        var accepted_store = try mcache_module.Cache.init(allocator, .{
            .history_length = std.math.maxInt(u8),
            .history_gossip = 0,
            .entries_max = accepted_max,
            .arena_bytes = config.accepted_bytes,
        });
        errdefer accepted_store.deinit(allocator);
        gossip.* = .{
            .router = undefined,
            .validator = .{
                .config = config.rollup,
                .unsafe_block_signer = config.unsafe_block_signer,
                .unsafe_block_pq_signer = config.unsafe_block_pq_signer,
            },
            .chain_id = config.rollup.l2_chain_id,
            .topics = undefined,
            .pq_mode = config.pq_mode,
            .scratch = scratch,
            .publish_scratch = publish_scratch,
            .publish_output = publish_output,
            .accepted_store = accepted_store,
        };
        gossip.router = try Router.init(allocator, .{
            .message_id = message_id,
            .message_id_context = gossip,
            .d = config.mesh.d,
            .d_low = config.mesh.d_low,
            .d_high = config.mesh.d_high,
            .d_lazy = config.mesh.d_lazy,
            .d_score = @min(4, config.mesh.d),
            .d_out = @min(2, config.mesh.d / 2),
            .flood_publish = config.mesh.flood_publish,
            .prefer_first_deliverers = config.mesh.prefer_first_deliverers,
            .peer_params = score.peer_params(
                config.score_level,
                config.topic_scoring,
                config.block_time_s,
            ),
            .mcache = config.mcache,
        }, random);
        errdefer gossip.router.deinit(allocator);
        gossip.subscribe_topics();
        return gossip;
    }

    fn subscribe_topics(gossip: *BlockGossip) void {
        assert(gossip.router.topics_count == 0);
        for (versions, 0..) |version, index| {
            var buffer: [block.topic_length_max]u8 = undefined;
            const name = block.topic(&buffer, gossip.chain_id, version);
            gossip.topics[index] = gossip.router.subscribe(name) catch unreachable; // 4 <= 8.
            if (gossip.pq_mode == .require) {
                _ = gossip.router.unsubscribe(gossip.topics[index], 0);
            }
        }
        if (gossip.pq_mode != .off) {
            for (versions, 0..) |version, index| {
                var pq_buffer: [pq_block.topic_length_max]u8 = undefined;
                const pq_name = pq_block.topic(&pq_buffer, gossip.chain_id, version);
                gossip.pq_topics[index] = gossip.router.subscribe(pq_name) catch
                    unreachable; // 4 classical + 4 PQ <= 8.
            }
        }
        assert(gossip.router.topics_count <= router_module.topics_max);
    }

    pub fn destroy(gossip: *BlockGossip, allocator: std.mem.Allocator) void {
        gossip.router.deinit(allocator);
        gossip.accepted_store.deinit(allocator);
        allocator.free(gossip.publish_output);
        allocator.free(gossip.publish_scratch);
        allocator.free(gossip.scratch);
        allocator.destroy(gossip);
    }

    fn message_id(context: ?*anyopaque, topic: []const u8, data: []const u8) Id {
        const gossip: *BlockGossip = @ptrCast(@alignCast(context.?));
        const result = block.message_id_and_bytes(topic, data, gossip.scratch);
        gossip.scratch_id = if (result.decompressed != null) result.id else null;
        gossip.scratch_length = if (result.decompressed) |bytes| @intCast(bytes.len) else 0;
        return result.id;
    }

    const TopicInfo = struct {
        version: block.Version,
        is_pq: bool,
    };

    fn topic_info(gossip: *const BlockGossip, topic: u8) TopicInfo {
        assert(topic < gossip.router.topics_count);
        for (gossip.topics, 0..) |index, version| {
            if (index == topic) return .{ .version = versions[version], .is_pq = false };
        }
        for (gossip.pq_topics, 0..) |maybe_index, version| {
            if (maybe_index) |index| {
                if (index == topic) return .{ .version = versions[version], .is_pq = true };
            }
        }
        unreachable; // The router only reports topics we registered.
    }

    /// The signer key changes through the L1 system config.
    pub fn set_unsafe_block_signer(gossip: *BlockGossip, signer: primitives.Address) void {
        gossip.validator.unsafe_block_signer = signer;
    }

    /// Updates the expected CNSA 2.0 ML-DSA-87 unsafe-block signer public key.
    pub fn set_unsafe_block_pq_signer(
        gossip: *BlockGossip,
        pq_signer: ?pq.MlDsa87.PublicKey,
    ) void {
        assert(gossip.chain_id == gossip.validator.config.l2_chain_id);
        gossip.validator.unsafe_block_pq_signer = pq_signer;
    }

    /// Feeds one inbound gossipsub RPC frame from `slot`, then validates the blocks it
    /// carried so valid ones are forwarded before this returns.
    pub fn on_rpc(
        gossip: *BlockGossip,
        slot: Slot,
        frame: []const u8,
        now_ns: u64,
    ) Router.RpcError!void {
        try gossip.router.on_rpc(slot, frame, now_ns);
        gossip.validate_pending(now_ns);
    }

    fn validate_pending(gossip: *BlockGossip, now_ns: u64) void {
        var processed: u32 = 0;
        while (gossip.router.pop_event()) |event| : (processed += 1) {
            assert(processed < 1024);
            const info = gossip.topic_info(event.topic);
            const verdict = gossip.check(&event, now_ns);
            switch (verdict) {
                .accept => {
                    gossip.stats.accepted += 1;
                    if (info.is_pq) gossip.stats.pq_accepted += 1;
                    gossip.queue_accepted(&event, gossip.checked_hash, info.is_pq);
                },
                .reject => {
                    gossip.stats.rejected += 1;
                    if (info.is_pq or gossip.pq_mode == .require) gossip.stats.pq_rejected += 1;
                },
                .ignore => gossip.stats.ignored += 1,
            }
            gossip.router.validate(&event.id, switch (verdict) {
                .accept => .accept,
                .reject => .reject,
                .ignore => .ignore,
            });
        }
    }

    fn check(
        gossip: *BlockGossip,
        event: *const router_module.Event,
        now_ns: u64,
    ) validity.Acceptance {
        const data = gossip.router.message_data(&event.id) orelse return .ignore;
        const info = gossip.topic_info(event.topic);
        if (info.is_pq) return gossip.check_pq(info.version, &event.id, data, now_ns);
        if (gossip.pq_mode == .require) {
            gossip.stats.failed[@backingInt(validity.Reason.invalid_pq_signature)] += 1;
            return .reject;
        }
        const envelope = gossip.decode_event(info.version, &event.id, data) catch {
            gossip.stats.decode_failed += 1;
            return .reject;
        };
        gossip.stats.versions[@backingInt(info.version) - 1] += 1;
        const now_seconds = now_ns / ns_per_s;
        const result = gossip.validator.validate(&envelope, now_seconds);
        result catch |err| {
            const timestamp = envelope.payload.timestamp;
            gossip.stats.failed[@backingInt(validity.reason_of(err, timestamp, now_seconds))] += 1;
        };
        gossip.checked_hash = envelope.payload_hash;
        return validity.acceptance(result);
    }

    fn check_pq(
        gossip: *BlockGossip,
        version: block.Version,
        id: *const Id,
        data: []const u8,
        now_ns: u64,
    ) validity.Acceptance {
        assert(gossip.pq_mode != .off);
        const envelope = gossip.decode_pq_event(version, id, data) catch {
            gossip.stats.decode_failed += 1;
            return .reject;
        };
        gossip.stats.versions[@backingInt(version) - 1] += 1;
        const now_seconds = now_ns / ns_per_s;
        const result = gossip.validator.validate_pq(&envelope, now_seconds);
        result catch |err| {
            const timestamp = envelope.base.payload.timestamp;
            gossip.stats.failed[@backingInt(validity.reason_of(err, timestamp, now_seconds))] += 1;
        };
        gossip.checked_hash = envelope.base.payload_hash;
        return validity.acceptance(result);
    }

    /// Decodes a pending message, reusing the bytes the message-id hash decompressed when
    /// `scratch` still holds them. Afterwards `scratch` holds `id`'s bytes, or nothing.
    fn decode_event(
        gossip: *BlockGossip,
        version: block.Version,
        id: *const Id,
        data: []const u8,
    ) block.DecodeError!block.Envelope {
        if (gossip.scratch_id) |held| {
            if (std.mem.eql(u8, &held, id)) {
                const bytes = gossip.scratch[0..gossip.scratch_length];
                const header = snappy.decode_header(data) catch unreachable; // Hashed valid.
                assert(header.decoded_length == bytes.len);
                gossip.stats.decompress_reused += 1;
                return block.decode_decompressed(version, bytes);
            }
        }
        gossip.scratch_id = null;
        return block.decode(version, data, gossip.scratch);
    }

    fn decode_pq_event(
        gossip: *BlockGossip,
        version: block.Version,
        id: *const Id,
        data: []const u8,
    ) pq_block.DecodeError!pq_block.Envelope {
        if (gossip.scratch_id) |held| {
            if (std.mem.eql(u8, &held, id)) {
                const bytes = gossip.scratch[0..gossip.scratch_length];
                const header = snappy.decode_header(data) catch unreachable; // Hashed valid.
                assert(header.decoded_length == bytes.len);
                gossip.stats.decompress_reused += 1;
                return pq_block.decode_decompressed(version, bytes);
            }
        }
        gossip.scratch_id = null;
        return pq_block.decode(version, data, gossip.scratch);
    }

    fn queue_accepted(
        gossip: *BlockGossip,
        event: *const router_module.Event,
        payload_hash: primitives.B256,
        is_pq: bool,
    ) void {
        const id = &event.id;
        // `check` just decoded these bytes from the router's cache.
        const data = gossip.router.message_data(id) orelse unreachable;
        _ = gossip.accepted_store.put(id, event.topic, data, true) orelse {
            gossip.stats.accepted_dropped += 1; // Larger than the whole store.
            return;
        };
        if (gossip.accepted_count == accepted_max) {
            gossip.accepted_head = (gossip.accepted_head + 1) % accepted_max;
            gossip.accepted_count -= 1;
            gossip.stats.accepted_dropped += 1;
        }
        const tail = (gossip.accepted_head + gossip.accepted_count) % accepted_max;
        gossip.accepted[tail] = id.*;
        gossip.accepted_hashes[tail] = payload_hash;
        gossip.accepted_is_pq[tail] = is_pq;
        gossip.accepted_count += 1;
        assert(gossip.accepted_count <= accepted_max);
    }

    /// Next accepted block for consensus, decoded into `scratch` (>= 10 MiB). Blocks the
    /// accepted store had to evict (a consumer `accepted_bytes` behind) are skipped.
    pub fn pop_block(gossip: *BlockGossip, scratch: []u8) ?block.Envelope {
        assert(scratch.len >= snappy.gossip_size_max);
        while (gossip.accepted_count > 0) {
            const id = gossip.accepted[gossip.accepted_head];
            const payload_hash = gossip.accepted_hashes[gossip.accepted_head];
            const is_pq = gossip.accepted_is_pq[gossip.accepted_head];
            gossip.accepted_head = (gossip.accepted_head + 1) % accepted_max;
            gossip.accepted_count -= 1;
            const entry = gossip.accepted_store.find(&id) orelse {
                gossip.stats.accepted_evicted += 1;
                continue;
            };
            const data = gossip.accepted_store.data(entry);
            const info = gossip.topic_info(entry.topic);
            assert(info.is_pq == is_pq);
            // The envelope borrows `scratch`, so the stored copy can go now; its bytes are
            // reclaimed when it reaches the store's head.
            gossip.accepted_store.forget(entry);
            assert(gossip.accepted_store.find(&id) == null);
            // Validation already decoded this exact message successfully.
            if (is_pq) {
                var envelope = pq_block.decode_known_hash(
                    info.version,
                    data,
                    scratch,
                    payload_hash,
                ) catch unreachable;
                envelope.base.pq_authenticated = true;
                assert(envelope.base.pq_authenticated);
                return envelope.base;
            }
            var envelope = block.decode_known_hash(info.version, data, scratch, payload_hash) catch
                unreachable;
            envelope.pq_authenticated = false;
            assert(!envelope.pq_authenticated);
            return envelope;
        }
        return null;
    }

    pub const PublishError = block.EncodeError || Router.PublishError;

    /// Signs, compresses, and publishes a sequencer block. Returns its message id.
    pub fn publish(
        gossip: *BlockGossip,
        secret_key: [32]u8,
        parent_beacon_block_root: ?primitives.B256,
        payload: block.ExecutionPayload,
        now_ns: u64,
    ) PublishError!Id {
        const index = @backingInt(payload.version) - 1;
        const topic = gossip.topics[index];
        if (!gossip.router.is_subscribed(topic)) {
            gossip.stats.blocked_outbound[index] += 1;
            return error.NotSubscribed;
        }
        if (block.signed_length(payload) > publish_size_max) return error.TooLarge;
        const message = try block.encode_signed(
            gossip.chain_id,
            secret_key,
            parent_beacon_block_root,
            payload,
            gossip.publish_scratch,
            &gossip.compressor,
            gossip.publish_output,
        );
        // Remember our own block so echoes of it count as duplicates at this height. A
        // republish, or more blocks at one height than the table keeps, is not recorded
        // again (`insert` requires a passing `check`).
        const seen = &gossip.validator.seen;
        if (seen.check(payload.block_number, payload.block_hash)) |_| {
            seen.insert(payload.block_number, payload.block_hash);
        } else |_| {}
        const id = try gossip.router.publish(topic, message, now_ns);
        gossip.stats.published += 1;
        return id;
    }

    pub const PublishPqError = pq_block.EncodeError || Router.PublishError;

    /// Signs a sequencer block with both secp256k1 and CNSA 2.0 ML-DSA-87 and publishes it.
    /// In `.hybrid` mode also publishes the classical message on the classical topic.
    pub fn publish_pq(
        gossip: *BlockGossip,
        secp_secret: [32]u8,
        pq_secret: *const pq.MlDsa87.SecretKey,
        parent_beacon_block_root: ?primitives.B256,
        payload: block.ExecutionPayload,
        now_ns: u64,
    ) PublishPqError!Id {
        assert(pq_secret.len == pq.MlDsa87.secret_key_length);
        const index = @backingInt(payload.version) - 1;
        assert(index < versions.len);
        const pq_topic = gossip.pq_topics[index] orelse return error.NotSubscribed;
        if (!gossip.router.is_subscribed(pq_topic)) {
            gossip.stats.blocked_outbound[index] += 1;
            return error.NotSubscribed;
        }
        if (pq_block.signed_length(payload) > publish_size_max) return error.TooLarge;
        const message = try pq_block.encode_signed(
            gossip.chain_id,
            secp_secret,
            pq_secret,
            parent_beacon_block_root,
            payload,
            gossip.publish_scratch,
            &gossip.compressor,
            gossip.publish_output,
        );
        const pq_seen = &gossip.validator.pq_seen;
        if (pq_seen.check(payload.block_number, payload.block_hash)) |_| {
            pq_seen.insert(payload.block_number, payload.block_hash);
        } else |_| {}
        const id = try gossip.router.publish(pq_topic, message, now_ns);
        gossip.stats.published += 1;
        gossip.stats.pq_published += 1;
        if (gossip.pq_mode == .hybrid) {
            // PQ already succeeded; do not fail the call if the classical dual-publish fails,
            // so a caller retry never double-publishes on the PQ topic.
            _ = gossip.publish(secp_secret, parent_beacon_block_root, payload, now_ns) catch {
                gossip.stats.hybrid_classical_publish_failed += 1;
            };
        }
        return id;
    }

    pub fn heartbeat(gossip: *BlockGossip, now_ns: u64) void {
        _ = gossip.retire_topics(now_ns);
        gossip.router.heartbeat(now_ns);
    }

    /// Unsubscribes block topics that can no longer carry a block inside the accepted
    /// timestamp window (base/base `retire_block_topics`). Retired topics are never
    /// rejoined, even if the clock moves backwards. Returns how many were retired.
    pub fn retire_topics(gossip: *BlockGossip, now_ns: u64) u32 {
        var retired: u32 = 0;
        for (versions, gossip.topics, 0..) |version, topic, index| {
            if (!block.is_topic_retired(gossip.validator.config, version, now_ns / ns_per_s)) {
                continue;
            }
            const retired_classical = gossip.router.unsubscribe(topic, now_ns);
            const retired_pq = if (gossip.pq_topics[index]) |pq_topic|
                gossip.router.unsubscribe(pq_topic, now_ns)
            else
                false;
            if (!retired_classical and !retired_pq) continue;
            gossip.stats.retirements[index] += 1;
            retired += 1;
        }
        assert(retired <= versions.len);
        return retired;
    }
};

test {
    _ = @import("handler_test.zig");
}

test "gossip: PQ modes off, hybrid, require, key rotation, and PQ topic retirement" {
    const testing = std.testing;
    const Prng = @import("../../../testing/prng.zig").Prng;
    const common_secp = @import("../../../common/crypto/secp256k1/root.zig");
    const consensus_types = @import("../../../common/consensus/root.zig");
    const ssz = @import("ssz_payload.zig");
    const peer_id_mod = @import("../peers/peer_id.zig");
    const rpc_mod = @import("rpc.zig");
    var rollup: rollup_config.RollupConfig = .{ .l2_chain_id = 8453 };
    rollup.upgrades.set(.ecotone, 0);
    var secret: [32]u8 = @splat(0);
    secret[31] = 5;
    const signer: primitives.Address = .{ .bytes = try common_secp.address(secret) };
    const pq_seed: [pq.MlDsa87.seed_length]u8 = @splat(0x21);
    const kp = pq.MlDsa87.keygen_deterministic(&pq_seed);
    var prng_a = Prng.init(1);
    var prng_b = Prng.init(2);
    const off_gossip = try BlockGossip.create(testing.allocator, .{
        .rollup = &rollup,
        .unsafe_block_signer = signer,
        .mcache = .{ .entries_max = 16, .arena_bytes = 64 * 1024 },
        .accepted_bytes = 64 * 1024,
    }, prng_a.random());
    defer off_gossip.destroy(testing.allocator);
    var tx_buf: [512]u8 = undefined;
    const dep: consensus_types.Envelope = .{ .deposit = .{
        .source_hash = .zero,
        .from = .zero,
        .to = .create,
        .mint = 0,
        .value = 0,
        .gas_limit = 1_000_000,
        .is_system_transaction = false,
        .input = "hybrid",
    } };
    const enc = dep.encode_to(tx_buf[256..]);
    const root: primitives.B256 = .{ .bytes = @splat(0xcc) };
    var payload: ssz.ExecutionPayload = .{
        .version = .v3,
        .block_number = 1,
        .timestamp = 2_000_000,
        .gas_limit = 30_000_000,
        .base_fee_per_gas = 1,
        .extra_data = "base",
        .transactions = ssz.Transactions.encode(tx_buf[0..256], &.{enc}),
    };
    payload.block_hash = try validity.block_hash(&rollup, &payload, root);
    const now_ns: u64 = 2_000_000 * ns_per_s;
    // `.off` refuses `publish_pq`.
    try testing.expectError(
        error.NotSubscribed,
        off_gossip.publish_pq(secret, &kp.secret_key, root, payload, now_ns),
    );
    // `.hybrid` publishes on both PQ and classical topics; receiver accepts after PQ key rotation.
    const pub_h = try BlockGossip.create(testing.allocator, .{
        .rollup = &rollup,
        .unsafe_block_signer = signer,
        .pq_mode = .hybrid,
        .mcache = .{ .entries_max = 16, .arena_bytes = 64 * 1024 },
        .accepted_bytes = 64 * 1024,
        .mesh = .{ .flood_publish = true },
    }, prng_a.random());
    defer pub_h.destroy(testing.allocator);
    const sub_r = try BlockGossip.create(testing.allocator, .{
        .rollup = &rollup,
        .unsafe_block_signer = signer,
        .pq_mode = .require,
        .mcache = .{ .entries_max = 16, .arena_bytes = 64 * 1024 },
        .accepted_bytes = 64 * 1024,
    }, prng_b.random());
    defer sub_r.destroy(testing.allocator);
    sub_r.set_unsafe_block_pq_signer(kp.public_key);
    var id_a: [34]u8 = @splat(1);
    var id_b: [34]u8 = @splat(2);
    id_a[0] = 0x12;
    id_a[1] = 32;
    id_b[0] = 0x12;
    id_b[1] = 32;
    const peer_b = peer_id_mod.from_bytes(&id_b) catch unreachable;
    const peer_a = peer_id_mod.from_bytes(&id_a) catch unreachable;
    const sa = pub_h.router.add_peer(peer_b, true, null, 0).?;
    const sb = sub_r.router.add_peer(peer_a, false, null, 0).?;
    const buf = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(buf);
    for (0..4) |_| {
        while (pub_h.router.drain(sa, buf)) |f| {
            const h = (try rpc_mod.frame_decode(f, rpc_mod.frame_size_max_default)).?;
            try sub_r.on_rpc(sb, h.payload, now_ns);
        }
        while (sub_r.router.drain(sb, buf)) |f| {
            const h = (try rpc_mod.frame_decode(f, rpc_mod.frame_size_max_default)).?;
            try pub_h.on_rpc(sa, h.payload, now_ns);
        }
        pub_h.heartbeat(now_ns);
        sub_r.heartbeat(now_ns);
    }
    _ = try pub_h.publish_pq(secret, &kp.secret_key, root, payload, now_ns);
    try testing.expectEqual(@as(u64, 1), pub_h.stats.pq_published);
    try testing.expectEqual(@as(u64, 2), pub_h.stats.published);
    while (pub_h.router.drain(sa, buf)) |f| {
        const h = (try rpc_mod.frame_decode(f, rpc_mod.frame_size_max_default)).?;
        try sub_r.on_rpc(sb, h.payload, now_ns);
    }
    const scratch = try testing.allocator.alloc(u8, snappy.gossip_size_max);
    defer testing.allocator.free(scratch);
    const popped = sub_r.pop_block(scratch).?;
    try testing.expect(popped.payload.block_hash.eql(payload.block_hash));
    try testing.expect(popped.pq_authenticated);
    try testing.expectEqual(@as(u64, 1), sub_r.stats.pq_accepted);
    // Partial-publish in `.hybrid` mode: if classical topic is unsubscribed after PQ succeeds,
    // `publish_pq` still succeeds and records `hybrid_classical_publish_failed`.
    _ = pub_h.router.unsubscribe(pub_h.topics[2], now_ns);
    payload.block_number = 2;
    payload.block_hash = try validity.block_hash(&rollup, &payload, root);
    _ = try pub_h.publish_pq(secret, &kp.secret_key, root, payload, now_ns);
    try testing.expectEqual(@as(u64, 2), pub_h.stats.pq_published);
    try testing.expectEqual(@as(u64, 1), pub_h.stats.hybrid_classical_publish_failed);
    // Heartbeat already retired v1/v2 PQ topics past ecotones age window.
    try testing.expectEqual([4]u64{ 1, 1, 0, 0 }, sub_r.stats.retirements);
    try testing.expect(!sub_r.router.is_subscribed(sub_r.pq_topics[0].?));
    try testing.expect(!sub_r.router.is_subscribed(sub_r.pq_topics[1].?));
    try testing.expect(sub_r.router.is_subscribed(sub_r.pq_topics[2].?));
}
