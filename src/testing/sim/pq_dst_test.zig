//! Deterministic Simulation Testing (DST) for post-quantum unsafe-block gossip and
//! PQ-hybrid libp2p Noise XXhfs (`Noise_XXhfs_25519+MLKEM1024_ChaChaPoly_SHA256`) under
//! a simulated Quantum Adversary.
//!
//! Runs real needlefish components (`p2p.Service`, `libp2p.Connection`, `BlockGossip`,
//! `pq_block`) over a seeded simulated network with latency, cross-link reordering,
//! packet drops/retransmissions, randomized partitions & healing, randomized verifier
//! crash & restart, per-node clock skew, and front-running quantum attacks.
//!
//! Invariants asserted on every seed:
//!   1. Quantum-Forgery Safety: ZERO forged blocks popped (even when signed with the
//!      real classical secp256k1 sequencer key), `pq_rejected > 0`, `decode_failed > 0`.
//!   2. Downgrade Resistance: ZERO classical `/noise` sessions establish under
//!      `pq_mode == .require`; all honest links verify `is_post_quantum()` and
//!      `remote_pq_public_key`.
//!   3. Liveness Under Faults & Quantum Attack: after healing, every honest verifier
//!      converges to the exact honest sequencer head height and block hash.
//!   4. Full Event-Trace Determinism: SHA3-256 `trace_hash` over every ordered simulation
//!      event is bit-identical across runs of the same seed and differs across seeds.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const pq = @import("../../common/crypto/pq/root.zig");
const common_secp256k1 = @import("../../common/crypto/secp256k1/root.zig");
const primitives = @import("../../common/primitives/root.zig");
const consensus_types = @import("../../common/consensus/root.zig");
const rollup_config = @import("../../consensus/protocol/rollup_config.zig");
const service_module = @import("../../consensus/p2p/service.zig");
const handler = @import("../../consensus/p2p/gossip/handler.zig");
const block = @import("../../consensus/p2p/gossip/block.zig");
const pq_block = @import("../../consensus/p2p/gossip/pq_block.zig");
const ssz = @import("../../consensus/p2p/gossip/ssz_payload.zig");
const snappy = @import("../../consensus/p2p/gossip/snappy.zig");
const validity = @import("../../consensus/p2p/gossip/validity.zig");
const rpc = @import("../../consensus/p2p/gossip/rpc.zig");
const connection_module = @import("../../consensus/p2p/libp2p/connection.zig");
const multistream = @import("../../consensus/p2p/libp2p/multistream.zig");
const noise_pq = @import("../../consensus/p2p/libp2p/noise_pq.zig");
const pq_identity = @import("../../consensus/p2p/libp2p/pq_identity.zig");
const enr = @import("../../consensus/p2p/peers/enr.zig");
const peer_id = @import("../../consensus/p2p/peers/peer_id.zig");
const score = @import("../../consensus/p2p/peers/score.zig");
const p2p_secp256k1 = @import("../../consensus/p2p/peers/secp256k1.zig");
const Prng = @import("../prng.zig").Prng;

const Service = service_module.Service;
const Slot = service_module.Slot;
const Connection = connection_module.Connection;
const CloseReason = connection_module.CloseReason;
const MlDsa87 = pq.MlDsa87;
const Sha3_256 = pq.Sha3_256;
const B256 = primitives.B256;

const ns_per_ms: u64 = std.time.ns_per_ms;
const ns_per_s: u64 = std.time.ns_per_s;
const chain_id: u64 = 8453;
const start_s: u64 = 2_000_000;
const step_ns: u64 = 50 * ns_per_ms;
const total_steps: u32 = 400;
const honest_blocks_total: u64 = 6;

const node_sequencer: usize = 0;
const node_verifier_first: usize = 1;
const verifier_count: usize = 3;
const node_adversary: usize = 4;
const node_count: usize = 5;

const LinkDef = struct { a: usize, b: usize };
const topology = [_]LinkDef{
    .{ .a = 0, .b = 1 },
    .{ .a = 0, .b = 2 },
    .{ .a = 0, .b = 3 },
    .{ .a = 1, .b = 2 },
    .{ .a = 2, .b = 3 },
    .{ .a = node_adversary, .b = 1 },
    .{ .a = node_adversary, .b = 2 },
    .{ .a = node_adversary, .b = 3 },
};
const link_count: usize = topology.len;
const beacon_root: B256 = .{ .bytes = @splat(0xbb) };

comptime {
    assert(node_verifier_first + verifier_count == node_adversary);
    assert(node_adversary + 1 == node_count);
    assert(link_count == 8);
}

const SimConfig = struct {
    pq_mode: handler.PqGossipMode = .require,
    score_level: score.Level = .off,
    ban_enabled: bool = false,
    ban_threshold: f64 = -100.0,
    score_inspect_interval_ns: u64 = 2 * ns_per_s,
    configure_pq_signer: bool = true,
};

const EventTag = enum(u8) {
    conn_established = 1,
    link_teardown = 2,
    partition = 3,
    crash = 4,
    honest_publish = 5,
    adversary_attack = 6,
    block_popped = 7,
    stats_delta = 8,
    peer_banned = 9,
};

const AttackKind = enum(u8) {
    wrong_pq_key = 0,
    random_pq_sig = 1,
    mutated_pq_sig = 2,
    classical_only = 3,
    non_canonical_v = 4,
    cross_chain_replay = 5,
    topic_version_swap = 6,
    snappy_bomb = 7,
};

const Schedule = struct {
    partition_verifier: usize,
    crash_verifier_idx: usize,
    partition_start: u32,
    partition_heal: u32,
    crash_step: u32,
    restart_step: u32,
    honest_steps: [honest_blocks_total]u32,
    front_run_steps: [honest_blocks_total]u32,
    post_attack_steps: [honest_blocks_total]u32,

    fn generate(prng: *Prng) Schedule {
        const part_off: usize = @intCast(prng.below(verifier_count));
        const crash_off: usize = (part_off + 1 + @as(usize, @intCast(prng.below(2)))) %
            verifier_count;
        assert(part_off != crash_off);
        const p_start: u32 = @intCast(prng.range(90, 120));
        const p_heal: u32 = p_start + @as(u32, @intCast(prng.range(35, 60)));
        const c_start: u32 = @intCast(prng.range(100, 135));
        const c_restart: u32 = c_start + @as(u32, @intCast(prng.range(20, 35)));

        var h_steps: [honest_blocks_total]u32 = undefined;
        h_steps[0] = @intCast(prng.range(80, 88));
        h_steps[1] = h_steps[0] + @as(u32, @intCast(prng.range(24, 32)));
        h_steps[2] = h_steps[1] + @as(u32, @intCast(prng.range(24, 32)));
        const after_faults = @max(p_heal, c_restart) + 45;
        h_steps[3] = @max(h_steps[2] + 30, after_faults);
        h_steps[4] = h_steps[3] + @as(u32, @intCast(prng.range(24, 32)));
        h_steps[5] = h_steps[4] + @as(u32, @intCast(prng.range(24, 32)));

        var front_steps: [honest_blocks_total]u32 = undefined;
        var post_steps: [honest_blocks_total]u32 = undefined;
        for (0..honest_blocks_total) |h| {
            front_steps[h] = h_steps[h] - @as(u32, @intCast(prng.range(4, 9)));
            post_steps[h] = h_steps[h] + @as(u32, @intCast(prng.range(3, 8)));
            assert(front_steps[h] < h_steps[h]);
            assert(post_steps[h] > h_steps[h]);
        }
        assert(h_steps[honest_blocks_total - 1] + 60 <= total_steps);
        return .{
            .partition_verifier = node_verifier_first + part_off,
            .crash_verifier_idx = node_verifier_first + crash_off,
            .partition_start = p_start,
            .partition_heal = p_heal,
            .crash_step = c_start,
            .restart_step = c_restart,
            .honest_steps = h_steps,
            .front_run_steps = front_steps,
            .post_attack_steps = post_steps,
        };
    }
};

const RunSummary = struct {
    honest_head_height: u64,
    honest_head_hash: B256,
    verifier_head_heights: [verifier_count]u64,
    verifier_head_hashes: [verifier_count]B256,
    verifier_popped: [verifier_count]u64,
    forged_popped: u64,
    total_pq_accepted: u64,
    total_pq_rejected: u64,
    total_decode_failed: u64,
    total_classical_blocked: u64,
    pq_connections_established: u64,
    classical_connections_established: u64,
    downgrades_blocked: u64,
    downgrades_succeeded: u64,
    corrupted_handshakes_blocked: u64,
    corrupted_handshakes_succeeded: u64,
    trace_hash: [32]u8,
};

const ChunkMeta = struct {
    offset: u32,
    len: u32,
    deliver_ns: u64,
};

const wire_chunks_max: usize = 128;
const wire_bytes_max: usize = 64 * 1024;

/// Seeded delayed byte stream representing one TCP direction under latency and drops.
const WireQueue = struct {
    data: [wire_bytes_max]u8 = undefined,
    chunks: [wire_chunks_max]ChunkMeta = undefined,
    head: usize = 0,
    count: usize = 0,
    write_pos: u32 = 0,
    last_deliver_ns: u64 = 0,

    fn reset(q: *WireQueue) void {
        q.head = 0;
        q.count = 0;
        q.write_pos = 0;
        q.last_deliver_ns = 0;
        assert(q.count == 0);
    }

    fn enqueue(q: *WireQueue, bytes: []const u8, now_ns: u64, prng: *Prng) bool {
        assert(bytes.len > 0);
        var pos: usize = 0;
        while (pos < bytes.len) {
            if (q.count == wire_chunks_max) return false;
            const take: usize = @min(bytes.len - pos, @as(usize, @intCast(prng.range(64, 1024))));
            if (q.write_pos + take > wire_bytes_max) {
                if (q.count > 0) return false;
                q.write_pos = 0;
            }
            const delay_ms = prng.range(5, 45) +
                if (prng.chance(1, 8)) prng.range(80, 180) else 0;
            const deliver_ns = @max(q.last_deliver_ns, now_ns + delay_ms * ns_per_ms);
            @memcpy(q.data[q.write_pos..][0..take], bytes[pos..][0..take]);
            const tail = (q.head + q.count) % wire_chunks_max;
            q.chunks[tail] = .{
                .offset = q.write_pos,
                .len = @intCast(take),
                .deliver_ns = deliver_ns,
            };
            q.write_pos += @intCast(take);
            q.count += 1;
            q.last_deliver_ns = deliver_ns;
            pos += take;
        }
        assert(q.count <= wire_chunks_max);
        return true;
    }

    fn peek_ready(q: *const WireQueue, now_ns: u64) ?[]const u8 {
        if (q.count == 0) return null;
        const meta = q.chunks[q.head];
        if (meta.deliver_ns > now_ns) return null;
        assert(meta.offset + meta.len <= wire_bytes_max);
        return q.data[meta.offset..][0..meta.len];
    }

    fn pop(q: *WireQueue) void {
        assert(q.count > 0);
        q.head = (q.head + 1) % wire_chunks_max;
        q.count -= 1;
        if (q.count == 0) q.write_pos = 0;
    }
};

const LinkState = struct {
    a: usize,
    b: usize,
    active: bool = false,
    partitioned: bool = false,
    dialer: ?Connection = null,
    listener: ?Connection = null,
    slot_a: ?Slot = null,
    slot_b: ?Slot = null,
    a_established: bool = false,
    b_established: bool = false,
    a_to_b: WireQueue = .{},
    b_to_a: WireQueue = .{},
};

const NodeState = struct {
    secret: p2p_secp256k1.SecretKey,
    peer: peer_id.PeerId,
    node_id: enr.NodeId,
    record: enr.Record,
    pq_keypair: pq_identity.KeyPair,
    pq_public_key: pq_identity.PublicKey,
    service: ?*Service = null,
    prng: Prng,
    clock_skew_ns: i64 = 0,
    crashed: bool = false,
};

const VerifierStatsSnap = struct {
    accepted: u64 = 0,
    rejected: u64 = 0,
    ignored: u64 = 0,
    pq_accepted: u64 = 0,
    pq_rejected: u64 = 0,
    decode_failed: u64 = 0,
};

fn random_valid_secp_secret(prng: *Prng) p2p_secp256k1.SecretKey {
    for (0..64) |_| {
        var secret: p2p_secp256k1.SecretKey = undefined;
        prng.fill(&secret);
        p2p_secp256k1.validate_secret_key(secret) catch continue;
        return secret;
    }
    unreachable;
}

fn make_conn_config(
    secret: p2p_secp256k1.SecretKey,
    prng: *Prng,
    now_ns: u64,
    pq_mode: connection_module.PqMode,
    pq_keypair: ?*const pq_identity.KeyPair,
) connection_module.Config {
    var pq_seed: ?pq_identity.Seed = null;
    if (pq_mode != .off and pq_keypair == null) {
        var seed: pq_identity.Seed = undefined;
        prng.fill(&seed);
        pq_seed = seed;
    }
    var cfg: connection_module.Config = .{
        .identity_secret = secret,
        .static_seed = undefined,
        .ephemeral_seed = undefined,
        .random_seed = prng.int(u64),
        .now_ns = now_ns,
        .gossip_frame_size_max = 64 * 1024,
        .pq_mode = pq_mode,
        .pq_keypair = pq_keypair,
        .pq_identity_seed = pq_seed,
        .pq_kem_seed = undefined,
        .pq_encaps_seed = undefined,
    };
    prng.fill(&cfg.static_seed);
    prng.fill(&cfg.ephemeral_seed);
    prng.fill(&cfg.pq_kem_seed);
    prng.fill(&cfg.pq_encaps_seed);
    assert(cfg.pq_mode == pq_mode);
    return cfg;
}

const SimWorld = struct {
    allocator: std.mem.Allocator,
    config: SimConfig,
    prng: Prng,
    trace: Sha3_256.Hasher,
    rollup: rollup_config.RollupConfig,
    seq_secp_secret: [32]u8,
    seq_signer: primitives.Address,
    seq_pq_kp: MlDsa87.KeyPair,
    adv_pq_kp: MlDsa87.KeyPair,
    nodes: [node_count]NodeState,
    links: [link_count]LinkState,
    global_ns: u64,
    honest_hashes: [honest_blocks_total + 1]B256 = @splat(B256.zero),
    honest_published: u64 = 0,
    last_honest_pq_sig: ?MlDsa87.Signature = null,
    verifier_head_heights: [verifier_count]u64 = @splat(0),
    verifier_head_hashes: [verifier_count]B256 = @splat(B256.zero),
    verifier_popped: [verifier_count]u64 = @splat(0),
    verifier_classical_popped: [verifier_count]u64 = @splat(0),
    verifier_snaps: [verifier_count]VerifierStatsSnap = @splat(.{}),
    forged_popped: u64 = 0,
    pq_connections_established: u64 = 0,
    classical_connections_established: u64 = 0,
    retained_pq_accepted: u64 = 0,
    retained_pq_rejected: u64 = 0,
    retained_decode_failed: u64 = 0,
    retained_classical_blocked: u64 = 0,
    adversary_min_score: [verifier_count]f64 = @splat(0.0),
    scratch: []u8,
    frame_buf: []u8,
    tx_storage: [512]u8 = undefined,
    compressor: snappy.Compressor = .{},

    fn create(allocator: std.mem.Allocator, seed: u64, config: SimConfig) !*SimWorld {
        const w = try allocator.create(SimWorld);
        errdefer allocator.destroy(w);
        w.allocator = allocator;
        w.config = config;
        w.prng = Prng.init(seed);
        w.trace = Sha3_256.Hasher.init();
        w.rollup = .{ .l2_chain_id = chain_id };
        w.rollup.upgrades.set(.ecotone, 0);
        w.global_ns = start_s * ns_per_s;
        w.honest_hashes = @splat(B256.zero);
        w.honest_published = 0;
        w.last_honest_pq_sig = null;
        w.verifier_head_heights = @splat(0);
        w.verifier_head_hashes = @splat(B256.zero);
        w.verifier_popped = @splat(0);
        w.verifier_classical_popped = @splat(0);
        w.verifier_snaps = @splat(.{});
        w.forged_popped = 0;
        w.pq_connections_established = 0;
        w.classical_connections_established = 0;
        w.retained_pq_accepted = 0;
        w.retained_pq_rejected = 0;
        w.retained_decode_failed = 0;
        w.retained_classical_blocked = 0;
        w.adversary_min_score = @splat(0.0);
        w.compressor = .{};

        w.seq_secp_secret = random_valid_secp_secret(&w.prng);
        w.seq_signer = .{ .bytes = try common_secp256k1.address(w.seq_secp_secret) };
        var seq_pq_seed: [MlDsa87.seed_length]u8 = undefined;
        w.prng.fill(&seq_pq_seed);
        w.seq_pq_kp = MlDsa87.keygen_deterministic(&seq_pq_seed);
        var adv_pq_seed: [MlDsa87.seed_length]u8 = undefined;
        w.prng.fill(&adv_pq_seed);
        w.adv_pq_kp = MlDsa87.keygen_deterministic(&adv_pq_seed);

        w.scratch = try allocator.alloc(u8, snappy.gossip_size_max);
        errdefer allocator.free(w.scratch);
        w.frame_buf = try allocator.alloc(u8, 64 * 1024);
        errdefer allocator.free(w.frame_buf);

        try w.init_nodes();
        for (topology, 0..) |def, idx| {
            w.links[idx] = .{ .a = def.a, .b = def.b };
        }
        assert(w.nodes[node_sequencer].service != null);
        assert(w.nodes[node_adversary].service == null);
        return w;
    }

    fn init_nodes(w: *SimWorld) !void {
        for (0..node_count) |idx| {
            const secret = random_valid_secp_secret(&w.prng);
            const pub_key = try p2p_secp256k1.public_key(secret);
            const id = peer_id.from_public_key(pub_key);
            const nid = enr.node_id_from_public_key(pub_key);
            const record = try enr.build(secret, .{
                .ip4 = .{ 10, 0, @intCast(idx), 1 },
                .udp = 9000,
                .tcp = 9222,
                .opstack = .{ .chain_id = chain_id },
            });
            var pq_seed: pq_identity.Seed = undefined;
            w.prng.fill(&pq_seed);
            const pq_kp = pq_identity.keypair_from_seed(&pq_seed);
            const pq_pk = pq_kp.public_key;
            const skew_ms: i64 = if (idx >= node_verifier_first and idx < node_adversary)
                @as(i64, @intCast(w.prng.below(4001))) - 2000
            else
                0;
            w.nodes[idx] = .{
                .secret = secret,
                .peer = id,
                .node_id = nid,
                .record = record,
                .pq_keypair = pq_kp,
                .pq_public_key = pq_pk,
                .service = null,
                .prng = Prng.init(w.prng.int(u64)),
                .clock_skew_ns = skew_ms * @as(i64, @intCast(ns_per_ms)),
                .crashed = false,
            };
            if (idx != node_adversary) {
                w.nodes[idx].service = try w.create_service(idx);
            }
        }
        assert(w.nodes[node_verifier_first].service != null);
    }

    fn create_service(w: *SimWorld, idx: usize) !*Service {
        assert(idx < node_adversary);
        const node = &w.nodes[idx];
        const pq_signer: ?MlDsa87.PublicKey = if (w.config.configure_pq_signer)
            w.seq_pq_kp.public_key
        else
            null;
        return Service.create(w.allocator, .{
            .rollup = &w.rollup,
            .unsafe_block_signer = w.seq_signer,
            .pq_mode = w.config.pq_mode,
            .unsafe_block_pq_signer = pq_signer,
            .disc = .{
                .chain_id = chain_id,
                .lookup_interval_ns = 60 * ns_per_s,
                .table = .{ .subnet_bucket_max = 0, .subnet_table_max = 0 },
            },
            .mcache = .{ .entries_max = 64, .arena_bytes = 256 * 1024 },
            .accepted_bytes = 256 * 1024,
            .score_level = w.config.score_level,
            .topic_scoring = w.config.score_level != .off,
            .ban_enabled = w.config.ban_enabled,
            .ban_threshold = w.config.ban_threshold,
            .score_inspect_interval_ns = w.config.score_inspect_interval_ns,
            .mesh = .{ .d = 4, .d_low = 2, .d_high = 6, .d_lazy = 3, .flood_publish = true },
        }, node.secret, node.record, node.prng.random());
    }

    fn destroy(w: *SimWorld) void {
        for (0..link_count) |idx| w.teardown_link(idx);
        for (&w.nodes) |*node| {
            if (node.service) |svc| svc.destroy(w.allocator);
            node.service = null;
        }
        w.allocator.free(w.frame_buf);
        w.allocator.free(w.scratch);
        w.allocator.destroy(w);
    }

    fn record_event(w: *SimWorld, tag: EventTag, a: u64, b: u64, extra: []const u8) void {
        assert(w.global_ns >= start_s * ns_per_s);
        var header: [25]u8 = undefined;
        header[0] = @backingInt(tag);
        std.mem.writeInt(u64, header[1..9], w.global_ns, .little);
        std.mem.writeInt(u64, header[9..17], a, .little);
        std.mem.writeInt(u64, header[17..25], b, .little);
        w.trace.update(&header);
        if (extra.len > 0) w.trace.update(extra);
        assert(header[0] == @backingInt(tag));
    }

    fn node_now_ns(w: *const SimWorld, idx: usize) u64 {
        assert(idx < node_count);
        const skew = w.nodes[idx].clock_skew_ns;
        const result = if (skew >= 0)
            w.global_ns + @as(u64, @intCast(skew))
        else
            w.global_ns -| @as(u64, @intCast(-skew));
        assert(result > 0);
        return result;
    }

    fn teardown_link(w: *SimWorld, link_idx: usize) void {
        const link = &w.links[link_idx];
        const was_active = link.active;
        if (link.slot_a) |slot| {
            if (w.nodes[link.a].service) |svc| svc.on_disconnected(slot, w.node_now_ns(link.a));
            link.slot_a = null;
        }
        if (link.slot_b) |slot| {
            if (w.nodes[link.b].service) |svc| svc.on_disconnected(slot, w.node_now_ns(link.b));
            link.slot_b = null;
        }
        if (link.dialer) |*d| d.deinit();
        if (link.listener) |*l| l.deinit();
        link.dialer = null;
        link.listener = null;
        link.active = false;
        link.a_established = false;
        link.b_established = false;
        link.a_to_b.reset();
        link.b_to_a.reset();
        if (was_active) w.record_event(.link_teardown, link_idx, 0, &.{});
        assert(!link.active);
    }

    fn connect_link(w: *SimWorld, link_idx: usize) !void {
        const link = &w.links[link_idx];
        assert(!link.active);
        if (link.partitioned) return;
        if (w.nodes[link.a].crashed or w.nodes[link.b].crashed) return;
        if (w.nodes[link.b].service) |svc| {
            if (svc.discovery.is_banned(w.nodes[link.a].node_id, w.node_now_ns(link.b))) return;
        }
        if (w.nodes[link.a].service) |svc| {
            if (svc.discovery.is_banned(w.nodes[link.b].node_id, w.node_now_ns(link.a))) return;
        }
        const d_cfg = make_conn_config(
            w.nodes[link.a].secret,
            &w.prng,
            w.node_now_ns(link.a),
            .require,
            &w.nodes[link.a].pq_keypair,
        );
        const l_cfg = make_conn_config(
            w.nodes[link.b].secret,
            &w.prng,
            w.node_now_ns(link.b),
            .require,
            &w.nodes[link.b].pq_keypair,
        );
        link.dialer = try Connection.init(w.allocator, .dialer, d_cfg);
        errdefer {
            if (link.dialer) |*d| d.deinit();
            link.dialer = null;
        }
        link.listener = try Connection.init(w.allocator, .listener, l_cfg);
        link.active = true;
        link.a_established = false;
        link.b_established = false;
        link.a_to_b.reset();
        link.b_to_a.reset();
        assert(link.active);
    }

    fn ensure_links(w: *SimWorld) !void {
        for (0..link_count) |idx| {
            if (!w.links[idx].active and !w.links[idx].partitioned) {
                try w.connect_link(idx);
            }
        }
    }

    fn partition_verifier_from_sequencer(w: *SimWorld, verifier_idx: usize) void {
        assert(verifier_idx >= node_verifier_first and verifier_idx < node_adversary);
        var partitioned_any = false;
        for (0..link_count) |idx| {
            if (w.links[idx].a == node_sequencer and w.links[idx].b == verifier_idx) {
                w.links[idx].partitioned = true;
                w.record_event(.partition, idx, 1, &.{});
                w.teardown_link(idx);
                partitioned_any = true;
            }
        }
        assert(partitioned_any);
    }

    fn heal_all_partitions(w: *SimWorld) !void {
        for (0..link_count) |idx| {
            if (w.links[idx].partitioned) {
                w.links[idx].partitioned = false;
                w.record_event(.partition, idx, 0, &.{});
            }
        }
        try w.ensure_links();
    }

    fn crash_verifier(w: *SimWorld, idx: usize) void {
        assert(idx >= node_verifier_first and idx < node_adversary);
        assert(!w.nodes[idx].crashed);
        w.record_event(.crash, idx, 1, &.{});
        for (0..link_count) |link_idx| {
            if (w.links[link_idx].a == idx or w.links[link_idx].b == idx) {
                w.teardown_link(link_idx);
            }
        }
        const svc = w.nodes[idx].service.?;
        w.retained_pq_accepted += svc.gossip.stats.pq_accepted;
        w.retained_pq_rejected += svc.gossip.stats.pq_rejected;
        w.retained_decode_failed += svc.gossip.stats.decode_failed;
        w.retained_classical_blocked += classical_blocked_count(svc);
        svc.destroy(w.allocator);
        w.nodes[idx].service = null;
        w.nodes[idx].crashed = true;
        w.verifier_snaps[idx - node_verifier_first] = .{};
        assert(w.nodes[idx].crashed);
    }

    fn restart_verifier(w: *SimWorld, idx: usize) !void {
        assert(idx >= node_verifier_first and idx < node_adversary);
        assert(w.nodes[idx].crashed);
        w.nodes[idx].service = try w.create_service(idx);
        w.nodes[idx].crashed = false;
        w.record_event(.crash, idx, 0, &.{});
        assert(w.nodes[idx].service != null);
    }

    fn build_payload_version(
        w: *SimWorld,
        version: block.Version,
        block_number: u64,
        extra_data: []const u8,
        salt: u8,
    ) !ssz.ExecutionPayload {
        assert(extra_data.len <= ssz.extra_data_size_max);
        var source_hash: [32]u8 = @splat(@truncate(block_number));
        source_hash[31] ^= salt;
        const deposit: consensus_types.Envelope = .{ .deposit = .{
            .source_hash = .{ .bytes = source_hash },
            .from = .zero,
            .to = .create,
            .mint = 0,
            .value = 0,
            .gas_limit = 1_000_000,
            .is_system_transaction = false,
            .input = extra_data,
        } };
        const encoded = deposit.encode_to(w.tx_storage[256..]);
        var payload: ssz.ExecutionPayload = .{
            .version = version,
            .block_number = block_number,
            .timestamp = w.global_ns / ns_per_s,
            .gas_limit = 30_000_000,
            .base_fee_per_gas = 1,
            .extra_data = extra_data,
            .transactions = ssz.Transactions.encode(w.tx_storage[0..256], &.{encoded}),
        };
        if (version == .v4) payload.withdrawals_root = .{ .bytes = @splat(0x44) };
        const root: ?B256 = if (block.has_parent_beacon_root(version)) beacon_root else null;
        payload.block_hash = try validity.block_hash(&w.rollup, &payload, root);
        assert(!payload.block_hash.eql(B256.zero));
        return payload;
    }

    fn build_payload(
        w: *SimWorld,
        block_number: u64,
        extra_data: []const u8,
        salt: u8,
    ) !ssz.ExecutionPayload {
        return w.build_payload_version(.v3, block_number, extra_data, salt);
    }

    fn publish_honest_block(w: *SimWorld, block_number: u64) !void {
        assert(block_number >= 1 and block_number <= honest_blocks_total);
        const payload = try w.build_payload(block_number, "honest-pq", 0);
        const svc = w.nodes[node_sequencer].service.?;
        _ = try svc.publish_block_pq(
            w.seq_secp_secret,
            &w.seq_pq_kp.secret_key,
            beacon_root,
            payload,
            w.node_now_ns(node_sequencer),
        );
        w.honest_hashes[block_number] = payload.block_hash;
        w.honest_published = block_number;
        w.record_event(.honest_publish, block_number, 0, &payload.block_hash.bytes);
        // Capture real ML-DSA-87 signature so the adversary can attempt 1-bit mutations.
        const msg = try pq_block.encode_signed(
            chain_id,
            w.seq_secp_secret,
            &w.seq_pq_kp.secret_key,
            beacon_root,
            payload,
            w.scratch,
            &w.compressor,
            w.frame_buf,
        );
        const env = try pq_block.decode(.v3, msg, w.scratch);
        w.last_honest_pq_sig = env.pq_signature;
        assert(w.honest_hashes[block_number].eql(payload.block_hash));
    }

    fn flood_forged_pq_block(w: *SimWorld, height: u64, variant: u8) !void {
        assert(variant <= 2);
        const payload = try w.build_payload(height, "quantum-forged", 0xA0 +% variant);
        const raw_len: usize = @intCast(pq_block.signed_length(payload));
        assert(raw_len <= w.scratch.len);
        const signed = try pq_block.encode_signed(
            chain_id,
            w.seq_secp_secret,
            &w.adv_pq_kp.secret_key,
            beacon_root,
            payload,
            w.scratch,
            &w.compressor,
            w.frame_buf,
        );
        const decompressed = try snappy.decompress(signed, w.scratch, snappy.gossip_size_max);
        assert(decompressed.len == raw_len);
        if (variant == 1) {
            w.prng.fill(w.scratch[block.signature_length..pq_block.hybrid_signature_length]);
        } else if (variant == 2) {
            if (w.last_honest_pq_sig) |real_sig| {
                w.scratch[block.signature_length..pq_block.hybrid_signature_length].* = real_sig;
                const flip_idx = block.signature_length +
                    @as(usize, @intCast(w.prng.below(pq_block.pq_signature_length)));
                w.scratch[flip_idx] ^= 0x01;
            }
        }
        const forged_msg = w.compressor.compress(w.scratch[0..raw_len], w.frame_buf);
        var topic_buf: [pq_block.topic_length_max]u8 = undefined;
        const topic_name = pq_block.topic(&topic_buf, chain_id, .v3);
        const kind: AttackKind = switch (variant) {
            0 => .wrong_pq_key,
            1 => .random_pq_sig,
            else => .mutated_pq_sig,
        };
        w.record_event(.adversary_attack, @backingInt(kind), height, topic_name);
        try w.adversary_send_publish(topic_name, forged_msg);
    }

    fn flood_forged_classical_block(w: *SimWorld, height: u64, salt: u8) !void {
        assert(height >= 1);
        const payload = try w.build_payload(height, "quantum-classical", salt);
        const forged_msg = try block.encode_signed(
            chain_id,
            w.seq_secp_secret,
            beacon_root,
            payload,
            w.scratch,
            &w.compressor,
            w.frame_buf,
        );
        var topic_buf: [block.topic_length_max]u8 = undefined;
        const topic_name = block.topic(&topic_buf, chain_id, .v3);
        w.record_event(
            .adversary_attack,
            @backingInt(AttackKind.classical_only),
            height,
            topic_name,
        );
        try w.adversary_send_publish(topic_name, forged_msg);
    }

    fn attack_non_canonical_v(w: *SimWorld, height: u64, bad_v: u8) !void {
        assert(bad_v > 1);
        const payload = try w.build_payload(height, "non-canon-v", bad_v);
        const raw_len: usize = @intCast(pq_block.signed_length(payload));
        const signed = try pq_block.encode_signed(
            chain_id,
            w.seq_secp_secret,
            &w.seq_pq_kp.secret_key,
            beacon_root,
            payload,
            w.scratch,
            &w.compressor,
            w.frame_buf,
        );
        const decompressed = try snappy.decompress(signed, w.scratch, snappy.gossip_size_max);
        assert(decompressed.len == raw_len);
        w.scratch[64] = bad_v;
        const reencoded = w.compressor.compress(w.scratch[0..raw_len], w.frame_buf);
        var topic_buf: [pq_block.topic_length_max]u8 = undefined;
        const topic_name = pq_block.topic(&topic_buf, chain_id, .v3);
        w.record_event(
            .adversary_attack,
            @backingInt(AttackKind.non_canonical_v),
            bad_v,
            topic_name,
        );
        try w.adversary_send_publish(topic_name, reencoded);
    }

    fn attack_cross_chain_replay(w: *SimWorld, height: u64) !void {
        assert(height >= 1);
        const payload = try w.build_payload(height, "cross-chain", 0xC1);
        const replayed = try pq_block.encode_signed(
            chain_id + 1,
            w.seq_secp_secret,
            &w.seq_pq_kp.secret_key,
            beacon_root,
            payload,
            w.scratch,
            &w.compressor,
            w.frame_buf,
        );
        var topic_buf: [pq_block.topic_length_max]u8 = undefined;
        const topic_name = pq_block.topic(&topic_buf, chain_id, .v3);
        w.record_event(
            .adversary_attack,
            @backingInt(AttackKind.cross_chain_replay),
            height,
            topic_name,
        );
        try w.adversary_send_publish(topic_name, replayed);
    }

    fn attack_topic_version_swap(w: *SimWorld, height: u64) !void {
        assert(height >= 1);
        const payload = try w.build_payload_version(.v4, height, "v4-on-v3", 0xD4);
        const swapped = try pq_block.encode_signed(
            chain_id,
            w.seq_secp_secret,
            &w.seq_pq_kp.secret_key,
            beacon_root,
            payload,
            w.scratch,
            &w.compressor,
            w.frame_buf,
        );
        var topic_buf: [pq_block.topic_length_max]u8 = undefined;
        const topic_name = pq_block.topic(&topic_buf, chain_id, .v3);
        w.record_event(
            .adversary_attack,
            @backingInt(AttackKind.topic_version_swap),
            height,
            topic_name,
        );
        try w.adversary_send_publish(topic_name, swapped);
    }

    fn attack_snappy_bomb(w: *SimWorld, height: u64) !void {
        assert(height >= 1);
        // Varint preamble declaring 10 MiB + 1 byte (exceeds snappy.gossip_size_max).
        const bomb = [_]u8{ 0x81, 0x80, 0x80, 0x05, 0x00 };
        var topic_buf: [pq_block.topic_length_max]u8 = undefined;
        const topic_name = pq_block.topic(&topic_buf, chain_id, .v3);
        w.record_event(.adversary_attack, @backingInt(AttackKind.snappy_bomb), height, topic_name);
        try w.adversary_send_publish(topic_name, &bomb);
    }

    fn adversary_send_publish(w: *SimWorld, topic_name: []const u8, data: []const u8) !void {
        assert(topic_name.len > 0 and data.len > 0);
        const SmallRpc = rpc.Rpc(.{
            .subscriptions_max = 1,
            .publish_max = 1,
            .ihave_max = 1,
            .iwant_max = 1,
            .graft_max = 1,
            .prune_max = 1,
            .idontwant_max = 1,
            .message_ids_max = 1,
            .peers_max = 1,
        });
        var msg_rpc: SmallRpc = .{};
        try msg_rpc.add_publish(.{ .topic = topic_name, .data = data });
        const payload_len: usize = @intCast(msg_rpc.encoded_length());
        var hdr_buf: [rpc.varint_length_max]u8 = undefined;
        const hdr = rpc.frame_header(&hdr_buf, payload_len);
        const framed = try w.allocator.alloc(u8, hdr.len + payload_len);
        defer w.allocator.free(framed);
        @memcpy(framed[0..hdr.len], hdr);
        _ = msg_rpc.encode(framed[hdr.len..]);

        for (0..link_count) |idx| {
            const link = &w.links[idx];
            if (link.a != node_adversary or !link.active or !link.a_established) continue;
            var dialer = &link.dialer.?;
            dialer.send_gossip(framed) catch {};
        }
    }

    fn step(w: *SimWorld) !void {
        w.global_ns += step_ns;
        for (0..node_adversary) |idx| {
            if (w.nodes[idx].service) |svc| {
                svc.tick(w.node_now_ns(idx));
                if (idx >= node_verifier_first) {
                    const v = idx - node_verifier_first;
                    if (svc.slot_of(&w.nodes[node_adversary].peer)) |adv_slot| {
                        const s = svc.gossip.router.peer_score_value(adv_slot);
                        if (s < w.adversary_min_score[v]) w.adversary_min_score[v] = s;
                    }
                }
                w.drain_service_commands(idx, svc);
            }
        }
        try w.pump_links();
        try w.drain_verifiers();
    }

    fn drain_service_commands(w: *SimWorld, node_idx: usize, svc: *Service) void {
        assert(node_idx < node_adversary);
        while (svc.pop_command()) |cmd| {
            switch (cmd) {
                .disconnect => |slot| {
                    w.record_event(.peer_banned, node_idx, slot, &.{});
                    for (0..link_count) |l_idx| {
                        const link = &w.links[l_idx];
                        if (!link.active) continue;
                        const match_a = link.a == node_idx and link.slot_a == slot;
                        const match_b = link.b == node_idx and link.slot_b == slot;
                        if (match_a or match_b) w.teardown_link(l_idx);
                    }
                },
                .dial => {},
            }
        }
    }

    fn pump_links(w: *SimWorld) !void {
        for (0..link_count) |idx| {
            const link = &w.links[idx];
            if (!link.active) continue;
            if (link.partitioned) {
                link.a_to_b.reset();
                link.b_to_a.reset();
                continue;
            }
            w.pump_outbound_gossip(idx);
            w.flush_link_direction(idx, true);
            if (!w.links[idx].active) continue;
            w.flush_link_direction(idx, false);
            if (!w.links[idx].active) continue;
            try w.deliver_link_direction(idx, true);
            if (!w.links[idx].active) continue;
            try w.deliver_link_direction(idx, false);
            if (!w.links[idx].active) continue;
            w.links[idx].dialer.?.tick(w.node_now_ns(link.a));
            w.links[idx].listener.?.tick(w.node_now_ns(link.b));
            try w.drain_conn_events(idx, true);
            if (!w.links[idx].active) continue;
            try w.drain_conn_events(idx, false);
        }
    }

    fn pump_outbound_gossip(w: *SimWorld, link_idx: usize) void {
        const link = &w.links[link_idx];
        assert(link.active);
        if (link.a_established) {
            if (link.slot_a) |slot| {
                if (w.nodes[link.a].service) |svc| {
                    while (svc.drain_gossip(slot, w.frame_buf)) |frame| {
                        link.dialer.?.send_gossip(frame) catch break;
                    }
                }
            }
        }
        if (link.b_established) {
            if (link.slot_b) |slot| {
                if (w.nodes[link.b].service) |svc| {
                    while (svc.drain_gossip(slot, w.frame_buf)) |frame| {
                        link.listener.?.send_gossip(frame) catch break;
                    }
                }
            }
        }
    }

    fn flush_link_direction(w: *SimWorld, link_idx: usize, a_to_b: bool) void {
        const link = &w.links[link_idx];
        assert(link.active);
        const conn = if (a_to_b) &link.dialer.? else &link.listener.?;
        const queue = if (a_to_b) &link.a_to_b else &link.b_to_a;
        for (0..8) |_| {
            const bytes = conn.flush(w.frame_buf);
            if (bytes.len == 0) break;
            if (!queue.enqueue(bytes, w.global_ns, &w.prng)) {
                w.teardown_link(link_idx);
                return;
            }
        }
    }

    fn deliver_link_direction(w: *SimWorld, link_idx: usize, a_to_b: bool) !void {
        const link = &w.links[link_idx];
        assert(link.active);
        const target = if (a_to_b) link.b else link.a;
        const conn = if (a_to_b) &link.listener.? else &link.dialer.?;
        const queue = if (a_to_b) &link.a_to_b else &link.b_to_a;
        const local_ns = w.node_now_ns(target);
        var delivered: u32 = 0;
        while (queue.peek_ready(w.global_ns)) |chunk| : (delivered += 1) {
            assert(delivered < wire_chunks_max);
            _ = conn.receive(chunk, local_ns) catch {
                w.teardown_link(link_idx);
                return;
            };
            queue.pop();
        }
    }

    fn drain_conn_events(w: *SimWorld, link_idx: usize, is_dialer: bool) !void {
        const link = &w.links[link_idx];
        assert(link.active);
        const self_idx = if (is_dialer) link.a else link.b;
        const peer_idx = if (is_dialer) link.b else link.a;
        const conn = if (is_dialer) &link.dialer.? else &link.listener.?;
        const local_ns = w.node_now_ns(self_idx);

        while (conn.pop_event()) |ev| {
            switch (ev) {
                .established => |remote| {
                    try w.on_conn_established(link_idx, is_dialer, peer_idx, remote, local_ns);
                },
                .gossip_frame => |frame| {
                    const maybe_slot = if (is_dialer) link.slot_a else link.slot_b;
                    if (maybe_slot) |slot| {
                        if (w.nodes[self_idx].service) |svc| {
                            svc.on_gossip_frame(slot, frame, local_ns);
                        }
                    }
                },
                .closed => {
                    w.teardown_link(link_idx);
                    return;
                },
                .identified, .ping_rtt_ns => {},
            }
        }
    }

    fn on_conn_established(
        w: *SimWorld,
        link_idx: usize,
        is_dialer: bool,
        peer_idx: usize,
        remote: peer_id.PeerId,
        local_ns: u64,
    ) !void {
        const link = &w.links[link_idx];
        const self_idx = if (is_dialer) link.a else link.b;
        const conn = if (is_dialer) &link.dialer.? else &link.listener.?;
        try testing.expect(remote.eql(&w.nodes[peer_idx].peer));
        const is_pq = conn.is_post_quantum();
        if (is_pq) {
            w.pq_connections_established += 1;
            const remote_pq = conn.remote_pq_public_key().?;
            try testing.expectEqualSlices(u8, &w.nodes[peer_idx].pq_public_key, &remote_pq);
        } else {
            w.classical_connections_established += 1;
        }
        const flags: u64 = (@as(u64, @intFromBool(is_dialer)) << 1) | @intFromBool(is_pq);
        w.record_event(.conn_established, link_idx, flags, remote.slice());
        if (is_dialer) link.a_established = true else link.b_established = true;
        if (w.nodes[self_idx].service) |svc| {
            const dir: @import("../../consensus/p2p/libp2p/connections.zig").Direction =
                if (is_dialer) .outbound else .inbound;
            if (dir == .inbound) {
                _ = svc.reserve_inbound(null);
            } else {
                svc.limits.begin(.outbound) catch {};
            }
            const slot = try svc.on_connected(remote, dir, null, local_ns);
            if (is_dialer) link.slot_a = slot else link.slot_b = slot;
        }
    }

    fn drain_verifiers(w: *SimWorld) !void {
        for (0..verifier_count) |v| {
            const idx = node_verifier_first + v;
            const svc = w.nodes[idx].service orelse continue;
            if (svc.slot_of(&w.nodes[node_adversary].peer)) |adv_slot| {
                const s = svc.gossip.router.peer_score_value(adv_slot);
                if (s < w.adversary_min_score[v]) w.adversary_min_score[v] = s;
            }
            w.record_stats_delta(v, svc);
            while (svc.pop_block(w.scratch)) |env| {
                const num = env.payload.block_number;
                const hash = env.payload.block_hash;
                if (w.config.pq_mode == .require) try testing.expect(env.pq_authenticated);
                const is_honest = num >= 1 and num <= honest_blocks_total and
                    w.honest_hashes[num].eql(hash);
                var ev_extra: [34]u8 = undefined;
                ev_extra[0..32].* = hash.bytes;
                ev_extra[32] = @intFromBool(env.pq_authenticated);
                ev_extra[33] = @intFromBool(!is_honest);
                w.record_event(.block_popped, v, num, &ev_extra);
                if (!env.pq_authenticated) {
                    w.verifier_classical_popped[v] += 1;
                    continue;
                }
                if (!is_honest) {
                    w.forged_popped += 1;
                } else {
                    w.verifier_popped[v] += 1;
                    if (num >= w.verifier_head_heights[v]) {
                        w.verifier_head_heights[v] = num;
                        w.verifier_head_hashes[v] = hash;
                    }
                }
            }
        }
    }

    fn record_stats_delta(w: *SimWorld, v: usize, svc: *const Service) void {
        assert(v < verifier_count);
        const st = &svc.gossip.stats;
        const curr: VerifierStatsSnap = .{
            .accepted = st.accepted,
            .rejected = st.rejected,
            .ignored = st.ignored,
            .pq_accepted = st.pq_accepted,
            .pq_rejected = st.pq_rejected,
            .decode_failed = st.decode_failed,
        };
        if (std.meta.eql(w.verifier_snaps[v], curr)) return;
        w.verifier_snaps[v] = curr;
        var buf: [48]u8 = undefined;
        std.mem.writeInt(u64, buf[0..8], curr.accepted, .little);
        std.mem.writeInt(u64, buf[8..16], curr.rejected, .little);
        std.mem.writeInt(u64, buf[16..24], curr.ignored, .little);
        std.mem.writeInt(u64, buf[24..32], curr.pq_accepted, .little);
        std.mem.writeInt(u64, buf[32..40], curr.pq_rejected, .little);
        std.mem.writeInt(u64, buf[40..48], curr.decode_failed, .little);
        w.record_event(.stats_delta, v, 0, &buf);
    }
};

fn classical_blocked_count(svc: *const Service) u64 {
    var total: u64 = 0;
    for (svc.gossip.topics) |topic_idx| {
        total += svc.gossip.router.stats.blocked_inbound[topic_idx];
    }
    assert(svc.gossip.topics.len == 4);
    return total;
}

/// Active MITM downgrade attacks against `pq_mode == .require` connections.
fn run_mitm_downgrade_attacks(
    allocator: std.mem.Allocator,
    prng: *Prng,
) !struct { blocked: u64, succeeded: u64 } {
    var blocked: u64 = 0;
    var succeeded: u64 = 0;

    // 1. MITM strips `/noise-pq/1.0.0` by replying `na` to a `.require` dialer.
    {
        const d_secret = random_valid_secp_secret(prng);
        var dialer = try Connection.init(
            allocator,
            .dialer,
            make_conn_config(d_secret, prng, 1, .require, null),
        );
        defer dialer.deinit();
        var flush_buf: [4 * multistream.frame_length_max]u8 = undefined;
        const proposal = dialer.flush(&flush_buf);
        assert(std.mem.indexOf(u8, proposal, noise_pq.protocol_id) != null);

        var mitm_out: [4 * multistream.frame_length_max]u8 = undefined;
        const hdr = multistream.encode(&mitm_out, multistream.header);
        const na = multistream.encode(mitm_out[hdr.len..], multistream.not_available);
        _ = dialer.receive(mitm_out[0 .. hdr.len + na.len], 2) catch {};
        if (dialer.is_established() or dialer.is_post_quantum()) {
            succeeded += 1;
        } else {
            try testing.expectEqual(CloseReason.negotiation_failed, dialer.closed_reason().?);
            blocked += 1;
        }
    }

    // 2. Classical `.off` peer vs `.require` peer (both directions).
    const modes = [_]struct { connection_module.PqMode, connection_module.PqMode }{
        .{ .off, .require },
        .{ .require, .off },
    };
    const scratch = try allocator.alloc(u8, 16 * 1024);
    defer allocator.free(scratch);
    for (modes) |pair| {
        const s_a = random_valid_secp_secret(prng);
        const s_b = random_valid_secp_secret(prng);
        var dialer = try Connection.init(
            allocator,
            .dialer,
            make_conn_config(s_a, prng, 1, pair[0], null),
        );
        defer dialer.deinit();
        var listener = try Connection.init(
            allocator,
            .listener,
            make_conn_config(s_b, prng, 1, pair[1], null),
        );
        defer listener.deinit();
        pump_raw_pair(&dialer, &listener, scratch);
        if (dialer.is_established() or listener.is_established()) {
            succeeded += 1;
        } else {
            blocked += 1;
        }
    }
    assert(blocked + succeeded == 3);
    return .{ .blocked = blocked, .succeeded = succeeded };
}

/// Corrupts random bytes of in-flight PQ Noise XXhfs handshake messages (ML-KEM-1024 & ML-DSA-87).
fn run_handshake_corruption_attacks(
    allocator: std.mem.Allocator,
    prng: *Prng,
) !struct { blocked: u64, succeeded: u64 } {
    var blocked: u64 = 0;
    var succeeded: u64 = 0;
    const scratch = try allocator.alloc(u8, 16 * 1024);
    defer allocator.free(scratch);

    for ([_]u32{ 1, 2, 3 }) |target_flight| {
        const s_a = random_valid_secp_secret(prng);
        const s_b = random_valid_secp_secret(prng);
        var dialer = try Connection.init(
            allocator,
            .dialer,
            make_conn_config(s_a, prng, 1, .require, null),
        );
        defer dialer.deinit();
        var listener = try Connection.init(
            allocator,
            .listener,
            make_conn_config(s_b, prng, 1, .require, null),
        );
        defer listener.deinit();

        var flight: u32 = 0;
        var negotiated = false;
        var corrupted = false;
        for (0..64) |round| {
            var moved: usize = 0;
            for ([_]struct { from: *Connection, to: *Connection }{
                .{ .from = &dialer, .to = &listener },
                .{ .from = &listener, .to = &dialer },
            }) |dir| {
                const bytes = dir.from.flush(scratch);
                if (bytes.len == 0) continue;
                moved += bytes.len;
                if (!negotiated and std.mem.indexOf(u8, bytes, noise_pq.protocol_id) != null) {
                    negotiated = true;
                } else if (negotiated and bytes.len > 64) {
                    flight += 1;
                    if (flight == target_flight) {
                        const pos: usize = 2 + @as(usize, @intCast(prng.below(bytes.len - 2)));
                        scratch[pos] ^= @as(u8, @intCast(prng.range(1, 255)));
                        corrupted = true;
                    }
                }
                _ = dir.to.receive(scratch[0..bytes.len], round + 2) catch {};
            }
            if (moved == 0) break;
        }
        try testing.expect(corrupted);
        if (dialer.is_established() or listener.is_established()) {
            succeeded += 1;
        } else {
            blocked += 1;
        }
    }
    assert(blocked + succeeded == 3);
    return .{ .blocked = blocked, .succeeded = succeeded };
}

fn pump_raw_pair(dialer: *Connection, listener: *Connection, scratch: []u8) void {
    assert(scratch.len >= 4096);
    var round: u64 = 0;
    while (round < 64) : (round += 1) {
        var moved: usize = 0;
        for ([_]struct { from: *Connection, to: *Connection }{
            .{ .from = dialer, .to = listener },
            .{ .from = listener, .to = dialer },
        }) |dir| {
            const bytes = dir.from.flush(scratch);
            if (bytes.len == 0) continue;
            moved += bytes.len;
            _ = dir.to.receive(bytes, round + 2) catch {};
        }
        if (moved == 0) break;
    }
    assert(round <= 64);
}

fn apply_schedule(w: *SimWorld, step_idx: u32, sched: *const Schedule) !void {
    assert(step_idx < total_steps);
    if (step_idx == sched.partition_start) {
        w.partition_verifier_from_sequencer(sched.partition_verifier);
    }
    if (step_idx == sched.crash_step) {
        w.crash_verifier(sched.crash_verifier_idx);
    }
    if (step_idx == sched.restart_step) {
        try w.restart_verifier(sched.crash_verifier_idx);
        try w.ensure_links();
    }
    if (step_idx == sched.partition_heal) {
        try w.heal_all_partitions();
    }
    for (0..honest_blocks_total) |h| {
        const height: u64 = h + 1;
        if (step_idx == sched.front_run_steps[h]) {
            try w.flood_forged_pq_block(height, @intCast(h % 2));
            try w.flood_forged_classical_block(height, @intCast(0xE0 + h));
        }
        if (step_idx == sched.honest_steps[h]) {
            try w.publish_honest_block(height);
        }
        if (step_idx == sched.post_attack_steps[h]) {
            try run_post_attack(w, h, height);
        }
    }
}

fn run_post_attack(w: *SimWorld, h: usize, height: u64) !void {
    assert(height >= 1 and height <= honest_blocks_total);
    switch (h) {
        0 => try w.attack_non_canonical_v(height, 27),
        1 => {
            try w.attack_non_canonical_v(height, 28);
            try w.attack_cross_chain_replay(height);
        },
        2 => try w.flood_forged_pq_block(height, 2),
        3 => try w.attack_topic_version_swap(height),
        4 => try w.attack_snappy_bomb(height),
        else => {
            try w.attack_non_canonical_v(height, 35);
            try w.flood_forged_pq_block(height, 2);
        },
    }
}

fn run_seed(allocator: std.mem.Allocator, seed: u64) !RunSummary {
    const w = try SimWorld.create(allocator, seed, .{});
    defer w.destroy();

    const mitm = try run_mitm_downgrade_attacks(allocator, &w.prng);
    const corrupt = try run_handshake_corruption_attacks(allocator, &w.prng);
    const sched = Schedule.generate(&w.prng);

    try w.ensure_links();

    var step_idx: u32 = 0;
    while (step_idx < total_steps) : (step_idx += 1) {
        try apply_schedule(w, step_idx, &sched);
        try w.step();
    }

    var total_pq_accepted = w.retained_pq_accepted;
    var total_pq_rejected = w.retained_pq_rejected;
    var total_decode_failed = w.retained_decode_failed;
    var total_classical_blocked = w.retained_classical_blocked;
    for (0..verifier_count) |v| {
        const svc = w.nodes[node_verifier_first + v].service.?;
        total_pq_accepted += svc.gossip.stats.pq_accepted;
        total_pq_rejected += svc.gossip.stats.pq_rejected;
        total_decode_failed += svc.gossip.stats.decode_failed;
        total_classical_blocked += classical_blocked_count(svc);
    }

    return .{
        .honest_head_height = w.honest_published,
        .honest_head_hash = w.honest_hashes[w.honest_published],
        .verifier_head_heights = w.verifier_head_heights,
        .verifier_head_hashes = w.verifier_head_hashes,
        .verifier_popped = w.verifier_popped,
        .forged_popped = w.forged_popped,
        .total_pq_accepted = total_pq_accepted,
        .total_pq_rejected = total_pq_rejected,
        .total_decode_failed = total_decode_failed,
        .total_classical_blocked = total_classical_blocked,
        .pq_connections_established = w.pq_connections_established,
        .classical_connections_established = w.classical_connections_established,
        .downgrades_blocked = mitm.blocked,
        .downgrades_succeeded = mitm.succeeded,
        .corrupted_handshakes_blocked = corrupt.blocked,
        .corrupted_handshakes_succeeded = corrupt.succeeded,
        .trace_hash = blk: {
            var trace_copy = w.trace;
            break :blk trace_copy.final();
        },
    };
}

fn assert_invariants(summary: RunSummary) !void {
    // 1. Quantum-Forgery Safety & Expanded Attack Matrix.
    try testing.expectEqual(@as(u64, 0), summary.forged_popped);
    try testing.expect(summary.total_pq_rejected > 0);
    try testing.expect(summary.total_decode_failed > 0);
    try testing.expect(summary.total_classical_blocked > 0);

    // 2. Downgrade Resistance.
    try testing.expectEqual(@as(u64, 0), summary.downgrades_succeeded);
    try testing.expectEqual(@as(u64, 3), summary.downgrades_blocked);
    try testing.expectEqual(@as(u64, 0), summary.corrupted_handshakes_succeeded);
    try testing.expectEqual(@as(u64, 3), summary.corrupted_handshakes_blocked);
    try testing.expectEqual(@as(u64, 0), summary.classical_connections_established);
    try testing.expect(summary.pq_connections_established >= 16);

    // 3. Liveness Under Faults & Quantum Attack.
    try testing.expectEqual(honest_blocks_total, summary.honest_head_height);
    for (0..verifier_count) |v| {
        try testing.expectEqual(summary.honest_head_height, summary.verifier_head_heights[v]);
        try testing.expect(summary.honest_head_hash.eql(summary.verifier_head_hashes[v]));
        try testing.expect(summary.verifier_popped[v] >= 3);
    }
    try testing.expect(summary.total_pq_accepted >= 12);
    try testing.expect(!std.mem.allEqual(u8, &summary.trace_hash, 0));
}

test "pq_dst: 12 seeds enforce quantum-forgery safety, front-running, attack matrix, and liveness" {
    const seeds = [_]u64{ 1, 2, 3, 7, 11, 19, 42, 77, 101, 256, 1337, 9001 };
    for (seeds) |seed| {
        const summary = try run_seed(testing.allocator, seed);
        try assert_invariants(summary);
    }
}

test "pq_dst: exact seed determinism and full event-trace SHA3-256 hash" {
    const first = try run_seed(testing.allocator, 42);
    const second = try run_seed(testing.allocator, 42);
    const other = try run_seed(testing.allocator, 43);
    try assert_invariants(first);
    try assert_invariants(other);
    try testing.expect(std.meta.eql(first, second));
    try testing.expectEqualSlices(u8, &first.trace_hash, &second.trace_hash);
    try testing.expect(!std.mem.eql(u8, &first.trace_hash, &other.trace_hash));
}

test "pq_dst: hybrid mode isolates PQ seen cache from quantum classical TooManyBlocks flood" {
    const w = try SimWorld.create(testing.allocator, 0x7071_0001, .{
        .pq_mode = .hybrid,
        .score_level = .light,
    });
    defer w.destroy();
    try w.ensure_links();
    for (0..70) |_| try w.step();

    // Quantum adversary with the real secp256k1 key floods 6 distinct classical-only blocks at H=1
    // BEFORE the honest sequencer publishes height 1.
    for (0..6) |i| {
        try w.flood_forged_classical_block(1, @intCast(0x40 + i));
        for (0..5) |_| try w.step();
    }
    for (0..30) |_| try w.step();

    const too_many_idx = @backingInt(validity.Reason.too_many_blocks);
    for (0..verifier_count) |v| {
        const svc = w.nodes[node_verifier_first + v].service.?;
        try testing.expect(svc.gossip.stats.failed[too_many_idx] >= 1);
        try testing.expect(w.verifier_classical_popped[v] >= validity.blocks_per_height_max);
        try testing.expectEqual(@as(u64, 0), w.verifier_popped[v]);
    }

    // Honest sequencer now publishes PQ block at the SAME height H=1: must NEVER be blocked!
    try w.publish_honest_block(1);
    for (0..50) |_| try w.step();

    try testing.expectEqual(@as(u64, 0), w.forged_popped);
    for (0..verifier_count) |v| {
        const svc = w.nodes[node_verifier_first + v].service.?;
        try testing.expect(svc.gossip.stats.pq_accepted >= 1);
        try testing.expectEqual(@as(u64, 1), w.verifier_head_heights[v]);
        try testing.expect(w.honest_hashes[1].eql(w.verifier_head_hashes[v]));
        try testing.expectEqual(@as(u64, 1), w.verifier_popped[v]);
    }
}

test "pq_dst: expanded attack matrix rejects non-canonical v, cross-chain, swap, and snappy bomb" {
    const w = try SimWorld.create(testing.allocator, 0x7071_0002, .{
        .pq_mode = .require,
        .score_level = .off,
    });
    defer w.destroy();
    try w.ensure_links();
    for (0..70) |_| try w.step();

    // 1. Non-canonical v re-encodings (v = 27, 28, 35) must fail decode_failed.
    for ([_]u8{ 27, 28, 35 }) |bad_v| {
        try w.attack_non_canonical_v(1, bad_v);
        for (0..10) |_| try w.step();
    }
    for (0..verifier_count) |v| {
        const svc = w.nodes[node_verifier_first + v].service.?;
        try testing.expect(svc.gossip.stats.decode_failed >= 3);
    }
    const decode_after_v = w.nodes[node_verifier_first].service.?.gossip.stats.decode_failed;

    // 2. Cross-chain replay (chain_id + 1) must be rejected.
    const rej_before_replay = w.nodes[node_verifier_first].service.?.gossip.stats.pq_rejected;
    try w.attack_cross_chain_replay(2);
    for (0..20) |_| try w.step();
    try testing.expect(
        w.nodes[node_verifier_first].service.?.gossip.stats.pq_rejected > rej_before_replay,
    );

    // 3. Topic/version swap (v4 payload on v3 PQ topic) must be rejected.
    const rej_before_swap = w.nodes[node_verifier_first].service.?.gossip.stats.pq_rejected;
    try w.attack_topic_version_swap(3);
    for (0..20) |_| try w.step();
    try testing.expect(
        w.nodes[node_verifier_first].service.?.gossip.stats.pq_rejected > rej_before_swap,
    );

    // 4. Snappy decompression bomb (> 10 MiB declared) must fail decode_failed.
    try w.attack_snappy_bomb(4);
    for (0..20) |_| try w.step();
    try testing.expect(
        w.nodes[node_verifier_first].service.?.gossip.stats.decode_failed > decode_after_v,
    );
    try testing.expectEqual(@as(u64, 0), w.forged_popped);
}

test "pq_dst: unconfigured PQ signer ignores PQ blocks without penalizing honest peer score" {
    const w = try SimWorld.create(testing.allocator, 0x7071_0003, .{
        .pq_mode = .require,
        .score_level = .light,
        .ban_enabled = true,
        .configure_pq_signer = false,
    });
    defer w.destroy();
    try w.ensure_links();
    for (0..70) |_| try w.step();

    // Publish 3 honest PQ blocks while verifiers have `unsafe_block_pq_signer == null`.
    for (1..4) |h| {
        try w.publish_honest_block(h);
        for (0..20) |_| try w.step();
    }

    for (0..verifier_count) |v| {
        const svc = w.nodes[node_verifier_first + v].service.?;
        try testing.expect(svc.gossip.stats.ignored >= 1);
        try testing.expectEqual(@as(u64, 0), svc.gossip.stats.rejected);
        try testing.expectEqual(@as(u64, 0), svc.gossip.stats.pq_rejected);
        try testing.expectEqual(@as(u64, 0), svc.stats.banned);
        try testing.expect(!svc.discovery.is_banned(
            w.nodes[node_sequencer].node_id,
            w.node_now_ns(node_verifier_first + v),
        ));
        if (svc.slot_of(&w.nodes[node_sequencer].peer)) |seq_slot| {
            try testing.expect(svc.gossip.router.peer_score_value(seq_slot) >= 0.0);
        }
        // Rotate in the expected PQ signer public key.
        svc.gossip.set_unsafe_block_pq_signer(w.seq_pq_kp.public_key);
    }

    // Block 4 published after PQ signer configuration must be accepted and popped.
    try w.publish_honest_block(4);
    for (0..40) |_| try w.step();
    for (0..verifier_count) |v| {
        try testing.expectEqual(@as(u64, 4), w.verifier_head_heights[v]);
        try testing.expect(w.honest_hashes[4].eql(w.verifier_head_hashes[v]));
    }
}

test "pq_dst: ban_enabled graylists and bans quantum adversary while honest peers converge" {
    const w = try SimWorld.create(testing.allocator, 0x7071_0004, .{
        .pq_mode = .require,
        .score_level = .light,
        .ban_enabled = true,
        .ban_threshold = -100.0,
        .score_inspect_interval_ns = 1 * ns_per_s,
    });
    defer w.destroy();
    try w.ensure_links();
    for (0..70) |_| try w.step();

    // Continuous quantum forgery attacks trigger graylisting and discovery banning.
    for (1..4) |h| {
        try w.flood_forged_pq_block(h, @intCast(h % 2));
        try w.publish_honest_block(h);
        for (0..25) |_| try w.step();
    }
    for (0..40) |_| try w.step();

    const adv_node_id = w.nodes[node_adversary].node_id;
    const seq_node_id = w.nodes[node_sequencer].node_id;
    try testing.expectEqual(@as(u64, 0), w.forged_popped);
    for (0..verifier_count) |v| {
        const idx = node_verifier_first + v;
        const svc = w.nodes[idx].service.?;
        const now = w.node_now_ns(idx);
        try testing.expect(w.adversary_min_score[v] < score.thresholds.graylist_threshold);
        try testing.expect(w.adversary_min_score[v] < -100.0);
        try testing.expect(svc.stats.banned >= 1);
        try testing.expect(svc.discovery.is_banned(adv_node_id, now));
        try testing.expect(!svc.discovery.is_banned(seq_node_id, now));
        if (svc.slot_of(&w.nodes[node_sequencer].peer)) |seq_slot| {
            try testing.expect(
                svc.gossip.router.peer_score_value(seq_slot) >= score.thresholds.graylist_threshold,
            );
        }
        try testing.expectEqual(@as(u64, 3), w.verifier_head_heights[v]);
        try testing.expect(w.honest_hashes[3].eql(w.verifier_head_hashes[v]));
    }
}
