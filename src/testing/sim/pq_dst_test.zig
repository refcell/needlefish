//! Deterministic Simulation Testing (DST) for post-quantum unsafe-block gossip and
//! PQ-hybrid libp2p Noise XXhfs (`Noise_XXhfs_25519+MLKEM1024_ChaChaPoly_SHA256`) under
//! a simulated Quantum Adversary.
//!
//! Runs real needlefish components (`p2p.Service`, `libp2p.Connection`, `BlockGossip`,
//! `pq_block`) over a seeded simulated network with latency, cross-link reordering,
//! packet drops/retransmissions, partitions & healing, verifier crash & restart, and
//! per-node clock skew.
//!
//! Invariants asserted on every seed:
//!   1. Quantum-Forgery Safety: ZERO forged blocks popped (even when signed with the
//!      real classical secp256k1 sequencer key), and `pq_rejected > 0`.
//!   2. Downgrade Resistance: ZERO classical `/noise` sessions establish under
//!      `pq_mode == .require`; all honest links verify `is_post_quantum()` and
//!      `remote_pq_public_key`.
//!   3. Liveness Under Faults & Quantum Attack: after healing, every honest verifier
//!      converges to the exact honest sequencer head height and block hash.
//!   4. Exact Seed Determinism: running seed 42 twice produces bit-identical results.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const pq = @import("../../common/crypto/pq/root.zig");
const common_secp256k1 = @import("../../common/crypto/secp256k1/root.zig");
const primitives = @import("../../common/primitives/root.zig");
const consensus_types = @import("../../common/consensus/root.zig");
const rollup_config = @import("../../consensus/protocol/rollup_config.zig");
const service_module = @import("../../consensus/p2p/service.zig");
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
const p2p_secp256k1 = @import("../../consensus/p2p/peers/secp256k1.zig");
const Prng = @import("../prng.zig").Prng;

const Service = service_module.Service;
const Slot = service_module.Slot;
const Connection = connection_module.Connection;
const CloseReason = connection_module.CloseReason;
const MlDsa87 = pq.MlDsa87;
const B256 = primitives.B256;

const ns_per_ms: u64 = std.time.ns_per_ms;
const ns_per_s: u64 = std.time.ns_per_s;
const chain_id: u64 = 8453;
const start_s: u64 = 2_000_000;
const step_ns: u64 = 50 * ns_per_ms;
const total_steps: u32 = 340;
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

const RunSummary = struct {
    honest_head_height: u64,
    honest_head_hash: B256,
    verifier_head_heights: [verifier_count]u64,
    verifier_head_hashes: [verifier_count]B256,
    verifier_popped: [verifier_count]u64,
    forged_popped: u64,
    total_pq_accepted: u64,
    total_pq_rejected: u64,
    total_classical_blocked: u64,
    pq_connections_established: u64,
    classical_connections_established: u64,
    downgrades_blocked: u64,
    downgrades_succeeded: u64,
    corrupted_handshakes_blocked: u64,
    corrupted_handshakes_succeeded: u64,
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
    record: enr.Record,
    pq_public_key: pq_identity.PublicKey,
    service: ?*Service = null,
    prng: Prng,
    clock_skew_ns: i64 = 0,
    crashed: bool = false,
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
) connection_module.Config {
    var cfg: connection_module.Config = .{
        .identity_secret = secret,
        .static_seed = undefined,
        .ephemeral_seed = undefined,
        .random_seed = prng.int(u64),
        .now_ns = now_ns,
        .gossip_frame_size_max = 64 * 1024,
        .pq_mode = pq_mode,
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
    prng: Prng,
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
    forged_popped: u64 = 0,
    pq_connections_established: u64 = 0,
    classical_connections_established: u64 = 0,
    retained_pq_accepted: u64 = 0,
    retained_pq_rejected: u64 = 0,
    retained_classical_blocked: u64 = 0,
    scratch: []u8,
    frame_buf: []u8,
    tx_storage: [512]u8 = undefined,
    compressor: snappy.Compressor = .{},

    fn create(allocator: std.mem.Allocator, seed: u64) !*SimWorld {
        const w = try allocator.create(SimWorld);
        errdefer allocator.destroy(w);
        w.allocator = allocator;
        w.prng = Prng.init(seed);
        w.rollup = .{ .l2_chain_id = chain_id };
        w.rollup.upgrades.set(.ecotone, 0);
        w.global_ns = start_s * ns_per_s;
        w.honest_hashes = @splat(B256.zero);
        w.honest_published = 0;
        w.last_honest_pq_sig = null;
        w.verifier_head_heights = @splat(0);
        w.verifier_head_hashes = @splat(B256.zero);
        w.verifier_popped = @splat(0);
        w.forged_popped = 0;
        w.pq_connections_established = 0;
        w.classical_connections_established = 0;
        w.retained_pq_accepted = 0;
        w.retained_pq_rejected = 0;
        w.retained_classical_blocked = 0;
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
            const record = try enr.build(secret, .{
                .ip4 = .{ 10, 0, @intCast(idx), 1 },
                .udp = 9000,
                .tcp = 9222,
                .opstack = .{ .chain_id = chain_id },
            });
            const pq_seed = pq_identity.derive_seed_from_secp256k1(secret);
            const pq_pk = pq_identity.keypair_from_seed(&pq_seed).public_key;
            const skew_ms: i64 = if (idx >= node_verifier_first and idx < node_adversary)
                @as(i64, @intCast(w.prng.below(4001))) - 2000
            else
                0;
            w.nodes[idx] = .{
                .secret = secret,
                .peer = id,
                .record = record,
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
    }

    fn create_service(w: *SimWorld, idx: usize) !*Service {
        assert(idx < node_adversary);
        const node = &w.nodes[idx];
        return Service.create(w.allocator, .{
            .rollup = &w.rollup,
            .unsafe_block_signer = w.seq_signer,
            .pq_mode = .require,
            .unsafe_block_pq_signer = w.seq_pq_kp.public_key,
            .disc = .{
                .chain_id = chain_id,
                .lookup_interval_ns = 60 * ns_per_s,
                .table = .{ .subnet_bucket_max = 0, .subnet_table_max = 0 },
            },
            .mcache = .{ .entries_max = 64, .arena_bytes = 256 * 1024 },
            .accepted_bytes = 256 * 1024,
            .ban_enabled = false,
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
        assert(!link.active);
    }

    fn connect_link(w: *SimWorld, link_idx: usize) !void {
        const link = &w.links[link_idx];
        assert(!link.active);
        if (link.partitioned) return;
        if (w.nodes[link.a].crashed or w.nodes[link.b].crashed) return;
        const d_cfg = make_conn_config(
            w.nodes[link.a].secret,
            &w.prng,
            w.node_now_ns(link.a),
            .require,
        );
        const l_cfg = make_conn_config(
            w.nodes[link.b].secret,
            &w.prng,
            w.node_now_ns(link.b),
            .require,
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

    fn crash_verifier(w: *SimWorld, idx: usize) void {
        assert(idx >= node_verifier_first and idx < node_adversary);
        assert(!w.nodes[idx].crashed);
        for (0..link_count) |link_idx| {
            if (w.links[link_idx].a == idx or w.links[link_idx].b == idx) {
                w.teardown_link(link_idx);
            }
        }
        const svc = w.nodes[idx].service.?;
        w.retained_pq_accepted += svc.gossip.stats.pq_accepted;
        w.retained_pq_rejected += svc.gossip.stats.pq_rejected;
        w.retained_classical_blocked += classical_blocked_count(svc);
        svc.destroy(w.allocator);
        w.nodes[idx].service = null;
        w.nodes[idx].crashed = true;
        assert(w.nodes[idx].crashed);
    }

    fn restart_verifier(w: *SimWorld, idx: usize) !void {
        assert(idx >= node_verifier_first and idx < node_adversary);
        assert(w.nodes[idx].crashed);
        w.nodes[idx].service = try w.create_service(idx);
        w.nodes[idx].crashed = false;
        assert(w.nodes[idx].service != null);
    }

    fn build_payload(
        w: *SimWorld,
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
            .version = .v3,
            .block_number = block_number,
            .timestamp = w.global_ns / ns_per_s,
            .gas_limit = 30_000_000,
            .base_fee_per_gas = 1,
            .extra_data = extra_data,
            .transactions = ssz.Transactions.encode(w.tx_storage[0..256], &.{encoded}),
        };
        payload.block_hash = try validity.block_hash(&w.rollup, &payload, beacon_root);
        assert(!payload.block_hash.eql(B256.zero));
        return payload;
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
        // Also capture the real ML-DSA-87 signature so the adversary can try 1-bit mutations.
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
        // `w.scratch[0..raw_len]` holds the uncompressed message with REAL secp256k1 sig!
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
        try w.adversary_send_publish(topic_name, forged_msg);
    }

    fn flood_forged_classical_block(w: *SimWorld, height: u64) !void {
        assert(height >= 1);
        const payload = try w.build_payload(height, "quantum-classical", 0xF0);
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
        try w.adversary_send_publish(topic_name, forged_msg);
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
            if (w.nodes[idx].service) |svc| svc.tick(w.node_now_ns(idx));
        }
        try w.pump_links();
        try w.drain_verifiers();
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
            w.flush_link_direction(idx, false);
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
        if (conn.is_post_quantum()) {
            w.pq_connections_established += 1;
            const remote_pq = conn.remote_pq_public_key().?;
            try testing.expectEqualSlices(u8, &w.nodes[peer_idx].pq_public_key, &remote_pq);
        } else {
            w.classical_connections_established += 1;
        }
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
            while (svc.pop_block(w.scratch)) |env| {
                const num = env.payload.block_number;
                const hash = env.payload.block_hash;
                if (num == 0 or num > honest_blocks_total or !w.honest_hashes[num].eql(hash)) {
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
            make_conn_config(d_secret, prng, 1, .require),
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
            make_conn_config(s_a, prng, 1, pair[0]),
        );
        defer dialer.deinit();
        var listener = try Connection.init(
            allocator,
            .listener,
            make_conn_config(s_b, prng, 1, pair[1]),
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

    // Corrupt flight 1 (dialer ML-KEM ekem), flight 2 (responder ct + ML-DSA sig),
    // and flight 3 (dialer ML-DSA sig).
    for ([_]u32{ 1, 2, 3 }) |target_flight| {
        const s_a = random_valid_secp_secret(prng);
        const s_b = random_valid_secp_secret(prng);
        var dialer = try Connection.init(
            allocator,
            .dialer,
            make_conn_config(s_a, prng, 1, .require),
        );
        defer dialer.deinit();
        var listener = try Connection.init(
            allocator,
            .listener,
            make_conn_config(s_b, prng, 1, .require),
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

fn run_seed(allocator: std.mem.Allocator, seed: u64) !RunSummary {
    const w = try SimWorld.create(allocator, seed);
    defer w.destroy();

    const mitm = try run_mitm_downgrade_attacks(allocator, &w.prng);
    const corrupt = try run_handshake_corruption_attacks(allocator, &w.prng);

    const partition_verifier: usize = node_verifier_first + @as(usize, @intCast(w.prng.below(2)));
    const crash_verifier_idx: usize = node_verifier_first + 2;
    assert(partition_verifier != crash_verifier_idx);

    try w.ensure_links();

    var step_idx: u32 = 0;
    while (step_idx < total_steps) : (step_idx += 1) {
        try apply_schedule(w, step_idx, partition_verifier, crash_verifier_idx);
        try w.step();
    }

    var total_pq_accepted = w.retained_pq_accepted;
    var total_pq_rejected = w.retained_pq_rejected;
    var total_classical_blocked = w.retained_classical_blocked;
    for (0..verifier_count) |v| {
        const svc = w.nodes[node_verifier_first + v].service.?;
        total_pq_accepted += svc.gossip.stats.pq_accepted;
        total_pq_rejected += svc.gossip.stats.pq_rejected;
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
        .total_classical_blocked = total_classical_blocked,
        .pq_connections_established = w.pq_connections_established,
        .classical_connections_established = w.classical_connections_established,
        .downgrades_blocked = mitm.blocked,
        .downgrades_succeeded = mitm.succeeded,
        .corrupted_handshakes_blocked = corrupt.blocked,
        .corrupted_handshakes_succeeded = corrupt.succeeded,
    };
}

fn apply_schedule(
    w: *SimWorld,
    step_idx: u32,
    partition_verifier: usize,
    crash_verifier_idx: usize,
) !void {
    assert(step_idx < total_steps);
    switch (step_idx) {
        80 => try w.publish_honest_block(1),
        85 => try w.flood_forged_pq_block(1, 0),
        90 => try w.flood_forged_classical_block(1),
        95 => {
            // Partition chosen verifier from sequencer (link 0 or 1).
            for (0..link_count) |idx| {
                if (w.links[idx].a == node_sequencer and w.links[idx].b == partition_verifier) {
                    w.links[idx].partitioned = true;
                    w.teardown_link(idx);
                }
            }
        },
        105 => try w.publish_honest_block(2),
        110 => try w.flood_forged_pq_block(2, 1),
        120 => w.crash_verifier(crash_verifier_idx),
        130 => try w.publish_honest_block(3),
        135 => try w.flood_forged_pq_block(3, 2),
        140 => try w.flood_forged_classical_block(3),
        145 => {
            try w.restart_verifier(crash_verifier_idx);
            try w.ensure_links();
        },
        165 => {
            // Heal all partitions and reconnect.
            for (0..link_count) |idx| w.links[idx].partitioned = false;
            try w.ensure_links();
        },
        220 => try w.publish_honest_block(4),
        225 => try w.flood_forged_pq_block(4, 0),
        245 => try w.publish_honest_block(5),
        250 => try w.flood_forged_classical_block(5),
        270 => try w.publish_honest_block(6),
        275 => try w.flood_forged_pq_block(6, 2),
        else => {},
    }
}

fn assert_invariants(summary: RunSummary) !void {
    // 1. Quantum-Forgery Safety.
    try testing.expectEqual(@as(u64, 0), summary.forged_popped);
    try testing.expect(summary.total_pq_rejected > 0);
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
}

test "pq_dst: 12 seeds enforce quantum-forgery safety, downgrade resistance, and liveness" {
    const seeds = [_]u64{ 1, 2, 3, 7, 11, 19, 42, 77, 101, 256, 1337, 9001 };
    for (seeds) |seed| {
        const summary = try run_seed(testing.allocator, seed);
        try assert_invariants(summary);
    }
}

test "pq_dst: exact seed determinism on seed 42" {
    const first = try run_seed(testing.allocator, 42);
    const second = try run_seed(testing.allocator, 42);
    try assert_invariants(first);
    try testing.expect(std.meta.eql(first, second));
}
