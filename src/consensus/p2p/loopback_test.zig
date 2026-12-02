//! Real-socket interop: two full p2p `Network`s on the OS IO backend (kqueue on macOS,
//! io_uring on Linux) over 127.0.0.1. Each node knows only the other's ENR (never the
//! chain's default bootnodes, so no traffic leaves the host); they must find each other
//! through discv5 over real UDP (`recvfrom`/`sendto` completions), connect over libp2p on
//! real TCP, and both must gossip a signed block. Ports are picked by binding ephemeral
//! sockets first, so the test never collides with a running devnet or a parallel suite.
//! Stopping must drain every UDP completion (`Network.busy`) before `deinit`.

const std = @import("std");
const assert = std.debug.assert;
const io_module = @import("../../utilities/io/root.zig");
const network_module = @import("network.zig");
const options_module = @import("options.zig");
const enr = @import("peers/enr.zig");
const secp256k1 = @import("peers/secp256k1.zig");
const pq_identity = @import("libp2p/pq_identity.zig");
const ssz = @import("gossip/ssz_payload.zig");
const gossip_block = @import("gossip/block.zig");
const pq = @import("../../common/crypto/pq/root.zig");
const validity = @import("gossip/validity.zig");
const primitives = @import("../../common/primitives/root.zig");
const common_secp256k1 = @import("../../common/crypto/secp256k1/root.zig");
const rollup_config = @import("../protocol/rollup_config.zig");
const Prng = @import("../../testing/prng.zig").Prng;

const testing = std.testing;
const IO = io_module.IO;
const Network = network_module.Network(IO);
const ns_per_ms = std.time.ns_per_ms;
const ns_per_s = std.time.ns_per_s;
const chain_id = 8453;
const beacon_root: primitives.B256 = .{ .bytes = @splat(0xbb) };
/// Wall-clock budget for discovery plus connection; SimIo needs ~2 s of virtual time.
const connect_deadline_ns = 20 * ns_per_s;

const Ports = struct { tcp: u16, udp: u16 };
const Family = io_module.Address.Family;
const ip6_loopback: [16]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

fn loopback(family: Family, port: u16) io_module.Address {
    return switch (family) {
        .ip4 => io_module.Address.loopback(port),
        .ip6 => io_module.Address.ip6(ip6_loopback, port),
    };
}

/// Ephemeral TCP and UDP ports the kernel just handed out (then released).
fn free_ports(io: *IO, family: Family) !Ports {
    const tcp_fd = try io.open_socket_tcp(family);
    defer io.close_now(tcp_fd);
    const tcp = try io.listen(tcp_fd, loopback(family, 0), 1);
    const udp_fd = try io.open_socket_udp(family);
    defer io.close_now(udp_fd);
    const udp = try io.bind_udp(udp_fd, loopback(family, 0));
    assert(tcp.port != 0 and udp.port != 0);
    return .{ .tcp = tcp.port, .udp = udp.port };
}

const Pair = struct {
    io: IO,
    family: Family,
    networks: [2]Network,
    prngs: [2]Prng,
    secrets: [2]secp256k1.SecretKey,
    ports: [2]Ports,
    rollup: rollup_config.RollupConfig,
    sequencer_key: [32]u8,
    signer: primitives.Address,
    /// `Options` borrows its argument strings, so they live as long as the networks.
    flags: [2][3][64]u8,
    boot_flags: [2][enr.text_length_max + 16]u8,
    pq_mode_flag: ?[]const u8 = null,
    pq_gossip_flag: ?[]const u8 = null,
    pq_runtime: [2]network_module.PqRuntimeConfig = .{ .{}, .{} },

    fn init(pair: *Pair, family: Family, pq_mode_flag: ?[]const u8) !void {
        return pair.init_with_pq(family, pq_mode_flag, null, .{ .{}, .{} });
    }

    fn init_with_pq(
        pair: *Pair,
        family: Family,
        pq_mode_flag: ?[]const u8,
        pq_gossip_flag: ?[]const u8,
        pq_runtime: [2]network_module.PqRuntimeConfig,
    ) !void {
        pair.family = family;
        pair.pq_mode_flag = pq_mode_flag;
        pair.pq_gossip_flag = pq_gossip_flag;
        pair.pq_runtime = pq_runtime;
        pair.io = try io_module.init_for_test();
        errdefer pair.io.deinit();
        pair.rollup = .{ .l2_chain_id = chain_id, .block_time = 2 };
        pair.rollup.upgrades.set(.ecotone, 0);
        pair.sequencer_key = @splat(0);
        pair.sequencer_key[31] = 5;
        pair.signer = .{ .bytes = try common_secp256k1.address(pair.sequencer_key) };
        pair.secrets = .{ @splat(0), @splat(0) };
        pair.secrets[0][31] = 3;
        pair.secrets[1][31] = 4;
        pair.prngs = .{ Prng.init(1), Prng.init(2) };
        for (&pair.ports) |*ports| ports.* = try free_ports(&pair.io, family);
        try pair.init_network(0);
        errdefer pair.networks[0].deinit(testing.allocator);
        try pair.init_network(1);
        errdefer pair.networks[1].deinit(testing.allocator);
        for (&pair.networks) |*network| _ = try network.start();
    }

    fn init_network(pair: *Pair, index: usize) !void {
        const ports = pair.ports[index];
        var arguments: [6][]const u8 = undefined;
        var arg_count: usize = 4;
        arguments[0] = switch (pair.family) {
            .ip4 => "--p2p.listen.ip=127.0.0.1",
            .ip6 => "--p2p.listen.ip=::1",
        };
        arguments[1] = try std.fmt.bufPrint(&pair.flags[index][0], "--p2p.listen.tcp={d}", .{
            ports.tcp,
        });
        arguments[2] = try std.fmt.bufPrint(&pair.flags[index][1], "--p2p.listen.udp={d}", .{
            ports.udp,
        });
        const other = 1 - index;
        var fields: enr.Fields = .{
            .tcp = pair.ports[other].tcp,
            .udp = pair.ports[other].udp,
            .opstack = .{ .chain_id = chain_id },
        };
        switch (pair.family) {
            .ip4 => fields.ip4 = .{ 127, 0, 0, 1 },
            .ip6 => fields.ip6 = ip6_loopback,
        }
        const boot = try enr.build(pair.secrets[other], fields);
        var text: [enr.text_length_max]u8 = undefined;
        arguments[3] = try std.fmt.bufPrint(&pair.boot_flags[index], "--p2p.bootnodes={s}", .{
            enr.encode_text(&text, &boot),
        });
        if (pair.pq_mode_flag) |flag| {
            arguments[arg_count] = flag;
            arg_count += 1;
        }
        if (pair.pq_gossip_flag) |flag| {
            arguments[arg_count] = flag;
            arg_count += 1;
        }
        const options = try options_module.parse(arguments[0..arg_count]);
        try pair.networks[index].init_pq(
            testing.allocator,
            &pair.io,
            &pair.rollup,
            options,
            pair.secrets[index],
            pair.signer,
            pair.prngs[index].random(),
            index,
            pair.pq_runtime[index],
        );
    }

    fn deinit(pair: *Pair) void {
        for (&pair.networks) |*network| network.stop();
        var rounds: u32 = 0;
        while (pair.networks[0].busy() or pair.networks[1].busy()) : (rounds += 1) {
            assert(rounds < 2000); // Canceled UDP completions return promptly.
            pair.io.run_for_ns(ns_per_ms) catch break;
        }
        for (&pair.networks) |*network| network.deinit(testing.allocator);
        pair.io.deinit();
    }

    /// Runs the real event loop for up to `duration_ns` of wall-clock time.
    fn run(pair: *Pair, duration_ns: u64) !void {
        const start = pair.io.now_realtime_ns();
        while (pair.io.now_realtime_ns() - start < duration_ns) {
            try pair.io.run_for_ns(5 * ns_per_ms);
            for (&pair.networks) |*network| network.transport.execute_commands();
        }
    }

    /// Connected over libp2p and a discv5 handshake completed on each side (a UDP round
    /// trip both ways: boot ENRs are also dialed over TCP, so a connection alone does not
    /// prove discovery works).
    fn connected(pair: *const Pair) bool {
        for (&pair.networks) |*network| {
            if (network.peer_count() != 1) return false;
            if (network.service.discovery.stats.handshakes_completed == 0) return false;
        }
        return true;
    }

    fn payload(pair: *Pair, number: u64, variant: u64) !ssz.ExecutionPayload {
        var result: ssz.ExecutionPayload = .{
            .version = .v3,
            .block_number = number,
            .timestamp = pair.io.now_realtime_ns() / ns_per_s,
            .gas_limit = 30_000_000 + variant,
            .base_fee_per_gas = 1,
            .extra_data = "base",
        };
        result.block_hash = try validity.block_hash(&pair.rollup, &result, beacon_root);
        return result;
    }

    /// Publishes from `from` until the other node pops a block at `number` (up to 10
    /// tries, 0.5 s apart). Each try is a distinct block: a republished one is a gossip
    /// duplicate, so it would never be sent again if the mesh was still forming.
    fn deliver(pair: *Pair, from: usize, number: u64, scratch: []u8) !void {
        for (0..10) |variant| {
            const sent = try pair.payload(number, variant);
            const network = &pair.networks[from];
            _ = try network.publish_block(pair.sequencer_key, beacon_root, sent);
            try pair.run(500 * ns_per_ms);
            while (pair.networks[1 - from].pop_block(scratch)) |envelope| {
                if (envelope.payload.block_number == number) return;
            }
        }
        return error.BlockNotDelivered;
    }

    /// Publishes an ML-DSA-87 hybrid-signed block from `from` until the peer pops it with
    /// `pq_authenticated == true`.
    fn deliver_pq(
        pair: *Pair,
        from: usize,
        pq_secret: *const pq.MlDsa87.SecretKey,
        number: u64,
        scratch: []u8,
    ) !void {
        assert(from < 2);
        assert(pq_secret.len == pq.MlDsa87.secret_key_length);
        for (0..10) |variant| {
            const sent = try pair.payload(number, variant);
            const network = &pair.networks[from];
            _ = try network.publish_block_pq(pair.sequencer_key, pq_secret, beacon_root, sent);
            try pair.run(500 * ns_per_ms);
            while (pair.networks[1 - from].pop_block(scratch)) |envelope| {
                if (envelope.payload.block_number == number) {
                    try testing.expect(envelope.pq_authenticated);
                    return;
                }
            }
        }
        return error.BlockNotDelivered;
    }
};

test "p2p loopback: real UDP discovery, TCP libp2p, and gossip on the OS IO backend" {
    try expect_loopback(.ip4, null);
}

test "p2p loopback: the same over IPv6 (::1)" {
    try expect_loopback(.ip6, null);
}

test "p2p loopback: post-quantum Noise XXhfs require mode over real OS sockets" {
    try expect_loopback(.ip4, "--p2p.pq.mode=require");
}

test "p2p loopback: post-quantum Noise XXhfs and ML-DSA-87 gossip require mode" {
    const pq_seed: [32]u8 = @splat(0x73);
    const pq_kp = pq.MlDsa87.keygen_deterministic(&pq_seed);
    var entropy0: [32]u8 = @splat(0x19);
    var entropy1: [32]u8 = @splat(0x8c);
    entropy0[0] = 0xa1;
    entropy1[0] = 0xb2;
    const pair = try testing.allocator.create(Pair);
    defer testing.allocator.destroy(pair);
    try pair.init_with_pq(.ip4, "--p2p.pq.mode=require", "--p2p.pq.gossip=require", .{
        .{ .handshake_entropy = entropy0, .unsafe_block_pq_signer = pq_kp.public_key },
        .{ .handshake_entropy = entropy1, .unsafe_block_pq_signer = pq_kp.public_key },
    });
    defer pair.deinit();
    try wait_connected(pair);
    try expect_pq_established(pair);
    const scratch = try testing.allocator.alloc(u8, 10 << 20);
    defer testing.allocator.free(scratch);
    try pair.deliver_pq(0, &pq_kp.secret_key, 11, scratch);
    try pair.deliver_pq(1, &pq_kp.secret_key, 12, scratch);
    try testing.expect(pair.networks[0].service.gossip.stats.pq_published >= 1);
    try testing.expect(pair.networks[1].service.gossip.stats.pq_accepted >= 1);
    try expect_forged_blocks_rejected(pair, scratch);
}

fn wait_connected(pair: *Pair) !void {
    const start = pair.io.now_realtime_ns();
    while (!pair.connected()) {
        if (pair.io.now_realtime_ns() - start > connect_deadline_ns) {
            return error.NotConnected;
        }
        try pair.run(100 * ns_per_ms);
    }
    assert(pair.connected());
    for (&pair.networks) |*network| {
        try testing.expect(network.transport.stats.datagrams_received > 0);
        try testing.expect(network.transport.stats.datagrams_sent > 0);
        try testing.expectEqual(@as(u64, 0), network.transport.stats.datagram_receive_errors);
    }
}

fn expect_forged_blocks_rejected(pair: *Pair, scratch: []u8) !void {
    assert(pair.networks[0].options.pq_gossip == .require);
    assert(pair.networks[1].options.pq_gossip == .require);
    const forged_classical = try pair.payload(13, 0);
    // Classical-only outbound publish is refused in PQ require mode.
    try testing.expectError(
        error.NotSubscribed,
        pair.networks[0].publish_block(pair.sequencer_key, beacon_root, forged_classical),
    );
    // Even if a classical-only signed block is injected onto the PQ topic over the wire,
    // the remote peer rejects it and never queues it for consensus.
    const rejected_before = pair.networks[1].service.gossip.stats.pq_rejected;
    const sender_gossip = pair.networks[0].service.gossip;
    const raw_classical = try gossip_block.encode_signed(
        chain_id,
        pair.sequencer_key,
        beacon_root,
        forged_classical,
        sender_gossip.publish_scratch,
        &sender_gossip.compressor,
        sender_gossip.publish_output,
    );
    const pq_v3_topic = sender_gossip.pq_topics[2].?;
    _ = try sender_gossip.router.publish(pq_v3_topic, raw_classical, pair.io.now_realtime_ns());
    pair.networks[0].transport.pump_all();
    try pair.run(300 * ns_per_ms);
    try testing.expect(pair.networks[1].service.gossip.stats.pq_rejected > rejected_before);
    try testing.expect(pair.networks[1].pop_block(scratch) == null);
    // A quantum adversary with the classical key but wrong ML-DSA-87 key is also rejected.
    const rejected_after_classical = pair.networks[1].service.gossip.stats.pq_rejected;
    const wrong_seed: [32]u8 = @splat(0xee);
    const wrong_kp = pq.MlDsa87.keygen_deterministic(&wrong_seed);
    const forged_pq = try pair.payload(14, 0);
    _ = try pair.networks[0].publish_block_pq(
        pair.sequencer_key,
        &wrong_kp.secret_key,
        beacon_root,
        forged_pq,
    );
    try pair.run(300 * ns_per_ms);
    const pq_rejected = pair.networks[1].service.gossip.stats.pq_rejected;
    try testing.expect(pq_rejected > rejected_after_classical);
    try testing.expect(pair.networks[1].pop_block(scratch) == null);
}

fn expect_loopback(family: Family, pq_mode_flag: ?[]const u8) !void {
    const pair = try testing.allocator.create(Pair);
    defer testing.allocator.destroy(pair);
    try pair.init(family, pq_mode_flag);
    defer pair.deinit();
    const start = pair.io.now_realtime_ns();
    while (!pair.connected()) {
        if (pair.io.now_realtime_ns() - start > connect_deadline_ns) {
            return error.NotConnected;
        }
        try pair.run(100 * ns_per_ms);
    }
    for (&pair.networks) |*network| {
        // Discovery ran over real datagrams in both directions.
        try testing.expect(network.transport.stats.datagrams_received > 0);
        try testing.expect(network.transport.stats.datagrams_sent > 0);
        try testing.expectEqual(@as(u64, 0), network.transport.stats.datagram_receive_errors);
    }
    if (pq_mode_flag != null) {
        try expect_pq_established(pair);
    }
    const scratch = try testing.allocator.alloc(u8, 10 << 20);
    defer testing.allocator.free(scratch);
    try pair.deliver(0, 7, scratch);
    try pair.deliver(1, 8, scratch);
}

fn expect_pq_established(pair: *const Pair) !void {
    assert(pair.pq_mode_flag != null);
    for (&pair.networks, 0..) |*network, index| {
        try testing.expect(network.transport.stats.pq_established >= 1);
        const other_pq_pk = pair.networks[1 - index].transport.local_pq_public_key().?;
        var verified_links: u32 = 0;
        for (network.transport.links) |*link| {
            if (!link.connection_live or !link.connection.is_established()) continue;
            try testing.expect(link.connection.is_post_quantum());
            const remote_key = link.connection.remote_pq_public_key().?;
            try testing.expectEqualSlices(u8, other_pq_pk, &remote_key);
            const remote_peer = link.connection.remote_peer().?;
            const pinned = network.transport.pq_pins.lookup(&remote_peer).?;
            try testing.expectEqualSlices(
                u8,
                &pq_identity.public_key_fingerprint(other_pq_pk),
                &pinned,
            );
            verified_links += 1;
        }
        try testing.expect(verified_links >= 1);
    }
}
