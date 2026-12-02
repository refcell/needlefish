//! TCP transport for `p2p.Service` over `utilities/io` (io_uring, kqueue, or SimIo).
//!
//! `Transport(IO)` owns a listener and a fixed table of links. Each link is one TCP socket
//! running the IO-free libp2p `Connection` pipeline (multistream -> noise -> yamux ->
//! meshsub/identify/ping). The transport executes the service's dial/disconnect commands,
//! reports connection lifecycle to the service, moves gossip frames both ways, and ticks
//! the service on a timer. One recv and one send are in flight per link at most.
//!
//! Closing: an open link calls `shutdown_now`, which completes its pending recv with end of
//! stream, and stays quarantined with its descriptor allocated until its in-flight
//! completions return; only then `close_now` frees the descriptor, so a reused descriptor
//! never meets a stale recv. A link still connecting closes at once (a late connect
//! result is ignored).
//!
//! Discovery: with `Config.discovery_listen` set, the transport binds a UDP socket and
//! keeps one `recvfrom` completion in flight, feeding each datagram to
//! `Service.on_datagram` as it arrives, and one `sendto` in flight, chained through
//! everything `Service.pop_datagram` queued. A receive error is retried on the next tick
//! (no hot loop). `stop` cancels both and closes the socket once both have returned;
//! `busy` is true until then.

const std = @import("std");
const assert = std.debug.assert;
const io_module = @import("../../utilities/io/root.zig");
const service_module = @import("service.zig");
const connection_module = @import("libp2p/connection.zig");
const pq_identity = @import("libp2p/pq_identity.zig");
const pq = @import("../../common/crypto/pq/root.zig");
const multiaddr = @import("peers/multiaddr.zig");
const ip = @import("peers/ip.zig");
const peer_id = @import("peers/peer_id.zig");
const rpc = @import("gossip/rpc.zig");
const router_module = @import("gossip/router.zig");

const Service = service_module.Service;
const Connection = connection_module.Connection;

pub const Config = struct {
    listen: io_module.Address,
    identity_secret: [32]u8,
    /// Fallback 64-bit seed for unit tests when `handshake_entropy` is null.
    seed: u64,
    /// Independent 256-bit entropy for the forward-secret handshake CSPRNG.
    handshake_entropy: ?[32]u8 = null,
    links_max: u32 = 32,
    tick_interval_ns: u64 = 50 * std.time.ns_per_ms,
    /// Largest gossip RPC (base/base `MAX_GOSSIP_SIZE`); bounds per-connection memory.
    gossip_frame_size_max: u32 = rpc.frame_size_max_default,
    backlog: u31 = 64,
    /// UDP address for discv5; null leaves datagrams to the caller.
    discovery_listen: ?io_module.Address = null,
    /// Post-quantum Noise transport mode (`off`, `prefer`, or `require`).
    pq_mode: connection_module.PqMode = .off,
    /// Optional 32-byte ML-DSA-87 PQ identity seed; null draws independently from the CSPRNG.
    pq_identity_seed: ?pq_identity.Seed = null,
};

/// Forward-secret 256-bit SHAKE256 CSPRNG for per-connection Noise and ML-KEM key material.
///
/// Every `fill` computes `out || next_key(32) = SHAKE256(key || counter || domain)` and
/// immediately overwrites `key = next_key`, so compromising state cannot recover prior keys.
pub const Csprng = struct {
    pub const domain = "needlefish-transport-csprng-v1";
    pub const key_length = 32;

    key: [key_length]u8,
    counter: u64 = 0,

    pub fn init(entropy: [key_length]u8) Csprng {
        assert(entropy.len == key_length);
        var state: Csprng = .{ .key = entropy, .counter = 0 };
        var empty: [0]u8 = .{};
        state.fill(&empty);
        assert(state.counter == 1);
        return state;
    }

    /// Domain-separated fallback for unit tests that only supply a `u64` seed;
    /// completely independent of `std.Random.DefaultPrng(seed)` used by discv5.
    pub fn init_from_seed(seed: u64, identity_secret: [32]u8) Csprng {
        assert(identity_secret.len == 32);
        var xof = pq.shake.Shake256.init();
        defer std.crypto.secureZero(u8, std.mem.asBytes(&xof));
        xof.update(domain);
        xof.update(":seed:");
        var seed_bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &seed_bytes, seed, .little);
        xof.update(&seed_bytes);
        xof.update(&identity_secret);
        var key: [key_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        xof.squeeze(&key);
        return init(key);
    }

    pub fn deinit(self: *Csprng) void {
        std.crypto.secureZero(u8, &self.key);
        self.counter = 0;
        assert(self.counter == 0);
        assert(std.mem.allEqual(u8, &self.key, 0));
    }

    pub fn fill(self: *Csprng, out: []u8) void {
        assert(self.counter < std.math.maxInt(u64));
        var xof = pq.shake.Shake256.init();
        defer std.crypto.secureZero(u8, std.mem.asBytes(&xof));
        var ctr_bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &ctr_bytes, self.counter, .little);
        xof.update(&self.key);
        xof.update(&ctr_bytes);
        xof.update(domain);
        if (out.len > 0) xof.squeeze(out);
        var next_key: [key_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &next_key);
        xof.squeeze(&next_key);
        self.key = next_key;
        self.counter += 1;
        assert(self.counter > 0);
    }

    pub fn int_u64(self: *Csprng) u64 {
        var bytes: [8]u8 = undefined;
        defer std.crypto.secureZero(u8, &bytes);
        self.fill(&bytes);
        return std.mem.readInt(u64, &bytes, .little);
    }
};

/// Datagrams moved each way per timer tick (bounds the work of one tick).
const socket_buffer_bytes = 16 * 1024;

pub fn Transport(comptime IO: type) type {
    return struct {
        const Self = @This();

        const State = enum { free, connecting, open, closing };

        const Link = struct {
            transport: *Self = undefined,
            state: State = .free,
            fd: IO.Fd = undefined,
            /// The descriptor is shut down and awaits `close_now` once the link is idle.
            fd_shut: bool = false,
            outbound: bool = false,
            dial_address: multiaddr.Multiaddr = .{},
            connection: Connection = undefined,
            connection_live: bool = false,
            slot: ?service_module.Slot = null,
            peer: peer_id.PeerId = undefined,
            recv_completion: IO.Completion = .{},
            send_completion: IO.Completion = .{},
            recv_inflight: bool = false,
            send_inflight: bool = false,
            recv_buffer: [socket_buffer_bytes]u8 = undefined,
            send_buffer: [socket_buffer_bytes]u8 = undefined,
            send_offset: usize = 0,
            send_length: usize = 0,
            /// The connection closed with bytes (e.g. its go-away) still being sent.
            close_after_send: bool = false,
            close_deadline_ns: u64 = 0,
        };

        /// How long a graceful close may wait for its last bytes before a hard close.
        const close_linger_ns = 2 * std.time.ns_per_s;

        allocator: std.mem.Allocator,
        io: *IO,
        service: *Service,
        config: Config,
        csprng: Csprng,
        /// Precomputed ML-DSA-87 identity keypair (computed once at init when `pq_mode != .off`).
        pq_keypair: ?pq_identity.KeyPair = null,
        /// Peer ML-DSA-87 key pins (explicit pre-pins + TOFU) blocking key swap & downgrade.
        pq_pins: pq_identity.PqPinTable = .{},
        listener: IO.Fd = undefined,
        listen_address: io_module.Address = undefined,
        udp: ?IO.Fd = null,
        udp_address: io_module.Address = undefined,
        udp_recv_completion: IO.Completion = .{},
        udp_send_completion: IO.Completion = .{},
        udp_receiving: bool = false,
        udp_sending: bool = false,
        udp_recv_buffer: [io_module.datagram_size_max]u8 = undefined,
        udp_send_buffer: [io_module.datagram_size_max]u8 = undefined,
        udp_send_length: u32 = 0,
        accept_completion: IO.Completion = .{},
        timer_completion: IO.Completion = .{},
        links: []Link,
        drain_buffer: []u8,
        stopped: bool = false,
        stats: Stats = .{},

        pub const Stats = struct {
            accepted: u64 = 0,
            dialed: u64 = 0,
            /// Connections established over post-quantum Noise (`/noise-pq/1.0.0`).
            pq_established: u64 = 0,
            /// Connections rejected because a pinned peer presented a different ML-DSA-87 key.
            pq_key_mismatches: u64 = 0,
            /// Connections rejected because a pinned PQ peer tried to downgrade to `/noise`.
            pq_downgrades_blocked: u64 = 0,
            dial_failures: u64 = 0,
            closed: u64 = 0,
            bytes_received: u64 = 0,
            bytes_sent: u64 = 0,
            /// Connections we closed with a go-away, and ones the remote closed that way.
            local_go_aways: u64 = 0,
            remote_go_aways: u64 = 0,
            datagrams_received: u64 = 0,
            datagrams_sent: u64 = 0,
            datagrams_dropped: u64 = 0,
            datagram_receive_errors: u64 = 0,
            /// Closes per connection-level reason (`connection.CloseReason`).
            close_reasons: [close_reason_count]u64 = @splat(0),
            /// Links torn down by a socket error or end of stream, with no connection reason.
            socket_closes: u64 = 0,
        };
        pub const close_reason_count = std.meta.fieldNames(connection_module.CloseReason).len;

        /// Allocates every link and buffer up front. `transport` must not move afterwards.
        pub fn init(
            transport: *Self,
            allocator: std.mem.Allocator,
            io: *IO,
            service: *Service,
            config: Config,
        ) !void {
            assert(config.links_max > 0 and config.tick_interval_ns > 0);
            assert(config.gossip_frame_size_max >= router_module.Router.drain_buffer_min);
            const links = try allocator.alloc(Link, config.links_max);
            errdefer allocator.free(links);
            for (links) |*link| link.* = .{};
            const drain_buffer = try allocator.alloc(u8, config.gossip_frame_size_max);
            var csprng = if (config.handshake_entropy) |entropy|
                Csprng.init(entropy)
            else
                Csprng.init_from_seed(config.seed, config.identity_secret);
            var pq_keypair: ?pq_identity.KeyPair = null;
            if (config.pq_mode != .off) {
                var pq_seed: pq_identity.Seed = config.pq_identity_seed orelse blk: {
                    var generated: pq_identity.Seed = undefined;
                    csprng.fill(&generated);
                    break :blk generated;
                };
                defer std.crypto.secureZero(u8, &pq_seed);
                pq_keypair = pq_identity.keypair_from_seed(&pq_seed);
            }
            var sanitized_config = config;
            sanitized_config.handshake_entropy = null;
            sanitized_config.pq_identity_seed = null;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&csprng));
            defer if (pq_keypair) |*kp| std.crypto.secureZero(u8, &kp.secret_key);
            transport.* = .{
                .allocator = allocator,
                .io = io,
                .service = service,
                .config = sanitized_config,
                .csprng = csprng,
                .pq_keypair = pq_keypair,
                .pq_pins = .{},
                .links = links,
                .drain_buffer = drain_buffer,
            };
            assert(transport.config.handshake_entropy == null);
            assert(transport.config.pq_identity_seed == null);
            for (links) |*link| link.transport = transport;
        }

        /// Frees memory. Call after `stop` and after the IO loop drained the completions.
        pub fn deinit(transport: *Self) void {
            for (transport.links) |*link| {
                if (link.connection_live) link.connection.deinit();
                if (link.fd_shut) transport.io.close_now(link.fd);
            }
            transport.csprng.deinit();
            if (transport.pq_keypair) |*kp| {
                std.crypto.secureZero(u8, &kp.secret_key);
            }
            std.crypto.secureZero(u8, &transport.config.identity_secret);
            transport.allocator.free(transport.drain_buffer);
            transport.allocator.free(transport.links);
        }

        /// Explicitly pins `peer` to `public_key`'s SHA3-256 ML-DSA-87 fingerprint.
        pub fn pin_pq_peer(
            transport: *Self,
            peer: peer_id.PeerId,
            public_key: *const pq_identity.PublicKey,
        ) bool {
            assert(public_key.len == pq_identity.public_key_length);
            return transport.pq_pins.pin_public_key(peer, public_key);
        }

        /// Explicitly pins `peer` to a 32-byte SHA3-256 ML-DSA-87 public-key fingerprint.
        pub fn pin_pq_fingerprint(
            transport: *Self,
            peer: peer_id.PeerId,
            fingerprint: pq_identity.Fingerprint,
        ) bool {
            assert(fingerprint.len == 32);
            return transport.pq_pins.pin(peer, fingerprint);
        }

        /// Pointer to this node's precomputed ML-DSA-87 public key, or null when PQ is off.
        pub fn local_pq_public_key(transport: *const Self) ?*const pq_identity.PublicKey {
            if (transport.pq_keypair) |*kp| return &kp.public_key;
            return null;
        }

        /// After a simulated process crash (`SimIo.crash`): every descriptor is already
        /// closed and every pending operation dropped without a callback, so forget them
        /// before `deinit` instead of closing them again.
        pub fn forget_after_crash(transport: *Self) void {
            transport.stopped = true;
            transport.udp = null;
            transport.udp_receiving = false;
            transport.udp_sending = false;
            for (transport.links) |*link| link.fd_shut = false;
            assert(transport.stopped);
        }

        /// Opens the listener and starts the accept loop and the service timer.
        pub fn start(transport: *Self) !void {
            const family: io_module.Address.Family = transport.config.listen.family;
            transport.listener = try transport.io.open_socket_tcp(family);
            errdefer transport.io.close_now(transport.listener);
            transport.listen_address = try transport.io.listen(
                transport.listener,
                transport.config.listen,
                transport.config.backlog,
            );
            if (transport.config.discovery_listen) |address| {
                const udp = try transport.io.open_socket_udp(address.family);
                errdefer transport.io.close_now(udp);
                transport.udp_address = try transport.io.bind_udp(udp, address);
                transport.udp = udp;
                transport.submit_recvfrom();
            }
            transport.submit_accept();
            transport.submit_timer();
        }

        /// Closes every link and the listener; no new operations are submitted.
        pub fn stop(transport: *Self) void {
            if (transport.stopped) return;
            transport.stopped = true;
            for (transport.links) |*link| {
                if (link.state == .open or link.state == .connecting) transport.teardown(link);
            }
            transport.io.close_now(transport.listener);
            if (transport.udp_receiving) transport.io.cancel(&transport.udp_recv_completion);
            if (transport.udp_sending) transport.io.cancel(&transport.udp_send_completion);
            transport.udp_close_if_idle();
        }

        /// True while a UDP completion is outstanding after `stop`; run the IO loop until
        /// false before `deinit`.
        pub fn busy(transport: *const Self) bool {
            if (!transport.stopped) return transport.udp != null;
            assert(transport.udp != null or !(transport.udp_receiving or transport.udp_sending));
            return transport.udp != null;
        }

        fn now_ns(transport: *const Self) u64 {
            return transport.io.now_realtime_ns();
        }

        // ------------------------------------------------------------------ timer

        fn submit_timer(transport: *Self) void {
            transport.io.timeout(
                *Self,
                transport,
                on_timer,
                &transport.timer_completion,
                transport.config.tick_interval_ns,
            );
        }

        fn on_timer(
            transport: *Self,
            completion: *IO.Completion,
            result: io_module.TimeoutError!void,
        ) void {
            _ = completion;
            result catch {};
            if (transport.stopped) return;
            const now = transport.now_ns();
            if (transport.udp != null and !transport.udp_receiving) transport.submit_recvfrom();
            transport.service.tick(now);
            transport.send_datagrams();
            transport.execute_commands();
            for (transport.links) |*link| {
                if (link.state != .open) continue;
                if (link.close_after_send) {
                    if (now >= link.close_deadline_ns) transport.teardown(link);
                    continue;
                }
                link.connection.tick(now);
                transport.pump(link);
            }
            transport.submit_timer();
        }

        // ------------------------------------------------------------------ udp

        fn submit_recvfrom(transport: *Self) void {
            assert(!transport.stopped and !transport.udp_receiving);
            const udp = transport.udp.?;
            transport.udp_receiving = true;
            transport.io.recvfrom(
                *Self,
                transport,
                on_recvfrom,
                &transport.udp_recv_completion,
                udp,
                &transport.udp_recv_buffer,
            );
        }

        fn on_recvfrom(
            transport: *Self,
            completion: *IO.Completion,
            result: io_module.ResultType(IO.Fd, .recvfrom),
        ) void {
            _ = completion;
            assert(transport.udp_receiving);
            transport.udp_receiving = false;
            if (transport.stopped) return transport.udp_close_if_idle();
            const datagram = result catch {
                transport.stats.datagram_receive_errors += 1;
                return; // The next timer tick resubmits.
            };
            assert(datagram.length <= transport.udp_recv_buffer.len);
            transport.stats.datagrams_received += 1;
            const bytes = transport.udp_recv_buffer[0..datagram.length];
            transport.service.on_datagram(endpoint_of(datagram.from), bytes, transport.now_ns());
            transport.send_datagrams();
            transport.submit_recvfrom();
        }

        /// Sends the next datagram discovery queued, if none is in flight; each completion
        /// sends the next (lost ones are discv5's to retry).
        fn send_datagrams(transport: *Self) void {
            if (transport.stopped or transport.udp_sending) return;
            const udp = transport.udp orelse return;
            const datagram = transport.service.pop_datagram() orelse return;
            const bytes = datagram.slice();
            assert(bytes.len > 0 and bytes.len <= transport.udp_send_buffer.len);
            @memcpy(transport.udp_send_buffer[0..bytes.len], bytes);
            transport.udp_send_length = @intCast(bytes.len);
            transport.udp_sending = true;
            transport.io.sendto(
                *Self,
                transport,
                on_sendto,
                &transport.udp_send_completion,
                udp,
                transport.udp_send_buffer[0..bytes.len],
                address_of(datagram.endpoint),
            );
        }

        fn on_sendto(
            transport: *Self,
            completion: *IO.Completion,
            result: io_module.ResultType(IO.Fd, .sendto),
        ) void {
            _ = completion;
            assert(transport.udp_sending);
            transport.udp_sending = false;
            if (transport.stopped) return transport.udp_close_if_idle();
            if (result) |_| {
                transport.stats.datagrams_sent += 1;
            } else |_| {
                transport.stats.datagrams_dropped += 1;
            }
            transport.send_datagrams();
        }

        /// Closes the UDP socket once stopped and no completion references it.
        fn udp_close_if_idle(transport: *Self) void {
            assert(transport.stopped);
            if (transport.udp_receiving or transport.udp_sending) return;
            const udp = transport.udp orelse return;
            transport.io.close_now(udp);
            transport.udp = null;
        }

        /// Runs the service's dial/disconnect commands and pumps fresh gossip output.
        pub fn execute_commands(transport: *Self) void {
            var executed: u32 = 0;
            while (transport.service.pop_command()) |command| : (executed += 1) {
                assert(executed < 1024);
                switch (command) {
                    .dial => |address| transport.dial(&address),
                    .disconnect => |slot| {
                        const link = transport.link_of_slot(slot) orelse continue;
                        // Graceful: yamux go-away first, socket closed once it is sent.
                        link.connection.close();
                        transport.stats.local_go_aways += 1;
                        transport.pump(link);
                    },
                }
            }
        }

        /// Pushes pending gossip (e.g. after `Service.publish_block`) to every connection.
        pub fn pump_all(transport: *Self) void {
            for (transport.links) |*link| {
                if (link.state == .open) transport.pump(link);
            }
        }

        fn link_of_slot(transport: *Self, slot: service_module.Slot) ?*Link {
            for (transport.links) |*link| {
                if (link.state == .open and link.slot == slot) return link;
            }
            return null;
        }

        fn free_link(transport: *Self) ?*Link {
            for (transport.links) |*link| {
                if (link.state == .free) return link;
            }
            return null;
        }

        // ---------------------------------------------------------------- dialing

        fn dial(transport: *Self, address: *const multiaddr.Multiaddr) void {
            if (transport.stopped) return transport.dial_failed(address);
            const endpoint = multiaddr.tcp_endpoint(address) orelse
                return transport.dial_failed(address);
            const link = transport.free_link() orelse return transport.dial_failed(address);
            const target = switch (endpoint.address) {
                .ip4 => |bytes| io_module.Address.ip4(bytes, endpoint.port),
                .ip6 => |bytes| io_module.Address.ip6(bytes, endpoint.port),
            };
            const fd = transport.io.open_socket_tcp(target.family) catch {
                return transport.dial_failed(address);
            };
            transport.assert_descriptor_fresh(fd);
            link.* = .{
                .transport = transport,
                .state = .connecting,
                .fd = fd,
                .outbound = true,
                .dial_address = address.*,
                .recv_inflight = true,
            };
            transport.stats.dialed += 1;
            transport.io.connect(*Link, link, on_connect, &link.recv_completion, fd, target);
        }

        fn dial_failed(transport: *Self, address: *const multiaddr.Multiaddr) void {
            transport.stats.dial_failures += 1;
            transport.service.on_dial_failed(address);
        }

        fn on_connect(
            link: *Link,
            completion: *IO.Completion,
            result: io_module.ConnectError!void,
        ) void {
            _ = completion;
            const transport = link.transport;
            link.recv_inflight = false;
            if (link.state == .closing) return transport.release_if_idle(link);
            assert(link.state == .connecting);
            result catch return transport.teardown(link);
            transport.open(link, .dialer);
        }

        // -------------------------------------------------------------- accepting

        fn submit_accept(transport: *Self) void {
            transport.io.accept(
                *Self,
                transport,
                on_accept,
                &transport.accept_completion,
                transport.listener,
            );
        }

        fn on_accept(
            transport: *Self,
            completion: *IO.Completion,
            result: io_module.AcceptError!IO.Fd,
        ) void {
            _ = completion;
            if (transport.stopped) {
                if (result) |fd| transport.io.close_now(fd) else |_| {}
                return;
            }
            transport.submit_accept();
            const fd = result catch return;
            const link = transport.free_link() orelse return transport.io.close_now(fd);
            const remote = ip_of(transport.io.peer_address(fd));
            if (!transport.service.reserve_inbound(remote)) return transport.io.close_now(fd);
            transport.stats.accepted += 1;
            transport.assert_descriptor_fresh(fd);
            link.* = .{ .transport = transport, .state = .connecting, .fd = fd };
            transport.open(link, .listener);
        }

        // ------------------------------------------------------------ connections

        fn open(transport: *Self, link: *Link, role: connection_module.Role) void {
            var config: connection_module.Config = .{
                .identity_secret = transport.config.identity_secret,
                .static_seed = undefined,
                .ephemeral_seed = undefined,
                .random_seed = transport.csprng.int_u64(),
                .now_ns = transport.now_ns(),
                .gossip_frame_size_max = transport.config.gossip_frame_size_max,
                .gossip_send_queue_bytes = 2 * transport.config.gossip_frame_size_max,
                .pq_mode = transport.config.pq_mode,
                .pq_keypair = if (transport.pq_keypair) |*kp| kp else null,
                .pq_kem_seed = undefined,
                .pq_encaps_seed = undefined,
            };
            defer {
                std.crypto.secureZero(u8, &config.identity_secret);
                std.crypto.secureZero(u8, &config.static_seed);
                std.crypto.secureZero(u8, &config.ephemeral_seed);
                std.crypto.secureZero(u8, &config.pq_kem_seed);
                std.crypto.secureZero(u8, &config.pq_encaps_seed);
            }
            transport.csprng.fill(&config.static_seed);
            transport.csprng.fill(&config.ephemeral_seed);
            transport.csprng.fill(&config.pq_kem_seed);
            transport.csprng.fill(&config.pq_encaps_seed);
            link.connection = Connection.init(transport.allocator, role, config) catch {
                return transport.teardown(link);
            };
            link.connection_live = true;
            link.state = .open;
            transport.submit_recv(link);
            transport.pump(link);
        }

        fn submit_recv(transport: *Self, link: *Link) void {
            assert(!link.recv_inflight and link.state == .open);
            link.recv_inflight = true;
            transport.io.recv(
                *Link,
                link,
                on_recv,
                &link.recv_completion,
                link.fd,
                &link.recv_buffer,
            );
        }

        fn on_recv(
            link: *Link,
            completion: *IO.Completion,
            result: io_module.RecvError!usize,
        ) void {
            _ = completion;
            const transport = link.transport;
            link.recv_inflight = false;
            if (link.state != .open) return transport.release_if_idle(link);
            const size = result catch return transport.teardown(link);
            if (size == 0) return transport.teardown(link);
            transport.stats.bytes_received += size;
            const bytes = link.recv_buffer[0..size];
            _ = link.connection.receive(bytes, transport.now_ns()) catch {};
            transport.pump(link);
            if (link.state == .open) transport.submit_recv(link);
        }

        /// Delivers connection events to the service, forwards gossip, and flushes bytes.
        fn pump(transport: *Self, link: *Link) void {
            assert(link.state == .open);
            var events: u32 = 0;
            while (link.connection.pop_event()) |event| : (events += 1) {
                assert(events <= 1024);
                transport.on_event(link, event);
                if (link.state != .open) return;
            }
            // Gossip slices stay valid until the next receive; resume held-back frames.
            if (link.connection.is_established()) {
                _ = link.connection.receive(&.{}, transport.now_ns()) catch {};
                while (link.connection.pop_event()) |event| : (events += 1) {
                    assert(events <= 2048);
                    transport.on_event(link, event);
                    if (link.state != .open) return;
                }
            }
            transport.forward_gossip(link);
            transport.flush(link);
            if (link.state == .open and link.connection.closed_reason() != null) {
                transport.finish_close(link);
            }
        }

        /// The connection is closed: close the socket now, or after the in-flight send
        /// delivers its last bytes (bounded by `close_linger_ns`).
        fn finish_close(transport: *Self, link: *Link) void {
            assert(link.state == .open);
            if (!link.send_inflight) return transport.teardown(link);
            if (link.close_after_send) return;
            link.close_after_send = true;
            link.close_deadline_ns = transport.now_ns() + close_linger_ns;
        }

        fn on_event(transport: *Self, link: *Link, event: connection_module.Event) void {
            const now = transport.now_ns();
            switch (event) {
                .established => |peer| {
                    const remote_pq = link.connection.remote_pq_public_key_ptr();
                    switch (transport.pq_pins.check_and_pin_at(peer, remote_pq, now)) {
                        .ok => {},
                        .key_mismatch => {
                            transport.stats.pq_key_mismatches += 1;
                            return transport.teardown(link);
                        },
                        .downgrade_blocked => {
                            transport.stats.pq_downgrades_blocked += 1;
                            return transport.teardown(link);
                        },
                    }
                    if (!transport.resolve_duplicate(link, &peer)) return transport.teardown(link);
                    const direction: @import("libp2p/connections.zig").Direction =
                        if (link.outbound) .outbound else .inbound;
                    link.peer = peer;
                    const remote = ip_of(transport.io.peer_address(link.fd));
                    link.slot = transport.service.on_connected(peer, direction, remote, now) catch {
                        // The service already released the pending reservation.
                        return transport.teardown_quiet(link);
                    };
                    if (link.connection.is_post_quantum()) {
                        transport.stats.pq_established += 1;
                    }
                },
                .gossip_frame => |frame| {
                    const slot = link.slot orelse return;
                    transport.service.on_gossip_frame(slot, frame, now);
                },
                .closed => |reason| {
                    switch (reason) {
                        .remote_go_away => transport.stats.remote_go_aways += 1,
                        else => {},
                    }
                    transport.finish_close(link);
                },
                .identified => {
                    const slot = link.slot orelse return;
                    const message = link.connection.remote_identify_message() orelse return;
                    transport.service.on_identified(slot, message);
                },
                .ping_rtt_ns => |rtt_ns| {
                    const slot = link.slot orelse return;
                    transport.service.on_ping(slot, rtt_ns, now);
                },
            }
        }

        /// Simultaneous dials leave two connections to one peer. Both sides keep the one
        /// dialed by the smaller peer id, so they agree without coordination. Returns
        /// whether `link` survives (an older duplicate is closed if `link` wins).
        fn resolve_duplicate(transport: *Self, link: *Link, peer: *const peer_id.PeerId) bool {
            const local = link.connection.local_peer();
            const local_dials_kept = std.mem.order(u8, local.slice(), peer.slice()) == .lt;
            for (transport.links) |*other| {
                if (other == link or other.state != .open or other.slot == null) continue;
                if (!other.peer.eql(peer)) continue;
                if (link.outbound == other.outbound) return false;
                if (link.outbound != local_dials_kept) return false;
                transport.teardown(other);
                return true;
            }
            return true;
        }

        fn forward_gossip(transport: *Self, link: *Link) void {
            const slot = link.slot orelse return;
            if (!link.connection.is_established()) return;
            var frames: u32 = 0;
            while (frames < 64) : (frames += 1) {
                // Drain only when a maximum frame fits, so the router never drops one.
                if (link.connection.gossip_send_room() < transport.drain_buffer.len) return;
                const frame = transport.service.drain_gossip(slot, transport.drain_buffer) orelse
                    return;
                link.connection.send_gossip(frame) catch return;
            }
        }

        fn flush(transport: *Self, link: *Link) void {
            if (link.send_inflight or link.state != .open) return;
            const output = link.connection.flush(&link.send_buffer);
            if (output.len == 0) return;
            assert(output.ptr == &link.send_buffer);
            link.send_offset = 0;
            link.send_length = output.len;
            transport.submit_send(link);
        }

        fn submit_send(transport: *Self, link: *Link) void {
            assert(link.send_offset < link.send_length);
            link.send_inflight = true;
            transport.io.send(
                *Link,
                link,
                on_send,
                &link.send_completion,
                link.fd,
                link.send_buffer[link.send_offset..link.send_length],
            );
        }

        fn on_send(
            link: *Link,
            completion: *IO.Completion,
            result: io_module.SendError!usize,
        ) void {
            _ = completion;
            const transport = link.transport;
            link.send_inflight = false;
            if (link.state != .open) return transport.release_if_idle(link);
            const sent = result catch return transport.teardown(link);
            transport.stats.bytes_sent += sent;
            link.send_offset += sent;
            assert(link.send_offset <= link.send_length);
            if (link.send_offset < link.send_length) return transport.submit_send(link);
            if (link.close_after_send) return transport.teardown(link);
            transport.flush(link);
        }

        // ---------------------------------------------------------------- closing

        /// Reports the closed link to the service, closes the socket, and frees the link
        /// once no completion is in flight.
        fn teardown(transport: *Self, link: *Link) void {
            if (link.state == .closing or link.state == .free) return;
            const now = transport.now_ns();
            if (link.slot) |slot| {
                transport.service.on_disconnected(slot, now);
            } else if (link.outbound) {
                transport.dial_failed(&link.dial_address);
            } else {
                transport.service.on_handshake_failed(.inbound);
            }
            transport.teardown_quiet(link);
        }

        /// Closes without telling the service (it already knows).
        fn teardown_quiet(transport: *Self, link: *Link) void {
            assert(link.state == .open or link.state == .connecting);
            transport.stats.closed += 1;
            link.slot = null;
            const reason = if (link.connection_live) link.connection.closed_reason() else null;
            if (reason) |value| {
                transport.stats.close_reasons[@backingInt(value)] += 1;
            } else {
                transport.stats.socket_closes += 1;
            }
            if (link.connection_live) {
                link.connection.deinit();
                link.connection_live = false;
            }
            const was_connecting = link.state == .connecting;
            link.state = .closing;
            if (was_connecting) {
                transport.io.close_now(link.fd);
            } else {
                transport.io.shutdown_now(link.fd);
                link.fd_shut = true;
            }
            transport.release_if_idle(link);
        }

        /// A new descriptor never aliases a shut one whose completions are still in flight.
        fn assert_descriptor_fresh(transport: *const Self, fd: IO.Fd) void {
            for (transport.links) |*link| {
                if (link.fd_shut) assert(link.fd != fd);
            }
        }

        fn release_if_idle(transport: *Self, link: *Link) void {
            assert(link.state == .closing);
            if (link.recv_inflight or link.send_inflight) return;
            if (link.fd_shut) {
                transport.io.close_now(link.fd);
                link.fd_shut = false;
            }
            link.state = .free;
            assert(!link.fd_shut);
        }

        pub fn open_count(transport: *const Self) u32 {
            var count: u32 = 0;
            for (transport.links) |*link| count += @intFromBool(link.state == .open);
            return count;
        }
    };
}

/// The IP of a socket address (the gater and IP colocation scoring key on it).
fn ip_of(address: ?io_module.Address) ?ip.Address {
    const value = address orelse return null;
    return switch (value.family) {
        .ip4 => .{ .ip4 = value.bytes[0..4].* },
        .ip6 => .{ .ip6 = value.bytes },
    };
}

fn endpoint_of(address: io_module.Address) disc_endpoint {
    return switch (address.family) {
        .ip4 => .{ .address = .{ .ip4 = address.bytes[0..4].* }, .port = address.port },
        .ip6 => .{ .address = .{ .ip6 = address.bytes }, .port = address.port },
    };
}

fn address_of(endpoint: disc_endpoint) io_module.Address {
    return switch (endpoint.address) {
        .ip4 => |bytes| io_module.Address.ip4(bytes, endpoint.port),
        .ip6 => |bytes| io_module.Address.ip6(bytes, endpoint.port),
    };
}

const disc_endpoint = @import("disc/table.zig").Endpoint;

test {
    _ = @import("transport_test.zig");
}

const testing = std.testing;
const enr_module = @import("peers/enr.zig");
const rollup_config_module = @import("../protocol/rollup_config.zig");
const Prng = @import("../../testing/prng.zig").Prng;

const SimNode = struct {
    io: io_module.SimIo,
    service: *Service,
    transport: Transport(io_module.SimIo),
    prng: Prng,
    record: enr_module.Record,
    secret: [32]u8,

    fn init(
        node: *SimNode,
        world: *io_module.SimWorld,
        rollup: *const rollup_config_module.RollupConfig,
        host: [4]u8,
        secret: [32]u8,
        pq_mode: connection_module.PqMode,
        pq_seed: ?pq_identity.Seed,
        entropy_seed: u8,
    ) !void {
        const allocator = testing.allocator;
        node.secret = secret;
        node.prng = Prng.init(@as(u64, entropy_seed) + 101);
        node.record = try enr_module.build(secret, .{
            .ip4 = host,
            .tcp = 9222,
            .udp = 9000,
            .opstack = .{ .chain_id = 8453 },
        });
        try io_module.SimIo.init(&node.io, allocator, world, .{
            .host = io_module.Address.ip4(host, 0),
        });
        errdefer node.io.deinit();
        node.service = try Service.create(allocator, .{
            .rollup = rollup,
            .unsafe_block_signer = .zero,
            .disc = .{
                .chain_id = 8453,
                .lookup_interval_ns = 10 * std.time.ns_per_s,
                .table = .{ .subnet_bucket_max = 0, .subnet_table_max = 0 },
            },
            .mcache = .{ .entries_max = 16, .arena_bytes = 64 * 1024 },
            .accepted_bytes = 64 * 1024,
        }, secret, node.record, node.prng.random());
        errdefer node.service.destroy(allocator);
        var entropy: [32]u8 = @splat(entropy_seed);
        entropy[0] ^= 0xa5;
        try node.transport.init(allocator, &node.io, node.service, .{
            .listen = io_module.Address.ip4(host, 9222),
            .identity_secret = secret,
            .seed = entropy_seed,
            .handshake_entropy = entropy,
            .links_max = 8,
            .gossip_frame_size_max = 64 * 1024,
            .pq_mode = pq_mode,
            .pq_identity_seed = pq_seed,
        });
        try node.transport.start();
    }

    fn deinit_after_stop(node: *SimNode) void {
        node.transport.deinit();
        node.service.destroy(testing.allocator);
        node.io.deinit();
    }
};

fn pump_sim_nodes(world: *io_module.SimWorld, nodes: []const *SimNode, steps: u32) void {
    assert(steps > 0 and nodes.len > 0);
    for (0..steps) |_| {
        world.run_for_ns(10 * std.time.ns_per_ms);
        for (nodes) |n| n.transport.execute_commands();
    }
}

test "transport: Csprng is independent of DefaultPrng(seed) and forward-secret" {
    const seed: u64 = 0x1234_5678_9abc_def0;
    var secret: [32]u8 = @splat(0);
    secret[31] = 0x07;
    var default_prng = std.Random.DefaultPrng.init(seed);
    var default_out: [32]u8 = undefined;
    default_prng.random().bytes(&default_out);

    var from_seed = Csprng.init_from_seed(seed, secret);
    defer from_seed.deinit();
    var csprng_out: [32]u8 = undefined;
    from_seed.fill(&csprng_out);
    try testing.expect(!std.mem.eql(u8, &default_out, &csprng_out));

    // Forward secrecy: every fill ratchets the internal key and cannot reproduce prior output.
    const entropy: [32]u8 = @splat(0x42);
    var rng = Csprng.init(entropy);
    const key_before = rng.key;
    var out1: [32]u8 = undefined;
    rng.fill(&out1);
    const key_after_1 = rng.key;
    try testing.expect(!std.mem.eql(u8, &key_before, &key_after_1));
    var out2: [32]u8 = undefined;
    rng.fill(&out2);
    try testing.expect(!std.mem.eql(u8, &out1, &out2));
    try testing.expect(!std.mem.eql(u8, &key_after_1, &rng.key));

    // Re-seeding a fresh Csprng from post-call key cannot regenerate `out1`.
    var post_compromise: Csprng = .{ .key = key_after_1, .counter = 1 };
    var replay: [32]u8 = undefined;
    post_compromise.fill(&replay);
    try testing.expect(!std.mem.eql(u8, &out1, &replay));

    rng.deinit();
    try testing.expect(std.mem.allEqual(u8, &rng.key, 0));
    try testing.expectEqual(@as(u64, 0), rng.counter);
}

test "transport: PqPinTable rejects quantum attacker key-swap impersonation" {
    var world = try io_module.SimWorld.init(testing.allocator, .{ .seed = 71 });
    defer world.deinit();
    var rollup: rollup_config_module.RollupConfig = .{ .l2_chain_id = 8453 };
    rollup.upgrades.set(.ecotone, 0);

    var victim_secret: [32]u8 = @splat(0);
    victim_secret[31] = 0x03;
    var server_secret: [32]u8 = @splat(0);
    server_secret[31] = 0x04;
    const victim_pq_seed: pq_identity.Seed = @splat(0xaa);
    const attacker_pq_seed: pq_identity.Seed = @splat(0xbb);

    const server = try testing.allocator.create(SimNode);
    defer testing.allocator.destroy(server);
    try server.init(&world, &rollup, .{ 10, 1, 0, 1 }, server_secret, .prefer, null, 1);

    // Server pins victim's classical PeerId to victim's legitimate ML-DSA-87 public key.
    const victim_peer = peer_id.from_public_key(
        try @import("peers/secp256k1.zig").public_key(victim_secret),
    );
    const victim_kp = pq_identity.keypair_from_seed(&victim_pq_seed);
    try testing.expect(server.transport.pin_pq_peer(victim_peer, &victim_kp.public_key));

    // Quantum attacker breaks victim's secp256k1 key and attaches a fresh ML-DSA-87 key.
    const attacker = try testing.allocator.create(SimNode);
    defer testing.allocator.destroy(attacker);
    try attacker.init(
        &world,
        &rollup,
        .{ 10, 1, 0, 2 },
        victim_secret,
        .require,
        attacker_pq_seed,
        2,
    );
    defer {
        server.transport.stop();
        attacker.transport.stop();
        world.run_for_ns(50 * std.time.ns_per_ms);
        attacker.deinit_after_stop();
        server.deinit_after_stop();
    }

    const dial_addr = multiaddr.from_enr(&server.record).?;
    attacker.service.dial(&dial_addr, attacker.io.now_realtime_ns());
    pump_sim_nodes(&world, &.{ server, attacker }, 100);

    try testing.expect(server.transport.stats.pq_key_mismatches >= 1);
    try testing.expectEqual(@as(u32, 0), server.service.connected_count());
}

test "transport: PqPinTable blocks MITM downgrade of pinned PQ peer in prefer mode" {
    var world = try io_module.SimWorld.init(testing.allocator, .{ .seed = 72 });
    defer world.deinit();
    var rollup: rollup_config_module.RollupConfig = .{ .l2_chain_id = 8453 };
    rollup.upgrades.set(.ecotone, 0);

    var server_secret: [32]u8 = @splat(0);
    server_secret[31] = 0x05;
    var peer_secret: [32]u8 = @splat(0);
    peer_secret[31] = 0x06;
    const peer_pq_seed: pq_identity.Seed = @splat(0xcc);

    const server = try testing.allocator.create(SimNode);
    defer testing.allocator.destroy(server);
    try server.init(&world, &rollup, .{ 10, 2, 0, 1 }, server_secret, .prefer, null, 10);

    const honest = try testing.allocator.create(SimNode);
    defer testing.allocator.destroy(honest);
    try honest.init(&world, &rollup, .{ 10, 2, 0, 2 }, peer_secret, .prefer, peer_pq_seed, 11);

    const downgraded = try testing.allocator.create(SimNode);
    defer testing.allocator.destroy(downgraded);
    try downgraded.init(&world, &rollup, .{ 10, 2, 0, 3 }, peer_secret, .off, null, 12);
    defer {
        server.transport.stop();
        honest.transport.stop();
        downgraded.transport.stop();
        world.run_for_ns(50 * std.time.ns_per_ms);
        downgraded.deinit_after_stop();
        honest.deinit_after_stop();
        server.deinit_after_stop();
    }

    // First connection: legitimate PQ peer connects in `prefer` mode -> server TOFU-pins it.
    const addr = multiaddr.from_enr(&server.record).?;
    honest.service.dial(&addr, honest.io.now_realtime_ns());
    pump_sim_nodes(&world, &.{ server, honest }, 100);
    try testing.expect(server.transport.stats.pq_established >= 1);
    try testing.expectEqual(@as(u32, 1), server.service.connected_count());

    honest.transport.stop();
    pump_sim_nodes(&world, &.{server}, 40);
    try testing.expectEqual(@as(u32, 0), server.service.connected_count());

    // Reconnect under active downgrade: same peer forced to classical `/noise` (pq_mode = .off).
    downgraded.service.dial(&addr, downgraded.io.now_realtime_ns());
    pump_sim_nodes(&world, &.{ server, downgraded }, 100);

    try testing.expect(server.transport.stats.pq_downgrades_blocked >= 1);
    try testing.expectEqual(@as(u32, 0), server.service.connected_count());
}
