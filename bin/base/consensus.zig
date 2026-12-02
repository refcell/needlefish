//! `base consensus`: the consensus (rollup) node (see docs/DEVNET.md for the devnet process
//! contract). Reads `rollup.json`, follows L1 over JSON-RPC, drives the L2 execution engine
//! over the authenticated Engine API, and serves `optimism_*` JSON-RPC.

const std = @import("std");
const base = @import("base");

const Io = std.Io;
const io = base.utilities.io;
const log = base.utilities.log;
const consensus = base.consensus;
const Node = consensus.service.Node(io.IO);
const p2p = consensus.p2p;
const accounts = base.batcher.devnet.accounts;

const usage =
    \\usage: base consensus --rollup-config ROLLUP.json --l1 URL --l2 URL --l2-jwt FILE
    \\         [--l1-beacon URL] [--rpc.addr IP] [--rpc.port P]
    \\         [--rpc.ws-enabled [--rpc.ws-port P]] [--rpc.enable-admin] [--rpc.dev-enabled]
    \\         [--rpc.disabled] [--rpc.execution-forwarding-endpoint URL]
    \\         [--l1.verifier-confs N] [--sequencer.l1-confs N] [--sequencer.recover]
    \\         [--sequencer [--sequencer.key-index N | --p2p.sequencer.key.path FILE]]
    \\         [--log.level LEVEL]
    \\         [--p2p.disabled | --p2p.NAME VALUE ...]
    \\         [--p2p.pq.mode off|prefer|require] [--p2p.pq.seed.raw HEX]
    \\         [--p2p.pq.gossip off|hybrid|require]
    \\         [--p2p.pq.unsafe-block-signer.path FILE] [--p2p.pq.sequencer.key.path FILE]
    \\         [--upgrade-signal.contract ADDRESS] [--upgrade-signal.l1-block-tag TAG]
    \\         [--checkpoint.path FILE] [--safedb.path FILE]
    \\         [--metrics.enabled [--metrics.addr IP] [--metrics.port P]]
    \\         [--source-l2-rpc URL]   follow mode: insert blocks from a source node
    \\         [--conductor.rpc URL] [--sequencer.stopped]
    \\
;

pub const Flags = struct {
    rollup_config: ?[]const u8 = null,
    l1: ?io.Address = null,
    l1_beacon: ?io.Address = null,
    l2: ?io.Address = null,
    /// Follow mode (base/base `follow --source-l2-rpc`): no derivation.
    source_l2_rpc: ?io.Address = null,
    /// Execution RPC that serves the HTTP RPC methods this node does not.
    execution_forwarding: ?io.Address = null,
    /// op-conductor (base/base `--conductor.rpc`).
    conductor_rpc: ?io.Address = null,
    sequencer_stopped: bool = false,
    l2_jwt: ?[]const u8 = null,
    rpc_addr: [4]u8 = .{ 127, 0, 0, 1 },
    rpc_port: u16 = 7545,
    /// WebSocket RPC on its own port (base/base serves it on the HTTP port).
    rpc_ws_enabled: bool = false,
    /// No HTTP or WebSocket RPC server at all (base/base `--rpc.disabled`).
    rpc_disabled: bool = false,
    rpc_admin: bool = false,
    /// base/base defaults: derive from the L1 head, pick origins 4 blocks below it.
    verifier_l1_confs: u64 = 0,
    sequencer_l1_confs: u64 = 4,
    sequencer_recover: bool = false,
    rpc_dev: bool = false,
    rpc_ws_port: u16 = 7546,
    /// Prometheus endpoint (base/base defaults: disabled, 0.0.0.0:9090).
    metrics_enabled: bool = false,
    metrics_addr: [4]u8 = .{ 0, 0, 0, 0 },
    metrics_port: u16 = base.consensus.service.metrics.default_port,
    sequencer: bool = false,
    sequencer_key_index: u32 = 0,
    /// Hex secp256k1 key the sequencer signs gossip with (base/base
    /// `--p2p.sequencer.key.path`); without it the dev mnemonic key at `sequencer_key_index`.
    sequencer_key_path: ?[]const u8 = null,
    log_level: log.Level = .info,
    /// Unsafe-block gossip, on unless `--p2p.disabled` (base/base default).
    p2p_disabled: bool = false,
    p2p: p2p.options.Options = .{},
    /// The L1 `ProtocolVersions` contract; defaults to the chain's public one.
    upgrade_signal_contract: ?[20]u8 = null,
    upgrade_signal_block_tag: base.utilities.upgrade_signal.BlockTag = .finalized,
    /// Durable safe/finalized checkpoints; base/base defaults to a file under its data dir,
    /// here they are off unless a path is given.
    checkpoint_path: ?[]const u8 = null,
    /// Durable L1 -> safe head entries for `optimism_safeHeadAtL1Block`; in memory only
    /// (lost on restart) unless a path is given.
    safedb_path: ?[]const u8 = null,
};

const p2p_args_max = 2 * p2p.options.bootnodes_max + 64;

/// How many arguments the `--p2p.*` flag at `args[index]` spans.
fn p2p_flag_span(args: []const []const u8, index: usize) !usize {
    const name = args[index]["--p2p.".len..];
    if (std.mem.indexOfScalar(u8, name, '=') != null) return 1;
    if (p2p.options.is_bool(name) or std.mem.eql(u8, name, "disabled")) return 1;
    if (index + 1 == args.len) return error.MissingValue;
    return 2;
}

/// Parses `http://a.b.c.d:port` (IPv4 literal only; no DNS).
pub fn parse_url(text: []const u8) !io.Address {
    const prefix = "http://";
    if (!std.mem.startsWith(u8, text, prefix)) return error.UnsupportedUrl;
    var rest = text[prefix.len..];
    if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
        if (slash + 1 != rest.len) return error.UnsupportedUrl; // No paths.
        rest = rest[0..slash];
    }
    const colon = std.mem.lastIndexOfScalar(u8, rest, ':') orelse return error.MissingPort;
    const port = try std.fmt.parseInt(u16, rest[colon + 1 ..], 10);
    return io.Address.ip4(try parse_ip4(rest[0..colon]), port);
}

fn parse_address(text: []const u8) ![20]u8 {
    const digits = if (std.mem.startsWith(u8, text, "0x")) text[2..] else text;
    if (digits.len != 40) return error.InvalidAddress;
    var address: [20]u8 = undefined;
    _ = std.fmt.hexToBytes(&address, digits) catch return error.InvalidAddress;
    return address;
}

fn parse_ip4(text: []const u8) ![4]u8 {
    var bytes: [4]u8 = undefined;
    var parts = std.mem.splitScalar(u8, text, '.');
    for (&bytes) |*byte| byte.* = try std.fmt.parseInt(u8, parts.next() orelse "", 10);
    if (parts.next() != null) return error.InvalidAddress;
    return bytes;
}

fn apply_switch(flags: *Flags, arg: []const u8) bool {
    if (std.mem.eql(u8, arg, "--sequencer")) {
        flags.sequencer = true;
        return true;
    }
    if (std.mem.eql(u8, arg, "--rpc.enable-admin")) {
        flags.rpc_admin = true;
        return true;
    }
    if (std.mem.eql(u8, arg, "--rpc.dev-enabled")) {
        flags.rpc_dev = true;
        return true;
    }
    if (std.mem.eql(u8, arg, "--rpc.ws-enabled")) {
        flags.rpc_ws_enabled = true;
        return true;
    }
    if (std.mem.eql(u8, arg, "--rpc.disabled")) {
        flags.rpc_disabled = true;
        return true;
    }
    if (std.mem.eql(u8, arg, "--sequencer.stopped")) {
        flags.sequencer_stopped = true;
        return true;
    }
    if (std.mem.eql(u8, arg, "--sequencer.recover")) {
        flags.sequencer_recover = true;
        return true;
    }
    if (std.mem.eql(u8, arg, "--metrics.enabled")) {
        flags.metrics_enabled = true;
        return true;
    }
    return false;
}

fn apply_value(flags: *Flags, arg: []const u8, value: []const u8) !void {
    const eql = std.mem.eql;
    if (eql(u8, arg, "--rollup-config")) {
        flags.rollup_config = value;
    } else if (eql(u8, arg, "--l1")) {
        flags.l1 = try parse_url(value);
    } else if (eql(u8, arg, "--l1-beacon")) {
        flags.l1_beacon = try parse_url(value);
    } else if (eql(u8, arg, "--l2")) {
        flags.l2 = try parse_url(value);
    } else if (eql(u8, arg, "--conductor.rpc")) {
        flags.conductor_rpc = try parse_url(value);
    } else if (eql(u8, arg, "--rpc.execution-forwarding-endpoint")) {
        flags.execution_forwarding = try parse_url(value);
    } else if (eql(u8, arg, "--source-l2-rpc")) {
        flags.source_l2_rpc = try parse_url(value);
    } else if (eql(u8, arg, "--l2-jwt")) {
        flags.l2_jwt = value;
    } else if (eql(u8, arg, "--rpc.addr")) {
        flags.rpc_addr = try parse_ip4(value);
    } else if (eql(u8, arg, "--rpc.port")) {
        flags.rpc_port = try std.fmt.parseInt(u16, value, 10);
    } else if (eql(u8, arg, "--l1.verifier-confs")) {
        flags.verifier_l1_confs = try std.fmt.parseInt(u64, value, 10);
    } else if (eql(u8, arg, "--sequencer.l1-confs")) {
        flags.sequencer_l1_confs = try std.fmt.parseInt(u64, value, 10);
    } else if (eql(u8, arg, "--rpc.ws-port")) {
        flags.rpc_ws_port = try std.fmt.parseInt(u16, value, 10);
    } else if (eql(u8, arg, "--metrics.addr")) {
        flags.metrics_addr = try parse_ip4(value);
    } else if (eql(u8, arg, "--metrics.port")) {
        flags.metrics_port = try std.fmt.parseInt(u16, value, 10);
    } else if (eql(u8, arg, "--sequencer.key-index")) {
        flags.sequencer_key_index = try std.fmt.parseInt(u32, value, 10);
    } else if (eql(u8, arg, "--p2p.sequencer.key.path")) {
        if (value.len == 0) return error.InvalidValue;
        flags.sequencer_key_path = value;
    } else if (eql(u8, arg, "--checkpoint.path")) {
        if (value.len == 0) return error.InvalidValue;
        flags.checkpoint_path = value;
    } else if (eql(u8, arg, "--safedb.path")) {
        if (value.len == 0) return error.InvalidValue;
        flags.safedb_path = value;
    } else if (eql(u8, arg, "--upgrade-signal.contract")) {
        flags.upgrade_signal_contract = try parse_address(value);
    } else if (eql(u8, arg, "--upgrade-signal.l1-block-tag")) {
        const BlockTag = base.utilities.upgrade_signal.BlockTag;
        flags.upgrade_signal_block_tag = std.meta.stringToEnum(BlockTag, value) orelse
            return error.UnknownBlockTag;
    } else if (eql(u8, arg, "--log.level")) {
        flags.log_level = std.meta.stringToEnum(log.Level, value) orelse
            return error.UnknownLogLevel;
    } else return error.UnknownFlag;
}

pub fn parse_flags(args: []const []const u8) !Flags {
    var flags: Flags = .{};
    var p2p_args: [p2p_args_max][]const u8 = undefined;
    var p2p_count: usize = 0;
    var index: usize = 0;
    while (index < args.len) {
        const sequencer_key = std.mem.eql(u8, args[index], "--p2p.sequencer.key.path");
        if (std.mem.startsWith(u8, args[index], "--p2p.") and !sequencer_key) {
            const span = try p2p_flag_span(args, index);
            if (std.mem.eql(u8, args[index], "--p2p.disabled")) {
                flags.p2p_disabled = true;
            } else {
                if (p2p_count + span > p2p_args.len) return error.TooManyP2pFlags;
                @memcpy(p2p_args[p2p_count..][0..span], args[index..][0..span]);
                p2p_count += span;
            }
            index += span;
            continue;
        }
        if (apply_switch(&flags, args[index])) {
            index += 1;
            continue;
        }
        if (index + 1 == args.len) return error.MissingValue;
        try apply_value(&flags, args[index], args[index + 1]);
        index += 2;
    }
    if (flags.rollup_config == null) return error.MissingRollupConfig;
    if (flags.l1 == null or flags.l2 == null) return error.MissingEndpoint;
    if (flags.l2_jwt == null) return error.MissingJwt;
    if (flags.source_l2_rpc != null and flags.sequencer) return error.FollowSequencer;
    flags.p2p = try p2p.options.parse(p2p_args[0..p2p_count]);
    return flags;
}

fn now_ns(context: ?*anyopaque) u64 {
    const os_io: *io.IO = @ptrCast(@alignCast(context.?));
    return os_io.now_realtime_ns();
}

pub fn main(init: std.process.Init, args: []const []const u8) !u8 {
    const flags = parse_flags(args) catch |err| {
        std.debug.print("consensus: {t}\n{s}", .{ err, usage });
        return 2;
    };
    const cwd = Io.Dir.cwd();
    const path = flags.rollup_config.?;
    const text = try cwd.readFileAlloc(init.io, path, init.gpa, .limited(1 << 20));
    defer init.gpa.free(text);
    const rollup = consensus.protocol.rollup_json.parse(text) catch |err| {
        std.debug.print("consensus: invalid rollup config: {t}\n", .{err});
        return 2;
    };
    var secret_buffer: [256]u8 = undefined;
    const secret_text = try cwd.readFile(init.io, flags.l2_jwt.?, &secret_buffer);
    const secret = try base.utilities.jwt.Secret.parse_hex(secret_text);

    var os_io = if (@import("builtin").os.tag == .linux) try io.IO.init(.{}) else try io.IO.init();
    defer os_io.deinit();
    var logger: log.Logger = .{
        .level = flags.log_level,
        .sink = log.stderr_sink(),
        .time = .{ .context = &os_io, .now_ns = now_ns },
    };
    var p2p_config = try p2p_settings(init, &flags, &rollup, &logger);
    errdefer scrub_p2p_config(&p2p_config);
    const addresses = server_addresses(&flags);
    const node = try init.gpa.create(Node);
    defer init.gpa.destroy(node);
    try node.init(init.gpa, &os_io, &logger, &rollup, .{
        .l1 = flags.l1.?,
        .l1_beacon = flags.l1_beacon,
        .l2 = flags.l2.?,
        .jwt_secret = secret,
        .rpc_address = addresses.rpc,
        .sequencer = flags.sequencer,
        .driver = .{
            .sequencer = flags.sequencer,
            .sequencer_stopped = flags.sequencer_stopped,
            .recovery_mode = flags.sequencer_recover,
            .verifier_l1_confs = flags.verifier_l1_confs,
            .sequencer_l1_confs = flags.sequencer_l1_confs,
        },
        .conductor = flags.conductor_rpc,
        .version = base.build_options.version,
        .p2p = p2p_config,
        .upgrade_signal = upgrade_settings(&flags, rollup.l2_chain_id),
        .checkpoint_path = flags.checkpoint_path,
        .safedb_path = flags.safedb_path,
        .follow_source = flags.source_l2_rpc,
        .execution_forwarding = flags.execution_forwarding,
        .rpc_admin = flags.rpc_admin,
        .rpc_dev = flags.rpc_dev,
        .ws_address = addresses.ws,
        .metrics_address = addresses.metrics,
    });
    scrub_p2p_config(&p2p_config);
    defer node.deinit();
    _ = try node.start();
    logger.log(.info, "consensus", "started", .{
        .l2_chain_id = rollup.l2_chain_id,
        .sequencer = flags.sequencer,
    });
    while (true) {
        node.tick();
        try os_io.run_for_ns(loop_period_ns);
    }
}

/// One node tick per period. Engine and L1 requests advance one step per tick (the polling
/// client starts a request in one tick and takes its result in a later one), so the period
/// bounds a verifier's request rate: at 10 ms, about 20 engine requests per second, under
/// the five L2 blocks per second Base produces at five requests per consolidated block.
const loop_period_ns: u64 = 2 * std.time.ns_per_ms;

const ServerAddresses = struct { rpc: ?io.Address, ws: ?io.Address, metrics: ?io.Address };

/// Listen addresses of the optional servers; null when off (`--rpc.disabled` turns off
/// both RPC servers).
fn server_addresses(flags: *const Flags) ServerAddresses {
    const rpc_on = !flags.rpc_disabled;
    const result: ServerAddresses = .{
        .rpc = if (rpc_on) io.Address.ip4(flags.rpc_addr, flags.rpc_port) else null,
        .ws = if (rpc_on and flags.rpc_ws_enabled)
            io.Address.ip4(flags.rpc_addr, flags.rpc_ws_port)
        else
            null,
        .metrics = if (flags.metrics_enabled)
            io.Address.ip4(flags.metrics_addr, flags.metrics_port)
        else
            null,
    };
    std.debug.assert(result.ws == null or result.rpc != null);
    std.debug.assert((result.metrics != null) == flags.metrics_enabled);
    return result;
}

/// The upgrade-signal contract to observe: the flag, else the chain's public default.
fn upgrade_settings(flags: *const Flags, l2_chain_id: u64) ?consensus.service.node.UpgradeSignal {
    const upgrade_signal = base.utilities.upgrade_signal;
    const contract = flags.upgrade_signal_contract orelse
        upgrade_signal.contract.default_contract(l2_chain_id) orelse return null;
    if (std.mem.allEqual(u8, &contract, 0)) return null;
    return .{ .contract = contract, .block_tag = flags.upgrade_signal_block_tag };
}

/// The gossip setup, or null when disabled or no unsafe block signer can be known.
fn p2p_settings(
    init: std.process.Init,
    flags: *const Flags,
    rollup: *const consensus.protocol.rollup_config.RollupConfig,
    logger: *log.Logger,
) !?consensus.service.node.P2p {
    if (flags.p2p_disabled) return null;
    const sequencer_key: ?[32]u8 = if (!flags.sequencer)
        null
    else if (flags.sequencer_key_path) |path|
        try read_sequencer_key(init, path)
    else
        accounts.derive_dev(flags.sequencer_key_index).private_key;
    // base/base order: the L1 SystemConfig (read at runtime by the node), then the built-in
    // chain config, then the flag; a sequencer falls back to its own key.
    const own_signer = if (sequencer_key) |key| accounts.address_of(key) else null;
    const chain_signer = if (base.common.chains.by_chain_id(rollup.l2_chain_id)) |chain|
        chain.unsafe_block_signer
    else
        null;
    const reads_l1 = !std.mem.allEqual(u8, &rollup.l1_system_config_address.bytes, 0);
    const fallback = chain_signer orelse flags.p2p.unsafe_block_signer orelse own_signer;
    const signer = fallback orelse if (reads_l1) base.common.primitives.Address.zero else {
        logger.log(.warn, "consensus", "p2p disabled: no unsafe block signer", .{});
        return null;
    };
    var pq_seq: ?PqSequencerKey = if (flags.sequencer) blk: {
        if (flags.p2p.pq_sequencer_key_path) |path| {
            break :blk try read_pq_sequencer_key(init, path);
        }
        break :blk null;
    } else null;
    defer if (pq_seq) |*loaded| std.crypto.secureZero(u8, &loaded.secret);
    const pq_signer: ?base.common.crypto.pq.MlDsa87.PublicKey =
        if (flags.p2p.pq_unsafe_block_signer_path) |path|
            try read_pq_public_key(init, path)
        else if (pq_seq) |loaded|
            loaded.public
        else
            null;
    var p2p_opts = flags.p2p;
    if (p2p_opts.pq_identity_seed == null) {
        if (p2p_opts.pq_seed_path) |path| {
            p2p_opts.pq_identity_seed = try read_sequencer_key(init, path);
        }
    }
    var entropy = try load_p2p_entropy(init, &p2p_opts);
    defer entropy.scrub();
    std.debug.assert(entropy.handshake_entropy.len == 32);
    std.debug.assert(!flags.p2p_disabled);
    return .{
        .options = p2p_opts,
        .node_secret = entropy.node_secret,
        .unsafe_block_signer = signer,
        .sequencer_key = sequencer_key,
        .seed = entropy.seed,
        .handshake_entropy = entropy.handshake_entropy,
        .disc_entropy = entropy.disc_entropy,
        .unsafe_block_pq_signer = pq_signer,
        .sequencer_pq_secret = if (pq_seq) |loaded| loaded.secret else null,
    };
}

const P2pEntropy = struct {
    node_secret: [32]u8,
    handshake_entropy: [32]u8,
    disc_entropy: [32]u8,
    seed: u64,

    fn scrub(self: *P2pEntropy) void {
        std.crypto.secureZero(u8, &self.node_secret);
        std.crypto.secureZero(u8, &self.handshake_entropy);
        std.crypto.secureZero(u8, &self.disc_entropy);
    }
};

fn load_p2p_entropy(init: std.process.Init, opts: *const p2p.options.Options) !P2pEntropy {
    var key_buffer: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_buffer);
    const key_file = if (opts.priv_path) |path|
        try Io.Dir.cwd().readFile(init.io, path, &key_buffer)
    else
        null;
    var out: P2pEntropy = undefined;
    init.io.random(&out.handshake_entropy);
    init.io.random(&out.disc_entropy);
    var node_key_entropy: [32]u8 = undefined;
    init.io.random(&node_key_entropy);
    defer std.crypto.secureZero(u8, &node_key_entropy);
    var node_key_csprng = std.Random.ChaCha.init(node_key_entropy);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&node_key_csprng));
    var seed_bytes: [8]u8 = undefined;
    init.io.random(&seed_bytes);
    defer std.crypto.secureZero(u8, &seed_bytes);
    out.seed = std.mem.readInt(u64, &seed_bytes, .little);
    out.node_secret = try p2p.network.node_secret(opts, key_file, node_key_csprng.random());
    std.debug.assert(out.handshake_entropy.len == 32 and out.disc_entropy.len == 32);
    return out;
}

fn scrub_p2p_config(config: *?consensus.service.node.P2p) void {
    if (config.*) |*p2p_cfg| {
        if (p2p_cfg.handshake_entropy) |*entropy| {
            std.crypto.secureZero(u8, entropy);
            p2p_cfg.handshake_entropy = null;
        }
        if (p2p_cfg.disc_entropy) |*entropy| {
            std.crypto.secureZero(u8, entropy);
            p2p_cfg.disc_entropy = null;
        }
        if (p2p_cfg.options.pq_identity_seed) |*seed| {
            std.crypto.secureZero(u8, seed);
            p2p_cfg.options.pq_identity_seed = null;
        }
        if (p2p_cfg.sequencer_pq_secret) |*secret| {
            std.crypto.secureZero(u8, secret);
            p2p_cfg.sequencer_pq_secret = null;
        }
        if (p2p_cfg.sequencer_key) |*key| {
            std.crypto.secureZero(u8, key);
            p2p_cfg.sequencer_key = null;
        }
        std.crypto.secureZero(u8, &p2p_cfg.node_secret);
        std.debug.assert(p2p_cfg.handshake_entropy == null);
        std.debug.assert(p2p_cfg.sequencer_pq_secret == null);
    }
}

/// A 32-byte hex key file (optional `0x`, surrounding whitespace ignored).
fn read_sequencer_key(init: std.process.Init, path: []const u8) ![32]u8 {
    var buffer: [128]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    const text = try Io.Dir.cwd().readFile(init.io, path, &buffer);
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    std.debug.assert(trimmed.len <= buffer.len);
    return base.common.primitives.hex.decode_array(32, trimmed);
}

const PqSequencerKey = struct {
    secret: base.common.crypto.pq.MlDsa87.SecretKey,
    public: ?base.common.crypto.pq.MlDsa87.PublicKey = null,
};

/// Parses a hex ML-DSA-87 public key (2592 bytes, optional `0x`, surrounding whitespace).
fn parse_pq_public_key_hex(text: []const u8) !base.common.crypto.pq.MlDsa87.PublicKey {
    const MlDsa87 = base.common.crypto.pq.MlDsa87;
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    std.debug.assert(trimmed.len <= text.len);
    const key = try base.common.primitives.hex.decode_array(MlDsa87.public_key_length, trimmed);
    std.debug.assert(key.len == MlDsa87.public_key_length);
    return key;
}

/// Reads a hex ML-DSA-87 public key file (2592 bytes).
fn read_pq_public_key(
    init: std.process.Init,
    path: []const u8,
) !base.common.crypto.pq.MlDsa87.PublicKey {
    const MlDsa87 = base.common.crypto.pq.MlDsa87;
    var buffer: [MlDsa87.public_key_length * 2 + 128]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    const text = try Io.Dir.cwd().readFile(init.io, path, &buffer);
    std.debug.assert(text.len <= buffer.len);
    return parse_pq_public_key_hex(text);
}

/// Parses a hex ML-DSA-87 secret key (4896 bytes) or 32-byte seed expanded deterministically.
fn parse_pq_sequencer_key_hex(text: []const u8) !PqSequencerKey {
    const MlDsa87 = base.common.crypto.pq.MlDsa87;
    const hex = base.common.primitives.hex;
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    const byte_len = try hex.decoded_length(trimmed);
    if (byte_len == MlDsa87.secret_key_length) {
        var sk = try hex.decode_array(MlDsa87.secret_key_length, trimmed);
        defer std.crypto.secureZero(u8, &sk);
        std.debug.assert(sk.len == MlDsa87.secret_key_length);
        return .{ .secret = sk };
    }
    if (byte_len == MlDsa87.seed_length) {
        var seed = try hex.decode_array(MlDsa87.seed_length, trimmed);
        defer std.crypto.secureZero(u8, &seed);
        var kp = MlDsa87.keygen_deterministic(&seed);
        defer std.crypto.secureZero(u8, &kp.secret_key);
        std.debug.assert(kp.secret_key.len == MlDsa87.secret_key_length);
        return .{ .secret = kp.secret_key, .public = kp.public_key };
    }
    return error.InvalidLength;
}

/// Reads a hex ML-DSA-87 secret key (4896 bytes) or 32-byte seed file.
fn read_pq_sequencer_key(init: std.process.Init, path: []const u8) !PqSequencerKey {
    const MlDsa87 = base.common.crypto.pq.MlDsa87;
    var buffer: [MlDsa87.secret_key_length * 2 + 128]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    const text = try Io.Dir.cwd().readFile(init.io, path, &buffer);
    std.debug.assert(text.len <= buffer.len);
    return parse_pq_sequencer_key_hex(text);
}

test "consensus: flags" {
    const flags = try parse_flags(&.{
        "--rollup-config", "r.json",                "--l1",       "http://127.0.0.1:8545",
        "--l1-beacon",     "http://127.0.0.1:5052", "--l2",       "http://127.0.0.1:9551",
        "--l2-jwt",        "jwt.hex",               "--rpc.port", "7545",
        "--sequencer",     "--sequencer.key-index", "5",
    });
    try std.testing.expect(flags.sequencer);
    try std.testing.expectEqual(@as(u32, 5), flags.sequencer_key_index);
    try std.testing.expectEqual(@as(u16, 9551), flags.l2.?.port);
    try std.testing.expectEqual(@as(u16, 7545), flags.rpc_port);
    try std.testing.expectError(error.MissingRollupConfig, parse_flags(&.{}));
    const required = [_][]const u8{
        "--rollup-config", "r.json", "--l1", "http://127.0.0.1:1", "--l2", "http://127.0.0.1:2",
        "--l2-jwt",        "j",
    };
    const with_p2p = try parse_flags(&(required ++ [_][]const u8{
        "--p2p.listen.tcp", "9300", "--p2p.no-discovery", "--p2p.listen.udp=9301",
    }));
    try std.testing.expect(!with_p2p.p2p_disabled);
    try std.testing.expectEqual(@as(u16, 9300), with_p2p.p2p.listen_tcp);
    try std.testing.expectEqual(@as(u16, 9301), with_p2p.p2p.listen_udp);
    try std.testing.expect(with_p2p.p2p.no_discovery);
    const keyed = try parse_flags(&(required ++ [_][]const u8{
        "--sequencer", "--p2p.sequencer.key.path", "seq.key", "--p2p.listen.tcp", "9302",
    }));
    try std.testing.expectEqualStrings("seq.key", keyed.sequencer_key_path.?);
    try std.testing.expectEqual(@as(u16, 9302), keyed.p2p.listen_tcp);
    const disabled = try parse_flags(&(required ++ [_][]const u8{"--p2p.disabled"}));
    const upgrade = try parse_flags(&(required ++ [_][]const u8{
        "--upgrade-signal.contract",     "0x7480afc8d99a5c645c247db5a1e4a4f440e6e095",
        "--upgrade-signal.l1-block-tag", "safe",
    }));
    try std.testing.expectEqual(@as(u8, 0x74), upgrade.upgrade_signal_contract.?[0]);
    try std.testing.expectEqual(.safe, upgrade.upgrade_signal_block_tag);
    try std.testing.expect(upgrade.checkpoint_path == null);
    const with_checkpoint = required ++ [_][]const u8{ "--checkpoint.path", "ckpt.bin" };
    const checkpointed = try parse_flags(&with_checkpoint);
    try std.testing.expectEqualStrings("ckpt.bin", checkpointed.checkpoint_path.?);
    const with_safedb = required ++ [_][]const u8{ "--safedb.path", "safe.bin" };
    try std.testing.expectEqualStrings("safe.bin", (try parse_flags(&with_safedb)).safedb_path.?);
    try std.testing.expect(!checkpointed.metrics_enabled);
    const with_metrics = required ++ [_][]const u8{
        "--metrics.enabled", "--metrics.addr", "127.0.0.1", "--metrics.port", "9191",
    };
    const metered = try parse_flags(&with_metrics);
    try std.testing.expect(metered.metrics_enabled);
    try std.testing.expectEqual(@as(u16, 9191), metered.metrics_port);
    try std.testing.expectEqual(@as(u8, 127), metered.metrics_addr[0]);
    const follow_args = required ++ [_][]const u8{ "--source-l2-rpc", "http://10.0.0.9:8545" };
    const following = try parse_flags(&follow_args);
    try std.testing.expectEqual(@as(u16, 8545), following.source_l2_rpc.?.port);
    const follow_sequencer = follow_args ++ [_][]const u8{"--sequencer"};
    try std.testing.expectError(error.FollowSequencer, parse_flags(&follow_sequencer));
    const conducted = try parse_flags(&(required ++ [_][]const u8{
        "--sequencer", "--sequencer.stopped", "--conductor.rpc", "http://10.0.0.8:8547",
    }));
    try std.testing.expect(conducted.sequencer_stopped);
    const ws_args = required ++ [_][]const u8{ "--rpc.ws-enabled", "--rpc.ws-port", "9546" };
    const with_ws = try parse_flags(&ws_args);
    try std.testing.expect(with_ws.rpc_ws_enabled);
    try std.testing.expectEqual(@as(u16, 9546), with_ws.rpc_ws_port);
    try std.testing.expect(!with_ws.rpc_admin and !with_ws.rpc_dev);
    try std.testing.expect(!with_ws.rpc_disabled);
    const no_rpc = try parse_flags(&(ws_args ++ [_][]const u8{"--rpc.disabled"}));
    try std.testing.expect(no_rpc.rpc_disabled and no_rpc.rpc_ws_enabled);
    const forward_args = required ++ [_][]const u8{
        "--rpc.execution-forwarding-endpoint", "http://127.0.0.1:9545",
    };
    const forwarding = try parse_flags(&forward_args);
    try std.testing.expectEqual(@as(u16, 9545), forwarding.execution_forwarding.?.port);
    const no_servers = server_addresses(&no_rpc);
    try std.testing.expect(no_servers.rpc == null and no_servers.ws == null);
    const servers = server_addresses(&with_ws);
    try std.testing.expectEqual(@as(u16, 9546), servers.ws.?.port);
    try std.testing.expectEqual(@as(u16, 7545), servers.rpc.?.port);
    const admin_args = required ++ [_][]const u8{ "--rpc.enable-admin", "--rpc.dev-enabled" };
    const with_admin = try parse_flags(&admin_args);
    try std.testing.expect(with_admin.rpc_admin and with_admin.rpc_dev);
    try std.testing.expectEqual(@as(u64, 4), with_admin.sequencer_l1_confs);
    const conf_args = required ++ [_][]const u8{
        "--l1.verifier-confs", "3", "--sequencer.l1-confs", "0", "--sequencer.recover",
    };
    const with_confs = try parse_flags(&conf_args);
    try std.testing.expectEqual(@as(u64, 3), with_confs.verifier_l1_confs);
    try std.testing.expectEqual(@as(u64, 0), with_confs.sequencer_l1_confs);
    try std.testing.expect(with_confs.sequencer_recover);
    try std.testing.expectEqual(@as(u16, 8547), conducted.conductor_rpc.?.port);
    try std.testing.expect(upgrade_settings(&upgrade, 1).?.block_tag == .safe);
    try std.testing.expect(upgrade_settings(&disabled, 901) == null);
    try std.testing.expect(upgrade_settings(&disabled, 8453) != null);
    const bad_tag = required ++ [_][]const u8{ "--upgrade-signal.l1-block-tag", "pending" };
    try std.testing.expectError(error.UnknownBlockTag, parse_flags(&bad_tag));
    const bad_address = required ++ [_][]const u8{ "--upgrade-signal.contract", "0x12" };
    try std.testing.expectError(error.InvalidAddress, parse_flags(&bad_address));
    try std.testing.expect(disabled.p2p_disabled);
    try std.testing.expectError(
        error.MissingValue,
        parse_flags(&(required ++ [_][]const u8{"--p2p.listen.tcp"})),
    );
    try std.testing.expectError(error.UnknownFlag, parse_flags(&.{ "--nope", "1" }));
    try std.testing.expectError(error.UnsupportedUrl, parse_url("https://127.0.0.1:1"));
    try std.testing.expectError(error.MissingPort, parse_url("http://127.0.0.1"));
    try std.testing.expectError(error.InvalidAddress, parse_url("http://1.2.3.4.5:1"));
    const address = try parse_url("http://10.0.0.1:8545/");
    try std.testing.expectEqual(@as(u8, 10), address.bytes[0]);
}

test "consensus: p2p pq flags" {
    const required = [_][]const u8{
        "--rollup-config", "r.json", "--l1", "http://127.0.0.1:1", "--l2", "http://127.0.0.1:2",
        "--l2-jwt",        "j",
    };
    const defaults = try parse_flags(&required);
    try std.testing.expectEqual(p2p.options.PqMode.off, defaults.p2p.pq_mode);
    try std.testing.expect(defaults.p2p.pq_identity_seed == null);

    const seed_hex = "0x" ++ "4242424242424242424242424242424242424242424242424242424242424242";
    const required_pq = try parse_flags(&(required ++ [_][]const u8{
        "--p2p.pq.mode=require", "--p2p.pq.seed.raw=" ++ seed_hex,
    }));
    try std.testing.expectEqual(p2p.options.PqMode.require, required_pq.p2p.pq_mode);
    try std.testing.expectEqual(@as([32]u8, @splat(0x42)), required_pq.p2p.pq_identity_seed.?);

    const ab_hex = "abababababababababababababababababababababababababababababababab";
    const preferred_pq = try parse_flags(&(required ++ [_][]const u8{
        "--p2p.pq.mode", "prefer", "--p2p.pq.seed.raw", ab_hex,
    }));
    try std.testing.expectEqual(p2p.options.PqMode.prefer, preferred_pq.p2p.pq_mode);
    try std.testing.expectEqual(@as([32]u8, @splat(0xab)), preferred_pq.p2p.pq_identity_seed.?);

    const off_pq = try parse_flags(&(required ++ [_][]const u8{"--p2p.pq.mode=off"}));
    try std.testing.expectEqual(p2p.options.PqMode.off, off_pq.p2p.pq_mode);

    try std.testing.expectError(
        error.InvalidValue,
        parse_flags(&(required ++ [_][]const u8{"--p2p.pq.mode=invalid"})),
    );
    try std.testing.expectError(
        error.MissingValue,
        parse_flags(&(required ++ [_][]const u8{"--p2p.pq.mode"})),
    );
    try std.testing.expectError(
        error.InvalidValue,
        parse_flags(&(required ++ [_][]const u8{"--p2p.pq.seed.raw=deadbeef"})),
    );
    try std.testing.expectError(
        error.MissingValue,
        parse_flags(&(required ++ [_][]const u8{"--p2p.pq.seed.raw"})),
    );
    try std.testing.expectEqual(p2p.options.PqGossipMode.off, defaults.p2p.pq_gossip);
    try std.testing.expect(defaults.p2p.pq_unsafe_block_signer_path == null);
    try std.testing.expect(defaults.p2p.pq_sequencer_key_path == null);

    const pq_gossip_req = try parse_flags(&(required ++ [_][]const u8{
        "--p2p.pq.gossip=require",
        "--p2p.pq.unsafe-block-signer.path=pq_signer.pk",
        "--p2p.pq.sequencer.key.path=pq_seq.sk",
    }));
    try std.testing.expectEqual(p2p.options.PqGossipMode.require, pq_gossip_req.p2p.pq_gossip);
    try std.testing.expectEqualStrings(
        "pq_signer.pk",
        pq_gossip_req.p2p.pq_unsafe_block_signer_path.?,
    );
    try std.testing.expectEqualStrings(
        "pq_seq.sk",
        pq_gossip_req.p2p.pq_sequencer_key_path.?,
    );

    const pq_gossip_hybrid = try parse_flags(&(required ++ [_][]const u8{
        "--p2p.pq.gossip",                   "hybrid",
        "--p2p.pq.unsafe-block-signer.path", "signer.hex",
        "--p2p.pq.sequencer.key.path",       "seed.hex",
    }));
    try std.testing.expectEqual(p2p.options.PqGossipMode.hybrid, pq_gossip_hybrid.p2p.pq_gossip);
    try std.testing.expectEqualStrings(
        "signer.hex",
        pq_gossip_hybrid.p2p.pq_unsafe_block_signer_path.?,
    );
    try std.testing.expectEqualStrings(
        "seed.hex",
        pq_gossip_hybrid.p2p.pq_sequencer_key_path.?,
    );

    try std.testing.expectError(
        error.InvalidValue,
        parse_flags(&(required ++ [_][]const u8{"--p2p.pq.gossip=bogus"})),
    );
    try std.testing.expectError(
        error.MissingValue,
        parse_flags(&(required ++ [_][]const u8{"--p2p.pq.gossip"})),
    );
    try std.testing.expectError(
        error.MissingValue,
        parse_flags(&(required ++ [_][]const u8{"--p2p.pq.unsafe-block-signer.path"})),
    );
    try std.testing.expectError(
        error.MissingValue,
        parse_flags(&(required ++ [_][]const u8{"--p2p.pq.sequencer.key.path"})),
    );

    // Verify hex decoding for ML-DSA-87 public keys, 4896-byte secret keys, and 32-byte seeds.
    const MlDsa87 = base.common.crypto.pq.MlDsa87;
    const test_seed: [32]u8 = @splat(0x5a);
    const expected_kp = MlDsa87.keygen_deterministic(&test_seed);
    var pk_hex: [MlDsa87.public_key_length * 2 + 3]u8 = undefined;
    pk_hex[0] = '0';
    pk_hex[1] = 'x';
    _ = std.fmt.bufPrint(pk_hex[2..], "{x}\n", .{&expected_kp.public_key}) catch unreachable;
    const parsed_pk = try parse_pq_public_key_hex(&pk_hex);
    try std.testing.expectEqualSlices(u8, &expected_kp.public_key, &parsed_pk);
    var sk_hex: [MlDsa87.secret_key_length * 2]u8 = undefined;
    _ = std.fmt.bufPrint(&sk_hex, "{x}", .{&expected_kp.secret_key}) catch unreachable;
    var parsed_sk = try parse_pq_sequencer_key_hex(&sk_hex);
    defer std.crypto.secureZero(u8, &parsed_sk.secret);
    try std.testing.expectEqualSlices(u8, &expected_kp.secret_key, &parsed_sk.secret);
    try std.testing.expect(parsed_sk.public == null);
    var seed_hex_buf: [66]u8 = undefined;
    _ = std.fmt.bufPrint(&seed_hex_buf, "0x{x}", .{&test_seed}) catch unreachable;
    var parsed_from_seed = try parse_pq_sequencer_key_hex(&seed_hex_buf);
    defer std.crypto.secureZero(u8, &parsed_from_seed.secret);
    try std.testing.expectEqualSlices(u8, &expected_kp.secret_key, &parsed_from_seed.secret);
    try std.testing.expectEqualSlices(u8, &expected_kp.public_key, &parsed_from_seed.public.?);
    try std.testing.expectError(error.InvalidLength, parse_pq_public_key_hex("deadbeef"));
    try std.testing.expectError(error.InvalidLength, parse_pq_sequencer_key_hex("deadbeef"));
}
