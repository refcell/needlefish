//! `base pq`: Post-Quantum Cryptography CLI (CNSA 2.0 + FIPS 202/203/204 + EIP-8355 + Noise-PQ).
//!
//! Subcommands:
//!   keygen  generate ML-KEM, hybrid KEM, or ML-DSA keypairs
//!   sign    sign a message with ML-DSA-44/65/87 (hedged by default, or --deterministic)
//!   verify  verify an ML-DSA-44/65/87 signature (exit 0 valid, exit 1 invalid)
//!   encaps  encapsulate a shared secret with ML-KEM or hybrid KEM
//!   decaps  decapsulate a shared secret with ML-KEM or hybrid KEM
//!   audit   run live CNSA 2.0 & post-quantum readiness self-tests across all subsystems

const std = @import("std");
const base = @import("base");

const Io = std.Io;
const assert = std.debug.assert;
const pq = base.common.crypto.pq;
const primitives = base.common.primitives;
const hex = primitives.hex;
const common_consensus = base.common.consensus;
const crypto_secp256k1 = base.common.crypto.secp256k1;
const evm_mod = base.execution.evm;
const libp2p = base.consensus.p2p.libp2p;
const secp256k1 = base.consensus.p2p.peers.secp256k1;
const gossip = base.consensus.p2p.gossip;
const gossip_rpc = gossip.rpc;
const pq_block = gossip.pq_block;
const gossip_block = gossip.block;
const validity = gossip.validity;
const snappy = gossip.snappy;
const ssz = gossip.ssz_payload;
const rollup_config = base.consensus.protocol.rollup_config;
const Prng = base.testing.Prng;

const msg_bytes_max: usize = 1 << 20;
const secret_file_bytes_max: usize = 12 * 1024;

const usage =
    \\usage: base pq <command> [flags]
    \\
    \\commands:
    \\  keygen  --alg <alg> [--seed-file <path> | --seed <hex>] [--json]
    \\          algs: ml-kem-1024 (default), ml-kem-768, ml-kem-512,
    \\                x25519-ml-kem-1024, xwing, ml-dsa-87, ml-dsa-65, ml-dsa-44
    \\  sign    --alg <ml-dsa-87|ml-dsa-65|ml-dsa-44> (--sk-file <path> | --sk <hex>)
    \\          (--msg <utf8> | --msg-hex <hex>) [--ctx <utf8>] [--deterministic]
    \\  verify  --alg <ml-dsa-87|ml-dsa-65|ml-dsa-44> --pk <hex> --sig <hex>
    \\          (--msg <utf8> | --msg-hex <hex>) [--ctx <utf8>]
    \\  encaps  --alg <ml-kem-1024|ml-kem-768|ml-kem-512|x25519-ml-kem-1024|xwing>
    \\          --pk <hex> [--seed-file <path> | --seed <hex>] [--json]
    \\  decaps  --alg <ml-kem-1024|ml-kem-768|ml-kem-512|x25519-ml-kem-1024|xwing>
    \\          (--sk-file <path> | --sk <hex>) --ct <hex> [--json]
    \\  audit   run live CNSA 2.0 & post-quantum readiness self-tests (exit 0 iff all pass)
    \\
    \\security: prefer --sk-file / --seed-file over --sk / --seed in production
    \\          so secret keys and seeds stay out of process argv.
    \\
;

pub const Command = enum {
    keygen,
    sign,
    verify,
    encaps,
    decaps,
    audit,

    pub fn parse(text: []const u8) ?Command {
        assert(text.len <= 1024);
        const result = std.meta.stringToEnum(Command, text);
        assert(result == null or text.len >= 4);
        return result;
    }
};

pub const Algorithm = enum {
    ml_kem_1024,
    ml_kem_768,
    ml_kem_512,
    x25519_ml_kem_1024,
    xwing,
    ml_dsa_87,
    ml_dsa_65,
    ml_dsa_44,

    pub fn parse(text: []const u8) ?Algorithm {
        var buffer: [32]u8 = undefined;
        if (text.len == 0 or text.len > buffer.len) return null;
        for (text, buffer[0..text.len]) |byte, *out| {
            out.* = if (byte == '-') '_' else byte;
        }
        assert(text.len <= buffer.len);
        const result = std.meta.stringToEnum(Algorithm, buffer[0..text.len]);
        assert(result == null or result.?.canonical_name().len == text.len);
        return result;
    }

    pub fn canonical_name(self: Algorithm) []const u8 {
        const name = switch (self) {
            .ml_kem_1024 => "ml-kem-1024",
            .ml_kem_768 => "ml-kem-768",
            .ml_kem_512 => "ml-kem-512",
            .x25519_ml_kem_1024 => "x25519-ml-kem-1024",
            .xwing => "xwing",
            .ml_dsa_87 => "ml-dsa-87",
            .ml_dsa_65 => "ml-dsa-65",
            .ml_dsa_44 => "ml-dsa-44",
        };
        assert(name.len >= 5 and name.len <= 18);
        assert(name[0] != '-');
        return name;
    }

    /// Strict CNSA 2.0 NSS compliance: pure ML-KEM-1024 and ML-DSA-87 only.
    /// Hybrid X25519+ML-KEM-1024 adds classical defense-in-depth (`is_hybrid_cnsa_2_0`).
    pub fn is_cnsa_2_0(self: Algorithm) bool {
        const compliant = switch (self) {
            .ml_kem_1024, .ml_dsa_87 => true,
            .x25519_ml_kem_1024, .ml_kem_768, .ml_kem_512, .xwing, .ml_dsa_65, .ml_dsa_44 => false,
        };
        assert(!compliant or self == .ml_kem_1024 or self == .ml_dsa_87);
        assert(self != .x25519_ml_kem_1024 or !compliant);
        return compliant;
    }

    /// Hybrid CNSA 2.0 KEM: pairs CNSA 2.0 ML-KEM-1024 with classical X25519.
    pub fn is_hybrid_cnsa_2_0(self: Algorithm) bool {
        const hybrid = self == .x25519_ml_kem_1024;
        assert(!hybrid or !self.is_cnsa_2_0());
        assert(!hybrid or self.is_kem());
        return hybrid;
    }

    pub fn is_kem(self: Algorithm) bool {
        const kem = switch (self) {
            .ml_kem_1024, .ml_kem_768, .ml_kem_512, .x25519_ml_kem_1024, .xwing => true,
            .ml_dsa_87, .ml_dsa_65, .ml_dsa_44 => false,
        };
        assert(kem != self.is_dsa());
        assert(self != .ml_kem_1024 or kem);
        return kem;
    }

    pub fn is_dsa(self: Algorithm) bool {
        const dsa = switch (self) {
            .ml_dsa_87, .ml_dsa_65, .ml_dsa_44 => true,
            .ml_kem_1024, .ml_kem_768, .ml_kem_512, .x25519_ml_kem_1024, .xwing => false,
        };
        assert(self != .ml_dsa_87 or dsa);
        assert(self != .xwing or !dsa);
        return dsa;
    }
};

const FlagError = error{
    HelpRequested,
    UnknownFlag,
    MissingValue,
    InvalidAlgorithm,
    UnsupportedAlgorithm,
    MissingRequired,
    ConflictingMessage,
    ConflictingSecret,
    ContextTooLong,
    InvalidHex,
    MessageTooLarge,
};

const SecretError = error{
    InvalidHex,
    FileReadFailed,
};

const KeygenFlags = struct {
    alg: Algorithm = .ml_kem_1024,
    seed_hex: ?[]const u8 = null,
    seed_file: ?[]const u8 = null,
    json: bool = false,
};

const SignFlags = struct {
    alg: Algorithm = .ml_dsa_87,
    sk_hex: ?[]const u8 = null,
    sk_file: ?[]const u8 = null,
    msg: ?[]const u8 = null,
    msg_hex: ?[]const u8 = null,
    ctx: []const u8 = "",
    deterministic: bool = false,
};

const VerifyFlags = struct {
    alg: Algorithm = .ml_dsa_87,
    pk_hex: ?[]const u8 = null,
    sig_hex: ?[]const u8 = null,
    msg: ?[]const u8 = null,
    msg_hex: ?[]const u8 = null,
    ctx: []const u8 = "",
};

const EncapsFlags = struct {
    alg: Algorithm = .ml_kem_1024,
    pk_hex: ?[]const u8 = null,
    seed_hex: ?[]const u8 = null,
    seed_file: ?[]const u8 = null,
    json: bool = false,
};

const DecapsFlags = struct {
    alg: Algorithm = .ml_kem_1024,
    sk_hex: ?[]const u8 = null,
    sk_file: ?[]const u8 = null,
    ct_hex: ?[]const u8 = null,
    json: bool = false,
};

fn is_help(arg: []const u8) bool {
    assert(arg.len <= 1 << 20);
    const help = std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h");
    assert(!help or arg[0] == '-');
    return help;
}

/// Matches `--flag value` or `--flag=value`, advancing `index.*` past the consumed tokens.
fn take_flag(
    args: []const []const u8,
    index: *usize,
    name: []const u8,
) FlagError!?[]const u8 {
    assert(index.* < args.len);
    assert(name.len > 2 and std.mem.startsWith(u8, name, "--"));
    const arg = args[index.*];
    if (std.mem.eql(u8, arg, name)) {
        if (index.* + 1 >= args.len) return error.MissingValue;
        const value = args[index.* + 1];
        index.* += 2;
        return value;
    }
    if (std.mem.startsWith(u8, arg, name) and arg.len > name.len and arg[name.len] == '=') {
        index.* += 1;
        return arg[name.len + 1 ..];
    }
    return null;
}

pub fn parse_keygen_flags(args: []const []const u8) FlagError!KeygenFlags {
    var flags: KeygenFlags = .{};
    var index: usize = 0;
    while (index < args.len) {
        if (is_help(args[index])) return error.HelpRequested;
        if (std.mem.eql(u8, args[index], "--json")) {
            flags.json = true;
            index += 1;
        } else if (try take_flag(args, &index, "--alg")) |v| {
            flags.alg = Algorithm.parse(v) orelse return error.InvalidAlgorithm;
        } else if (try take_flag(args, &index, "--seed")) |v| {
            flags.seed_hex = v;
        } else if (try take_flag(args, &index, "--seed-file")) |v| {
            flags.seed_file = v;
        } else return error.UnknownFlag;
    }
    if (flags.seed_hex != null and flags.seed_file != null) return error.ConflictingSecret;
    assert(index == args.len);
    assert(flags.alg.is_kem() or flags.alg.is_dsa());
    return flags;
}

pub fn parse_sign_flags(args: []const []const u8) FlagError!SignFlags {
    var flags: SignFlags = .{};
    var index: usize = 0;
    while (index < args.len) {
        if (is_help(args[index])) return error.HelpRequested;
        if (std.mem.eql(u8, args[index], "--deterministic")) {
            flags.deterministic = true;
            index += 1;
        } else if (try take_flag(args, &index, "--alg")) |v| {
            flags.alg = Algorithm.parse(v) orelse return error.InvalidAlgorithm;
        } else if (try take_flag(args, &index, "--sk")) |v| {
            flags.sk_hex = v;
        } else if (try take_flag(args, &index, "--sk-file")) |v| {
            flags.sk_file = v;
        } else if (try take_flag(args, &index, "--msg")) |v| {
            flags.msg = v;
        } else if (try take_flag(args, &index, "--msg-hex")) |v| {
            flags.msg_hex = v;
        } else if (try take_flag(args, &index, "--ctx")) |v| {
            flags.ctx = v;
        } else return error.UnknownFlag;
    }
    if (!flags.alg.is_dsa()) return error.UnsupportedAlgorithm;
    if (flags.sk_hex != null and flags.sk_file != null) return error.ConflictingSecret;
    if (flags.sk_hex == null and flags.sk_file == null) return error.MissingRequired;
    if (flags.msg != null and flags.msg_hex != null) return error.ConflictingMessage;
    if (flags.msg == null and flags.msg_hex == null) return error.MissingRequired;
    if (flags.ctx.len > pq.MlDsa87.context_length_max) return error.ContextTooLong;
    assert(index == args.len);
    assert(flags.alg.is_dsa());
    return flags;
}

pub fn parse_verify_flags(args: []const []const u8) FlagError!VerifyFlags {
    var flags: VerifyFlags = .{};
    var index: usize = 0;
    while (index < args.len) {
        if (is_help(args[index])) return error.HelpRequested;
        if (try take_flag(args, &index, "--alg")) |v| {
            flags.alg = Algorithm.parse(v) orelse return error.InvalidAlgorithm;
        } else if (try take_flag(args, &index, "--pk")) |v| {
            flags.pk_hex = v;
        } else if (try take_flag(args, &index, "--sig")) |v| {
            flags.sig_hex = v;
        } else if (try take_flag(args, &index, "--msg")) |v| {
            flags.msg = v;
        } else if (try take_flag(args, &index, "--msg-hex")) |v| {
            flags.msg_hex = v;
        } else if (try take_flag(args, &index, "--ctx")) |v| {
            flags.ctx = v;
        } else return error.UnknownFlag;
    }
    if (!flags.alg.is_dsa()) return error.UnsupportedAlgorithm;
    if (flags.pk_hex == null or flags.sig_hex == null) return error.MissingRequired;
    if (flags.msg != null and flags.msg_hex != null) return error.ConflictingMessage;
    if (flags.msg == null and flags.msg_hex == null) return error.MissingRequired;
    if (flags.ctx.len > pq.MlDsa87.context_length_max) return error.ContextTooLong;
    assert(index == args.len);
    assert(flags.alg.is_dsa());
    return flags;
}

pub fn parse_encaps_flags(args: []const []const u8) FlagError!EncapsFlags {
    var flags: EncapsFlags = .{};
    var index: usize = 0;
    while (index < args.len) {
        if (is_help(args[index])) return error.HelpRequested;
        if (std.mem.eql(u8, args[index], "--json")) {
            flags.json = true;
            index += 1;
        } else if (try take_flag(args, &index, "--alg")) |v| {
            flags.alg = Algorithm.parse(v) orelse return error.InvalidAlgorithm;
        } else if (try take_flag(args, &index, "--pk")) |v| {
            flags.pk_hex = v;
        } else if (try take_flag(args, &index, "--seed")) |v| {
            flags.seed_hex = v;
        } else if (try take_flag(args, &index, "--seed-file")) |v| {
            flags.seed_file = v;
        } else return error.UnknownFlag;
    }
    if (!flags.alg.is_kem()) return error.UnsupportedAlgorithm;
    if (flags.pk_hex == null) return error.MissingRequired;
    if (flags.seed_hex != null and flags.seed_file != null) return error.ConflictingSecret;
    assert(index == args.len);
    assert(flags.alg.is_kem());
    return flags;
}

pub fn parse_decaps_flags(args: []const []const u8) FlagError!DecapsFlags {
    var flags: DecapsFlags = .{};
    var index: usize = 0;
    while (index < args.len) {
        if (is_help(args[index])) return error.HelpRequested;
        if (std.mem.eql(u8, args[index], "--json")) {
            flags.json = true;
            index += 1;
        } else if (try take_flag(args, &index, "--alg")) |v| {
            flags.alg = Algorithm.parse(v) orelse return error.InvalidAlgorithm;
        } else if (try take_flag(args, &index, "--sk")) |v| {
            flags.sk_hex = v;
        } else if (try take_flag(args, &index, "--sk-file")) |v| {
            flags.sk_file = v;
        } else if (try take_flag(args, &index, "--ct")) |v| {
            flags.ct_hex = v;
        } else return error.UnknownFlag;
    }
    if (!flags.alg.is_kem()) return error.UnsupportedAlgorithm;
    if (flags.sk_hex != null and flags.sk_file != null) return error.ConflictingSecret;
    if (flags.sk_hex == null and flags.sk_file == null) return error.MissingRequired;
    if (flags.ct_hex == null) return error.MissingRequired;
    assert(index == args.len);
    assert(flags.alg.is_kem());
    return flags;
}

fn write_hex(out: *Io.Writer, bytes: []const u8) !void {
    assert(bytes.len <= msg_bytes_max);
    var chunk: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &chunk);
    var offset: usize = 0;
    while (offset < bytes.len) {
        const take: usize = @min(bytes.len - offset, chunk.len / 2);
        hex.encode(chunk[0 .. take * 2], bytes[offset..][0..take]);
        try out.writeAll(chunk[0 .. take * 2]);
        offset += take;
    }
    assert(offset == bytes.len);
}

fn decode_message(
    allocator: std.mem.Allocator,
    msg: ?[]const u8,
    msg_hex: ?[]const u8,
) !struct { bytes: []const u8, owned: ?[]u8 } {
    assert((msg != null) != (msg_hex != null));
    if (msg) |plain| {
        if (plain.len > msg_bytes_max) return error.MessageTooLarge;
        return .{ .bytes = plain, .owned = null };
    }
    const text = msg_hex.?;
    const decoded_len = hex.decoded_length(text) catch return error.InvalidHex;
    if (decoded_len > msg_bytes_max) return error.MessageTooLarge;
    const owned = try allocator.alloc(u8, decoded_len);
    errdefer allocator.free(owned);
    hex.decode(owned, text) catch return error.InvalidHex;
    assert(owned.len == decoded_len);
    return .{ .bytes = owned, .owned = owned };
}

fn decode_secret_input(
    comptime len: usize,
    inline_hex: ?[]const u8,
    file_path: ?[]const u8,
    io: Io,
) SecretError![len]u8 {
    comptime assert(len > 0 and len * 2 + 64 <= secret_file_bytes_max);
    assert((inline_hex != null) != (file_path != null));
    if (inline_hex) |text| {
        return hex.decode_array(len, text) catch return error.InvalidHex;
    }
    var file_buf: [secret_file_bytes_max]u8 = undefined;
    defer std.crypto.secureZero(u8, &file_buf);
    const raw = Io.Dir.cwd().readFile(io, file_path.?, &file_buf) catch
        return error.FileReadFailed;
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    return hex.decode_array(len, trimmed) catch return error.InvalidHex;
}

fn fill_seed(
    comptime len: usize,
    seed_hex: ?[]const u8,
    seed_file: ?[]const u8,
    io: Io,
) SecretError![len]u8 {
    comptime assert(len == 32 or len == 64);
    assert(!(seed_hex != null and seed_file != null));
    if (seed_hex != null or seed_file != null) {
        return decode_secret_input(len, seed_hex, seed_file, io);
    }
    var seed: [len]u8 = undefined;
    io.random(&seed);
    assert(seed.len == len);
    return seed;
}

fn emit_keygen(
    comptime Impl: type,
    flags: KeygenFlags,
    io: Io,
    out: *Io.Writer,
) !u8 {
    assert(flags.alg.is_kem() or flags.alg.is_dsa());
    var seed = fill_seed(Impl.seed_length, flags.seed_hex, flags.seed_file, io) catch |err| {
        if (err == error.FileReadFailed) {
            std.debug.print("pq keygen: failed to read --seed-file\n", .{});
        } else {
            std.debug.print("pq keygen: seed must be {d} hex bytes\n", .{Impl.seed_length});
        }
        return 2;
    };
    defer std.crypto.secureZero(u8, &seed);

    var kp = Impl.keygen_deterministic(&seed);
    defer std.crypto.secureZero(u8, &kp.secret_key);
    const fingerprint = pq.Sha3_256.hash(&kp.public_key);
    assert(fingerprint.len == 32);

    if (flags.json) {
        try out.print(
            "{{\"algorithm\":\"{s}\",\"cnsa_2_0\":{},\"hybrid_cnsa_2_0\":{}," ++
                "\"fingerprint_sha3_256\":\"",
            .{
                flags.alg.canonical_name(),
                flags.alg.is_cnsa_2_0(),
                flags.alg.is_hybrid_cnsa_2_0(),
            },
        );
        try write_hex(out, &fingerprint);
        try out.writeAll("\",\"public_key\":\"");
        try write_hex(out, &kp.public_key);
        try out.writeAll("\",\"secret_key\":\"");
        try write_hex(out, &kp.secret_key);
        try out.writeAll("\"}\n");
    } else {
        try out.print(
            "algorithm={s}\ncnsa_2_0={}\nhybrid_cnsa_2_0={}\nfingerprint_sha3_256=",
            .{
                flags.alg.canonical_name(),
                flags.alg.is_cnsa_2_0(),
                flags.alg.is_hybrid_cnsa_2_0(),
            },
        );
        try write_hex(out, &fingerprint);
        try out.writeAll("\npublic_key=");
        try write_hex(out, &kp.public_key);
        try out.writeAll("\nsecret_key=");
        try write_hex(out, &kp.secret_key);
        try out.writeAll("\n");
    }
    return 0;
}

pub fn run_keygen(io: Io, flags: KeygenFlags, out: *Io.Writer) !u8 {
    assert(flags.alg.is_kem() or flags.alg.is_dsa());
    const code = switch (flags.alg) {
        .ml_kem_1024 => try emit_keygen(pq.MlKem1024, flags, io, out),
        .ml_kem_768 => try emit_keygen(pq.MlKem768, flags, io, out),
        .ml_kem_512 => try emit_keygen(pq.MlKem512, flags, io, out),
        .x25519_ml_kem_1024 => try emit_keygen(pq.X25519MlKem1024, flags, io, out),
        .xwing => try emit_keygen(pq.XWing, flags, io, out),
        .ml_dsa_87 => try emit_keygen(pq.MlDsa87, flags, io, out),
        .ml_dsa_65 => try emit_keygen(pq.MlDsa65, flags, io, out),
        .ml_dsa_44 => try emit_keygen(pq.MlDsa44, flags, io, out),
    };
    assert(code == 0 or code == 2);
    return code;
}

fn sign_for(
    comptime Dsa: type,
    allocator: std.mem.Allocator,
    io: Io,
    flags: SignFlags,
    out: *Io.Writer,
) !u8 {
    assert((flags.sk_hex != null) != (flags.sk_file != null));
    var sk = decode_secret_input(
        Dsa.secret_key_length,
        flags.sk_hex,
        flags.sk_file,
        io,
    ) catch |err| {
        if (err == error.FileReadFailed) {
            std.debug.print("pq sign: failed to read --sk-file\n", .{});
        } else {
            std.debug.print(
                "pq sign: secret key must be {d} hex bytes\n",
                .{Dsa.secret_key_length},
            );
        }
        return 2;
    };
    defer std.crypto.secureZero(u8, &sk);

    const decoded = decode_message(allocator, flags.msg, flags.msg_hex) catch |err| {
        std.debug.print("pq sign: invalid message: {t}\n", .{err});
        return 2;
    };
    defer if (decoded.owned) |buf| allocator.free(buf);

    var noise: [Dsa.noise_length]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &noise);
    const noise_ptr: ?*const [Dsa.noise_length]u8 = if (flags.deterministic) null else blk: {
        io.random(&noise);
        break :blk &noise;
    };

    const sig = Dsa.sign_with_context(&sk, decoded.bytes, flags.ctx, noise_ptr) catch |err| {
        std.debug.print("pq sign: failed: {t}\n", .{err});
        return 1;
    };
    assert(sig.len == Dsa.signature_length);
    try write_hex(out, &sig);
    try out.writeAll("\n");
    return 0;
}

pub fn run_sign(
    allocator: std.mem.Allocator,
    io: Io,
    flags: SignFlags,
    out: *Io.Writer,
) !u8 {
    assert(flags.alg.is_dsa());
    const code = switch (flags.alg) {
        .ml_dsa_87 => try sign_for(pq.MlDsa87, allocator, io, flags, out),
        .ml_dsa_65 => try sign_for(pq.MlDsa65, allocator, io, flags, out),
        .ml_dsa_44 => try sign_for(pq.MlDsa44, allocator, io, flags, out),
        else => unreachable, // Proof: parse_sign_flags enforces flags.alg.is_dsa().
    };
    assert(code <= 2);
    return code;
}

fn verify_for(
    comptime Dsa: type,
    allocator: std.mem.Allocator,
    flags: VerifyFlags,
    out: *Io.Writer,
) !u8 {
    assert(flags.pk_hex != null and flags.sig_hex != null);
    const pk = hex.decode_array(Dsa.public_key_length, flags.pk_hex.?) catch {
        std.debug.print("pq verify: --pk must be {d} hex bytes\n", .{Dsa.public_key_length});
        return 2;
    };
    const sig = hex.decode_array(Dsa.signature_length, flags.sig_hex.?) catch {
        std.debug.print("pq verify: --sig must be {d} hex bytes\n", .{Dsa.signature_length});
        return 2;
    };
    const decoded = decode_message(allocator, flags.msg, flags.msg_hex) catch |err| {
        std.debug.print("pq verify: invalid message: {t}\n", .{err});
        return 2;
    };
    defer if (decoded.owned) |buf| allocator.free(buf);

    const ok = Dsa.verify_with_context(&pk, decoded.bytes, &sig, flags.ctx);
    assert(pk.len == Dsa.public_key_length);
    if (ok) {
        try out.writeAll("valid\n");
        return 0;
    }
    try out.writeAll("invalid\n");
    return 1;
}

pub fn run_verify(allocator: std.mem.Allocator, flags: VerifyFlags, out: *Io.Writer) !u8 {
    assert(flags.alg.is_dsa());
    const code = switch (flags.alg) {
        .ml_dsa_87 => try verify_for(pq.MlDsa87, allocator, flags, out),
        .ml_dsa_65 => try verify_for(pq.MlDsa65, allocator, flags, out),
        .ml_dsa_44 => try verify_for(pq.MlDsa44, allocator, flags, out),
        else => unreachable, // Proof: parse_verify_flags enforces flags.alg.is_dsa().
    };
    assert(code <= 2);
    return code;
}

fn encaps_for(comptime Kem: type, io: Io, flags: EncapsFlags, out: *Io.Writer) !u8 {
    assert(flags.pk_hex != null);
    const pk = hex.decode_array(Kem.public_key_length, flags.pk_hex.?) catch {
        std.debug.print("pq encaps: --pk must be {d} hex bytes\n", .{Kem.public_key_length});
        return 2;
    };
    var seed = fill_seed(Kem.encaps_seed_length, flags.seed_hex, flags.seed_file, io) catch |err| {
        if (err == error.FileReadFailed) {
            std.debug.print("pq encaps: failed to read --seed-file\n", .{});
        } else {
            std.debug.print("pq encaps: seed must be {d} hex bytes\n", .{Kem.encaps_seed_length});
        }
        return 2;
    };
    defer std.crypto.secureZero(u8, &seed);

    var enc = Kem.encaps_deterministic(&pk, &seed) catch |err| {
        std.debug.print("pq encaps: rejected public key: {t}\n", .{err});
        return 1;
    };
    defer std.crypto.secureZero(u8, &enc.shared_secret);
    assert(enc.shared_secret.len == Kem.shared_secret_length);

    if (flags.json) {
        try out.writeAll("{\"ciphertext\":\"");
        try write_hex(out, &enc.ciphertext);
        try out.writeAll("\",\"shared_secret\":\"");
        try write_hex(out, &enc.shared_secret);
        try out.writeAll("\"}\n");
    } else {
        try out.writeAll("ciphertext=");
        try write_hex(out, &enc.ciphertext);
        try out.writeAll("\nshared_secret=");
        try write_hex(out, &enc.shared_secret);
        try out.writeAll("\n");
    }
    return 0;
}

pub fn run_encaps(io: Io, flags: EncapsFlags, out: *Io.Writer) !u8 {
    assert(flags.alg.is_kem());
    const code = switch (flags.alg) {
        .ml_kem_1024 => try encaps_for(pq.MlKem1024, io, flags, out),
        .ml_kem_768 => try encaps_for(pq.MlKem768, io, flags, out),
        .ml_kem_512 => try encaps_for(pq.MlKem512, io, flags, out),
        .x25519_ml_kem_1024 => try encaps_for(pq.X25519MlKem1024, io, flags, out),
        .xwing => try encaps_for(pq.XWing, io, flags, out),
        else => unreachable, // Proof: parse_encaps_flags enforces flags.alg.is_kem().
    };
    assert(code <= 2);
    return code;
}

fn decaps_for(comptime Kem: type, io: Io, flags: DecapsFlags, out: *Io.Writer) !u8 {
    assert((flags.sk_hex != null) != (flags.sk_file != null));
    assert(flags.ct_hex != null);
    var sk = decode_secret_input(
        Kem.secret_key_length,
        flags.sk_hex,
        flags.sk_file,
        io,
    ) catch |err| {
        if (err == error.FileReadFailed) {
            std.debug.print("pq decaps: failed to read --sk-file\n", .{});
        } else {
            std.debug.print("pq decaps: secret key must be {d} hex bytes\n", .{
                Kem.secret_key_length,
            });
        }
        return 2;
    };
    defer std.crypto.secureZero(u8, &sk);
    const ct = hex.decode_array(Kem.ciphertext_length, flags.ct_hex.?) catch {
        std.debug.print("pq decaps: --ct must be {d} hex bytes\n", .{Kem.ciphertext_length});
        return 2;
    };

    var ss = Kem.decaps(&sk, &ct) catch |err| {
        std.debug.print("pq decaps: rejected input: {t}\n", .{err});
        return 1;
    };
    defer std.crypto.secureZero(u8, &ss);
    assert(ss.len == Kem.shared_secret_length);

    if (flags.json) {
        try out.writeAll("{\"shared_secret\":\"");
        try write_hex(out, &ss);
        try out.writeAll("\"}\n");
    } else {
        try out.writeAll("shared_secret=");
        try write_hex(out, &ss);
        try out.writeAll("\n");
    }
    return 0;
}

pub fn run_decaps(io: Io, flags: DecapsFlags, out: *Io.Writer) !u8 {
    assert(flags.alg.is_kem());
    const code = switch (flags.alg) {
        .ml_kem_1024 => try decaps_for(pq.MlKem1024, io, flags, out),
        .ml_kem_768 => try decaps_for(pq.MlKem768, io, flags, out),
        .ml_kem_512 => try decaps_for(pq.MlKem512, io, flags, out),
        .x25519_ml_kem_1024 => try decaps_for(pq.X25519MlKem1024, io, flags, out),
        .xwing => try decaps_for(pq.XWing, io, flags, out),
        else => unreachable, // Proof: parse_decaps_flags enforces flags.alg.is_kem().
    };
    assert(code <= 2);
    return code;
}

// ------------------------------------------------ CNSA 2.0 & Post-Quantum Readiness Self-Test

const AuditCheck = struct {
    name: []const u8,
    passed: bool,
    detail: []const u8,
};

fn comptime_hex(comptime n: usize, comptime digits: *const [n * 2]u8) [n]u8 {
    return comptime hex.decode_array(n, digits) catch @compileError("invalid hex literal");
}

fn audit_fips202() AuditCheck {
    const exp_sha3_256_empty = comptime_hex(
        32,
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
    );
    const exp_sha3_256_abc = comptime_hex(
        32,
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
    );
    const exp_sha3_512_empty = comptime_hex(
        64,
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6" ++
            "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
    );
    const exp_shake128_empty = comptime_hex(
        32,
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
    );
    const exp_shake256_empty = comptime_hex(
        32,
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
    );
    var s128: [32]u8 = undefined;
    var s256: [32]u8 = undefined;
    pq.Shake128.hash("", &s128);
    pq.Shake256.hash("", &s256);

    const ok = std.mem.eql(u8, &pq.Sha3_256.hash(""), &exp_sha3_256_empty) and
        std.mem.eql(u8, &pq.Sha3_256.hash("abc"), &exp_sha3_256_abc) and
        std.mem.eql(u8, &pq.Sha3_512.hash(""), &exp_sha3_512_empty) and
        std.mem.eql(u8, &s128, &exp_shake128_empty) and
        std.mem.eql(u8, &s256, &exp_shake256_empty);
    assert(s128.len == 32 and s256.len == 32);
    return .{
        .name = "FIPS 202 SHA3/SHAKE NIST KAT",
        .passed = ok,
        .detail = if (ok) "SHA3-256/512 + SHAKE128/256 vectors match" else "KAT mismatch",
    };
}

fn check_mlkem1024_kat(
    pk: *const [pq.MlKem1024.public_key_length]u8,
    ct: *const [pq.MlKem1024.ciphertext_length]u8,
    ss: *const [pq.MlKem1024.shared_secret_length]u8,
) bool {
    const exp_pk = comptime_hex(
        32,
        "61349e5c131a7e116a0463861d7d18663c5627c38c7147ddaadfd48acd7a4535",
    );
    const exp_ct = comptime_hex(
        32,
        "c1579fa02c614f3762b2a799b51e41cebb8f820f34fa736af02c56de2460ce3c",
    );
    const exp_ss = comptime_hex(
        32,
        "e75ff3cec34bd4fba259418d9e553301a24ebac06798881427160d4fa89b76e6",
    );
    assert(pk.len == 1568 and ct.len == 1568);
    assert(ss.len == 32);
    return std.mem.eql(u8, &pq.Sha3_256.hash(pk), &exp_pk) and
        std.mem.eql(u8, &pq.Sha3_256.hash(ct), &exp_ct) and
        std.mem.eql(u8, &pq.Sha3_256.hash(ss), &exp_ss);
}

fn audit_fips203_mlkem1024() AuditCheck {
    var seed: [pq.MlKem1024.seed_length]u8 = undefined;
    var eseed: [pq.MlKem1024.encaps_seed_length]u8 = undefined;
    for (0..seed.len) |i| seed[i] = @intCast(i);
    for (0..eseed.len) |i| eseed[i] = @intCast(i + seed.len);

    const kp = pq.MlKem1024.keygen_deterministic(&seed);
    const enc = pq.MlKem1024.encaps_deterministic(&kp.public_key, &eseed) catch
        return .{ .name = "FIPS 203 ML-KEM-1024", .passed = false, .detail = "encaps failed" };
    const dec = pq.MlKem1024.decaps(&kp.secret_key, &enc.ciphertext) catch
        return .{ .name = "FIPS 203 ML-KEM-1024", .passed = false, .detail = "decaps failed" };
    if (!std.mem.eql(u8, &enc.shared_secret, &dec)) {
        return .{ .name = "FIPS 203 ML-KEM-1024", .passed = false, .detail = "ss mismatch" };
    }
    const kat_ok = check_mlkem1024_kat(&kp.public_key, &enc.ciphertext, &enc.shared_secret);

    // Implicit rejection check: flipped ciphertext must yield SHAKE256(z || ct) != ss.
    var bad_ct = enc.ciphertext;
    bad_ct[0] ^= 0x01;
    const rej = pq.MlKem1024.decaps(&kp.secret_key, &bad_ct) catch
        return .{ .name = "FIPS 203 ML-KEM-1024", .passed = false, .detail = "rej failed" };
    var xof = pq.Shake256.init();
    xof.update(kp.secret_key[pq.MlKem1024.secret_key_length - 32 ..]);
    xof.update(&bad_ct);
    var exp_rej: [32]u8 = undefined;
    xof.squeeze(&exp_rej);
    const rej_ok = !std.mem.eql(u8, &rej, &enc.shared_secret) and
        std.mem.eql(u8, &rej, &exp_rej);

    // FIPS 203 §7.2 non-canonical public key check (first 12-bit coefficient = q = 3329).
    var bad_pk = kp.public_key;
    bad_pk[0] = 0x01;
    bad_pk[1] = (bad_pk[1] & 0xf0) | 0x0d;
    const pk_rejected = if (pq.MlKem1024.validate_public_key(&bad_pk)) |_| false else |_| true;
    const enc_rejected = if (pq.MlKem1024.encaps_deterministic(&bad_pk, &eseed)) |_|
        false
    else |_|
        true;

    const ok = kat_ok and rej_ok and pk_rejected and enc_rejected;
    assert(kp.public_key.len == 1568 and enc.ciphertext.len == 1568);
    assert(seed.len == 64 and eseed.len == 32);
    return .{
        .name = "FIPS 203 ML-KEM-1024",
        .passed = ok,
        .detail = if (ok)
            "pinned SHA3-256 KAT + round-trip + implicit rejection + §7.2 ek check"
        else
            "KAT or rejection check failed",
    };
}

fn check_hybrid_kem(comptime Kem: type, seed_val: u64) bool {
    var prng = Prng.init(seed_val);
    var seed: [Kem.seed_length]u8 = undefined;
    var eseed: [Kem.encaps_seed_length]u8 = undefined;
    prng.fill(&seed);
    prng.fill(&eseed);

    const kp = Kem.keygen_deterministic(&seed);
    const enc = Kem.encaps_deterministic(&kp.public_key, &eseed) catch return false;
    const dec = Kem.decaps(&kp.secret_key, &enc.ciphertext) catch return false;
    if (!std.mem.eql(u8, &enc.shared_secret, &dec)) return false;

    // Low-order X25519 point (all zeros) in public key and ciphertext must be rejected.
    var weak_pk = kp.public_key;
    @memset(weak_pk[Kem.pq_public_key_length..], 0);
    const pk_weak_rej = if (Kem.encaps_deterministic(&weak_pk, &eseed)) |_|
        false
    else |err|
        err == error.WeakPublicKey;

    var weak_ct = enc.ciphertext;
    @memset(weak_ct[Kem.pq_ciphertext_length..], 0);
    const ct_weak_rej = if (Kem.decaps(&kp.secret_key, &weak_ct)) |_|
        false
    else |err|
        err == error.WeakPublicKey;

    assert(kp.public_key.len == Kem.public_key_length);
    assert(enc.ciphertext.len == Kem.ciphertext_length);
    return pk_weak_rej and ct_weak_rej;
}

fn audit_hybrid_kems() AuditCheck {
    const cnsa_ok = check_hybrid_kem(pq.X25519MlKem1024, 0x2551_1024);
    const xwing_ok = check_hybrid_kem(pq.XWing, 0x5857_0768);
    const ok = cnsa_ok and xwing_ok;
    assert(pq.X25519MlKem1024.public_key_length == 1600);
    assert(pq.XWing.public_key_length == 1216);
    return .{
        .name = "Hybrid KEM (X25519+ML-KEM-1024 & X-Wing)",
        .passed = ok,
        .detail = if (ok)
            "round-trip + X25519 low-order point rejection"
        else
            "hybrid KEM check failed",
    };
}

fn check_mldsa_scheme(comptime Dsa: type, seed_val: u64) bool {
    var prng = Prng.init(seed_val);
    var seed: [Dsa.seed_length]u8 = undefined;
    var noise: [Dsa.noise_length]u8 = undefined;
    prng.fill(&seed);
    prng.fill(&noise);

    const kp = Dsa.keygen_deterministic(&seed);
    const msg = "needlefish CNSA 2.0 readiness audit";
    const ctx = "base-pq-audit-v1";
    const sig = Dsa.sign_with_context(&kp.secret_key, msg, ctx, &noise) catch return false;
    if (!Dsa.verify_with_context(&kp.public_key, msg, &sig, ctx)) return false;
    if (Dsa.verify_with_context(&kp.public_key, msg, &sig, "wrong-ctx")) return false;

    var forged_sig = sig;
    forged_sig[forged_sig.len / 2] ^= 0x04;
    if (Dsa.verify_with_context(&kp.public_key, msg, &forged_sig, ctx)) return false;

    var forged_msg = msg.*;
    forged_msg[0] ^= 0x01;
    if (Dsa.verify_with_context(&kp.public_key, &forged_msg, &sig, ctx)) return false;

    assert(kp.public_key.len == Dsa.public_key_length);
    assert(sig.len == Dsa.signature_length);
    return true;
}

fn check_mldsa87_kat() bool {
    const exp_pk = comptime_hex(
        32,
        "e6cf50a9c2fa5234f59949ff61f8161db4d629532127f4aefa8bb10811ecfb1e",
    );
    const exp_sig = comptime_hex(
        32,
        "3654b9b061d7719a4ddfae1781d4a48d2d5bb4a2ea0f22d2c7a72cba9c4374cc",
    );
    var seed: [pq.MlDsa87.seed_length]u8 = undefined;
    for (0..seed.len) |i| seed[i] = @intCast(i);
    const msg = "needlefish CNSA 2.0 readiness audit";
    const ctx = "base-pq-audit-v1";

    const kp = pq.MlDsa87.keygen_deterministic(&seed);
    const sig = pq.MlDsa87.sign_with_context(&kp.secret_key, msg, ctx, null) catch return false;
    assert(kp.public_key.len == 2592 and sig.len == 4627);
    assert(seed.len == 32);
    return pq.MlDsa87.verify_with_context(&kp.public_key, msg, &sig, ctx) and
        std.mem.eql(u8, &pq.Sha3_256.hash(&kp.public_key), &exp_pk) and
        std.mem.eql(u8, &pq.Sha3_256.hash(&sig), &exp_sig);
}

fn audit_fips204_mldsa() AuditCheck {
    const ok_44 = check_mldsa_scheme(pq.MlDsa44, 0x2040_0044);
    const ok_65 = check_mldsa_scheme(pq.MlDsa65, 0x2040_0065);
    const ok_87 = check_mldsa_scheme(pq.MlDsa87, 0x2040_0087);
    const kat_87 = check_mldsa87_kat();
    const ok = ok_44 and ok_65 and ok_87 and kat_87;
    assert(pq.MlDsa87.public_key_length == 2592 and pq.MlDsa87.signature_length == 4627);
    assert(pq.MlDsa44.public_key_length == 1312);
    return .{
        .name = "FIPS 204 ML-DSA-44/65/87",
        .passed = ok,
        .detail = if (ok)
            "pinned ML-DSA-87 SHA3-256 KAT + sign/verify + ctx binding + forgery reject"
        else
            "ML-DSA KAT or check failed",
    };
}

fn exec_call(
    evm: *evm_mod.Evm,
    target: evm_mod.Address,
    input: []const u8,
    gas_limit: u64,
) !evm_mod.evm.Outcome {
    assert(gas_limit > 0);
    const caller = evm_mod.primitives.address_from_int(0xca11e7);
    const outcome = try evm.execute(.osaka, .{
        .kind = .call,
        .caller = caller,
        .target = target,
        .input = input,
        .gas_limit = gas_limit,
    });
    assert(outcome.gas_remaining <= gas_limit);
    return outcome;
}

fn check_eip8355_scheme(
    comptime Dsa: type,
    addr_num: u16,
    comptime base_gas: u64,
    evm: *evm_mod.Evm,
    state: *evm_mod.State,
    allocator: std.mem.Allocator,
) !bool {
    assert(addr_num >= 0x12 and addr_num <= 0x14);
    const addr = evm_mod.primitives.address_from_int(addr_num);
    const msg = "eip8355-audit";
    const seed: [32]u8 = @splat(@truncate(addr_num));
    const kp = Dsa.keygen_deterministic(&seed);
    const sig = try Dsa.sign(&kp.secret_key, msg, null);

    const input = try allocator.alloc(u8, Dsa.public_key_length + Dsa.signature_length + msg.len);
    defer allocator.free(input);
    @memcpy(input[0..Dsa.public_key_length], &kp.public_key);
    @memcpy(input[Dsa.public_key_length..][0..Dsa.signature_length], &sig);
    @memcpy(input[Dsa.public_key_length + Dsa.signature_length ..], msg);
    const expected_gas = evm_mod.precompiles.mldsa_gas(Dsa, base_gas, input.len);

    // Enabled: returns 32-byte word 1 with exact EIP-8355 gas; 1-bit flip returns word 0.
    evm.block = .{ .post_quantum_precompiles = true };
    state.begin_transaction();
    try evm_mod.transaction.warm_system_addresses(.osaka, evm);
    if (!state.is_warm(addr)) return false;
    const res_ok = try exec_call(evm, addr, input, expected_gas);
    if (res_ok.status != .success or res_ok.output.len != 32) return false;
    if (res_ok.output[31] != 1 or res_ok.gas_remaining != 0) return false;

    input[Dsa.public_key_length] ^= 0x01;
    state.begin_transaction();
    const res_bad = try exec_call(evm, addr, input, expected_gas);
    if (res_bad.status != .success or res_bad.output.len != 32) return false;
    if (!std.mem.allEqual(u8, res_bad.output, 0)) return false;

    // Isolation check: disabled block leaves 0x12..0x14 cold and returning empty output.
    evm.block = .{ .post_quantum_precompiles = false };
    if (evm_mod.precompiles.lookup_with_features(
        .osaka,
        .zenith,
        .{ .post_quantum_precompiles = false },
        addr,
    ) != null) return false;
    state.begin_transaction();
    try evm_mod.transaction.warm_system_addresses(.osaka, evm);
    if (state.is_warm(addr)) return false;
    const res_off = try exec_call(evm, addr, input, 100_000);
    assert(res_off.status == .success);
    return res_off.status == .success and res_off.output.len == 0;
}

fn audit_eip8355_evm(allocator: std.mem.Allocator) AuditCheck {
    const name = "EIP-8355 EVM Precompiles (0x12/0x13/0x14)";
    var db = evm_mod.MemoryDatabase.init(allocator);
    defer db.deinit();
    var state = evm_mod.State.init(allocator, db.interface(), .{
        .accounts_max = 64,
        .slots_max = 64,
        .transient_slots_max = 16,
        .journal_entries_max = 256,
        .logs_max = 16,
        .log_data_bytes_max = 1024,
        .code_bytes_max = 4096,
    }) catch return .{ .name = name, .passed = false, .detail = "state init failed" };
    defer state.deinit(allocator);

    var evm = evm_mod.Evm.init(allocator, .{
        .memory_bytes_max = 64 * 1024,
        .code_arena_bytes = 64 * 1024,
        .code_cache_bytes = 64 * 1024,
        .code_cache_entries = 16,
        .keccak_memo_entries = 64,
        .modexp_modulus_bytes_max = 1024,
    }, &state) catch return .{ .name = name, .passed = false, .detail = "evm init failed" };
    defer evm.deinit(allocator);

    const p = evm_mod.precompiles;
    const ok_12 = check_eip8355_scheme(
        pq.MlDsa44,
        p.mldsa44_address,
        p.mldsa44_base_gas,
        &evm,
        &state,
        allocator,
    ) catch false;
    const ok_13 = check_eip8355_scheme(
        pq.MlDsa65,
        p.mldsa65_address,
        p.mldsa65_base_gas,
        &evm,
        &state,
        allocator,
    ) catch false;
    const ok_14 = check_eip8355_scheme(
        pq.MlDsa87,
        p.mldsa87_address,
        p.mldsa87_base_gas,
        &evm,
        &state,
        allocator,
    ) catch false;
    const ok = ok_12 and ok_13 and ok_14;
    assert(p.mldsa44_address == 0x12 and p.mldsa87_address == 0x14);
    return .{
        .name = name,
        .passed = ok,
        .detail = if (ok)
            "0x12/0x13/0x14 live exec + flag=false isolation"
        else
            "precompile check failed",
    };
}

fn audit_conn_config(prng: *Prng, mode: libp2p.connection.PqMode) libp2p.connection.Config {
    var cfg: libp2p.connection.Config = .{
        .identity_secret = undefined,
        .static_seed = undefined,
        .ephemeral_seed = undefined,
        .random_seed = prng.int(u64),
        .now_ns = 0,
        .gossip_frame_size_max = 64 * 1024,
        .pq_mode = mode,
        .pq_identity_seed = null,
        .pq_kem_seed = undefined,
        .pq_encaps_seed = undefined,
    };
    var attempts: u32 = 0;
    while (attempts < 64) : (attempts += 1) {
        prng.fill(&cfg.identity_secret);
        secp256k1.validate_secret_key(cfg.identity_secret) catch continue;
        break;
    }
    assert(attempts < 64);
    prng.fill(&cfg.static_seed);
    prng.fill(&cfg.ephemeral_seed);
    prng.fill(&cfg.pq_kem_seed);
    prng.fill(&cfg.pq_encaps_seed);
    if (mode != .off) {
        var id_seed: libp2p.pq_identity.Seed = undefined;
        prng.fill(&id_seed);
        cfg.pq_identity_seed = id_seed;
    }
    assert(cfg.pq_mode == mode);
    return cfg;
}

fn pump_connections(
    allocator: std.mem.Allocator,
    dialer: *libp2p.connection.Connection,
    listener: *libp2p.connection.Connection,
) !void {
    assert(dialer != listener);
    const scratch = try allocator.alloc(u8, 32 * 1024);
    defer allocator.free(scratch);
    var now_ns: u64 = 0;
    var step: u32 = 0;
    while (step < 512) : (step += 1) {
        var moved: usize = 0;
        const pairs = [_]struct {
            from: *libp2p.connection.Connection,
            to: *libp2p.connection.Connection,
        }{
            .{ .from = dialer, .to = listener },
            .{ .from = listener, .to = dialer },
        };
        for (pairs) |dir| {
            const bytes = dir.from.flush(scratch);
            if (bytes.len == 0) continue;
            moved += bytes.len;
            now_ns += std.time.ns_per_ms;
            _ = dir.to.receive(bytes, now_ns) catch break;
        }
        if (moved == 0) {
            assert(step < 512);
            return;
        }
    }
    return error.HandshakeDidNotSettle;
}

fn check_noise_pq_handshake(allocator: std.mem.Allocator, prng: *Prng) !bool {
    const d_cfg = audit_conn_config(prng, .require);
    const l_cfg = audit_conn_config(prng, .require);
    var dialer = try libp2p.connection.Connection.init(allocator, .dialer, d_cfg);
    defer dialer.deinit();
    var listener = try libp2p.connection.Connection.init(allocator, .listener, l_cfg);
    defer listener.deinit();

    try pump_connections(allocator, &dialer, &listener);
    if (!dialer.is_established() or !listener.is_established()) return false;
    if (!dialer.is_post_quantum() or !listener.is_post_quantum()) return false;

    const l_seed = l_cfg.pq_identity_seed.?;
    const l_pk = libp2p.pq_identity.keypair_from_seed(&l_seed).public_key;
    const remote_pk = dialer.remote_pq_public_key() orelse return false;
    if (!std.mem.eql(u8, &l_pk, &remote_pk)) return false;

    // Verify encrypted gossip frame delivery across the negotiated XXhfs channel.
    var hdr: [gossip_rpc.varint_length_max]u8 = undefined;
    const prefix = gossip_rpc.frame_header(&hdr, 7);
    var frame: [gossip_rpc.varint_length_max + 7]u8 = undefined;
    @memcpy(frame[0..prefix.len], prefix);
    @memcpy(frame[prefix.len..][0..7], "pq-ping");
    try dialer.send_gossip(frame[0 .. prefix.len + 7]);
    try pump_connections(allocator, &dialer, &listener);

    var got_ping = false;
    while (listener.pop_event()) |ev| {
        if (ev == .gossip_frame and std.mem.eql(u8, ev.gossip_frame, "pq-ping")) got_ping = true;
    }
    assert(dialer.is_post_quantum() and listener.is_post_quantum());
    return got_ping;
}

fn check_noise_pq_downgrade_reject(allocator: std.mem.Allocator, prng: *Prng) !bool {
    // 1. require dialer vs classical-only (off) listener must fail with negotiation_failed.
    var dialer = try libp2p.connection.Connection.init(
        allocator,
        .dialer,
        audit_conn_config(prng, .require),
    );
    defer dialer.deinit();
    var legacy = try libp2p.connection.Connection.init(
        allocator,
        .listener,
        audit_conn_config(prng, .off),
    );
    defer legacy.deinit();
    try pump_connections(allocator, &dialer, &legacy);
    if (dialer.is_established() or legacy.is_established()) return false;
    if (dialer.closed_reason() != .negotiation_failed) return false;

    // 2. Active MITM replying "na" to /noise-pq/1.0.0 must immediately close require dialer.
    var mitm_dialer = try libp2p.connection.Connection.init(
        allocator,
        .dialer,
        audit_conn_config(prng, .require),
    );
    defer mitm_dialer.deinit();
    var buf: [4 * libp2p.multistream.frame_length_max]u8 = undefined;
    const proposal = mitm_dialer.flush(&buf);
    if (std.mem.indexOf(u8, proposal, libp2p.noise_pq.protocol_id) == null) return false;

    var mitm_reply: [4 * libp2p.multistream.frame_length_max]u8 = undefined;
    const h = libp2p.multistream.encode(&mitm_reply, libp2p.multistream.header);
    const na = libp2p.multistream.encode(mitm_reply[h.len..], libp2p.multistream.not_available);
    const closed = if (mitm_dialer.receive(mitm_reply[0 .. h.len + na.len], 1)) |_|
        false
    else |err|
        err == error.Closed;
    assert(!mitm_dialer.is_established() and !mitm_dialer.is_post_quantum());
    return closed and mitm_dialer.closed_reason() == .negotiation_failed;
}

fn audit_libp2p_noise_pq(allocator: std.mem.Allocator) AuditCheck {
    const name = "libp2p /noise-pq/1.0.0 (XXhfs)";
    var prng = Prng.init(0x6e6f_6973_6570);
    const hs_ok = check_noise_pq_handshake(allocator, &prng) catch false;
    const dg_ok = check_noise_pq_downgrade_reject(allocator, &prng) catch false;
    const ok = hs_ok and dg_ok;
    assert(std.mem.eql(u8, libp2p.noise_pq.protocol_id, "/noise-pq/1.0.0"));
    assert(libp2p.noise_pq.message_1_body_length == 1600);
    return .{
        .name = name,
        .passed = ok,
        .detail = if (ok)
            "XXhfs ML-KEM-1024+ML-DSA-87 + require downgrade reject"
        else
            "Noise-PQ check failed",
    };
}

fn audit_cnsa2_lms() AuditCheck {
    const name = "CNSA 2.0 LMS SHA-256/192 (SP 800-208)";
    const Scheme = pq.LmsCnsa2Small;
    var prng = Prng.init(0x0800_0208);
    var id: Scheme.Id = undefined;
    var seed: [Scheme.m]u8 = undefined;
    var random_c: [Scheme.m]u8 = undefined;
    prng.fill(&id);
    prng.fill(&seed);
    prng.fill(&random_c);

    var state: Scheme.State = undefined;
    var pk: Scheme.PublicKey = undefined;
    Scheme.keygen_into(&state, &pk, &id, &seed);
    defer state.zeroize();

    const msg = "needlefish CNSA 2.0 LMS readiness audit";
    const leaf0 = Scheme.reserve_leaf(&state) catch
        return .{ .name = name, .passed = false, .detail = "reserve_leaf failed" };
    const sig0 = Scheme.sign_with_reserved_leaf(&state, leaf0, msg, &random_c) catch
        return .{ .name = name, .passed = false, .detail = "sign failed" };
    if (!Scheme.verify(&pk, msg, &sig0)) {
        return .{ .name = name, .passed = false, .detail = "verify failed" };
    }

    var bad_sig = sig0;
    bad_sig[bad_sig.len / 2] ^= 0x01;
    if (Scheme.verify(&pk, msg, &bad_sig)) {
        return .{ .name = name, .passed = false, .detail = "tampered sig accepted" };
    }

    const dup_rejected = if (Scheme.sign_with_reserved_leaf(&state, leaf0, msg, &random_c)) |_|
        false
    else |err|
        err == error.LeafAlreadyUsed;
    const unreserved_rejected = if (Scheme.sign_with_reserved_leaf(&state, 1, msg, &random_c)) |_|
        false
    else |err|
        err == error.LeafNotReserved;

    const encoded = Scheme.encode_state(&state);
    const rollback_rejected = if (Scheme.decode_state_with_floor(&encoded, 2)) |*s| blk: {
        var copy = s.*;
        copy.zeroize();
        break :blk false;
    } else |err| err == error.StateRollback;

    while (Scheme.remaining_signatures(&state) > 0) {
        _ = Scheme.reserve_leaf(&state) catch
            return .{ .name = name, .passed = false, .detail = "drain failed" };
    }
    const exhausted_rejected = if (Scheme.reserve_leaf(&state)) |_|
        false
    else |err|
        err == error.KeyExhausted;

    const ok = dup_rejected and unreserved_rejected and rollback_rejected and exhausted_rejected;
    assert(Scheme.public_key_length == 48 and Scheme.max_signatures == 32);
    assert(Scheme.remaining_signatures(&state) == 0);
    return .{
        .name = name,
        .passed = ok,
        .detail = if (ok)
            "keygen/sign/verify + LeafAlreadyUsed + StateRollback + KeyExhausted"
        else
            "LMS stateful guard check failed",
    };
}

fn build_audit_gossip_payload(
    config: *const rollup_config.RollupConfig,
    tx_storage: *[512]u8,
    number: u64,
    now_seconds: u64,
    beacon_root: primitives.B256,
) !ssz.ExecutionPayload {
    const deposit: common_consensus.Envelope = .{ .deposit = .{
        .source_hash = .{ .bytes = @splat(@truncate(number)) },
        .from = .zero,
        .to = .create,
        .mint = 0,
        .value = 0,
        .gas_limit = 1_000_000,
        .is_system_transaction = false,
        .input = "needlefish-pq-gossip-audit",
    } };
    const encoded = deposit.encode_to(tx_storage[256..]);
    var payload: ssz.ExecutionPayload = .{
        .version = .v3,
        .block_number = number,
        .timestamp = now_seconds,
        .gas_limit = 30_000_000,
        .base_fee_per_gas = 1,
        .extra_data = "base-pq",
        .transactions = ssz.Transactions.encode(tx_storage[0..256], &.{encoded}),
    };
    payload.block_hash = try validity.block_hash(config, &payload, beacon_root);
    assert(payload.version == .v3);
    assert(payload.block_number == number);
    return payload;
}

fn sign_and_decode_audit_block(
    config: *const rollup_config.RollupConfig,
    secp_secret: [32]u8,
    pq_secret: *const pq.MlDsa87.SecretKey,
    number: u64,
    now_seconds: u64,
    beacon_root: primitives.B256,
    scratch: []u8,
    out_buf: []u8,
    decoded_buf: []u8,
) !pq_block.Envelope {
    assert(scratch.len >= 8192 and decoded_buf.len >= 8192);
    var compressor: snappy.Compressor = .{};
    var tx_storage: [512]u8 = undefined;
    const payload = try build_audit_gossip_payload(
        config,
        &tx_storage,
        number,
        now_seconds,
        beacon_root,
    );
    const wire = try pq_block.encode_signed(
        config.l2_chain_id,
        secp_secret,
        pq_secret,
        beacon_root,
        payload,
        scratch,
        &compressor,
        out_buf,
    );
    assert(wire.len > 0);
    return pq_block.decode(.v3, wire, decoded_buf);
}

fn check_pq_gossip(allocator: std.mem.Allocator) !bool {
    const chain_id: u64 = 8453;
    const now_seconds: u64 = 2_000_000;
    const beacon_root: primitives.B256 = .{ .bytes = @splat(0xbb) };
    var config: rollup_config.RollupConfig = .{ .l2_chain_id = chain_id };
    config.upgrades.set(.ecotone, 0);

    var secp_secret: [32]u8 = @splat(0);
    secp_secret[31] = 7;
    const secp_signer: primitives.Address = .{ .bytes = try crypto_secp256k1.address(secp_secret) };

    const pq_seed: [pq.MlDsa87.seed_length]u8 = @splat(0x42);
    const attacker_seed: [pq.MlDsa87.seed_length]u8 = @splat(0x99);
    const pq_kp = pq.MlDsa87.keygen_deterministic(&pq_seed);
    const attacker_kp = pq.MlDsa87.keygen_deterministic(&attacker_seed);

    const validator = try allocator.create(validity.Validator);
    defer allocator.destroy(validator);
    validator.* = .{
        .config = &config,
        .unsafe_block_signer = secp_signer,
        .unsafe_block_pq_signer = pq_kp.public_key,
    };

    const scratch = try allocator.alloc(u8, 8192);
    defer allocator.free(scratch);
    const out_buf = try allocator.alloc(u8, snappy.max_compressed_length(8192));
    defer allocator.free(out_buf);
    const decoded_buf = try allocator.alloc(u8, 8192);
    defer allocator.free(decoded_buf);

    const valid_env = try sign_and_decode_audit_block(
        &config,
        secp_secret,
        &pq_kp.secret_key,
        10,
        now_seconds,
        beacon_root,
        scratch,
        out_buf,
        decoded_buf,
    );
    try validator.validate_pq(&valid_env, now_seconds);

    // Forged block: real classical secp256k1 key + attacker's invalid ML-DSA-87 signature.
    const forged_env = try sign_and_decode_audit_block(
        &config,
        secp_secret,
        &attacker_kp.secret_key,
        11,
        now_seconds,
        beacon_root,
        scratch,
        out_buf,
        decoded_buf,
    );
    const recovered = gossip_block.recover_signer(&forged_env.base, chain_id) orelse return false;
    if (!recovered.eql(secp_signer)) return false;

    const forged_rejected = if (validator.validate_pq(&forged_env, now_seconds)) |_|
        false
    else |err|
        err == error.PqSignature;
    assert(pq_block.pq_signature_length == pq.MlDsa87.signature_length);
    assert(pq_block.hybrid_signature_length == 4692);
    return forged_rejected;
}

fn audit_pq_gossip(allocator: std.mem.Allocator) AuditCheck {
    const name = "PQ Unsafe-Block Gossip (secp256k1 + ML-DSA-87)";
    const ok = check_pq_gossip(allocator) catch false;
    assert(pq_block.signing_message_length == 40);
    assert(std.mem.eql(u8, pq_block.topic_suffix, "/pq"));
    return .{
        .name = name,
        .passed = ok,
        .detail = if (ok)
            "hybrid sign/verify + classical-key PQ-forgery reject"
        else
            "PQ gossip check failed",
    };
}

pub fn run_audit(allocator: std.mem.Allocator, out: *Io.Writer) !u8 {
    const checks = [_]AuditCheck{
        audit_fips202(),
        audit_fips203_mlkem1024(),
        audit_hybrid_kems(),
        audit_fips204_mldsa(),
        audit_eip8355_evm(allocator),
        audit_libp2p_noise_pq(allocator),
        audit_cnsa2_lms(),
        audit_pq_gossip(allocator),
    };
    assert(checks.len == 8);

    try out.writeAll("CNSA 2.0 & Post-Quantum Readiness Audit\n");
    const rule = "----------------------------------------------------------------------\n";
    try out.writeAll(rule);
    var passed_count: u32 = 0;
    for (checks, 1..) |check, idx| {
        const status = if (check.passed) "PASS" else "FAIL";
        if (check.passed) passed_count += 1;
        try out.print("[{s}] {d}. {s}\n       {s}\n", .{
            status,
            idx,
            check.name,
            check.detail,
        });
    }
    try out.writeAll(rule);
    const all_passed = passed_count == checks.len;
    try out.print("Summary: {d}/{d} crypto self-tests passed ({s})\n", .{
        passed_count,
        checks.len,
        if (all_passed) "CNSA 2.0 CRYPTO READY" else "FAILED",
    });
    try out.writeAll(
        "Runtime: enable --p2p.pq.mode=require and PQ gossip in node config\n",
    );
    assert(passed_count <= checks.len);
    return if (all_passed) 0 else 1;
}

pub fn main(init: std.process.Init, args: []const []const u8) !u8 {
    if (args.len == 0) {
        std.debug.print("{s}", .{usage});
        return 2;
    }
    if (is_help(args[0])) {
        std.debug.print("{s}", .{usage});
        return 0;
    }
    const command = Command.parse(args[0]) orelse {
        std.debug.print("pq: unknown command: {s}\n{s}", .{ args[0], usage });
        return 2;
    };
    var buffer: [16 * 1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var stdout = Io.File.stdout().writer(init.io, &buffer);
    const out = &stdout.interface;
    const code = try dispatch(init, command, args[1..], out);
    try out.flush();
    assert(code <= 2);
    return code;
}

fn dispatch(
    init: std.process.Init,
    command: Command,
    args: []const []const u8,
    out: *Io.Writer,
) !u8 {
    assert(args.len <= 1024);
    const code: u8 = switch (command) {
        .keygen => blk: {
            const flags = parse_keygen_flags(args) catch |err| break :blk flag_exit(err);
            break :blk try run_keygen(init.io, flags, out);
        },
        .sign => blk: {
            const flags = parse_sign_flags(args) catch |err| break :blk flag_exit(err);
            break :blk try run_sign(init.gpa, init.io, flags, out);
        },
        .verify => blk: {
            const flags = parse_verify_flags(args) catch |err| break :blk flag_exit(err);
            break :blk try run_verify(init.gpa, flags, out);
        },
        .encaps => blk: {
            const flags = parse_encaps_flags(args) catch |err| break :blk flag_exit(err);
            break :blk try run_encaps(init.io, flags, out);
        },
        .decaps => blk: {
            const flags = parse_decaps_flags(args) catch |err| break :blk flag_exit(err);
            break :blk try run_decaps(init.io, flags, out);
        },
        .audit => blk: {
            if (args.len > 0 and is_help(args[0])) {
                std.debug.print("{s}", .{usage});
                break :blk 0;
            }
            if (args.len > 0) break :blk flag_exit(error.UnknownFlag);
            break :blk try run_audit(init.gpa, out);
        },
    };
    assert(code <= 2);
    return code;
}

fn flag_exit(err: FlagError) u8 {
    if (err == error.HelpRequested) {
        std.debug.print("{s}", .{usage});
        return 0;
    }
    std.debug.print("pq: {t}\n{s}", .{ err, usage });
    assert(err != error.HelpRequested);
    return 2;
}

// --------------------------------------------------------------------------- tests

const testing = std.testing;

fn extract_kv(text: []const u8, key: []const u8) ?[]const u8 {
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, key) and
            line.len > key.len and line[key.len] == '=')
        {
            return line[key.len + 1 ..];
        }
    }
    return null;
}

test "pq: algorithm parsing and CNSA 2.0 classification" {
    try testing.expectEqual(Algorithm.ml_kem_1024, Algorithm.parse("ml-kem-1024").?);
    try testing.expectEqual(Algorithm.ml_kem_768, Algorithm.parse("ml-kem-768").?);
    try testing.expectEqual(Algorithm.ml_kem_512, Algorithm.parse("ml-kem-512").?);
    try testing.expectEqual(Algorithm.x25519_ml_kem_1024, Algorithm.parse("x25519-ml-kem-1024").?);
    try testing.expectEqual(Algorithm.xwing, Algorithm.parse("xwing").?);
    try testing.expectEqual(Algorithm.ml_dsa_87, Algorithm.parse("ml-dsa-87").?);
    try testing.expectEqual(Algorithm.ml_dsa_65, Algorithm.parse("ml-dsa-65").?);
    try testing.expectEqual(Algorithm.ml_dsa_44, Algorithm.parse("ml-dsa-44").?);
    try testing.expect(Algorithm.parse("rsa-2048") == null);

    try testing.expect(Algorithm.ml_kem_1024.is_cnsa_2_0());
    try testing.expect(!Algorithm.x25519_ml_kem_1024.is_cnsa_2_0());
    try testing.expect(Algorithm.x25519_ml_kem_1024.is_hybrid_cnsa_2_0());
    try testing.expect(Algorithm.ml_dsa_87.is_cnsa_2_0());
    try testing.expect(!Algorithm.ml_kem_1024.is_hybrid_cnsa_2_0());
    try testing.expect(!Algorithm.ml_dsa_87.is_hybrid_cnsa_2_0());
    try testing.expect(!Algorithm.ml_kem_768.is_cnsa_2_0());
    try testing.expect(!Algorithm.xwing.is_cnsa_2_0());
    try testing.expect(!Algorithm.xwing.is_hybrid_cnsa_2_0());
    try testing.expect(!Algorithm.ml_dsa_65.is_cnsa_2_0());
    try testing.expect(!Algorithm.ml_dsa_44.is_cnsa_2_0());
}

test "pq: flag parsing accepts valid forms and rejects bad inputs" {
    const seed_aa = "0x" ++ "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const kg = try parse_keygen_flags(&.{ "--alg=ml-dsa-87", "--seed", seed_aa });
    try testing.expectEqual(Algorithm.ml_dsa_87, kg.alg);
    try testing.expectError(error.InvalidAlgorithm, parse_keygen_flags(&.{ "--alg", "nope" }));
    try testing.expectError(error.MissingValue, parse_keygen_flags(&.{"--alg"}));

    const sg = try parse_sign_flags(&.{
        "--alg", "ml-dsa-65", "--sk", "aa", "--msg", "hi", "--deterministic",
    });
    try testing.expectEqual(Algorithm.ml_dsa_65, sg.alg);
    try testing.expect(sg.deterministic);
    try testing.expectError(
        error.UnsupportedAlgorithm,
        parse_sign_flags(&.{ "--alg", "ml-kem-1024", "--sk", "aa", "--msg", "hi" }),
    );
    try testing.expectError(
        error.ConflictingMessage,
        parse_sign_flags(&.{ "--sk", "aa", "--msg", "hi", "--msg-hex", "6869" }),
    );
    try testing.expectError(
        error.UnsupportedAlgorithm,
        parse_encaps_flags(&.{ "--alg", "ml-dsa-87", "--pk", "aa" }),
    );
    try testing.expectError(
        error.MissingRequired,
        parse_decaps_flags(&.{ "--alg", "xwing", "--sk", "aa" }),
    );
    const kg_file = try parse_keygen_flags(&.{ "--alg", "ml-kem-1024", "--seed-file", "seed.hex" });
    try testing.expectEqualStrings("seed.hex", kg_file.seed_file.?);
    try testing.expectError(
        error.ConflictingSecret,
        parse_keygen_flags(&.{ "--seed", seed_aa, "--seed-file", "seed.hex" }),
    );
    const sg_file = try parse_sign_flags(&.{ "--sk-file", "sk.hex", "--msg", "hi" });
    try testing.expectEqualStrings("sk.hex", sg_file.sk_file.?);
    try testing.expectError(
        error.ConflictingSecret,
        parse_sign_flags(&.{ "--sk", "aa", "--sk-file", "sk.hex", "--msg", "hi" }),
    );
    try testing.expectError(
        error.ConflictingSecret,
        parse_encaps_flags(&.{ "--pk", "aa", "--seed", seed_aa, "--seed-file", "s.hex" }),
    );
    const dec_file = try parse_decaps_flags(&.{ "--sk-file", "sk.hex", "--ct", "bb" });
    try testing.expectEqualStrings("sk.hex", dec_file.sk_file.?);
    try testing.expectError(
        error.ConflictingSecret,
        parse_decaps_flags(&.{ "--sk", "aa", "--sk-file", "sk.hex", "--ct", "bb" }),
    );
}

test "pq: keygen -> sign -> verify round-trip for ML-DSA-87" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const kg_buf = try testing.allocator.alloc(u8, 32 * 1024);
    defer testing.allocator.free(kg_buf);
    var kg_writer: Io.Writer = .fixed(kg_buf);
    const seed_hex = "0x" ++ "1111111111111111111111111111111111111111111111111111111111111111";
    try testing.expectEqual(
        @as(u8, 0),
        try run_keygen(io, .{ .alg = .ml_dsa_87, .seed_hex = seed_hex }, &kg_writer),
    );
    const kg_out = kg_writer.buffered();
    try testing.expectEqualStrings("ml-dsa-87", extract_kv(kg_out, "algorithm").?);
    try testing.expectEqualStrings("true", extract_kv(kg_out, "cnsa_2_0").?);
    const pk_hex = extract_kv(kg_out, "public_key").?;
    const sk_hex = extract_kv(kg_out, "secret_key").?;
    try testing.expectEqual(@as(usize, pq.MlDsa87.public_key_length * 2), pk_hex.len);
    try testing.expectEqual(@as(usize, pq.MlDsa87.secret_key_length * 2), sk_hex.len);

    const sig_buf = try testing.allocator.alloc(u8, 16 * 1024);
    defer testing.allocator.free(sig_buf);
    var sig_writer: Io.Writer = .fixed(sig_buf);
    try testing.expectEqual(@as(u8, 0), try run_sign(testing.allocator, io, .{
        .alg = .ml_dsa_87,
        .sk_hex = sk_hex,
        .msg = "hello post-quantum Base",
        .ctx = "test-ctx",
        .deterministic = true,
    }, &sig_writer));
    const sig_hex = std.mem.trimEnd(u8, sig_writer.buffered(), "\n");
    try testing.expectEqual(@as(usize, pq.MlDsa87.signature_length * 2), sig_hex.len);

    var ver_buf: [64]u8 = undefined;
    var ver_writer: Io.Writer = .fixed(&ver_buf);
    try testing.expectEqual(@as(u8, 0), try run_verify(testing.allocator, .{
        .alg = .ml_dsa_87,
        .pk_hex = pk_hex,
        .sig_hex = sig_hex,
        .msg_hex = "0x68656c6c6f20706f73742d7175616e74756d2042617365",
        .ctx = "test-ctx",
    }, &ver_writer));
    try testing.expectEqualStrings("valid\n", ver_writer.buffered());

    var bad_writer: Io.Writer = .fixed(&ver_buf);
    try testing.expectEqual(@as(u8, 1), try run_verify(testing.allocator, .{
        .alg = .ml_dsa_87,
        .pk_hex = pk_hex,
        .sig_hex = sig_hex,
        .msg = "tampered",
        .ctx = "test-ctx",
    }, &bad_writer));
    try testing.expectEqualStrings("invalid\n", bad_writer.buffered());
}

test "pq: keygen -> encaps -> decaps round-trip across KEMs" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const buf = try testing.allocator.alloc(u8, 32 * 1024);
    defer testing.allocator.free(buf);
    const enc_buf = try testing.allocator.alloc(u8, 16 * 1024);
    defer testing.allocator.free(enc_buf);
    var dec_buf: [256]u8 = undefined;

    const kems = [_]Algorithm{
        .ml_kem_1024, .ml_kem_768, .ml_kem_512, .x25519_ml_kem_1024, .xwing,
    };
    for (kems) |alg| {
        var kg_w: Io.Writer = .fixed(buf);
        try testing.expectEqual(@as(u8, 0), try run_keygen(io, .{ .alg = alg }, &kg_w));
        const pk_hex = extract_kv(kg_w.buffered(), "public_key").?;
        const sk_hex = extract_kv(kg_w.buffered(), "secret_key").?;

        var enc_w: Io.Writer = .fixed(enc_buf);
        try testing.expectEqual(
            @as(u8, 0),
            try run_encaps(io, .{ .alg = alg, .pk_hex = pk_hex }, &enc_w),
        );
        const ct_hex = extract_kv(enc_w.buffered(), "ciphertext").?;
        const ss_enc = extract_kv(enc_w.buffered(), "shared_secret").?;

        var dec_w: Io.Writer = .fixed(&dec_buf);
        try testing.expectEqual(
            @as(u8, 0),
            try run_decaps(io, .{ .alg = alg, .sk_hex = sk_hex, .ct_hex = ct_hex }, &dec_w),
        );
        const ss_dec = extract_kv(dec_w.buffered(), "shared_secret").?;
        try testing.expectEqualStrings(ss_enc, ss_dec);
    }
}

test "pq: --seed-file and --sk-file round-trip for ML-DSA-87 and ML-KEM-1024" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var dir_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buf);
    const dir_path = dir_buf[0..dir_len];

    const seed_hex = "1111111111111111111111111111111111111111111111111111111111111111";
    const kem_seed_hex = seed_hex ++
        "2222222222222222222222222222222222222222222222222222222222222222";
    try tmp.dir.writeFile(io, .{ .sub_path = "dsa_seed.hex", .data = "0x" ++ seed_hex ++ "\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "kem_seed.hex", .data = kem_seed_hex ++ "  \r\n" });

    const dsa_seed_path = try std.fmt.allocPrint(
        testing.allocator,
        "{s}/dsa_seed.hex",
        .{dir_path},
    );
    defer testing.allocator.free(dsa_seed_path);
    const kem_seed_path = try std.fmt.allocPrint(
        testing.allocator,
        "{s}/kem_seed.hex",
        .{dir_path},
    );
    defer testing.allocator.free(kem_seed_path);

    const kg_buf = try testing.allocator.alloc(u8, 32 * 1024);
    defer testing.allocator.free(kg_buf);
    var kg_w: Io.Writer = .fixed(kg_buf);
    try testing.expectEqual(
        @as(u8, 0),
        try run_keygen(io, .{ .alg = .ml_dsa_87, .seed_file = dsa_seed_path }, &kg_w),
    );
    const pk_dsa = extract_kv(kg_w.buffered(), "public_key").?;
    const sk_dsa = extract_kv(kg_w.buffered(), "secret_key").?;

    // Write ML-DSA secret key to file with trailing newline and sign via --sk-file.
    const sk_dsa_with_nl = try std.fmt.allocPrint(testing.allocator, "{s}\n", .{sk_dsa});
    defer testing.allocator.free(sk_dsa_with_nl);
    try tmp.dir.writeFile(io, .{ .sub_path = "dsa_sk.hex", .data = sk_dsa_with_nl });
    const dsa_sk_path = try std.fmt.allocPrint(testing.allocator, "{s}/dsa_sk.hex", .{dir_path});
    defer testing.allocator.free(dsa_sk_path);

    const sig_buf = try testing.allocator.alloc(u8, 16 * 1024);
    defer testing.allocator.free(sig_buf);
    var sig_w: Io.Writer = .fixed(sig_buf);
    try testing.expectEqual(@as(u8, 0), try run_sign(testing.allocator, io, .{
        .alg = .ml_dsa_87,
        .sk_file = dsa_sk_path,
        .msg = "secret-file-test",
        .deterministic = true,
    }, &sig_w));
    const sig_hex = std.mem.trimEnd(u8, sig_w.buffered(), "\n");

    var ver_buf: [64]u8 = undefined;
    var ver_w: Io.Writer = .fixed(&ver_buf);
    try testing.expectEqual(@as(u8, 0), try run_verify(testing.allocator, .{
        .alg = .ml_dsa_87,
        .pk_hex = pk_dsa,
        .sig_hex = sig_hex,
        .msg = "secret-file-test",
    }, &ver_w));
    try testing.expectEqualStrings("valid\n", ver_w.buffered());

    // ML-KEM-1024 keygen (--seed-file) -> encaps (--seed-file) -> decaps (--sk-file).
    var kem_kg_w: Io.Writer = .fixed(kg_buf);
    try testing.expectEqual(
        @as(u8, 0),
        try run_keygen(io, .{ .alg = .ml_kem_1024, .seed_file = kem_seed_path }, &kem_kg_w),
    );
    const pk_kem = extract_kv(kem_kg_w.buffered(), "public_key").?;
    const sk_kem = extract_kv(kem_kg_w.buffered(), "secret_key").?;
    try tmp.dir.writeFile(io, .{ .sub_path = "kem_sk.hex", .data = sk_kem });
    const kem_sk_path = try std.fmt.allocPrint(testing.allocator, "{s}/kem_sk.hex", .{dir_path});
    defer testing.allocator.free(kem_sk_path);

    var enc_w: Io.Writer = .fixed(sig_buf);
    try testing.expectEqual(@as(u8, 0), try run_encaps(io, .{
        .alg = .ml_kem_1024,
        .pk_hex = pk_kem,
        .seed_file = dsa_seed_path,
    }, &enc_w));
    const ct_hex = extract_kv(enc_w.buffered(), "ciphertext").?;
    const ss_enc = extract_kv(enc_w.buffered(), "shared_secret").?;

    var dec_buf: [256]u8 = undefined;
    var dec_w: Io.Writer = .fixed(&dec_buf);
    try testing.expectEqual(@as(u8, 0), try run_decaps(io, .{
        .alg = .ml_kem_1024,
        .sk_file = kem_sk_path,
        .ct_hex = ct_hex,
    }, &dec_w));
    try testing.expectEqualStrings(ss_enc, extract_kv(dec_w.buffered(), "shared_secret").?);

    // Missing secret file returns exit code 2 cleanly.
    const missing_path = try std.fmt.allocPrint(testing.allocator, "{s}/missing.hex", .{dir_path});
    defer testing.allocator.free(missing_path);
    var err_w: Io.Writer = .fixed(&dec_buf);
    try testing.expectEqual(
        @as(u8, 2),
        try run_decaps(
            io,
            .{ .alg = .ml_kem_1024, .sk_file = missing_path, .ct_hex = ct_hex },
            &err_w,
        ),
    );
}

test "pq: live CNSA 2.0 readiness audit passes all 8 subsystem checks" {
    var buf: [4096]u8 = undefined;
    var writer: Io.Writer = .fixed(&buf);
    const code = try run_audit(testing.allocator, &writer);
    try testing.expectEqual(@as(u8, 0), code);
    const report = writer.buffered();
    try testing.expect(std.mem.indexOf(u8, report, "8/8 crypto self-tests passed") != null);
    try testing.expect(std.mem.indexOf(u8, report, "--p2p.pq.mode=require") != null);
    try testing.expect(std.mem.indexOf(u8, report, "[FAIL]") == null);
}
