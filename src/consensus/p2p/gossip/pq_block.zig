//! Post-quantum authenticated OP Stack unsafe-block gossip messages.
//!
//! Extends classical unsafe-block gossip (`block.zig`) with a CNSA 2.0 ML-DSA-87
//! signature alongside the secp256k1 sequencer signature:
//!
//!   topic          `/optimism/<chain_id>/<version - 1>/blocks/pq`
//!   message        snappy(secp256k1_sig(65) || ml_dsa_87_sig(4627) || payload_bytes)
//!   payload        v1/v2: `ExecutionPayload` SSZ; v3/v4: `parent_beacon_block_root(32) || SSZ`
//!   pq context     `"needlefish-pq-unsafe-block-v1"`
//!   pq message     `chain_id(8 BE) || payload_hash(32)` (40 bytes)
//!   canonical v    `secp256k1_sig[64]` MUST be `0` or `1` (rejects 27/28/EIP-155 re-encodings)
//!
//! Signing uses deterministic ML-DSA-87 (`noise = null`) so deterministic simulation
//! testing (DST) produces bit-identical wire messages across runs.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const primitives = @import("../../../common/primitives/root.zig");
const keccak = @import("../../../common/crypto/keccak.zig");
const secp256k1 = @import("../../../common/crypto/secp256k1/root.zig");
const pq = @import("../../../common/crypto/pq/root.zig");
const block = @import("block.zig");
const snappy = @import("snappy.zig");
const ssz = @import("ssz_payload.zig");

const B256 = primitives.B256;
const MlDsa87 = pq.MlDsa87;

pub const Version = block.Version;
pub const ExecutionPayload = block.ExecutionPayload;
pub const DecodeError = block.DecodeError;
pub const EncodeError = block.EncodeError || error{InvalidPqSecretKey};

pub const topic_suffix = "/pq";
pub const topic_length_max = block.topic_length_max + topic_suffix.len;
pub const pq_signature_length: usize = MlDsa87.signature_length;
pub const hybrid_signature_length: usize = block.signature_length + pq_signature_length;
pub const signature_context = "needlefish-pq-unsafe-block-v1";
pub const signing_message_length: usize = 8 + 32;

comptime {
    assert(pq_signature_length == 4627);
    assert(hybrid_signature_length == 4692);
    assert(signature_context.len <= MlDsa87.context_length_max);
    assert(signing_message_length == 40);
    assert(topic_length_max == block.topic_length_max + 3);
}

/// Smallest decompressed PQ gossip message: hybrid signature plus optional beacon root
/// and at least one SSZ payload byte.
pub fn decompressed_length_min(version: Version) u32 {
    const root_length: u32 = if (block.has_parent_beacon_root(version)) 32 else 0;
    const length: u32 = @intCast(hybrid_signature_length + root_length + 1);
    assert(length > hybrid_signature_length);
    assert(length < snappy.gossip_size_max);
    return length;
}

/// Writes the PQ gossip topic for `version` on `chain_id` into `buffer`.
pub fn topic(buffer: *[topic_length_max]u8, chain_id: u64, version: Version) []const u8 {
    const index = @backingInt(version) - 1;
    assert(index <= 3);
    const text = std.fmt.bufPrint(buffer, "/optimism/{d}/{d}/blocks/pq", .{ chain_id, index }) catch
        unreachable; // Proof: topic_length_max covers the longest u64 plus "/pq".
    assert(text.len <= topic_length_max);
    assert(std.mem.endsWith(u8, text, topic_suffix));
    return text;
}

/// The block version a PQ topic carries on `chain_id`, or null for any other topic.
pub fn topic_version(chain_id: u64, topic_text: []const u8) ?Version {
    if (topic_text.len > topic_length_max) return null;
    if (!std.mem.endsWith(u8, topic_text, topic_suffix)) return null;
    for ([_]Version{ .v1, .v2, .v3, .v4 }) |version| {
        var buffer: [topic_length_max]u8 = undefined;
        if (std.mem.eql(u8, topic(&buffer, chain_id, version), topic_text)) {
            assert(@backingInt(version) >= 1 and @backingInt(version) <= 4);
            return version;
        }
    }
    return null;
}

/// A decoded PQ-authenticated gossip message. Payload slices borrow the scratch buffer.
pub const Envelope = struct {
    base: block.Envelope,
    pq_signature: MlDsa87.Signature,
};

/// Domain-bound 40-byte message signed by ML-DSA-87: `chain_id(8 BE) || payload_hash(32)`.
pub fn signing_message(chain_id: u64, payload_hash: B256) [signing_message_length]u8 {
    var message: [signing_message_length]u8 = undefined;
    std.mem.writeInt(u64, message[0..8], chain_id, .big);
    message[8..40].* = payload_hash.bytes;
    assert(std.mem.readInt(u64, message[0..8], .big) == chain_id);
    assert(std.mem.eql(u8, message[8..40], &payload_hash.bytes));
    return message;
}

/// Decodes a compressed PQ gossip message for `version`, decompressing into `scratch`.
pub fn decode(version: Version, data: []const u8, scratch: []u8) DecodeError!Envelope {
    assert(scratch.len > 0);
    const decompressed = try snappy.decompress(data, scratch, snappy.gossip_size_max);
    assert(decompressed.len <= snappy.gossip_size_max);
    return decode_decompressed(version, decompressed);
}

/// Decodes a validated PQ message reusing `payload_hash` to skip a second keccak pass.
pub fn decode_known_hash(
    version: Version,
    data: []const u8,
    scratch: []u8,
    payload_hash: B256,
) DecodeError!Envelope {
    assert(scratch.len > 0);
    const decompressed = try snappy.decompress(data, scratch, snappy.gossip_size_max);
    assert(decompressed.len <= snappy.gossip_size_max);
    var envelope = try decode_fields(version, decompressed);
    envelope.base.payload_hash = payload_hash;
    if (builtin.mode == .debug) {
        const signed = decompressed[hybrid_signature_length..];
        assert(std.mem.eql(u8, &payload_hash.bytes, &keccak.keccak256(signed)));
    }
    return envelope;
}

/// Decodes an already decompressed PQ message. The result borrows `bytes`.
pub fn decode_decompressed(version: Version, bytes: []const u8) DecodeError!Envelope {
    var envelope = try decode_fields(version, bytes);
    envelope.base.payload_hash = .{ .bytes = keccak.keccak256(bytes[hybrid_signature_length..]) };
    assert(envelope.base.version == version);
    assert(envelope.pq_signature.len == pq_signature_length);
    return envelope;
}

fn decode_fields(version: Version, bytes: []const u8) DecodeError!Envelope {
    if (bytes.len < decompressed_length_min(version)) return error.InvalidLength;
    if (bytes[64] > 1) return error.InvalidSignature;
    const y_parity: u1 = @intCast(bytes[64]);
    const signed = bytes[hybrid_signature_length..];
    var parent_beacon_block_root: ?B256 = null;
    var ssz_bytes = signed;
    if (block.has_parent_beacon_root(version)) {
        parent_beacon_block_root = .{ .bytes = signed[0..32].* };
        ssz_bytes = signed[32..];
    }
    const payload = try ssz.decode(version, ssz_bytes);
    assert(payload.version == version);
    assert(ssz_bytes.len > 0);
    return .{
        .base = .{
            .version = version,
            .signature = bytes[0..block.signature_length].*,
            .y_parity = y_parity,
            .parent_beacon_block_root = parent_beacon_block_root,
            .payload = payload,
            .payload_hash = undefined,
        },
        .pq_signature = bytes[block.signature_length..hybrid_signature_length].*,
    };
}

/// Verifies the CNSA 2.0 ML-DSA-87 signature on `envelope` against `pq_signer` and `chain_id`.
pub fn verify_pq_signer(
    envelope: *const Envelope,
    chain_id: u64,
    pq_signer: *const MlDsa87.PublicKey,
) bool {
    assert(pq_signer.len == MlDsa87.public_key_length);
    assert(envelope.pq_signature.len == pq_signature_length);
    const message = signing_message(chain_id, envelope.base.payload_hash);
    return MlDsa87.verify_with_context(
        pq_signer,
        &message,
        &envelope.pq_signature,
        signature_context,
    );
}

/// Uncompressed bytes `encode_signed` needs in `scratch` for `payload`.
pub fn signed_length(payload: ExecutionPayload) u64 {
    const root_length: u64 = if (block.has_parent_beacon_root(payload.version)) 32 else 0;
    const length = hybrid_signature_length + root_length + ssz.encoded_length(payload);
    assert(length >= decompressed_length_min(payload.version));
    assert(length > hybrid_signature_length);
    return length;
}

/// Builds `secp256k1_sig(65) || ml_dsa_87_sig(4627) || payload_bytes` in `scratch` using
/// deterministic ML-DSA-87 signing (`noise = null`), then snappy-compresses it into `out`.
pub fn encode_signed(
    chain_id: u64,
    secp_secret: [32]u8,
    pq_secret: *const MlDsa87.SecretKey,
    parent_beacon_block_root: ?B256,
    payload: ExecutionPayload,
    scratch: []u8,
    compressor: *snappy.Compressor,
    out: []u8,
) EncodeError![]u8 {
    if (block.has_parent_beacon_root(payload.version) != (parent_beacon_block_root != null)) {
        return error.ParentBeaconRootMismatch;
    }
    const length: usize = @intCast(signed_length(payload));
    assert(scratch.len >= length);
    var position: usize = hybrid_signature_length;
    if (parent_beacon_block_root) |root| {
        scratch[position..][0..32].* = root.bytes;
        position += 32;
    }
    position += ssz.encode(payload, scratch[position..]).len;
    assert(position == length);

    const payload_hash: B256 = .{
        .bytes = keccak.keccak256(scratch[hybrid_signature_length..length]),
    };
    const classical_hash = block.signing_hash(chain_id, payload_hash);
    const classical_sig = secp256k1.sign(secp_secret, classical_hash.bytes) catch
        return error.InvalidSecretKey;
    if (classical_sig.recovery_id & 2 != 0) return error.UnrecoverableSignature;
    scratch[0..32].* = classical_sig.r;
    scratch[32..64].* = classical_sig.s;
    scratch[64] = @intCast(classical_sig.recovery_id & 1);

    const pq_message = signing_message(chain_id, payload_hash);
    const pq_sig = MlDsa87.sign_with_context(
        pq_secret,
        &pq_message,
        signature_context,
        null,
    ) catch return error.InvalidPqSecretKey;
    scratch[block.signature_length..hybrid_signature_length].* = pq_sig;
    return compressor.compress(scratch[0..length], out);
}

const testing = std.testing;
const Prng = @import("../../../testing/prng.zig").Prng;
const fuzz = @import("../../../testing/fuzz.zig");

fn random_secp_secret(prng: *Prng) [32]u8 {
    for (0..64) |_| {
        var secret: [32]u8 = undefined;
        prng.fill(&secret);
        if (secp256k1.address(secret)) |_| return secret else |_| continue;
    }
    unreachable;
}

test "pq_block: topics per version and chain are disjoint from classical" {
    var buffer: [topic_length_max]u8 = undefined;
    try testing.expectEqualStrings("/optimism/8453/0/blocks/pq", topic(&buffer, 8453, .v1));
    try testing.expectEqualStrings("/optimism/8453/2/blocks/pq", topic(&buffer, 8453, .v3));
    try testing.expectEqualStrings("/optimism/8453/3/blocks/pq", topic(&buffer, 8453, .v4));
    const longest = topic(&buffer, std.math.maxInt(u64), .v2);
    try testing.expectEqual(topic_length_max, longest.len);

    try testing.expectEqual(Version.v3, topic_version(84532, "/optimism/84532/2/blocks/pq").?);
    try testing.expectEqual(@as(?Version, null), topic_version(8453, "/optimism/8453/2/blocks"));
    try testing.expectEqual(
        @as(?Version, null),
        topic_version(8453, "/optimism/84532/2/blocks/pq"),
    );
    try testing.expectEqual(@as(?Version, null), topic_version(8453, "/optimism/8453/4/blocks/pq"));
    try testing.expectEqual(@as(?Version, null), topic_version(8453, ""));
}

test "pq_block: encode_signed round trips and verifies both classical and ML-DSA-87 signers" {
    var prng = Prng.init(0x7071_626c);
    var seed: [MlDsa87.seed_length]u8 = undefined;
    prng.fill(&seed);
    const kp = MlDsa87.keygen_deterministic(&seed);

    var other_seed: [MlDsa87.seed_length]u8 = undefined;
    prng.fill(&other_seed);
    const other_kp = MlDsa87.keygen_deterministic(&other_seed);

    var compressor: snappy.Compressor = .{};
    var storage: [4096]u8 = undefined;
    const scratch = try testing.allocator.alloc(u8, 16384);
    defer testing.allocator.free(scratch);
    const out = try testing.allocator.alloc(u8, snappy.max_compressed_length(16384));
    defer testing.allocator.free(out);
    const decoded_scratch = try testing.allocator.alloc(u8, 16384);
    defer testing.allocator.free(decoded_scratch);

    for ([_]Version{ .v1, .v2, .v3, .v4 }) |version| {
        const payload = ssz.random_payload(&prng, version, &storage);
        const secp_secret = random_secp_secret(&prng);
        const chain_id = prng.int(u64);
        const root: ?B256 = if (block.has_parent_beacon_root(version))
            .{ .bytes = @splat(prng.int(u8)) }
        else
            null;

        const message = try encode_signed(
            chain_id,
            secp_secret,
            &kp.secret_key,
            root,
            payload,
            scratch,
            &compressor,
            out,
        );
        var envelope = try decode(version, message, decoded_scratch);
        try testing.expectEqual(payload.block_number, envelope.base.payload.block_number);

        // Deterministic signing produces identical bytes.
        const out_again = try testing.allocator.alloc(u8, snappy.max_compressed_length(16384));
        defer testing.allocator.free(out_again);
        const message_again = try encode_signed(
            chain_id,
            secp_secret,
            &kp.secret_key,
            root,
            payload,
            scratch,
            &compressor,
            out_again,
        );
        try testing.expectEqualSlices(u8, message, message_again);

        // Re-decode with known hash matches.
        const known_scratch = try testing.allocator.alloc(u8, 16384);
        defer testing.allocator.free(known_scratch);
        const known = try decode_known_hash(
            version,
            message,
            known_scratch,
            envelope.base.payload_hash,
        );
        try testing.expect(known.base.payload_hash.eql(envelope.base.payload_hash));
        try testing.expectEqualSlices(u8, &envelope.pq_signature, &known.pq_signature);

        // Both classical and PQ verifications pass for the real keys and chain id.
        const signer = block.recover_signer(&envelope.base, chain_id).?;
        try testing.expectEqual(try secp256k1.address(secp_secret), signer.bytes);
        try testing.expect(verify_pq_signer(&envelope, chain_id, &kp.public_key));

        // Wrong chain id or wrong PQ public key fails.
        try testing.expect(!verify_pq_signer(&envelope, chain_id +% 1, &kp.public_key));
        try testing.expect(!verify_pq_signer(&envelope, chain_id, &other_kp.public_key));

        // Flipping 1 bit in ML-DSA-87 signature fails even though secp256k1 still passes.
        envelope.pq_signature[123] ^= 0x01;
        try testing.expect(block.recover_signer(&envelope.base, chain_id).?.eql(signer));
        try testing.expect(!verify_pq_signer(&envelope, chain_id, &kp.public_key));
    }
}

test "pq_block: strict canonical v byte rejects non-canonical parity encodings" {
    var prng = Prng.init(0x765f_6361);
    var seed: [MlDsa87.seed_length]u8 = undefined;
    prng.fill(&seed);
    const kp = MlDsa87.keygen_deterministic(&seed);
    const secp_secret = random_secp_secret(&prng);
    var storage: [4096]u8 = undefined;
    const payload = ssz.random_payload(&prng, .v3, &storage);
    const root: B256 = .{ .bytes = @splat(0xaa) };
    var compressor: snappy.Compressor = .{};
    const scratch = try testing.allocator.alloc(u8, 16384);
    defer testing.allocator.free(scratch);
    const out = try testing.allocator.alloc(u8, snappy.max_compressed_length(16384));
    defer testing.allocator.free(out);
    const raw_buf = try testing.allocator.alloc(u8, 16384);
    defer testing.allocator.free(raw_buf);
    const message = try encode_signed(
        8453,
        secp_secret,
        &kp.secret_key,
        root,
        payload,
        scratch,
        &compressor,
        out,
    );
    const decompressed = try snappy.decompress(message, raw_buf, snappy.gossip_size_max);
    try testing.expect(decompressed[64] <= 1);
    const canonical = try decode_decompressed(.v3, decompressed);
    try testing.expectEqual(@as(u1, @intCast(decompressed[64])), canonical.base.y_parity);
    for ([_]u8{ 2, 27, 28, 35, 36, 255 }) |bad_v| {
        raw_buf[64] = bad_v;
        try testing.expectError(error.InvalidSignature, decode_decompressed(.v3, decompressed));
    }
}

fn fuzz_pq_decode_and_verify(pk: *const MlDsa87.PublicKey, input: []const u8) anyerror!void {
    for ([_]Version{ .v1, .v2, .v3, .v4 }) |version| {
        const envelope = decode_decompressed(version, input) catch continue;
        try testing.expect(input.len >= decompressed_length_min(version));
        _ = block.recover_signer(&envelope.base, 8453);
        try testing.expect(!verify_pq_signer(&envelope, 8453, pk));
    }
}

test "pq_block: fuzz decode_decompressed and verify_pq_signer" {
    const seed: [MlDsa87.seed_length]u8 = @splat(0x42);
    const kp = MlDsa87.keygen_deterministic(&seed);
    try fuzz.run_bytes(&kp.public_key, fuzz_pq_decode_and_verify, .{
        .input_size_max = 6000,
        .iterations = 64,
    });
}

const MutateContext = struct {
    kp: *const MlDsa87.KeyPair,
};

fn fuzz_mutated_pq_message(ctx: MutateContext, smith: *std.testing.Smith) anyerror!void {
    var prng = Prng.init(smith.value(u64));
    var storage: [4096]u8 = undefined;
    const scratch = testing.allocator.alloc(u8, 16384) catch unreachable;
    defer testing.allocator.free(scratch);
    const out = testing.allocator.alloc(u8, snappy.max_compressed_length(16384)) catch unreachable;
    defer testing.allocator.free(out);
    const decoded = testing.allocator.alloc(u8, 16384) catch unreachable;
    defer testing.allocator.free(decoded);

    var compressor: snappy.Compressor = .{};
    const version: Version = @fromBackingInt(@intCast(1 + prng.below(4)));
    const payload = ssz.random_payload(&prng, version, &storage);
    const root: ?B256 = if (block.has_parent_beacon_root(version)) B256.zero else null;
    var secp_secret: [32]u8 = @splat(0);
    secp_secret[31] = 7;

    const message = try encode_signed(
        8453,
        secp_secret,
        &ctx.kp.secret_key,
        root,
        payload,
        scratch,
        &compressor,
        out,
    );
    var mutated = false;
    for (0..prng.range(1, 4)) |_| {
        const idx: usize = @intCast(prng.below(message.len));
        const delta: u8 = @intCast(prng.range(1, 255));
        message[idx] ^= delta;
        mutated = true;
    }
    assert(mutated);
    const envelope = decode(version, message, decoded) catch return;
    _ = block.recover_signer(&envelope.base, 8453);
    _ = verify_pq_signer(&envelope, 8453, &ctx.kp.public_key);
}

test "pq_block: fuzz decode and verify of mutated signed messages" {
    const seed: [MlDsa87.seed_length]u8 = @splat(0x73);
    const kp = MlDsa87.keygen_deterministic(&seed);
    try fuzz.run(MutateContext{ .kp = &kp }, fuzz_mutated_pq_message, .{
        .iterations = 16,
    });
}
