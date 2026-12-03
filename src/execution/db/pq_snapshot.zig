//! Post-quantum authenticated state snapshots wrapping `snapshot.zig`.
//!
//! Binds a serialized `State` snapshot body to an algorithm-agile PQ signature manifest
//! (`magic = "NFPQ"`, `version = 1`, `chain_id`, `block_number`, `state_root`, `body_sha3_256`,
//! `alg_id`, `pk_len`, `sig_len`, `pk`, `sig`) under namespace `needlefish-pq-snapshot-v1`.
//!
//! Supports both stateless `common/crypto/scheme` PQ signature schemes (ML-DSA-44/65/87,
//! HybridSecp256k1+ML-DSA) and stateful CNSA 2.0 NIST SP 800-208 LMS SHA-256/192 signing
//! (advancing one single-use leaf per immutable checkpoint).
//!
//! `verify_snapshot` validates the manifest header, authorized signer fingerprint, snapshot
//! header state root, full SHA3-256 body digest, and PQ signature BEFORE a single byte is
//! decoded into `State`.

const std = @import("std");
const assert = std.debug.assert;

const snapshot = @import("snapshot.zig");
const state_module = @import("state.zig");
const State = state_module.State;

const scheme = @import("../../common/crypto/scheme/root.zig");
const signature = scheme.signature;
const AlgorithmId = signature.AlgorithmId;
const DynamicVerifier = signature.DynamicVerifier;
const pq = @import("../../common/crypto/pq/root.zig");
const shake = pq.shake;
const keccak = @import("../../common/crypto/keccak.zig");

pub const magic: [4]u8 = .{ 'N', 'F', 'P', 'Q' };
pub const version: u8 = 1;
pub const snapshot_namespace = "needlefish-pq-snapshot-v1";

/// Fixed manifest prefix covered by the signature:
/// magic(4) | version(1) | chain_id(8 BE) | block_number(8 BE) |
/// state_root(32) | body_sha3_256(32) | alg_id(1).
pub const signed_prefix_length: usize = 4 + 1 + 8 + 8 + 32 + 32 + 1;

/// Full fixed header before variable-length `pk` and `sig`:
/// signed_prefix(86) | pk_len(2 BE) | sig_len(2 BE).
pub const header_length: usize = signed_prefix_length + 2 + 2;

/// Minimum length of a valid `snapshot.zig` body header:
/// magic(4) | version(2) | state_root(32) | 4 * count(4).
pub const snapshot_header_min_length: usize = 4 + 2 + 32 + 16;

/// Upper bound on encoded manifest bytes across all supported PQ algorithms.
pub const max_manifest_length: usize = header_length +
    signature.HybridSecp256k1MlDsa87.public_key_length +
    signature.HybridSecp256k1MlDsa87.signature_length;

comptime {
    assert(signed_prefix_length == 86);
    assert(header_length == 90);
    assert(snapshot_header_min_length == 54);
    assert(snapshot_namespace.len <= signature.namespace_length_max);
    assert(max_manifest_length < 16 * 1024);
}

pub const Error = error{
    InvalidSnapshotBody,
    InvalidManifest,
    UnsupportedAlgorithm,
    NonPostQuantumAlgorithm,
    ChainIdMismatch,
    SignerMismatch,
    StateRootMismatch,
    BodyDigestMismatch,
    InvalidSignature,
    BufferTooSmall,
    SigningFailed,
    KeyExhausted,
};

pub const VerifiedSnapshot = struct {
    chain_id: u64,
    block_number: u64,
    state_root: [32]u8,
    body_sha3_256: [32]u8,
    alg_id: AlgorithmId,
    signer_fingerprint: [32]u8,
};

/// Returns the SHA3-256 fingerprint of any encoded public key.
pub fn signer_fingerprint(public_key_bytes: []const u8) [32]u8 {
    assert(public_key_bytes.len > 0);
    const digest = shake.sha3_256(public_key_bytes);
    assert(digest.len == 32);
    return digest;
}

/// Returns the algorithm-bound SHA3-256 fingerprint of an encoded public key.
pub fn signer_fingerprint_for(alg_id: AlgorithmId, public_key_bytes: []const u8) [32]u8 {
    assert(public_key_bytes.len > 0);
    const digest = signature.fingerprint_for(alg_id, public_key_bytes);
    assert(digest.len == 32);
    return digest;
}

/// Extracts and validates the `state_root` from a serialized `snapshot.zig` body header.
pub fn extract_snapshot_state_root(snapshot_body: []const u8) Error![32]u8 {
    if (snapshot_body.len < snapshot_header_min_length) return error.InvalidSnapshotBody;
    const body_magic = std.mem.readInt(u32, snapshot_body[0..4], .little);
    const body_version = std.mem.readInt(u16, snapshot_body[4..6], .little);
    if (body_magic != snapshot.magic or body_version != snapshot.version) {
        return error.InvalidSnapshotBody;
    }
    const root: [32]u8 = snapshot_body[6..38].*;
    assert(root.len == 32);
    return root;
}

/// Computes the domain-separated digest expected by `DynamicVerifier` for LMS signatures.
fn lms_namespaced_digest(namespace: []const u8, message: []const u8) [32]u8 {
    assert(namespace.len <= signature.namespace_length_max);
    var len_be: [2]u8 = undefined;
    std.mem.writeInt(u16, &len_be, @intCast(namespace.len), .big);
    var hasher = keccak.Hasher.init();
    hasher.update("needlefish-ns-v1:");
    hasher.update(&len_be);
    hasher.update(namespace);
    hasher.update(message);
    const out = hasher.final();
    assert(out.len == 32);
    return out;
}

fn lms_algorithm_id(comptime Lms: type) AlgorithmId {
    return comptime if (Lms == pq.lms.LmsSha256M24H5W4)
        .lms_sha256_m24_h5_w4
    else if (Lms == pq.lms.LmsSha256M24H10W4)
        .lms_sha256_m24_h10_w4
    else
        @compileError("unsupported LMS parameter set for pq_snapshot");
}

fn write_manifest_header(
    out_manifest: []u8,
    chain_id: u64,
    block_number: u64,
    state_root: *const [32]u8,
    body_digest: *const [32]u8,
    alg_id: AlgorithmId,
    pk_len: usize,
    sig_len: usize,
) Error!usize {
    assert(alg_id.is_post_quantum());
    assert(pk_len == alg_id.public_key_length() and sig_len == alg_id.signature_length());
    const total = header_length + pk_len + sig_len;
    if (out_manifest.len < total) return error.BufferTooSmall;
    out_manifest[0..4].* = magic;
    out_manifest[4] = version;
    std.mem.writeInt(u64, out_manifest[5..13], chain_id, .big);
    std.mem.writeInt(u64, out_manifest[13..21], block_number, .big);
    out_manifest[21..53].* = state_root.*;
    out_manifest[53..85].* = body_digest.*;
    out_manifest[85] = @backingInt(alg_id);
    std.mem.writeInt(u16, out_manifest[86..88], @intCast(pk_len), .big);
    std.mem.writeInt(u16, out_manifest[88..90], @intCast(sig_len), .big);
    return total;
}

/// Signs `snapshot_body` with any stateless post-quantum `SignatureScheme` (e.g. `MlDsa87`,
/// `MlDsa65`, `MlDsa44`, `HybridSecp256k1MlDsa87`).
pub fn sign_snapshot(
    comptime S: type,
    secret_key: *const S.SecretKey,
    public_key: *const S.PublicKey,
    chain_id: u64,
    block_number: u64,
    snapshot_body: []const u8,
    noise: ?*const [32]u8,
    out_manifest: []u8,
) Error![]const u8 {
    comptime {
        signature.validate(S);
        assert(S.is_post_quantum);
        assert(!S.algorithm_id.is_stateful());
    }
    const state_root = try extract_snapshot_state_root(snapshot_body);
    const body_digest = shake.sha3_256(snapshot_body);
    const total = try write_manifest_header(
        out_manifest,
        chain_id,
        block_number,
        &state_root,
        &body_digest,
        S.algorithm_id,
        S.public_key_length,
        S.signature_length,
    );
    const sig = S.sign_namespaced(
        secret_key,
        snapshot_namespace,
        out_manifest[0..signed_prefix_length],
        noise,
    ) catch return error.SigningFailed;
    @memcpy(out_manifest[header_length..][0..S.public_key_length], public_key);
    @memcpy(
        out_manifest[header_length + S.public_key_length ..][0..S.signature_length],
        &sig,
    );
    assert(total == header_length + S.public_key_length + S.signature_length);
    return out_manifest[0..total];
}

/// Signs `snapshot_body` with stateful CNSA 2.0 NIST SP 800-208 LMS SHA-256/192.
/// Atomically advances one single-use LMS leaf; returns `error.KeyExhausted` when spent.
pub fn sign_snapshot_lms(
    comptime Lms: type,
    lms_state: *Lms.State,
    chain_id: u64,
    block_number: u64,
    snapshot_body: []const u8,
    random_c: *const [Lms.randomizer_length]u8,
    out_manifest: []u8,
) Error![]const u8 {
    const alg_id = comptime lms_algorithm_id(Lms);
    comptime {
        assert(alg_id.is_post_quantum() and alg_id.is_stateful());
        assert(Lms.public_key_length == alg_id.public_key_length());
        assert(Lms.signature_length == alg_id.signature_length());
    }
    const state_root = try extract_snapshot_state_root(snapshot_body);
    const body_digest = shake.sha3_256(snapshot_body);
    const total = try write_manifest_header(
        out_manifest,
        chain_id,
        block_number,
        &state_root,
        &body_digest,
        alg_id,
        Lms.public_key_length,
        Lms.signature_length,
    );
    const pk = Lms.public_key(lms_state);
    const digest = lms_namespaced_digest(snapshot_namespace, out_manifest[0..signed_prefix_length]);
    const sig = Lms.sign(lms_state, &digest, random_c) catch |err| {
        return if (err == error.KeyExhausted) error.KeyExhausted else error.SigningFailed;
    };
    @memcpy(out_manifest[header_length..][0..Lms.public_key_length], &pk);
    @memcpy(
        out_manifest[header_length + Lms.public_key_length ..][0..Lms.signature_length],
        &sig,
    );
    assert(total == header_length + Lms.public_key_length + Lms.signature_length);
    return out_manifest[0..total];
}

const ParsedManifest = struct {
    chain_id: u64,
    block_number: u64,
    state_root: [32]u8,
    body_sha3_256: [32]u8,
    alg_id: AlgorithmId,
    pk: []const u8,
    sig: []const u8,
};

fn parse_manifest(manifest_bytes: []const u8) Error!ParsedManifest {
    if (manifest_bytes.len < header_length) return error.InvalidManifest;
    if (!std.mem.eql(u8, manifest_bytes[0..4], &magic)) return error.InvalidManifest;
    if (manifest_bytes[4] != version) return error.InvalidManifest;
    const alg_id = AlgorithmId.from_byte(manifest_bytes[85]) orelse {
        return error.UnsupportedAlgorithm;
    };
    if (!alg_id.is_post_quantum()) return error.NonPostQuantumAlgorithm;
    const pk_len: usize = std.mem.readInt(u16, manifest_bytes[86..88], .big);
    const sig_len: usize = std.mem.readInt(u16, manifest_bytes[88..90], .big);
    if (pk_len != alg_id.public_key_length() or sig_len != alg_id.signature_length()) {
        return error.InvalidManifest;
    }
    if (manifest_bytes.len != header_length + pk_len + sig_len) return error.InvalidManifest;
    assert(manifest_bytes.len >= header_length + pk_len + sig_len);
    return .{
        .chain_id = std.mem.readInt(u64, manifest_bytes[5..13], .big),
        .block_number = std.mem.readInt(u64, manifest_bytes[13..21], .big),
        .state_root = manifest_bytes[21..53].*,
        .body_sha3_256 = manifest_bytes[53..85].*,
        .alg_id = alg_id,
        .pk = manifest_bytes[header_length..][0..pk_len],
        .sig = manifest_bytes[header_length + pk_len ..][0..sig_len],
    };
}

/// Verifies a PQ snapshot manifest against `snapshot_body`, `expected_chain_id`, and
/// `expected_signer_fingerprint` BEFORE any byte is decoded into `State`.
pub fn verify_snapshot(
    manifest_bytes: []const u8,
    snapshot_body: []const u8,
    expected_chain_id: u64,
    expected_signer_fingerprint: [32]u8,
) Error!VerifiedSnapshot {
    const parsed = try parse_manifest(manifest_bytes);
    if (parsed.chain_id != expected_chain_id) return error.ChainIdMismatch;
    const got_fp = signature.fingerprint_for(parsed.alg_id, parsed.pk);
    if (!std.crypto.timing_safe.eql([32]u8, got_fp, expected_signer_fingerprint)) {
        return error.SignerMismatch;
    }
    const body_root = try extract_snapshot_state_root(snapshot_body);
    if (!std.crypto.timing_safe.eql([32]u8, body_root, parsed.state_root)) {
        return error.StateRootMismatch;
    }
    const body_digest = shake.sha3_256(snapshot_body);
    if (!std.crypto.timing_safe.eql([32]u8, body_digest, parsed.body_sha3_256)) {
        return error.BodyDigestMismatch;
    }
    const sig_ok = DynamicVerifier.verify(
        parsed.alg_id,
        parsed.pk,
        snapshot_namespace,
        manifest_bytes[0..signed_prefix_length],
        parsed.sig,
    ) catch return error.InvalidSignature;
    if (!sig_ok) return error.InvalidSignature;
    assert(parsed.alg_id.is_post_quantum());
    return .{
        .chain_id = parsed.chain_id,
        .block_number = parsed.block_number,
        .state_root = parsed.state_root,
        .body_sha3_256 = parsed.body_sha3_256,
        .alg_id = parsed.alg_id,
        .signer_fingerprint = got_fp,
    };
}

/// Verifies the PQ snapshot manifest first, then loads `snapshot_body` into `state`.
/// If verification fails, `state` is never mutated.
pub fn load_verified(
    state: *State,
    manifest_bytes: []const u8,
    snapshot_body: []const u8,
    expected_chain_id: u64,
    expected_signer_fingerprint: [32]u8,
    scratch: []u8,
) !VerifiedSnapshot {
    assert(state.account_table.count() == 0);
    assert(state.storage_table.count() == 0);
    const verified = try verify_snapshot(
        manifest_bytes,
        snapshot_body,
        expected_chain_id,
        expected_signer_fingerprint,
    );
    var source: snapshot.BufferSource = .{ .buffer = snapshot_body };
    snapshot.load(state, &source, scratch) catch |err| {
        return if (err == error.RootMismatch) error.StateRootMismatch else err;
    };
    const loaded_root = try state.state_root();
    if (!std.mem.eql(u8, &loaded_root, &verified.state_root)) {
        return error.StateRootMismatch;
    }
    return verified;
}

const testing = std.testing;
const Prng = @import("../../testing/prng.zig").Prng;
const fuzz = @import("../../testing/fuzz.zig");
const Overlay = @import("overlay.zig").Overlay;
const Changeset = @import("changeset.zig").Changeset;

const test_state_config: state_module.Config = .{
    .accounts_max = 32,
    .storage_slots_max = 128,
    .codes_max = 8,
    .code_bytes_max = 1024,
    .account_nodes_max = 256,
    .storage_nodes_max = 1024,
};

fn build_test_snapshot_body(allocator: std.mem.Allocator, seed: u64, out_buf: []u8) !struct {
    body: []const u8,
    root: [32]u8,
} {
    var prng = Prng.init(seed);
    var state = try State.init(allocator, test_state_config);
    defer state.deinit(allocator);
    var overlay = try Overlay.init(allocator, &state, .{
        .accounts_max = 32,
        .slots_max = 128,
        .codes_max = 8,
    });
    defer overlay.deinit(allocator);
    var changeset = try Changeset.init(allocator, .{
        .accounts_max = 32,
        .storage_max = 128,
        .codes_max = 8,
        .code_bytes_max = 1024,
    });
    defer changeset.deinit(allocator);
    for (0..8) |i| {
        var addr: state_module.Address = @splat(0);
        addr[0] = @intCast(i + 1);
        try overlay.set_account(addr, .{ .nonce = i + 1, .balance = prng.int(u64) | 1 });
        try overlay.set_storage(addr, i, prng.int(u256) | 1);
    }
    _ = try overlay.commit(&changeset);
    const root = try state.state_root();
    var sink: snapshot.BufferSink = .{ .buffer = out_buf };
    try snapshot.write(&state, &sink);
    return .{ .body = out_buf[0..sink.position], .root = root };
}

test "pq_snapshot: stateless schemes (ML-DSA-44/65/87, Hybrid) sign, verify, and load" {
    const body_buf = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(body_buf);
    const scratch = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(scratch);
    const snap = try build_test_snapshot_body(testing.allocator, 0x5049_0001, body_buf);

    const schemes = .{
        signature.MlDsa44,
        signature.MlDsa65,
        signature.MlDsa87,
        signature.HybridSecp256k1MlDsa87,
    };
    inline for (schemes) |S| {
        var seed: [S.seed_length]u8 = undefined;
        for (&seed, 0..) |*b, idx| b.* = @truncate(idx *% 19 +% @backingInt(S.algorithm_id));
        const kp = S.keygen_deterministic(&seed);
        const fp = S.public_key_fingerprint(&kp.public_key);
        var manifest_buf: [max_manifest_length]u8 = undefined;
        const manifest = try sign_snapshot(
            S,
            &kp.secret_key,
            &kp.public_key,
            8453,
            100,
            snap.body,
            null,
            &manifest_buf,
        );
        var loaded = try State.init(testing.allocator, test_state_config);
        defer loaded.deinit(testing.allocator);
        const verified = try load_verified(&loaded, manifest, snap.body, 8453, fp, scratch);
        try testing.expectEqual(S.algorithm_id, verified.alg_id);
        try testing.expectEqual(snap.root, verified.state_root);
        try testing.expectEqual(snap.root, try loaded.state_root());
    }
}

test "pq_snapshot: CNSA 2.0 LMS signs checkpoints, advances leaves, and rejects tampering" {
    const Lms = pq.lms.LmsSha256M24H5W4;
    const body_buf = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(body_buf);
    const scratch = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(scratch);
    const snap = try build_test_snapshot_body(testing.allocator, 0x5049_0002, body_buf);

    const id: Lms.Id = @splat(0x42);
    const seed: [Lms.seed_length]u8 = @splat(0x73);
    var kp = Lms.keygen(&id, &seed);
    defer kp.state.zeroize();
    const fp = signer_fingerprint_for(.lms_sha256_m24_h5_w4, &kp.public_key);
    const rand_c: [Lms.randomizer_length]u8 = @splat(0x99);
    var manifest_buf: [max_manifest_length]u8 = undefined;
    const manifest = try sign_snapshot_lms(
        Lms,
        &kp.state,
        8453,
        512,
        snap.body,
        &rand_c,
        &manifest_buf,
    );
    try testing.expectEqual(@as(u32, 1), kp.state.next_leaf);

    var loaded = try State.init(testing.allocator, test_state_config);
    defer loaded.deinit(testing.allocator);
    const verified = try load_verified(&loaded, manifest, snap.body, 8453, fp, scratch);
    try testing.expectEqual(AlgorithmId.lms_sha256_m24_h5_w4, verified.alg_id);
    try testing.expectEqual(snap.root, try loaded.state_root());

    // Tampered body never loads a single byte into State.
    var bad_body_state = try State.init(testing.allocator, test_state_config);
    defer bad_body_state.deinit(testing.allocator);
    body_buf[snap.body.len - 1] ^= 0x01;
    try testing.expectError(
        error.BodyDigestMismatch,
        load_verified(&bad_body_state, manifest, snap.body, 8453, fp, scratch),
    );
    try testing.expectEqual(@as(u32, 0), bad_body_state.account_table.count());
    body_buf[snap.body.len - 1] ^= 0x01;

    // Wrong chain ID, wrong signer, classical alg downgrade all rejected.
    try testing.expectError(
        error.ChainIdMismatch,
        verify_snapshot(manifest, snap.body, 84532, fp),
    );
    var wrong_fp = fp;
    wrong_fp[0] ^= 0xff;
    try testing.expectError(
        error.SignerMismatch,
        verify_snapshot(manifest, snap.body, 8453, wrong_fp),
    );
    var downgrade = manifest_buf;
    downgrade[85] = @backingInt(AlgorithmId.secp256k1);
    try testing.expectError(
        error.NonPostQuantumAlgorithm,
        verify_snapshot(downgrade[0..manifest.len], snap.body, 8453, fp),
    );
}

test "pq_snapshot: load_verified returns StateRootMismatch on forged header root" {
    const S = signature.MlDsa44;
    const body_buf = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(body_buf);
    const scratch = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(scratch);
    const snap = try build_test_snapshot_body(testing.allocator, 0x5049_0003, body_buf);
    const seed: [S.seed_length]u8 = @splat(0x37);
    const kp = S.keygen_deterministic(&seed);
    const fp = S.public_key_fingerprint(&kp.public_key);
    var manifest_buf: [max_manifest_length]u8 = undefined;

    // Forge header state_root (bytes 6..38) and validly sign the forged body: verify_snapshot
    // passes, then load_verified must return StateRootMismatch cleanly instead of panicking.
    body_buf[6] ^= 0xff;
    const forged_manifest = try sign_snapshot(
        S,
        &kp.secret_key,
        &kp.public_key,
        8453,
        200,
        snap.body,
        null,
        &manifest_buf,
    );
    var loaded = try State.init(testing.allocator, test_state_config);
    defer loaded.deinit(testing.allocator);
    try testing.expectError(
        error.StateRootMismatch,
        load_verified(&loaded, forged_manifest, snap.body, 8453, fp, scratch),
    );

    // Restore real body so manifest state_root mismatches embedded header root in verify_snapshot.
    body_buf[6] ^= 0xff;
    try testing.expectError(
        error.StateRootMismatch,
        verify_snapshot(forged_manifest, snap.body, 8453, fp),
    );
}

fn fuzz_verify_snapshot(_: void, input: []const u8) anyerror!void {
    if (input.len < 4) return;
    const split = input.len / 2;
    const manifest = input[0..split];
    const body = input[split..];
    const fp: [32]u8 = @splat(0xaa);
    if (verify_snapshot(manifest, body, 8453, fp)) |_| {
        return error.UnexpectedAccept;
    } else |_| {}
}

test "pq_snapshot: fuzz verify_snapshot rejects arbitrary bytes" {
    try fuzz.run_bytes({}, fuzz_verify_snapshot, .{ .input_size_max = 256, .iterations = 128 });
}
