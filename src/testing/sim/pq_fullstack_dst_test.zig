//! Full-stack Swappable-Suite Quantum-Adversary Deterministic Simulation Test (DST).
//!
//! Exercises all three post-quantum crypto suites (`Cnsa2Suite`, `HybridCnsa2Suite`,
//! `FastPqSuite`) across 8 deterministic seeds each under fault injection (chunk
//! fragmentation, MITM bit-flips, replay, key-swap, unauthorized quorum attesters,
//! LMS state rollback/exhaustion, and classical secp256k1 key compromise):
//!
//!   1. `PqHandshake(Suite.Kem, Suite.IdentitySigner)` encrypted libp2p transport
//!   2. `pq_snapshot` authenticated state checkpoints (stateless `Suite.BlockSigner`
//!      and stateful CNSA 2.0 LMS SHA-256/192)
//!   3. `pq_attestation` 2-of-3 heterogeneous PQ fault-proof quorum
//!      (`MlDsa87` + `HybridSecp256k1MlDsa87` + CNSA 2.0 `LMS SHA-256/192`)
//!
//! Invariants asserted on every suite and seed:
//!   - ZERO forged snapshots accepted (target `State` remains empty on rejection)
//!   - ZERO forged proof attestations accepted (even with compromised classical keys
//!     or duplicate honest signatures)
//!   - ZERO tampered or MITM handshakes established
//!   - Bit-identical SHA3-256 `trace_hash` across repeated runs of the same seed.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const scheme = @import("../../common/crypto/scheme/root.zig");
const signature = scheme.signature;
const Sha3MerkleCommitment = scheme.Sha3MerkleCommitment;
const pq = @import("../../common/crypto/pq/root.zig");
const Sha3_256 = pq.Sha3_256;
const Lms = pq.lms.LmsSha256M24H5W4;

const db = @import("../../execution/db/root.zig");
const pq_snapshot = @import("../../execution/db/pq_snapshot.zig");
const pq_attestation = @import("../../proof/program/pq_attestation.zig");
const pq_transport = @import("../../consensus/p2p/libp2p/pq_suite_transport.zig");
const noise = @import("../../consensus/p2p/libp2p/noise.zig");
const Prng = @import("../prng.zig").Prng;

const chain_id: u64 = 8453;
const seeds_per_suite: usize = 8;

const state_config: db.state.Config = .{
    .accounts_max = 32,
    .storage_slots_max = 128,
    .codes_max = 8,
    .code_bytes_max = 1024,
    .account_nodes_max = 256,
    .storage_nodes_max = 1024,
};

const TraceHasher = struct {
    hasher: Sha3_256.Hasher,

    fn init(suite_name: []const u8, seed: u64) TraceHasher {
        var self: TraceHasher = .{ .hasher = Sha3_256.Hasher.init() };
        var seed_be: [8]u8 = undefined;
        std.mem.writeInt(u64, &seed_be, seed, .big);
        self.hasher.update("needlefish-pq-fullstack-dst-v1:");
        self.hasher.update(suite_name);
        self.hasher.update(&seed_be);
        assert(suite_name.len > 0);
        return self;
    }

    fn record(self: *TraceHasher, tag: u8, payload: []const u8) void {
        assert(tag > 0);
        self.hasher.update(&[_]u8{tag});
        self.hasher.update(payload);
    }

    fn final(self: *TraceHasher) [32]u8 {
        const out = self.hasher.final();
        assert(out.len == 32);
        return out;
    }
};

const SimCounters = struct {
    honest_handshakes_established: u32 = 0,
    tampered_handshakes_established: u32 = 0,
    tampered_handshakes_rejected: u32 = 0,
    honest_snapshots_loaded: u32 = 0,
    forged_snapshots_accepted: u32 = 0,
    forged_snapshots_rejected: u32 = 0,
    lms_rollbacks_rejected: u32 = 0,
    lms_exhaustions_caught: u32 = 0,
    honest_quorums_accepted: u32 = 0,
    forged_attestations_accepted: u32 = 0,
    forged_attestations_rejected: u32 = 0,
    trace_hash: [32]u8 = @splat(0),
};

fn feed_fragmented(
    comptime Hs: type,
    hs: *Hs,
    wire: []const u8,
    out_buf: []u8,
    prng: *Prng,
) pq_transport.Error!struct { output: []const u8, done: bool } {
    assert(wire.len > 0);
    var pos: usize = 0;
    var out_slice: []const u8 = &.{};
    var done = false;
    while (pos < wire.len) {
        const max_chunk: usize = @intCast(prng.range(1, 257));
        const end = @min(wire.len, pos + max_chunk);
        const step = try hs.receive(wire[pos..end], out_buf);
        assert(step.consumed > 0);
        pos += step.consumed;
        if (step.output.len > 0) out_slice = step.output;
        if (step.done) done = true;
    }
    return .{ .output = out_slice, .done = done };
}

fn run_honest_transport(
    comptime Suite: type,
    kp_i: *const Suite.IdentitySigner.KeyPair,
    kp_r: *const Suite.IdentitySigner.KeyPair,
    prng: *Prng,
    trace: *TraceHasher,
    counters: *SimCounters,
) !void {
    const Hs = pq_transport.PqHandshake(Suite.Kem, Suite.IdentitySigner);
    var kem_seed: [Suite.Kem.seed_length]u8 = undefined;
    var enc_seed: [Suite.Kem.encaps_seed_length]u8 = undefined;
    prng.fill(&kem_seed);
    prng.fill(&enc_seed);

    const fp_i = Suite.IdentitySigner.public_key_fingerprint(&kp_i.public_key);
    const fp_r = Suite.IdentitySigner.public_key_fingerprint(&kp_r.public_key);

    var init_hs: Hs = undefined;
    init_hs.init_in_place(.initiator, .{
        .identity = kp_i,
        .kem_seed = kem_seed,
        .encaps_seed = @splat(0),
        .expected_remote_fingerprint = fp_r,
    });
    defer init_hs.zeroize();

    var resp_hs: Hs = undefined;
    resp_hs.init_in_place(.responder, .{
        .identity = kp_r,
        .kem_seed = @splat(0),
        .encaps_seed = enc_seed,
        .expected_remote_fingerprint = fp_i,
    });
    defer resp_hs.zeroize();

    var buf_i: [Hs.handshake_output_length_max]u8 = undefined;
    var buf_r: [Hs.handshake_output_length_max]u8 = undefined;
    const m1 = try init_hs.start(&buf_i);
    _ = try resp_hs.start(&buf_r);
    const s1 = try feed_fragmented(Hs, &resp_hs, m1, &buf_r, prng);
    const s2 = try feed_fragmented(Hs, &init_hs, s1.output, &buf_i, prng);
    const s3 = try feed_fragmented(Hs, &resp_hs, s2.output, &buf_r, prng);
    assert(s2.done and s3.done);

    var res_i: Hs.Result = undefined;
    var res_r: Hs.Result = undefined;
    init_hs.finish_into(&res_i);
    resp_hs.finish_into(&res_r);
    try testing.expectEqual(res_i.handshake_hash, res_r.handshake_hash);
    try testing.expectEqual(fp_r, res_i.remote_fingerprint);
    try testing.expectEqual(fp_i, res_r.remote_fingerprint);

    var wire: [256]u8 = undefined;
    var plain: [256]u8 = undefined;
    const msg = "needlefish-pq-channel-payload";
    const enc = try res_i.transport.encrypt_frame(msg, &wire);
    // Flip a bit on a copy to confirm AEAD catches in-flight tampering.
    var bad_wire: [256]u8 = undefined;
    @memcpy(bad_wire[0..enc.len], enc);
    bad_wire[enc.len - 1] ^= 0x80;
    try testing.expectError(
        error.DecryptFailed,
        res_r.transport.decrypt_frame(bad_wire[0..enc.len], &plain),
    );
    const opened = (try res_r.transport.decrypt_frame(enc, &plain)).?;
    try testing.expectEqualStrings(msg, opened.plaintext);

    counters.honest_handshakes_established += 1;
    trace.record(0x01, &res_i.handshake_hash);
}

fn run_tampered_transport(
    comptime Suite: type,
    kp_i: *const Suite.IdentitySigner.KeyPair,
    kp_r: *const Suite.IdentitySigner.KeyPair,
    kp_rogue: *const Suite.IdentitySigner.KeyPair,
    prng: *Prng,
    trace: *TraceHasher,
    counters: *SimCounters,
) !void {
    const Hs = pq_transport.PqHandshake(Suite.Kem, Suite.IdentitySigner);
    const fp_r = Suite.IdentitySigner.public_key_fingerprint(&kp_r.public_key);
    var kem_seed: [Suite.Kem.seed_length]u8 = undefined;
    var enc_seed: [Suite.Kem.encaps_seed_length]u8 = undefined;
    prng.fill(&kem_seed);
    prng.fill(&enc_seed);

    // Attack A: MITM bit-flip in Flight 2 ciphertext/auth tag.
    try attempt_tampered_flight2(Hs, kp_i, kp_r, fp_r, kem_seed, enc_seed, prng, counters);
    // Attack B: Key-swap MITM (rogue responder impersonating pinned responder).
    try attempt_keyswap_mitm(Hs, kp_i, kp_rogue, fp_r, kem_seed, enc_seed, counters);
    assert(counters.tampered_handshakes_established == 0);
    trace.record(0x02, &[_]u8{@truncate(counters.tampered_handshakes_rejected)});
}

fn attempt_tampered_flight2(
    comptime Hs: type,
    kp_i: *const Hs.SignerType.KeyPair,
    kp_r: *const Hs.SignerType.KeyPair,
    fp_r: [32]u8,
    kem_seed: [Hs.KemType.seed_length]u8,
    enc_seed: [Hs.KemType.encaps_seed_length]u8,
    prng: *Prng,
    counters: *SimCounters,
) !void {
    var init_hs: Hs = undefined;
    init_hs.init_in_place(.initiator, .{
        .identity = kp_i,
        .kem_seed = kem_seed,
        .encaps_seed = @splat(0),
        .expected_remote_fingerprint = fp_r,
    });
    defer init_hs.zeroize();
    var resp_hs: Hs = undefined;
    resp_hs.init_in_place(.responder, .{
        .identity = kp_r,
        .kem_seed = @splat(0),
        .encaps_seed = enc_seed,
    });
    defer resp_hs.zeroize();
    var buf_i: [Hs.handshake_output_length_max]u8 = undefined;
    var buf_r: [Hs.handshake_output_length_max]u8 = undefined;
    const m1 = try init_hs.start(&buf_i);
    _ = try resp_hs.start(&buf_r);
    const s1 = try resp_hs.receive(m1, &buf_r);
    const flip_idx: usize = @intCast(prng.range(noise.prefix_length, s1.output.len));
    buf_r[flip_idx] ^= 0x01;
    if (init_hs.receive(s1.output, &buf_i)) |_| {
        counters.tampered_handshakes_established += 1;
    } else |_| {
        counters.tampered_handshakes_rejected += 1;
    }
    assert(counters.tampered_handshakes_established == 0);
}

fn attempt_keyswap_mitm(
    comptime Hs: type,
    kp_i: *const Hs.SignerType.KeyPair,
    kp_rogue: *const Hs.SignerType.KeyPair,
    fp_r: [32]u8,
    kem_seed: [Hs.KemType.seed_length]u8,
    enc_seed: [Hs.KemType.encaps_seed_length]u8,
    counters: *SimCounters,
) !void {
    var init_hs: Hs = undefined;
    init_hs.init_in_place(.initiator, .{
        .identity = kp_i,
        .kem_seed = kem_seed,
        .encaps_seed = @splat(0),
        .expected_remote_fingerprint = fp_r,
    });
    defer init_hs.zeroize();
    var resp_rogue: Hs = undefined;
    resp_rogue.init_in_place(.responder, .{
        .identity = kp_rogue,
        .kem_seed = @splat(0),
        .encaps_seed = enc_seed,
    });
    defer resp_rogue.zeroize();
    var buf_i: [Hs.handshake_output_length_max]u8 = undefined;
    var buf_r: [Hs.handshake_output_length_max]u8 = undefined;
    const m1 = try init_hs.start(&buf_i);
    _ = try resp_rogue.start(&buf_r);
    const s1 = try resp_rogue.receive(m1, &buf_r);
    if (init_hs.receive(s1.output, &buf_i)) |_| {
        counters.tampered_handshakes_established += 1;
    } else |_| {
        counters.tampered_handshakes_rejected += 1;
    }
    assert(counters.tampered_handshakes_established == 0);
}

fn build_seeded_snapshot(
    allocator: std.mem.Allocator,
    prng: *Prng,
    out_buf: []u8,
) !struct { body: []const u8, root: [32]u8 } {
    var state = try db.State.init(allocator, state_config);
    defer state.deinit(allocator);
    var overlay = try db.Overlay.init(allocator, &state, .{
        .accounts_max = 32,
        .slots_max = 128,
        .codes_max = 8,
    });
    defer overlay.deinit(allocator);
    var changeset = try db.Changeset.init(allocator, .{
        .accounts_max = 32,
        .storage_max = 128,
        .codes_max = 8,
        .code_bytes_max = 1024,
    });
    defer changeset.deinit(allocator);
    for (0..6) |idx| {
        var addr: db.state.Address = @splat(0);
        addr[0] = @intCast(idx + 1);
        addr[19] = @truncate(prng.int(u64));
        try overlay.set_account(addr, .{ .nonce = idx + 1, .balance = prng.int(u64) | 1 });
        try overlay.set_storage(addr, idx, prng.int(u256) | 1);
    }
    _ = try overlay.commit(&changeset);
    const root = try state.state_root();
    var sink: db.snapshot.BufferSink = .{ .buffer = out_buf };
    try db.snapshot.write(&state, &sink);
    assert(sink.position >= pq_snapshot.snapshot_header_min_length);
    return .{ .body = out_buf[0..sink.position], .root = root };
}

fn check_rejected_snapshot(
    allocator: std.mem.Allocator,
    manifest: []const u8,
    body: []const u8,
    expected_chain: u64,
    expected_fp: [32]u8,
    scratch: []u8,
    counters: *SimCounters,
) !void {
    var target = try db.State.init(allocator, state_config);
    defer target.deinit(allocator);
    const res = pq_snapshot.load_verified(
        &target,
        manifest,
        body,
        expected_chain,
        expected_fp,
        scratch,
    );
    if (res) |_| {
        counters.forged_snapshots_accepted += 1;
    } else |_| {
        counters.forged_snapshots_rejected += 1;
        try testing.expectEqual(@as(u32, 0), target.account_table.count());
    }
    assert(counters.forged_snapshots_accepted == 0);
}

fn simulate_snapshots(
    comptime Suite: type,
    allocator: std.mem.Allocator,
    prng: *Prng,
    trace: *TraceHasher,
    counters: *SimCounters,
) !void {
    const body_buf = try allocator.alloc(u8, 64 * 1024);
    defer allocator.free(body_buf);
    const scratch = try allocator.alloc(u8, 64 * 1024);
    defer allocator.free(scratch);
    const snap = try build_seeded_snapshot(allocator, prng, body_buf);

    // 1. Stateless Suite.BlockSigner checkpoint + tamper rejections.
    var blk_seed: [Suite.BlockSigner.seed_length]u8 = undefined;
    prng.fill(&blk_seed);
    const blk_kp = Suite.BlockSigner.keygen_deterministic(&blk_seed);
    const blk_fp = Suite.BlockSigner.public_key_fingerprint(&blk_kp.public_key);

    var manifest_buf: [pq_snapshot.max_manifest_length]u8 = undefined;
    const manifest = try pq_snapshot.sign_snapshot(
        Suite.BlockSigner,
        &blk_kp.secret_key,
        &blk_kp.public_key,
        chain_id,
        1024,
        snap.body,
        null,
        &manifest_buf,
    );
    var loaded = try db.State.init(allocator, state_config);
    defer loaded.deinit(allocator);
    const verified = try pq_snapshot.load_verified(
        &loaded,
        manifest,
        snap.body,
        chain_id,
        blk_fp,
        scratch,
    );
    try testing.expectEqual(snap.root, try loaded.state_root());
    counters.honest_snapshots_loaded += 1;
    trace.record(0x03, &verified.body_sha3_256);

    try run_snapshot_attacks(
        allocator,
        &manifest_buf,
        manifest.len,
        body_buf,
        snap.body,
        blk_fp,
        scratch,
        counters,
    );
    try simulate_lms_snapshot_lifecycle(
        allocator,
        snap.body,
        snap.root,
        scratch,
        prng,
        trace,
        counters,
    );
}

fn run_snapshot_attacks(
    allocator: std.mem.Allocator,
    manifest_buf: *const [pq_snapshot.max_manifest_length]u8,
    manifest_len: usize,
    body_buf: []u8,
    snap_body: []const u8,
    blk_fp: [32]u8,
    scratch: []u8,
    counters: *SimCounters,
) !void {
    const manifest = manifest_buf[0..manifest_len];
    body_buf[snap_body.len - 1] ^= 0x01;
    try check_rejected_snapshot(
        allocator,
        manifest,
        snap_body,
        chain_id,
        blk_fp,
        scratch,
        counters,
    );
    body_buf[snap_body.len - 1] ^= 0x01;

    var bad_sig = manifest_buf.*;
    bad_sig[manifest_len - 1] ^= 0x01;
    try check_rejected_snapshot(
        allocator,
        bad_sig[0..manifest_len],
        snap_body,
        chain_id,
        blk_fp,
        scratch,
        counters,
    );
    try check_rejected_snapshot(
        allocator,
        manifest,
        snap_body,
        chain_id + 1,
        blk_fp,
        scratch,
        counters,
    );
    var wrong_fp = blk_fp;
    wrong_fp[0] ^= 0xff;
    try check_rejected_snapshot(
        allocator,
        manifest,
        snap_body,
        chain_id,
        wrong_fp,
        scratch,
        counters,
    );
    var downgrade = manifest_buf.*;
    downgrade[85] = @backingInt(signature.AlgorithmId.secp256k1);
    try check_rejected_snapshot(
        allocator,
        downgrade[0..manifest_len],
        snap_body,
        chain_id,
        blk_fp,
        scratch,
        counters,
    );
}

fn simulate_lms_snapshot_lifecycle(
    allocator: std.mem.Allocator,
    snap_body: []const u8,
    expected_root: [32]u8,
    scratch: []u8,
    prng: *Prng,
    trace: *TraceHasher,
    counters: *SimCounters,
) !void {
    var lms_id: Lms.Id = undefined;
    var lms_seed: [Lms.seed_length]u8 = undefined;
    var rand_c: [Lms.randomizer_length]u8 = undefined;
    prng.fill(&lms_id);
    prng.fill(&lms_seed);
    prng.fill(&rand_c);

    var lms_kp = Lms.keygen(&lms_id, &lms_seed);
    defer lms_kp.state.zeroize();
    const lms_fp = pq_snapshot.signer_fingerprint_for(.lms_sha256_m24_h5_w4, &lms_kp.public_key);

    var manifest_buf: [pq_snapshot.max_manifest_length]u8 = undefined;
    const m0 = try pq_snapshot.sign_snapshot_lms(
        Lms,
        &lms_kp.state,
        chain_id,
        2048,
        snap_body,
        &rand_c,
        &manifest_buf,
    );
    var loaded = try db.State.init(allocator, state_config);
    defer loaded.deinit(allocator);
    _ = try pq_snapshot.load_verified(&loaded, m0, snap_body, chain_id, lms_fp, scratch);
    try testing.expectEqual(expected_root, try loaded.state_root());
    counters.honest_snapshots_loaded += 1;

    // Persist state at leaf 1, advance to leaf 2, then reject rollback to leaf 1.
    const saved_leaf1 = Lms.encode_state(&lms_kp.state);
    _ = try Lms.reserve_leaf(&lms_kp.state);
    if (Lms.decode_state_with_floor(&saved_leaf1, lms_kp.state.next_leaf)) |_| {
        return error.RollbackNotCaught;
    } else |err| {
        try testing.expectEqual(error.StateRollback, err);
        counters.lms_rollbacks_rejected += 1;
    }

    // Reserve all remaining leaves and verify exhaustion refuses signing.
    while (Lms.remaining_signatures(&lms_kp.state) > 0) {
        _ = try Lms.reserve_leaf(&lms_kp.state);
    }
    if (pq_snapshot.sign_snapshot_lms(
        Lms,
        &lms_kp.state,
        chain_id,
        2049,
        snap_body,
        &rand_c,
        &manifest_buf,
    )) |_| {
        counters.forged_snapshots_accepted += 1;
    } else |err| {
        try testing.expectEqual(error.KeyExhausted, err);
        counters.lms_exhaustions_caught += 1;
    }
    assert(counters.lms_rollbacks_rejected >= 1 and counters.lms_exhaustions_caught >= 1);
    trace.record(0x04, &lms_fp);
}

fn simulate_attestations(
    prng: *Prng,
    trace: *TraceHasher,
    counters: *SimCounters,
) !void {
    const MlDsa87 = signature.MlDsa87;
    const Hybrid = signature.HybridSecp256k1MlDsa87;
    const Secp = signature.Secp256k1;

    var witness: [5120]u8 = undefined;
    var l1_head: [32]u8 = undefined;
    var l2_root: [32]u8 = undefined;
    prng.fill(&witness);
    prng.fill(&l1_head);
    prng.fill(&l2_root);

    const claim = try pq_attestation.OutputClaim.from_preimage(
        chain_id,
        500_000,
        l1_head,
        l2_root,
        &witness,
    );
    const chunk_proof = try Sha3MerkleCommitment.prove_chunk(&witness, 1);

    var s1: [MlDsa87.seed_length]u8 = undefined;
    var s2: [Hybrid.seed_length]u8 = undefined;
    var lms_id: Lms.Id = undefined;
    var lms_seed: [Lms.seed_length]u8 = undefined;
    var rand_c: [Lms.randomizer_length]u8 = undefined;
    var rogue_seed: [MlDsa87.seed_length]u8 = undefined;
    prng.fill(&s1);
    prng.fill(&s2);
    prng.fill(&lms_id);
    prng.fill(&lms_seed);
    prng.fill(&rand_c);
    prng.fill(&rogue_seed);

    const kp1 = MlDsa87.keygen_deterministic(&s1);
    const kp2 = Hybrid.keygen_deterministic(&s2);
    var kp3 = Lms.keygen(&lms_id, &lms_seed);
    defer kp3.state.zeroize();
    const kp_rogue = MlDsa87.keygen_deterministic(&rogue_seed);

    const verifier = try pq_attestation.ThresholdVerifier(4).init(&.{
        MlDsa87.public_key_fingerprint(&kp1.public_key),
        Hybrid.public_key_fingerprint(&kp2.public_key),
        pq_attestation.signer_fingerprint(.lms_sha256_m24_h5_w4, &kp3.public_key),
    }, 2);

    const a1 = try pq_attestation.attest(MlDsa87, &kp1.secret_key, &kp1.public_key, claim, null);
    const a2 = try pq_attestation.attest(Hybrid, &kp2.secret_key, &kp2.public_key, claim, null);
    const a3 = try pq_attestation.attest_lms(Lms, &kp3.state, claim, &rand_c);
    try testing.expect(a1.verify_preimage_chunk(
        1,
        witness[Sha3MerkleCommitment.chunk_bytes..],
        &chunk_proof,
    ));

    const r12 = try verifier.verify_quorum(claim, &.{ a1, a2 });
    const r13 = try verifier.verify_quorum(claim, &.{ a1, a3 });
    const r23 = try verifier.verify_quorum(claim, &.{ a2, a3 });
    assert(r12.distinct_algorithms == 2 and r13.distinct_algorithms == 2);
    assert(r23.distinct_algorithms == 2);
    counters.honest_quorums_accepted += 3;
    trace.record(0x05, &claim.preimage_commitment.root);

    try run_attestation_attacks(&verifier, claim, &a1, &a2, &kp2, &kp_rogue, Secp, counters);
    trace.record(0x06, &[_]u8{@truncate(counters.forged_attestations_rejected)});
}

fn expect_quorum_rejected(
    verifier: *const pq_attestation.ThresholdVerifier(4),
    claim: pq_attestation.OutputClaim,
    attestations: []const pq_attestation.OutputAttestation,
    counters: *SimCounters,
) void {
    if (verifier.verify_quorum(claim, attestations)) |_| {
        counters.forged_attestations_accepted += 1;
    } else |_| {
        counters.forged_attestations_rejected += 1;
    }
    assert(counters.forged_attestations_accepted == 0);
}

fn run_attestation_attacks(
    verifier: *const pq_attestation.ThresholdVerifier(4),
    claim: pq_attestation.OutputClaim,
    a1: *const pq_attestation.OutputAttestation,
    a2: *const pq_attestation.OutputAttestation,
    kp2: *const signature.HybridSecp256k1MlDsa87.KeyPair,
    kp_rogue: *const signature.MlDsa87.KeyPair,
    comptime Secp: type,
    counters: *SimCounters,
) !void {
    expect_quorum_rejected(verifier, claim, &.{ a1.*, a1.* }, counters);
    const rogue_att = try pq_attestation.attest(
        signature.MlDsa87,
        &kp_rogue.secret_key,
        &kp_rogue.public_key,
        claim,
        null,
    );
    expect_quorum_rejected(verifier, claim, &.{ a1.*, rogue_att }, counters);

    try run_classical_compromise_attacks(verifier, claim, a2, kp2, Secp, counters);

    var wrong_chain = claim;
    wrong_chain.l2_chain_id = chain_id + 99;
    expect_quorum_rejected(verifier, wrong_chain, &.{ a1.*, a2.* }, counters);
    var wrong_preimage = claim;
    wrong_preimage.preimage_commitment.root[0] ^= 0x55;
    expect_quorum_rejected(verifier, wrong_preimage, &.{ a1.*, a2.* }, counters);
}

fn run_classical_compromise_attacks(
    verifier: *const pq_attestation.ThresholdVerifier(4),
    claim: pq_attestation.OutputClaim,
    a2: *const pq_attestation.OutputAttestation,
    kp2: *const signature.HybridSecp256k1MlDsa87.KeyPair,
    comptime Secp: type,
    counters: *SimCounters,
) !void {
    var forged_claim = claim;
    forged_claim.l2_output_root[0] ^= 0xff;
    const c_sk = kp2.secret_key[0..Secp.secret_key_length];

    // Compromised classical secp256k1 key forging a classical-only attestation.
    var c_payload: [pq_attestation.signed_payload_length]u8 = undefined;
    c_payload[0..pq_attestation.claim_encoded_length].* = forged_claim.encode();
    c_payload[pq_attestation.claim_encoded_length] = @backingInt(signature.AlgorithmId.secp256k1);
    const c_sig = try Secp.sign_namespaced(
        c_sk,
        pq_attestation.attestation_namespace,
        &c_payload,
        null,
    );
    var classical_att = a2.*;
    classical_att.claim = forged_claim;
    classical_att.alg_id = .secp256k1;
    classical_att.public_key_len = Secp.public_key_length;
    classical_att.signature_len = Secp.signature_length;
    @memcpy(classical_att.signature[0..Secp.signature_length], &c_sig);
    expect_quorum_rejected(verifier, forged_claim, &.{classical_att}, counters);

    // Compromised classical half of HybridSecp256k1MlDsa87 forging output root.
    var hybrid_forged = a2.*;
    hybrid_forged.claim = forged_claim;
    var h_payload: [pq_attestation.signed_payload_length]u8 = undefined;
    h_payload[0..pq_attestation.claim_encoded_length].* = forged_claim.encode();
    h_payload[pq_attestation.claim_encoded_length] = @backingInt(
        signature.AlgorithmId.hybrid_secp256k1_ml_dsa_87,
    );
    const forged_c_sig = try Secp.sign_namespaced(
        c_sk,
        pq_attestation.attestation_namespace,
        &h_payload,
        null,
    );
    @memcpy(hybrid_forged.signature[0..Secp.signature_length], &forged_c_sig);
    expect_quorum_rejected(verifier, forged_claim, &.{hybrid_forged}, counters);
}

fn run_suite_seed(
    comptime Suite: type,
    allocator: std.mem.Allocator,
    seed: u64,
) !SimCounters {
    comptime assert(Suite.is_fully_post_quantum);
    var prng = Prng.init(seed);
    var trace = TraceHasher.init(Suite.name, seed);
    var counters: SimCounters = .{};

    var s_i: [Suite.IdentitySigner.seed_length]u8 = undefined;
    var s_r: [Suite.IdentitySigner.seed_length]u8 = undefined;
    var s_rogue: [Suite.IdentitySigner.seed_length]u8 = undefined;
    prng.fill(&s_i);
    prng.fill(&s_r);
    prng.fill(&s_rogue);

    const kp_i = Suite.IdentitySigner.keygen_deterministic(&s_i);
    const kp_r = Suite.IdentitySigner.keygen_deterministic(&s_r);
    const kp_rogue = Suite.IdentitySigner.keygen_deterministic(&s_rogue);

    try run_honest_transport(Suite, &kp_i, &kp_r, &prng, &trace, &counters);
    try run_tampered_transport(Suite, &kp_i, &kp_r, &kp_rogue, &prng, &trace, &counters);
    try simulate_snapshots(Suite, allocator, &prng, &trace, &counters);
    try simulate_attestations(&prng, &trace, &counters);

    counters.trace_hash = trace.final();
    assert(counters.forged_snapshots_accepted == 0);
    assert(counters.forged_attestations_accepted == 0);
    assert(counters.tampered_handshakes_established == 0);
    return counters;
}

test "pq_fullstack_dst: all 3 PQ suites x 8 seeds invariants and determinism" {
    const suites = .{
        scheme.Cnsa2Suite,
        scheme.HybridCnsa2Suite,
        scheme.FastPqSuite,
    };
    var suite_hashes: [3][32]u8 = undefined;

    inline for (suites, 0..) |Suite, suite_idx| {
        const base_seed: u64 = 0x5051_0000 + @as(u64, suite_idx) * 0x100;
        var prev_hash: [32]u8 = @splat(0);

        for (0..seeds_per_suite) |offset| {
            const seed = base_seed + offset;
            const res = try run_suite_seed(Suite, testing.allocator, seed);
            try testing.expectEqual(@as(u32, 0), res.forged_snapshots_accepted);
            try testing.expectEqual(@as(u32, 0), res.forged_attestations_accepted);
            try testing.expectEqual(@as(u32, 0), res.tampered_handshakes_established);
            try testing.expect(res.honest_handshakes_established >= 1);
            try testing.expect(res.tampered_handshakes_rejected >= 2);
            try testing.expect(res.honest_snapshots_loaded >= 2);
            try testing.expect(res.forged_snapshots_rejected >= 5);
            try testing.expect(res.lms_rollbacks_rejected >= 1);
            try testing.expect(res.lms_exhaustions_caught >= 1);
            try testing.expect(res.honest_quorums_accepted >= 3);
            try testing.expect(res.forged_attestations_rejected >= 6);

            if (offset > 0) {
                try testing.expect(!std.mem.eql(u8, &prev_hash, &res.trace_hash));
            }
            prev_hash = res.trace_hash;
            if (offset == 0) {
                suite_hashes[suite_idx] = res.trace_hash;
                // Determinism check: repeating the exact same seed yields bit-identical trace_hash.
                const replay = try run_suite_seed(Suite, testing.allocator, seed);
                try testing.expectEqual(res.trace_hash, replay.trace_hash);
            }
        }
    }

    try testing.expect(!std.mem.eql(u8, &suite_hashes[0], &suite_hashes[1]));
    try testing.expect(!std.mem.eql(u8, &suite_hashes[1], &suite_hashes[2]));
    try testing.expect(!std.mem.eql(u8, &suite_hashes[0], &suite_hashes[2]));
}
