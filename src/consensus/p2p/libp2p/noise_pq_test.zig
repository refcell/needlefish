//! Adversarial and agility test suite for PQ-hybrid libp2p Noise XXhfs (`/noise-pq/1.0.0`).
//!
//! Covers:
//!   - Full `noise_pq.Handshake` round trips (derived & explicit ML-DSA-87 seeds)
//!   - Arbitrary fragmentation fuzzing across 64 seeds (1..137 B chunks) + byte fuzzing
//!   - Active MITM tampering at every wire field and inside authenticated hybrid payloads
//!   - Full `Connection` agility matrix (`off | prefer | require`) and MITM downgrade resistance

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const Sha256 = std.crypto.hash.sha2.Sha256;
const X25519 = std.crypto.dh.X25519;
const noise = @import("noise.zig");
const noise_pq = @import("noise_pq.zig");
const pq_identity = @import("pq_identity.zig");
const identity = @import("identity.zig");
const multistream = @import("multistream.zig");
const connection_module = @import("connection.zig");
const peer_id = @import("../peers/peer_id.zig");
const secp256k1 = @import("../peers/secp256k1.zig");
const rpc = @import("../gossip/rpc.zig");
const fuzz = @import("../../../testing/fuzz.zig");
const Prng = @import("../../../testing/prng.zig").Prng;

const Connection = connection_module.Connection;
const PqMode = connection_module.PqMode;
const CloseReason = connection_module.CloseReason;
const PeerId = peer_id.PeerId;

fn make_pq_config(prng: *Prng, explicit_pq_seed: ?pq_identity.Seed) noise_pq.Config {
    var config: noise_pq.Config = .{
        .identity_secret = undefined,
        .pq_identity_seed = explicit_pq_seed,
        .static_seed = undefined,
        .ephemeral_seed = undefined,
        .kem_seed = undefined,
        .encaps_seed = undefined,
    };
    for (0..64) |_| {
        prng.fill(&config.identity_secret);
        secp256k1.validate_secret_key(config.identity_secret) catch continue;
        break;
    }
    prng.fill(&config.static_seed);
    prng.fill(&config.ephemeral_seed);
    prng.fill(&config.kem_seed);
    prng.fill(&config.encaps_seed);
    assert(config.kem_seed.len == noise_pq.kem_seed_length);
    return config;
}

fn expected_peer(secret: identity.SecretKey) !PeerId {
    return peer_id.from_public_key(try secp256k1.public_key(secret));
}

fn expected_pq_key(config: noise_pq.Config) pq_identity.PublicKey {
    const seed = config.pq_identity_seed orelse
        pq_identity.derive_seed_from_secp256k1(config.identity_secret);
    return pq_identity.keypair_from_seed(&seed).public_key;
}

const Tamper = struct {
    /// 1-based handshake message index to mutate (0 = none).
    message: u8 = 0,
    /// Offset within the framed message (including 2-byte length prefix).
    offset: usize = 0,
    /// XOR mask applied at `offset`.
    mask: u8 = 0x01,
    /// Optional second byte override (used to inject non-canonical ML-KEM coefficients >= 3329).
    force_non_canonical_ekem: bool = false,
};

fn run_handshake_chunked(
    initiator: *noise_pq.Handshake,
    responder: *noise_pq.Handshake,
    prng: ?*Prng,
    chunk_max: usize,
    tamper: Tamper,
) noise_pq.Error!void {
    assert(chunk_max >= 1);
    const buffers = testing.allocator.create(struct {
        to_responder: [noise_pq.handshake_output_length_max]u8,
        to_initiator: [noise_pq.handshake_output_length_max]u8,
        output: [noise_pq.handshake_output_length_max]u8,
    }) catch unreachable;
    defer testing.allocator.destroy(buffers);

    _ = try responder.start(&buffers.output);
    const first = try initiator.start(&buffers.output);
    @memcpy(buffers.to_responder[0..first.len], first);
    var pending: []u8 = buffers.to_responder[0..first.len];

    var message: u8 = 1;
    while (pending.len > 0) : (message += 1) {
        assert(message <= 3);
        if (tamper.message == message) apply_tamper(pending, tamper);
        const receiver = if (message % 2 == 1) responder else initiator;
        const next_buf = if (message % 2 == 1) &buffers.to_initiator else &buffers.to_responder;
        var offset: usize = 0;
        var produced: usize = 0;
        while (offset < pending.len) {
            const step_size: usize = if (prng) |p|
                @intCast(p.range(1, chunk_max))
            else
                chunk_max;
            const take = @min(step_size, pending.len - offset);
            const step = try receiver.receive(pending[offset..][0..take], &buffers.output);
            offset += step.consumed;
            @memcpy(next_buf[produced..][0..step.output.len], step.output);
            produced += step.output.len;
        }
        pending = next_buf[0..produced];
    }
}

fn apply_tamper(framed: []u8, tamper: Tamper) void {
    assert(framed.len > noise_pq.prefix_length);
    if (tamper.force_non_canonical_ekem) {
        const ekem_start = noise_pq.prefix_length + noise_pq.key_length;
        assert(framed.len >= ekem_start + 2);
        // 12-bit coefficient 0xfff = 4095 >= q (3329).
        framed[ekem_start] = 0xff;
        framed[ekem_start + 1] = 0x0f;
        return;
    }
    assert(tamper.offset < framed.len);
    framed[tamper.offset] ^= tamper.mask;
}

fn expect_transport_round_trip(
    sender: *noise.Transport,
    receiver: *noise.Transport,
    message: []const u8,
) !void {
    var sealed: [noise.prefix_length + 128 + noise.tag_length]u8 = undefined;
    var opened: [128]u8 = undefined;
    const frame_bytes = try sender.encrypt_frame(message, &sealed);
    try testing.expectEqual(message.len + noise.tag_length + noise.prefix_length, frame_bytes.len);
    const result = (try receiver.decrypt_frame(frame_bytes, &opened)).?;
    try testing.expectEqual(frame_bytes.len, result.consumed);
    try testing.expectEqualSlices(u8, message, result.plaintext);
}

test "noise_pq: initial symmetric state follows Noise spec 5.2 (>32 byte protocol name)" {
    const state = noise_pq.init_symmetric();
    var name_hash: [32]u8 = undefined;
    Sha256.hash(noise_pq.protocol_name, &name_hash, .{});
    try testing.expectEqualSlices(u8, &name_hash, &state.chaining_key);
    var expected_h: [32]u8 = undefined;
    var hasher = Sha256.init(.{});
    hasher.update(&name_hash);
    hasher.update("");
    hasher.final(&expected_h);
    try testing.expectEqualSlices(u8, &expected_h, &state.hash);
    try testing.expect(!state.cipher.has_key);
}

test "noise_pq: full handshake round trip verifies keys, PeerId, and ML-DSA-87 identity" {
    var prng = Prng.init(0x7071_5f31);
    var explicit_seed: pq_identity.Seed = undefined;
    prng.fill(&explicit_seed);

    const initiator_cfg = make_pq_config(&prng, null);
    const responder_cfg = make_pq_config(&prng, explicit_seed);

    const initiator = try testing.allocator.create(noise_pq.Handshake);
    defer testing.allocator.destroy(initiator);
    const responder = try testing.allocator.create(noise_pq.Handshake);
    defer testing.allocator.destroy(responder);

    try initiator.init_in_place(.initiator, initiator_cfg);
    try responder.init_in_place(.responder, responder_cfg);
    try run_handshake_chunked(initiator, responder, null, 9020, .{});

    try testing.expectEqual(noise_pq.State.done, initiator.state);
    try testing.expectEqual(noise_pq.State.done, responder.state);

    var a = initiator.finish();
    var b = responder.finish();
    const exp_resp = try expected_peer(responder_cfg.identity_secret);
    const exp_init = try expected_peer(initiator_cfg.identity_secret);
    try testing.expect(a.transport.remote_peer.eql(&exp_resp));
    try testing.expect(b.transport.remote_peer.eql(&exp_init));
    try testing.expectEqualSlices(
        u8,
        &expected_pq_key(responder_cfg),
        &a.remote_pq_public_key,
    );
    try testing.expectEqualSlices(
        u8,
        &expected_pq_key(initiator_cfg),
        &b.remote_pq_public_key,
    );
    try testing.expectEqualSlices(u8, &a.transport.handshake_hash, &b.transport.handshake_hash);
    try expect_transport_round_trip(&a.transport, &b.transport, "pq hello from initiator");
    try expect_transport_round_trip(&b.transport, &a.transport, "pq hello from responder");
    try expect_transport_round_trip(&a.transport, &b.transport, "");
}

test "noise_pq: arbitrary fragmentation fuzzing across 64 seeds (1..137 byte chunks)" {
    const initiator = try testing.allocator.create(noise_pq.Handshake);
    defer testing.allocator.destroy(initiator);
    const responder = try testing.allocator.create(noise_pq.Handshake);
    defer testing.allocator.destroy(responder);

    for (0..64) |seed| {
        var prng = Prng.init(0x6672_6167 + seed);
        const init_cfg = make_pq_config(&prng, null);
        const resp_cfg = make_pq_config(&prng, null);
        try initiator.init_in_place(.initiator, init_cfg);
        try responder.init_in_place(.responder, resp_cfg);
        try run_handshake_chunked(initiator, responder, &prng, 137, .{});

        var a = initiator.finish();
        var b = responder.finish();
        try testing.expectEqualSlices(u8, &a.transport.handshake_hash, &b.transport.handshake_hash);
        try testing.expectEqualSlices(u8, &a.transport.sender.key, &b.transport.receiver.key);
        try testing.expectEqualSlices(u8, &b.transport.sender.key, &a.transport.receiver.key);
        try testing.expectEqualSlices(u8, &expected_pq_key(resp_cfg), &a.remote_pq_public_key);
        try testing.expectEqualSlices(u8, &expected_pq_key(init_cfg), &b.remote_pq_public_key);
    }
}

test "noise_pq: wire tampering at every critical offset fails authentication" {
    const initiator = try testing.allocator.create(noise_pq.Handshake);
    defer testing.allocator.destroy(initiator);
    const responder = try testing.allocator.create(noise_pq.Handshake);
    defer testing.allocator.destroy(responder);

    const Case = struct { tamper: Tamper, expected: noise_pq.Error };
    const cases = [_]Case{
        // Message 1: X25519 ephemeral key `e`
        .{ .tamper = .{ .message = 1, .offset = 2 }, .expected = error.DecryptFailed },
        // Message 1: valid ML-KEM-1024 `ekem1` rho seed byte (canonical -> transcript mismatch)
        .{ .tamper = .{ .message = 1, .offset = 2 + 32 + 1540 }, .expected = error.DecryptFailed },
        // Message 1: non-canonical ML-KEM-1024 `ekem1` coefficient >= 3329
        .{
            .tamper = .{ .message = 1, .force_non_canonical_ekem = true },
            .expected = error.InvalidPublicKey,
        },
        // Message 2: responder X25519 ephemeral `e`
        .{ .tamper = .{ .message = 2, .offset = 2 + 5 }, .expected = error.DecryptFailed },
        // Message 2: encrypted ML-KEM-1024 ciphertext `ckem1`
        .{ .tamper = .{ .message = 2, .offset = 2 + 32 + 100 }, .expected = error.DecryptFailed },
        // Message 2: encrypted static key `s`
        .{
            .tamper = .{ .message = 2, .offset = 2 + 32 + noise_pq.sealed_kem_ct_length + 4 },
            .expected = error.DecryptFailed,
        },
        // Message 2: encrypted hybrid payload
        .{
            .tamper = .{
                .message = 2,
                .offset = 2 + 32 + noise_pq.sealed_kem_ct_length +
                    noise_pq.sealed_static_length + 8,
            },
            .expected = error.DecryptFailed,
        },
        // Message 3: encrypted initiator static key `s`
        .{ .tamper = .{ .message = 3, .offset = 2 + 10 }, .expected = error.DecryptFailed },
        // Message 3: encrypted initiator hybrid payload
        .{
            .tamper = .{ .message = 3, .offset = 2 + noise_pq.sealed_static_length + 12 },
            .expected = error.DecryptFailed,
        },
    };

    var prng = Prng.init(0x6d69_746d);
    for (cases) |case| {
        try initiator.init_in_place(.initiator, make_pq_config(&prng, null));
        try responder.init_in_place(.responder, make_pq_config(&prng, null));
        const result = run_handshake_chunked(initiator, responder, null, 256, case.tamper);
        try testing.expectError(case.expected, result);
        try testing.expect(
            initiator.state == noise_pq.State.failed or responder.state == noise_pq.State.failed,
        );
    }
}

test "noise_pq: payload rejects classical sig, PQ pk, PQ sig, and transcript forgery" {
    var prng = Prng.init(0x7061_796c);
    const cfg = make_pq_config(&prng, null);
    const static_kp = X25519.KeyPair.generateDeterministic(cfg.static_seed);
    const classical_pub = try secp256k1.public_key(cfg.identity_secret);
    var classical_key_proto: [identity.public_key_protobuf_length]u8 = undefined;
    _ = identity.encode_public_key(&classical_key_proto, classical_pub);

    var classical_msg: [noise.signature_prefix.len + 32]u8 = undefined;
    @memcpy(classical_msg[0..noise.signature_prefix.len], noise.signature_prefix);
    @memcpy(classical_msg[noise.signature_prefix.len..], &static_kp.public_key);
    const classical_sig = try identity.sign(cfg.identity_secret, &classical_msg);

    const pq_seed = pq_identity.derive_seed_from_secp256k1(cfg.identity_secret);
    const pq_kp = pq_identity.keypair_from_seed(&pq_seed);
    var transcript: [32]u8 = undefined;
    prng.fill(&transcript);
    const pq_sig = try pq_identity.sign_static_binding(
        &pq_kp.secret_key,
        static_kp.public_key,
        transcript,
    );

    const scratch = try testing.allocator.alloc(u8, pq_identity.local_payload_length_max);
    defer testing.allocator.free(scratch);
    var verified_pk: pq_identity.PublicKey = undefined;

    // Valid baseline succeeds.
    const encoded = pq_identity.NoisePqHandshakePayload.encode(
        scratch,
        &classical_key_proto,
        classical_sig.slice(),
        &pq_kp.public_key,
        &pq_sig,
    );
    const peer = try pq_identity.NoisePqHandshakePayload.verify(
        encoded,
        static_kp.public_key,
        transcript,
        &verified_pk,
    );
    try testing.expect(peer.eql(&try expected_peer(cfg.identity_secret)));
    try testing.expectEqualSlices(u8, &pq_kp.public_key, &verified_pk);

    // 1. Transcript binding mismatch (valid classical + valid PQ sig, wrong transcript).
    var wrong_transcript = transcript;
    wrong_transcript[0] ^= 0x01;
    try testing.expectError(
        error.InvalidSignature,
        pq_identity.NoisePqHandshakePayload.verify(
            encoded,
            static_kp.public_key,
            wrong_transcript,
            &verified_pk,
        ),
    );

    // 2. Flip 1 bit in classical secp256k1 DER signature.
    var bad_classical_sig = classical_sig;
    bad_classical_sig.bytes[bad_classical_sig.length - 1] ^= 0x01;
    const enc_bad_csig = pq_identity.NoisePqHandshakePayload.encode(
        scratch,
        &classical_key_proto,
        bad_classical_sig.slice(),
        &pq_kp.public_key,
        &pq_sig,
    );
    try testing.expectError(
        error.InvalidSignature,
        pq_identity.NoisePqHandshakePayload.verify(
            enc_bad_csig,
            static_kp.public_key,
            transcript,
            &verified_pk,
        ),
    );

    // 3. Flip 1 bit in ML-DSA-87 public key.
    var bad_pq_pk = pq_kp.public_key;
    bad_pq_pk[100] ^= 0x01;
    const enc_bad_pk = pq_identity.NoisePqHandshakePayload.encode(
        scratch,
        &classical_key_proto,
        classical_sig.slice(),
        &bad_pq_pk,
        &pq_sig,
    );
    try testing.expectError(
        error.InvalidSignature,
        pq_identity.NoisePqHandshakePayload.verify(
            enc_bad_pk,
            static_kp.public_key,
            transcript,
            &verified_pk,
        ),
    );

    // 4. Flip 1 bit in ML-DSA-87 signature.
    var bad_pq_sig = pq_sig;
    bad_pq_sig[200] ^= 0x01;
    const enc_bad_psig = pq_identity.NoisePqHandshakePayload.encode(
        scratch,
        &classical_key_proto,
        classical_sig.slice(),
        &pq_kp.public_key,
        &bad_pq_sig,
    );
    try testing.expectError(
        error.InvalidSignature,
        pq_identity.NoisePqHandshakePayload.verify(
            enc_bad_psig,
            static_kp.public_key,
            transcript,
            &verified_pk,
        ),
    );
}

test "noise_pq: swapped responder static key is rejected with InvalidSignature" {
    var prng = Prng.init(0x7377_6170);
    const initiator = try testing.allocator.create(noise_pq.Handshake);
    defer testing.allocator.destroy(initiator);
    const responder = try testing.allocator.create(noise_pq.Handshake);
    defer testing.allocator.destroy(responder);

    try initiator.init_in_place(.initiator, make_pq_config(&prng, null));
    try responder.init_in_place(.responder, make_pq_config(&prng, null));
    // Classical signature still covers the original static key.
    var other_seed: [X25519.seed_length]u8 = undefined;
    prng.fill(&other_seed);
    responder.static = X25519.KeyPair.generateDeterministic(other_seed);

    try testing.expectError(
        error.InvalidSignature,
        run_handshake_chunked(initiator, responder, null, 1024, .{}),
    );
    try testing.expectEqual(noise_pq.State.failed, initiator.state);
}

fn fuzz_pq_payload(_: void, input: []const u8) anyerror!void {
    const static_pub: [32]u8 = @splat(0x11);
    const transcript: [32]u8 = @splat(0x22);
    var pk: pq_identity.PublicKey = undefined;
    _ = pq_identity.NoisePqHandshakePayload.verify(input, static_pub, transcript, &pk) catch return;
    return error.TestUnexpectedResult;
}

test "noise_pq: fuzz hybrid payload verifier rejects garbage" {
    try fuzz.run_bytes({}, fuzz_pq_payload, .{ .input_size_max = 512, .iterations = 128 });
}

fn fuzz_pq_responder(responder: *noise_pq.Handshake, input: []const u8) anyerror!void {
    var prng = Prng.init(input.len + 1);
    try responder.init_in_place(.responder, make_pq_config(&prng, null));
    const out = testing.allocator.alloc(u8, noise_pq.handshake_output_length_max) catch unreachable;
    defer testing.allocator.free(out);
    _ = try responder.start(out);
    var offset: usize = 0;
    while (offset < input.len) {
        const step = responder.receive(input[offset..], out) catch return;
        try testing.expect(!step.done);
        try testing.expect(step.consumed > 0);
        offset += step.consumed;
    }
}

test "noise_pq: fuzz responder handles arbitrary bytes" {
    const responder = try testing.allocator.create(noise_pq.Handshake);
    defer testing.allocator.destroy(responder);
    try fuzz.run_bytes(responder, fuzz_pq_responder, .{
        .input_size_max = 2048,
        .iterations = 32,
    });
}

// ------------------------------------------------ Connection agility & downgrade resistance

fn conn_config(prng: *Prng, mode: PqMode) connection_module.Config {
    var config: connection_module.Config = .{
        .identity_secret = undefined,
        .static_seed = undefined,
        .ephemeral_seed = undefined,
        .random_seed = prng.int(u64),
        .now_ns = 0,
        .gossip_frame_size_max = 64 * 1024,
        .pq_mode = mode,
        .pq_kem_seed = undefined,
        .pq_encaps_seed = undefined,
    };
    for (0..64) |_| {
        prng.fill(&config.identity_secret);
        secp256k1.validate_secret_key(config.identity_secret) catch continue;
        break;
    }
    prng.fill(&config.static_seed);
    prng.fill(&config.ephemeral_seed);
    prng.fill(&config.pq_kem_seed);
    prng.fill(&config.pq_encaps_seed);
    assert(config.pq_mode == mode);
    return config;
}

fn pump_pair(dialer: *Connection, listener: *Connection, prng: *Prng) !void {
    const scratch = try testing.allocator.alloc(u8, 32 * 1024);
    defer testing.allocator.free(scratch);
    var now_ns: u64 = 0;
    for (0..1024) |_| {
        var moved: usize = 0;
        for ([_]struct { from: *Connection, to: *Connection }{
            .{ .from = dialer, .to = listener },
            .{ .from = listener, .to = dialer },
        }) |dir| {
            const bytes = dir.from.flush(scratch);
            if (bytes.len == 0) continue;
            moved += bytes.len;
            var offset: usize = 0;
            while (offset < bytes.len) {
                now_ns += std.time.ns_per_ms;
                const chunk: usize = @intCast(prng.range(1, 512));
                const take = @min(chunk, bytes.len - offset);
                _ = dir.to.receive(bytes[offset..][0..take], now_ns) catch break;
                offset += take;
            }
        }
        if (moved == 0) return;
    }
    return error.PumpDidNotSettle;
}

fn run_agility_case(
    prng: *Prng,
    dialer_mode: PqMode,
    listener_mode: PqMode,
    expect_ok: bool,
    expect_pq: bool,
) !void {
    const d_cfg = conn_config(prng, dialer_mode);
    const l_cfg = conn_config(prng, listener_mode);
    var dialer = try Connection.init(testing.allocator, .dialer, d_cfg);
    defer dialer.deinit();
    var listener = try Connection.init(testing.allocator, .listener, l_cfg);
    defer listener.deinit();

    try pump_pair(&dialer, &listener, prng);

    if (expect_ok) {
        try testing.expect(dialer.is_established());
        try testing.expect(listener.is_established());
        try testing.expectEqual(expect_pq, dialer.is_post_quantum());
        try testing.expectEqual(expect_pq, listener.is_post_quantum());
        if (expect_pq) {
            const d_seed = pq_identity.derive_seed_from_secp256k1(d_cfg.identity_secret);
            const l_seed = pq_identity.derive_seed_from_secp256k1(l_cfg.identity_secret);
            try testing.expectEqualSlices(
                u8,
                &pq_identity.keypair_from_seed(&l_seed).public_key,
                &dialer.remote_pq_public_key().?,
            );
            try testing.expectEqualSlices(
                u8,
                &pq_identity.keypair_from_seed(&d_seed).public_key,
                &listener.remote_pq_public_key().?,
            );
        } else {
            try testing.expect(dialer.remote_pq_public_key() == null);
            try testing.expect(listener.remote_pq_public_key() == null);
        }
        // Verify gossip frame actually flows over the negotiated channel.
        var hdr: [rpc.varint_length_max]u8 = undefined;
        const prefix = rpc.frame_header(&hdr, 4);
        var frame: [rpc.varint_length_max + 4]u8 = undefined;
        @memcpy(frame[0..prefix.len], prefix);
        @memcpy(frame[prefix.len..][0..4], "ping");
        try dialer.send_gossip(frame[0 .. prefix.len + 4]);
        try pump_pair(&dialer, &listener, prng);
        var saw_gossip = false;
        while (listener.pop_event()) |ev| {
            if (ev == .gossip_frame) saw_gossip = std.mem.eql(u8, ev.gossip_frame, "ping");
        }
        try testing.expect(saw_gossip);
    } else {
        try testing.expect(!dialer.is_established());
        try testing.expect(!listener.is_established());
        try testing.expectEqual(CloseReason.negotiation_failed, dialer.closed_reason().?);
    }
}

test "noise_pq: Connection agility matrix and zero silent downgrade" {
    var prng = Prng.init(0x6167_696c);
    try run_agility_case(&prng, .prefer, .prefer, true, true);
    try run_agility_case(&prng, .require, .require, true, true);
    try run_agility_case(&prng, .prefer, .require, true, true);
    try run_agility_case(&prng, .require, .prefer, true, true);
    try run_agility_case(&prng, .prefer, .off, true, false);
    try run_agility_case(&prng, .off, .prefer, true, false);
    try run_agility_case(&prng, .require, .off, false, false);
    try run_agility_case(&prng, .off, .require, false, false);
}

test "noise_pq: active MITM stripping /noise-pq/1.0.0 with na fails require dialer" {
    var prng = Prng.init(0x646f_776e);
    var dialer = try Connection.init(testing.allocator, .dialer, conn_config(&prng, .require));
    defer dialer.deinit();

    // MITM answers /multistream/1.0.0 header, then rejects /noise-pq/1.0.0 with "na".
    var mitm_out: [4 * multistream.frame_length_max]u8 = undefined;
    const h = multistream.encode(&mitm_out, multistream.header);
    const na = multistream.encode(mitm_out[h.len..], multistream.not_available);
    const total = h.len + na.len;

    var flush_buf: [4 * multistream.frame_length_max]u8 = undefined;
    const proposal = dialer.flush(&flush_buf);
    try testing.expect(std.mem.indexOf(u8, proposal, noise_pq.protocol_id) != null);

    try testing.expectError(error.Closed, dialer.receive(mitm_out[0..total], 1));
    try testing.expectEqual(CloseReason.negotiation_failed, dialer.closed_reason().?);
    try testing.expect(!dialer.is_established());
    try testing.expect(!dialer.is_post_quantum());
}
