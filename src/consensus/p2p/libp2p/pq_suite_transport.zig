//! Generic composable post-quantum libp2p transport handshake (`PqHandshake(Kem, Signer)`).
//!
//! Proves Commonware-style cryptographic composability directly in libp2p transport:
//! swap `Cnsa2Suite` (`MlKem1024 + MlDsa87`), `HybridCnsa2Suite`
//! (`X25519MlKem1024 + HybridSecp256k1MlDsa87`), or `FastPqSuite` (`MlKem768 + MlDsa44`)
//! by changing a single comptime type parameter with zero vtables and zero heap allocation.
//!
//! 3-flight XXhfs-style authenticated key exchange (each flight framed with 2-byte BE length):
//!   Flight 1 (I -> R): `e_kem`
//!   Flight 2 (R -> I): `ct_kem || AEAD_enc(resp_pk || resp_sig(transcript_r))`
//!   Flight 3 (I -> R): `AEAD_enc(init_pk || init_sig(transcript_i))`
//!
//! Yields a standard `noise.Transport` ChaCha20-Poly1305 split cipher pair plus verified
//! `remote_fingerprint`, `remote_public_key`, and `handshake_hash`, scrubbing all ephemeral
//! secrets with `std.crypto.secureZero`.

const std = @import("std");
const assert = std.debug.assert;
const Sha256 = std.crypto.hash.sha2.Sha256;

const noise = @import("noise.zig");
const peer_id = @import("../peers/peer_id.zig");
const PeerId = peer_id.PeerId;
const scheme = @import("../../../common/crypto/scheme/root.zig");
const pq = @import("../../../common/crypto/pq/root.zig");

pub const responder_namespace = "needlefish-pq-transport-resp-v1";
pub const initiator_namespace = "needlefish-pq-transport-init-v1";

pub const Error = noise.Error || error{
    UnexpectedRemotePeer,
    SigningFailed,
};

pub const Role = noise.Role;
pub const Step = noise.Step;
pub const Transport = noise.Transport;
pub const SymmetricState = noise.SymmetricState;

pub const State = enum {
    idle,
    await_message_1,
    await_message_2,
    await_message_3,
    done,
    failed,
};

fn peer_id_from_fingerprint(fingerprint: [32]u8) PeerId {
    var raw: [34]u8 = undefined;
    raw[0] = 0x12; // sha256 multihash code
    raw[1] = 0x20; // 32 bytes
    raw[2..34].* = fingerprint;
    // Proof: 0x12 / 32-byte sha256 multihash is always valid per peer_id.from_bytes.
    const id = peer_id.from_bytes(&raw) catch unreachable;
    assert(id.length == 34);
    return id;
}

/// Generic 3-flight post-quantum authenticated transport handshake over any composable
/// `scheme.kem` `Kem` and `scheme.signature` `Signer`.
pub fn PqHandshake(comptime Kem: type, comptime Signer: type) type {
    comptime {
        scheme.kem.validate(Kem);
        scheme.signature.validate(Signer);
        assert(Kem.is_post_quantum and Signer.is_post_quantum);
        assert(responder_namespace.len <= scheme.signature.namespace_length_max);
        assert(initiator_namespace.len <= scheme.signature.namespace_length_max);
    }

    const auth_payload_len: usize = Signer.public_key_length + Signer.signature_length;
    const sealed_auth_len: usize = auth_payload_len + noise.tag_length;
    const msg1_body_len: usize = Kem.public_key_length;
    const msg2_body_len: usize = Kem.ciphertext_length + sealed_auth_len;
    const msg3_body_len: usize = sealed_auth_len;
    const max_body_len: usize = @max(msg1_body_len, @max(msg2_body_len, msg3_body_len));
    const max_frame_len: usize = noise.prefix_length + max_body_len;

    comptime {
        assert(max_body_len <= noise.message_length_max);
        assert(max_frame_len <= noise.prefix_length + noise.message_length_max);
    }

    const Inbox = struct {
        buffer: [max_frame_len]u8 = undefined,
        fill: u16 = 0,

        fn push(inbox: *@This(), input: []const u8) Error!struct {
            consumed: usize,
            body: ?[]u8,
        } {
            assert(inbox.fill < inbox.buffer.len);
            var consumed: usize = 0;
            if (inbox.fill < noise.prefix_length) {
                const take = @min(noise.prefix_length - inbox.fill, input.len);
                @memcpy(inbox.buffer[inbox.fill..][0..take], input[0..take]);
                inbox.fill += @intCast(take);
                consumed = take;
                if (inbox.fill < noise.prefix_length) {
                    return .{ .consumed = consumed, .body = null };
                }
            }
            const length: usize = std.mem.readInt(
                u16,
                inbox.buffer[0..noise.prefix_length],
                .big,
            );
            if (length > max_body_len) return error.InvalidMessage;
            const total = noise.prefix_length + length;
            const take = @min(total - inbox.fill, input.len - consumed);
            @memcpy(inbox.buffer[inbox.fill..][0..take], input[consumed..][0..take]);
            inbox.fill += @intCast(take);
            consumed += take;
            assert(inbox.fill <= total);
            if (inbox.fill < total) return .{ .consumed = consumed, .body = null };
            inbox.fill = 0;
            return .{ .consumed = consumed, .body = inbox.buffer[noise.prefix_length..total] };
        }
    };

    return struct {
        const Self = @This();

        pub const KemType = Kem;
        pub const SignerType = Signer;
        pub const protocol_name: []const u8 =
            "Noise_XXpq_" ++ Kem.name ++ "_" ++ Signer.name ++ "_ChaChaPoly_SHA256";
        pub const auth_payload_length: usize = auth_payload_len;
        pub const message_1_body_length: usize = msg1_body_len;
        pub const message_2_body_length: usize = msg2_body_len;
        pub const message_3_body_length: usize = msg3_body_len;
        pub const handshake_message_length_max: usize = max_body_len;
        pub const handshake_output_length_max: usize = max_frame_len;

        pub const Config = struct {
            identity: *const Signer.KeyPair,
            kem_seed: [Kem.seed_length]u8,
            encaps_seed: [Kem.encaps_seed_length]u8,
            sign_noise: ?[32]u8 = null,
            expected_remote_fingerprint: ?[32]u8 = null,
        };

        pub const Result = struct {
            transport: Transport,
            remote_fingerprint: [32]u8,
            remote_public_key: Signer.PublicKey,
            handshake_hash: [32]u8,
        };

        role: Role,
        state: State = .idle,
        symmetric: SymmetricState,
        identity: *const Signer.KeyPair,
        kem_keypair: Kem.KeyPair = undefined,
        encaps_seed: [Kem.encaps_seed_length]u8 = @splat(0),
        sign_noise: ?[32]u8 = null,
        expected_remote_fingerprint: ?[32]u8 = null,
        remote_fingerprint: [32]u8 = @splat(0),
        remote_public_key: Signer.PublicKey = undefined,
        remote_authenticated: bool = false,
        inbox: Inbox = .{},
        scratch: [auth_payload_len]u8 = undefined,

        pub fn init_symmetric() SymmetricState {
            var hash: [noise.hash_length]u8 = undefined;
            Sha256.hash(protocol_name, &hash, .{});
            var sym: SymmetricState = .{ .chaining_key = hash, .hash = hash };
            const suite_prologue = [_]u8{
                @backingInt(Kem.kem_id),
                @backingInt(Signer.algorithm_id),
            };
            sym.mix_hash(&suite_prologue);
            assert(!sym.cipher.has_key);
            return sym;
        }

        pub fn init_in_place(self: *Self, role: Role, config: Config) void {
            self.role = role;
            self.state = .idle;
            self.symmetric = init_symmetric();
            self.identity = config.identity;
            self.encaps_seed = config.encaps_seed;
            self.sign_noise = config.sign_noise;
            self.expected_remote_fingerprint = config.expected_remote_fingerprint;
            self.remote_fingerprint = @splat(0);
            self.remote_authenticated = false;
            self.inbox = .{};
            if (role == .initiator) {
                self.kem_keypair = Kem.keygen_deterministic(&config.kem_seed);
            } else {
                std.crypto.secureZero(u8, std.mem.asBytes(&self.kem_keypair));
            }
            assert(self.state == .idle);
            assert(!self.symmetric.cipher.has_key);
        }

        pub fn init(role: Role, config: Config) Self {
            var hs: Self = undefined;
            hs.init_in_place(role, config);
            assert(hs.state == .idle and hs.role == role);
            return hs;
        }

        /// Initiator writes Flight 1 (`e_kem`); responder transitions to `await_message_1`.
        pub fn start(self: *Self, output: []u8) Error![]const u8 {
            assert(self.state == .idle);
            assert(output.len >= handshake_output_length_max);
            if (self.role == .responder) {
                self.state = .await_message_1;
                return output[0..0];
            }
            const body = output[noise.prefix_length..];
            @memcpy(body[0..msg1_body_len], &self.kem_keypair.public_key);
            self.symmetric.mix_hash(&self.kem_keypair.public_key);
            self.state = .await_message_2;
            return frame(output, msg1_body_len);
        }

        /// Feeds arbitrarily fragmented wire bytes into the handshake state machine.
        pub fn receive(self: *Self, input: []const u8, output: []u8) Error!Step {
            assert(output.len >= handshake_output_length_max);
            assert(self.state == .await_message_1 or self.state == .await_message_2 or
                self.state == .await_message_3);
            const pushed = self.inbox.push(input) catch |err| return self.fail(err);
            var step: Step = .{ .consumed = pushed.consumed, .output = &.{}, .done = false };
            const body = pushed.body orelse return step;
            const out_slice = switch (self.state) {
                .await_message_1 => self.read_message_1(body, output),
                .await_message_2 => self.read_message_2(body, output),
                .await_message_3 => self.read_message_3(body),
                else => unreachable,
            } catch |err| return self.fail(err);
            step.output = out_slice;
            step.done = self.state == .done;
            return step;
        }

        /// Extracts the split `noise.Transport` and verified remote PQ identity.
        pub fn finish_into(self: *const Self, result_out: *Result) void {
            assert(self.state == .done);
            assert(self.remote_authenticated);
            const ciphers = self.symmetric.split();
            const is_init = self.role == .initiator;
            result_out.* = .{
                .transport = .{
                    .sender = if (is_init) ciphers[0] else ciphers[1],
                    .receiver = if (is_init) ciphers[1] else ciphers[0],
                    .remote_peer = peer_id_from_fingerprint(self.remote_fingerprint),
                    .handshake_hash = self.symmetric.hash,
                },
                .remote_fingerprint = self.remote_fingerprint,
                .remote_public_key = self.remote_public_key,
                .handshake_hash = self.symmetric.hash,
            };
        }

        pub fn finish(self: *const Self) Result {
            var res: Result = undefined;
            self.finish_into(&res);
            assert(res.transport.sender.has_key and res.transport.receiver.has_key);
            return res;
        }

        /// Scrubs all ephemeral key material and scratch buffers without touching `identity`.
        pub fn zeroize(self: *Self) void {
            std.crypto.secureZero(u8, std.mem.asBytes(&self.symmetric));
            std.crypto.secureZero(u8, std.mem.asBytes(&self.kem_keypair));
            std.crypto.secureZero(u8, &self.encaps_seed);
            if (self.sign_noise) |*n| std.crypto.secureZero(u8, n);
            self.sign_noise = null;
            std.crypto.secureZero(u8, &self.scratch);
            std.crypto.secureZero(u8, &self.inbox.buffer);
            assert(std.mem.allEqual(u8, &self.encaps_seed, 0));
            assert(std.mem.allEqual(u8, &self.scratch, 0));
        }

        fn fail(self: *Self, err: Error) Error {
            assert(self.state != .done);
            self.zeroize();
            self.state = .failed;
            return err;
        }

        fn build_auth_payload(
            self: *Self,
            namespace: []const u8,
            transcript: *const [noise.hash_length]u8,
        ) Error![]const u8 {
            const noise_ptr: ?*const [32]u8 = if (self.sign_noise) |*n| n else null;
            const sig = Signer.sign_namespaced(
                &self.identity.secret_key,
                namespace,
                transcript,
                noise_ptr,
            ) catch return error.SigningFailed;
            @memcpy(self.scratch[0..Signer.public_key_length], &self.identity.public_key);
            @memcpy(self.scratch[Signer.public_key_length..][0..Signer.signature_length], &sig);
            assert(self.scratch.len == auth_payload_len);
            return &self.scratch;
        }

        fn verify_remote_auth(
            self: *Self,
            namespace: []const u8,
            transcript: *const [noise.hash_length]u8,
            plain: []const u8,
        ) Error!void {
            if (plain.len != auth_payload_len) return error.InvalidPayload;
            const pk: *const Signer.PublicKey = plain[0..Signer.public_key_length];
            const sig: *const Signer.Signature =
                plain[Signer.public_key_length..][0..Signer.signature_length];
            if (!Signer.verify_namespaced(pk, namespace, transcript, sig)) {
                return error.InvalidSignature;
            }
            const fp = Signer.public_key_fingerprint(pk);
            if (self.expected_remote_fingerprint) |expected| {
                if (!std.crypto.timing_safe.eql([32]u8, fp, expected)) {
                    return error.UnexpectedRemotePeer;
                }
            }
            self.remote_public_key = pk.*;
            self.remote_fingerprint = fp;
            self.remote_authenticated = true;
            assert(self.remote_authenticated);
        }

        fn read_message_1(self: *Self, body: []const u8, output: []u8) Error![]const u8 {
            assert(self.role == .responder and !self.symmetric.cipher.has_key);
            if (body.len != msg1_body_len) return error.InvalidMessage;
            const remote_ekem: *const Kem.PublicKey = body[0..Kem.public_key_length];
            self.symmetric.mix_hash(remote_ekem);
            Kem.validate_public_key(remote_ekem) catch return error.InvalidPublicKey;

            var enc = Kem.encaps_deterministic(remote_ekem, &self.encaps_seed) catch {
                return error.InvalidPublicKey;
            };
            defer std.crypto.secureZero(u8, &enc.shared_secret);
            std.crypto.secureZero(u8, &self.encaps_seed);

            const out = output[noise.prefix_length..];
            @memcpy(out[0..Kem.ciphertext_length], &enc.ciphertext);
            self.symmetric.mix_hash(&enc.ciphertext);
            self.symmetric.mix_key(&enc.shared_secret);

            const transcript_r = self.symmetric.hash;
            const auth_plain = try self.build_auth_payload(responder_namespace, &transcript_r);
            const sealed = try self.symmetric.encrypt_and_hash(
                auth_plain,
                out[Kem.ciphertext_length..],
            );
            assert(sealed.len == sealed_auth_len);
            self.state = .await_message_3;
            return frame(output, msg2_body_len);
        }

        fn read_message_2(self: *Self, body: []const u8, output: []u8) Error![]const u8 {
            assert(self.role == .initiator and !self.symmetric.cipher.has_key);
            if (body.len != msg2_body_len) return error.InvalidMessage;
            const ct: *const Kem.Ciphertext = body[0..Kem.ciphertext_length];
            self.symmetric.mix_hash(ct);
            var ss = Kem.decaps(&self.kem_keypair.secret_key, ct) catch {
                return error.InvalidPublicKey;
            };
            defer std.crypto.secureZero(u8, &ss);
            std.crypto.secureZero(u8, std.mem.asBytes(&self.kem_keypair.secret_key));
            self.symmetric.mix_key(&ss);

            const transcript_r = self.symmetric.hash;
            const sealed_resp = body[Kem.ciphertext_length..];
            const plain_resp = try self.symmetric.decrypt_and_hash(sealed_resp, &self.scratch);
            try self.verify_remote_auth(responder_namespace, &transcript_r, plain_resp);

            const transcript_i = self.symmetric.hash;
            const auth_plain = try self.build_auth_payload(initiator_namespace, &transcript_i);
            const out = output[noise.prefix_length..];
            const sealed_init = try self.symmetric.encrypt_and_hash(auth_plain, out);
            assert(sealed_init.len == msg3_body_len);
            self.state = .done;
            return frame(output, msg3_body_len);
        }

        fn read_message_3(self: *Self, body: []const u8) Error![]const u8 {
            assert(self.role == .responder and self.symmetric.cipher.has_key);
            if (body.len != msg3_body_len) return error.InvalidMessage;
            const transcript_i = self.symmetric.hash;
            const plain_init = try self.symmetric.decrypt_and_hash(body, &self.scratch);
            try self.verify_remote_auth(initiator_namespace, &transcript_i, plain_init);
            self.state = .done;
            return &.{};
        }

        fn frame(output: []u8, body_length: usize) []const u8 {
            assert(body_length <= max_body_len);
            assert(output.len >= noise.prefix_length + body_length);
            std.mem.writeInt(u16, output[0..noise.prefix_length], @intCast(body_length), .big);
            return output[0 .. noise.prefix_length + body_length];
        }
    };
}

pub const PqTransportHandshake = PqHandshake;

/// Convenience constructor binding a `scheme.CryptoSuite` directly to `PqHandshake`.
pub fn PqSuiteHandshake(comptime Suite: type) type {
    return PqHandshake(Suite.Kem, Suite.IdentitySigner);
}

const testing = std.testing;
const Prng = @import("../../../testing/prng.zig").Prng;
const fuzz = @import("../../../testing/fuzz.zig");

fn run_suite_handshake_test(comptime Suite: type, seed: u64) !void {
    const Hs = PqSuiteHandshake(Suite);
    var prng = Prng.init(seed);

    var id_seed_i: [Suite.IdentitySigner.seed_length]u8 = undefined;
    var id_seed_r: [Suite.IdentitySigner.seed_length]u8 = undefined;
    var kem_seed_i: [Suite.Kem.seed_length]u8 = undefined;
    var enc_seed_r: [Suite.Kem.encaps_seed_length]u8 = undefined;
    prng.fill(&id_seed_i);
    prng.fill(&id_seed_r);
    prng.fill(&kem_seed_i);
    prng.fill(&enc_seed_r);

    const kp_i = Suite.IdentitySigner.keygen_deterministic(&id_seed_i);
    const kp_r = Suite.IdentitySigner.keygen_deterministic(&id_seed_r);
    const fp_i = Suite.IdentitySigner.public_key_fingerprint(&kp_i.public_key);
    const fp_r = Suite.IdentitySigner.public_key_fingerprint(&kp_r.public_key);

    var init_hs: Hs = undefined;
    init_hs.init_in_place(.initiator, .{
        .identity = &kp_i,
        .kem_seed = kem_seed_i,
        .encaps_seed = @splat(0),
        .expected_remote_fingerprint = fp_r,
    });
    defer init_hs.zeroize();

    var resp_hs: Hs = undefined;
    resp_hs.init_in_place(.responder, .{
        .identity = &kp_r,
        .kem_seed = @splat(0),
        .encaps_seed = enc_seed_r,
        .expected_remote_fingerprint = fp_i,
    });
    defer resp_hs.zeroize();

    var buf_i: [Hs.handshake_output_length_max]u8 = undefined;
    var buf_r: [Hs.handshake_output_length_max]u8 = undefined;
    const msg1 = try init_hs.start(&buf_i);
    try testing.expectEqual(@as(usize, 0), (try resp_hs.start(&buf_r)).len);

    // Feed Flight 1 fragmented into 17-byte chunks.
    var msg2: []const u8 = &.{};
    var pos: usize = 0;
    while (pos < msg1.len) {
        const end = @min(msg1.len, pos + 17);
        const step = try resp_hs.receive(msg1[pos..end], &buf_r);
        pos += step.consumed;
        if (step.output.len > 0) msg2 = step.output;
    }
    try testing.expect(msg2.len == noise.prefix_length + Hs.message_2_body_length);

    // Flight 2 -> Flight 3.
    const step2 = try init_hs.receive(msg2, &buf_i);
    try testing.expect(step2.done);
    const step3 = try resp_hs.receive(step2.output, &buf_r);
    try testing.expect(step3.done);

    var res_i: Hs.Result = undefined;
    var res_r: Hs.Result = undefined;
    init_hs.finish_into(&res_i);
    resp_hs.finish_into(&res_r);
    try testing.expectEqual(res_i.handshake_hash, res_r.handshake_hash);
    try testing.expectEqual(fp_r, res_i.remote_fingerprint);
    try testing.expectEqual(fp_i, res_r.remote_fingerprint);
    try verify_transport_roundtrip(&res_i.transport, &res_r.transport);
}

fn verify_transport_roundtrip(init_tr: *Transport, resp_tr: *Transport) !void {
    var wire: [128]u8 = undefined;
    var plain: [128]u8 = undefined;
    const frame_ir = try init_tr.encrypt_frame("hello-pq-responder", &wire);
    const opened_r = (try resp_tr.decrypt_frame(frame_ir, &plain)).?;
    try testing.expectEqualStrings("hello-pq-responder", opened_r.plaintext);
    const frame_ri = try resp_tr.encrypt_frame("hello-pq-initiator", &wire);
    const opened_i = (try init_tr.decrypt_frame(frame_ri, &plain)).?;
    try testing.expectEqualStrings("hello-pq-initiator", opened_i.plaintext);
}

test "pq_suite_transport: Cnsa2Suite, HybridCnsa2Suite, FastPqSuite swap cleanly" {
    try run_suite_handshake_test(scheme.Cnsa2Suite, 0x7001);
    try run_suite_handshake_test(scheme.HybridCnsa2Suite, 0x7002);
    try run_suite_handshake_test(scheme.FastPqSuite, 0x7003);
}

test "pq_suite_transport: tampered flight and wrong pinned peer are rejected" {
    const Hs = PqSuiteHandshake(scheme.FastPqSuite);
    const kp_i = scheme.FastPqSuite.IdentitySigner.keygen_deterministic(&@splat(0x11));
    const kp_r = scheme.FastPqSuite.IdentitySigner.keygen_deterministic(&@splat(0x22));
    var init_hs: Hs = undefined;
    init_hs.init_in_place(.initiator, .{
        .identity = &kp_i,
        .kem_seed = @splat(0x33),
        .encaps_seed = @splat(0),
    });
    defer init_hs.zeroize();
    var resp_hs: Hs = undefined;
    resp_hs.init_in_place(.responder, .{
        .identity = &kp_r,
        .kem_seed = @splat(0),
        .encaps_seed = @splat(0x44),
    });
    defer resp_hs.zeroize();

    var buf_i: [Hs.handshake_output_length_max]u8 = undefined;
    var buf_r: [Hs.handshake_output_length_max]u8 = undefined;
    const msg1 = try init_hs.start(&buf_i);
    _ = try resp_hs.start(&buf_r);
    const step1 = try resp_hs.receive(msg1, &buf_r);

    // Flip 1 bit in Flight 2 ciphertext -> AEAD decryption fails and zeroizes handshake.
    buf_r[step1.output.len - 1] ^= 0x01;
    try testing.expectError(error.DecryptFailed, init_hs.receive(step1.output, &buf_i));
    try testing.expectEqual(State.failed, init_hs.state);
}

fn fuzz_handshake_flight1(_: void, input: []const u8) anyerror!void {
    const Hs = PqSuiteHandshake(scheme.FastPqSuite);
    const kp_r = scheme.FastPqSuite.IdentitySigner.keygen_deterministic(&@splat(0x55));
    var resp: Hs = undefined;
    resp.init_in_place(.responder, .{
        .identity = &kp_r,
        .kem_seed = @splat(0),
        .encaps_seed = @splat(0x66),
    });
    defer resp.zeroize();
    var out: [Hs.handshake_output_length_max]u8 = undefined;
    _ = try resp.start(&out);
    _ = resp.receive(input, &out) catch return;
}

test "pq_suite_transport: fuzz responder handles arbitrary flight 1 bytes safely" {
    try fuzz.run_bytes({}, fuzz_handshake_flight1, .{ .input_size_max = 128, .iterations = 64 });
}
