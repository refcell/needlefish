//! Post-quantum hybrid Noise secure channel for libp2p (`/noise-pq/1.0.0`):
//! `Noise_XXhfs_25519+MLKEM1024_ChaChaPoly_SHA256` with empty prologue and CNSA 2.0
//! hybrid authentication (secp256k1 + ML-DSA-87).
//!
//! Handshake pattern (Noise XXhfs with ephemeral ML-KEM-1024 + X25519):
//!   -> e, ekem1                             (payload empty, 1600 B body)
//!   <- e, ee, ckem1, skem1, s, es           (payload: responder hybrid identity)
//!   -> s, se                                (payload: initiator hybrid identity)
//!
//! Every handshake and transport message is framed by a 2-byte big-endian length.
//! `Handshake` is an IO-free state machine: all key material and seeds are injected, so
//! deterministic simulation reproduces every byte. After completion `finish` yields the
//! standard `noise.Transport` cipher pair plus the authenticated ML-DSA-87 `PublicKey`.

const std = @import("std");
const assert = std.debug.assert;
const X25519 = std.crypto.dh.X25519;
const Sha256 = std.crypto.hash.sha2.Sha256;
const pq = @import("../../../common/crypto/pq/root.zig");
const identity = @import("identity.zig");
const pq_identity = @import("pq_identity.zig");
const noise = @import("noise.zig");
const peer_id = @import("../peers/peer_id.zig");
const secp256k1 = @import("../peers/secp256k1.zig");

const PeerId = peer_id.PeerId;
const MlKem1024 = pq.MlKem1024;

pub const protocol_id = "/noise-pq/1.0.0";
pub const protocol_name = "Noise_XXhfs_25519+MLKEM1024_ChaChaPoly_SHA256";

pub const key_length = noise.key_length;
pub const hash_length = noise.hash_length;
pub const tag_length = noise.tag_length;
pub const prefix_length = noise.prefix_length;

pub const kem_public_key_length = MlKem1024.public_key_length;
pub const kem_secret_key_length = MlKem1024.secret_key_length;
pub const kem_ciphertext_length = MlKem1024.ciphertext_length;
pub const kem_shared_secret_length = MlKem1024.shared_secret_length;
pub const kem_seed_length = MlKem1024.seed_length;
pub const kem_encaps_seed_length = MlKem1024.encaps_seed_length;

pub const message_1_body_length = key_length + kem_public_key_length;
pub const sealed_kem_ct_length = kem_ciphertext_length + tag_length;
pub const sealed_static_length = key_length + tag_length;
pub const local_payload_length_max = pq_identity.local_payload_length_max;

/// Maximum remote handshake body accepted (Message 2 plus room for optional extensions).
pub const handshake_message_length_max = 12 * 1024;

/// Output buffer `start` and `receive` need: Message 2 is the largest we send.
pub const handshake_output_length_max =
    prefix_length + key_length + sealed_kem_ct_length + sealed_static_length +
    local_payload_length_max + tag_length;

pub const Error = noise.Error;
pub const Role = noise.Role;
pub const Step = noise.Step;
pub const Transport = noise.Transport;
pub const CipherState = noise.CipherState;
pub const SymmetricState = noise.SymmetricState;

comptime {
    assert(protocol_name.len == 45);
    assert(protocol_name.len > hash_length);
    assert(message_1_body_length == 1600);
    assert(sealed_kem_ct_length == 1584);
    assert(sealed_static_length == 48);
    assert(handshake_output_length_max == 9020);
    assert(handshake_output_length_max <= handshake_message_length_max);
    assert(handshake_message_length_max <= noise.message_length_max);
}

pub const Config = struct {
    /// Classical libp2p identity (secp256k1) secret key.
    identity_secret: identity.SecretKey,
    /// Precomputed independent ML-DSA-87 identity keypair (never derived from secp256k1).
    pq_keypair: *const pq_identity.KeyPair,
    /// Seed of the X25519 static key.
    static_seed: [X25519.seed_length]u8,
    /// Seed of the X25519 ephemeral key (must be fresh randomness per handshake).
    ephemeral_seed: [X25519.seed_length]u8,
    /// Seed of the ephemeral ML-KEM-1024 keypair (initiator; fresh per handshake).
    kem_seed: [kem_seed_length]u8,
    /// Seed for ML-KEM-1024 encapsulation (responder; fresh per handshake).
    encaps_seed: [kem_encaps_seed_length]u8,
};

pub const Result = struct {
    transport: noise.Transport,
    remote_pq_public_key: pq_identity.PublicKey,
};

pub const State = enum {
    idle,
    await_message_1,
    await_message_2,
    await_message_3,
    done,
    failed,
};

/// `InitializeSymmetric(protocol_name)` per Noise spec §5.2 when `protocol_name.len > 32`,
/// followed by `MixHash("")` for the empty prologue.
pub fn init_symmetric() SymmetricState {
    assert(protocol_name.len > hash_length);
    var hash: [hash_length]u8 = undefined;
    Sha256.hash(protocol_name, &hash, .{});
    var state: SymmetricState = .{ .chaining_key = hash, .hash = hash };
    state.mix_hash("");
    assert(!state.cipher.has_key);
    return state;
}

/// Reassembles one length-prefixed PQ handshake message from fragmented input.
const Inbox = struct {
    buffer: [prefix_length + handshake_message_length_max]u8 = undefined,
    fill: u16 = 0,

    fn push(inbox: *Inbox, input: []const u8) Error!struct { consumed: usize, body: ?[]u8 } {
        assert(inbox.fill < inbox.buffer.len);
        var consumed: usize = 0;
        if (inbox.fill < prefix_length) {
            const take = @min(prefix_length - inbox.fill, input.len);
            @memcpy(inbox.buffer[inbox.fill..][0..take], input[0..take]);
            inbox.fill += @intCast(take);
            consumed = take;
            if (inbox.fill < prefix_length) return .{ .consumed = consumed, .body = null };
        }
        const length: usize = std.mem.readInt(u16, inbox.buffer[0..prefix_length], .big);
        if (length > handshake_message_length_max) return error.InvalidMessage;
        const total = prefix_length + length;
        const take = @min(total - inbox.fill, input.len - consumed);
        @memcpy(inbox.buffer[inbox.fill..][0..take], input[consumed..][0..take]);
        inbox.fill += @intCast(take);
        consumed += take;
        assert(inbox.fill <= total);
        if (inbox.fill < total) return .{ .consumed = consumed, .body = null };
        inbox.fill = 0;
        return .{ .consumed = consumed, .body = inbox.buffer[prefix_length..total] };
    }
};

pub const Handshake = struct {
    role: Role,
    state: State = .idle,
    symmetric: SymmetricState,
    ephemeral: X25519.KeyPair,
    static: X25519.KeyPair,
    remote_ephemeral: [key_length]u8 = @splat(0),
    remote_static: [key_length]u8 = @splat(0),
    classical_public: identity.PublicKey = undefined,
    classical_key_proto: [identity.public_key_protobuf_length]u8 = undefined,
    classical_sig: identity.Signature = undefined,
    pq_keypair: *const pq_identity.KeyPair = undefined,
    kem_keypair: MlKem1024.KeyPair = undefined,
    encaps_seed: [kem_encaps_seed_length]u8 = @splat(0),
    remote_peer: ?PeerId = null,
    remote_pq_public_key: pq_identity.PublicKey = undefined,
    inbox: Inbox = .{},
    scratch: [handshake_message_length_max]u8 = undefined,

    /// Initializes a handshake in caller-provided storage (avoids large stack return copies).
    pub fn init_in_place(handshake: *Handshake, role: Role, config: Config) identity.Error!void {
        const public = secp256k1.public_key(config.identity_secret) catch
            return error.InvalidSecretKey;
        const static_kp = X25519.KeyPair.generateDeterministic(config.static_seed);
        const classical_sig = try identity.sign(
            config.identity_secret,
            &classical_signed_message(static_kp.public_key),
        );
        handshake.role = role;
        handshake.state = .idle;
        handshake.symmetric = init_symmetric();
        handshake.ephemeral = X25519.KeyPair.generateDeterministic(config.ephemeral_seed);
        handshake.static = static_kp;
        handshake.remote_ephemeral = @splat(0);
        handshake.remote_static = @splat(0);
        handshake.classical_public = public;
        _ = identity.encode_public_key(&handshake.classical_key_proto, public);
        handshake.classical_sig = classical_sig;
        handshake.pq_keypair = config.pq_keypair;
        if (role == .initiator) {
            handshake.kem_keypair = MlKem1024.keygen_deterministic(&config.kem_seed);
        }
        handshake.encaps_seed = config.encaps_seed;
        handshake.remote_peer = null;
        handshake.inbox = .{};
        assert(handshake.state == .idle);
        assert(!handshake.symmetric.cipher.has_key);
    }

    pub fn init(role: Role, config: Config) identity.Error!Handshake {
        var handshake: Handshake = undefined;
        try handshake.init_in_place(role, config);
        assert(handshake.state == .idle);
        assert(handshake.role == role);
        return handshake;
    }

    /// Initiator: writes Message 1 (`-> e, ekem1`). Responder: writes nothing and waits.
    pub fn start(handshake: *Handshake, output: []u8) Error![]const u8 {
        assert(handshake.state == .idle);
        assert(output.len >= handshake_output_length_max);
        if (handshake.role == .responder) {
            handshake.state = .await_message_1;
            return output[0..0];
        }
        const body = output[prefix_length..];
        @memcpy(body[0..key_length], &handshake.ephemeral.public_key);
        handshake.symmetric.mix_hash(&handshake.ephemeral.public_key);
        @memcpy(body[key_length..][0..kem_public_key_length], &handshake.kem_keypair.public_key);
        handshake.symmetric.mix_hash(&handshake.kem_keypair.public_key);
        const payload = try handshake.symmetric.encrypt_and_hash("", body[message_1_body_length..]);
        assert(payload.len == 0);
        handshake.state = .await_message_2;
        return frame(output, message_1_body_length);
    }

    pub fn receive(handshake: *Handshake, input: []const u8, output: []u8) Error!Step {
        assert(output.len >= handshake_output_length_max);
        assert(handshake.state == .await_message_1 or handshake.state == .await_message_2 or
            handshake.state == .await_message_3);
        const pushed = handshake.inbox.push(input) catch |err| return handshake.fail(err);
        var step: Step = .{ .consumed = pushed.consumed, .output = &.{}, .done = false };
        const body = pushed.body orelse return step;
        const result = switch (handshake.state) {
            .await_message_1 => handshake.read_message_1(body, output),
            .await_message_2 => handshake.read_message_2(body, output),
            .await_message_3 => handshake.read_message_3(body),
            else => unreachable,
        };
        step.output = result catch |err| return handshake.fail(err);
        step.done = handshake.state == .done;
        return step;
    }

    /// Writes the split transport cipher pair and remote PQ public key into caller storage.
    pub fn finish_into(
        handshake: *const Handshake,
        transport_out: *Transport,
        remote_pq_key_out: *pq_identity.PublicKey,
    ) void {
        assert(handshake.state == .done);
        assert(handshake.remote_peer != null);
        const ciphers = handshake.symmetric.split();
        const initiator = handshake.role == .initiator;
        transport_out.* = .{
            .sender = if (initiator) ciphers[0] else ciphers[1],
            .receiver = if (initiator) ciphers[1] else ciphers[0],
            .remote_peer = handshake.remote_peer.?,
            .handshake_hash = handshake.symmetric.hash,
        };
        remote_pq_key_out.* = handshake.remote_pq_public_key;
    }

    /// The transport cipher pair, classical PeerId, and verified ML-DSA-87 public key.
    pub fn finish(handshake: *const Handshake) Result {
        assert(handshake.state == .done);
        assert(handshake.remote_peer != null);
        var result: Result = undefined;
        handshake.finish_into(&result.transport, &result.remote_pq_public_key);
        return result;
    }

    /// Securely wipes all ephemeral key material and handshake buffers without touching
    /// the caller-owned long-term `pq_keypair` target.
    pub fn zeroize(handshake: *Handshake) void {
        std.crypto.secureZero(u8, std.mem.asBytes(&handshake.symmetric));
        std.crypto.secureZero(u8, std.mem.asBytes(&handshake.ephemeral));
        std.crypto.secureZero(u8, std.mem.asBytes(&handshake.static));
        std.crypto.secureZero(u8, std.mem.asBytes(&handshake.kem_keypair));
        std.crypto.secureZero(u8, &handshake.encaps_seed);
        std.crypto.secureZero(u8, &handshake.scratch);
        std.crypto.secureZero(u8, &handshake.inbox.buffer);
        assert(std.mem.allEqual(u8, &handshake.encaps_seed, 0));
        assert(std.mem.allEqual(u8, &handshake.ephemeral.secret_key, 0));
    }

    fn fail(handshake: *Handshake, err: Error) Error {
        assert(handshake.state != .done);
        handshake.state = .failed;
        assert(handshake.state == .failed);
        return err;
    }

    /// Responder: reads `-> e, ekem1`, writes `<- e, ee, ckem1, skem1, s, es` + hybrid payload.
    fn read_message_1(handshake: *Handshake, body: []const u8, output: []u8) Error![]const u8 {
        assert(handshake.role == .responder);
        assert(!handshake.symmetric.cipher.has_key);
        if (body.len < message_1_body_length) return error.InvalidMessage;
        handshake.remote_ephemeral = body[0..key_length].*;
        handshake.symmetric.mix_hash(&handshake.remote_ephemeral);
        const remote_ekem: *const MlKem1024.PublicKey =
            body[key_length..][0..kem_public_key_length];
        handshake.symmetric.mix_hash(remote_ekem);
        MlKem1024.validate_public_key(remote_ekem) catch return error.InvalidPublicKey;
        _ = try handshake.symmetric.decrypt_and_hash(
            body[message_1_body_length..],
            &handshake.scratch,
        );

        const out = output[prefix_length..];
        @memcpy(out[0..key_length], &handshake.ephemeral.public_key);
        handshake.symmetric.mix_hash(&handshake.ephemeral.public_key);
        var ee = try dh(handshake.ephemeral.secret_key, handshake.remote_ephemeral);
        defer std.crypto.secureZero(u8, &ee);
        handshake.symmetric.mix_key(&ee);

        var kem = MlKem1024.encaps_deterministic(remote_ekem, &handshake.encaps_seed) catch {
            return error.InvalidPublicKey;
        };
        defer std.crypto.secureZero(u8, &kem.shared_secret);
        const sealed_ct = try handshake.symmetric.encrypt_and_hash(
            &kem.ciphertext,
            out[key_length..],
        );
        assert(sealed_ct.len == sealed_kem_ct_length);
        handshake.symmetric.mix_key(&kem.shared_secret);

        const tail = try handshake.write_static_and_payload(
            out[key_length + sealed_kem_ct_length ..],
        );
        handshake.state = .await_message_3;
        return frame(output, key_length + sealed_kem_ct_length + tail);
    }

    /// Initiator: reads `<- e, ee, ckem1, skem1, s, es` + payload, writes `-> s, se` + payload.
    fn read_message_2(handshake: *Handshake, body: []const u8, output: []u8) Error![]const u8 {
        assert(handshake.role == .initiator);
        const min_len = key_length + sealed_kem_ct_length + sealed_static_length + tag_length;
        if (body.len < min_len) return error.InvalidMessage;
        handshake.remote_ephemeral = body[0..key_length].*;
        handshake.symmetric.mix_hash(&handshake.remote_ephemeral);
        var ee = try dh(handshake.ephemeral.secret_key, handshake.remote_ephemeral);
        defer std.crypto.secureZero(u8, &ee);
        handshake.symmetric.mix_key(&ee);

        var kem_ct: MlKem1024.Ciphertext = undefined;
        const ct_plain = try handshake.symmetric.decrypt_and_hash(
            body[key_length..][0..sealed_kem_ct_length],
            &kem_ct,
        );
        assert(ct_plain.len == kem_ciphertext_length);
        var kem_ss = MlKem1024.decaps(&handshake.kem_keypair.secret_key, &kem_ct) catch {
            return error.DecryptFailed;
        };
        defer std.crypto.secureZero(u8, &kem_ss);
        handshake.symmetric.mix_key(&kem_ss);

        try handshake.read_static_and_payload(body[key_length + sealed_kem_ct_length ..]);
        const out = output[prefix_length..];
        const length = try handshake.write_static_and_payload(out);
        handshake.state = .done;
        return frame(output, length);
    }

    /// Responder: reads `-> s, se` + initiator hybrid payload.
    fn read_message_3(handshake: *Handshake, body: []const u8) Error![]const u8 {
        assert(handshake.role == .responder);
        assert(handshake.symmetric.cipher.has_key);
        if (body.len < sealed_static_length + tag_length) return error.InvalidMessage;
        try handshake.read_static_and_payload(body);
        handshake.state = .done;
        return &.{};
    }

    /// Writes `s`, mixes `es`/`se`, binds ML-DSA-87 signature to transcript, encrypts payload.
    fn write_static_and_payload(handshake: *Handshake, output: []u8) Error!usize {
        assert(handshake.symmetric.cipher.has_key);
        const sealed_static = try handshake.symmetric.encrypt_and_hash(
            &handshake.static.public_key,
            output,
        );
        assert(sealed_static.len == sealed_static_length);
        var shared = try dh(handshake.static.secret_key, handshake.remote_ephemeral);
        defer std.crypto.secureZero(u8, &shared);
        handshake.symmetric.mix_key(&shared);
        const transcript_bind = handshake.symmetric.hash;
        const pq_sig = pq_identity.sign_static_binding(
            &handshake.pq_keypair.secret_key,
            handshake.static.public_key,
            transcript_bind,
            handshake.classical_public,
        ) catch return error.InvalidSignature;
        const encoded = pq_identity.NoisePqHandshakePayload.encode(
            &handshake.scratch,
            &handshake.classical_key_proto,
            handshake.classical_sig.slice(),
            &handshake.pq_keypair.public_key,
            &pq_sig,
        );
        const sealed_payload = try handshake.symmetric.encrypt_and_hash(
            encoded,
            output[sealed_static.len..],
        );
        return sealed_static.len + sealed_payload.len;
    }

    /// Decrypts `s`, mixes `es`/`se`, captures transcript binding, verifies hybrid payload.
    fn read_static_and_payload(handshake: *Handshake, body: []const u8) Error!void {
        assert(handshake.symmetric.cipher.has_key);
        assert(body.len >= sealed_static_length + tag_length);
        var remote_static: [key_length]u8 = undefined;
        _ = try handshake.symmetric.decrypt_and_hash(
            body[0..sealed_static_length],
            &remote_static,
        );
        handshake.remote_static = remote_static;
        var shared = try dh(handshake.ephemeral.secret_key, remote_static);
        defer std.crypto.secureZero(u8, &shared);
        handshake.symmetric.mix_key(&shared);
        const transcript_bind = handshake.symmetric.hash;
        const payload = try handshake.symmetric.decrypt_and_hash(
            body[sealed_static_length..],
            &handshake.scratch,
        );
        handshake.remote_peer = try pq_identity.NoisePqHandshakePayload.verify(
            payload,
            remote_static,
            transcript_bind,
            &handshake.remote_pq_public_key,
        );
    }
};

fn dh(secret: [key_length]u8, public: [key_length]u8) Error![key_length]u8 {
    assert(secret.len == key_length);
    const shared = X25519.scalarmult(secret, public) catch return error.InvalidPublicKey;
    assert(shared.len == key_length);
    return shared;
}

fn frame(output: []u8, body_length: usize) []const u8 {
    assert(body_length <= noise.message_length_max);
    assert(output.len >= prefix_length + body_length);
    std.mem.writeInt(u16, output[0..prefix_length], @intCast(body_length), .big);
    return output[0 .. prefix_length + body_length];
}

fn classical_signed_message(
    static_public: [key_length]u8,
) [noise.signature_prefix.len + key_length]u8 {
    assert(static_public.len == key_length);
    var message: [noise.signature_prefix.len + key_length]u8 = undefined;
    @memcpy(message[0..noise.signature_prefix.len], noise.signature_prefix);
    @memcpy(message[noise.signature_prefix.len..], &static_public);
    assert(message.len == 56);
    return message;
}

test {
    _ = @import("noise_pq_test.zig");
}
