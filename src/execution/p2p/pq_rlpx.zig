//! Composable Post-Quantum Execution-Layer RLPx (`PqRlpx(Kem, Signer)`), IO-free.
//!
//! Generic over any post-quantum KEM and Signature scheme satisfying `common.crypto.scheme`
//! traits (`kem.validate` / `signature.validate`), with zero heap allocation.
//!
//! Two-message authenticated PQ-KEM handshake mirroring devp2p RLPx's `auth` / `ack`:
//!
//!   auth = "PQRX" || version(1) || kem_id(1) || alg_id(1)
//!          || init_nonce(32) || init_kem_pk || init_id_pk || auth_sig
//!   ack  = "PQAK" || version(1) || kem_id(1) || alg_id(1)
//!          || resp_nonce(32) || ct || resp_id_pk || ack_sig
//!
//! `auth_sig` signs `"needlefish-pq-rlpx-auth-v1"` over
//! `header || init_nonce || init_kem_pk || responder_id_fingerprint(32)`.
//! `ack_sig` signs `"needlefish-pq-rlpx-ack-v1"` over
//! `SHA3-256(auth_bytes) || resp_nonce || ct || init_id_fingerprint(32)`.
//!
//! Session keys are derived with SHAKE256:
//!   `SHAKE256("needlefish-pq-rlpx-keys-v1:" || ss_kem || SHA3-256(auth) || SHA3-256(ack))`
//!   -> `aes_key(32) || mac_key(32) || egress_mac_seed(32) || ingress_mac_seed(32)`
//! yielding a real `rlpx.Session` for standard devp2p `eth/68` framing.

const std = @import("std");
const assert = std.debug.assert;
const keccak = @import("../../common/crypto/keccak.zig");
const pq = @import("../../common/crypto/pq/root.zig");
const scheme = @import("../../common/crypto/scheme/root.zig");
const rlpx = @import("rlpx.zig");
const fuzz = @import("../../testing/fuzz.zig");
const Prng = @import("../../testing/prng.zig").Prng;

const Aes256 = std.crypto.core.aes.Aes256;
const Sha3_256 = pq.Sha3_256;
const Shake256 = pq.Shake256;
const AlgorithmId = scheme.AlgorithmId;
const KemId = scheme.KemId;

pub const auth_magic: [4]u8 = "PQRX".*;
pub const ack_magic: [4]u8 = "PQAK".*;
pub const protocol_version: u8 = 1;
pub const header_length: usize = 4 + 1 + 1 + 1;
pub const nonce_length: usize = 32;
pub const fingerprint_length: usize = 32;

pub const auth_namespace = "needlefish-pq-rlpx-auth-v1";
pub const ack_namespace = "needlefish-pq-rlpx-ack-v1";
pub const kdf_label = "needlefish-pq-rlpx-keys-v1:";

pub const Error = error{
    InvalidHandshake,
    InvalidPublicKey,
    InvalidSecretKey,
    InvalidSignature,
    UnsupportedAlgorithm,
    UnsupportedKem,
    BufferTooSmall,
};

comptime {
    assert(header_length == 7);
    assert(auth_namespace.len <= scheme.signature.namespace_length_max);
    assert(ack_namespace.len <= scheme.signature.namespace_length_max);
}

fn derive_direction_aes_key(comptime tag: []const u8, base_key: *const [32]u8) [32]u8 {
    assert(tag.len > 0);
    var hasher = Sha3_256.Hasher.init();
    hasher.update("needlefish-pq-rlpx-");
    hasher.update(tag);
    hasher.update(":");
    hasher.update(base_key);
    const key = hasher.final();
    assert(key.len == 32);
    return key;
}

/// Derives a real `rlpx.Session` from the KEM shared secret and handshake transcripts.
pub fn derive_session(
    shared_secret: *const [scheme.kem.shared_secret_bytes]u8,
    auth_hash: *const [32]u8,
    ack_hash: *const [32]u8,
    is_initiator: bool,
) rlpx.Session {
    assert(shared_secret.len == 32);
    assert(auth_hash.len == 32 and ack_hash.len == 32);

    var xof = Shake256.init();
    defer std.crypto.secureZero(u8, std.mem.asBytes(&xof));
    xof.update(kdf_label);
    xof.update(shared_secret);
    xof.update(auth_hash);
    xof.update(ack_hash);

    var key_material: [128]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_material);
    xof.squeeze(&key_material);

    const aes_key = key_material[0..32];
    const mac_key = key_material[32..64];
    const i2r_mac_seed = key_material[64..96];
    const r2i_mac_seed = key_material[96..128];

    var i2r_aes = derive_direction_aes_key("i2r", aes_key);
    defer std.crypto.secureZero(u8, &i2r_aes);
    var r2i_aes = derive_direction_aes_key("r2i", aes_key);
    defer std.crypto.secureZero(u8, &r2i_aes);

    var to_responder = keccak.Hasher.init();
    to_responder.update(i2r_mac_seed);
    var to_initiator = keccak.Hasher.init();
    to_initiator.update(r2i_mac_seed);

    return .{
        .egress_cipher = Aes256.initEnc(if (is_initiator) i2r_aes else r2i_aes),
        .ingress_cipher = Aes256.initEnc(if (is_initiator) r2i_aes else i2r_aes),
        .mac_cipher = Aes256.initEnc(mac_key.*),
        .egress_mac = if (is_initiator) to_responder else to_initiator,
        .ingress_mac = if (is_initiator) to_initiator else to_responder,
    };
}

/// Composable Post-Quantum RLPx transport handshake over any PQ `Kem` and `Signer` traits.
pub fn PqRlpx(comptime Kem: type, comptime Signer: type) type {
    comptime {
        scheme.kem.validate(Kem);
        scheme.signature.validate(Signer);
        assert(Kem.is_post_quantum and Signer.is_post_quantum);
    }

    return struct {
        const Self = @This();

        pub const KemScheme = Kem;
        pub const SignatureScheme = Signer;

        pub const kem_id: KemId = Kem.kem_id;
        pub const algorithm_id: AlgorithmId = Signer.algorithm_id;

        pub const auth_length: usize =
            header_length + nonce_length + Kem.public_key_length +
            Signer.public_key_length + Signer.signature_length;
        pub const ack_length: usize =
            header_length + nonce_length + Kem.ciphertext_length +
            Signer.public_key_length + Signer.signature_length;

        const auth_sign_length: usize =
            header_length + nonce_length + Kem.public_key_length + fingerprint_length;
        const ack_sign_length: usize =
            32 + nonce_length + Kem.ciphertext_length + fingerprint_length;

        pub const InitiatorRandom = struct {
            kem_seed: [Kem.seed_length]u8,
            nonce: [nonce_length]u8,
            sign_noise: ?[32]u8 = null,
        };

        pub const ResponderRandom = struct {
            encaps_seed: [Kem.encaps_seed_length]u8,
            nonce: [nonce_length]u8,
            sign_noise: ?[32]u8 = null,
        };

        pub const ParsedAuth = struct {
            header: *const [header_length]u8,
            init_nonce: *const [nonce_length]u8,
            init_kem_pk: *const Kem.PublicKey,
            init_id_pk: *const Signer.PublicKey,
            auth_sig: *const Signer.Signature,
        };

        pub const ParsedAck = struct {
            header: *const [header_length]u8,
            resp_nonce: *const [nonce_length]u8,
            ciphertext: *const Kem.Ciphertext,
            resp_id_pk: *const Signer.PublicKey,
            ack_sig: *const Signer.Signature,
        };

        pub const RespondResult = struct {
            ack: []const u8,
            session: rlpx.Session,
            remote_public_key: Signer.PublicKey,
        };

        fn write_header(out: *[header_length]u8, magic: [4]u8) void {
            assert(magic.len == 4);
            out[0..4].* = magic;
            out[4] = protocol_version;
            out[5] = @backingInt(kem_id);
            out[6] = @backingInt(algorithm_id);
            assert(out[4] == protocol_version);
        }

        fn check_header(bytes: []const u8, expected_magic: [4]u8) Error!void {
            if (bytes.len < header_length) return error.InvalidHandshake;
            if (!std.mem.eql(u8, bytes[0..4], &expected_magic)) return error.InvalidHandshake;
            if (bytes[4] != protocol_version) return error.InvalidHandshake;
            const wire_kem = KemId.from_byte(bytes[5]) orelse return error.UnsupportedKem;
            if (wire_kem != kem_id) return error.UnsupportedKem;
            const wire_alg = AlgorithmId.from_byte(bytes[6]) orelse
                return error.UnsupportedAlgorithm;
            if (wire_alg != algorithm_id) return error.UnsupportedAlgorithm;
            assert(bytes[5] == @backingInt(kem_id));
            assert(bytes[6] == @backingInt(algorithm_id));
        }

        fn build_auth_sign_message(
            header: *const [header_length]u8,
            init_nonce: *const [nonce_length]u8,
            init_kem_pk: *const Kem.PublicKey,
            responder_fingerprint: *const [fingerprint_length]u8,
        ) [auth_sign_length]u8 {
            var message: [auth_sign_length]u8 = undefined;
            const off_nonce = header_length;
            const off_kem = off_nonce + nonce_length;
            const off_fp = off_kem + Kem.public_key_length;
            message[0..off_nonce].* = header.*;
            message[off_nonce..off_kem].* = init_nonce.*;
            message[off_kem..off_fp].* = init_kem_pk.*;
            message[off_fp..].* = responder_fingerprint.*;
            assert(off_fp + fingerprint_length == auth_sign_length);
            assert(message[4] == protocol_version);
            return message;
        }

        fn build_ack_sign_message(
            auth_hash: *const [32]u8,
            resp_nonce: *const [nonce_length]u8,
            ciphertext: *const Kem.Ciphertext,
            init_fingerprint: *const [fingerprint_length]u8,
        ) [ack_sign_length]u8 {
            var message: [ack_sign_length]u8 = undefined;
            const off_nonce = 32;
            const off_ct = off_nonce + nonce_length;
            const off_fp = off_ct + Kem.ciphertext_length;
            message[0..off_nonce].* = auth_hash.*;
            message[off_nonce..off_ct].* = resp_nonce.*;
            message[off_ct..off_fp].* = ciphertext.*;
            message[off_fp..].* = init_fingerprint.*;
            assert(off_fp + fingerprint_length == ack_sign_length);
            assert(message.len == ack_sign_length);
            return message;
        }

        /// Parses and structurally validates a wire `Auth` packet.
        pub fn decode_auth(bytes: []const u8) Error!ParsedAuth {
            try check_header(bytes, auth_magic);
            if (bytes.len != auth_length) return error.InvalidHandshake;
            const off_nonce = header_length;
            const off_kem = off_nonce + nonce_length;
            const off_id = off_kem + Kem.public_key_length;
            const off_sig = off_id + Signer.public_key_length;
            assert(off_sig + Signer.signature_length == auth_length);
            assert(bytes.len == auth_length);
            return .{
                .header = bytes[0..header_length],
                .init_nonce = bytes[off_nonce..][0..nonce_length],
                .init_kem_pk = bytes[off_kem..][0..Kem.public_key_length],
                .init_id_pk = bytes[off_id..][0..Signer.public_key_length],
                .auth_sig = bytes[off_sig..][0..Signer.signature_length],
            };
        }

        /// Parses and structurally validates a wire `Ack` packet.
        pub fn decode_ack(bytes: []const u8) Error!ParsedAck {
            try check_header(bytes, ack_magic);
            if (bytes.len != ack_length) return error.InvalidHandshake;
            const off_nonce = header_length;
            const off_ct = off_nonce + nonce_length;
            const off_id = off_ct + Kem.ciphertext_length;
            const off_sig = off_id + Signer.public_key_length;
            assert(off_sig + Signer.signature_length == ack_length);
            assert(bytes.len == ack_length);
            return .{
                .header = bytes[0..header_length],
                .resp_nonce = bytes[off_nonce..][0..nonce_length],
                .ciphertext = bytes[off_ct..][0..Kem.ciphertext_length],
                .resp_id_pk = bytes[off_id..][0..Signer.public_key_length],
                .ack_sig = bytes[off_sig..][0..Signer.signature_length],
            };
        }

        pub const Initiator = struct {
            local_keypair: *const Signer.KeyPair,
            responder_public_key: Signer.PublicKey,
            ephemeral_kem_secret: Kem.SecretKey = @splat(0),
            auth_hash: [32]u8 = @splat(0),
            started: bool = false,
            finished: bool = false,

            pub fn init(
                local_keypair: *const Signer.KeyPair,
                responder_public_key: Signer.PublicKey,
            ) Initiator {
                assert(local_keypair.public_key.len == Signer.public_key_length);
                assert(responder_public_key.len == Signer.public_key_length);
                return .{
                    .local_keypair = local_keypair,
                    .responder_public_key = responder_public_key,
                };
            }

            /// Zeroes ephemeral KEM secret key material on abort or completion.
            pub fn scrub(self: *Initiator) void {
                assert(self.ephemeral_kem_secret.len == Kem.secret_key_length);
                std.crypto.secureZero(u8, &self.ephemeral_kem_secret);
                assert(std.mem.allEqual(u8, &self.ephemeral_kem_secret, 0));
            }

            /// Generates ephemeral KEM keypair and writes the authenticated `Auth` packet.
            pub fn start(
                self: *Initiator,
                random: *const InitiatorRandom,
                auth_out: []u8,
            ) Error![]const u8 {
                assert(!self.started and !self.finished);
                if (auth_out.len < auth_length) return error.BufferTooSmall;

                var kem_kp = Kem.keygen_deterministic(&random.kem_seed);
                defer std.crypto.secureZero(u8, &kem_kp.secret_key);
                self.ephemeral_kem_secret = kem_kp.secret_key;

                const off_nonce = header_length;
                const off_kem = off_nonce + nonce_length;
                const off_id = off_kem + Kem.public_key_length;
                const off_sig = off_id + Signer.public_key_length;

                write_header(auth_out[0..header_length], auth_magic);
                auth_out[off_nonce..off_kem].* = random.nonce;
                auth_out[off_kem..off_id].* = kem_kp.public_key;
                auth_out[off_id..off_sig].* = self.local_keypair.public_key;

                const resp_fp = Signer.public_key_fingerprint(&self.responder_public_key);
                const sign_msg = build_auth_sign_message(
                    auth_out[0..header_length],
                    &random.nonce,
                    &kem_kp.public_key,
                    &resp_fp,
                );
                const noise_ptr: ?*const [32]u8 = if (random.sign_noise) |*n| n else null;
                const sig = Signer.sign_namespaced(
                    &self.local_keypair.secret_key,
                    auth_namespace,
                    &sign_msg,
                    noise_ptr,
                ) catch return error.InvalidSecretKey;
                auth_out[off_sig..auth_length].* = sig;

                self.auth_hash = Sha3_256.hash(auth_out[0..auth_length]);
                self.started = true;
                assert(self.started and auth_out[0..auth_length].len == auth_length);
                return auth_out[0..auth_length];
            }

            /// Verifies `Ack`, decapsulates the KEM ciphertext, scrubs ephemeral secrets,
            /// and derives the `rlpx.Session`.
            pub fn finish(self: *Initiator, ack_bytes: []const u8) Error!rlpx.Session {
                assert(self.started and !self.finished);
                defer self.scrub();
                const ack = try decode_ack(ack_bytes);
                if (!std.crypto.timing_safe.eql(
                    Signer.PublicKey,
                    ack.resp_id_pk.*,
                    self.responder_public_key,
                )) {
                    return error.InvalidPublicKey;
                }
                const init_fp = Signer.public_key_fingerprint(&self.local_keypair.public_key);
                const sign_msg = build_ack_sign_message(
                    &self.auth_hash,
                    ack.resp_nonce,
                    ack.ciphertext,
                    &init_fp,
                );
                if (!Signer.verify_namespaced(
                    &self.responder_public_key,
                    ack_namespace,
                    &sign_msg,
                    ack.ack_sig,
                )) {
                    return error.InvalidSignature;
                }
                var shared_secret = Kem.decaps(
                    &self.ephemeral_kem_secret,
                    ack.ciphertext,
                ) catch return error.InvalidHandshake;
                defer std.crypto.secureZero(u8, &shared_secret);

                const ack_hash = Sha3_256.hash(ack_bytes);
                const session = derive_session(&shared_secret, &self.auth_hash, &ack_hash, true);
                self.finished = true;
                assert(self.finished);
                return session;
            }
        };

        /// Responder side: validates `Auth`, encapsulates KEM secret, signs `Ack`,
        /// scrubs intermediate secrets, and returns `Ack` plus the `rlpx.Session`.
        pub fn respond(
            local_keypair: *const Signer.KeyPair,
            auth_bytes: []const u8,
            random: *const ResponderRandom,
            ack_out: []u8,
        ) Error!RespondResult {
            assert(local_keypair.public_key.len == Signer.public_key_length);
            if (ack_out.len < ack_length) return error.BufferTooSmall;

            const auth = try decode_auth(auth_bytes);
            Kem.validate_public_key(auth.init_kem_pk) catch return error.InvalidPublicKey;

            const local_fp = Signer.public_key_fingerprint(&local_keypair.public_key);
            const auth_msg = build_auth_sign_message(
                auth.header,
                auth.init_nonce,
                auth.init_kem_pk,
                &local_fp,
            );
            if (!Signer.verify_namespaced(
                auth.init_id_pk,
                auth_namespace,
                &auth_msg,
                auth.auth_sig,
            )) {
                return error.InvalidSignature;
            }

            var enc = Kem.encaps_deterministic(auth.init_kem_pk, &random.encaps_seed) catch
                return error.InvalidPublicKey;
            defer std.crypto.secureZero(u8, &enc.shared_secret);

            const auth_hash = Sha3_256.hash(auth_bytes);
            const init_fp = Signer.public_key_fingerprint(auth.init_id_pk);
            const ack_msg = build_ack_sign_message(
                &auth_hash,
                &random.nonce,
                &enc.ciphertext,
                &init_fp,
            );
            const noise_ptr: ?*const [32]u8 = if (random.sign_noise) |*n| n else null;
            const ack_sig = Signer.sign_namespaced(
                &local_keypair.secret_key,
                ack_namespace,
                &ack_msg,
                noise_ptr,
            ) catch return error.InvalidSecretKey;

            const off_nonce = header_length;
            const off_ct = off_nonce + nonce_length;
            const off_id = off_ct + Kem.ciphertext_length;
            const off_sig = off_id + Signer.public_key_length;
            write_header(ack_out[0..header_length], ack_magic);
            ack_out[off_nonce..off_ct].* = random.nonce;
            ack_out[off_ct..off_id].* = enc.ciphertext;
            ack_out[off_id..off_sig].* = local_keypair.public_key;
            ack_out[off_sig..ack_length].* = ack_sig;

            const ack_slice = ack_out[0..ack_length];
            const ack_hash = Sha3_256.hash(ack_slice);
            const session = derive_session(&enc.shared_secret, &auth_hash, &ack_hash, false);
            assert(ack_slice.len == ack_length);
            return .{
                .ack = ack_slice,
                .session = session,
                .remote_public_key = auth.init_id_pk.*,
            };
        }

        /// Builds a signed `Ack` with an explicit ciphertext (for negative / implicit-rejection
        /// tests proving tampered ciphertexts fail RLPx `HeaderMac`).
        fn sign_ack_with_ciphertext_for_test(
            local_keypair: *const Signer.KeyPair,
            auth_bytes: []const u8,
            init_id_pk: *const Signer.PublicKey,
            resp_nonce: *const [nonce_length]u8,
            ciphertext: *const Kem.Ciphertext,
            ack_out: *[ack_length]u8,
        ) Error![]const u8 {
            assert(auth_bytes.len == auth_length);
            const auth_hash = Sha3_256.hash(auth_bytes);
            const init_fp = Signer.public_key_fingerprint(init_id_pk);
            const ack_msg = build_ack_sign_message(&auth_hash, resp_nonce, ciphertext, &init_fp);
            const ack_sig = Signer.sign_namespaced(
                &local_keypair.secret_key,
                ack_namespace,
                &ack_msg,
                null,
            ) catch return error.InvalidSecretKey;
            const off_nonce = header_length;
            const off_ct = off_nonce + nonce_length;
            const off_id = off_ct + Kem.ciphertext_length;
            const off_sig = off_id + Signer.public_key_length;
            write_header(ack_out[0..header_length], ack_magic);
            ack_out[off_nonce..off_ct].* = resp_nonce.*;
            ack_out[off_ct..off_id].* = ciphertext.*;
            ack_out[off_id..off_sig].* = local_keypair.public_key;
            ack_out[off_sig..ack_length].* = ack_sig;
            assert(ack_out.len == ack_length);
            return ack_out[0..ack_length];
        }
    };
}

/// CNSA 2.0 pure post-quantum RLPx (ML-KEM-1024 + ML-DSA-87).
pub const Cnsa2Rlpx = PqRlpx(scheme.kem.MlKem1024, scheme.signature.MlDsa87);

/// Hybrid CNSA 2.0 RLPx (X25519+ML-KEM-1024 + secp256k1+ML-DSA-87).
pub const HybridCnsa2Rlpx = PqRlpx(
    scheme.kem.X25519MlKem1024,
    scheme.signature.HybridSecp256k1MlDsa87,
);

/// Fast NIST Level 2/3 post-quantum RLPx (ML-KEM-768 + ML-DSA-44).
pub const FastPqRlpx = PqRlpx(scheme.kem.MlKem768, scheme.signature.MlDsa44);

// --- Tests ---

const testing = std.testing;

fn fill_seed(comptime len: usize, base: u8) [len]u8 {
    var out: [len]u8 = undefined;
    for (&out, 0..) |*byte, idx| {
        byte.* = @truncate(idx *% 41 +% base);
    }
    return out;
}

fn exchange_frame(from: *rlpx.Session, to: *rlpx.Session, payload: []const u8) !void {
    var wire: [2048]u8 = undefined;
    const frame = try from.seal(payload, &wire);
    try testing.expectEqual(rlpx.Session.sealed_length(payload.len), frame.len);
    const body_len = try to.open_header(frame[0..rlpx.frame_header_length]);
    try testing.expectEqual(frame.len - rlpx.frame_header_length, body_len);
    const opened = try to.open_body(frame[rlpx.frame_header_length..]);
    try testing.expectEqualSlices(u8, payload, opened);
}

fn run_suite_handshake_and_frames(comptime Suite: type, seed_tag: u8) !void {
    const Kem = Suite.KemScheme;
    const Signer = Suite.SignatureScheme;

    const init_id_seed = fill_seed(Signer.seed_length, seed_tag +% 0x10);
    const resp_id_seed = fill_seed(Signer.seed_length, seed_tag +% 0x20);
    const init_id_kp = Signer.keygen_deterministic(&init_id_seed);
    const resp_id_kp = Signer.keygen_deterministic(&resp_id_seed);

    const init_rand: Suite.InitiatorRandom = .{
        .kem_seed = fill_seed(Kem.seed_length, seed_tag +% 0x30),
        .nonce = fill_seed(nonce_length, seed_tag +% 0x40),
    };
    const resp_rand: Suite.ResponderRandom = .{
        .encaps_seed = fill_seed(Kem.encaps_seed_length, seed_tag +% 0x50),
        .nonce = fill_seed(nonce_length, seed_tag +% 0x60),
    };

    var initiator = Suite.Initiator.init(&init_id_kp, resp_id_kp.public_key);
    var auth_buf: [Suite.auth_length]u8 = undefined;
    const auth = try initiator.start(&init_rand, &auth_buf);

    var ack_buf: [Suite.ack_length]u8 = undefined;
    const resp = try Suite.respond(&resp_id_kp, auth, &resp_rand, &ack_buf);
    try testing.expectEqualSlices(u8, &init_id_kp.public_key, &resp.remote_public_key);

    var init_sess = try initiator.finish(resp.ack);
    var resp_sess = resp.session;

    // Ephemeral KEM secret key MUST be zeroed after handshake completion.
    try testing.expect(std.mem.allEqual(u8, &initiator.ephemeral_kem_secret, 0));

    // Bidirectional multi-frame devp2p exchange.
    try exchange_frame(&init_sess, &resp_sess, "\x00\xc5eth68-status-init");
    try exchange_frame(&resp_sess, &init_sess, "\x00\xc5eth68-status-resp");
    try exchange_frame(&init_sess, &resp_sess, "\x03get-block-headers-request-payload");
    try exchange_frame(&resp_sess, &init_sess, "\x04block-headers-response-payload-0123456789");

    // Tampering frame header MUST fail with HeaderMac.
    var wire_hdr: [256]u8 = undefined;
    const hdr_frame = try init_sess.seal("header-integrity-check", &wire_hdr);
    hdr_frame[5] ^= 0x01;
    try testing.expectError(
        error.HeaderMac,
        resp_sess.open_header(hdr_frame[0..rlpx.frame_header_length]),
    );

    // Tampering frame body MUST fail with BodyMac (fresh sessions for clean MAC state).
    var init2 = Suite.Initiator.init(&init_id_kp, resp_id_kp.public_key);
    const auth2 = try init2.start(&init_rand, &auth_buf);
    const resp2 = try Suite.respond(&resp_id_kp, auth2, &resp_rand, &ack_buf);
    var a2 = try init2.finish(resp2.ack);
    var b2 = resp2.session;
    var wire_body: [256]u8 = undefined;
    const body_frame = try a2.seal("body-integrity-check", &wire_body);
    body_frame[rlpx.frame_header_length + 3] ^= 0x80;
    _ = try b2.open_header(body_frame[0..rlpx.frame_header_length]);
    try testing.expectError(error.BodyMac, b2.open_body(body_frame[rlpx.frame_header_length..]));
}

test "pq_rlpx: comptime algorithm-swap proof across Cnsa2, HybridCnsa2, and FastPq" {
    const suites = .{ Cnsa2Rlpx, HybridCnsa2Rlpx, FastPqRlpx };
    inline for (suites, 0..) |Suite, idx| {
        try run_suite_handshake_and_frames(Suite, @intCast(idx * 17 + 1));
    }
}

test "pq_rlpx: active MITM tampering of every Auth and Ack field fails" {
    const Suite = FastPqRlpx;
    const Kem = Suite.KemScheme;
    const Signer = Suite.SignatureScheme;

    const init_seed = fill_seed(Signer.seed_length, 0x11);
    const resp_seed = fill_seed(Signer.seed_length, 0x22);
    const wrong_seed = fill_seed(Signer.seed_length, 0x33);
    const init_kp = Signer.keygen_deterministic(&init_seed);
    const resp_kp = Signer.keygen_deterministic(&resp_seed);
    const wrong_kp = Signer.keygen_deterministic(&wrong_seed);

    const init_rand: Suite.InitiatorRandom = .{
        .kem_seed = fill_seed(Kem.seed_length, 0x44),
        .nonce = fill_seed(nonce_length, 0x55),
    };
    const resp_rand: Suite.ResponderRandom = .{
        .encaps_seed = fill_seed(Kem.encaps_seed_length, 0x66),
        .nonce = fill_seed(nonce_length, 0x77),
    };

    var initiator = Suite.Initiator.init(&init_kp, resp_kp.public_key);
    var auth_buf: [Suite.auth_length]u8 = undefined;
    const auth = try initiator.start(&init_rand, &auth_buf);
    var ack_buf: [Suite.ack_length]u8 = undefined;

    // 1. Relay MITM: Auth aimed at resp_kp forwarded to wrong_kp MUST fail signature check.
    try testing.expectError(
        error.InvalidSignature,
        Suite.respond(&wrong_kp, auth, &resp_rand, &ack_buf),
    );

    // 2. Tamper every Auth field: magic, version, kem_id, alg_id, nonce, kem_pk, id_pk, sig.
    const auth_cases = [_]struct { offset: usize, xor: u8, expected: Error }{
        .{ .offset = 0, .xor = 0x01, .expected = error.InvalidHandshake },
        .{ .offset = 4, .xor = 0x01, .expected = error.InvalidHandshake },
        .{ .offset = 5, .xor = 0x01, .expected = error.UnsupportedKem },
        .{ .offset = 6, .xor = 0x01, .expected = error.UnsupportedAlgorithm },
        .{ .offset = header_length + 1, .xor = 0x80, .expected = error.InvalidSignature },
        .{
            .offset = header_length + nonce_length + Kem.public_key_length - 1,
            .xor = 0x01,
            .expected = error.InvalidSignature,
        },
        .{
            .offset = header_length + nonce_length + Kem.public_key_length + 5,
            .xor = 0x01,
            .expected = error.InvalidSignature,
        },
        .{ .offset = Suite.auth_length - 1, .xor = 0x01, .expected = error.InvalidSignature },
    };
    for (auth_cases) |case| {
        var mutated = auth_buf;
        mutated[case.offset] ^= case.xor;
        try testing.expectError(
            case.expected,
            Suite.respond(&resp_kp, &mutated, &resp_rand, &ack_buf),
        );
    }

    // Invalid ML-KEM public key (coefficient >= 3329) MUST fail with InvalidPublicKey.
    var bad_kem_auth = auth_buf;
    @memset(bad_kem_auth[header_length + nonce_length ..][0..6], 0xff);
    try testing.expectError(
        error.InvalidPublicKey,
        Suite.respond(&resp_kp, &bad_kem_auth, &resp_rand, &ack_buf),
    );

    // 3. Valid response, then tamper every Ack field.
    const resp = try Suite.respond(&resp_kp, auth, &resp_rand, &ack_buf);
    const ack_cases = [_]struct { offset: usize, xor: u8, expected: Error }{
        .{ .offset = 0, .xor = 0x01, .expected = error.InvalidHandshake },
        .{ .offset = 4, .xor = 0x01, .expected = error.InvalidHandshake },
        .{ .offset = 5, .xor = 0x01, .expected = error.UnsupportedKem },
        .{ .offset = 6, .xor = 0x01, .expected = error.UnsupportedAlgorithm },
        .{ .offset = header_length + 2, .xor = 0x40, .expected = error.InvalidSignature },
        .{
            .offset = header_length + nonce_length + 3,
            .xor = 0x01,
            .expected = error.InvalidSignature,
        },
        .{
            .offset = header_length + nonce_length + Kem.ciphertext_length + 4,
            .xor = 0x01,
            .expected = error.InvalidPublicKey,
        },
        .{ .offset = Suite.ack_length - 1, .xor = 0x01, .expected = error.InvalidSignature },
    };
    for (ack_cases) |case| {
        var mutated_ack = ack_buf;
        mutated_ack[case.offset] ^= case.xor;
        try testing.expectError(case.expected, initiator.finish(&mutated_ack));
    }
    try testing.expectError(
        error.InvalidHandshake,
        initiator.finish(resp.ack[0 .. Suite.ack_length - 1]),
    );
    try testing.expect(std.mem.allEqual(u8, &initiator.ephemeral_kem_secret, 0));
    initiator.scrub();
}

test "pq_rlpx: tampered ML-KEM ciphertext triggers implicit rejection and HeaderMac failure" {
    const Suite = Cnsa2Rlpx;
    const Kem = Suite.KemScheme;
    const Signer = Suite.SignatureScheme;

    const init_seed = fill_seed(Signer.seed_length, 0x81);
    const resp_seed = fill_seed(Signer.seed_length, 0x82);
    const init_kp = Signer.keygen_deterministic(&init_seed);
    const resp_kp = Signer.keygen_deterministic(&resp_seed);

    const init_rand: Suite.InitiatorRandom = .{
        .kem_seed = fill_seed(Kem.seed_length, 0x83),
        .nonce = fill_seed(nonce_length, 0x84),
    };
    const resp_rand: Suite.ResponderRandom = .{
        .encaps_seed = fill_seed(Kem.encaps_seed_length, 0x85),
        .nonce = fill_seed(nonce_length, 0x86),
    };

    var initiator = Suite.Initiator.init(&init_kp, resp_kp.public_key);
    var auth_buf: [Suite.auth_length]u8 = undefined;
    const auth = try initiator.start(&init_rand, &auth_buf);

    var ack_buf: [Suite.ack_length]u8 = undefined;
    var resp = try Suite.respond(&resp_kp, auth, &resp_rand, &ack_buf);

    // Mutate ciphertext and re-sign Ack so it reaches ML-KEM decaps (implicit rejection).
    const parsed_ack = try Suite.decode_ack(resp.ack);
    var bad_ct = parsed_ack.ciphertext.*;
    bad_ct[0] ^= 0x80;

    var forged_ack_buf: [Suite.ack_length]u8 = undefined;
    const forged_ack = try Suite.sign_ack_with_ciphertext_for_test(
        &resp_kp,
        auth,
        &init_kp.public_key,
        &resp_rand.nonce,
        &bad_ct,
        &forged_ack_buf,
    );
    var init_sess = try initiator.finish(forged_ack);
    var wire: [128]u8 = undefined;
    const frame = try init_sess.seal("implicit-reject-probe", &wire);
    try testing.expectError(
        error.HeaderMac,
        resp.session.open_header(frame[0..rlpx.frame_header_length]),
    );
}

test "pq_rlpx: quantum attacker holding secp256k1 secret cannot forge HybridCnsa2Rlpx" {
    const Suite = HybridCnsa2Rlpx;
    const Kem = Suite.KemScheme;
    const Signer = Suite.SignatureScheme;
    const Classical = scheme.signature.Secp256k1;

    const victim_seed = fill_seed(Signer.seed_length, 0xa1);
    const resp_seed = fill_seed(Signer.seed_length, 0xa2);
    const victim_kp = Signer.keygen_deterministic(&victim_seed);
    const resp_kp = Signer.keygen_deterministic(&resp_seed);

    // Victim performs a legitimate Auth start.
    const victim_rand: Suite.InitiatorRandom = .{
        .kem_seed = fill_seed(Kem.seed_length, 0xa3),
        .nonce = fill_seed(nonce_length, 0xa4),
    };
    var victim = Suite.Initiator.init(&victim_kp, resp_kp.public_key);
    var auth_buf: [Suite.auth_length]u8 = undefined;
    _ = try victim.start(&victim_rand, &auth_buf);
    victim.scrub();

    // Quantum attacker breaks secp256k1, extracts victim's classical secret key, substitutes
    // attacker's KEM public key, and produces a valid secp256k1 signature over the new Auth.
    const attacker_kem_seed = fill_seed(Kem.seed_length, 0xee);
    const attacker_kem_kp = Kem.keygen_deterministic(&attacker_kem_seed);

    const off_kem = header_length + nonce_length;
    const off_sig = off_kem + Kem.public_key_length + Signer.public_key_length;
    auth_buf[off_kem..][0..Kem.public_key_length].* = attacker_kem_kp.public_key;

    const resp_fp = Signer.public_key_fingerprint(&resp_kp.public_key);
    const forged_msg = Suite.build_auth_sign_message(
        auth_buf[0..header_length],
        auth_buf[header_length..][0..nonce_length],
        &attacker_kem_kp.public_key,
        &resp_fp,
    );
    const stolen_classical_sk = victim_kp.secret_key[0..Classical.secret_key_length];
    const valid_classical_sig = try Classical.sign_namespaced(
        stolen_classical_sk,
        auth_namespace,
        &forged_msg,
        null,
    );
    // Classical half is genuinely valid under victim's secp256k1 key, but ML-DSA-87 half is not.
    try testing.expect(Classical.verify_namespaced(
        victim_kp.public_key[0..Classical.public_key_length],
        auth_namespace,
        &forged_msg,
        &valid_classical_sig,
    ));
    auth_buf[off_sig..][0..Classical.signature_length].* = valid_classical_sig;

    const resp_rand: Suite.ResponderRandom = .{
        .encaps_seed = fill_seed(Kem.encaps_seed_length, 0xa5),
        .nonce = fill_seed(nonce_length, 0xa6),
    };
    var ack_buf: [Suite.ack_length]u8 = undefined;
    try testing.expectError(
        error.InvalidSignature,
        Suite.respond(&resp_kp, &auth_buf, &resp_rand, &ack_buf),
    );
}

fn fuzz_decode_packets(_: void, input: []const u8) anyerror!void {
    _ = FastPqRlpx.decode_auth(input) catch {};
    _ = FastPqRlpx.decode_ack(input) catch {};
    _ = Cnsa2Rlpx.decode_auth(input) catch {};
    _ = HybridCnsa2Rlpx.decode_auth(input) catch {};
}

test "pq_rlpx: fuzz decode_auth and decode_ack reject hostile bytes" {
    const corpus: []const []const u8 = &.{
        "",
        "PQRX",
        "PQRX\x01\x02\x10",
        "PQAK\x01\x03\x12",
        "PQRX\x01\x11\x20",
        "PQRX\x99\xff\xff",
    };
    try fuzz.run_bytes({}, fuzz_decode_packets, .{
        .input_size_max = 1024,
        .iterations = 256,
        .corpus = corpus,
    });
}

fn fuzz_mutated_handshake(_: void, smith: *std.testing.Smith) anyerror!void {
    const Suite = FastPqRlpx;
    var prng = Prng.init(smith.value(u64));
    var init_seed: [Suite.SignatureScheme.seed_length]u8 = undefined;
    var resp_seed: [Suite.SignatureScheme.seed_length]u8 = undefined;
    prng.fill(&init_seed);
    prng.fill(&resp_seed);
    const init_kp = Suite.SignatureScheme.keygen_deterministic(&init_seed);
    const resp_kp = Suite.SignatureScheme.keygen_deterministic(&resp_seed);

    var init_rand: Suite.InitiatorRandom = undefined;
    prng.fill(&init_rand.kem_seed);
    prng.fill(&init_rand.nonce);
    init_rand.sign_noise = null;
    var resp_rand: Suite.ResponderRandom = undefined;
    prng.fill(&resp_rand.encaps_seed);
    prng.fill(&resp_rand.nonce);
    resp_rand.sign_noise = null;

    var initiator = Suite.Initiator.init(&init_kp, resp_kp.public_key);
    defer initiator.scrub();
    var auth_buf: [Suite.auth_length]u8 = undefined;
    _ = try initiator.start(&init_rand, &auth_buf);

    var mutated = auth_buf;
    const pos: usize = @intCast(prng.below(mutated.len));
    mutated[pos] ^= @as(u8, 1) << @intCast(prng.below(8));

    var ack_buf: [Suite.ack_length]u8 = undefined;
    const res = Suite.respond(&resp_kp, &mutated, &resp_rand, &ack_buf);
    try testing.expect(std.meta.isError(res));
}

test "pq_rlpx: fuzz mutated FastPqRlpx Auth never passes respond" {
    try fuzz.run({}, fuzz_mutated_handshake, .{
        .iterations = 12,
        .input_size_max = 32,
    });
}
