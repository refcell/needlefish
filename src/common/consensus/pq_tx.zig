//! Algorithm-agile native post-quantum transaction (EIP-2718 type `0x7a`).
//!
//! Wire form:
//! `0x7a || rlp([chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas, gas_limit, to,
//!  value, input, access_list, alg_id, public_key, signature])`.
//!
//! Signing binds `alg_id` and `public_key` inside the signing payload and signs the 32-byte
//! keccak256 digest under the domain-separated namespace `"needlefish-pq-tx-v1"`, preventing
//! algorithm-substitution and cross-protocol replay attacks.

const std = @import("std");
const assert = std.debug.assert;
const primitives = @import("../primitives/root.zig");
const rlp = @import("../rlp/root.zig");
const fields = @import("tx_fields.zig");
const hashing = @import("hashing.zig");
const scheme = @import("../crypto/scheme/root.zig");

const Address = primitives.Address;
const B256 = primitives.B256;
const Encoder = rlp.Encoder;
const Decoder = rlp.Decoder;

pub const TxKind = fields.TxKind;
pub const AccessList = fields.AccessList;
pub const AlgorithmId = scheme.AlgorithmId;

pub const tx_type: u8 = 0x7a;
pub const signing_namespace: []const u8 = "needlefish-pq-tx-v1";

pub const DecodeError = rlp.Error || error{
    UnknownPqAlgorithm,
    ClassicalAlgorithmNotAllowed,
    UnsupportedPqAlgorithm,
    InvalidPqPublicKeyLength,
    InvalidPqSignatureLength,
};

pub const SignError = scheme.signature.Error || error{BufferTooSmall};

comptime {
    assert(tx_type == 0x7a);
    assert(signing_namespace.len > 0);
    assert(signing_namespace.len <= scheme.signature.namespace_length_max);
}

/// EIP-1559-style unsigned fields of a native post-quantum transaction.
pub const Unsigned = struct {
    chain_id: u64,
    nonce: u64,
    max_priority_fee_per_gas: u128,
    max_fee_per_gas: u128,
    gas_limit: u64,
    to: TxKind,
    value: u256,
    input: []const u8,
    access_list: AccessList,

    /// Payload length of the RLP list hashed for signing (binds `alg_id` and `public_key`).
    pub fn signing_payload_length(tx: Unsigned, alg_id: AlgorithmId, public_key: []const u8) usize {
        assert(alg_id.is_post_quantum());
        assert(public_key.len == alg_id.public_key_length());
        return rlp.codec.fields_length(tx) +
            rlp.int_length(@backingInt(alg_id)) +
            rlp.bytes_length(public_key);
    }

    /// `keccak256(0x7a || rlp([tx_fields..., alg_id, public_key]))`.
    pub fn signing_hash(tx: Unsigned, alg_id: AlgorithmId, public_key: []const u8) B256 {
        assert(alg_id.is_post_quantum());
        assert(public_key.len == alg_id.public_key_length());
        var sink: hashing.KeccakSink = .{};
        var encoder = sink.encoder();
        const payload_len = tx.signing_payload_length(alg_id, public_key);
        encoder.raw(&.{tx_type});
        encoder.list_header(payload_len);
        rlp.codec.encode_fields(&encoder, tx);
        encoder.int(@backingInt(alg_id));
        encoder.bytes(public_key);
        assert(encoder.position == 1 + rlp.list_length(payload_len));
        return sink.final();
    }
};

/// A decoded, zero-copy signed native post-quantum transaction (`0x7a`).
pub const Signed = struct {
    tx: Unsigned,
    alg_id: AlgorithmId,
    public_key: []const u8,
    signature: []const u8,

    /// Payload length of the RLP list after the `0x7a` type byte.
    pub fn payload_length(signed: Signed) usize {
        assert(signed.alg_id.is_post_quantum());
        assert(signed.public_key.len == signed.alg_id.public_key_length());
        assert(signed.signature.len == signed.alg_id.signature_length());
        return rlp.codec.fields_length(signed.tx) +
            rlp.int_length(@backingInt(signed.alg_id)) +
            rlp.bytes_length(signed.public_key) +
            rlp.bytes_length(signed.signature);
    }

    /// Length of the EIP-2718 encoding (`0x7a || rlp([...])`).
    pub fn encoded_length(signed: Signed) usize {
        const len = 1 + rlp.list_length(signed.payload_length());
        assert(len > 1);
        return len;
    }

    /// Writes the canonical EIP-2718 encoding into `encoder`.
    pub fn encode(signed: Signed, encoder: *Encoder) void {
        assert(signed.alg_id.is_post_quantum());
        assert(signed.public_key.len == signed.alg_id.public_key_length());
        assert(signed.signature.len == signed.alg_id.signature_length());
        const start = encoder.position;
        encoder.raw(&.{tx_type});
        encoder.list_header(signed.payload_length());
        rlp.codec.encode_fields(encoder, signed.tx);
        encoder.int(@backingInt(signed.alg_id));
        encoder.bytes(signed.public_key);
        encoder.bytes(signed.signature);
        assert(encoder.position - start == signed.encoded_length());
    }

    /// Writes the canonical EIP-2718 encoding into `buffer` and returns the slice.
    pub fn encode_to(signed: Signed, buffer: []u8) []u8 {
        assert(buffer.len >= signed.encoded_length());
        var encoder = Encoder.init(buffer);
        signed.encode(&encoder);
        assert(encoder.written().len == signed.encoded_length());
        return encoder.written();
    }

    /// Zero-copy strict canonical RLP decode of the payload after the `0x7a` type byte.
    pub fn decode_payload(payload: []const u8) DecodeError!Signed {
        var decoder = Decoder.init(payload);
        var items = try decoder.list();
        try decoder.finish();
        const tx = try rlp.codec.decode_fields(Unsigned, &items);
        const alg_byte = try items.int(u8);
        const public_key = try items.bytes();
        const signature = try items.bytes();
        try items.finish();
        const alg_id = AlgorithmId.from_byte(alg_byte) orelse return error.UnknownPqAlgorithm;
        if (!alg_id.is_post_quantum()) return error.ClassicalAlgorithmNotAllowed;
        if (alg_id.is_stateful()) return error.UnsupportedPqAlgorithm;
        if (public_key.len != alg_id.public_key_length()) return error.InvalidPqPublicKeyLength;
        if (signature.len != alg_id.signature_length()) return error.InvalidPqSignatureLength;
        assert(alg_id.is_post_quantum() and !alg_id.is_stateful());
        assert(public_key.len == alg_id.public_key_length());
        return .{
            .tx = tx,
            .alg_id = alg_id,
            .public_key = public_key,
            .signature = signature,
        };
    }

    /// Decodes a complete EIP-2718 `0x7a || rlp([...])` transaction.
    pub fn decode(encoded: []const u8) DecodeError!Signed {
        if (encoded.len == 0) return error.UnexpectedEnd;
        if (encoded[0] != tx_type) return error.Overflow;
        return decode_payload(encoded[1..]);
    }

    /// `keccak256` of the canonical EIP-2718 encoding.
    pub fn hash(signed: Signed) B256 {
        assert(signed.alg_id.is_post_quantum());
        var sink: hashing.KeccakSink = .{};
        var encoder = sink.encoder();
        signed.encode(&encoder);
        assert(encoder.position == signed.encoded_length());
        return sink.final();
    }

    /// The 32-byte signing digest binding all tx fields, `alg_id`, and `public_key`.
    pub fn signing_hash(signed: *const Signed) B256 {
        assert(signed.alg_id.is_post_quantum());
        assert(signed.public_key.len == signed.alg_id.public_key_length());
        return signed.tx.signing_hash(signed.alg_id, signed.public_key);
    }

    /// Verifies the post-quantum signature via `DynamicVerifier` and derives the sender address.
    pub fn verify_and_sender(signed: *const Signed) ?Address {
        if (!signed.alg_id.is_post_quantum()) return null;
        if (signed.alg_id.is_stateful()) return null;
        if (signed.public_key.len != signed.alg_id.public_key_length()) return null;
        if (signed.signature.len != signed.alg_id.signature_length()) return null;
        const digest = signed.signing_hash();
        const valid = scheme.DynamicVerifier.verify(
            signed.alg_id,
            signed.public_key,
            signing_namespace,
            &digest.bytes,
            signed.signature,
        ) catch return null;
        if (!valid) return null;
        const raw_address = scheme.DynamicVerifier.derive_address(
            signed.alg_id,
            signed.public_key,
        ) catch return null;
        assert(raw_address.len == 20);
        return .{ .bytes = raw_address };
    }

    /// EIP-8355-aligned verification gas surcharge charged on top of EIP-1559 intrinsic gas.
    pub fn verify_gas_surcharge(signed: *const Signed) u64 {
        assert(signed.alg_id.is_post_quantum());
        const cost = signed.alg_id.verify_gas_cost(32);
        assert(cost >= 6_500);
        return cost;
    }
};

/// Signs `unsigned` with any composable post-quantum `SignatureScheme` `S` and writes the
/// canonical EIP-2718 `0x7a || rlp([...])` encoding into `out`.
pub fn sign_with(
    comptime S: type,
    unsigned: Unsigned,
    kp: *const S.KeyPair,
    noise: ?*const [32]u8,
    out: []u8,
) SignError![]u8 {
    comptime {
        scheme.signature.validate(S);
        assert(S.is_post_quantum);
        assert(S.algorithm_id.is_post_quantum());
        assert(!S.algorithm_id.is_stateful());
    }
    const digest = unsigned.signing_hash(S.algorithm_id, &kp.public_key);
    const sig = try S.sign_namespaced(&kp.secret_key, signing_namespace, &digest.bytes, noise);
    const signed: Signed = .{
        .tx = unsigned,
        .alg_id = S.algorithm_id,
        .public_key = &kp.public_key,
        .signature = &sig,
    };
    const needed = signed.encoded_length();
    if (out.len < needed) return error.BufferTooSmall;
    const written = signed.encode_to(out);
    assert(written.len == needed and written[0] == tx_type);
    return written;
}

const testing = std.testing;
const Prng = @import("../../testing/prng.zig").Prng;

fn sample_unsigned(nonce: u64) Unsigned {
    return .{
        .chain_id = 8453,
        .nonce = nonce,
        .max_priority_fee_per_gas = 1_000_000_000,
        .max_fee_per_gas = 20_000_000_000,
        .gas_limit = 100_000,
        .to = .{ .call = Address.comptime_hex("4200000000000000000000000000000000000006") },
        .value = 1_000_000,
        .input = "hello pq",
        .access_list = .empty,
    };
}

test "pq_tx: sign_with, canonical RLP round-trip, verify, and surcharge across all schemes" {
    const schemes = .{
        scheme.signature.MlDsa44,
        scheme.signature.MlDsa65,
        scheme.signature.MlDsa87,
        scheme.signature.HybridSecp256k1MlDsa44,
        scheme.signature.HybridSecp256k1MlDsa65,
        scheme.signature.HybridSecp256k1MlDsa87,
    };
    var wire_buf: [16_384]u8 = undefined;
    var reencode_buf: [16_384]u8 = undefined;
    inline for (schemes, 0..) |S, idx| {
        var seed: [S.seed_length]u8 = undefined;
        for (&seed, 0..) |*b, i| b.* = @truncate(i *% 29 +% idx +% 1);
        const kp = S.keygen_deterministic(&seed);
        const unsigned = sample_unsigned(idx);
        const encoded = try sign_with(S, unsigned, &kp, null, &wire_buf);
        try testing.expectEqual(tx_type, encoded[0]);
        const decoded = try Signed.decode(encoded);
        try testing.expectEqual(S.algorithm_id, decoded.alg_id);
        try testing.expectEqualSlices(u8, &kp.public_key, decoded.public_key);
        try testing.expectEqualSlices(u8, encoded, decoded.encode_to(&reencode_buf));
        try testing.expect(decoded.hash().eql(primitives.keccak256(encoded)));
        const sender = decoded.verify_and_sender() orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, &S.public_key_to_address(&kp.public_key), &sender.bytes);
        try testing.expectEqual(S.algorithm_id.verify_gas_cost(32), decoded.verify_gas_surcharge());
    }
}

test "pq_tx: rejects classical alg_id, unknown alg_id, length mismatch, and tampering" {
    const S = scheme.signature.HybridSecp256k1MlDsa87;
    const seed: [S.seed_length]u8 = @splat(0x42);
    const kp = S.keygen_deterministic(&seed);
    var wire_buf: [16_384]u8 = undefined;
    const encoded = try sign_with(S, sample_unsigned(7), &kp, null, &wire_buf);
    const decoded = try Signed.decode(encoded);
    try testing.expect(decoded.verify_and_sender() != null);

    // Tamper classical half of hybrid signature -> rejected.
    var bad_classical = wire_buf;
    const sig_offset = encoded.len - S.signature_length;
    bad_classical[sig_offset] ^= 0x01;
    const dec_bad_c = try Signed.decode(bad_classical[0..encoded.len]);
    try testing.expect(dec_bad_c.verify_and_sender() == null);

    // Tamper ML-DSA half of hybrid signature -> rejected.
    var bad_pq = wire_buf;
    bad_pq[encoded.len - 1] ^= 0x01;
    const dec_bad_pq = try Signed.decode(bad_pq[0..encoded.len]);
    try testing.expect(dec_bad_pq.verify_and_sender() == null);

    // Mutate nonce -> rejected.
    var mutated = decoded;
    mutated.tx.nonce = 8;
    try testing.expect(mutated.verify_and_sender() == null);

    // Classical secp256k1 alg_id (0x01) rejected at decode time.
    var bad_alg_buf: [512]u8 = undefined;
    var enc = Encoder.init(&bad_alg_buf);
    const fake_pk: [33]u8 = @splat(0x02);
    const fake_sig: [65]u8 = @splat(0x01);
    const payload_len = rlp.codec.fields_length(sample_unsigned(0)) +
        rlp.int_length(@as(u8, 0x01)) + rlp.bytes_length(&fake_pk) + rlp.bytes_length(&fake_sig);
    enc.raw(&.{tx_type});
    enc.list_header(payload_len);
    rlp.codec.encode_fields(&enc, sample_unsigned(0));
    enc.int(@as(u8, 0x01));
    enc.bytes(&fake_pk);
    enc.bytes(&fake_sig);
    try testing.expectError(error.ClassicalAlgorithmNotAllowed, Signed.decode(enc.written()));

    // Unknown alg_id (0xff) rejected at decode time.
    var unk_buf: [512]u8 = undefined;
    var unk_enc = Encoder.init(&unk_buf);
    const unk_len = rlp.codec.fields_length(sample_unsigned(0)) +
        rlp.int_length(@as(u8, 0xff)) + rlp.bytes_length(&fake_pk) + rlp.bytes_length(&fake_sig);
    unk_enc.raw(&.{tx_type});
    unk_enc.list_header(unk_len);
    rlp.codec.encode_fields(&unk_enc, sample_unsigned(0));
    unk_enc.int(@as(u8, 0xff));
    unk_enc.bytes(&fake_pk);
    unk_enc.bytes(&fake_sig);
    try testing.expectError(error.UnknownPqAlgorithm, Signed.decode(unk_enc.written()));
}

test "pq_tx: rejects stateful LMS algorithms (0x30, 0x31) at decode time" {
    const stateful_algs = [_]AlgorithmId{
        .lms_sha256_m24_h5_w4,
        .lms_sha256_m24_h10_w4,
    };
    var wire_buf: [4096]u8 = undefined;
    var pk_buf: [64]u8 = @splat(0xaa);
    var sig_buf: [2048]u8 = @splat(0xbb);
    for (stateful_algs) |alg_id| {
        const pk = pk_buf[0..alg_id.public_key_length()];
        const sig = sig_buf[0..alg_id.signature_length()];
        const alg_byte: u8 = @backingInt(alg_id);
        const unsigned = sample_unsigned(0);
        const payload_len = rlp.codec.fields_length(unsigned) +
            rlp.int_length(alg_byte) + rlp.bytes_length(pk) + rlp.bytes_length(sig);
        var enc = Encoder.init(&wire_buf);
        enc.raw(&.{tx_type});
        enc.list_header(payload_len);
        rlp.codec.encode_fields(&enc, unsigned);
        enc.int(alg_byte);
        enc.bytes(pk);
        enc.bytes(sig);
        try testing.expectError(error.UnsupportedPqAlgorithm, Signed.decode(enc.written()));
    }
}

test "pq_tx: algorithm substitution attack fails decode or verification" {
    const S44 = scheme.signature.MlDsa44;
    const seed: [S44.seed_length]u8 = @splat(0x33);
    const kp = S44.keygen_deterministic(&seed);
    var wire_buf: [8192]u8 = undefined;
    const encoded = try sign_with(S44, sample_unsigned(1), &kp, null, &wire_buf);
    const decoded = try Signed.decode(encoded);
    try testing.expect(decoded.verify_and_sender() != null);

    // Swap alg_id byte on wire from 0x10 (ML-DSA-44) to 0x11 (ML-DSA-65):
    // length validation rejects the substituted packet immediately.
    var swapped_buf: [8192]u8 = undefined;
    var enc = Encoder.init(&swapped_buf);
    const new_alg: u8 = @backingInt(AlgorithmId.ml_dsa_65);
    const payload_len = rlp.codec.fields_length(decoded.tx) +
        rlp.int_length(new_alg) +
        rlp.bytes_length(decoded.public_key) +
        rlp.bytes_length(decoded.signature);
    enc.raw(&.{tx_type});
    enc.list_header(payload_len);
    rlp.codec.encode_fields(&enc, decoded.tx);
    enc.int(new_alg);
    enc.bytes(decoded.public_key);
    enc.bytes(decoded.signature);
    try testing.expectError(error.InvalidPqPublicKeyLength, Signed.decode(enc.written()));

    // Verify signing hash changes if public_key is mutated even by 1 bit.
    var other_pk = kp.public_key;
    other_pk[0] ^= 0x80;
    const h1 = decoded.tx.signing_hash(S44.algorithm_id, &kp.public_key);
    const h2 = decoded.tx.signing_hash(S44.algorithm_id, &other_pk);
    try testing.expect(!h1.eql(h2));
}

test "pq_tx: seeded fuzz canonical round-trip and mutation survival" {
    var prng = Prng.init(0x7a_5eed);
    const S = scheme.signature.MlDsa44;
    const seed: [S.seed_length]u8 = @splat(0x7a);
    const kp = S.keygen_deterministic(&seed);
    var wire_buf: [8192]u8 = undefined;
    var check_buf: [8192]u8 = undefined;
    var input_buf: [64]u8 = undefined;
    for (0..16) |_| {
        const input_len = prng.below(input_buf.len + 1);
        prng.fill(input_buf[0..input_len]);
        var to_addr: Address = undefined;
        prng.fill(&to_addr.bytes);
        const unsigned: Unsigned = .{
            .chain_id = prng.int(u64),
            .nonce = prng.int(u64),
            .max_priority_fee_per_gas = prng.int(u64),
            .max_fee_per_gas = prng.int(u64) +| 1_000,
            .gas_limit = 50_000 + prng.below(1_000_000),
            .to = if (prng.chance(1, 4)) .create else .{ .call = to_addr },
            .value = prng.int(u64),
            .input = input_buf[0..input_len],
            .access_list = .empty,
        };
        const encoded = try sign_with(S, unsigned, &kp, null, &wire_buf);
        const decoded = try Signed.decode(encoded);
        try testing.expectEqualSlices(u8, encoded, decoded.encode_to(&check_buf));
        try testing.expect(decoded.verify_and_sender() != null);

        // Mutate a random byte: must either fail decode or fail verification.
        var mutated = wire_buf;
        const pos = prng.below(encoded.len);
        mutated[pos] ^= @intCast(prng.range(1, 255));
        if (Signed.decode(mutated[0..encoded.len])) |bad| {
            try testing.expect(bad.verify_and_sender() == null);
        } else |_| {}
    }
}

fn fuzz_pq_tx(_: void, smith: *testing.Smith) anyerror!void {
    var input: [512]u8 = undefined;
    const len = smith.slice(&input);
    const signed = Signed.decode(input[0..len]) catch return;
    var again: [512]u8 = undefined;
    try testing.expectEqualSlices(u8, input[0..len], signed.encode_to(&again));
    _ = signed.verify_and_sender();
}

test "pq_tx: fuzz decode and verify survival" {
    try testing.fuzz({}, fuzz_pq_tx, .{});
}
