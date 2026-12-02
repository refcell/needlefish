//! Native zero-dependency CNSA 2.0 NIST SP 800-208 / RFC 8554 LMS + LM-OTS
//! stateful hash-based signatures.
//!
//! Supports both NIST SP 800-208 SHA-256/192 (`m = 24`, CNSA 2.0) and RFC 8554
//! SHA-256/256 (`m = 32`) parameter sets. Built directly on needlefish's
//! hardware-accelerated `sha256.zig` and constant-time `ct.zig` with zero heap
//! allocation and iterative Merkle tree construction (no recursion).
//!
//! Stateful safety: leaf indices are strictly monotonic, must be reserved via
//! `reserve_leaf` (and persisted with `encode_state`) before signing, and are
//! tracked in a fixed `used_leaves` bitmap so each leaf signs at most once.
//! Encoded states carry a 32-byte SHA-256 integrity checksum (for corruption
//! detection, not rollback protection); enforce rollback resistance by passing
//! the last persisted monotonic leaf index to `decode_state_with_floor`.
//!
//! `std.crypto.hash.sha2.Sha256` is used strictly inside `test` blocks for an
//! independent textbook reference oracle.

const std = @import("std");
const assert = std.debug.assert;
const sha256 = @import("../sha256.zig");
const ct = @import("../ct.zig");

pub const Error = error{
    KeyExhausted,
    CorruptState,
    StateRollback,
    InvalidPublicKey,
    InvalidSignature,
    InvalidLeafIndex,
    LeafNotReserved,
    LeafAlreadyUsed,
};

/// RFC 8554 LMS key identifier length in bytes (`I`).
pub const id_length: usize = 16;

/// RFC 8554 domain separation constants.
pub const d_pblc: [2]u8 = .{ 0x80, 0x80 };
pub const d_mesg: [2]u8 = .{ 0x81, 0x81 };
pub const d_leaf: [2]u8 = .{ 0x82, 0x82 };
pub const d_intr: [2]u8 = .{ 0x83, 0x83 };

/// RFC 8554 Table 2 + NIST SP 800-208 Table 3 LMS typecodes.
pub const lms_sha256_m32_h5: u32 = 0x00000005;
pub const lms_sha256_m32_h10: u32 = 0x00000006;
pub const lms_sha256_m24_h5: u32 = 0x0000000a;
pub const lms_sha256_m24_h10: u32 = 0x0000000b;

/// RFC 8554 Table 1 + NIST SP 800-208 Table 4 LM-OTS typecodes.
pub const lmots_sha256_n32_w4: u32 = 0x00000003;
pub const lmots_sha256_n32_w8: u32 = 0x00000004;
pub const lmots_sha256_n24_w4: u32 = 0x00000007;
pub const lmots_sha256_n24_w8: u32 = 0x00000008;

/// LMS + LM-OTS parameter set descriptor.
pub const Params = struct {
    lms_type: u32,
    lmots_type: u32,
    m: u8,
    h: u5,
    w: u4,
    p: u16,
    ls: u4,
};

const sha256_iv: [8]u32 = sha256.Hasher.init().state;
const state_magic: [4]u8 = .{ 'N', 'L', 'M', 'S' };
const state_checksum_domain = "needlefish-lms-state-checksum-v2";
const state_checksum_length: usize = 32;

comptime {
    assert(id_length == 16);
    assert(sha256.block_length == 64);
    assert(sha256.digest_length == 32);
    assert(state_checksum_length == sha256.digest_length);
}

fn ct_equal_bytes(a: []const u8, b: []const u8) bool {
    assert(a.len == b.len);
    assert(a.len > 0);
    var diff: u64 = 0;
    for (a, b) |x, y| {
        diff |= @as(u64, x ^ y);
    }
    return ct.equal(diff, 0) == 1;
}

inline fn write_truncated_digest(comptime m: usize, state: *const [8]u32, out: *[m]u8) void {
    comptime assert(m == 24 or m == 32);
    comptime assert(m % 4 == 0);
    const words: usize = m / 4;
    inline for (0..words) |idx| {
        std.mem.writeInt(u32, out[idx * 4 ..][0..4], state[idx], .big);
    }
}

/// Initializes a single-block SHA-256 buffer for `I || u32be(q) || u16be(0) || u8(0) || val(m)`.
/// Total input length is `23 + m` bytes (`47` for `m=24`, `55` for `m=32`), always 1 block.
fn init_chain_block(comptime m: usize, id: *const [id_length]u8, q: u32) [sha256.block_length]u8 {
    comptime assert(m == 24 or m == 32);
    const input_len: usize = 23 + m;
    comptime assert(input_len + 1 + 8 <= sha256.block_length);

    var block: [sha256.block_length]u8 = @splat(0);
    block[0..id_length].* = id.*;
    std.mem.writeInt(u32, block[16..20], q, .big);
    block[input_len] = 0x80;
    std.mem.writeInt(u64, block[56..64], @as(u64, input_len) * 8, .big);
    assert(block[input_len] == 0x80);
    assert(std.mem.readInt(u32, block[16..20], .big) == q);
    return block;
}

/// Computes `T[r] = H(I || u32be(r) || D_LEAF || K)` in a single SHA-256 block (`22 + m` bytes).
fn hash_leaf(
    comptime m: usize,
    id: *const [id_length]u8,
    node_index: u32,
    ots_pk: *const [m]u8,
    out: *[m]u8,
) void {
    comptime assert(m == 24 or m == 32);
    const input_len: usize = 22 + m;
    comptime assert(input_len + 1 + 8 <= sha256.block_length);
    assert(node_index >= 2);

    var block: [sha256.block_length]u8 = @splat(0);
    block[0..id_length].* = id.*;
    std.mem.writeInt(u32, block[16..20], node_index, .big);
    block[20..22].* = d_leaf;
    block[22..][0..m].* = ots_pk.*;
    block[input_len] = 0x80;
    std.mem.writeInt(u64, block[56..64], @as(u64, input_len) * 8, .big);

    var state = sha256_iv;
    sha256.compress(&state, &block, "");
    write_truncated_digest(m, &state, out);
    assert(block[20] == d_leaf[0] and block[21] == d_leaf[1]);
}

/// Initializes a 2-block SHA-256 buffer for `I || u32be(r) || D_INTR || left(m) || right(m)`.
/// Total input length is `22 + 2 * m` bytes (`70` for `m=24`, `86` for `m=32`), always 2 blocks.
fn init_internal_blocks(comptime m: usize, id: *const [id_length]u8) [2 * sha256.block_length]u8 {
    comptime assert(m == 24 or m == 32);
    const input_len: usize = 22 + 2 * m;
    comptime assert(input_len > sha256.block_length);
    comptime assert(input_len + 1 + 8 <= 2 * sha256.block_length);

    var blocks: [2 * sha256.block_length]u8 = @splat(0);
    blocks[0..id_length].* = id.*;
    blocks[20..22].* = d_intr;
    blocks[input_len] = 0x80;
    std.mem.writeInt(u64, blocks[120..128], @as(u64, input_len) * 8, .big);
    assert(blocks[input_len] == 0x80);
    assert(blocks[20] == d_intr[0] and blocks[21] == d_intr[1]);
    return blocks;
}

/// Computes `T[r] = H(I || u32be(r) || D_INTR || left || right)` using a prepared 2-block buffer.
fn hash_internal_buf(
    comptime m: usize,
    blocks: *[2 * sha256.block_length]u8,
    node_index: u32,
    left: *const [m]u8,
    right: *const [m]u8,
    out: *[m]u8,
) void {
    comptime assert(m == 24 or m == 32);
    assert(node_index >= 1);
    std.mem.writeInt(u32, blocks[16..20], node_index, .big);
    blocks[22..][0..m].* = left.*;
    blocks[22 + m ..][0..m].* = right.*;

    var state = sha256_iv;
    sha256.compress(&state, blocks, "");
    write_truncated_digest(m, &state, out);
    assert(std.mem.readInt(u32, blocks[16..20], .big) == node_index);
}

/// RFC 8554 Section 3.1.3 `coef(S, i, w)` extracting the `i`-th `w`-bit unsigned digit from `S`.
inline fn coef(comptime w: u4, data: []const u8, index: u16) u8 {
    comptime assert(w == 4 or w == 8);
    if (w == 8) {
        assert(index < data.len);
        return data[index];
    }
    const byte_index: usize = index >> 1;
    assert(byte_index < data.len);
    const shift: u3 = if ((index & 1) == 0) 4 else 0;
    return (data[byte_index] >> shift) & 0x0f;
}

/// RFC 8554 Section 4.4 `Cksm(Q)` shifted left by `ls` bits.
fn compute_checksum(comptime m: usize, comptime w: u4, comptime ls: u4, digest: *const [m]u8) u16 {
    comptime assert(m == 24 or m == 32);
    comptime assert(w == 4 or w == 8);
    const u_chains: u16 = (@as(u16, m) * 8) / w;
    const max_digit: u16 = (@as(u16, 1) << w) - 1;

    var sum: u16 = 0;
    var index: u16 = 0;
    while (index < u_chains) : (index += 1) {
        const digit: u16 = coef(w, digest, index);
        assert(digit <= max_digit);
        sum += max_digit - digit;
    }
    assert(sum <= max_digit * u_chains);
    return sum << ls;
}

/// Computes `Q = H(I || u32be(q) || D_MESG || C || message)` (RFC 8554 Algorithms 3 & 4b).
fn hash_message(
    comptime m: usize,
    id: *const [id_length]u8,
    q: u32,
    random_c: *const [m]u8,
    message: []const u8,
) [m]u8 {
    comptime assert(m == 24 or m == 32);
    var q_be: [4]u8 = undefined;
    std.mem.writeInt(u32, &q_be, q, .big);

    var hasher = sha256.Hasher.init();
    hasher.update(id);
    hasher.update(&q_be);
    hasher.update(&d_mesg);
    hasher.update(random_c);
    hasher.update(message);
    const digest = hasher.final();
    assert(hasher.buffer_len == 0);
    assert(digest.len >= m);
    return digest[0..m].*;
}

/// Generic LMS + LM-OTS signature scheme parameterized by `Params`.
pub fn Lms(comptime params: Params) type {
    comptime {
        assert(params.m == 24 or params.m == 32);
        assert(params.h >= 1 and params.h <= 10);
        assert(params.w == 4 or params.w == 8);
        const u_chains: u16 = (@as(u16, params.m) * 8) / params.w;
        assert(params.p > u_chains);
        const v_chains: u16 = params.p - u_chains;
        assert(@as(u16, params.ls) + v_chains * params.w == 16);
        const max_digit: u32 = (@as(u32, 1) << params.w) - 1;
        assert(max_digit * u_chains < (@as(u32, 1) << @intCast(v_chains * params.w)));
    }

    return struct {
        const Self = @This();

        pub const spec: Params = params;
        pub const m: usize = params.m;
        pub const h: usize = params.h;
        pub const w: u4 = params.w;
        pub const p: usize = params.p;
        pub const ls: u4 = params.ls;
        pub const max_chain_steps: u8 = (@as(u16, 1) << params.w) - 1;

        pub const max_signatures: u32 = @as(u32, 1) << params.h;
        pub const tree_node_count: usize = @as(usize, 1) << (@as(u6, params.h) + 1);

        pub const seed_length: usize = m;
        pub const randomizer_length: usize = m;
        pub const public_key_length: usize = 4 + 4 + id_length + m;
        pub const lmots_signature_length: usize = 4 + m + p * m;
        pub const signature_length: usize = 4 + lmots_signature_length + 4 + h * m;

        pub const used_leaves_words: usize = (max_signatures + 63) / 64;
        pub const used_leaves_bytes: usize = used_leaves_words * 8;
        const used_leaves_offset: usize = 32 + 2 * m;
        const state_payload_length: usize = used_leaves_offset + used_leaves_bytes;
        pub const state_encoded_length: usize = state_payload_length + state_checksum_length;
        pub const state_length: usize = state_encoded_length;

        pub const Id = [id_length]u8;
        pub const Hash = [m]u8;
        pub const PublicKey = [public_key_length]u8;
        pub const LmotsSignature = [lmots_signature_length]u8;
        pub const Signature = [signature_length]u8;
        pub const EncodedState = [state_encoded_length]u8;

        comptime {
            assert(public_key_length == 24 + m);
            assert(signature_length == 8 + lmots_signature_length + h * m);
            assert(tree_node_count == @as(usize, max_signatures) * 2);
            assert(used_leaves_words >= 1 and used_leaves_words <= 16);
            assert(state_encoded_length == 64 + 2 * m + used_leaves_bytes);
        }

        /// Stateful LMS signing key with precomputed Merkle tree for O(h) auth paths.
        /// `tree[1]` equals `root`; `tree[0]` is unused.
        pub const State = struct {
            I: Id,
            seed: [m]u8,
            next_leaf: u32,
            used_leaves: [used_leaves_words]u64 = @splat(0),
            root: Hash,
            tree: [tree_node_count]Hash,

            /// Overwrites secret key seed material in place.
            pub fn zeroize(self: *State) void {
                assert(self.next_leaf <= max_signatures);
                std.crypto.secureZero(u8, &self.seed);
                var all_zero: u8 = 0;
                for (self.seed) |byte| all_zero |= byte;
                assert(all_zero == 0);
            }
        };

        pub const KeyPair = struct {
            public_key: PublicKey,
            state: State,
        };

        /// Initializes `state_out` and `pk_out` in place from `(id, seed)` without
        /// copying secret seed material across stack return frames.
        pub fn keygen_into(
            state_out: *State,
            pk_out: *PublicKey,
            id: *const Id,
            seed: *const [m]u8,
        ) void {
            state_out.I = id.*;
            state_out.seed = seed.*;
            state_out.next_leaf = 0;
            state_out.used_leaves = @splat(0);
            build_merkle_tree(id, &state_out.seed, &state_out.tree);
            state_out.root = state_out.tree[1];
            pk_out.* = encode_public_key(id, &state_out.root);
            assert(state_out.next_leaf == 0);
            assert(ct_equal_bytes(&state_out.root, &state_out.tree[1]));
        }

        /// Generates an LMS keypair deterministically from `(id, seed)`.
        pub fn keygen(id: *const Id, seed: *const [m]u8) KeyPair {
            var kp: KeyPair = undefined;
            keygen_into(&kp.state, &kp.public_key, id, seed);
            assert(kp.state.next_leaf == 0);
            assert(ct_equal_bytes(&kp.state.root, &kp.state.tree[1]));
            return kp;
        }

        /// Structurally parses and validates a wire-format RFC 8554 public key.
        pub fn parse_public_key(bytes: []const u8) Error!PublicKey {
            if (bytes.len != public_key_length) return error.InvalidPublicKey;
            const pub_lms_type = std.mem.readInt(u32, bytes[0..4], .big);
            const pub_lmots_type = std.mem.readInt(u32, bytes[4..8], .big);
            if (pub_lms_type != params.lms_type or pub_lmots_type != params.lmots_type) {
                return error.InvalidPublicKey;
            }
            const pk: PublicKey = bytes[0..public_key_length].*;
            assert(std.mem.readInt(u32, pk[0..4], .big) == params.lms_type);
            assert(std.mem.readInt(u32, pk[4..8], .big) == params.lmots_type);
            return pk;
        }

        /// Encodes the wire-format RFC 8554 public key from `state`.
        pub fn public_key(state: *const State) PublicKey {
            assert(state.next_leaf <= max_signatures);
            assert(ct_equal_bytes(&state.root, &state.tree[1]));
            return encode_public_key(&state.I, &state.root);
        }

        /// Returns the number of unused one-time leaves remaining in `state`.
        pub fn remaining_signatures(state: *const State) u32 {
            assert(state.next_leaf <= max_signatures);
            const remaining = max_signatures - state.next_leaf;
            assert(remaining <= max_signatures);
            return remaining;
        }

        /// Atomically reserves the next leaf index and advances `state.next_leaf`.
        /// Callers must persist `encode_state(state)` before signing with the returned leaf.
        pub fn reserve_leaf(state: *State) Error!u32 {
            assert(state.next_leaf <= max_signatures);
            if (state.next_leaf >= max_signatures) return error.KeyExhausted;
            const leaf_index = state.next_leaf;
            state.next_leaf += 1;
            assert(leaf_index < max_signatures);
            assert(state.next_leaf == leaf_index + 1);
            return leaf_index;
        }

        /// Returns whether `leaf_index` has already been consumed to sign a message.
        pub fn is_leaf_used(state: *const State, leaf_index: u32) bool {
            assert(leaf_index < max_signatures);
            const word: usize = leaf_index >> 6;
            const bit: u6 = @intCast(leaf_index & 63);
            assert(word < used_leaves_words);
            return ((state.used_leaves[word] >> bit) & 1) != 0;
        }

        fn mark_leaf_used(state: *State, leaf_index: u32) void {
            assert(leaf_index < max_signatures);
            const word: usize = leaf_index >> 6;
            const bit: u6 = @intCast(leaf_index & 63);
            assert(word < used_leaves_words);
            state.used_leaves[word] |= @as(u64, 1) << bit;
            assert(is_leaf_used(state, leaf_index));
        }

        /// Signs `message` using a previously reserved `leaf_index` and randomizer `random_c`.
        /// Marks `leaf_index` as used before generating the signature so each leaf signs once.
        /// Scrubs all derived secret chain values (`x[i]`) from the stack before returning.
        pub fn sign_with_reserved_leaf(
            state: *State,
            leaf_index: u32,
            message: []const u8,
            random_c: *const [m]u8,
        ) Error!Signature {
            assert(state.next_leaf <= max_signatures);
            if (leaf_index >= max_signatures) return error.InvalidLeafIndex;
            if (leaf_index >= state.next_leaf) return error.LeafNotReserved;
            if (is_leaf_used(state, leaf_index)) return error.LeafAlreadyUsed;
            assert(ct_equal_bytes(&state.root, &state.tree[1]));

            mark_leaf_used(state, leaf_index);

            var sig: Signature = undefined;
            std.mem.writeInt(u32, sig[0..4], leaf_index, .big);

            const lmots_end: usize = 4 + lmots_signature_length;
            sign_lmots(
                &state.I,
                &state.seed,
                leaf_index,
                message,
                random_c,
                sig[4..lmots_end],
            );

            std.mem.writeInt(u32, sig[lmots_end..][0..4], params.lms_type, .big);
            write_auth_path(&state.tree, leaf_index, sig[lmots_end + 4 ..]);
            assert(is_leaf_used(state, leaf_index));
            return sig;
        }

        /// Convenience wrapper: reserves a leaf and signs `message` atomically.
        pub fn sign(
            state: *State,
            message: []const u8,
            random_c: *const [m]u8,
        ) Error!Signature {
            assert(state.next_leaf <= max_signatures);
            const leaf_index = try reserve_leaf(state);
            assert(leaf_index < state.next_leaf);
            return sign_with_reserved_leaf(state, leaf_index, message, random_c);
        }

        /// Verifies a fixed-size RFC 8554 `signature` on `message` under `public_key_bytes`.
        pub fn verify(
            public_key_bytes: *const PublicKey,
            message: []const u8,
            signature_bytes: *const Signature,
        ) bool {
            assert(public_key_bytes.len == public_key_length);
            assert(signature_bytes.len == signature_length);
            return verify_slice(public_key_bytes, message, signature_bytes);
        }

        /// Verifies arbitrary-length slices according to RFC 8554 Algorithms 6a & 4b.
        pub fn verify_slice(
            public_key_bytes: []const u8,
            message: []const u8,
            signature_bytes: []const u8,
        ) bool {
            if (public_key_bytes.len != public_key_length) return false;
            if (signature_bytes.len != signature_length) return false;

            const pub_lms_type = std.mem.readInt(u32, public_key_bytes[0..4], .big);
            const pub_lmots_type = std.mem.readInt(u32, public_key_bytes[4..8], .big);
            if (pub_lms_type != params.lms_type or pub_lmots_type != params.lmots_type) {
                return false;
            }

            const q = std.mem.readInt(u32, signature_bytes[0..4], .big);
            if (q >= max_signatures) return false;

            const lmots_end: usize = 4 + lmots_signature_length;
            const sig_lmots_type = std.mem.readInt(u32, signature_bytes[4..8], .big);
            const sig_lms_type = std.mem.readInt(u32, signature_bytes[lmots_end..][0..4], .big);
            if (sig_lmots_type != params.lmots_type or sig_lms_type != params.lms_type) {
                return false;
            }

            const id: *const Id = public_key_bytes[8..24];
            const expected_root: *const Hash = public_key_bytes[24..][0..m];
            const lmots_sig: *const LmotsSignature = signature_bytes[4..lmots_end];
            const auth_path = signature_bytes[lmots_end + 4 ..][0 .. h * m];

            const ots_pk = recover_lmots_public_key(id, q, message, lmots_sig);
            const root = compute_root_from_path(id, q, &ots_pk, auth_path);
            assert(expected_root.len == root.len);
            assert(q < max_signatures);
            return ct_equal_bytes(&root, expected_root);
        }

        /// Serializes `state` (including `used_leaves`) with a 32-byte SHA-256
        /// integrity checksum covering all fields.
        pub fn encode_state(state: *const State) EncodedState {
            assert(state.next_leaf <= max_signatures);
            assert(ct_equal_bytes(&state.root, &state.tree[1]));

            var out: EncodedState = undefined;
            out[0..4].* = state_magic;
            std.mem.writeInt(u32, out[4..8], params.lms_type, .big);
            std.mem.writeInt(u32, out[8..12], params.lmots_type, .big);
            out[12..28].* = state.I;
            out[28..][0..m].* = state.seed;
            std.mem.writeInt(u32, out[28 + m ..][0..4], state.next_leaf, .big);
            out[32 + m ..][0..m].* = state.root;
            for (state.used_leaves, 0..) |word, idx| {
                std.mem.writeInt(u64, out[used_leaves_offset + idx * 8 ..][0..8], word, .big);
            }

            const checksum = compute_state_checksum(out[0..state_payload_length]);
            out[state_payload_length..state_encoded_length].* = checksum;
            return out;
        }

        /// Deserializes and validates an encoded state, enforcing that `next_leaf`
        /// has not rolled back below `min_leaf_index`.
        pub fn decode_state_with_floor(
            bytes: *const [state_encoded_length]u8,
            min_leaf_index: u32,
        ) Error!State {
            const expected_checksum = compute_state_checksum(bytes[0..state_payload_length]);
            if (!ct_equal_bytes(
                &expected_checksum,
                bytes[state_payload_length..state_encoded_length],
            )) {
                return error.CorruptState;
            }
            if (!ct_equal_bytes(bytes[0..4], &state_magic)) return error.CorruptState;

            const lms_type = std.mem.readInt(u32, bytes[4..8], .big);
            const lmots_type = std.mem.readInt(u32, bytes[8..12], .big);
            if (lms_type != params.lms_type or lmots_type != params.lmots_type) {
                return error.CorruptState;
            }

            const next_leaf = std.mem.readInt(u32, bytes[28 + m ..][0..4], .big);
            if (next_leaf > max_signatures) return error.CorruptState;
            const used_leaves = try decode_used_leaves(
                bytes[used_leaves_offset..][0..used_leaves_bytes],
                next_leaf,
            );
            if (next_leaf < min_leaf_index) return error.StateRollback;

            var state: State = undefined;
            state.I = bytes[12..28].*;
            state.seed = bytes[28..][0..m].*;
            state.next_leaf = next_leaf;
            state.used_leaves = used_leaves;
            state.root = bytes[32 + m ..][0..m].*;

            build_merkle_tree(&state.I, &state.seed, &state.tree);
            if (!ct_equal_bytes(&state.tree[1], &state.root)) {
                state.zeroize();
                return error.CorruptState;
            }
            assert(state.next_leaf <= max_signatures);
            assert(state.next_leaf >= min_leaf_index);
            assert(ct_equal_bytes(&state.root, &state.tree[1]));
            return state;
        }

        /// Deserializes and validates an encoded state with `min_leaf_index = 0`.
        pub fn decode_state(bytes: []const u8) Error!State {
            if (bytes.len != state_encoded_length) return error.CorruptState;
            assert(bytes.len == state_encoded_length);
            const state = try decode_state_with_floor(bytes[0..state_encoded_length], 0);
            assert(state.next_leaf <= max_signatures);
            return state;
        }

        fn decode_used_leaves(
            bytes: *const [used_leaves_bytes]u8,
            next_leaf: u32,
        ) Error![used_leaves_words]u64 {
            assert(next_leaf <= max_signatures);
            var words: [used_leaves_words]u64 = undefined;
            for (&words, 0..) |*word, idx| {
                const value = std.mem.readInt(u64, bytes[idx * 8 ..][0..8], .big);
                const base_leaf: u32 = @intCast(idx * 64);
                const valid_bits: u32 = if (next_leaf <= base_leaf)
                    0
                else
                    @min(64, next_leaf - base_leaf);
                const allowed_mask: u64 = if (valid_bits == 0)
                    0
                else if (valid_bits == 64)
                    std.math.maxInt(u64)
                else
                    (@as(u64, 1) << @intCast(valid_bits)) - 1;
                if ((value & ~allowed_mask) != 0) return error.CorruptState;
                word.* = value;
            }
            assert(words.len == used_leaves_words);
            return words;
        }

        fn encode_public_key(id: *const Id, root: *const Hash) PublicKey {
            var pk: PublicKey = undefined;
            std.mem.writeInt(u32, pk[0..4], params.lms_type, .big);
            std.mem.writeInt(u32, pk[4..8], params.lmots_type, .big);
            pk[8..24].* = id.*;
            pk[24..][0..m].* = root.*;
            assert(std.mem.readInt(u32, pk[0..4], .big) == params.lms_type);
            assert(std.mem.readInt(u32, pk[4..8], .big) == params.lmots_type);
            return pk;
        }

        fn compute_state_checksum(
            payload: *const [state_payload_length]u8,
        ) [state_checksum_length]u8 {
            assert(payload.len == state_payload_length);
            var hasher = sha256.Hasher.init();
            hasher.update(state_checksum_domain);
            hasher.update(payload);
            const checksum = hasher.final();
            assert(checksum.len == state_checksum_length);
            return checksum;
        }

        /// Computes the LM-OTS public key `K` for leaf `q` (RFC 8554 Algorithm 1 + Appendix A).
        fn derive_lmots_public_key(id: *const Id, seed: *const [m]u8, q: u32) Hash {
            assert(q < max_signatures);
            var q_be: [4]u8 = undefined;
            std.mem.writeInt(u32, &q_be, q, .big);

            var k_hasher = sha256.Hasher.init();
            k_hasher.update(id);
            k_hasher.update(&q_be);
            k_hasher.update(&d_pblc);

            var block = init_chain_block(m, id, q);
            var state: [8]u32 = undefined;
            defer {
                std.crypto.secureZero(u8, &block);
                std.crypto.secureZero(u32, &state);
            }

            var chain: u16 = 0;
            while (chain < p) : (chain += 1) {
                std.mem.writeInt(u16, block[20..22], chain, .big);
                block[22] = 0xff;
                block[23..][0..m].* = seed.*;

                state = sha256_iv;
                sha256.compress(&state, &block, "");
                write_truncated_digest(m, &state, block[23..][0..m]);

                var step: u8 = 0;
                while (step < max_chain_steps) : (step += 1) {
                    block[22] = step;
                    state = sha256_iv;
                    sha256.compress(&state, &block, "");
                    write_truncated_digest(m, &state, block[23..][0..m]);
                }
                k_hasher.update(block[23..][0..m]);
            }
            assert(chain == p);
            const full = k_hasher.final();
            return full[0..m].*;
        }

        /// Iterative bottom-up Merkle tree construction (RFC 8554 Section 5.3).
        fn build_merkle_tree(
            id: *const Id,
            seed: *const [m]u8,
            tree: *[tree_node_count]Hash,
        ) void {
            assert(tree.len == tree_node_count);
            tree[0] = @splat(0);

            var q: u32 = 0;
            while (q < max_signatures) : (q += 1) {
                const ots_pk = derive_lmots_public_key(id, seed, q);
                hash_leaf(m, id, max_signatures + q, &ots_pk, &tree[max_signatures + q]);
            }
            assert(q == max_signatures);

            var blocks = init_internal_blocks(m, id);
            var r: u32 = max_signatures;
            while (r > 1) {
                r -= 1;
                hash_internal_buf(m, &blocks, r, &tree[2 * r], &tree[2 * r + 1], &tree[r]);
            }
            assert(r == 1);
        }

        /// Computes the LM-OTS signature (RFC 8554 Algorithm 3 + Appendix A) into `out`.
        fn sign_lmots(
            id: *const Id,
            seed: *const [m]u8,
            q: u32,
            message: []const u8,
            random_c: *const [m]u8,
            out: *LmotsSignature,
        ) void {
            assert(q < max_signatures);
            std.mem.writeInt(u32, out[0..4], params.lmots_type, .big);
            out[4..][0..m].* = random_c.*;

            const digest = hash_message(m, id, q, random_c, message);
            const checksum = compute_checksum(m, w, ls, &digest);
            var v_buf: [m + 2]u8 = undefined;
            v_buf[0..m].* = digest;
            std.mem.writeInt(u16, v_buf[m..][0..2], checksum, .big);

            var block = init_chain_block(m, id, q);
            var state: [8]u32 = undefined;
            defer {
                std.crypto.secureZero(u8, &block);
                std.crypto.secureZero(u32, &state);
            }

            var chain: u16 = 0;
            while (chain < p) : (chain += 1) {
                const a = coef(w, &v_buf, chain);
                assert(a <= max_chain_steps);

                std.mem.writeInt(u16, block[20..22], chain, .big);
                block[22] = 0xff;
                block[23..][0..m].* = seed.*;

                state = sha256_iv;
                sha256.compress(&state, &block, "");
                write_truncated_digest(m, &state, block[23..][0..m]);

                var step: u8 = 0;
                while (step < a) : (step += 1) {
                    block[22] = step;
                    state = sha256_iv;
                    sha256.compress(&state, &block, "");
                    write_truncated_digest(m, &state, block[23..][0..m]);
                }
                const dest_off: usize = 4 + m + @as(usize, chain) * m;
                out[dest_off..][0..m].* = block[23..][0..m].*;
            }
            assert(chain == p);
        }

        /// Writes the `h`-node authentication path for `leaf_index` iteratively.
        fn write_auth_path(
            tree: *const [tree_node_count]Hash,
            leaf_index: u32,
            out_path: *[h * m]u8,
        ) void {
            assert(leaf_index < max_signatures);
            var node: u32 = max_signatures + leaf_index;
            for (0..h) |level| {
                const sibling: u32 = node ^ 1;
                assert(sibling >= 2 and sibling < tree_node_count);
                out_path[level * m ..][0..m].* = tree[sibling];
                node >>= 1;
            }
            assert(node == 1);
        }

        /// Recovers the candidate LM-OTS public key `Kc` (RFC 8554 Algorithm 4b).
        fn recover_lmots_public_key(
            id: *const Id,
            q: u32,
            message: []const u8,
            lmots_sig: *const LmotsSignature,
        ) Hash {
            assert(q < max_signatures);
            const random_c: *const [m]u8 = lmots_sig[4..][0..m];
            const digest = hash_message(m, id, q, random_c, message);
            const checksum = compute_checksum(m, w, ls, &digest);

            var v_buf: [m + 2]u8 = undefined;
            v_buf[0..m].* = digest;
            std.mem.writeInt(u16, v_buf[m..][0..2], checksum, .big);

            var q_be: [4]u8 = undefined;
            std.mem.writeInt(u32, &q_be, q, .big);

            var k_hasher = sha256.Hasher.init();
            k_hasher.update(id);
            k_hasher.update(&q_be);
            k_hasher.update(&d_pblc);

            var block = init_chain_block(m, id, q);
            var chain: u16 = 0;
            while (chain < p) : (chain += 1) {
                const a = coef(w, &v_buf, chain);
                assert(a <= max_chain_steps);

                const y_off: usize = 4 + m + @as(usize, chain) * m;
                std.mem.writeInt(u16, block[20..22], chain, .big);
                block[23..][0..m].* = lmots_sig[y_off..][0..m].*;

                var step: u8 = a;
                while (step < max_chain_steps) : (step += 1) {
                    block[22] = step;
                    var state = sha256_iv;
                    sha256.compress(&state, &block, "");
                    write_truncated_digest(m, &state, block[23..][0..m]);
                }
                k_hasher.update(block[23..][0..m]);
            }
            assert(chain == p);
            const full = k_hasher.final();
            return full[0..m].*;
        }

        /// Walks up the Merkle tree iteratively from `ots_pk` using `auth_path` (RFC 8554 Alg 6a).
        fn compute_root_from_path(
            id: *const Id,
            q: u32,
            ots_pk: *const Hash,
            auth_path: *const [h * m]u8,
        ) Hash {
            assert(q < max_signatures);
            var node_num: u32 = max_signatures + q;
            var current: Hash = undefined;
            hash_leaf(m, id, node_num, ots_pk, &current);

            var blocks = init_internal_blocks(m, id);
            var next: Hash = undefined;
            for (0..h) |level| {
                const sibling: *const Hash = auth_path[level * m ..][0..m];
                const parent = node_num >> 1;
                if ((node_num & 1) == 1) {
                    hash_internal_buf(m, &blocks, parent, sibling, &current, &next);
                } else {
                    hash_internal_buf(m, &blocks, parent, &current, sibling, &next);
                }
                current = next;
                node_num = parent;
            }
            assert(node_num == 1);
            return current;
        }
    };
}

// =============================================================================
// CNSA 2.0 SHA-256/192 parameter sets (NIST SP 800-208 Tables 3 & 4)
// =============================================================================

pub const LmsSha256M24H5W4 = Lms(.{
    .lms_type = lms_sha256_m24_h5,
    .lmots_type = lmots_sha256_n24_w4,
    .m = 24,
    .h = 5,
    .w = 4,
    .p = 51,
    .ls = 4,
});

pub const LmsSha256M24H10W4 = Lms(.{
    .lms_type = lms_sha256_m24_h10,
    .lmots_type = lmots_sha256_n24_w4,
    .m = 24,
    .h = 10,
    .w = 4,
    .p = 51,
    .ls = 4,
});

pub const LmsSha256M24H5W8 = Lms(.{
    .lms_type = lms_sha256_m24_h5,
    .lmots_type = lmots_sha256_n24_w8,
    .m = 24,
    .h = 5,
    .w = 8,
    .p = 26,
    .ls = 0,
});

pub const LmsSha256M24H10W8 = Lms(.{
    .lms_type = lms_sha256_m24_h10,
    .lmots_type = lmots_sha256_n24_w8,
    .m = 24,
    .h = 10,
    .w = 8,
    .p = 26,
    .ls = 0,
});

// =============================================================================
// RFC 8554 SHA-256/256 parameter sets (RFC 8554 Tables 1 & 2)
// =============================================================================

pub const LmsSha256M32H5W4 = Lms(.{
    .lms_type = lms_sha256_m32_h5,
    .lmots_type = lmots_sha256_n32_w4,
    .m = 32,
    .h = 5,
    .w = 4,
    .p = 67,
    .ls = 4,
});

pub const LmsSha256M32H10W4 = Lms(.{
    .lms_type = lms_sha256_m32_h10,
    .lmots_type = lmots_sha256_n32_w4,
    .m = 32,
    .h = 10,
    .w = 4,
    .p = 67,
    .ls = 4,
});

pub const LmsSha256M32H5W8 = Lms(.{
    .lms_type = lms_sha256_m32_h5,
    .lmots_type = lmots_sha256_n32_w8,
    .m = 32,
    .h = 5,
    .w = 8,
    .p = 34,
    .ls = 0,
});

/// Default CNSA 2.0 parameter sets (SHA-256/192, Winternitz w = 4).
pub const Cnsa2 = LmsSha256M24H10W4;
pub const Cnsa2Small = LmsSha256M24H5W4;

comptime {
    assert(LmsSha256M24H5W4.public_key_length == 48);
    assert(LmsSha256M24H5W4.signature_length == 1380);
    assert(LmsSha256M24H10W4.public_key_length == 48);
    assert(LmsSha256M24H10W4.signature_length == 1500);
    assert(LmsSha256M24H5W8.signature_length == 780);
    assert(LmsSha256M24H10W8.signature_length == 900);
    assert(LmsSha256M32H5W4.public_key_length == 56);
    assert(LmsSha256M32H5W4.signature_length == 2348);
    assert(LmsSha256M32H10W4.signature_length == 2508);
    assert(LmsSha256M32H5W8.signature_length == 1292);
}

// =============================================================================
// Tests (differential vs textbook stdlib Sha256 oracle, state safety, mutation, fuzzing)
// =============================================================================

const testing = std.testing;
const Prng = @import("../../../testing/prng.zig").Prng;
const fuzz = @import("../../../testing/fuzz.zig");

/// Independent textbook RFC 8554 / NIST SP 800-208 reference oracle built directly
/// on `std.crypto.hash.sha2.Sha256` with zero shared hashing logic.
fn NaiveOracle(comptime Scheme: type) type {
    const StdSha256 = std.crypto.hash.sha2.Sha256;
    const m = Scheme.m;
    const h = Scheme.h;
    const w = Scheme.w;
    const p = Scheme.p;
    const ls = Scheme.ls;
    const max_sigs = Scheme.max_signatures;
    const max_step: u8 = Scheme.max_chain_steps;

    return struct {
        fn std_hash(parts: []const []const u8) [m]u8 {
            var hasher = StdSha256.init(.{});
            for (parts) |part| hasher.update(part);
            var full: [32]u8 = undefined;
            hasher.final(&full);
            return full[0..m].*;
        }

        fn ref_coef(s: []const u8, i: usize) u8 {
            const per_byte: usize = 8 / @as(usize, w);
            const byte_val = s[i / per_byte];
            const shift: u3 = @intCast(8 - (@as(usize, w) * (i % per_byte) + @as(usize, w)));
            const mask: u8 = @intCast((@as(u16, 1) << w) - 1);
            return (byte_val >> shift) & mask;
        }

        fn ref_cksm(q_hash: *const [m]u8) [2]u8 {
            const u_count: usize = (m * 8) / @as(usize, w);
            const top: u16 = (@as(u16, 1) << w) - 1;
            var sum: u16 = 0;
            for (0..u_count) |i| sum += top - ref_coef(q_hash, i);
            var out: [2]u8 = undefined;
            std.mem.writeInt(u16, &out, sum << ls, .big);
            return out;
        }

        fn ref_x(id: *const [16]u8, seed: *const [m]u8, q: u32, i: u16) [m]u8 {
            var q_be: [4]u8 = undefined;
            var i_be: [2]u8 = undefined;
            std.mem.writeInt(u32, &q_be, q, .big);
            std.mem.writeInt(u16, &i_be, i, .big);
            const tag = [_]u8{0xff};
            return std_hash(&.{ id, &q_be, &i_be, &tag, seed });
        }

        fn ref_ots_pk(id: *const [16]u8, seed: *const [m]u8, q: u32) [m]u8 {
            var q_be: [4]u8 = undefined;
            std.mem.writeInt(u32, &q_be, q, .big);
            var k_hasher = StdSha256.init(.{});
            k_hasher.update(id);
            k_hasher.update(&q_be);
            k_hasher.update(&.{ 0x80, 0x80 });

            for (0..p) |i| {
                var i_be: [2]u8 = undefined;
                std.mem.writeInt(u16, &i_be, @intCast(i), .big);
                var tmp = ref_x(id, seed, q, @intCast(i));
                for (0..max_step) |j| {
                    const j_byte = [_]u8{@intCast(j)};
                    tmp = std_hash(&.{ id, &q_be, &i_be, &j_byte, &tmp });
                }
                k_hasher.update(&tmp);
            }
            var full: [32]u8 = undefined;
            k_hasher.final(&full);
            return full[0..m].*;
        }

        fn ref_build_tree(
            id: *const [16]u8,
            seed: *const [m]u8,
            tree: *[Scheme.tree_node_count][m]u8,
        ) void {
            tree[0] = @splat(0);
            for (0..max_sigs) |q_idx| {
                const r: u32 = max_sigs + @as(u32, @intCast(q_idx));
                var r_be: [4]u8 = undefined;
                std.mem.writeInt(u32, &r_be, r, .big);
                const k = ref_ots_pk(id, seed, @intCast(q_idx));
                tree[r] = std_hash(&.{ id, &r_be, &.{ 0x82, 0x82 }, &k });
            }
            var r: u32 = max_sigs;
            while (r > 1) {
                r -= 1;
                var r_be: [4]u8 = undefined;
                std.mem.writeInt(u32, &r_be, r, .big);
                tree[r] = std_hash(&.{
                    id, &r_be, &.{ 0x83, 0x83 }, &tree[2 * r], &tree[2 * r + 1],
                });
            }
        }

        fn ref_public_key(id: *const [16]u8, root: *const [m]u8) Scheme.PublicKey {
            var pk: Scheme.PublicKey = undefined;
            std.mem.writeInt(u32, pk[0..4], Scheme.spec.lms_type, .big);
            std.mem.writeInt(u32, pk[4..8], Scheme.spec.lmots_type, .big);
            pk[8..24].* = id.*;
            pk[24..][0..m].* = root.*;
            return pk;
        }

        fn ref_sign(
            id: *const [16]u8,
            seed: *const [m]u8,
            tree: *const [Scheme.tree_node_count][m]u8,
            q: u32,
            msg: []const u8,
            random_c: *const [m]u8,
        ) Scheme.Signature {
            var sig: Scheme.Signature = undefined;
            var q_be: [4]u8 = undefined;
            std.mem.writeInt(u32, &q_be, q, .big);
            sig[0..4].* = q_be;
            std.mem.writeInt(u32, sig[4..8], Scheme.spec.lmots_type, .big);
            sig[8..][0..m].* = random_c.*;

            const q_hash = std_hash(&.{ id, &q_be, &.{ 0x81, 0x81 }, random_c, msg });
            var v_buf: [m + 2]u8 = undefined;
            v_buf[0..m].* = q_hash;
            v_buf[m..][0..2].* = ref_cksm(&q_hash);

            for (0..p) |i| {
                const a = ref_coef(&v_buf, i);
                var i_be: [2]u8 = undefined;
                std.mem.writeInt(u16, &i_be, @intCast(i), .big);
                var tmp = ref_x(id, seed, q, @intCast(i));
                for (0..a) |j| {
                    const j_byte = [_]u8{@intCast(j)};
                    tmp = std_hash(&.{ id, &q_be, &i_be, &j_byte, &tmp });
                }
                sig[8 + m + i * m ..][0..m].* = tmp;
            }
            const lms_off = 4 + Scheme.lmots_signature_length;
            std.mem.writeInt(u32, sig[lms_off..][0..4], Scheme.spec.lms_type, .big);

            var node: u32 = max_sigs + q;
            for (0..h) |level| {
                sig[lms_off + 4 + level * m ..][0..m].* = tree[node ^ 1];
                node >>= 1;
            }
            return sig;
        }

        fn ref_verify(pk: []const u8, msg: []const u8, sig: []const u8) bool {
            if (pk.len != Scheme.public_key_length or sig.len != Scheme.signature_length) {
                return false;
            }
            if (std.mem.readInt(u32, pk[0..4], .big) != Scheme.spec.lms_type) return false;
            if (std.mem.readInt(u32, pk[4..8], .big) != Scheme.spec.lmots_type) return false;
            const q = std.mem.readInt(u32, sig[0..4], .big);
            if (q >= max_sigs) return false;
            if (std.mem.readInt(u32, sig[4..8], .big) != Scheme.spec.lmots_type) return false;
            const lms_off = 4 + Scheme.lmots_signature_length;
            if (std.mem.readInt(u32, sig[lms_off..][0..4], .big) != Scheme.spec.lms_type) {
                return false;
            }
            const id: *const [16]u8 = pk[8..24];
            var q_be: [4]u8 = undefined;
            std.mem.writeInt(u32, &q_be, q, .big);
            const random_c = sig[8..][0..m];
            const q_hash = std_hash(&.{ id, &q_be, &.{ 0x81, 0x81 }, random_c, msg });
            var v_buf: [m + 2]u8 = undefined;
            v_buf[0..m].* = q_hash;
            v_buf[m..][0..2].* = ref_cksm(&q_hash);

            var k_hasher = StdSha256.init(.{});
            k_hasher.update(id);
            k_hasher.update(&q_be);
            k_hasher.update(&.{ 0x80, 0x80 });
            for (0..p) |i| {
                const a = ref_coef(&v_buf, i);
                var i_be: [2]u8 = undefined;
                std.mem.writeInt(u16, &i_be, @intCast(i), .big);
                var tmp: [m]u8 = sig[8 + m + i * m ..][0..m].*;
                var j: usize = a;
                while (j < max_step) : (j += 1) {
                    const j_byte = [_]u8{@intCast(j)};
                    tmp = std_hash(&.{ id, &q_be, &i_be, &j_byte, &tmp });
                }
                k_hasher.update(&tmp);
            }
            var k_full: [32]u8 = undefined;
            k_hasher.final(&k_full);
            var node_num: u32 = max_sigs + q;
            var r_be: [4]u8 = undefined;
            std.mem.writeInt(u32, &r_be, node_num, .big);
            var cur = std_hash(&.{ id, &r_be, &.{ 0x82, 0x82 }, k_full[0..m] });

            for (0..h) |level| {
                const sib = sig[lms_off + 4 + level * m ..][0..m];
                const parent = node_num >> 1;
                std.mem.writeInt(u32, &r_be, parent, .big);
                cur = if ((node_num & 1) == 1)
                    std_hash(&.{ id, &r_be, &.{ 0x83, 0x83 }, sib, &cur })
                else
                    std_hash(&.{ id, &r_be, &.{ 0x83, 0x83 }, &cur, sib });
                node_num = parent;
            }
            return std.mem.eql(u8, &cur, pk[24..][0..m]);
        }
    };
}

fn test_differential_all_leaves(comptime Scheme: type, seed_tag: u64) !void {
    const Oracle = NaiveOracle(Scheme);
    var prng = Prng.init(seed_tag);
    var id: Scheme.Id = undefined;
    var seed: [Scheme.m]u8 = undefined;
    prng.fill(&id);
    prng.fill(&seed);

    var kp = Scheme.keygen(&id, &seed);
    defer kp.state.zeroize();

    var ref_tree: [Scheme.tree_node_count][Scheme.m]u8 = undefined;
    Oracle.ref_build_tree(&id, &seed, &ref_tree);
    const ref_pk = Oracle.ref_public_key(&id, &ref_tree[1]);
    try testing.expectEqualSlices(u8, &ref_pk, &kp.public_key);
    try testing.expectEqualSlices(u8, &ref_pk, &Scheme.public_key(&kp.state));

    var msg_buf: [128]u8 = undefined;
    var random_c: [Scheme.m]u8 = undefined;
    for (0..Scheme.max_signatures) |q| {
        const msg_len: usize = @intCast(prng.below(msg_buf.len + 1));
        prng.fill(msg_buf[0..msg_len]);
        prng.fill(&random_c);
        const msg = msg_buf[0..msg_len];

        try testing.expectEqual(
            Scheme.max_signatures - @as(u32, @intCast(q)),
            Scheme.remaining_signatures(&kp.state),
        );
        const sig = try Scheme.sign(&kp.state, msg, &random_c);
        const ref_sig = Oracle.ref_sign(&id, &seed, &ref_tree, @intCast(q), msg, &random_c);

        try testing.expectEqualSlices(u8, &ref_sig, &sig);
        try testing.expect(Scheme.verify(&kp.public_key, msg, &sig));
        try testing.expect(Oracle.ref_verify(&kp.public_key, msg, &sig));
    }
    try testing.expectEqual(@as(u32, 0), Scheme.remaining_signatures(&kp.state));
    try testing.expectError(error.KeyExhausted, Scheme.sign(&kp.state, "extra", &random_c));
    try testing.expectError(error.KeyExhausted, Scheme.reserve_leaf(&kp.state));
}

test "pq/lms: differential vs textbook oracle across all 32 leaves (M24 & M32, W4 & W8)" {
    try test_differential_all_leaves(LmsSha256M24H5W4, 0x1111_2222);
    try test_differential_all_leaves(LmsSha256M24H5W8, 0x3333_4444);
    try test_differential_all_leaves(LmsSha256M32H5W4, 0x5555_6666);
    try test_differential_all_leaves(LmsSha256M32H5W8, 0x7777_8888);
}

test "pq/lms: H10 CNSA 2.0 and M32 keygen, sign, verify, and oracle parity" {
    const schemes = .{ Cnsa2, LmsSha256M24H10W8, LmsSha256M32H10W4 };
    inline for (schemes, 0..) |Scheme, idx| {
        var prng = Prng.init(0x9000 + idx);
        var id: Scheme.Id = undefined;
        var seed: [Scheme.m]u8 = undefined;
        var random_c: [Scheme.m]u8 = undefined;
        prng.fill(&id);
        prng.fill(&seed);
        prng.fill(&random_c);

        var kp = Scheme.keygen(&id, &seed);
        defer kp.state.zeroize();
        try testing.expectEqual(@as(u32, 1024), Scheme.remaining_signatures(&kp.state));

        const sig0 = try Scheme.sign(&kp.state, "cnsa-2.0-block-0", &random_c);
        try testing.expect(Scheme.verify(&kp.public_key, "cnsa-2.0-block-0", &sig0));
        try testing.expect(NaiveOracle(Scheme).ref_verify(
            &kp.public_key,
            "cnsa-2.0-block-0",
            &sig0,
        ));
        try testing.expectEqual(@as(u32, 1023), Scheme.remaining_signatures(&kp.state));

        const sig1 = try Scheme.sign(&kp.state, "", &random_c);
        try testing.expect(Scheme.verify(&kp.public_key, "", &sig1));
        try testing.expect(!Scheme.verify(&kp.public_key, "x", &sig1));
    }
}

test "pq/lms: state encoding, single-bit corruption rejection, and crash-restart leaf safety" {
    var id: Cnsa2Small.Id = @splat(0xab);
    var seed: [Cnsa2Small.m]u8 = @splat(0xcd);
    var random_c: [Cnsa2Small.m]u8 = @splat(0xef);

    var kp = Cnsa2Small.keygen(&id, &seed);
    defer kp.state.zeroize();

    // Unreserved leaf must be rejected with LeafNotReserved; out-of-range with InvalidLeafIndex.
    try testing.expectError(
        error.LeafNotReserved,
        Cnsa2Small.sign_with_reserved_leaf(&kp.state, 0, "msg", &random_c),
    );
    try testing.expectError(
        error.InvalidLeafIndex,
        Cnsa2Small.sign_with_reserved_leaf(&kp.state, Cnsa2Small.max_signatures, "msg", &random_c),
    );

    // Reserve leaf 0, persist state, simulate crash before signing completes, then restart.
    const reserved0 = try Cnsa2Small.reserve_leaf(&kp.state);
    try testing.expectEqual(@as(u32, 0), reserved0);
    const persisted = Cnsa2Small.encode_state(&kp.state);

    // Every single byte flip across the entire encoded state must fail with CorruptState.
    for (0..persisted.len) |byte_idx| {
        var corrupted = persisted;
        corrupted[byte_idx] ^= 0x01;
        try testing.expectError(error.CorruptState, Cnsa2Small.decode_state(&corrupted));
    }
    const truncated = persisted[0 .. persisted.len - 1];
    try testing.expectError(error.CorruptState, Cnsa2Small.decode_state(truncated));
    try testing.expectError(error.CorruptState, LmsSha256M24H5W8.decode_state(&persisted));

    // Reload after simulated crash: leaf 0 is burned, next reserve yields leaf 1 (no reuse!).
    var restored = try Cnsa2Small.decode_state(&persisted);
    defer restored.zeroize();
    try testing.expectEqual(@as(u32, 1), restored.next_leaf);
    try testing.expectEqual(@as(u32, 31), Cnsa2Small.remaining_signatures(&restored));
    try testing.expectEqualSlices(u8, &kp.public_key, &Cnsa2Small.public_key(&restored));

    const reserved1 = try Cnsa2Small.reserve_leaf(&restored);
    try testing.expectEqual(@as(u32, 1), reserved1);
    const sig1 = try Cnsa2Small.sign_with_reserved_leaf(
        &restored,
        reserved1,
        "post-crash",
        &random_c,
    );
    try testing.expect(Cnsa2Small.verify(&kp.public_key, "post-crash", &sig1));

    // Exhaust remaining leaves and check round-trip at next_leaf == max_signatures.
    while (Cnsa2Small.remaining_signatures(&restored) > 0) {
        _ = try Cnsa2Small.sign(&restored, "drain", &random_c);
    }
    const exhausted_bytes = Cnsa2Small.encode_state(&restored);
    var exhausted = try Cnsa2Small.decode_state(&exhausted_bytes);
    defer exhausted.zeroize();
    try testing.expectEqual(@as(u32, 0), Cnsa2Small.remaining_signatures(&exhausted));
    try testing.expectError(error.KeyExhausted, Cnsa2Small.reserve_leaf(&exhausted));
}

fn test_mutations_for_scheme(comptime Scheme: type) !void {
    const id: Scheme.Id = @splat(0x33);
    const seed: [Scheme.m]u8 = @splat(0x77);
    const random_c: [Scheme.m]u8 = @splat(0x99);
    const message = "needlefish-lms-mutation-test-message";

    var kp = Scheme.keygen(&id, &seed);
    defer kp.state.zeroize();
    // Use leaf 17 (non-trivial mixed left/right Merkle path bits).
    for (0..17) |_| _ = try Scheme.reserve_leaf(&kp.state);
    const sig = try Scheme.sign(&kp.state, message, &random_c);
    try testing.expect(Scheme.verify(&kp.public_key, message, &sig));

    // Flip every byte of public key: lms_type, lmots_type, I, T[1].
    for (0..Scheme.public_key_length) |idx| {
        var bad_pk = kp.public_key;
        bad_pk[idx] ^= 0x80;
        try testing.expect(!Scheme.verify(&bad_pk, message, &sig));
    }

    // Flip key positions across every field of signature:
    // q, lmots_type, C, y[0], y[mid], y[p-1], sig_lms_type, and every auth path node.
    const lmots_end = 4 + Scheme.lmots_signature_length;
    const probe_offsets = [_]usize{
        0,
        3,
        4,
        7,
        8,
        8 + Scheme.m - 1,
        8 + Scheme.m,
        8 + Scheme.m + (Scheme.p / 2) * Scheme.m,
        lmots_end - 1,
        lmots_end,
        lmots_end + 3,
    };
    for (probe_offsets) |off| {
        var bad_sig = sig;
        bad_sig[off] ^= 0x01;
        try testing.expect(!Scheme.verify(&kp.public_key, message, &bad_sig));
    }
    for (0..Scheme.h) |level| {
        var bad_sig = sig;
        bad_sig[lmots_end + 4 + level * Scheme.m] ^= 0x40;
        try testing.expect(!Scheme.verify(&kp.public_key, message, &bad_sig));
    }

    // Out-of-range q values must fail cleanly.
    var bad_q_sig = sig;
    std.mem.writeInt(u32, bad_q_sig[0..4], Scheme.max_signatures, .big);
    try testing.expect(!Scheme.verify(&kp.public_key, message, &bad_q_sig));
    std.mem.writeInt(u32, bad_q_sig[0..4], 0xffff_ffff, .big);
    try testing.expect(!Scheme.verify(&kp.public_key, message, &bad_q_sig));

    // Message mutations (bit flip, truncation, extension).
    var bad_msg = message.*;
    bad_msg[5] ^= 0x01;
    try testing.expect(!Scheme.verify(&kp.public_key, &bad_msg, &sig));
    try testing.expect(!Scheme.verify(&kp.public_key, message[0 .. message.len - 1], &sig));
    try testing.expect(!Scheme.verify(&kp.public_key, message ++ "!", &sig));

    // Wrong slice lengths must fail cleanly.
    const short_pk = kp.public_key[0 .. kp.public_key.len - 1];
    try testing.expect(!Scheme.verify_slice(short_pk, message, &sig));
    try testing.expect(!Scheme.verify_slice(&kp.public_key, message, sig[0 .. sig.len - 1]));
}

test "pq/lms: comprehensive negative and bit-flip mutation suite (M24 & M32)" {
    try test_mutations_for_scheme(LmsSha256M24H5W4);
    try test_mutations_for_scheme(LmsSha256M32H5W4);
}

const FuzzFixture = struct {
    pk_m24: Cnsa2Small.PublicKey,
    sig_m24: Cnsa2Small.Signature,
};

fn fuzz_lms_verify_and_decode(fixture: FuzzFixture, input: []const u8) anyerror!void {
    // 1. Arbitrary bytes as state must never panic (and practically never decode).
    if (Cnsa2Small.decode_state(input)) |state| {
        var copy = state;
        copy.zeroize();
    } else |_| {}

    // 2. Arbitrary bytes fed directly into verify_slice against a fixed valid pk.
    const msg_len = @min(input.len, 32);
    const msg = input[0..msg_len];
    const sig_slice = if (input.len > msg_len) input[msg_len..] else input;
    const accepted_random = Cnsa2Small.verify_slice(&fixture.pk_m24, msg, sig_slice);
    try testing.expect(!accepted_random);

    // 3. Fuzz-constructed pk + sig of exact lengths (forcing full Alg 6a & 4b execution).
    if (input.len >= 4) {
        var pk = fixture.pk_m24;
        var sig = fixture.sig_m24;
        const pos_sig = std.mem.readInt(u16, input[0..2], .little) % sig.len;
        const delta = input[2] | 1;
        sig[pos_sig] ^= delta;
        try testing.expect(!Cnsa2Small.verify(&pk, "fuzz-anchor-msg", &sig));
        try testing.expect(!NaiveOracle(Cnsa2Small).ref_verify(&pk, "fuzz-anchor-msg", &sig));

        const pos_pk = input[3] % pk.len;
        pk[pos_pk] ^= delta;
        try testing.expect(!Cnsa2Small.verify(&pk, "fuzz-anchor-msg", &fixture.sig_m24));
    }
    // 4. Valid headers with arbitrary fuzz-derived body bytes (full Alg 4b + 6a path).
    var rand_pk: Cnsa2Small.PublicKey = @splat(0);
    var rand_sig: Cnsa2Small.Signature = @splat(0);
    const pk_copy = @min(input.len, rand_pk.len);
    @memcpy(rand_pk[0..pk_copy], input[0..pk_copy]);
    const sig_copy = @min(input.len, rand_sig.len);
    @memcpy(rand_sig[0..sig_copy], input[0..sig_copy]);
    std.mem.writeInt(u32, rand_pk[0..4], lms_sha256_m24_h5, .big);
    std.mem.writeInt(u32, rand_pk[4..8], lmots_sha256_n24_w4, .big);
    const q_val: u32 = if (input.len > 0) input[0] % Cnsa2Small.max_signatures else 0;
    std.mem.writeInt(u32, rand_sig[0..4], q_val, .big);
    std.mem.writeInt(u32, rand_sig[4..8], lmots_sha256_n24_w4, .big);
    const lms_off = 4 + Cnsa2Small.lmots_signature_length;
    std.mem.writeInt(u32, rand_sig[lms_off..][0..4], lms_sha256_m24_h5, .big);
    try testing.expect(!Cnsa2Small.verify(&rand_pk, msg, &rand_sig));
    try testing.expect(!NaiveOracle(Cnsa2Small).ref_verify(&rand_pk, msg, &rand_sig));
}

test "pq/lms: fuzz verify_slice, mutated signatures, and decode_state" {
    const id: Cnsa2Small.Id = @splat(0x5a);
    const seed: [Cnsa2Small.m]u8 = @splat(0xa5);
    const random_c: [Cnsa2Small.m]u8 = @splat(0x1f);
    var kp = Cnsa2Small.keygen(&id, &seed);
    defer kp.state.zeroize();
    const sig = try Cnsa2Small.sign(&kp.state, "fuzz-anchor-msg", &random_c);
    try testing.expect(Cnsa2Small.verify(&kp.public_key, "fuzz-anchor-msg", &sig));

    const fixture: FuzzFixture = .{
        .pk_m24 = kp.public_key,
        .sig_m24 = sig,
    };
    try fuzz.run_bytes(fixture, fuzz_lms_verify_and_decode, .{
        .input_size_max = 1600,
        .iterations = 256,
    });
}

test "pq/lms: duplicate leaf signing, unreserved leaf, rollback floor, and keygen_into" {
    const id: Cnsa2Small.Id = @splat(0x21);
    const seed: [Cnsa2Small.m]u8 = @splat(0x43);
    const random_c: [Cnsa2Small.m]u8 = @splat(0x65);

    var state: Cnsa2Small.State = undefined;
    var pk: Cnsa2Small.PublicKey = undefined;
    Cnsa2Small.keygen_into(&state, &pk, &id, &seed);
    defer state.zeroize();

    var kp_ref = Cnsa2Small.keygen(&id, &seed);
    defer kp_ref.state.zeroize();
    try testing.expectEqualSlices(u8, &kp_ref.public_key, &pk);

    // Unreserved leaf index (>= next_leaf) must fail with LeafNotReserved.
    try testing.expectError(
        error.LeafNotReserved,
        Cnsa2Small.sign_with_reserved_leaf(&state, 0, "m0", &random_c),
    );

    const leaf0 = try Cnsa2Small.reserve_leaf(&state);
    try testing.expectEqual(@as(u32, 0), leaf0);
    try testing.expectError(
        error.LeafNotReserved,
        Cnsa2Small.sign_with_reserved_leaf(&state, 1, "m1", &random_c),
    );

    const sig0 = try Cnsa2Small.sign_with_reserved_leaf(&state, leaf0, "m0", &random_c);
    try testing.expect(Cnsa2Small.verify(&pk, "m0", &sig0));
    try testing.expect(Cnsa2Small.is_leaf_used(&state, leaf0));

    // Re-signing with the same leaf_index must fail with LeafAlreadyUsed.
    try testing.expectError(
        error.LeafAlreadyUsed,
        Cnsa2Small.sign_with_reserved_leaf(&state, leaf0, "m0-replay", &random_c),
    );

    // Persisted used_leaves bitmap survives encode/decode and still blocks leaf0 reuse.
    const encoded = Cnsa2Small.encode_state(&state);
    var reloaded = try Cnsa2Small.decode_state_with_floor(&encoded, 1);
    defer reloaded.zeroize();
    try testing.expect(Cnsa2Small.is_leaf_used(&reloaded, leaf0));
    try testing.expectError(
        error.LeafAlreadyUsed,
        Cnsa2Small.sign_with_reserved_leaf(&reloaded, leaf0, "m0-after-reload", &random_c),
    );

    // decode_state_with_floor accepts floor <= next_leaf and rejects floor > next_leaf.
    var floor_zero = try Cnsa2Small.decode_state_with_floor(&encoded, 0);
    defer floor_zero.zeroize();
    try testing.expectEqual(@as(u32, 1), floor_zero.next_leaf);
    try testing.expectError(
        error.StateRollback,
        Cnsa2Small.decode_state_with_floor(&encoded, 2),
    );
}

test "pq/lms: RFC 8554 Appendix F Test Case 1 public key structural parsing" {
    const hex = @import("../../primitives/hex.zig");
    const rfc8554_tc1_pk_hex =
        "00000005" ++
        "00000004" ++
        "61a5d57d37f5e46bfb7520806b07a1b8" ++
        "50650e3b31fe4a773ea29a07f09cf2ea30e579f0df58ef8e298da0434cb2b878";
    const pk_bytes = try hex.decode_array(LmsSha256M32H5W8.public_key_length, rfc8554_tc1_pk_hex);

    const parsed = try LmsSha256M32H5W8.parse_public_key(&pk_bytes);
    try testing.expectEqualSlices(u8, &pk_bytes, &parsed);
    try testing.expectEqual(lms_sha256_m32_h5, std.mem.readInt(u32, parsed[0..4], .big));
    try testing.expectEqual(lmots_sha256_n32_w8, std.mem.readInt(u32, parsed[4..8], .big));

    // Wrong parameter sets and truncated keys must be rejected.
    try testing.expectError(error.InvalidPublicKey, LmsSha256M32H5W4.parse_public_key(&pk_bytes));
    try testing.expectError(error.InvalidPublicKey, Cnsa2Small.parse_public_key(&pk_bytes));
    try testing.expectError(
        error.InvalidPublicKey,
        LmsSha256M32H5W8.parse_public_key(pk_bytes[0 .. pk_bytes.len - 1]),
    );

    // Full verification path with an invalid signature cleanly returns false.
    var bad_sig: LmsSha256M32H5W8.Signature = @splat(0);
    std.mem.writeInt(u32, bad_sig[4..8], lmots_sha256_n32_w8, .big);
    const lms_off = 4 + LmsSha256M32H5W8.lmots_signature_length;
    std.mem.writeInt(u32, bad_sig[lms_off..][0..4], lms_sha256_m32_h5, .big);
    try testing.expect(!LmsSha256M32H5W8.verify(&parsed, "RFC 8554 Test Case 1", &bad_sig));
}
