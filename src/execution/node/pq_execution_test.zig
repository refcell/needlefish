//! End-to-end post-quantum execution layer proofs:
//! 1. Multi-algorithm swap execution in a single block across 4 native `0x7a` PQ transactions
//!    (ML-DSA-44, ML-DSA-65, ML-DSA-87, Hybrid secp256k1+ML-DSA-87), including contract
//!    deployment and an in-EVM call to EIP-8355 precompile `0x14` (`VERIFY_MLDSA87`).
//! 2. Fork isolation (`ChainSpec.post_quantum_time`), pre-activation rejection of `0x7a` and
//!    EIP-8355 `0x12..0x14`, forged hybrid/PQ signatures, field mutations, algorithm
//!    substitution, and exact EIP-8355 intrinsic gas surcharge enforcement.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const primitives = @import("../../common/primitives/root.zig");
const rlp = @import("../../common/rlp/root.zig");
const consensus = @import("../../common/consensus/root.zig");
const scheme = @import("../../common/crypto/scheme/root.zig");
const pq = @import("../../common/crypto/pq/root.zig");
const chainspec = @import("../chainspec/root.zig");
const evm = @import("../evm/root.zig");
const op = evm.opcode;
const txpool_validate = @import("../txpool/validate.zig");
const executor_module = @import("executor.zig");
const state_db = @import("state_db.zig");
const test_fixture = @import("test_fixture.zig");

const Address = primitives.Address;
const Executor = executor_module.Executor;
const StateDb = state_db.StateDb;
const pq_tx = consensus.pq_tx;

const eth: u256 = 1_000_000_000_000_000_000;
const pq_activation_time: u64 = 100;

fn pq_spec() chainspec.ChainSpec {
    var spec = chainspec.ChainSpec.presets.l1_dev;
    spec.post_quantum_time = pq_activation_time;
    return spec;
}

fn executor_config() executor_module.Config {
    return .{
        .scratch_bytes = 2 << 20,
        .transactions_max = 64,
        .evm = .{ .memory_bytes_max = 1 << 20, .code_arena_bytes = 1 << 20 },
        .limits = .{
            .accounts_max = 256,
            .slots_max = 1024,
            .transient_slots_max = 64,
            .journal_entries_max = 4096,
            .logs_max = 64,
            .log_data_bytes_max = 4096,
            .code_bytes_max = 1 << 16,
        },
    };
}

const Fixture = struct {
    db: StateDb,
    executor: Executor,

    fn init(fixture: *Fixture, spec: *const chainspec.ChainSpec) !void {
        fixture.db = try StateDb.init(testing.allocator, .{
            .trie = .{ .accounts_max = 256, .account_nodes_max = 4096, .storage_nodes_max = 4096 },
            .code_bytes_max = 1 << 16,
            .codes_max = 64,
        });
        errdefer fixture.db.deinit(testing.allocator);
        try test_fixture.put_base_time_proxy(&fixture.db, spec);
        fixture.executor = try Executor.init(
            testing.allocator,
            spec,
            &fixture.db,
            executor_config(),
        );
    }

    fn deinit(fixture: *Fixture) void {
        fixture.executor.deinit(testing.allocator);
        fixture.db.deinit(testing.allocator);
    }
};

fn block_env(number: u64, timestamp: u64) executor_module.BlockEnv {
    return .{
        .number = number,
        .timestamp = timestamp,
        .beneficiary = @splat(0xcb),
        .gas_limit = 30_000_000,
        .base_fee = 10,
        .prev_randao = @splat(0),
        .parent_hash = @splat(0),
        .parent_beacon_block_root = @splat(0),
        .excess_blob_gas = 0,
    };
}

/// Runtime contract that forwards calldata to EIP-8355 precompile `0x14` (`VERIFY_MLDSA87`),
/// stores the 32-byte verification output word in slot 0 and `RETURNDATASIZE` in slot 1.
const verifier_runtime = [_]u8{
    op.CALLDATASIZE,   op.PUSH0, op.PUSH1,  32,              op.CALLDATACOPY,
    op.PUSH1,          32,       op.PUSH0,  op.CALLDATASIZE, op.PUSH1,
    32,                op.PUSH1, 0x14,      op.GAS,          op.STATICCALL,
    op.POP,            op.PUSH0, op.MLOAD,  op.PUSH0,        op.SSTORE,
    op.RETURNDATASIZE, op.PUSH1, 1,         op.SSTORE,       op.PUSH1,
    32,                op.PUSH0, op.RETURN,
};

/// Initcode deploying `verifier_runtime` (10-byte loader + 28-byte runtime).
const verifier_initcode = [_]u8{
    op.PUSH1, verifier_runtime.len,
    op.PUSH1, 10,
    op.PUSH0, op.CODECOPY,
    op.PUSH1, verifier_runtime.len,
    op.PUSH0, op.RETURN,
} ++ verifier_runtime;

fn compute_create_address(sender: [20]u8, nonce: u64) [20]u8 {
    var buf: [64]u8 = undefined;
    var enc = rlp.Encoder.init(&buf);
    const payload_len = rlp.bytes_length(&sender) + rlp.int_length(nonce);
    enc.list_header(payload_len);
    enc.bytes(&sender);
    enc.int(nonce);
    const digest = primitives.keccak256(enc.written());
    assert(digest.bytes.len == 32);
    return digest.bytes[12..32].*;
}

fn build_mldsa87_precompile_input(allocator: std.mem.Allocator) ![]u8 {
    const Dsa = pq.MlDsa87;
    const seed: [32]u8 = @splat(0x87);
    const msg = "EIP-8355 in-EVM verify from native 0x7a PQ transaction";
    const kp = Dsa.keygen_deterministic(&seed);
    const sig = try Dsa.sign(&kp.secret_key, msg, null);
    const total = Dsa.public_key_length + Dsa.signature_length + msg.len;
    const out = try allocator.alloc(u8, total);
    out[0..Dsa.public_key_length].* = kp.public_key;
    out[Dsa.public_key_length..][0..Dsa.signature_length].* = sig;
    @memcpy(out[Dsa.public_key_length + Dsa.signature_length ..], msg);
    assert(out.len == total);
    return out;
}

fn make_seed(comptime len: usize, tag: u8) [len]u8 {
    var out: [len]u8 = undefined;
    for (&out, 0..) |*b, idx| b.* = @truncate(idx *% 41 +% tag);
    return out;
}

fn classical_call_tx(
    buffer: []u8,
    chain_id: u64,
    nonce: u64,
    to: [20]u8,
    input: []const u8,
) ![]const u8 {
    var key: [32]u8 = @splat(0);
    key[31] = 9;
    const tx: consensus.Eip1559 = .{
        .chain_id = chain_id,
        .nonce = nonce,
        .max_priority_fee_per_gas = 1,
        .max_fee_per_gas = 100,
        .gas_limit = 500_000,
        .to = .{ .call = .{ .bytes = to } },
        .value = 0,
        .input = input,
        .access_list = .empty,
    };
    const envelope = try consensus.tx.sign(tx, key);
    return envelope.encode_to(buffer);
}

test "pq_execution: 4 swappable PQ schemes in one block with contract deploy and EIP-8355 0x14" {
    const spec = pq_spec();
    var f: Fixture = undefined;
    try f.init(&spec);
    defer f.deinit();

    const S44 = scheme.signature.MlDsa44;
    const S65 = scheme.signature.MlDsa65;
    const S87 = scheme.signature.MlDsa87;
    const SHyb = scheme.signature.HybridSecp256k1MlDsa87;

    const kp44 = S44.keygen_deterministic(&make_seed(S44.seed_length, 0x10));
    const kp65 = S65.keygen_deterministic(&make_seed(S65.seed_length, 0x11));
    const kp87 = S87.keygen_deterministic(&make_seed(S87.seed_length, 0x12));
    const kphyb = SHyb.keygen_deterministic(&make_seed(SHyb.seed_length, 0x20));

    const addr44 = S44.public_key_to_address(&kp44.public_key);
    const addr65 = S65.public_key_to_address(&kp65.public_key);
    const addr87 = S87.public_key_to_address(&kp87.public_key);
    const addrhyb = SHyb.public_key_to_address(&kphyb.public_key);

    try f.db.put_account(addr44, eth, 0, &.{});
    try f.db.put_account(addr65, eth, 0, &.{});
    try f.db.put_account(addr87, eth, 0, &.{});
    try f.db.put_account(addrhyb, eth, 0, &.{});
    const pre_root = try f.db.root();

    const to0: [20]u8 = @splat(0x22);
    const to1: [20]u8 = @splat(0x33);
    const deployed_addr = compute_create_address(addr87, 0);

    const precompile_calldata = try build_mldsa87_precompile_input(testing.allocator);
    defer testing.allocator.free(precompile_calldata);

    const tx0_buf = try testing.allocator.alloc(u8, 16_384);
    defer testing.allocator.free(tx0_buf);
    const tx1_buf = try testing.allocator.alloc(u8, 16_384);
    defer testing.allocator.free(tx1_buf);
    const tx2_buf = try testing.allocator.alloc(u8, 16_384);
    defer testing.allocator.free(tx2_buf);
    const tx3_buf = try testing.allocator.alloc(u8, 32_768);
    defer testing.allocator.free(tx3_buf);
    const scratch = try testing.allocator.alloc(u8, 32_768);
    defer testing.allocator.free(scratch);

    const surcharge44 = S44.algorithm_id.verify_gas_cost(32);
    const surcharge65 = S65.algorithm_id.verify_gas_cost(32);
    const surcharge87 = S87.algorithm_id.verify_gas_cost(32);
    const surcharge_hyb = SHyb.algorithm_id.verify_gas_cost(32);

    // Tx 0 (ML-DSA-44): exact-gas ETH transfer (21_000 + EIP-8355 ML-DSA-44 surcharge).
    const raw0 = try pq_tx.sign_with(S44, .{
        .chain_id = spec.chain_id,
        .nonce = 0,
        .max_priority_fee_per_gas = 2,
        .max_fee_per_gas = 100,
        .gas_limit = 21_000 + surcharge44,
        .to = .{ .call = .{ .bytes = to0 } },
        .value = 1_000,
        .input = &.{},
        .access_list = .empty,
    }, &kp44, null, tx0_buf);

    // Tx 1 (ML-DSA-65): exact-gas ETH transfer (21_000 + EIP-8355 ML-DSA-65 surcharge).
    const raw1 = try pq_tx.sign_with(S65, .{
        .chain_id = spec.chain_id,
        .nonce = 0,
        .max_priority_fee_per_gas = 3,
        .max_fee_per_gas = 100,
        .gas_limit = 21_000 + surcharge65,
        .to = .{ .call = .{ .bytes = to1 } },
        .value = 2_000,
        .input = &.{},
        .access_list = .empty,
    }, &kp65, null, tx1_buf);

    // Tx 2 (ML-DSA-87): deploys the EIP-8355 verifier contract.
    const raw2 = try pq_tx.sign_with(S87, .{
        .chain_id = spec.chain_id,
        .nonce = 0,
        .max_priority_fee_per_gas = 4,
        .max_fee_per_gas = 100,
        .gas_limit = 200_000 + surcharge87,
        .to = .create,
        .value = 0,
        .input = &verifier_initcode,
        .access_list = .empty,
    }, &kp87, null, tx2_buf);

    // Tx 3 (Hybrid secp256k1+ML-DSA-87): calls deployed contract -> invokes precompile 0x14.
    const raw3 = try pq_tx.sign_with(SHyb, .{
        .chain_id = spec.chain_id,
        .nonce = 0,
        .max_priority_fee_per_gas = 5,
        .max_fee_per_gas = 100,
        .gas_limit = 500_000 + surcharge_hyb,
        .to = .{ .call = .{ .bytes = deployed_addr } },
        .value = 0,
        .input = precompile_calldata,
        .access_list = .empty,
    }, &kphyb, null, tx3_buf);

    // Every transaction validates through txpool before block execution.
    const raws = [_][]const u8{ raw0, raw1, raw2, raw3 };
    const expected_senders = [_][20]u8{ addr44, addr65, addr87, addrhyb };
    for (raws, expected_senders) |raw, expected| {
        const v = try txpool_validate.validate(
            raw,
            scratch,
            &spec,
            pq_activation_time,
            consensus.recover_address,
        );
        try testing.expectEqual(@as(u8, 0x7a), v.tx.tx_type);
        try testing.expectEqualSlices(u8, &expected, &v.tx.sender.bytes);
    }

    // Execute all 4 PQ transactions in ONE block at activation timestamp.
    const blk = block_env(1, pq_activation_time);
    const out = try f.executor.execute_block(&blk, &raws, &.{});
    try testing.expectEqual(@as(usize, 4), out.receipts.len);
    for (out.receipts, out.senders, expected_senders) |rcpt, sender, expected| {
        try testing.expectEqual(consensus.TxType.pq, rcpt.tx_type);
        try testing.expect(rcpt.status);
        try testing.expectEqualSlices(u8, &expected, &sender.bytes);
        var rcpt_buf: [512]u8 = undefined;
        const enc_rcpt = rcpt.encode_to(&rcpt_buf);
        try testing.expectEqual(@as(u8, 0x7a), enc_rcpt[0]);
        const dec_rcpt = try consensus.Receipt.decode(enc_rcpt);
        try testing.expectEqual(consensus.TxType.pq, dec_rcpt.tx_type);
    }

    // Exact gas accounting for Tx 0 and Tx 1 (standard 21_000 + EIP-8355 surcharge).
    const gas0 = 21_000 + surcharge44;
    const gas1 = 21_000 + surcharge65;
    try testing.expectEqual(gas0, out.receipts[0].cumulative_gas_used);
    try testing.expectEqual(gas0 + gas1, out.receipts[1].cumulative_gas_used);

    // Verify all 4 PQ sender nonces incremented and balances debited accurately.
    const acc44 = f.db.get_account(addr44).?;
    const acc65 = f.db.get_account(addr65).?;
    const acc87 = f.db.get_account(addr87).?;
    const acchyb = f.db.get_account(addrhyb).?;
    try testing.expectEqual(@as(u64, 1), acc44.nonce);
    try testing.expectEqual(@as(u64, 1), acc65.nonce);
    try testing.expectEqual(@as(u64, 1), acc87.nonce);
    try testing.expectEqual(@as(u64, 1), acchyb.nonce);
    try testing.expectEqual(eth - 1_000 - @as(u256, gas0) * (10 + 2), acc44.balance);
    try testing.expectEqual(eth - 2_000 - @as(u256, gas1) * (10 + 3), acc65.balance);
    try testing.expectEqual(@as(u256, 1_000), f.db.get_account(to0).?.balance);
    try testing.expectEqual(@as(u256, 2_000), f.db.get_account(to1).?.balance);

    // Verify contract deployed by Tx 2 and EIP-8355 precompile 0x14 verified by Tx 3.
    const deployed_account = f.db.get_account(deployed_addr).?;
    try testing.expectEqualSlices(
        u8,
        &primitives.keccak256(&verifier_runtime).bytes,
        &deployed_account.code_hash,
    );
    try testing.expectEqual(@as(u256, 1), f.db.get_storage(deployed_addr, 0));
    try testing.expectEqual(@as(u256, 32), f.db.get_storage(deployed_addr, 1));

    // Post-state root commits cleanly and differs from pre-state root.
    const post_root = try f.db.root();
    try testing.expectEqualSlices(u8, &out.state_root, &post_root);
    try testing.expect(!std.mem.eql(u8, &pre_root, &post_root));
}

test "pq_execution: fork isolation before post_quantum_time and when null" {
    const S = scheme.signature.MlDsa44;
    const kp = S.keygen_deterministic(&make_seed(S.seed_length, 0x55));
    const addr = S.public_key_to_address(&kp.public_key);

    var spec = pq_spec();
    var f: Fixture = undefined;
    try f.init(&spec);
    defer f.deinit();

    var classical_key: [32]u8 = @splat(0);
    classical_key[31] = 9;
    const classical_sender = consensus.signature.address_from_private(classical_key).?.bytes;
    const verifier_addr: [20]u8 = @splat(0x44);

    try f.db.put_account(addr, eth, 0, &.{});
    try f.db.put_account(classical_sender, eth, 0, &.{});
    try f.db.put_account(verifier_addr, 0, 1, &verifier_runtime);

    const tx_buf = try testing.allocator.alloc(u8, 16_384);
    defer testing.allocator.free(tx_buf);
    const scratch = try testing.allocator.alloc(u8, 16_384);
    defer testing.allocator.free(scratch);

    const raw_pq = try pq_tx.sign_with(S, .{
        .chain_id = spec.chain_id,
        .nonce = 0,
        .max_priority_fee_per_gas = 1,
        .max_fee_per_gas = 100,
        .gas_limit = 50_000,
        .to = .{ .call = .{ .bytes = @splat(0x22) } },
        .value = 1,
        .input = &.{},
        .access_list = .empty,
    }, &kp, null, tx_buf);

    // 1. Before post_quantum_time: txpool AND executor reject 0x7a with TxTypeNotSupported.
    try testing.expectError(
        error.TxTypeNotSupported,
        txpool_validate.validate(
            raw_pq,
            scratch,
            &spec,
            pq_activation_time - 1,
            consensus.recover_address,
        ),
    );
    const pre_root = try f.db.root();
    const pre_block = block_env(1, pq_activation_time - 1);
    try testing.expectError(
        error.TxTypeNotSupported,
        f.executor.execute_block(&pre_block, &.{raw_pq}, &.{}),
    );
    try testing.expectEqualSlices(u8, &pre_root, &(try f.db.root()));

    // 2. When post_quantum_time == null (default): txpool rejects 0x7a.
    const default_spec = chainspec.ChainSpec.presets.l1_dev;
    try testing.expectError(
        error.TxTypeNotSupported,
        txpool_validate.validate(
            raw_pq,
            scratch,
            &default_spec,
            1_000_000,
            consensus.recover_address,
        ),
    );

    // 3. Before post_quantum_time: EIP-8355 precompile 0x14 is NOT active (returns 0 bytes).
    const precompile_input = try build_mldsa87_precompile_input(testing.allocator);
    defer testing.allocator.free(precompile_input);
    const call_buf = try testing.allocator.alloc(u8, 16_384);
    defer testing.allocator.free(call_buf);

    const call_pre = try classical_call_tx(
        call_buf,
        spec.chain_id,
        0,
        verifier_addr,
        precompile_input,
    );
    _ = try f.executor.execute_block(&pre_block, &.{call_pre}, &.{});
    try testing.expectEqual(@as(u256, 0), f.db.get_storage(verifier_addr, 0));
    try testing.expectEqual(@as(u256, 0), f.db.get_storage(verifier_addr, 1));

    // 4. At post_quantum_time: the exact same call activates 0x14 and returns 32-byte word 1.
    const call_post = try classical_call_tx(
        call_buf,
        spec.chain_id,
        1,
        verifier_addr,
        precompile_input,
    );
    const post_block = block_env(2, pq_activation_time);
    _ = try f.executor.execute_block(&post_block, &.{call_post}, &.{});
    try testing.expectEqual(@as(u256, 1), f.db.get_storage(verifier_addr, 0));
    try testing.expectEqual(@as(u256, 32), f.db.get_storage(verifier_addr, 1));
}

test "pq_execution: rejects forged hybrid/PQ txs, mutations, alg swap, and under-gassed txs" {
    const spec = pq_spec();
    var f: Fixture = undefined;
    try f.init(&spec);
    defer f.deinit();

    const SHyb = scheme.signature.HybridSecp256k1MlDsa87;
    const kp = SHyb.keygen_deterministic(&make_seed(SHyb.seed_length, 0x99));
    const sender = SHyb.public_key_to_address(&kp.public_key);
    try f.db.put_account(sender, eth, 0, &.{});
    const initial_root = try f.db.root();

    const tx_buf = try testing.allocator.alloc(u8, 16_384);
    defer testing.allocator.free(tx_buf);
    const scratch = try testing.allocator.alloc(u8, 16_384);
    defer testing.allocator.free(scratch);
    const surcharge = SHyb.algorithm_id.verify_gas_cost(32);

    const valid_raw = try pq_tx.sign_with(SHyb, .{
        .chain_id = spec.chain_id,
        .nonce = 0,
        .max_priority_fee_per_gas = 1,
        .max_fee_per_gas = 100,
        .gas_limit = 21_000 + surcharge,
        .to = .{ .call = .{ .bytes = @splat(0x22) } },
        .value = 10,
        .input = &.{},
        .access_list = .empty,
    }, &kp, null, tx_buf);
    const blk = block_env(1, pq_activation_time);

    // A. Valid classical half + corrupted ML-DSA-87 half -> rejected by txpool AND executor.
    const forged_pq = try testing.allocator.dupe(u8, valid_raw);
    defer testing.allocator.free(forged_pq);
    forged_pq[forged_pq.len - 1] ^= 0x01;
    try testing.expectError(
        error.InvalidSignature,
        txpool_validate.validate(
            forged_pq,
            scratch,
            &spec,
            pq_activation_time,
            consensus.recover_address,
        ),
    );
    try testing.expectError(
        error.InvalidTransaction,
        f.executor.execute_block(&blk, &.{forged_pq}, &.{}),
    );

    // B. Corrupted classical half + valid ML-DSA-87 half -> rejected by txpool AND executor.
    const forged_c = try testing.allocator.dupe(u8, valid_raw);
    defer testing.allocator.free(forged_c);
    forged_c[forged_c.len - SHyb.signature_length] ^= 0x01;
    try testing.expectError(
        error.InvalidSignature,
        txpool_validate.validate(
            forged_c,
            scratch,
            &spec,
            pq_activation_time,
            consensus.recover_address,
        ),
    );
    try testing.expectError(
        error.InvalidTransaction,
        f.executor.execute_block(&blk, &.{forged_c}, &.{}),
    );

    // C. Mutated value re-encoded with original signature -> rejected by txpool AND executor.
    var decoded = try pq_tx.Signed.decode(valid_raw);
    decoded.tx.value = 999_999;
    const mutated_buf = try testing.allocator.alloc(u8, 16_384);
    defer testing.allocator.free(mutated_buf);
    const mutated_raw = decoded.encode_to(mutated_buf);
    try testing.expectError(
        error.InvalidSignature,
        txpool_validate.validate(
            mutated_raw,
            scratch,
            &spec,
            pq_activation_time,
            consensus.recover_address,
        ),
    );
    try testing.expectError(
        error.InvalidTransaction,
        f.executor.execute_block(&blk, &.{mutated_raw}, &.{}),
    );

    // D. Algorithm substitution on wire (0x20 -> 0x12) -> rejected by txpool AND executor.
    const sub_buf = try testing.allocator.alloc(u8, 16_384);
    defer testing.allocator.free(sub_buf);
    var enc = rlp.Encoder.init(sub_buf);
    const orig = try pq_tx.Signed.decode(valid_raw);
    const swapped_alg: u8 = @backingInt(scheme.AlgorithmId.ml_dsa_87);
    const sub_payload_len = rlp.codec.fields_length(orig.tx) +
        rlp.int_length(swapped_alg) +
        rlp.bytes_length(orig.public_key) +
        rlp.bytes_length(orig.signature);
    enc.raw(&.{pq_tx.tx_type});
    enc.list_header(sub_payload_len);
    rlp.codec.encode_fields(&enc, orig.tx);
    enc.int(swapped_alg);
    enc.bytes(orig.public_key);
    enc.bytes(orig.signature);
    const sub_raw = enc.written();
    try testing.expectError(
        error.InvalidPqPublicKeyLength,
        txpool_validate.validate(
            sub_raw,
            scratch,
            &spec,
            pq_activation_time,
            consensus.recover_address,
        ),
    );
    try testing.expectError(
        error.InvalidTransaction,
        f.executor.execute_block(&blk, &.{sub_raw}, &.{}),
    );

    // E. Under-gassed PQ tx (1 gas short of 21_000 + surcharge) -> rejected by both.
    const low_gas_buf = try testing.allocator.alloc(u8, 16_384);
    defer testing.allocator.free(low_gas_buf);
    const low_gas_raw = try pq_tx.sign_with(SHyb, .{
        .chain_id = spec.chain_id,
        .nonce = 0,
        .max_priority_fee_per_gas = 1,
        .max_fee_per_gas = 100,
        .gas_limit = 21_000 + surcharge - 1,
        .to = .{ .call = .{ .bytes = @splat(0x22) } },
        .value = 10,
        .input = &.{},
        .access_list = .empty,
    }, &kp, null, low_gas_buf);
    try testing.expectError(
        error.IntrinsicGasTooLow,
        txpool_validate.validate(
            low_gas_raw,
            scratch,
            &spec,
            pq_activation_time,
            consensus.recover_address,
        ),
    );
    try testing.expectError(
        error.InvalidTransaction,
        f.executor.execute_block(&blk, &.{low_gas_raw}, &.{}),
    );

    // State must remain completely untouched after every rejected attempt.
    try testing.expectEqualSlices(u8, &initial_root, &(try f.db.root()));
}
