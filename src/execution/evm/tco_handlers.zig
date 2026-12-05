//! Tier 1 `preserve_none` tail-call handlers: shared pure/fused handlers plus
//! fork-specialized host/storage/call handlers.
//!
//! Pure handlers are compiled ONCE across all forks, keeping L1i footprint tiny
//! (~12 KiB) and build times fast. Basic-block entry handlers (`block_begin`,
//! `jumpdest`, and folded static jumps) charge static gas and check stack bounds
//! once per block; instructions inside a block run with zero gas/stack checks.

const std = @import("std");
const assert = std.debug.assert;
const abi = @import("tco_abi.zig");
const op = @import("opcode.zig");
const gas_mod = @import("gas.zig");
const uint = @import("uint.zig");
const primitives = @import("primitives.zig");
const memory_mod = @import("memory.zig");
const interpreter = @import("interpreter.zig");
const evm_module = @import("evm.zig");
const Fork = @import("fork.zig").Fork;
const crypto = @import("../../common/crypto/root.zig");

const ExecCtx = abi.ExecCtx;
const Item = abi.Item;
const BlockMeta = abi.BlockMeta;
const HandlerFn = abi.HandlerFn;
const StackView = abi.StackView;
const Exit = abi.Exit;

pub const HandlerTable = struct {
    ops: [256]HandlerFn,
    block_begin: HandlerFn,
    invalid_jump_target: HandlerFn,
    jump_static: HandlerFn,
    jumpi_static: HandlerFn,
    iszero_jumpi_static: HandlerFn,
    eq_jumpi_static: HandlerFn,
    lt_jumpi_static: HandlerFn,
    gt_jumpi_static: HandlerFn,
    slt_jumpi_static: HandlerFn,
    sgt_jumpi_static: HandlerFn,
    dup1_iszero_jumpi_static: HandlerFn,
    dup2_lt_jumpi_static: HandlerFn,
    dup1_jumpi_static: HandlerFn,
    dup3_iszero_jumpi_static: HandlerFn,
    push_add_1: HandlerFn,
    push_sub_1: HandlerFn,
    push_mul_1: HandlerFn,
    push_div_1: HandlerFn,
    push_and_1: HandlerFn,
    push_or_1: HandlerFn,
    push_xor_1: HandlerFn,
    push_shl_1: HandlerFn,
    push_shr_1: HandlerFn,
    push_eq_1: HandlerFn,
    push_lt_1: HandlerFn,
    push_gt_1: HandlerFn,
    and_mask160: HandlerFn,
    push_mload_1: HandlerFn,
    push_mstore_1: HandlerFn,
    dup2_mstore: HandlerFn,
    push_add_dup1: HandlerFn,
    push_swap1_sub: HandlerFn,
    swap1_pop: HandlerFn,
    pop_pop: HandlerFn,
    dup1_iszero: HandlerFn,
    push1_push1: HandlerFn,
    swap1_jump: HandlerFn,
    swap2_swap1: HandlerFn,
    push_and_4: HandlerFn,
    push_jump_static: HandlerFn,
    swap1_jump_static: HandlerFn,
    push_eq_jumpi_static: HandlerFn,
    push_lt_jumpi_static: HandlerFn,
    push_gt_jumpi_static: HandlerFn,
    push_dup3_add_mstore: HandlerFn,
    dup2_mstore_push_add: HandlerFn,
    add_mstore: HandlerFn,
    add_mload: HandlerFn,
    dup_add_1: HandlerFn,
    dup_add_2: HandlerFn,
    dup_add_3: HandlerFn,
    dup_add_4: HandlerFn,
    push_push_1: HandlerFn,
    pop_n: HandlerFn,
};

inline fn enter_block(
    ctx: *ExecCtx,
    meta: BlockMeta,
    target: [*]const Item,
    s: StackView,
    gas_in: u64,
) Exit {
    const sub = @subWithOverflow(gas_in, meta.gas);
    const limbs = abi.to_limbs(s.tos);
    if (sub[1] != 0) {
        @branchHint(.cold);
        return @call(
            abi.tail_mod,
            abi.outlined(abi.exit_out_of_gas),
            .{ ctx, target, s.sp, 0, limbs[0], limbs[1], limbs[2], limbs[3] },
        );
    }
    const min_bytes: u32 = meta.min_bytes;
    const span_bytes: u32 = meta.span_bytes;
    const depth_bytes = s.byte_depth(ctx.stack_base);
    if (depth_bytes -% min_bytes > span_bytes) {
        @branchHint(.cold);
        const fail_fn = if (depth_bytes < min_bytes)
            abi.outlined(abi.exit_stack_underflow)
        else
            abi.outlined(abi.exit_stack_overflow);
        return @call(
            abi.tail_mod,
            fail_fn,
            .{ ctx, target, s.sp, sub[0], limbs[0], limbs[1], limbs[2], limbs[3] },
        );
    }
    return abi.dispatch_limbs(ctx, target, s.sp, sub[0], limbs[0], limbs[1], limbs[2], limbs[3]);
}

pub fn h_block_begin(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    return enter_block(ctx, cursor[1].block, cursor + 2, StackView.init(sp, t0, t1, t2, t3), gas);
}

pub fn h_stop(
    ctx: *ExecCtx,
    _: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
    return .stop;
}

pub fn h_invalid(
    ctx: *ExecCtx,
    _: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
    return .invalid_opcode;
}

pub fn h_invalid_fe(
    ctx: *ExecCtx,
    _: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
    return .invalid_fe_opcode;
}

pub fn h_invalid_jump(
    ctx: *ExecCtx,
    _: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
    return .invalid_jump;
}

fn binary_handler(comptime func: fn (u256, u256) u256) HandlerFn {
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            var s = StackView.init(sp, t0, t1, t2, t3);
            const a = s.tos;
            const b = s.sp[1];
            s.sp += 1;
            s.tos = func(a, b);
            return abi.dispatch_next(ctx, cursor + 1, s, gas);
        }
    }.run;
}

fn cold_binary_handler(comptime func: fn (u256, u256) u256) HandlerFn {
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            @branchHint(.cold);
            var s = StackView.init(sp, t0, t1, t2, t3);
            const a = s.tos;
            const b = s.sp[1];
            s.sp += 1;
            s.tos = func(a, b);
            return abi.dispatch_next(ctx, cursor + 1, s, gas);
        }
    }.run;
}

fn div_u256_by_u128_leaf(t0: u64, t1: u64, t2: u64, t3: u64, b0: u64, b1: u64) [4]u64 {
    assert(b1 != 0);
    if ((t2 | t3) == 0) return .{ uint.div_u128_by_u128_leaf(t0, t1, b0, b1), 0, 0, 0 };
    if (t3 == 0) {
        const dr = uint.div_u192_by_u128_leaf(t0, t1, t2, b0, b1);
        return .{ dr.q0, dr.q1, 0, 0 };
    }
    const hi = uint.div_u192_by_u128_leaf(t1, t2, t3, b0, b1);
    const p_lo = (@as(u128, hi.q0) * b0) +% (@as(u128, hi.q0 *% b1 +% hi.q1 *% b0) << 64);
    const r_hi = ((@as(u128, t2) << 64) | t1) -% p_lo;
    const q0 = uint.div_u192_lt_by_u128_leaf(
        t0,
        @truncate(r_hi),
        @truncate(r_hi >> 64),
        b0,
        b1,
    );
    return .{ q0, hi.q0, hi.q1, 0 };
}

fn div_by_u128_handler(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const bl = abi.to_limbs(sp[1]);
    const q = div_u256_by_u128_leaf(t0, t1, t2, t3, bl[0], bl[1]);
    return abi.dispatch_limbs(ctx, cursor + 1, sp + 1, gas, q[0], q[1], q[2], q[3]);
}

fn div_u256_by_u64_handler(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const y: u64 = @truncate(sp[1]);
    const q = @call(.always_inline, uint.div_u256_by_u64_quotient, .{ .{ t0, t1, t2, t3 }, y });
    return abi.dispatch_limbs(ctx, cursor + 1, sp + 1, gas, q[0], q[1], q[2], q[3]);
}

fn sdiv_wide_handler(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const a_word = abi.from_limbs(t0, t1, t2, t3);
    const b_word = sp[1];
    const a_neg = (t3 >> 63) != 0;
    const b_neg = (b_word >> 255) != 0;
    const mag_a = if (a_neg) 0 -% a_word else a_word;
    const mag_b = if (b_neg) 0 -% b_word else b_word;
    const bl = abi.to_limbs(mag_b);
    if ((bl[2] | bl[3]) != 0 or mag_b == 0) {
        const res = interpreter.sdiv(a_word, b_word);
        return abi.dispatch_word(ctx, cursor + 1, sp + 1, gas, res);
    }
    const al = abi.to_limbs(mag_a);
    const q_limbs = if (bl[1] == 0)
        uint.div_u256_by_u64_quotient(al, bl[0])
    else
        div_u256_by_u128_leaf(al[0], al[1], al[2], al[3], bl[0], bl[1]);
    const q_word = abi.from_limbs(q_limbs[0], q_limbs[1], q_limbs[2], q_limbs[3]);
    const res = if (a_neg != b_neg) 0 -% q_word else q_word;
    return abi.dispatch_word(ctx, cursor + 1, sp + 1, gas, res);
}

fn divide_handler(
    comptime func: fn (u256, u256) u256,
    comptime is_mod: bool,
    comptime is_signed: bool,
) HandlerFn {
    const wide = cold_binary_handler(func);
    if (comptime is_signed) {
        return signed_divide_handler(wide, is_mod);
    }
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            const b = sp[1];
            const bl = abi.to_limbs(b);
            if ((bl[1] | bl[2] | bl[3]) != 0) {
                if (b & (b - 1) == 0) {
                    const o = if (is_mod)
                        abi.to_limbs(abi.from_limbs(t0, t1, t2, t3) & (b - 1))
                    else
                        shr_limbs(t0, t1, t2, t3, @intCast(@ctz(b)));
                    return abi.dispatch_limbs(ctx, cursor + 1, sp + 1, gas, o[0], o[1], o[2], o[3]);
                }
                const target = if (comptime !is_mod) blk: {
                    break :blk if ((bl[2] | bl[3]) == 0)
                        abi.outlined(&div_by_u128_handler)
                    else
                        abi.outlined(wide);
                } else abi.outlined(wide);
                return @call(
                    abi.tail_mod,
                    target,
                    .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
                );
            }
            const y = bl[0];
            if (y == 0) return abi.dispatch_limbs(ctx, cursor + 1, sp + 1, gas, 0, 0, 0, 0);
            if ((t1 | t2 | t3) == 0) {
                const res: u64 = if (is_mod) t0 % y else t0 / y;
                return abi.dispatch_limbs(ctx, cursor + 1, sp + 1, gas, res, 0, 0, 0);
            }
            if (comptime !is_mod) {
                if ((t2 | t3) == 0) {
                    const q = @call(.always_inline, uint.div_u128_by_u64, .{ t1, t0, y });
                    return abi.dispatch_limbs(ctx, cursor + 1, sp + 1, gas, q.q0, q.q1, 0, 0);
                }
                return @call(
                    abi.tail_mod,
                    abi.outlined(&div_u256_by_u64_handler),
                    .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
                );
            }
            const dr = uint.div_rem_u256_by_u64(.{ t0, t1, t2, t3 }, y);
            return abi.dispatch_limbs(ctx, cursor + 1, sp + 1, gas, dr.r, 0, 0, 0);
        }
    }.run;
}

fn signed_divide_handler(comptime wide: HandlerFn, comptime is_mod: bool) HandlerFn {
    const fallback = if (comptime !is_mod) &sdiv_wide_handler else wide;
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            const bl = abi.to_limbs(sp[1]);
            if (try_signed_div_fast(t0, t1, t2, t3, bl, is_mod)) |o| {
                return abi.dispatch_limbs(ctx, cursor + 1, sp + 1, gas, o[0], o[1], o[2], o[3]);
            }
            return @call(
                abi.tail_mod,
                abi.outlined(fallback),
                .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
            );
        }
    }.run;
}

inline fn try_signed_div_fast(
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
    bl: [4]u64,
    comptime is_mod: bool,
) ?[4]u64 {
    const sign64: u64 = @as(u64, 1) << 63;
    const max64: u64 = std.math.maxInt(u64);
    const bf: u64 = @bitCast(@as(i64, @bitCast(bl[0])) >> 63);
    if (((bl[1] ^ bf) | (bl[2] ^ bf) | (bl[3] ^ bf)) != 0) return null;
    if (bl[0] == 0) return .{ 0, 0, 0, 0 };
    const af: u64 = @bitCast(@as(i64, @bitCast(t0)) >> 63);
    if (((t1 ^ af) | (t2 ^ af) | (t3 ^ af)) == 0) {
        if (t0 == sign64 and bl[0] == max64) {
            return if (is_mod) .{ 0, 0, 0, 0 } else .{ sign64, 0, 0, 0 };
        }
        const sa: i64 = @bitCast(t0);
        const sb: i64 = @bitCast(bl[0]);
        const r: i64 = if (is_mod) @rem(sa, sb) else @divTrunc(sa, sb);
        const rf: u64 = @bitCast(r >> 63);
        return .{ @bitCast(r), rf, rf, rf };
    }
    const a1f: u64 = @bitCast(@as(i64, @bitCast(t1)) >> 63);
    if (((t2 ^ a1f) | (t3 ^ a1f)) != 0) return null;
    if (bl[0] == sign64 or (t1 == sign64 and t0 == 0)) return null;
    const a_neg = (t1 >> 63) != 0;
    const b_neg = (bl[0] >> 63) != 0;
    const ay: u64 = if (b_neg) 0 -% bl[0] else bl[0];
    const raw_a: u128 = (@as(u128, t1) << 64) | t0;
    const ax: u128 = if (a_neg) 0 -% raw_a else raw_a;
    const mag: u128 = if (comptime is_mod) blk: {
        const dr = uint.div_rem_u128_by_u64(@truncate(ax >> 64), @truncate(ax), ay);
        break :blk dr.r;
    } else blk: {
        const q = @call(.always_inline, uint.div_u128_by_u64, .{
            @as(u64, @truncate(ax >> 64)),
            @as(u64, @truncate(ax)),
            ay,
        });
        break :blk (@as(u128, q.q1) << 64) | q.q0;
    };
    if (mag == 0) return .{ 0, 0, 0, 0 };
    const res_neg = if (is_mod) a_neg else (a_neg != b_neg);
    const signed_res: u128 = if (res_neg) 0 -% mag else mag;
    const hi_fill: u64 = if (res_neg) max64 else 0;
    return .{ @truncate(signed_res), @truncate(signed_res >> 64), hi_fill, hi_fill };
}

fn ternary_handler(comptime func: fn (u256, u256, u256) u256) HandlerFn {
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            var s = StackView.init(sp, t0, t1, t2, t3);
            const a = s.tos;
            const b = s.sp[1];
            const c = s.sp[2];
            s.sp += 2;
            s.tos = func(a, b, c);
            return abi.dispatch_next(ctx, cursor + 1, s, gas);
        }
    }.run;
}

fn h_iszero(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const res: u64 = @intFromBool((t0 | t1 | t2 | t3) == 0);
    return abi.dispatch_limbs(ctx, cursor + 1, sp, gas, res, 0, 0, 0);
}

fn h_not(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    return abi.dispatch_limbs(ctx, cursor + 1, sp, gas, ~t0, ~t1, ~t2, ~t3);
}

fn h_clz(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const res: u64 = @clz(abi.from_limbs(t0, t1, t2, t3));
    return abi.dispatch_limbs(ctx, cursor + 1, sp, gas, res, 0, 0, 0);
}

inline fn shl_limbs(a0: u64, a1: u64, a2: u64, a3: u64, shift: u8) [4]u64 {
    const r: u6 = @truncate(shift);
    const inv_m1: u6 = ~r;
    const s0 = a0 << r;
    const s1 = (a1 << r) | ((a0 >> 1) >> inv_m1);
    const s2 = (a2 << r) | ((a1 >> 1) >> inv_m1);
    const s3 = (a3 << r) | ((a2 >> 1) >> inv_m1);
    return switch (@as(u2, @truncate(shift >> 6))) {
        0 => .{ s0, s1, s2, s3 },
        1 => .{ 0, s0, s1, s2 },
        2 => .{ 0, 0, s0, s1 },
        3 => .{ 0, 0, 0, s0 },
    };
}

inline fn shr_limbs(a0: u64, a1: u64, a2: u64, a3: u64, shift: u8) [4]u64 {
    const r: u6 = @truncate(shift);
    const inv_m1: u6 = ~r;
    const s3 = a3 >> r;
    const s2 = (a2 >> r) | ((a3 << 1) << inv_m1);
    const s1 = (a1 >> r) | ((a2 << 1) << inv_m1);
    const s0 = (a0 >> r) | ((a1 << 1) << inv_m1);
    return switch (@as(u2, @truncate(shift >> 6))) {
        0 => .{ s0, s1, s2, s3 },
        1 => .{ s1, s2, s3, 0 },
        2 => .{ s2, s3, 0, 0 },
        3 => .{ s3, 0, 0, 0 },
    };
}

inline fn sar_limbs(a0: u64, a1: u64, a2: u64, a3: u64, shift: u8) [4]u64 {
    const r: u6 = @truncate(shift);
    const inv_m1: u6 = ~r;
    const fill: u64 = @bitCast(@as(i64, @bitCast(a3)) >> 63);
    const s3: u64 = @bitCast(@as(i64, @bitCast(a3)) >> r);
    const s2 = (a2 >> r) | ((a3 << 1) << inv_m1);
    const s1 = (a1 >> r) | ((a2 << 1) << inv_m1);
    const s0 = (a0 >> r) | ((a1 << 1) << inv_m1);
    return switch (@as(u2, @truncate(shift >> 6))) {
        0 => .{ s0, s1, s2, s3 },
        1 => .{ s1, s2, s3, fill },
        2 => .{ s2, s3, fill, fill },
        3 => .{ s3, fill, fill, fill },
    };
}

fn h_shl(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const next_sp = sp + 1;
    if ((t1 | t2 | t3) != 0 or t0 >= 256) {
        return abi.dispatch_limbs(ctx, cursor + 1, next_sp, gas, 0, 0, 0, 0);
    }
    const v = abi.to_limbs(sp[1]);
    const out = shl_limbs(v[0], v[1], v[2], v[3], @intCast(t0));
    return abi.dispatch_limbs(ctx, cursor + 1, next_sp, gas, out[0], out[1], out[2], out[3]);
}

fn h_shr(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const next_sp = sp + 1;
    if ((t1 | t2 | t3) != 0 or t0 >= 256) {
        return abi.dispatch_limbs(ctx, cursor + 1, next_sp, gas, 0, 0, 0, 0);
    }
    const v = abi.to_limbs(sp[1]);
    const out = shr_limbs(v[0], v[1], v[2], v[3], @intCast(t0));
    return abi.dispatch_limbs(ctx, cursor + 1, next_sp, gas, out[0], out[1], out[2], out[3]);
}

fn h_sar(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const next_sp = sp + 1;
    const v = abi.to_limbs(sp[1]);
    if ((t1 | t2 | t3) != 0 or t0 >= 256) {
        const fill: u64 = @bitCast(@as(i64, @bitCast(v[3])) >> 63);
        return abi.dispatch_limbs(ctx, cursor + 1, next_sp, gas, fill, fill, fill, fill);
    }
    const out = sar_limbs(v[0], v[1], v[2], v[3], @intCast(t0));
    return abi.dispatch_limbs(ctx, cursor + 1, next_sp, gas, out[0], out[1], out[2], out[3]);
}

fn h_byte(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const next_sp = sp + 1;
    if ((t1 | t2 | t3) != 0 or t0 >= 32) {
        return abi.dispatch_limbs(ctx, cursor + 1, next_sp, gas, 0, 0, 0, 0);
    }
    const v = abi.to_limbs(sp[1]);
    const idx: u5 = @intCast(t0);
    const limb = switch (@as(u2, 3 - @as(u2, @truncate(idx >> 3)))) {
        0 => v[0],
        1 => v[1],
        2 => v[2],
        3 => v[3],
    };
    const bit_shift: u6 = @as(u6, 7 - @as(u3, @truncate(idx))) * 8;
    return abi.dispatch_limbs(ctx, cursor + 1, next_sp, gas, (limb >> bit_shift) & 0xff, 0, 0, 0);
}

fn h_signextend(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const next_sp = sp + 1;
    const v = abi.to_limbs(sp[1]);
    if ((t1 | t2 | t3) != 0 or t0 >= 31) {
        return abi.dispatch_limbs(ctx, cursor + 1, next_sp, gas, v[0], v[1], v[2], v[3]);
    }
    const idx: u5 = @intCast(t0);
    const q: u2 = @truncate(idx >> 3);
    const shift: u6 = @as(u6, 7 - @as(u3, @truncate(idx))) * 8;
    const sel = switch (q) {
        0 => v[0],
        1 => v[1],
        2 => v[2],
        3 => v[3],
    };
    const ext: u64 = @bitCast(@as(i64, @bitCast(sel << shift)) >> shift);
    const fill: u64 = @bitCast(@as(i64, @bitCast(ext)) >> 63);
    const out: [4]u64 = switch (q) {
        0 => .{ ext, fill, fill, fill },
        1 => .{ v[0], ext, fill, fill },
        2 => .{ v[0], v[1], ext, fill },
        3 => .{ v[0], v[1], v[2], ext },
    };
    return abi.dispatch_limbs(ctx, cursor + 1, next_sp, gas, out[0], out[1], out[2], out[3]);
}

fn h_pop(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    _: u64,
    _: u64,
    _: u64,
    _: u64,
) callconv(abi.handler_cc) Exit {
    const next_sp = sp + 1;
    return abi.dispatch_word(ctx, cursor + 1, next_sp, gas, next_sp[0]);
}

fn h_push0(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
    return abi.dispatch_limbs(ctx, cursor + 1, sp - 1, gas, 0, 0, 0, 0);
}

fn push_limbs_handler(comptime limbs_count: u8) HandlerFn {
    comptime assert(limbs_count >= 1 and limbs_count <= 4);
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
            const r0 = cursor[1].imm;
            const r1 = if (limbs_count >= 2) cursor[2].imm else 0;
            const r2 = if (limbs_count >= 3) cursor[3].imm else 0;
            const r3 = if (limbs_count >= 4) cursor[4].imm else 0;
            return abi.dispatch_limbs(ctx, cursor + 1 + limbs_count, sp - 1, gas, r0, r1, r2, r3);
        }
    }.run;
}

fn dup_handler(comptime n: u32) HandlerFn {
    comptime assert(n >= 1 and n <= 16);
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            var s = StackView.init(sp, t0, t1, t2, t3);
            s.dup(n);
            return abi.dispatch_next(ctx, cursor + 1, s, gas);
        }
    }.run;
}

fn swap_handler(comptime n: u32) HandlerFn {
    comptime assert(n >= 1 and n <= 16);
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            var s = StackView.init(sp, t0, t1, t2, t3);
            s.swap(n);
            return abi.dispatch_next(ctx, cursor + 1, s, gas);
        }
    }.run;
}

// ------------------------------------------------------------------ jumps

fn jump_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    const next_sp = sp + 1;
    const target = abi.JumpTable.find_fast(
        ctx.jt_buckets,
        ctx.jt_mask,
        ctx.jt_shift,
        t0,
        t1 | t2 | t3,
    ) orelse return @call(abi.tail_mod, abi.outlined(abi.exit_invalid_jump), .{
        ctx, cursor, next_sp, gas, t0, t1, t2, t3,
    });
    const s = StackView{ .sp = next_sp, .tos = next_sp[0] };
    return enter_block(ctx, target[1].block, target + 2, s, gas);
}

fn h_jump(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if ((t1 | t2 | t3) == 0 and t0 < abi.JumpTable.empty_pc) {
        const pc: u32 = @intCast(t0);
        const idx: usize = @intCast((pc *% abi.JumpTable.hash_mult) >> ctx.jt_shift);
        const bk = ctx.jt_buckets[idx];
        if (bk.pc == pc) {
            const next_sp = sp + 1;
            const s = StackView{ .sp = next_sp, .tos = next_sp[0] };
            return enter_block(ctx, bk.cursor[1].block, bk.cursor + 2, s, gas);
        }
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&jump_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

fn jumpi_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    const next_sp = sp + 2;
    const target = abi.JumpTable.find_fast(
        ctx.jt_buckets,
        ctx.jt_mask,
        ctx.jt_shift,
        t0,
        t1 | t2 | t3,
    ) orelse return @call(abi.tail_mod, abi.outlined(abi.exit_invalid_jump), .{
        ctx, cursor, next_sp, gas, t0, t1, t2, t3,
    });
    const s = StackView{ .sp = next_sp, .tos = next_sp[0] };
    return enter_block(ctx, target[1].block, target + 2, s, gas);
}

fn h_jumpi(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const cond = sp[1];
    const next_sp = sp + 2;
    if (cond == 0) return abi.dispatch_word(ctx, cursor + 1, next_sp, gas, next_sp[0]);
    if ((t1 | t2 | t3) == 0 and t0 < abi.JumpTable.empty_pc) {
        const pc: u32 = @intCast(t0);
        const idx: usize = @intCast((pc *% abi.JumpTable.hash_mult) >> ctx.jt_shift);
        const bk = ctx.jt_buckets[idx];
        if (bk.pc == pc) {
            const s = StackView{ .sp = next_sp, .tos = next_sp[0] };
            return enter_block(ctx, bk.cursor[1].block, bk.cursor + 2, s, gas);
        }
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&jumpi_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

fn swap1_jump_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    const dest = abi.to_limbs(sp[1]);
    const next_sp = sp + 1;
    const target = abi.JumpTable.find_fast(
        ctx.jt_buckets,
        ctx.jt_mask,
        ctx.jt_shift,
        dest[0],
        dest[1] | dest[2] | dest[3],
    ) orelse return @call(abi.tail_mod, abi.outlined(abi.exit_invalid_jump), .{
        ctx, cursor, next_sp, gas, t0, t1, t2, t3,
    });
    const s = StackView.init(next_sp, t0, t1, t2, t3);
    return enter_block(ctx, target[1].block, target + 2, s, gas);
}

/// Fused `SWAP1 + JUMP` (Solidity internal function return): keeps return value in `t0..t3`.
fn h_swap1_jump(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const dest = abi.to_limbs(sp[1]);
    if ((dest[1] | dest[2] | dest[3]) == 0 and dest[0] < abi.JumpTable.empty_pc) {
        const pc: u32 = @intCast(dest[0]);
        const idx: usize = @intCast((pc *% abi.JumpTable.hash_mult) >> ctx.jt_shift);
        const bk = ctx.jt_buckets[idx];
        if (bk.pc == pc) {
            const s = StackView.init(sp + 1, t0, t1, t2, t3);
            return enter_block(ctx, bk.cursor[1].block, bk.cursor + 2, s, gas);
        }
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&swap1_jump_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

/// Fused `SWAP2 + SWAP1`: rotates `[a, b, c, ...]` -> `[b, c, a, ...]` in one dispatch.
fn h_swap2_swap1(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const b = sp[1];
    const c = sp[2];
    abi.spill(&sp[2], abi.from_limbs(t0, t1, t2, t3));
    abi.spill(&sp[1], c);
    return abi.dispatch_word(ctx, cursor + 1, sp, gas, b);
}

/// Static unconditional jump: cursor[1]=target, cursor[2]=target BlockMeta.
fn h_jump_static(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const s = StackView.init(sp, t0, t1, t2, t3);
    return enter_block(ctx, cursor[2].block, cursor[1].target, s, gas);
}

/// Static conditional jump: cursor[1]=taken target, cursor[2]=taken meta, cursor[3]=fall meta.
fn h_push_jump_static(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
    const s = StackView.init(sp - 1, cursor[3].imm, 0, 0, 0);
    return enter_block(ctx, cursor[2].block, cursor[1].target, s, gas);
}

fn h_swap1_jump_static(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const other = sp[1];
    abi.spill(&sp[1], abi.from_limbs(t0, t1, t2, t3));
    const s = StackView{ .sp = sp, .tos = other };
    return enter_block(ctx, cursor[2].block, cursor[1].target, s, gas);
}

fn h_jumpi_static(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const taken = (t0 | t1 | t2 | t3) != 0;
    const next_sp = sp + 1;
    const s = StackView{ .sp = next_sp, .tos = next_sp[0] };
    const meta = if (taken) cursor[2].block else cursor[3].block;
    const target = if (taken) cursor[1].target else cursor + 4;
    return enter_block(ctx, meta, target, s, gas);
}

fn h_iszero_jumpi_static(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const taken = (t0 | t1 | t2 | t3) == 0;
    const next_sp = sp + 1;
    const s = StackView{ .sp = next_sp, .tos = next_sp[0] };
    const meta = if (taken) cursor[2].block else cursor[3].block;
    const target = if (taken) cursor[1].target else cursor + 4;
    return enter_block(ctx, meta, target, s, gas);
}

fn h_dup1_iszero_jumpi_static(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const taken = (t0 | t1 | t2 | t3) == 0;
    const s = StackView.init(sp, t0, t1, t2, t3);
    const meta = if (taken) cursor[2].block else cursor[3].block;
    const target = if (taken) cursor[1].target else cursor + 4;
    return enter_block(ctx, meta, target, s, gas);
}

fn cmp_jumpi_handler(comptime pred: fn (u256, u256) bool) HandlerFn {
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            const taken = pred(abi.from_limbs(t0, t1, t2, t3), sp[1]);
            const next_sp = sp + 2;
            const s = StackView{ .sp = next_sp, .tos = next_sp[0] };
            const meta = if (taken) cursor[2].block else cursor[3].block;
            const target = if (taken) cursor[1].target else cursor + 4;
            return enter_block(ctx, meta, target, s, gas);
        }
    }.run;
}

fn push_cmp_jumpi_handler(comptime pred: fn (u64, u256) bool) HandlerFn {
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            const taken = pred(cursor[4].imm, abi.from_limbs(t0, t1, t2, t3));
            const next_sp = sp + 1;
            const s = StackView{ .sp = next_sp, .tos = next_sp[0] };
            const meta = if (taken) cursor[2].block else cursor[3].block;
            const target = if (taken) cursor[1].target else cursor + 5;
            return enter_block(ctx, meta, target, s, gas);
        }
    }.run;
}

fn pred_push_eq(imm: u64, top: u256) bool {
    return top == imm;
}
fn pred_push_lt(imm: u64, top: u256) bool {
    return @as(u256, imm) < top;
}
fn pred_push_gt(imm: u64, top: u256) bool {
    return @as(u256, imm) > top;
}

fn pred_eq(a: u256, b: u256) bool {
    return a == b;
}
fn pred_lt(a: u256, b: u256) bool {
    return a < b;
}
fn pred_gt(a: u256, b: u256) bool {
    return a > b;
}
fn pred_slt(a: u256, b: u256) bool {
    return @as(i256, @bitCast(a)) < @as(i256, @bitCast(b));
}
fn pred_sgt(a: u256, b: u256) bool {
    return @as(i256, @bitCast(a)) > @as(i256, @bitCast(b));
}

fn h_dup2_lt_jumpi_static(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const taken = sp[1] < abi.from_limbs(t0, t1, t2, t3);
    const next_sp = sp + 1;
    const s = StackView{ .sp = next_sp, .tos = next_sp[0] };
    const meta = if (taken) cursor[2].block else cursor[3].block;
    const target = if (taken) cursor[1].target else cursor + 4;
    return enter_block(ctx, meta, target, s, gas);
}

fn h_dup1_jumpi_static(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const taken = (t0 | t1 | t2 | t3) != 0;
    const s = StackView.init(sp, t0, t1, t2, t3);
    const meta = if (taken) cursor[2].block else cursor[3].block;
    const target = if (taken) cursor[1].target else cursor + 4;
    return enter_block(ctx, meta, target, s, gas);
}

fn h_dup3_iszero_jumpi_static(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const taken = sp[2] == 0;
    const s = StackView.init(sp, t0, t1, t2, t3);
    const meta = if (taken) cursor[2].block else cursor[3].block;
    const target = if (taken) cursor[1].target else cursor + 4;
    return enter_block(ctx, meta, target, s, gas);
}

fn h_push_swap1_sub(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const res = abi.from_limbs(t0, t1, t2, t3) -% cursor[1].imm;
    return abi.dispatch_word(ctx, cursor + 2, sp, gas, res);
}

// ------------------------------------------------------------------ fused pure ops

fn push_binop_1(comptime func: fn (u64, u256) u256) HandlerFn {
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            var s = StackView.init(sp, t0, t1, t2, t3);
            s.tos = func(cursor[1].imm, s.tos);
            return abi.dispatch_next(ctx, cursor + 2, s, gas);
        }
    }.run;
}

fn push_add_op(imm: u64, top: u256) u256 {
    return top +% imm;
}
fn push_sub_op(imm: u64, top: u256) u256 {
    return @as(u256, imm) -% top;
}
fn push_mul_op(imm: u64, top: u256) u256 {
    return top *% imm;
}
fn push_div_op(imm: u64, top: u256) u256 {
    if (top == 0 or top > std.math.maxInt(u64)) return 0;
    return imm / @as(u64, @truncate(top));
}
fn push_and_op(imm: u64, top: u256) u256 {
    return top & imm;
}
fn push_or_op(imm: u64, top: u256) u256 {
    return top | imm;
}
fn push_xor_op(imm: u64, top: u256) u256 {
    return top ^ imm;
}
fn h_push_shl_1(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const imm = cursor[1].imm;
    if (imm >= 256) return abi.dispatch_limbs(ctx, cursor + 2, sp, gas, 0, 0, 0, 0);
    const out = shl_limbs(t0, t1, t2, t3, @intCast(imm));
    return abi.dispatch_limbs(ctx, cursor + 2, sp, gas, out[0], out[1], out[2], out[3]);
}

fn h_push_shr_1(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const imm = cursor[1].imm;
    if (imm >= 256) return abi.dispatch_limbs(ctx, cursor + 2, sp, gas, 0, 0, 0, 0);
    const out = shr_limbs(t0, t1, t2, t3, @intCast(imm));
    return abi.dispatch_limbs(ctx, cursor + 2, sp, gas, out[0], out[1], out[2], out[3]);
}
fn push_eq_op(imm: u64, top: u256) u256 {
    return @intFromBool(top == imm);
}
fn push_lt_op(imm: u64, top: u256) u256 {
    return @intFromBool(@as(u256, imm) < top);
}
fn push_gt_op(imm: u64, top: u256) u256 {
    return @intFromBool(@as(u256, imm) > top);
}

fn h_and_mask160(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    _: u64,
) callconv(abi.handler_cc) Exit {
    return abi.dispatch_limbs(ctx, cursor + 1, sp, gas, t0, t1, t2 & 0xFFFF_FFFF, 0);
}

fn h_push_and_4(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    return abi.dispatch_limbs(
        ctx,
        cursor + 5,
        sp,
        gas,
        t0 & cursor[1].imm,
        t1 & cursor[2].imm,
        t2 & cursor[3].imm,
        t3 & cursor[4].imm,
    );
}

fn h_pop_n(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    _: u64,
    _: u64,
    _: u64,
    _: u64,
) callconv(abi.handler_cc) Exit {
    const next_sp = sp + @as(usize, @intCast(cursor[1].imm));
    return abi.dispatch_word(ctx, cursor + 2, next_sp, gas, next_sp[0]);
}

fn h_push_push_1(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
    const next_sp = sp - 2;
    abi.spill(&next_sp[1], cursor[1].imm);
    return abi.dispatch_limbs(ctx, cursor + 3, next_sp, gas, cursor[2].imm, 0, 0, 0);
}

fn dup_add_handler(comptime n: u32) HandlerFn {
    comptime assert(n >= 1 and n <= 4);
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            const top = abi.from_limbs(t0, t1, t2, t3);
            const other = if (comptime n == 1) top else sp[n - 1];
            return abi.dispatch_word(ctx, cursor + 1, sp, gas, top +% other);
        }
    }.run;
}

fn push_dup3_add_mstore_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas_in: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    var gas = gas_in;
    const ptr = sp[1];
    const addr = ptr +% cursor[1].imm;
    const al = abi.to_limbs(addr);
    const mem = &ctx.frame.memory;
    if ((al[1] | al[2] | al[3]) != 0 or al[0] > std.math.maxInt(u32) or
        !expand_memory(mem, &gas, al[0] + 32))
    {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    primitives.word_to_be(mem.word(al[0]), abi.from_limbs(t0, t1, t2, t3));
    return abi.dispatch_word(ctx, cursor + 2, sp + 1, gas, ptr);
}

fn h_push_dup3_add_mstore(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const ptr = sp[1];
    const al = abi.to_limbs(ptr +% cursor[1].imm);
    const mem = &ctx.frame.memory;
    if ((al[1] | al[2] | al[3]) == 0 and mem.len >= 32 and al[0] <= mem.len - 32) {
        primitives.word_to_be(mem.word(al[0]), abi.from_limbs(t0, t1, t2, t3));
        return abi.dispatch_word(ctx, cursor + 2, sp + 1, gas, ptr);
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&push_dup3_add_mstore_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

fn dup2_mstore_push_add_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas_in: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    var gas = gas_in;
    const ptr = sp[1];
    const pl = abi.to_limbs(ptr);
    const mem = &ctx.frame.memory;
    if ((pl[1] | pl[2] | pl[3]) != 0 or pl[0] > std.math.maxInt(u32) or
        !expand_memory(mem, &gas, pl[0] + 32))
    {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    primitives.word_to_be(mem.word(pl[0]), abi.from_limbs(t0, t1, t2, t3));
    return abi.dispatch_word(ctx, cursor + 2, sp + 1, gas, ptr +% cursor[1].imm);
}

fn h_dup2_mstore_push_add(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const ptr = sp[1];
    const pl = abi.to_limbs(ptr);
    const mem = &ctx.frame.memory;
    if ((pl[1] | pl[2] | pl[3]) == 0 and mem.len >= 32 and pl[0] <= mem.len - 32) {
        primitives.word_to_be(mem.word(pl[0]), abi.from_limbs(t0, t1, t2, t3));
        return abi.dispatch_word(ctx, cursor + 2, sp + 1, gas, ptr +% cursor[1].imm);
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&dup2_mstore_push_add_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

fn add_mstore_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas_in: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    var gas = gas_in;
    const addr = abi.from_limbs(t0, t1, t2, t3) +% sp[1];
    const al = abi.to_limbs(addr);
    const mem = &ctx.frame.memory;
    if ((al[1] | al[2] | al[3]) != 0 or al[0] > std.math.maxInt(u32) or
        !expand_memory(mem, &gas, al[0] + 32))
    {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    primitives.word_to_be(mem.word(al[0]), sp[2]);
    const next_sp = sp + 3;
    return abi.dispatch_word(ctx, cursor + 1, next_sp, gas, next_sp[0]);
}

fn h_add_mstore(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const al = abi.to_limbs(abi.from_limbs(t0, t1, t2, t3) +% sp[1]);
    const mem = &ctx.frame.memory;
    if ((al[1] | al[2] | al[3]) == 0 and mem.len >= 32 and al[0] <= mem.len - 32) {
        primitives.word_to_be(mem.word(al[0]), sp[2]);
        const next_sp = sp + 3;
        return abi.dispatch_word(ctx, cursor + 1, next_sp, gas, next_sp[0]);
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&add_mstore_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

fn add_mload_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas_in: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    var gas = gas_in;
    const addr = abi.from_limbs(t0, t1, t2, t3) +% sp[1];
    const al = abi.to_limbs(addr);
    const mem = &ctx.frame.memory;
    if ((al[1] | al[2] | al[3]) != 0 or al[0] > std.math.maxInt(u32) or
        !expand_memory(mem, &gas, al[0] + 32))
    {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    const val = primitives.word_from_be(mem.word(al[0]));
    return abi.dispatch_word(ctx, cursor + 1, sp + 1, gas, val);
}

fn h_add_mload(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const al = abi.to_limbs(abi.from_limbs(t0, t1, t2, t3) +% sp[1]);
    const mem = &ctx.frame.memory;
    if ((al[1] | al[2] | al[3]) == 0 and mem.len >= 32 and al[0] <= mem.len - 32) {
        const val = primitives.word_from_be(mem.word(al[0]));
        return abi.dispatch_word(ctx, cursor + 1, sp + 1, gas, val);
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&add_mload_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

fn h_push_add_dup1(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const val = abi.from_limbs(t0, t1, t2, t3) +% cursor[1].imm;
    abi.spill(&sp[0], val);
    const limbs = abi.to_limbs(val);
    return abi.dispatch_limbs(ctx, cursor + 2, sp - 1, gas, limbs[0], limbs[1], limbs[2], limbs[3]);
}

fn h_swap1_pop(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    return abi.dispatch_limbs(ctx, cursor + 1, sp + 1, gas, t0, t1, t2, t3);
}

fn h_pop_pop(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    _: u64,
    _: u64,
    _: u64,
    _: u64,
) callconv(abi.handler_cc) Exit {
    const next_sp = sp + 2;
    return abi.dispatch_word(ctx, cursor + 1, next_sp, gas, next_sp[0]);
}

fn h_dup1_iszero(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
    const res: u64 = @intFromBool((t0 | t1 | t2 | t3) == 0);
    return abi.dispatch_limbs(ctx, cursor + 1, sp - 1, gas, res, 0, 0, 0);
}

fn h_push1_push1(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const packed_imm = cursor[1].imm;
    const first: u64 = packed_imm & 0xFF;
    const second: u64 = (packed_imm >> 8) & 0xFF;
    abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
    abi.spill(&(sp - 1)[0], first);
    return abi.dispatch_limbs(ctx, cursor + 2, sp - 2, gas, second, 0, 0, 0);
}

// ------------------------------------------------------------------ memory & calldata

inline fn expand_memory(mem: *memory_mod.Memory, gas_left: *u64, end: u64) bool {
    const cost = mem.expansion_cost(0, end) orelse return false;
    if (gas_left.* < cost) return false;
    gas_left.* -= cost;
    mem.grow(end);
    return true;
}

fn mload_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas_in: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    var gas = gas_in;
    var s = StackView.init(sp, t0, t1, t2, t3);
    const mem = &ctx.frame.memory;
    if ((t1 | t2 | t3) != 0 or t0 > std.math.maxInt(u32)) {
        s.flush(ctx.frame, gas);
        return .out_of_gas;
    }
    const end = t0 + 32;
    if (!expand_memory(mem, &gas, end)) {
        s.flush(ctx.frame, gas);
        return .out_of_gas;
    }
    s.tos = primitives.word_from_be(mem.word(t0));
    return abi.dispatch_next(ctx, cursor + 1, s, gas);
}

fn h_mload(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const mem = &ctx.frame.memory;
    if ((t1 | t2 | t3) == 0 and mem.len >= 32 and t0 <= mem.len - 32) {
        const val = primitives.word_from_be(mem.word(t0));
        const limbs = abi.to_limbs(val);
        return abi.dispatch_limbs(ctx, cursor + 1, sp, gas, limbs[0], limbs[1], limbs[2], limbs[3]);
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&mload_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

fn push_mload_1_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas_in: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    const off = cursor[1].imm;
    const mem = &ctx.frame.memory;
    var gas = gas_in;
    if (off > std.math.maxInt(u32) or !expand_memory(mem, &gas, off + 32)) {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
    const limbs = abi.to_limbs(primitives.word_from_be(mem.word(off)));
    return abi.dispatch_limbs(ctx, cursor + 2, sp - 1, gas, limbs[0], limbs[1], limbs[2], limbs[3]);
}

fn h_push_mload_1(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const off = cursor[1].imm;
    const mem = &ctx.frame.memory;
    if (mem.len >= 32 and off <= mem.len - 32) {
        abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
        const limbs = abi.to_limbs(primitives.word_from_be(mem.word(off)));
        return abi.dispatch_limbs(
            ctx,
            cursor + 2,
            sp - 1,
            gas,
            limbs[0],
            limbs[1],
            limbs[2],
            limbs[3],
        );
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&push_mload_1_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

fn mstore_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas_in: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    var gas = gas_in;
    const mem = &ctx.frame.memory;
    if ((t1 | t2 | t3) != 0 or t0 > std.math.maxInt(u32)) {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    if (!expand_memory(mem, &gas, t0 + 32)) {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    primitives.word_to_be(mem.word(t0), sp[1]);
    const next_sp = sp + 2;
    return abi.dispatch_word(ctx, cursor + 1, next_sp, gas, next_sp[0]);
}

fn h_mstore(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const mem = &ctx.frame.memory;
    if ((t1 | t2 | t3) == 0 and mem.len >= 32 and t0 <= mem.len - 32) {
        primitives.word_to_be(mem.word(t0), sp[1]);
        const next_sp = sp + 2;
        return abi.dispatch_word(ctx, cursor + 1, next_sp, gas, next_sp[0]);
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&mstore_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

fn push_mstore_1_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas_in: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    const off = cursor[1].imm;
    const mem = &ctx.frame.memory;
    var gas = gas_in;
    if (off > std.math.maxInt(u32) or !expand_memory(mem, &gas, off + 32)) {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    primitives.word_to_be(mem.word(off), abi.from_limbs(t0, t1, t2, t3));
    const next_sp = sp + 1;
    return abi.dispatch_word(ctx, cursor + 2, next_sp, gas, next_sp[0]);
}

fn h_push_mstore_1(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const off = cursor[1].imm;
    const mem = &ctx.frame.memory;
    if (mem.len >= 32 and off <= mem.len - 32) {
        primitives.word_to_be(mem.word(off), abi.from_limbs(t0, t1, t2, t3));
        const next_sp = sp + 1;
        return abi.dispatch_word(ctx, cursor + 2, next_sp, gas, next_sp[0]);
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&push_mstore_1_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

fn dup2_mstore_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas_in: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    const off = sp[1];
    const mem = &ctx.frame.memory;
    var gas = gas_in;
    if (off > std.math.maxInt(u32)) {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    const off64: u64 = @intCast(off);
    if (!expand_memory(mem, &gas, off64 + 32)) {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    primitives.word_to_be(mem.word(off64), abi.from_limbs(t0, t1, t2, t3));
    return abi.dispatch_limbs(ctx, cursor + 1, sp + 1, gas, off64, 0, 0, 0);
}

fn h_dup2_mstore(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const off = abi.to_limbs(sp[1]);
    const mem = &ctx.frame.memory;
    if ((off[1] | off[2] | off[3]) == 0 and mem.len >= 32 and off[0] <= mem.len - 32) {
        primitives.word_to_be(mem.word(off[0]), abi.from_limbs(t0, t1, t2, t3));
        return abi.dispatch_limbs(ctx, cursor + 1, sp + 1, gas, off[0], 0, 0, 0);
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&dup2_mstore_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

fn mstore8_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas_in: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    const mem = &ctx.frame.memory;
    var gas = gas_in;
    if ((t1 | t2 | t3) != 0 or t0 > std.math.maxInt(u32) or !expand_memory(mem, &gas, t0 + 1)) {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    mem.bytes.ptr[@intCast(t0)] = @truncate(sp[1]);
    const next_sp = sp + 2;
    return abi.dispatch_word(ctx, cursor + 1, next_sp, gas, next_sp[0]);
}

fn h_mstore8(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const mem = &ctx.frame.memory;
    if ((t1 | t2 | t3) == 0 and t0 < mem.len) {
        mem.bytes.ptr[@intCast(t0)] = @truncate(sp[1]);
        const next_sp = sp + 2;
        return abi.dispatch_word(ctx, cursor + 1, next_sp, gas, next_sp[0]);
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&mstore8_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

fn mcopy_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas_in: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    var gas = gas_in;
    const dst_w = abi.from_limbs(t0, t1, t2, t3);
    const src_w = sp[1];
    const size_w = sp[2];
    const next_sp = sp + 3;
    if (dst_w > std.math.maxInt(u32) or src_w > std.math.maxInt(u32) or
        size_w > std.math.maxInt(u32))
    {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    const dst: u64 = @intCast(dst_w);
    const src: u64 = @intCast(src_w);
    const count: u64 = @intCast(size_w);
    const end = @max(dst, src) + count;
    if (end > ctx.frame.memory.len and !expand_memory(&ctx.frame.memory, &gas, end)) {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    const copy_gas = gas_mod.copy_cost(count);
    if (gas < copy_gas) {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    gas -= copy_gas;
    const bytes = ctx.frame.memory.bytes;
    const n: usize = @intCast(count);
    const dst_slice = bytes[@intCast(dst)..][0..n];
    const src_slice = bytes[@intCast(src)..][0..n];
    if (dst + count <= src or src + count <= dst) {
        @memcpy(dst_slice, src_slice);
    } else if (n <= 64) {
        var tmp: [64]u8 = undefined;
        @memcpy(tmp[0..n], src_slice);
        @memcpy(dst_slice, tmp[0..n]);
    } else if (dst <= src) {
        std.mem.copyForwards(u8, dst_slice, src_slice);
    } else {
        std.mem.copyBackwards(u8, dst_slice, src_slice);
    }
    return abi.dispatch_word(ctx, cursor + 1, next_sp, gas, next_sp[0]);
}

fn h_mcopy(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (sp[2] == 0) {
        const next_sp = sp + 3;
        return abi.dispatch_word(ctx, cursor + 1, next_sp, gas, next_sp[0]);
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&mcopy_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

fn calldataload_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    var word: [32]u8 = undefined;
    memory_mod.copy_padded(&word, ctx.frame.input, abi.from_limbs(t0, t1, t2, t3));
    const limbs = abi.to_limbs(primitives.word_from_be(&word));
    return abi.dispatch_limbs(ctx, cursor + 1, sp, gas, limbs[0], limbs[1], limbs[2], limbs[3]);
}

fn h_calldataload(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const input = ctx.frame.input;
    if ((t1 | t2 | t3) == 0 and input.len >= 32 and t0 <= input.len - 32) {
        const limbs = abi.to_limbs(primitives.word_from_be(input[@intCast(t0)..][0..32]));
        return abi.dispatch_limbs(ctx, cursor + 1, sp, gas, limbs[0], limbs[1], limbs[2], limbs[3]);
    }
    if ((t1 | t2 | t3) != 0 or t0 >= input.len) {
        return abi.dispatch_limbs(ctx, cursor + 1, sp, gas, 0, 0, 0, 0);
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&calldataload_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

fn keccak256_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas_in: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    var gas = gas_in;
    const size_w = sp[1];
    const next_sp = sp + 1;
    if ((t1 | t2 | t3) != 0 or t0 > std.math.maxInt(u32) or size_w > std.math.maxInt(u32)) {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    const size: u64 = @intCast(size_w);
    const end = t0 + size;
    const mem = &ctx.frame.memory;
    if (end > mem.len and !expand_memory(mem, &gas, end)) {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    const hash_gas = gas_mod.keccak256_word * gas_mod.words_for(size);
    if (gas < hash_gas) {
        StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
        return .out_of_gas;
    }
    gas -= hash_gas;
    const data = mem.slice(t0, size);
    const word = primitives.b256_to_u256(ctx.evm.keccak_memo.hash(data));
    return abi.dispatch_word(ctx, cursor + 1, next_sp, gas, word);
}

fn h_keccak256(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const size_w = sp[1];
    const next_sp = sp + 1;
    if (size_w == 0) {
        const empty = primitives.b256_to_u256(crypto.keccak.empty_digest);
        return abi.dispatch_word(ctx, cursor + 1, next_sp, gas, empty);
    }
    if (comptime crypto.keccak.arm64.supported) {
        const mem = &ctx.frame.memory;
        if ((t1 | t2 | t3) == 0 and ctx.evm.keccak_memo.entries.len == 0) {
            if (size_w == 32 and mem.len >= 32 and t0 <= mem.len - 32 and
                gas >= gas_mod.keccak256_word)
            {
                _ = crypto.keccak.arm64.hash_word_32(mem.word(t0), &sp[0]);
                return abi.dispatch_word(
                    ctx,
                    cursor + 1,
                    next_sp,
                    gas - gas_mod.keccak256_word,
                    sp[0],
                );
            }
            if (size_w == 64 and mem.len >= 64 and t0 <= mem.len - 64 and
                gas >= gas_mod.keccak256_word * 2)
            {
                const data: *const [64]u8 = @ptrCast(mem.bytes.ptr + @as(usize, @intCast(t0)));
                _ = crypto.keccak.arm64.hash_word_64(data, &sp[0]);
                return abi.dispatch_word(
                    ctx,
                    cursor + 1,
                    next_sp,
                    gas - gas_mod.keccak256_word * 2,
                    sp[0],
                );
            }
        }
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&keccak256_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

// ------------------------------------------------------------------ pure env / frame info

fn h_pc(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
    return abi.dispatch_limbs(ctx, cursor + 2, sp - 1, gas, cursor[1].pc, 0, 0, 0);
}

fn h_msize(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
    return abi.dispatch_limbs(ctx, cursor + 1, sp - 1, gas, ctx.frame.memory.len, 0, 0, 0);
}

fn h_gas(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
    return abi.dispatch_limbs(ctx, cursor + 1, sp - 1, gas, gas, 0, 0, 0);
}

fn push_u64_env(comptime getter: fn (*const ExecCtx) u64) HandlerFn {
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
            return abi.dispatch_limbs(ctx, cursor + 1, sp - 1, gas, getter(ctx), 0, 0, 0);
        }
    }.run;
}

fn push_u256_env(comptime getter: fn (*const ExecCtx) u256) HandlerFn {
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
            return abi.dispatch_word(ctx, cursor + 1, sp - 1, gas, getter(ctx));
        }
    }.run;
}

inline fn address_to_limbs(addr: primitives.Address) [4]u64 {
    const hi: u64 = std.mem.readInt(u32, addr[0..4], .big);
    const mid: u64 = std.mem.readInt(u64, addr[4..12], .big);
    const lo: u64 = std.mem.readInt(u64, addr[12..20], .big);
    return .{ lo, mid, hi, 0 };
}

fn push_addr_env(comptime getter: fn (*const ExecCtx) primitives.Address) HandlerFn {
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
            const limbs = address_to_limbs(getter(ctx));
            return abi.dispatch_limbs(
                ctx,
                cursor + 1,
                sp - 1,
                gas,
                limbs[0],
                limbs[1],
                limbs[2],
                0,
            );
        }
    }.run;
}

fn get_address(c: *const ExecCtx) primitives.Address {
    return c.frame.address;
}
fn get_origin(c: *const ExecCtx) primitives.Address {
    return c.evm.tx.origin;
}
fn get_caller(c: *const ExecCtx) primitives.Address {
    return c.frame.caller;
}
fn get_callvalue(c: *const ExecCtx) u256 {
    return c.frame.value;
}
fn get_calldatasize(c: *const ExecCtx) u64 {
    return c.frame.input.len;
}
fn get_codesize(c: *const ExecCtx) u64 {
    return c.code_len;
}
fn get_gasprice(c: *const ExecCtx) u256 {
    return c.evm.tx.gas_price;
}
fn get_returndatasize(c: *const ExecCtx) u64 {
    return c.evm.return_len;
}
fn get_coinbase(c: *const ExecCtx) primitives.Address {
    return c.evm.block.coinbase;
}
fn get_timestamp(c: *const ExecCtx) u64 {
    return c.evm.block.timestamp;
}
fn get_number(c: *const ExecCtx) u64 {
    return c.evm.block.number;
}
fn get_prevrandao(c: *const ExecCtx) u256 {
    return primitives.b256_to_u256(c.evm.block.prevrandao);
}
fn get_difficulty(c: *const ExecCtx) u256 {
    return c.evm.block.difficulty;
}
fn get_gaslimit(c: *const ExecCtx) u64 {
    return c.evm.block.gas_limit;
}
fn get_chainid(c: *const ExecCtx) u64 {
    return c.evm.config.chain_id;
}
fn get_basefee(c: *const ExecCtx) u256 {
    return c.evm.block.base_fee;
}
fn get_blobbasefee(c: *const ExecCtx) u256 {
    return c.evm.block.blob_base_fee;
}

fn h_blobhash(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const hashes = ctx.evm.tx.blob_hashes;
    const val: u256 = if ((t1 | t2 | t3) == 0 and t0 < hashes.len)
        primitives.b256_to_u256(hashes[@intCast(t0)])
    else
        0;
    const limbs = abi.to_limbs(val);
    return abi.dispatch_limbs(ctx, cursor + 1, sp, gas, limbs[0], limbs[1], limbs[2], limbs[3]);
}

fn output_slow(comptime exit: Exit) HandlerFn {
    return &struct {
        fn run(
            ctx: *ExecCtx,
            _: [*]const Item,
            sp: [*]u256,
            gas_in: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            @branchHint(.cold);
            var gas = gas_in;
            const size_w = sp[1];
            const next_sp = sp + 2;
            const s = StackView{ .sp = next_sp, .tos = next_sp[0] };
            if ((t1 | t2 | t3) != 0 or t0 > std.math.maxInt(u32) or
                size_w > std.math.maxInt(u32))
            {
                s.flush(ctx.frame, gas);
                return .out_of_gas;
            }
            const size: u64 = @intCast(size_w);
            const end = t0 + size;
            if (!expand_memory(&ctx.frame.memory, &gas, end)) {
                s.flush(ctx.frame, gas);
                return .out_of_gas;
            }
            ctx.frame.output_offset = t0;
            ctx.frame.output_size = size;
            s.flush(ctx.frame, gas);
            return exit;
        }
    }.run;
}

fn output_handler(comptime exit: Exit) HandlerFn {
    const slow = output_slow(exit);
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            const size_w = sp[1];
            const next_sp = sp + 2;
            if (size_w == 0) {
                ctx.frame.output_offset = 0;
                ctx.frame.output_size = 0;
                const s = StackView{ .sp = next_sp, .tos = next_sp[0] };
                s.flush(ctx.frame, gas);
                return exit;
            }
            const sl = abi.to_limbs(size_w);
            if ((t1 | t2 | t3 | sl[1] | sl[2] | sl[3]) == 0 and
                t0 <= std.math.maxInt(u32) and sl[0] <= std.math.maxInt(u32) and
                t0 + sl[0] <= ctx.frame.memory.len)
            {
                ctx.frame.output_offset = t0;
                ctx.frame.output_size = sl[0];
                const s = StackView{ .sp = next_sp, .tos = next_sp[0] };
                s.flush(ctx.frame, gas);
                return exit;
            }
            return @call(
                abi.tail_mod,
                abi.outlined(slow),
                .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
            );
        }
    }.run;
}

// ------------------------------------------------------------------ host & fork handlers

fn h_tload(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const val = ctx.evm.state.transient_load(ctx.frame.address, abi.from_limbs(t0, t1, t2, t3));
    const limbs = abi.to_limbs(val);
    return abi.dispatch_limbs(ctx, cursor + 1, sp, gas, limbs[0], limbs[1], limbs[2], limbs[3]);
}

fn h_tstore(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const next_sp = sp + 2;
    const s = StackView{ .sp = next_sp, .tos = next_sp[0] };
    if (ctx.frame.is_static) {
        s.flush(ctx.frame, gas);
        return .static_violation;
    }
    ctx.evm.state.transient_store(
        ctx.frame.address,
        abi.from_limbs(t0, t1, t2, t3),
        sp[1],
    ) catch |err| {
        s.flush(ctx.frame, gas);
        return ctx.evm.fail(err);
    };
    return abi.dispatch_next(ctx, cursor + 1, s, gas);
}

fn h_selfbalance(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    abi.spill(&sp[0], abi.from_limbs(t0, t1, t2, t3));
    const limbs = abi.to_limbs(ctx.frame.account.info.balance);
    return abi.dispatch_limbs(ctx, cursor + 1, sp - 1, gas, limbs[0], limbs[1], limbs[2], limbs[3]);
}

fn h_blockhash(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    const current = ctx.evm.block.number;
    const val: u256 = if ((t1 | t2 | t3) != 0 or t0 >= current or current - t0 > 256)
        0
    else blk: {
        const hash = ctx.evm.state.block_hash(t0) catch |err| {
            StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, gas);
            return ctx.evm.fail(err);
        };
        break :blk primitives.b256_to_u256(hash);
    };
    const limbs = abi.to_limbs(val);
    return abi.dispatch_limbs(ctx, cursor + 1, sp, gas, limbs[0], limbs[1], limbs[2], limbs[3]);
}

fn copy_source_slow(comptime is_code: bool) HandlerFn {
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas_in: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            @branchHint(.cold);
            var gas = gas_in;
            const mem_off = abi.from_limbs(t0, t1, t2, t3);
            const src_off = sp[1];
            const size_w = sp[2];
            const next_sp = sp + 3;
            const s = StackView{ .sp = next_sp, .tos = next_sp[0] };
            if (mem_off > std.math.maxInt(u32) or size_w > std.math.maxInt(u32)) {
                s.flush(ctx.frame, gas);
                return .out_of_gas;
            }
            const m_off: u64 = @intCast(mem_off);
            const size: u64 = @intCast(size_w);
            const end = m_off + size;
            if (end > ctx.frame.memory.len and !expand_memory(&ctx.frame.memory, &gas, end)) {
                s.flush(ctx.frame, gas);
                return .out_of_gas;
            }
            const copy_gas = gas_mod.copy_cost(size);
            if (gas < copy_gas) {
                s.flush(ctx.frame, gas);
                return .out_of_gas;
            }
            gas -= copy_gas;
            const src = if (is_code) ctx.code_ptr[0..ctx.code_len] else ctx.frame.input;
            memory_mod.copy_padded(ctx.frame.memory.slice(m_off, size), src, src_off);
            return abi.dispatch_next(ctx, cursor + 1, s, gas);
        }
    }.run;
}

fn copy_source_handler(comptime is_code: bool) HandlerFn {
    const slow = copy_source_slow(is_code);
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            if (sp[2] == 0) {
                const next_sp = sp + 3;
                return abi.dispatch_word(ctx, cursor + 1, next_sp, gas, next_sp[0]);
            }
            return @call(
                abi.tail_mod,
                abi.outlined(slow),
                .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
            );
        }
    }.run;
}

fn returndatacopy_slow(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas_in: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    @branchHint(.cold);
    var gas = gas_in;
    const mem_off = abi.from_limbs(t0, t1, t2, t3);
    const src_off = sp[1];
    const size_w = sp[2];
    const next_sp = sp + 3;
    const s = StackView{ .sp = next_sp, .tos = next_sp[0] };
    const data = ctx.evm.return_data();
    if (@as(u257, src_off) + size_w > data.len) {
        s.flush(ctx.frame, gas);
        return .return_data_out_of_bounds;
    }
    if (mem_off > std.math.maxInt(u32) or size_w > std.math.maxInt(u32)) {
        s.flush(ctx.frame, gas);
        return .out_of_gas;
    }
    const m_off: u64 = @intCast(mem_off);
    const size: u64 = @intCast(size_w);
    const end = m_off + size;
    if (end > ctx.frame.memory.len and !expand_memory(&ctx.frame.memory, &gas, end)) {
        s.flush(ctx.frame, gas);
        return .out_of_gas;
    }
    const copy_gas = gas_mod.copy_cost(size);
    if (gas < copy_gas) {
        s.flush(ctx.frame, gas);
        return .out_of_gas;
    }
    gas -= copy_gas;
    const start: usize = @intCast(src_off);
    @memcpy(ctx.frame.memory.slice(m_off, size), data[start..][0..@intCast(size)]);
    return abi.dispatch_next(ctx, cursor + 1, s, gas);
}

fn h_returndatacopy(
    ctx: *ExecCtx,
    cursor: [*]const Item,
    sp: [*]u256,
    gas: u64,
    t0: u64,
    t1: u64,
    t2: u64,
    t3: u64,
) callconv(abi.handler_cc) Exit {
    if (sp[2] == 0 and sp[1] <= ctx.evm.return_len) {
        const next_sp = sp + 3;
        return abi.dispatch_word(ctx, cursor + 1, next_sp, gas, next_sp[0]);
    }
    return @call(
        abi.tail_mod,
        abi.outlined(&returndatacopy_slow),
        .{ ctx, cursor, sp, gas, t0, t1, t2, t3 },
    );
}

fn log_handler(comptime topics_count: u8) HandlerFn {
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas_in: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            var gas = gas_in;
            const next_sp = sp + 2 + topics_count;
            const s = StackView{ .sp = next_sp, .tos = next_sp[0] };
            if (ctx.frame.is_static) {
                s.flush(ctx.frame, gas);
                return .static_violation;
            }
            const off_w = abi.from_limbs(t0, t1, t2, t3);
            const size_w = sp[1];
            var topics: [4]primitives.B256 = undefined;
            inline for (0..topics_count) |i| topics[i] = primitives.u256_to_b256(sp[2 + i]);
            var data: []const u8 = &.{};
            if (size_w != 0) {
                if (off_w > std.math.maxInt(u32) or size_w > std.math.maxInt(u32)) {
                    s.flush(ctx.frame, gas);
                    return .out_of_gas;
                }
                const off: u64 = @intCast(off_w);
                const size: u64 = @intCast(size_w);
                const end = off + size;
                if (end > ctx.frame.memory.len and !expand_memory(&ctx.frame.memory, &gas, end)) {
                    s.flush(ctx.frame, gas);
                    return .out_of_gas;
                }
                const cost = gas_mod.log_data_byte * size;
                if (gas < cost) {
                    s.flush(ctx.frame, gas);
                    return .out_of_gas;
                }
                gas -= cost;
                data = ctx.frame.memory.slice(off, size);
            }
            ctx.evm.state.log(ctx.frame.address, topics[0..topics_count], data) catch |err| {
                s.flush(ctx.frame, gas);
                return ctx.evm.fail(err);
            };
            if (ctx.evm.tracer) |tracer| {
                tracer.log(tracer.context, ctx.frame.address, topics[0..topics_count], data);
            }
            return abi.dispatch_next(ctx, cursor + 1, s, gas);
        }
    }.run;
}

/// Bridge helper for fork-specific sync-point opcodes (SLOAD, SSTORE, EXP, BALANCE,
/// EXT*, CALL*, CREATE*, SELFDESTRUCT): runs on the frame directly, zero duplication
/// of fork consensus rules.
fn bridge_sync(comptime fork: Fork, comptime opcode: u8) HandlerFn {
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            const s = StackView.init(sp, t0, t1, t2, t3);
            s.flush(ctx.frame, gas);
            // Record resumption cursor in case CALL/CREATE suspends this frame.
            ctx.frame.tco_cursor = cursor + 1;
            if (interpreter.execute_downward(fork, opcode, ctx.frame, ctx.evm)) |halt| {
                return halt;
            }
            const next_sp = ctx.frame.fast_sp;
            const limbs = abi.to_limbs(next_sp[0]);
            return abi.dispatch_limbs(
                ctx,
                cursor + 1,
                next_sp,
                ctx.frame.gas,
                limbs[0],
                limbs[1],
                limbs[2],
                limbs[3],
            );
        }
    }.run;
}

/// Outlined cold/uncached SLOAD slow path for Berlin+ (single hash-map probe when affordable).
fn sload_miss_handler(comptime fork: Fork) HandlerFn {
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas_in: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            if (gas_in >= gas_mod.cold_sload_extra) {
                const key = abi.from_limbs(t0, t1, t2, t3);
                const access = ctx.evm.state.storage_access_uncached(
                    ctx.frame.account,
                    key,
                ) catch |err| {
                    ctx.frame.fast_sp = sp;
                    ctx.frame.gas = gas_in;
                    return ctx.evm.fail(err);
                };
                const g_out = if (access.is_cold) gas_in - gas_mod.cold_sload_extra else gas_in;
                return abi.dispatch_word(ctx, cursor + 1, sp, g_out, access.slot.present);
            }
            return @call(
                abi.tail_mod,
                abi.outlined(bridge_sync(fork, op.SLOAD)),
                .{ ctx, cursor, sp, gas_in, t0, t1, t2, t3 },
            );
        }
    }.run;
}

/// Fast native SLOAD for Berlin+ (leaf hot-slot fast path, single-probe outlined miss).
fn sload_handler(comptime fork: Fork) HandlerFn {
    if (comptime !fork.at_least(.berlin)) return bridge_sync(fork, op.SLOAD);
    const miss = sload_miss_handler(fork);
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas_in: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            const key = abi.from_limbs(t0, t1, t2, t3);
            if (ctx.evm.state.hot_slot_value(ctx.frame.account, key)) |val| {
                const limbs = abi.to_limbs(val);
                return abi.dispatch_limbs(
                    ctx,
                    cursor + 1,
                    sp,
                    gas_in,
                    limbs[0],
                    limbs[1],
                    limbs[2],
                    limbs[3],
                );
            }
            return @call(
                abi.tail_mod,
                abi.outlined(miss),
                .{ ctx, cursor, sp, gas_in, t0, t1, t2, t3 },
            );
        }
    }.run;
}

fn fill_arith_env(comptime fork: Fork, ops: *[256]HandlerFn) void {
    ops[op.STOP] = h_stop;
    ops[op.ADD] = binary_handler(interpreter.add);
    ops[op.MUL] = binary_handler(interpreter.mul);
    ops[op.SUB] = binary_handler(interpreter.sub);
    ops[op.DIV] = divide_handler(interpreter.div, false, false);
    ops[op.SDIV] = divide_handler(interpreter.sdiv, false, true);
    ops[op.MOD] = divide_handler(interpreter.mod, true, false);
    ops[op.SMOD] = divide_handler(interpreter.smod, true, true);
    ops[op.ADDMOD] = ternary_handler(interpreter.addmod);
    ops[op.MULMOD] = ternary_handler(interpreter.mulmod);
    ops[op.EXP] = bridge_sync(fork, op.EXP);
    ops[op.SIGNEXTEND] = h_signextend;
    ops[op.LT] = binary_handler(interpreter.lt);
    ops[op.GT] = binary_handler(interpreter.gt);
    ops[op.SLT] = binary_handler(interpreter.slt);
    ops[op.SGT] = binary_handler(interpreter.sgt);
    ops[op.EQ] = binary_handler(interpreter.eq);
    ops[op.ISZERO] = h_iszero;
    ops[op.AND] = binary_handler(interpreter.bit_and);
    ops[op.OR] = binary_handler(interpreter.bit_or);
    ops[op.XOR] = binary_handler(interpreter.bit_xor);
    ops[op.NOT] = h_not;
    ops[op.BYTE] = h_byte;
    ops[op.SHL] = h_shl;
    ops[op.SHR] = h_shr;
    ops[op.SAR] = h_sar;
    ops[op.CLZ] = h_clz;
    ops[op.KECCAK256] = h_keccak256;
    ops[op.ADDRESS] = push_addr_env(get_address);
    ops[op.BALANCE] = bridge_sync(fork, op.BALANCE);
    ops[op.ORIGIN] = push_addr_env(get_origin);
    ops[op.CALLER] = push_addr_env(get_caller);
    ops[op.CALLVALUE] = push_u256_env(get_callvalue);
    ops[op.CALLDATALOAD] = h_calldataload;
    ops[op.CALLDATASIZE] = push_u64_env(get_calldatasize);
    ops[op.CALLDATACOPY] = copy_source_handler(false);
    ops[op.CODESIZE] = push_u64_env(get_codesize);
    ops[op.CODECOPY] = copy_source_handler(true);
    ops[op.GASPRICE] = push_u256_env(get_gasprice);
    ops[op.EXTCODESIZE] = bridge_sync(fork, op.EXTCODESIZE);
    ops[op.EXTCODECOPY] = bridge_sync(fork, op.EXTCODECOPY);
    ops[op.RETURNDATASIZE] = push_u64_env(get_returndatasize);
    ops[op.RETURNDATACOPY] = h_returndatacopy;
    ops[op.EXTCODEHASH] = bridge_sync(fork, op.EXTCODEHASH);
    ops[op.BLOCKHASH] = h_blockhash;
    ops[op.COINBASE] = push_addr_env(get_coinbase);
    ops[op.TIMESTAMP] = push_u64_env(get_timestamp);
    ops[op.NUMBER] = push_u64_env(get_number);
    const randao = if (fork.at_least(.merge)) get_prevrandao else get_difficulty;
    ops[op.PREVRANDAO] = push_u256_env(randao);
    ops[op.GASLIMIT] = push_u64_env(get_gaslimit);
    ops[op.CHAINID] = push_u64_env(get_chainid);
    ops[op.SELFBALANCE] = h_selfbalance;
    ops[op.BASEFEE] = push_u256_env(get_basefee);
    ops[op.BLOBHASH] = h_blobhash;
    ops[op.BLOBBASEFEE] = push_u256_env(get_blobbasefee);
}

/// Outlined Berlin+ SSTORE slow path: handles first-checkpoint dirty journal or full sync.
fn sstore_slow(comptime fork: Fork) HandlerFn {
    const sync = bridge_sync(fork, op.SSTORE);
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas_in: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            @branchHint(.cold);
            if (!ctx.frame.is_static and gas_in > gas_mod.call_stipend) {
                const key = abi.from_limbs(t0, t1, t2, t3);
                const done = ctx.evm.state.warm_sstore_dirty(ctx.frame.account, key, sp[1]) catch
                    return .fatal;
                if (done) {
                    const next_sp = sp + 2;
                    return abi.dispatch_word(
                        ctx,
                        cursor + 1,
                        next_sp,
                        gas_in - gas_mod.warm_storage_read,
                        next_sp[0],
                    );
                }
            }
            return @call(
                abi.tail_mod,
                abi.outlined(sync),
                .{ ctx, cursor, sp, gas_in, t0, t1, t2, t3 },
            );
        }
    }.run;
}

/// Fast native SSTORE for Berlin+ (leaf warm noop / already-journaled dirty overwrite).
fn sstore_handler(comptime fork: Fork) HandlerFn {
    if (comptime !fork.at_least(.berlin)) return bridge_sync(fork, op.SSTORE);
    const slow = sstore_slow(fork);
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas_in: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            if (!ctx.frame.is_static and gas_in > gas_mod.call_stipend and
                ctx.evm.state.warm_sstore_leaf(
                    ctx.frame.account,
                    abi.from_limbs(t0, t1, t2, t3),
                    sp[1],
                ))
            {
                const next_sp = sp + 2;
                return abi.dispatch_word(
                    ctx,
                    cursor + 1,
                    next_sp,
                    gas_in - gas_mod.warm_storage_read,
                    next_sp[0],
                );
            }
            return @call(
                abi.tail_mod,
                abi.outlined(slow),
                .{ ctx, cursor, sp, gas_in, t0, t1, t2, t3 },
            );
        }
    }.run;
}

/// Fast inline leaf STATICCALL for Berlin+ (skips frame loop on warm leaf callees).
fn staticcall_handler(comptime fork: Fork) HandlerFn {
    if (comptime !fork.at_least(.berlin)) return bridge_sync(fork, op.STATICCALL);
    const sync = bridge_sync(fork, op.STATICCALL);
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas_in: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            const gas_req = abi.from_limbs(t0, t1, t2, t3);
            if (ctx.evm.try_inline_staticcall(fork, ctx.frame, sp, gas_in, gas_req)) |res| {
                if (res.exit) |ex| {
                    StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, res.gas_out);
                    return ex;
                }
                return abi.dispatch_limbs(
                    ctx,
                    cursor + 1,
                    sp + 5,
                    res.gas_out,
                    res.success,
                    0,
                    0,
                    0,
                );
            }
            return @call(
                abi.tail_mod,
                abi.outlined(sync),
                .{ ctx, cursor, sp, gas_in, t0, t1, t2, t3 },
            );
        }
    }.run;
}

/// Fast inline empty-target DELEGATECALL for Berlin+ (skips frame suspend/resume).
fn delegatecall_handler(comptime fork: Fork) HandlerFn {
    if (comptime !fork.at_least(.berlin)) return bridge_sync(fork, op.DELEGATECALL);
    const sync = bridge_sync(fork, op.DELEGATECALL);
    return &struct {
        fn run(
            ctx: *ExecCtx,
            cursor: [*]const Item,
            sp: [*]u256,
            gas_in: u64,
            t0: u64,
            t1: u64,
            t2: u64,
            t3: u64,
        ) callconv(abi.handler_cc) Exit {
            if (ctx.evm.try_inline_empty_delegatecall(ctx.frame, sp, gas_in)) |res| {
                if (res.exit) |ex| {
                    StackView.init(sp, t0, t1, t2, t3).flush(ctx.frame, res.gas_out);
                    return ex;
                }
                return abi.dispatch_limbs(
                    ctx,
                    cursor + 1,
                    sp + 5,
                    res.gas_out,
                    res.success,
                    0,
                    0,
                    0,
                );
            }
            return @call(
                abi.tail_mod,
                abi.outlined(sync),
                .{ ctx, cursor, sp, gas_in, t0, t1, t2, t3 },
            );
        }
    }.run;
}

fn fill_stack_sys(comptime fork: Fork, ops: *[256]HandlerFn) void {
    ops[op.POP] = h_pop;
    ops[op.MLOAD] = h_mload;
    ops[op.MSTORE] = h_mstore;
    ops[op.MSTORE8] = h_mstore8;
    ops[op.SLOAD] = sload_handler(fork);
    ops[op.SSTORE] = sstore_handler(fork);
    ops[op.JUMP] = h_jump;
    ops[op.JUMPI] = h_jumpi;
    ops[op.PC] = h_pc;
    ops[op.MSIZE] = h_msize;
    ops[op.GAS] = h_gas;
    ops[op.JUMPDEST] = h_block_begin;
    ops[op.TLOAD] = h_tload;
    ops[op.TSTORE] = h_tstore;
    ops[op.MCOPY] = h_mcopy;
    ops[op.PUSH0] = h_push0;
    inline for (0..32) |i| {
        const limbs_count: u8 = @intCast((i + 1 + 7) / 8);
        ops[op.PUSH1 + i] = push_limbs_handler(limbs_count);
    }
    inline for (1..17) |n| {
        ops[op.DUP1 + n - 1] = dup_handler(n);
        ops[op.SWAP1 + n - 1] = swap_handler(n);
    }
    inline for (0..5) |t| ops[op.LOG0 + t] = log_handler(t);
    ops[op.CREATE] = bridge_sync(fork, op.CREATE);
    ops[op.CALL] = bridge_sync(fork, op.CALL);
    ops[op.CALLCODE] = bridge_sync(fork, op.CALLCODE);
    ops[op.RETURN] = output_handler(.return_);
    ops[op.DELEGATECALL] = delegatecall_handler(fork);
    ops[op.CREATE2] = bridge_sync(fork, op.CREATE2);
    ops[op.STATICCALL] = staticcall_handler(fork);
    ops[op.REVERT] = output_handler(.revert);
    ops[op.INVALID] = h_invalid_fe;
    ops[op.SELFDESTRUCT] = bridge_sync(fork, op.SELFDESTRUCT);
    for (0..256) |code_byte| {
        if (!op.is_defined(fork, @intCast(code_byte))) ops[code_byte] = h_invalid;
    }
}

pub fn table_for(comptime fork: Fork) HandlerTable {
    @setEvalBranchQuota(50_000);
    var ops: [256]HandlerFn = @splat(h_invalid);
    fill_arith_env(fork, &ops);
    fill_stack_sys(fork, &ops);
    return .{
        .ops = ops,
        .block_begin = h_block_begin,
        .invalid_jump_target = h_invalid_jump,
        .jump_static = h_jump_static,
        .jumpi_static = h_jumpi_static,
        .iszero_jumpi_static = h_iszero_jumpi_static,
        .eq_jumpi_static = cmp_jumpi_handler(pred_eq),
        .lt_jumpi_static = cmp_jumpi_handler(pred_lt),
        .gt_jumpi_static = cmp_jumpi_handler(pred_gt),
        .slt_jumpi_static = cmp_jumpi_handler(pred_slt),
        .sgt_jumpi_static = cmp_jumpi_handler(pred_sgt),
        .dup1_iszero_jumpi_static = h_dup1_iszero_jumpi_static,
        .dup2_lt_jumpi_static = h_dup2_lt_jumpi_static,
        .dup1_jumpi_static = h_dup1_jumpi_static,
        .dup3_iszero_jumpi_static = h_dup3_iszero_jumpi_static,
        .push_add_1 = push_binop_1(push_add_op),
        .push_sub_1 = push_binop_1(push_sub_op),
        .push_mul_1 = push_binop_1(push_mul_op),
        .push_div_1 = push_binop_1(push_div_op),
        .push_and_1 = push_binop_1(push_and_op),
        .push_or_1 = push_binop_1(push_or_op),
        .push_xor_1 = push_binop_1(push_xor_op),
        .push_shl_1 = h_push_shl_1,
        .push_shr_1 = h_push_shr_1,
        .push_eq_1 = push_binop_1(push_eq_op),
        .push_lt_1 = push_binop_1(push_lt_op),
        .push_gt_1 = push_binop_1(push_gt_op),
        .and_mask160 = h_and_mask160,
        .push_mload_1 = h_push_mload_1,
        .push_mstore_1 = h_push_mstore_1,
        .dup2_mstore = h_dup2_mstore,
        .push_add_dup1 = h_push_add_dup1,
        .push_swap1_sub = h_push_swap1_sub,
        .swap1_pop = h_swap1_pop,
        .pop_pop = h_pop_pop,
        .dup1_iszero = h_dup1_iszero,
        .push1_push1 = h_push1_push1,
        .swap1_jump = h_swap1_jump,
        .swap2_swap1 = h_swap2_swap1,
        .push_and_4 = h_push_and_4,
        .push_jump_static = h_push_jump_static,
        .swap1_jump_static = h_swap1_jump_static,
        .push_eq_jumpi_static = push_cmp_jumpi_handler(pred_push_eq),
        .push_lt_jumpi_static = push_cmp_jumpi_handler(pred_push_lt),
        .push_gt_jumpi_static = push_cmp_jumpi_handler(pred_push_gt),
        .push_dup3_add_mstore = h_push_dup3_add_mstore,
        .dup2_mstore_push_add = h_dup2_mstore_push_add,
        .add_mstore = h_add_mstore,
        .add_mload = h_add_mload,
        .dup_add_1 = dup_add_handler(1),
        .dup_add_2 = dup_add_handler(2),
        .dup_add_3 = dup_add_handler(3),
        .dup_add_4 = dup_add_handler(4),
        .push_push_1 = h_push_push_1,
        .pop_n = h_pop_n,
    };
}

test "tco_handlers: limb shifts, byte, signextend, and address_to_limbs match reference" {
    var prng = std.Random.DefaultPrng.init(0x51a7_7e57);
    const rng = prng.random();
    const edge_shifts = [_]u8{
        0, 1, 7, 8, 31, 32, 63, 64, 65, 96, 127, 128, 160, 191, 192, 224, 255,
    };
    for (0..64) |_| {
        const val = rng.int(u256);
        const l = abi.to_limbs(val);
        for (edge_shifts) |sh| {
            const s_shl = shl_limbs(l[0], l[1], l[2], l[3], sh);
            const s_shr = shr_limbs(l[0], l[1], l[2], l[3], sh);
            const s_sar = sar_limbs(l[0], l[1], l[2], l[3], sh);
            try std.testing.expectEqual(
                interpreter.shl(sh, val),
                abi.from_limbs(s_shl[0], s_shl[1], s_shl[2], s_shl[3]),
            );
            try std.testing.expectEqual(
                interpreter.shr(sh, val),
                abi.from_limbs(s_shr[0], s_shr[1], s_shr[2], s_shr[3]),
            );
            try std.testing.expectEqual(
                interpreter.sar(sh, val),
                abi.from_limbs(s_sar[0], s_sar[1], s_sar[2], s_sar[3]),
            );
        }
        var addr: primitives.Address = undefined;
        rng.bytes(&addr);
        const al = address_to_limbs(addr);
        try std.testing.expectEqual(
            primitives.address_to_u256(addr),
            abi.from_limbs(al[0], al[1], al[2], al[3]),
        );
    }
}

test "tco_handlers: leaf div_u256_by_u128 and try_signed_div_fast match reference" {
    var prng = std.Random.DefaultPrng.init(0xD17_1280);
    const rng = prng.random();
    const edges = [_]u256{
        0,
        1,
        2,
        (@as(u256, 1) << 63),
        (@as(u256, 1) << 63) - 1,
        (@as(u256, 1) << 64),
        (@as(u256, 1) << 64) - 1,
        (@as(u256, 1) << 127),
        (@as(u256, 1) << 128) - 1,
        std.math.maxInt(u256),
        std.math.maxInt(u256) - 1,
        0 -% (@as(u256, 1) << 63),
        0 -% (@as(u256, 1) << 127),
    };
    for (edges) |a| {
        const al = abi.to_limbs(a);
        for (edges) |b| {
            const bl = abi.to_limbs(b);
            if ((bl[2] | bl[3]) == 0 and bl[1] != 0) {
                const q = div_u256_by_u128_leaf(al[0], al[1], al[2], al[3], bl[0], bl[1]);
                try std.testing.expectEqual(
                    interpreter.div(a, b),
                    abi.from_limbs(q[0], q[1], q[2], q[3]),
                );
            }
            if (try_signed_div_fast(al[0], al[1], al[2], al[3], bl, false)) |q| {
                try std.testing.expectEqual(
                    interpreter.sdiv(a, b),
                    abi.from_limbs(q[0], q[1], q[2], q[3]),
                );
            }
            if (try_signed_div_fast(al[0], al[1], al[2], al[3], bl, true)) |r| {
                try std.testing.expectEqual(
                    interpreter.smod(a, b),
                    abi.from_limbs(r[0], r[1], r[2], r[3]),
                );
            }
        }
    }
    for (0..2000) |_| {
        const a = rng.int(u256);
        const b1 = rng.int(u64) | 1;
        const b0 = rng.int(u64);
        const al = abi.to_limbs(a);
        const q = div_u256_by_u128_leaf(al[0], al[1], al[2], al[3], b0, b1);
        const b: u256 = (@as(u256, b1) << 64) | b0;
        try std.testing.expectEqual(
            interpreter.div(a, b),
            abi.from_limbs(q[0], q[1], q[2], q[3]),
        );
    }
}
