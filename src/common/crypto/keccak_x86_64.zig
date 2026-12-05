//! x86_64 Keccak-f[1600] acceleration with runtime CPUID dispatch.
//!
//! - BMI1+BMI2 path: 2-round unrolled, running column parities in `r8..r12`, `rorx` rotates,
//!   and `andn` Chi (0 `not`s, 0 Theta reloads across rounds).
//! - Baseline x86_64 path: 2-round unrolled with Bertoni's 6-lane complementing
//!   `{1, 2, 8, 12, 17, 20}` (5 `not`s/round instead of 25) and running column parities.
//! - 32-byte and 64-byte single-block fast paths fold Round 0 zero lanes and compute only
//!   Row 0 (lanes 0..3) on Round 23.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;

pub const supported: bool = builtin.cpu.arch == .x86_64 and builtin.os.tag != .windows;
const llvm_backend: bool = builtin.zig_backend == .stage2_llvm;
const align16 = if (llvm_backend) ".p2align 4\n" else "";

const static_bmi2: bool = supported and
    std.Target.x86.featureSetHas(builtin.cpu.features, .bmi) and
    std.Target.x86.featureSetHas(builtin.cpu.features, .bmi2);

var bmi2_cache: std.atomic.Value(u8) = .init(0);

/// Returns true when the host CPU supports BMI1 (`andn`) and BMI2 (`rorx`).
pub inline fn has_bmi2() bool {
    if (comptime !supported or !llvm_backend) return false;
    if (comptime static_bmi2) return true;
    const cached = bmi2_cache.load(.monotonic);
    if (cached == 0) {
        @branchHint(.unlikely);
        return detect_bmi2();
    }
    return cached == 2;
}

noinline fn detect_bmi2() bool {
    comptime assert(supported);
    var max_leaf: u32 = undefined;
    asm volatile (
        \\pushq %%rbx
        \\cpuid
        \\popq %%rbx
        : [eax] "={eax}" (max_leaf),
        : [in_eax] "{eax}" (@as(u32, 0)),
        : .{ .ecx = true, .edx = true, .cc = true });
    var ok = false;
    if (max_leaf >= 7) {
        var ebx: u32 = undefined;
        asm volatile (
            \\pushq %%rbx
            \\cpuid
            \\movl %%ebx, %[ebx_out]
            \\popq %%rbx
            : [ebx_out] "=r" (ebx),
            : [in_eax] "{eax}" (@as(u32, 7)),
              [in_ecx] "{ecx}" (@as(u32, 0)),
            : .{ .eax = true, .ecx = true, .edx = true, .cc = true });
        const bmi1_bit: u32 = 1 << 3;
        const bmi2_bit: u32 = 1 << 8;
        ok = (ebx & (bmi1_bit | bmi2_bit)) == (bmi1_bit | bmi2_bit);
    }
    bmi2_cache.store(if (ok) 2 else 1, .monotonic);
    return ok;
}

const round_constants: [24]u64 align(16) = .{
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};

const pi_cycle = [24]u8{
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
};

const rho_by_lane: [25]u6 = blk: {
    var table: [25]u6 = @splat(0);
    var lane: usize = 1;
    for (0..24) |step| {
        table[lane] = @intCast(((step + 1) * (step + 2) / 2) % 64);
        lane = pi_cycle[step];
    }
    break :blk table;
};

const comp_lanes = [_]usize{ 1, 2, 8, 12, 17, 20 };

fn is_comp(comptime lane: usize) bool {
    inline for (comp_lanes) |c| {
        if (c == lane) return true;
    }
    return false;
}

comptime {
    assert(rho_by_lane[0] == 0 and rho_by_lane[1] == 1 and rho_by_lane[2] == 62);
    assert(rho_by_lane[5] == 36 and rho_by_lane[24] == 14);
    for (0..5) |y| {
        for (0..5) |x| {
            const x_src = (3 * y + x) % 5;
            const y_src = x;
            assert((2 * x_src + 3 * y_src) % 5 == y);
        }
    }
}

const b_regs = [5][]const u8{ "%rax", "%rbx", "%rcx", "%rdx", "%rsi" };
const c_regs = [5][]const u8{ "%r8", "%r9", "%r10", "%r11", "%r12" };

const ChiStep = struct { x: usize, is_or: bool };
const RowPlan = struct {
    pre: []const ChiStep,
    not_idx: usize,
    post: []const ChiStep,
};

const baseline_plans = [5]RowPlan{
    .{
        .pre = &.{
            .{ .x = 0, .is_or = true },
            .{ .x = 2, .is_or = false },
            .{ .x = 3, .is_or = true },
            .{ .x = 4, .is_or = false },
        },
        .not_idx = 2,
        .post = &.{.{ .x = 1, .is_or = true }},
    },
    .{
        .pre = &.{
            .{ .x = 0, .is_or = true },
            .{ .x = 1, .is_or = false },
            .{ .x = 3, .is_or = true },
            .{ .x = 4, .is_or = false },
        },
        .not_idx = 4,
        .post = &.{.{ .x = 2, .is_or = true }},
    },
    .{
        .pre = &.{
            .{ .x = 0, .is_or = true },
            .{ .x = 1, .is_or = false },
            .{ .x = 4, .is_or = false },
        },
        .not_idx = 3,
        .post = &.{ .{ .x = 2, .is_or = false }, .{ .x = 3, .is_or = true } },
    },
    .{
        .pre = &.{
            .{ .x = 0, .is_or = false },
            .{ .x = 1, .is_or = true },
            .{ .x = 4, .is_or = true },
        },
        .not_idx = 3,
        .post = &.{ .{ .x = 2, .is_or = true }, .{ .x = 3, .is_or = false } },
    },
    .{
        .pre = &.{
            .{ .x = 2, .is_or = false },
            .{ .x = 3, .is_or = true },
            .{ .x = 4, .is_or = false },
        },
        .not_idx = 1,
        .post = &.{ .{ .x = 0, .is_or = false }, .{ .x = 1, .is_or = true } },
    },
};

fn fmt_off(comptime off: usize, comptime base: []const u8) []const u8 {
    return std.fmt.comptimePrint("{d}({s})", .{ off, base });
}

fn d_operand(comptime x: usize) []const u8 {
    return switch (x) {
        0 => "%r14",
        1 => "%r15",
        2 => "200(%rsp)",
        3 => "208(%rsp)",
        4 => "216(%rsp)",
        else => unreachable,
    };
}

fn emit_rotl(comptime reg: []const u8, comptime rot: u6, comptime use_bmi: bool) []const u8 {
    if (rot == 0) return "";
    if (use_bmi) {
        return std.fmt.comptimePrint("rorxq ${d}, {s}, {s}\n", .{ 64 - @as(u7, rot), reg, reg });
    }
    return std.fmt.comptimePrint("rolq ${d}, {s}\n", .{ rot, reg });
}

fn emit_theta_d(comptime use_bmi: bool) []const u8 {
    if (use_bmi) {
        return "rorxq $63, %r9,  %r14\n" ++ "xorq %r12, %r14\n" ++
            "rorxq $63, %r10, %r15\n" ++ "xorq %r8,  %r15\n" ++
            "rorxq $63, %r11, %rax\n" ++ "xorq %r9,  %rax\n" ++ "movq %rax, 200(%rsp)\n" ++
            "rorxq $63, %r12, %rbx\n" ++ "xorq %r10, %rbx\n" ++ "movq %rbx, 208(%rsp)\n" ++
            "rorxq $63, %r8,  %rcx\n" ++ "xorq %r11, %rcx\n" ++ "movq %rcx, 216(%rsp)\n";
    }
    return "movq %r9,  %r14\n" ++ "rolq $1, %r14\n" ++ "xorq %r12, %r14\n" ++
        "movq %r10, %r15\n" ++ "rolq $1, %r15\n" ++ "xorq %r8,  %r15\n" ++
        "movq %r11, %rax\n" ++ "rolq $1, %rax\n" ++ "xorq %r9,  %rax\n" ++
        "movq %rax, 200(%rsp)\n" ++
        "movq %r12, %rbx\n" ++ "rolq $1, %rbx\n" ++ "xorq %r10, %rbx\n" ++
        "movq %rbx, 208(%rsp)\n" ++
        "movq %r8,  %rcx\n" ++ "rolq $1, %rcx\n" ++ "xorq %r11, %rcx\n" ++
        "movq %rcx, 216(%rsp)\n";
}

fn emit_chi_store(
    comptime y: usize,
    comptime x: usize,
    comptime dst_base: []const u8,
    comptime rc_off: usize,
) []const u8 {
    var out: []const u8 = "";
    if (y == 0 and x == 0) {
        out = out ++ std.fmt.comptimePrint("xorq {d}(%rbp), %r13\n", .{rc_off});
    }
    out = out ++ std.fmt.comptimePrint("movq %r13, {s}\n", .{fmt_off(8 * (x + 5 * y), dst_base)});
    if (y == 0) {
        out = out ++ std.fmt.comptimePrint("movq %r13, {s}\n", .{c_regs[x]});
    } else {
        out = out ++ std.fmt.comptimePrint("xorq %r13, {s}\n", .{c_regs[x]});
    }
    return out;
}

fn emit_baseline_step(
    comptime y: usize,
    comptime step: ChiStep,
    comptime dst_base: []const u8,
    comptime rc_off: usize,
) []const u8 {
    const x = step.x;
    const op = if (step.is_or) "orq" else "andq";
    return std.fmt.comptimePrint("movq {s}, %r13\n{s} {s}, %r13\nxorq {s}, %r13\n", .{
        b_regs[(x + 1) % 5], op, b_regs[(x + 2) % 5], b_regs[x],
    }) ++ emit_chi_store(y, x, dst_base, rc_off);
}

fn emit_row(
    comptime y: usize,
    comptime src_base: []const u8,
    comptime dst_base: []const u8,
    comptime rc_off: usize,
    comptime use_bmi: bool,
) []const u8 {
    @setEvalBranchQuota(200_000);
    var out: []const u8 = "";
    for (0..5) |x| {
        const x_src = (3 * y + x) % 5;
        const lane = x_src + 5 * x;
        out = out ++ std.fmt.comptimePrint("movq {s}, {s}\nxorq {s}, {s}\n", .{
            fmt_off(8 * lane, src_base), b_regs[x], d_operand(x_src), b_regs[x],
        }) ++ emit_rotl(b_regs[x], rho_by_lane[lane], use_bmi);
    }
    if (use_bmi) {
        for (0..5) |x| {
            out = out ++ std.fmt.comptimePrint("andnq {s}, {s}, %r13\nxorq {s}, %r13\n", .{
                b_regs[(x + 2) % 5], b_regs[(x + 1) % 5], b_regs[x],
            }) ++ emit_chi_store(y, x, dst_base, rc_off);
        }
    } else {
        const plan = baseline_plans[y];
        for (plan.pre) |step| out = out ++ emit_baseline_step(y, step, dst_base, rc_off);
        out = out ++ std.fmt.comptimePrint("notq {s}\n", .{b_regs[plan.not_idx]});
        for (plan.post) |step| out = out ++ emit_baseline_step(y, step, dst_base, rc_off);
    }
    return out;
}

fn emit_round(
    comptime src_base: []const u8,
    comptime dst_base: []const u8,
    comptime rc_off: usize,
    comptime use_bmi: bool,
) []const u8 {
    @setEvalBranchQuota(200_000);
    var out: []const u8 = emit_theta_d(use_bmi);
    for (0..5) |y| out = out ++ emit_row(y, src_base, dst_base, rc_off, use_bmi);
    return out;
}

fn emit_complement_state(comptime base: []const u8) []const u8 {
    var out: []const u8 = "";
    for (comp_lanes) |lane| {
        out = out ++ std.fmt.comptimePrint("notq {s}\n", .{fmt_off(8 * lane, base)});
    }
    return out;
}

fn emit_initial_c(comptime base: []const u8) []const u8 {
    var out: []const u8 = "";
    for (0..5) |x| {
        out = out ++ std.fmt.comptimePrint("movq {s}, {s}\n", .{ fmt_off(8 * x, base), c_regs[x] });
        for (1..5) |y| {
            out = out ++ std.fmt.comptimePrint("xorq {s}, {s}\n", .{
                fmt_off(8 * (x + 5 * y), base), c_regs[x],
            });
        }
    }
    return out;
}

fn emit_permute_body(comptime use_bmi: bool) []const u8 {
    @setEvalBranchQuota(500_000);
    const comp = if (use_bmi) "" else emit_complement_state("%rdi");
    return "pushq %rbx\npushq %rbp\npushq %r12\npushq %r13\npushq %r14\npushq %r15\n" ++
        "subq $248, %rsp\n" ++
        "movq %rsi, %rbp\n" ++
        "leaq 192(%rbp), %rax\n" ++
        "movq %rax, 224(%rsp)\n" ++
        comp ++
        emit_initial_c("%rdi") ++
        align16 ++ "1:\n" ++
        emit_round("%rdi", "%rsp", 0, use_bmi) ++
        emit_round("%rsp", "%rdi", 8, use_bmi) ++
        "addq $16, %rbp\n" ++
        "cmpq 224(%rsp), %rbp\n" ++
        "jne 1b\n" ++
        comp ++
        "addq $248, %rsp\n" ++
        "popq %r15\npopq %r14\npopq %r13\npopq %r12\npopq %rbp\npopq %rbx\nretq\n";
}

fn emit_fixed_r0_lane(
    comptime lane: usize,
    comptime n_words: usize,
    comptime reg: []const u8,
) []const u8 {
    const x_src = lane % 5;
    if (lane < n_words) {
        return std.fmt.comptimePrint("movq {s}, {s}\nxorq {s}, {s}\n", .{
            fmt_off(8 * lane, "%rdi"), reg, d_operand(x_src), reg,
        });
    }
    if (lane == n_words) {
        return std.fmt.comptimePrint("movq {s}, {s}\nxorq $1, {s}\n", .{
            d_operand(x_src), reg, reg,
        });
    }
    if (lane == 16) {
        return std.fmt.comptimePrint(
            "movq $0x8000000000000000, %r13\nxorq {s}, %r13\nmovq %r13, {s}\n",
            .{ d_operand(x_src), reg },
        );
    }
    return std.fmt.comptimePrint("movq {s}, {s}\n", .{ d_operand(x_src), reg });
}

fn emit_fixed_r0_c(comptime n_words: usize) []const u8 {
    if (n_words == 4) {
        return "movq 0(%rdi), %r8\n" ++
            "movq $0x8000000000000000, %r9\nxorq 8(%rdi), %r9\n" ++
            "movq 16(%rdi), %r10\n" ++
            "movq 24(%rdi), %r11\n" ++
            "movl $1, %r12d\n";
    }
    comptime assert(n_words == 8);
    return "movq 0(%rdi), %r8\nxorq 40(%rdi), %r8\n" ++
        "movq $0x8000000000000000, %r9\nxorq 8(%rdi), %r9\nxorq 48(%rdi), %r9\n" ++
        "movq 16(%rdi), %r10\nxorq 56(%rdi), %r10\n" ++
        "movq 24(%rdi), %r11\nxorq $1, %r11\n" ++
        "movq 32(%rdi), %r12\n";
}

fn emit_fixed_round0(comptime n_words: usize, comptime use_bmi: bool) []const u8 {
    @setEvalBranchQuota(300_000);
    var out: []const u8 = emit_fixed_r0_c(n_words) ++ emit_theta_d(use_bmi);
    for (0..5) |y| {
        for (0..5) |x| {
            const x_src = (3 * y + x) % 5;
            const lane = x_src + 5 * x;
            out = out ++ emit_fixed_r0_lane(lane, n_words, b_regs[x]) ++
                emit_rotl(b_regs[x], rho_by_lane[lane], use_bmi);
        }
        for (0..5) |x| {
            if (use_bmi) {
                out = out ++ std.fmt.comptimePrint("andnq {s}, {s}, %r13\nxorq {s}, %r13\n", .{
                    b_regs[(x + 2) % 5], b_regs[(x + 1) % 5], b_regs[x],
                });
            } else {
                out = out ++ std.fmt.comptimePrint(
                    "movq {s}, %r13\nnotq %r13\nandq {s}, %r13\nxorq {s}, %r13\n",
                    .{ b_regs[(x + 1) % 5], b_regs[(x + 2) % 5], b_regs[x] },
                );
                if (is_comp(x + 5 * y)) out = out ++ "notq %r13\n";
            }
            out = out ++ emit_chi_store(y, x, "%rsp", 0);
        }
    }
    return out;
}

fn emit_final_row0_squeeze(comptime as_word: bool, comptime use_bmi: bool) []const u8 {
    @setEvalBranchQuota(200_000);
    var out: []const u8 = emit_theta_d(use_bmi);
    for (0..5) |x| {
        const lane = x + 5 * x;
        out = out ++ std.fmt.comptimePrint("movq {s}, {s}\nxorq {s}, {s}\n", .{
            fmt_off(8 * lane, "%rsp"), b_regs[x], d_operand(x), b_regs[x],
        }) ++ emit_rotl(b_regs[x], rho_by_lane[lane], use_bmi);
    }
    out = out ++ "movq 232(%rsp), %rdi\n";
    if (use_bmi) {
        for (0..4) |x| {
            out = out ++ std.fmt.comptimePrint("andnq {s}, {s}, %r13\nxorq {s}, %r13\n", .{
                b_regs[(x + 2) % 5], b_regs[(x + 1) % 5], b_regs[x],
            }) ++ emit_squeeze_lane(x, as_word, false);
        }
    } else {
        const plan = baseline_plans[0];
        for (plan.pre) |step| {
            if (step.x >= 4) continue;
            const op = if (step.is_or) "orq" else "andq";
            out = out ++ std.fmt.comptimePrint("movq {s}, %r13\n{s} {s}, %r13\nxorq {s}, %r13\n", .{
                b_regs[(step.x + 1) % 5], op, b_regs[(step.x + 2) % 5], b_regs[step.x],
            }) ++ emit_squeeze_lane(step.x, as_word, is_comp(step.x));
        }
        out = out ++ std.fmt.comptimePrint("notq {s}\n", .{b_regs[plan.not_idx]});
        for (plan.post) |step| {
            const op = if (step.is_or) "orq" else "andq";
            out = out ++ std.fmt.comptimePrint("movq {s}, %r13\n{s} {s}, %r13\nxorq {s}, %r13\n", .{
                b_regs[(step.x + 1) % 5], op, b_regs[(step.x + 2) % 5], b_regs[step.x],
            }) ++ emit_squeeze_lane(step.x, as_word, is_comp(step.x));
        }
    }
    return out;
}

fn emit_squeeze_lane(comptime x: usize, comptime as_word: bool, comptime uncomp: bool) []const u8 {
    var out: []const u8 = "";
    if (x == 0) out = out ++ "xorq 8(%rbp), %r13\n";
    if (uncomp) out = out ++ "notq %r13\n";
    if (as_word) {
        out = out ++ std.fmt.comptimePrint("bswapq %r13\nmovq %r13, {d}(%rdi)\n", .{24 - 8 * x});
    } else {
        out = out ++ std.fmt.comptimePrint("movq %r13, {d}(%rdi)\n", .{8 * x});
    }
    return out;
}

fn emit_fixed_body(
    comptime n_words: usize,
    comptime as_word: bool,
    comptime use_bmi: bool,
) []const u8 {
    @setEvalBranchQuota(600_000);
    return "pushq %rbx\npushq %rbp\npushq %r12\npushq %r13\npushq %r14\npushq %r15\n" ++
        "subq $456, %rsp\n" ++
        "movq %rsi, 232(%rsp)\n" ++
        "movq %rdx, %rbp\n" ++
        emit_fixed_round0(n_words, use_bmi) ++
        "leaq 240(%rsp), %rdi\n" ++
        emit_round("%rsp", "%rdi", 8, use_bmi) ++
        "addq $16, %rbp\n" ++
        "leaq 160(%rbp), %rax\n" ++
        "movq %rax, 224(%rsp)\n" ++
        align16 ++ "1:\n" ++
        emit_round("%rdi", "%rsp", 0, use_bmi) ++
        emit_round("%rsp", "%rdi", 8, use_bmi) ++
        "addq $16, %rbp\n" ++
        "cmpq 224(%rsp), %rbp\n" ++
        "jne 1b\n" ++
        emit_round("%rdi", "%rsp", 0, use_bmi) ++
        emit_final_row0_squeeze(as_word, use_bmi) ++
        "addq $456, %rsp\n" ++
        "popq %r15\npopq %r14\npopq %r13\npopq %r12\npopq %rbp\npopq %rbx\nretq\n";
}

fn escape_regs(comptime src: []const u8) []const u8 {
    @setEvalBranchQuota(2_000_000);
    comptime var count: usize = 0;
    for (src) |c| count += if (c == '%') 2 else 1;
    comptime var buf: [count]u8 = undefined;
    comptime var i: usize = 0;
    for (src) |c| {
        buf[i] = c;
        i += 1;
        if (c == '%') {
            buf[i] = '%';
            i += 1;
        }
    }
    const final = buf;
    return &final;
}

const PermuteFn = *const fn (*[25]u64, *const [24]u64) callconv(.c) void;
const Hash32Fn = *const fn (*const [32]u8, *[32]u8, *const [24]u64) callconv(.c) void;
const Hash64Fn = *const fn (*const [64]u8, *[32]u8, *const [24]u64) callconv(.c) void;
const HashWord32Fn = *const fn (*const [32]u8, *u256, *const [24]u64) callconv(.c) void;
const HashWord64Fn = *const fn (*const [64]u8, *u256, *const [24]u64) callconv(.c) void;

fn permute_baseline() callconv(.naked) void {
    asm volatile (escape_regs(emit_permute_body(false)));
}

fn permute_bmi2() callconv(.naked) void {
    asm volatile (escape_regs(emit_permute_body(true)));
}

fn hash32_baseline() callconv(.naked) void {
    asm volatile (escape_regs(emit_fixed_body(4, false, false)));
}

fn hash32_bmi2() callconv(.naked) void {
    asm volatile (escape_regs(emit_fixed_body(4, false, true)));
}

fn hash64_baseline() callconv(.naked) void {
    asm volatile (escape_regs(emit_fixed_body(8, false, false)));
}

fn hash64_bmi2() callconv(.naked) void {
    asm volatile (escape_regs(emit_fixed_body(8, false, true)));
}

fn hash_word32_baseline() callconv(.naked) void {
    asm volatile (escape_regs(emit_fixed_body(4, true, false)));
}

fn hash_word32_bmi2() callconv(.naked) void {
    asm volatile (escape_regs(emit_fixed_body(4, true, true)));
}

fn hash_word64_baseline() callconv(.naked) void {
    asm volatile (escape_regs(emit_fixed_body(8, true, false)));
}

fn hash_word64_bmi2() callconv(.naked) void {
    asm volatile (escape_regs(emit_fixed_body(8, true, true)));
}

pub fn permute(state: *[25]u64) void {
    comptime assert(supported);
    if (has_bmi2()) {
        const kernel: PermuteFn = @ptrCast(&permute_bmi2);
        kernel(state, &round_constants);
    } else {
        const kernel: PermuteFn = @ptrCast(&permute_baseline);
        kernel(state, &round_constants);
    }
}

pub fn hash_32(input: *const [32]u8) [32]u8 {
    comptime assert(supported);
    var out: [32]u8 align(16) = undefined;
    if (has_bmi2()) {
        const kernel: Hash32Fn = @ptrCast(&hash32_bmi2);
        kernel(input, &out, &round_constants);
    } else {
        const kernel: Hash32Fn = @ptrCast(&hash32_baseline);
        kernel(input, &out, &round_constants);
    }
    return out;
}

pub fn hash_64(input: *const [64]u8) [32]u8 {
    comptime assert(supported);
    var out: [32]u8 align(16) = undefined;
    if (has_bmi2()) {
        const kernel: Hash64Fn = @ptrCast(&hash64_bmi2);
        kernel(input, &out, &round_constants);
    } else {
        const kernel: Hash64Fn = @ptrCast(&hash64_baseline);
        kernel(input, &out, &round_constants);
    }
    return out;
}

pub fn hash_word_32(input: *const [32]u8, out: *u256) u32 {
    comptime assert(supported);
    if (has_bmi2()) {
        const kernel: HashWord32Fn = @ptrCast(&hash_word32_bmi2);
        kernel(input, out, &round_constants);
    } else {
        const kernel: HashWord32Fn = @ptrCast(&hash_word32_baseline);
        kernel(input, out, &round_constants);
    }
    return 0;
}

pub fn hash_word_64(input: *const [64]u8, out: *u256) u32 {
    comptime assert(supported);
    if (has_bmi2()) {
        const kernel: HashWord64Fn = @ptrCast(&hash_word64_bmi2);
        kernel(input, out, &round_constants);
    } else {
        const kernel: HashWord64Fn = @ptrCast(&hash_word64_baseline);
        kernel(input, out, &round_constants);
    }
    return 0;
}

test "keccak_x86_64: permute, hash_32, hash_64, hash_word_32/64 match std oracle" {
    if (comptime !supported) return;
    const Prng = @import("../../testing/prng.zig").Prng;
    const testing = std.testing;
    var prng = Prng.init(0x8664_1600);

    var state_asm: [25]u64 = undefined;
    for (0..32) |_| {
        for (&state_asm) |*lane| lane.* = prng.int(u64);
        var state_ref = state_asm;
        permute(&state_asm);
        @import("keccak.zig").permute(u64, &state_ref);
        try testing.expectEqual(state_ref, state_asm);
    }

    var buf64: [64]u8 = undefined;
    for (0..64) |_| {
        prng.fill(&buf64);
        var exp32: [32]u8 = undefined;
        std.crypto.hash.sha3.Keccak256.hash(buf64[0..32], &exp32, .{});
        try testing.expectEqual(exp32, hash_32(buf64[0..32]));
        var w32: u256 = undefined;
        try testing.expectEqual(@as(u32, 0), hash_word_32(buf64[0..32], &w32));
        try testing.expectEqual(std.mem.readInt(u256, &exp32, .big), w32);

        var exp64: [32]u8 = undefined;
        std.crypto.hash.sha3.Keccak256.hash(&buf64, &exp64, .{});
        try testing.expectEqual(exp64, hash_64(&buf64));
        var w64: u256 = undefined;
        try testing.expectEqual(@as(u32, 0), hash_word_64(&buf64, &w64));
        try testing.expectEqual(std.mem.readInt(u256, &exp64, .big), w64);
    }
}
