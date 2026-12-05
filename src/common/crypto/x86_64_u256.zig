//! Hand-tuned x86_64 multi-precision arithmetic kernels with runtime CPUID dispatch.
//!
//! - BMI2+ADX path: dual carry chains (`mulx`/`adcx`/`adox`) with zero stack spills.
//! - Baseline x86_64 path: register-resident `mul`/`add`/`adc` carry chains.
//! - Covers 4-limb (BN254, BLS12-381 Fr, P-256) and 6-limb (BLS12-381 Fp) Montgomery
//!   arithmetic, 4x4 and 6x6 wide multiplication, and secp256k1 field arithmetic.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;

pub const supported: bool = builtin.cpu.arch == .x86_64 and builtin.os.tag != .windows;
const llvm_backend: bool = builtin.zig_backend == .stage2_llvm;
const align16 = if (llvm_backend) ".p2align 4\n" else "";

const static_bmi2_adx: bool = supported and
    std.Target.x86.featureSetHas(builtin.cpu.features, .bmi2) and
    std.Target.x86.featureSetHas(builtin.cpu.features, .adx);

var bmi2_adx_cache: std.atomic.Value(u8) = .init(0);

/// Returns true when the host CPU supports BMI2 (`mulx`) and ADX (`adcx`/`adox`).
pub inline fn has_bmi2_adx() bool {
    if (comptime !supported or !llvm_backend) return false;
    if (comptime static_bmi2_adx) return true;
    const cached = bmi2_adx_cache.load(.monotonic);
    if (cached == 0) {
        @branchHint(.unlikely);
        return detect_bmi2_adx();
    }
    return cached == 2;
}

noinline fn detect_bmi2_adx() bool {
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
        const mask: u32 = (1 << 8) | (1 << 19); // BMI2 | ADX
        ok = (ebx & mask) == mask;
    }
    bmi2_adx_cache.store(if (ok) 2 else 1, .monotonic);
    return ok;
}

// =========================================================================
// Comptime x86_64 assembly generators
// =========================================================================

const acc_pool = [7][]const u8{ "%r8", "%r9", "%r10", "%r11", "%r12", "%r13", "%r14" };
const acc_pool_d = [7][]const u8{ "%r8d", "%r9d", "%r10d", "%r11d", "%r12d", "%r13d", "%r14d" };
const sub_pool = [6][]const u8{ "%rax", "%rbx", "%rcx", "%rdx", "%rdi", "%r15" };

const prologue_6 = "pushq %rbx\npushq %rbp\npushq %r12\npushq %r13\npushq %r14\npushq %r15\n";
const epilogue_6 = "popq %r15\npopq %r14\npopq %r13\npopq %r12\npopq %rbp\npopq %rbx\nretq\n";
const prologue_m4 = "pushq %rbx\npushq %rbp\npushq %r12\n";
const epilogue_m4 = "popq %r12\npopq %rbp\npopq %rbx\nretq\n";
const prologue_r4 = "pushq %rbx\npushq %rbp\npushq %r14\n";
const epilogue_r4 = "popq %r14\npopq %rbp\npopq %rbx\nretq\n";

fn reg_at(comptime n_regs: usize, comptime rot: usize, comptime idx: usize) []const u8 {
    return acc_pool[(rot + idx) % n_regs];
}

fn reg_d_at(comptime n_regs: usize, comptime rot: usize, comptime idx: usize) []const u8 {
    return acc_pool_d[(rot + idx) % n_regs];
}

fn emit_mul_wide_row0(comptime n: usize, comptime use_adx: bool) []const u8 {
    var out: []const u8 = "";
    if (use_adx) {
        out = out ++ "movq 0(%rsi), %rdx\n" ++
            "mulxq 0(%rdi), %rax, %r8\nmovq %rax, 0(%rbp)\n";
        for (1..n) |j| {
            const add_op = if (j == 1) "addq" else "adcq";
            out = out ++ std.fmt.comptimePrint(
                "mulxq {d}(%rdi), %rax, {s}\n{s} %rax, {s}\n",
                .{ 8 * j, acc_pool[j], add_op, acc_pool[j - 1] },
            );
        }
        out = out ++ std.fmt.comptimePrint("adcq $0, {s}\n", .{acc_pool[n - 1]});
    } else {
        out = out ++ "movq 0(%rsi), %rcx\n" ++
            "movq 0(%rdi), %rax\nmulq %rcx\nmovq %rax, 0(%rbp)\nmovq %rdx, %r8\n";
        for (1..n) |j| {
            out = out ++ std.fmt.comptimePrint(
                "movq {d}(%rdi), %rax\nmulq %rcx\naddq %rax, {s}\nadcq $0, %rdx\nmovq %rdx, {s}\n",
                .{ 8 * j, acc_pool[j - 1], acc_pool[j] },
            );
        }
    }
    return out;
}

fn emit_mul_wide_row_i(comptime n: usize, comptime i: usize, comptime use_adx: bool) []const u8 {
    var out: []const u8 = "";
    const rot = i - 1;
    if (use_adx) {
        out = out ++ std.fmt.comptimePrint(
            "xorl %ecx, %ecx\nmovq {d}(%rsi), %rdx\n",
            .{8 * i},
        );
        out = out ++ std.fmt.comptimePrint(
            "mulxq 0(%rdi), %rax, %rbx\nadcxq %rax, {s}\nadoxq %rbx, {s}\nmovq {s}, {d}(%rbp)\n" ++
                "movl $0, {s}\n",
            .{
                reg_at(n, rot, 0),   reg_at(n, rot, 1),
                reg_at(n, rot, 0),   8 * i,
                reg_d_at(n, rot, 0),
            },
        );
        for (1..n) |j| {
            const hi_dst = if (j + 1 < n) reg_at(n, rot, j + 1) else reg_at(n, rot, 0);
            out = out ++ std.fmt.comptimePrint(
                "mulxq {d}(%rdi), %rax, %rbx\nadcxq %rax, {s}\nadoxq %rbx, {s}\n",
                .{ 8 * j, reg_at(n, rot, j), hi_dst },
            );
        }
        out = out ++ std.fmt.comptimePrint("adcxq %rcx, {s}\n", .{reg_at(n, rot, 0)});
    } else {
        out = out ++ std.fmt.comptimePrint("movq {d}(%rsi), %rcx\n", .{8 * i});
        out = out ++ std.fmt.comptimePrint(
            "movq 0(%rdi), %rax\nmulq %rcx\naddq %rax, {s}\nadcq $0, %rdx\n" ++
                "movq {s}, {d}(%rbp)\nmovq %rdx, %rbx\n",
            .{ reg_at(n, rot, 0), reg_at(n, rot, 0), 8 * i },
        );
        for (1..n) |j| {
            out = out ++ std.fmt.comptimePrint(
                "movq {d}(%rdi), %rax\nmulq %rcx\naddq %rax, {s}\nadcq $0, %rdx\n" ++
                    "addq %rbx, {s}\nadcq $0, %rdx\nmovq %rdx, %rbx\n",
                .{ 8 * j, reg_at(n, rot, j), reg_at(n, rot, j) },
            );
        }
        out = out ++ std.fmt.comptimePrint("movq %rbx, {s}\n", .{reg_at(n, rot, 0)});
    }
    return out;
}

fn emit_mul_wide(comptime n: usize, comptime use_adx: bool) []const u8 {
    @setEvalBranchQuota(200_000);
    comptime assert(n == 4 or n == 6);
    var out: []const u8 = prologue_6 ++ "movq %rdx, %rbp\n" ++ emit_mul_wide_row0(n, use_adx);
    for (1..n) |i| out = out ++ emit_mul_wide_row_i(n, i, use_adx);
    for (0..n) |j| {
        out = out ++ std.fmt.comptimePrint(
            "movq {s}, {d}(%rbp)\n",
            .{ reg_at(n, n - 1, j), 8 * (n + j) },
        );
    }
    return out ++ epilogue_6;
}

fn emit_cond_sub(
    comptime n: usize,
    comptime rot: usize,
    comptime n_regs: usize,
    comptime p_base: []const u8,
    comptime out_base: []const u8,
) []const u8 {
    var out: []const u8 = "";
    for (0..n) |j| {
        out = out ++ std.fmt.comptimePrint(
            "movq {s}, {s}\n",
            .{ reg_at(n_regs, rot, j), sub_pool[j] },
        );
    }
    out = out ++ std.fmt.comptimePrint("subq 0({s}), {s}\n", .{ p_base, sub_pool[0] });
    for (1..n) |j| {
        out = out ++ std.fmt.comptimePrint("sbbq {d}({s}), {s}\n", .{ 8 * j, p_base, sub_pool[j] });
    }
    for (0..n) |j| {
        out = out ++ std.fmt.comptimePrint(
            "cmovncq {s}, {s}\n",
            .{ sub_pool[j], reg_at(n_regs, rot, j) },
        );
    }
    for (0..n) |j| {
        out = out ++ std.fmt.comptimePrint(
            "movq {s}, {d}({s})\n",
            .{ reg_at(n_regs, rot, j), 8 * j, out_base },
        );
    }
    return out;
}

fn emit_cios_step_adx(comptime n: usize, comptime i: usize) []const u8 {
    const m = n + 1;
    var out: []const u8 = "";
    if (i == 0) {
        out = out ++ "movq 0(%rsi), %rdx\nmulxq 0(%rdi), %r8, %r9\n";
        for (1..n) |j| {
            const add_op = if (j == 1) "addq" else "adcq";
            out = out ++ std.fmt.comptimePrint(
                "mulxq {d}(%rdi), %rax, {s}\n{s} %rax, {s}\n",
                .{ 8 * j, acc_pool[j + 1], add_op, acc_pool[j] },
            );
        }
        out = out ++ std.fmt.comptimePrint("adcq $0, {s}\n", .{acc_pool[n]});
    } else {
        out = out ++ std.fmt.comptimePrint(
            "xorl %ecx, %ecx\nmovq {d}(%rsi), %rdx\n",
            .{8 * i},
        );
        for (0..n) |j| {
            out = out ++ std.fmt.comptimePrint(
                "mulxq {d}(%rdi), %rax, %rbx\nadcxq %rax, {s}\nadoxq %rbx, {s}\n",
                .{ 8 * j, reg_at(m, i, j), reg_at(m, i, j + 1) },
            );
        }
        out = out ++ std.fmt.comptimePrint("adcxq %rcx, {s}\n", .{reg_at(m, i, n)});
    }
    out = out ++ std.fmt.comptimePrint(
        "movq {s}, %rdx\nimulq {d}(%rbp), %rdx\nxorl %ecx, %ecx\n",
        .{ reg_at(m, i, 0), 8 * n },
    );
    for (0..n) |j| {
        out = out ++ std.fmt.comptimePrint(
            "mulxq {d}(%rbp), %rax, %rbx\nadcxq %rax, {s}\nadoxq %rbx, {s}\n",
            .{ 8 * j, reg_at(m, i, j), reg_at(m, i, j + 1) },
        );
    }
    out = out ++ std.fmt.comptimePrint("adcxq %rcx, {s}\n", .{reg_at(m, i, n)});
    return out;
}

fn emit_cios_step_base(comptime n: usize, comptime i: usize) []const u8 {
    const m = n + 1;
    var out: []const u8 = "";
    if (i == 0) {
        out = out ++ "movq 0(%rsi), %rcx\nmovq 0(%rdi), %rax\nmulq %rcx\n" ++
            "movq %rax, %r8\nmovq %rdx, %r9\n";
        for (1..n) |j| {
            out = out ++ std.fmt.comptimePrint(
                "movq {d}(%rdi), %rax\nmulq %rcx\naddq %rax, {s}\n" ++
                    "adcq $0, %rdx\nmovq %rdx, {s}\n",
                .{ 8 * j, acc_pool[j], acc_pool[j + 1] },
            );
        }
    } else {
        out = out ++ std.fmt.comptimePrint(
            "movq {d}(%rsi), %rcx\nmovq 0(%rdi), %rax\nmulq %rcx\n" ++
                "addq %rax, {s}\nadcq $0, %rdx\nmovq %rdx, %rbx\n",
            .{ 8 * i, reg_at(m, i, 0) },
        );
        for (1..n) |j| {
            out = out ++ std.fmt.comptimePrint(
                "movq {d}(%rdi), %rax\nmulq %rcx\naddq %rax, {s}\nadcq $0, %rdx\n" ++
                    "addq %rbx, {s}\nadcq $0, %rdx\nmovq %rdx, %rbx\n",
                .{ 8 * j, reg_at(m, i, j), reg_at(m, i, j) },
            );
        }
        out = out ++ std.fmt.comptimePrint("movq %rbx, {s}\n", .{reg_at(m, i, n)});
    }
    out = out ++ std.fmt.comptimePrint(
        "movq {s}, %rcx\nimulq {d}(%rbp), %rcx\nmovq 0(%rbp), %rax\nmulq %rcx\n" ++
            "addq %rax, {s}\nadcq $0, %rdx\nmovq %rdx, %rbx\n",
        .{ reg_at(m, i, 0), 8 * n, reg_at(m, i, 0) },
    );
    for (1..n) |j| {
        out = out ++ std.fmt.comptimePrint(
            "movq {d}(%rbp), %rax\nmulq %rcx\naddq %rax, {s}\nadcq $0, %rdx\n" ++
                "addq %rbx, {s}\nadcq $0, %rdx\nmovq %rdx, %rbx\n",
            .{ 8 * j, reg_at(m, i, j), reg_at(m, i, j) },
        );
    }
    out = out ++ std.fmt.comptimePrint("addq %rbx, {s}\n", .{reg_at(m, i, n)});
    return out;
}

fn emit_cios_step(
    comptime n: usize,
    comptime i: usize,
    comptime use_adx: bool,
) []const u8 {
    return if (use_adx) emit_cios_step_adx(n, i) else emit_cios_step_base(n, i);
}

fn emit_mont_mul(comptime n: usize, comptime use_adx: bool) []const u8 {
    @setEvalBranchQuota(400_000);
    comptime assert(n == 4 or n == 6);
    const pro = if (n == 4) prologue_m4 else prologue_6;
    const epi = if (n == 4) epilogue_m4 else epilogue_6;
    var out: []const u8 = pro ++ "pushq %rcx\nmovq %rdx, %rbp\n";
    for (0..n) |i| out = out ++ emit_cios_step(n, i, use_adx);
    out = out ++ "popq %rsi\n" ++ emit_cond_sub(n, n, n + 1, "%rbp", "%rsi") ++ epi;
    return out;
}

fn emit_redc_step(comptime n: usize, comptime i: usize, comptime use_adx: bool) []const u8 {
    var out: []const u8 = "";
    const top_reg = reg_at(n, i, 0);
    const top_reg_d = reg_d_at(n, i, 0);
    if (use_adx) {
        out = out ++ std.fmt.comptimePrint(
            "movq {s}, %rdx\nimulq {d}(%rbp), %rdx\nxorl %ecx, %ecx\n" ++
                "mulxq 0(%rbp), %rax, %rbx\nadcxq %rax, {s}\nadoxq %rbx, {s}\n",
            .{ top_reg, 8 * n, top_reg, reg_at(n, i, 1) },
        );
        for (1..n - 1) |j| {
            out = out ++ std.fmt.comptimePrint(
                "mulxq {d}(%rbp), %rax, %rbx\nadcxq %rax, {s}\nadoxq %rbx, {s}\n",
                .{ 8 * j, reg_at(n, i, j), reg_at(n, i, j + 1) },
            );
        }
        out = out ++ std.fmt.comptimePrint(
            "movl $0, {s}\nmulxq {d}(%rbp), %rax, %rbx\nadcxq %rax, {s}\nadoxq %rbx, {s}\n" ++
                "adcxq %rcx, {s}\n",
            .{ top_reg_d, 8 * (n - 1), reg_at(n, i, n - 1), top_reg, top_reg },
        );
    } else {
        out = out ++ std.fmt.comptimePrint(
            "movq {s}, %rcx\nimulq {d}(%rbp), %rcx\nmovq 0(%rbp), %rax\nmulq %rcx\n" ++
                "addq %rax, {s}\nadcq $0, %rdx\nmovq %rdx, %rbx\n",
            .{ top_reg, 8 * n, top_reg },
        );
        for (1..n) |j| {
            out = out ++ std.fmt.comptimePrint(
                "movq {d}(%rbp), %rax\nmulq %rcx\naddq %rax, {s}\nadcq $0, %rdx\n" ++
                    "addq %rbx, {s}\nadcq $0, %rdx\nmovq %rdx, %rbx\n",
                .{ 8 * j, reg_at(n, i, j), reg_at(n, i, j) },
            );
        }
        out = out ++ std.fmt.comptimePrint("movq %rbx, {s}\n", .{top_reg});
    }
    // Fold w[i+n] + prev_carry (%r14) into top_reg -> (top_reg, new %r14).
    if (i == 0) {
        out = out ++ std.fmt.comptimePrint(
            "addq {d}(%rdi), {s}\nmovl $0, %r14d\nadcq $0, %r14\n",
            .{ 8 * (n + i), top_reg },
        );
    } else if (i + 1 < n) {
        out = out ++ std.fmt.comptimePrint(
            "addq %r14, {s}\nmovl $0, %eax\nadcq $0, %rax\n" ++
                "addq {d}(%rdi), {s}\nadcq $0, %rax\nmovq %rax, %r14\n",
            .{ top_reg, 8 * (n + i), top_reg },
        );
    } else {
        out = out ++ std.fmt.comptimePrint(
            "addq %r14, {s}\naddq {d}(%rdi), {s}\n",
            .{ top_reg, 8 * (n + i), top_reg },
        );
    }
    return out;
}

fn emit_mont_reduce(comptime n: usize, comptime use_adx: bool) []const u8 {
    @setEvalBranchQuota(400_000);
    comptime assert(n == 4 or n == 6);
    const pro = if (n == 4) prologue_r4 else prologue_6;
    const epi = if (n == 4) epilogue_r4 else epilogue_6;
    var out: []const u8 = pro ++ "pushq %rdx\nmovq %rsi, %rbp\n";
    for (0..n) |j| {
        out = out ++ std.fmt.comptimePrint("movq {d}(%rdi), {s}\n", .{ 8 * j, acc_pool[j] });
    }
    for (0..n) |i| out = out ++ emit_redc_step(n, i, use_adx);
    out = out ++ "popq %rsi\n" ++ emit_cond_sub(n, 0, n, "%rbp", "%rsi") ++ epi;
    return out;
}

// =========================================================================
// secp256k1 512->256 reduction, mul, sqr, and sqr_n generators
// =========================================================================

fn emit_secp_reduce(comptime canonical: bool, comptime use_adx: bool) []const u8 {
    // Reduces r8..r15 (p0..p7) modulo secp256k1 p into r8..r11. Uses %rbp = secp_k.
    var out: []const u8 = "movq $0x1000003d1, %rbp\n";
    if (use_adx) {
        out = out ++ "movq %rbp, %rdx\nxorl %edi, %edi\n" ++
            "mulxq %r12, %rax, %rbx\nadcxq %rax, %r8\nadoxq %rbx, %r9\n" ++
            "mulxq %r13, %rax, %rbx\nadcxq %rax, %r9\nadoxq %rbx, %r10\n" ++
            "mulxq %r14, %rax, %rbx\nadcxq %rax, %r10\nadoxq %rbx, %r11\n" ++
            "mulxq %r15, %rax, %r12\nadcxq %rax, %r11\nadoxq %rdi, %r12\nadcxq %rdi, %r12\n" ++
            "mulxq %r12, %rax, %rbx\n" ++
            "addq %rax, %r8\nadcq %rbx, %r9\nadcq $0, %r10\nadcq $0, %r11\n";
    } else {
        out = out ++
            "movq %r12, %rax\nmulq %rbp\naddq %rax, %r8\nadcq $0, %rdx\nmovq %rdx, %rbx\n" ++
            "movq %r13, %rax\nmulq %rbp\naddq %rax, %r9\nadcq $0, %rdx\n" ++
            "addq %rbx, %r9\nadcq $0, %rdx\nmovq %rdx, %rbx\n" ++
            "movq %r14, %rax\nmulq %rbp\naddq %rax, %r10\nadcq $0, %rdx\n" ++
            "addq %rbx, %r10\nadcq $0, %rdx\nmovq %rdx, %rbx\n" ++
            "movq %r15, %rax\nmulq %rbp\naddq %rax, %r11\nadcq $0, %rdx\n" ++
            "addq %rbx, %r11\nadcq $0, %rdx\n" ++
            "movq %rdx, %rax\nmulq %rbp\n" ++
            "addq %rax, %r8\nadcq %rdx, %r9\nadcq $0, %r10\nadcq $0, %r11\n";
    }
    out = out ++
        "sbbq %rax, %rax\nandq %rbp, %rax\n" ++
        "addq %rax, %r8\nadcq $0, %r9\nadcq $0, %r10\nadcq $0, %r11\n";
    if (canonical) {
        out = out ++
            "movq %r8, %rax\nmovq %r9, %rbx\nmovq %r10, %r12\nmovq %r11, %r13\n" ++
            "addq %rbp, %rax\nadcq $0, %rbx\nadcq $0, %r12\nadcq $0, %r13\n" ++
            "cmovcq %rax, %r8\ncmovcq %rbx, %r9\ncmovcq %r12, %r10\ncmovcq %r13, %r11\n";
    }
    return out;
}

fn emit_secp_sqr_core(comptime use_adx: bool) []const u8 {
    // Squares 0..24(%rsp) into r8..r15 using exact 10-multiply schedule.
    if (use_adx) {
        return "movq 0(%rsp), %rdx\n" ++
            "mulxq 8(%rsp), %r9, %r10\n" ++
            "mulxq 16(%rsp), %rax, %r11\naddq %rax, %r10\n" ++
            "mulxq 24(%rsp), %rax, %r12\nadcq %rax, %r11\nadcq $0, %r12\n" ++
            "movq 8(%rsp), %rdx\n" ++
            "mulxq 16(%rsp), %rax, %rbx\naddq %rax, %r11\nadcq %rbx, %r12\n" ++
            "movl $0, %r13d\nadcq $0, %r13\n" ++
            "mulxq 24(%rsp), %rax, %rbx\naddq %rax, %r12\nadcq %rbx, %r13\n" ++
            "movl $0, %r14d\nadcq $0, %r14\n" ++
            "movq 16(%rsp), %rdx\n" ++
            "mulxq 24(%rsp), %rax, %rbx\naddq %rax, %r13\nadcq %rbx, %r14\n" ++
            "xorl %r15d, %r15d\n" ++
            "addq %r9, %r9\nadcq %r10, %r10\nadcq %r11, %r11\nadcq %r12, %r12\n" ++
            "adcq %r13, %r13\nadcq %r14, %r14\nadcq $0, %r15\n" ++
            "movq 0(%rsp), %rdx\nmulxq %rdx, %r8, %rax\naddq %rax, %r9\n" ++
            "movq 8(%rsp), %rdx\nmulxq %rdx, %rax, %rbx\nadcq %rax, %r10\nadcq %rbx, %r11\n" ++
            "movq 16(%rsp), %rdx\nmulxq %rdx, %rax, %rbx\nadcq %rax, %r12\nadcq %rbx, %r13\n" ++
            "movq 24(%rsp), %rdx\nmulxq %rdx, %rax, %rbx\nadcq %rax, %r14\nadcq %rbx, %r15\n";
    }
    return "movq 0(%rsp), %rcx\n" ++
        "movq 8(%rsp), %rax\nmulq %rcx\nmovq %rax, %r9\nmovq %rdx, %r10\n" ++
        "movq 16(%rsp), %rax\nmulq %rcx\naddq %rax, %r10\nadcq $0, %rdx\nmovq %rdx, %r11\n" ++
        "movq 24(%rsp), %rax\nmulq %rcx\naddq %rax, %r11\nadcq $0, %rdx\nmovq %rdx, %r12\n" ++
        "movq 8(%rsp), %rcx\n" ++
        "movq 16(%rsp), %rax\nmulq %rcx\naddq %rax, %r11\nadcq %rdx, %r12\n" ++
        "movl $0, %r13d\nadcq $0, %r13\n" ++
        "movq 24(%rsp), %rax\nmulq %rcx\naddq %rax, %r12\nadcq %rdx, %r13\n" ++
        "movl $0, %r14d\nadcq $0, %r14\n" ++
        "movq 16(%rsp), %rax\nmulq 24(%rsp)\naddq %rax, %r13\nadcq %rdx, %r14\n" ++
        "xorl %r15d, %r15d\n" ++
        "addq %r9, %r9\nadcq %r10, %r10\nadcq %r11, %r11\nadcq %r12, %r12\n" ++
        "adcq %r13, %r13\nadcq %r14, %r14\nadcq $0, %r15\n" ++
        "movq 0(%rsp), %rax\nmulq %rax\nmovq %rax, %r8\naddq %rdx, %r9\n" ++
        "movl $0, %ecx\nadcq $0, %rcx\n" ++
        "movq 8(%rsp), %rax\nmulq %rax\naddq %rcx, %rax\nadcq $0, %rdx\n" ++
        "addq %rax, %r10\nadcq %rdx, %r11\nmovl $0, %ecx\nadcq $0, %rcx\n" ++
        "movq 16(%rsp), %rax\nmulq %rax\naddq %rcx, %rax\nadcq $0, %rdx\n" ++
        "addq %rax, %r12\nadcq %rdx, %r13\nmovl $0, %ecx\nadcq $0, %rcx\n" ++
        "movq 24(%rsp), %rax\nmulq %rax\naddq %rcx, %rax\nadcq $0, %rdx\n" ++
        "addq %rax, %r14\nadcq %rdx, %r15\n";
}

fn emit_secp_mul_fn(comptime canonical: bool, comptime use_adx: bool) []const u8 {
    @setEvalBranchQuota(300_000);
    // rdi = a, rsi = b, rdx = out. Stack: 32B lo product + 8B saved out = 40B (16B aligned).
    var out: []const u8 = prologue_6 ++ "subq $40, %rsp\nmovq %rdx, 32(%rsp)\nmovq %rsp, %rbp\n" ++
        emit_mul_wide_row0(4, use_adx);
    for (1..4) |i| out = out ++ emit_mul_wide_row_i(4, i, use_adx);
    // High limbs p4..p7 sit in reg_at(4, 3, 0..3) = r11, r8, r9, r10. Move straight to r12..r15.
    out = out ++
        "movq %r11, %r12\nmovq %r8, %r13\nmovq %r9, %r14\nmovq %r10, %r15\n" ++
        "movq 0(%rsp), %r8\nmovq 8(%rsp), %r9\nmovq 16(%rsp), %r10\nmovq 24(%rsp), %r11\n" ++
        emit_secp_reduce(canonical, use_adx) ++
        "movq 32(%rsp), %rsi\n" ++
        "movq %r8, 0(%rsi)\nmovq %r9, 8(%rsi)\nmovq %r10, 16(%rsi)\nmovq %r11, 24(%rsi)\n" ++
        "addq $40, %rsp\n" ++ epilogue_6;
    return out;
}

fn emit_secp_sqr_n_fn(comptime canonical: bool, comptime use_adx: bool) []const u8 {
    @setEvalBranchQuota(300_000);
    // rdi=a, rsi=out, edx=count (>0). Stack: 0..24=cur, 32=out, 40=count (56B).
    const tail = if (canonical)
        "movq %r8, %rax\nmovq %r9, %rbx\nmovq %r10, %r12\nmovq %r11, %r13\n" ++
            "addq %rbp, %rax\nadcq $0, %rbx\nadcq $0, %r12\nadcq $0, %r13\n" ++
            "cmovcq %rax, %r8\ncmovcq %rbx, %r9\ncmovcq %r12, %r10\ncmovcq %r13, %r11\n"
    else
        "";
    return prologue_6 ++ "subq $56, %rsp\n" ++
        "movq %rsi, 32(%rsp)\nmovl %edx, 40(%rsp)\n" ++
        "movq 0(%rdi), %rax\nmovq %rax, 0(%rsp)\n" ++
        "movq 8(%rdi), %rax\nmovq %rax, 8(%rsp)\n" ++
        "movq 16(%rdi), %rax\nmovq %rax, 16(%rsp)\n" ++
        "movq 24(%rdi), %rax\nmovq %rax, 24(%rsp)\n" ++
        align16 ++ "1:\n" ++
        emit_secp_sqr_core(use_adx) ++
        emit_secp_reduce(false, use_adx) ++
        "movq %r8, 0(%rsp)\nmovq %r9, 8(%rsp)\nmovq %r10, 16(%rsp)\nmovq %r11, 24(%rsp)\n" ++
        "decl 40(%rsp)\njnz 1b\n" ++
        tail ++
        "movq 32(%rsp), %rsi\n" ++
        "movq %r8, 0(%rsi)\nmovq %r9, 8(%rsi)\nmovq %r10, 16(%rsi)\nmovq %r11, 24(%rsi)\n" ++
        "addq $56, %rsp\n" ++ epilogue_6;
}

// =========================================================================
// Naked kernel instantiations
// =========================================================================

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

fn mul_wide4_base() callconv(.naked) void {
    asm volatile (escape_regs(emit_mul_wide(4, false)));
}
fn mul_wide4_adx() callconv(.naked) void {
    asm volatile (escape_regs(emit_mul_wide(4, true)));
}
fn mul_wide6_base() callconv(.naked) void {
    asm volatile (escape_regs(emit_mul_wide(6, false)));
}
fn mul_wide6_adx() callconv(.naked) void {
    asm volatile (escape_regs(emit_mul_wide(6, true)));
}

fn mont_mul4_base() callconv(.naked) void {
    asm volatile (escape_regs(emit_mont_mul(4, false)));
}
fn mont_mul4_adx() callconv(.naked) void {
    asm volatile (escape_regs(emit_mont_mul(4, true)));
}
fn mont_mul6_base() callconv(.naked) void {
    asm volatile (escape_regs(emit_mont_mul(6, false)));
}
fn mont_mul6_adx() callconv(.naked) void {
    asm volatile (escape_regs(emit_mont_mul(6, true)));
}

fn mont_reduce4_base() callconv(.naked) void {
    asm volatile (escape_regs(emit_mont_reduce(4, false)));
}
fn mont_reduce4_adx() callconv(.naked) void {
    asm volatile (escape_regs(emit_mont_reduce(4, true)));
}
fn mont_reduce6_base() callconv(.naked) void {
    asm volatile (escape_regs(emit_mont_reduce(6, false)));
}
fn mont_reduce6_adx() callconv(.naked) void {
    asm volatile (escape_regs(emit_mont_reduce(6, true)));
}

fn secp_mul_weak_base() callconv(.naked) void {
    asm volatile (escape_regs(emit_secp_mul_fn(false, false)));
}
fn secp_mul_weak_adx() callconv(.naked) void {
    asm volatile (escape_regs(emit_secp_mul_fn(false, true)));
}
fn secp_mul_fast_base() callconv(.naked) void {
    asm volatile (escape_regs(emit_secp_mul_fn(true, false)));
}
fn secp_mul_fast_adx() callconv(.naked) void {
    asm volatile (escape_regs(emit_secp_mul_fn(true, true)));
}

fn secp_sqrn_weak_base() callconv(.naked) void {
    asm volatile (escape_regs(emit_secp_sqr_n_fn(false, false)));
}
fn secp_sqrn_weak_adx() callconv(.naked) void {
    asm volatile (escape_regs(emit_secp_sqr_n_fn(false, true)));
}
fn secp_sqrn_fast_base() callconv(.naked) void {
    asm volatile (escape_regs(emit_secp_sqr_n_fn(true, false)));
}
fn secp_sqrn_fast_adx() callconv(.naked) void {
    asm volatile (escape_regs(emit_secp_sqr_n_fn(true, true)));
}

// =========================================================================
// Public typed wrappers
// =========================================================================

const Mul4Fn = *const fn (*const [4]u64, *const [4]u64, *[8]u64) callconv(.c) void;
const Mul6Fn = *const fn (*const [6]u64, *const [6]u64, *[12]u64) callconv(.c) void;
const Mont4Fn = *const fn (*const [4]u64, *const [4]u64, *const [5]u64, *[4]u64) callconv(.c) void;
const Mont6Fn = *const fn (*const [6]u64, *const [6]u64, *const [7]u64, *[6]u64) callconv(.c) void;
const Redc4Fn = *const fn (*const [8]u64, *const [5]u64, *[4]u64) callconv(.c) void;
const Redc6Fn = *const fn (*const [12]u64, *const [7]u64, *[6]u64) callconv(.c) void;
const SecpMulFn = *const fn (*const [4]u64, *const [4]u64, *[4]u64) callconv(.c) void;
const SecpSqrNFn = *const fn (*const [4]u64, *[4]u64, u32) callconv(.c) void;

pub fn mul_u512(a: u256, b: u256) u512 {
    comptime assert(supported);
    const al: [4]u64 = @bitCast(a);
    const bl: [4]u64 = @bitCast(b);
    var out: [8]u64 = undefined;
    if (has_bmi2_adx()) {
        const f: Mul4Fn = @ptrCast(&mul_wide4_adx);
        f(&al, &bl, &out);
    } else {
        const f: Mul4Fn = @ptrCast(&mul_wide4_base);
        f(&al, &bl, &out);
    }
    return @bitCast(out);
}

pub fn mul_wide_6(a: [6]u64, b: [6]u64) [12]u64 {
    comptime assert(supported);
    var out: [12]u64 = undefined;
    if (has_bmi2_adx()) {
        const f: Mul6Fn = @ptrCast(&mul_wide6_adx);
        f(&a, &b, &out);
    } else {
        const f: Mul6Fn = @ptrCast(&mul_wide6_base);
        f(&a, &b, &out);
    }
    return out;
}

pub fn mont_mul_4(a: [4]u64, b: [4]u64, comptime params: [5]u64) [4]u64 {
    comptime assert(supported);
    comptime assert(params[3] >> 62 == 0);
    var out: [4]u64 = undefined;
    if (has_bmi2_adx()) {
        const f: Mont4Fn = @ptrCast(&mont_mul4_adx);
        f(&a, &b, &params, &out);
    } else {
        const f: Mont4Fn = @ptrCast(&mont_mul4_base);
        f(&a, &b, &params, &out);
    }
    return out;
}

pub fn mont_mul_6(a: [6]u64, b: [6]u64, comptime params: [7]u64) [6]u64 {
    comptime assert(supported);
    comptime assert(params[5] >> 62 == 0);
    var out: [6]u64 = undefined;
    if (has_bmi2_adx()) {
        const f: Mont6Fn = @ptrCast(&mont_mul6_adx);
        f(&a, &b, &params, &out);
    } else {
        const f: Mont6Fn = @ptrCast(&mont_mul6_base);
        f(&a, &b, &params, &out);
    }
    return out;
}

pub fn mont_reduce_4(wide: u512, comptime params: [5]u64) [4]u64 {
    comptime assert(supported);
    comptime assert(params[3] >> 62 == 0);
    const w: [8]u64 = @bitCast(wide);
    var out: [4]u64 = undefined;
    if (has_bmi2_adx()) {
        const f: Redc4Fn = @ptrCast(&mont_reduce4_adx);
        f(&w, &params, &out);
    } else {
        const f: Redc4Fn = @ptrCast(&mont_reduce4_base);
        f(&w, &params, &out);
    }
    return out;
}

pub fn mont_reduce_6(wide: [12]u64, comptime params: [7]u64) [6]u64 {
    comptime assert(supported);
    comptime assert(params[5] >> 62 == 0);
    var out: [6]u64 = undefined;
    if (has_bmi2_adx()) {
        const f: Redc6Fn = @ptrCast(&mont_reduce6_adx);
        f(&wide, &params, &out);
    } else {
        const f: Redc6Fn = @ptrCast(&mont_reduce6_base);
        f(&wide, &params, &out);
    }
    return out;
}

pub fn secp256k1_mul(a: [4]u64, b: [4]u64) [4]u64 {
    comptime assert(supported);
    var out: [4]u64 = undefined;
    if (has_bmi2_adx()) {
        const f: SecpMulFn = @ptrCast(&secp_mul_weak_adx);
        f(&a, &b, &out);
    } else {
        const f: SecpMulFn = @ptrCast(&secp_mul_weak_base);
        f(&a, &b, &out);
    }
    return out;
}

pub fn secp256k1_mul_fast(a: [4]u64, b: [4]u64) [4]u64 {
    comptime assert(supported);
    var out: [4]u64 = undefined;
    if (has_bmi2_adx()) {
        const f: SecpMulFn = @ptrCast(&secp_mul_fast_adx);
        f(&a, &b, &out);
    } else {
        const f: SecpMulFn = @ptrCast(&secp_mul_fast_base);
        f(&a, &b, &out);
    }
    return out;
}

pub fn secp256k1_sqr(a: [4]u64) [4]u64 {
    return secp256k1_sqr_n(a, 1);
}

pub fn secp256k1_sqr_fast(a: [4]u64) [4]u64 {
    return secp256k1_sqr_n_fast(a, 1);
}

pub fn secp256k1_sqr_n(a: [4]u64, count: u32) [4]u64 {
    comptime assert(supported);
    assert(count > 0);
    var out: [4]u64 = undefined;
    if (has_bmi2_adx()) {
        const f: SecpSqrNFn = @ptrCast(&secp_sqrn_weak_adx);
        f(&a, &out, count);
    } else {
        const f: SecpSqrNFn = @ptrCast(&secp_sqrn_weak_base);
        f(&a, &out, count);
    }
    return out;
}

pub fn secp256k1_sqr_n_fast(a: [4]u64, count: u32) [4]u64 {
    comptime assert(supported);
    assert(count > 0);
    var out: [4]u64 = undefined;
    if (has_bmi2_adx()) {
        const f: SecpSqrNFn = @ptrCast(&secp_sqrn_fast_adx);
        f(&a, &out, count);
    } else {
        const f: SecpSqrNFn = @ptrCast(&secp_sqrn_fast_base);
        f(&a, &out, count);
    }
    return out;
}

test "x86_64_u256: mul_u512, mont_4, mont_6, mul_wide_6, secp256k1 match reference" {
    if (comptime !supported) return;
    const Prng = @import("../../testing/prng.zig").Prng;
    const montgomery = @import("montgomery.zig");
    const testing = std.testing;
    var prng = Prng.init(0x8664_0256);

    const inv_word = struct {
        fn calc(p0: u64) u64 {
            var inv: u64 = 1;
            for (0..6) |_| inv *%= 2 -% p0 *% inv;
            return 0 -% inv;
        }
    }.calc;
    const bn_p: u256 = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47;
    const BnFp = montgomery.Field(4, bn_p);
    const bn_params = comptime [5]u64{
        BnFp.modulus_limbs[0],           BnFp.modulus_limbs[1],
        BnFp.modulus_limbs[2],           BnFp.modulus_limbs[3],
        inv_word(BnFp.modulus_limbs[0]),
    };
    const bls_p: u384 =
        (@as(u384, 0x1a0111ea397fe69a4b1ba7b6434bacd7) << 256) |
        (@as(u384, 0x64774b84f38512bf6730d2a0f6b0f624) << 128) |
        0x1eabfffeb153ffffb9feffffffffaaab;
    const BlsFp = montgomery.Field(6, bls_p);
    const bls_params = comptime [7]u64{
        BlsFp.modulus_limbs[0],           BlsFp.modulus_limbs[1], BlsFp.modulus_limbs[2],
        BlsFp.modulus_limbs[3],           BlsFp.modulus_limbs[4], BlsFp.modulus_limbs[5],
        inv_word(BlsFp.modulus_limbs[0]),
    };
    const secp_p: u256 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;

    for (0..128) |_| {
        const a: u256 = prng.int(u256);
        const b: u256 = prng.int(u256);
        try testing.expectEqual(@as(u512, a) * @as(u512, b), mul_u512(a, b));

        const af: u256 = a % bn_p;
        const bf: u256 = b % bn_p;
        const wide_bn: u512 = @as(u512, af) * @as(u512, bf);
        const m4 = mont_mul_4(@bitCast(af), @bitCast(bf), bn_params);
        const r4 = mont_reduce_4(wide_bn, bn_params);
        try testing.expectEqual(m4, r4);
        const bn_a_fe = BnFp.from_int(af);
        const bn_b_fe = BnFp.from_int(bf);
        try testing.expectEqual(@as(u256, @intCast(wide_bn % bn_p)), bn_a_fe.mul(bn_b_fe).to_int());

        var a6_int: u384 = (@as(u384, a) << 128) | @as(u384, @as(u128, @truncate(b)));
        var b6_int: u384 = (@as(u384, b) << 128) | @as(u384, @as(u128, @truncate(a)));
        a6_int %= bls_p;
        b6_int %= bls_p;
        const a6: [6]u64 = @bitCast(a6_int);
        const b6: [6]u64 = @bitCast(b6_int);
        const w6 = mul_wide_6(a6, b6);
        const w6_int: u768 = @bitCast(w6);
        try testing.expectEqual(@as(u768, a6_int) * @as(u768, b6_int), w6_int);
        const m6 = mont_mul_6(a6, b6, bls_params);
        const r6 = mont_reduce_6(w6, bls_params);
        try testing.expectEqual(m6, r6);

        const sa = a % secp_p;
        const sb = b % secp_p;
        const sal: [4]u64 = @bitCast(sa);
        const sbl: [4]u64 = @bitCast(sb);
        const exp_mul: u256 = @intCast((@as(u512, sa) * @as(u512, sb)) % secp_p);
        const exp_sqr: u256 = @intCast((@as(u512, sa) * @as(u512, sa)) % secp_p);
        try testing.expectEqual(exp_mul, @as(u256, @bitCast(secp256k1_mul(sal, sbl))) % secp_p);
        try testing.expectEqual(exp_mul, @as(u256, @bitCast(secp256k1_mul_fast(sal, sbl))));
        try testing.expectEqual(exp_sqr, @as(u256, @bitCast(secp256k1_sqr(sal))) % secp_p);
        try testing.expectEqual(exp_sqr, @as(u256, @bitCast(secp256k1_sqr_fast(sal))));
    }
}
