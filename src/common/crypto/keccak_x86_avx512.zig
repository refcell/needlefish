//! Runtime-dispatched x86_64 AVX-512F+VL+BW Keccak-256 kernels with vector-width discipline.
//!
//! Compiled into portable `x86_64_v3` binaries via inline assembly and gated by a one-time
//! CPUID + XGETBV (`OSXSAVE`, AVX512F, AVX512VL, AVX512BW) probe:
//! - 1-way 25-XMM (`0 YMM / 0 ZMM`, zero Intel downclock): balanced 2-level `C`, unfolded
//!   4-pipe `vpxorq` Theta (avoiding Zen 5's 2-pipe `vpternlogq` bottleneck), backwards-cycle
//!   Rho+Pi (1 reg-rename move), `vpternlogq $0xd2` Chi, pruned Round 23.
//! - 4-way 25-YMM (`0 ZMM`, zero Intel downclock): variable-length batches (e.g. logs bloom).
//! - 8-way 25-ZMM: fixed 32-byte and variable-length batches (trie, state keys, ordered root).

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;

pub const supported: bool = builtin.cpu.arch == .x86_64 and builtin.os.tag != .windows and
    builtin.zig_backend == .stage2_llvm;

const rate_bytes = 136;
const rate_lanes = 17;

const round_constants: [24]u64 align(64) = .{
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};

const pad_const: [2]u64 align(16) = .{ 0x01, 0x8000_0000_0000_0000 };

// Bit 0: probed; bit 1: AVX-512F+VL+BW usable; bit 2: AuthenticAMD (no ZMM downclock).
var cap_cache: std.atomic.Value(u8) = .init(0);

pub inline fn has_avx512() bool {
    if (comptime !supported) return false;
    const c = cap_cache.load(.monotonic);
    if (c == 0) {
        @branchHint(.unlikely);
        return (detect_caps() & 2) != 0;
    }
    return (c & 2) != 0;
}

/// True on AMD CPUs (Zen 4/5 have zero ZMM frequency downclocking).
pub inline fn prefer_zmm_for_small_batch() bool {
    if (comptime !supported) return false;
    const c = cap_cache.load(.monotonic);
    if (c == 0) {
        @branchHint(.unlikely);
        return (detect_caps() & 6) == 6;
    }
    return (c & 6) == 6;
}

noinline fn detect_caps() u8 {
    comptime assert(supported);
    var max_leaf: u32 = undefined;
    var ebx0: u32 = undefined;
    var edx0: u32 = undefined;
    var ecx0: u32 = undefined;
    asm volatile (
        \\pushq %%rbx
        \\cpuid
        \\movl %%ebx, %[b]
        \\popq %%rbx
        : [a] "={eax}" (max_leaf),
          [b] "=r" (ebx0),
          [c] "={ecx}" (ecx0),
          [d] "={edx}" (edx0),
        : [in_a] "{eax}" (@as(u32, 0)),
        : .{ .cc = true });
    var flags: u8 = 1;
    // "AuthenticAMD": ebx=0x68747541, edx=0x69746e65, ecx=0x444d4163.
    if (ebx0 == 0x68747541 and edx0 == 0x69746e65 and ecx0 == 0x444d4163) flags |= 4;
    if (max_leaf >= 7) {
        var ecx1: u32 = undefined;
        asm volatile (
            \\pushq %%rbx
            \\cpuid
            \\popq %%rbx
            : [c] "={ecx}" (ecx1),
            : [in_a] "{eax}" (@as(u32, 1)),
            : .{ .eax = true, .edx = true, .cc = true });
        if ((ecx1 & (1 << 27)) != 0) {
            var xcr0_lo: u32 = undefined;
            asm volatile ("xgetbv"
                : [lo] "={eax}" (xcr0_lo),
                : [in_c] "{ecx}" (@as(u32, 0)),
                : .{ .edx = true });
            if ((xcr0_lo & 0xE6) == 0xE6) {
                var ebx7: u32 = undefined;
                asm volatile (
                    \\pushq %%rbx
                    \\cpuid
                    \\movl %%ebx, %[b]
                    \\popq %%rbx
                    : [b] "=r" (ebx7),
                    : [in_a] "{eax}" (@as(u32, 7)),
                      [in_c] "{ecx}" (@as(u32, 0)),
                    : .{ .eax = true, .ecx = true, .edx = true, .cc = true });
                const need: u32 = (1 << 16) | (1 << 30) | (1 << 31); // F | BW | VL
                if ((ebx7 & need) == need) flags |= 2;
            }
        }
    }
    cap_cache.store(flags, .monotonic);
    return flags;
}

// =========================================================================
// Comptime AVX-512 assembly generator (shared across XMM / YMM / ZMM)
// =========================================================================

// Cycle through all 24 non-origin lanes: cycle_src[k] rotates by cycle_rot[k] into cycle_dst[k].
const cycle_dst = [24]u8{
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
};
const cycle_src: [24]u8 = blk: {
    var src: [24]u8 = undefined;
    src[0] = 1;
    for (1..24) |i| src[i] = cycle_dst[i - 1];
    break :blk src;
};
const cycle_rot: [24]u6 = blk: {
    var rot: [24]u6 = undefined;
    for (0..24) |step| rot[step] = @intCast(((step + 1) * (step + 2) / 2) % 64);
    break :blk rot;
};

fn r(comptime p: []const u8, comptime idx: usize) []const u8 {
    return std.fmt.comptimePrint("%{s}{d}", .{ p, idx });
}

fn emit_theta_c_d(comptime p: []const u8) []const u8 {
    var out: []const u8 = "";
    // Balanced 2-level C[0..4] into r25..r29 (all 4-pipe vpxorq, zero vpternlogq).
    for (0..5) |x| {
        out = out ++ std.fmt.comptimePrint(
            "vpxorq {s}, {s}, {s}\n",
            .{ r(p, x + 5), r(p, x), r(p, 25 + x) },
        );
    }
    for (0..5) |x| {
        const tmp = r(p, 30 + (x & 1));
        out = out ++ std.fmt.comptimePrint(
            "vpxorq {s}, {s}, {s}\nvpxorq {s}, {s}, {s}\n",
            .{ r(p, x + 15), r(p, x + 10), tmp, tmp, r(p, 25 + x), r(p, 25 + x) },
        );
    }
    for (0..5) |x| {
        out = out ++ std.fmt.comptimePrint(
            "vpxorq {s}, {s}, {s}\n",
            .{ r(p, x + 20), r(p, 25 + x), r(p, 25 + x) },
        );
    }
    // D[0..4] -> (r30, r31, r28, r29, r25); leaves r26 and r27 free.
    out = out ++ std.fmt.comptimePrint(
        "vprolq $1, {s}, {s}\nvpxorq {s}, {s}, {s}\n" ++
            "vprolq $1, {s}, {s}\nvpxorq {s}, {s}, {s}\n" ++
            "vprolq $1, {s}, {s}\nvpxorq {s}, {s}, {s}\n" ++
            "vprolq $1, {s}, {s}\nvpxorq {s}, {s}, {s}\n" ++
            "vprolq $1, {s}, {s}\nvpxorq {s}, {s}, {s}\n",
        .{
            r(p, 26), r(p, 30), r(p, 29), r(p, 30), r(p, 30),
            r(p, 27), r(p, 31), r(p, 25), r(p, 31), r(p, 31),
            r(p, 25), r(p, 25), r(p, 28), r(p, 25), r(p, 25),
            r(p, 28), r(p, 28), r(p, 26), r(p, 28), r(p, 28),
            r(p, 29), r(p, 29), r(p, 27), r(p, 29), r(p, 29),
        },
    );
    return out;
}

fn emit_theta_rho_pi(comptime p: []const u8) []const u8 {
    const d_reg = [5]usize{ 30, 31, 28, 29, 25 };
    var out: []const u8 = emit_theta_c_d(p);
    // Backwards pi_cycle: apply D[col] and rotate directly into freed destination lane.
    const last_src = cycle_src[23];
    out = out ++ std.fmt.comptimePrint(
        "vpxorq {s}, {s}, {s}\nvprolq ${d}, {s}, {s}\n",
        .{
            r(p, d_reg[last_src % 5]), r(p, last_src), r(p, last_src),
            cycle_rot[23],             r(p, last_src), r(p, 26),
        },
    );
    var k: usize = 23;
    while (k > 0) {
        k -= 1;
        const src = cycle_src[k];
        const dst = cycle_dst[k];
        out = out ++ std.fmt.comptimePrint(
            "vpxorq {s}, {s}, {s}\nvprolq ${d}, {s}, {s}\n",
            .{ r(p, d_reg[src % 5]), r(p, src), r(p, src), cycle_rot[k], r(p, src), r(p, dst) },
        );
    }
    out = out ++ std.fmt.comptimePrint(
        "vmovdqa64 {s}, {s}\nvpxorq {s}, {s}, {s}\n",
        .{ r(p, 26), r(p, 1), r(p, d_reg[0]), r(p, 0), r(p, 0) },
    );
    return out;
}

fn emit_chi_iota(
    comptime p: []const u8,
    comptime bcst: []const u8,
    comptime final_only: bool,
) []const u8 {
    var out: []const u8 = "";
    const rows: usize = if (final_only) 1 else 5;
    for (0..rows) |y| {
        const b = 5 * y;
        if (final_only) {
            out = out ++ std.fmt.comptimePrint(
                "vmovdqa64 {s}, {s}\n" ++
                    "vpternlogq $0xd2, {s}, {s}, {s}\n" ++
                    "vpternlogq $0xd2, {s}, {s}, {s}\n" ++
                    "vpternlogq $0xd2, {s}, {s}, {s}\n" ++
                    "vpternlogq $0xd2, {s}, {s}, {s}\n",
                .{
                    r(p, b + 0), r(p, 25),
                    r(p, b + 2), r(p, b + 1),
                    r(p, b + 0), r(p, b + 3),
                    r(p, b + 2), r(p, b + 1),
                    r(p, b + 4), r(p, b + 3),
                    r(p, b + 2), r(p, 25),
                    r(p, b + 4), r(p, b + 3),
                },
            );
        } else {
            out = out ++ std.fmt.comptimePrint(
                "vmovdqa64 {s}, {s}\nvmovdqa64 {s}, {s}\n" ++
                    "vpternlogq $0xd2, {s}, {s}, {s}\n" ++
                    "vpternlogq $0xd2, {s}, {s}, {s}\n" ++
                    "vpternlogq $0xd2, {s}, {s}, {s}\n" ++
                    "vpternlogq $0xd2, {s}, {s}, {s}\n" ++
                    "vpternlogq $0xd2, {s}, {s}, {s}\n",
                .{
                    r(p, b + 0), r(p, 25),    r(p, b + 1), r(p, 26),
                    r(p, b + 2), r(p, b + 1), r(p, b + 0), r(p, b + 3),
                    r(p, b + 2), r(p, b + 1), r(p, b + 4), r(p, b + 3),
                    r(p, b + 2), r(p, 25),    r(p, b + 4), r(p, b + 3),
                    r(p, 26),    r(p, 25),    r(p, b + 4),
                },
            );
        }
    }
    // RC pointer is in %r11.
    out = out ++ std.fmt.comptimePrint(
        "vpxorq (%r11){s}, {s}, {s}\n",
        .{ bcst, r(p, 0), r(p, 0) },
    );
    return out;
}

fn emit_permute_loop(
    comptime p: []const u8,
    comptime bcst: []const u8,
    comptime pruned_last: bool,
    comptime lbl: []const u8,
) []const u8 {
    const count: usize = if (pruned_last) 23 else 24;
    var out: []const u8 = std.fmt.comptimePrint(
        "movq %r10, %r11\nmovl ${d}, %eax\n.p2align 4\n{s}:\n",
        .{ count, lbl },
    );
    out = out ++ emit_theta_rho_pi(p) ++ emit_chi_iota(p, bcst, false);
    out = out ++ std.fmt.comptimePrint("addq $8, %r11\ndecl %eax\njnz {s}\n", .{lbl});
    if (pruned_last) {
        out = out ++ emit_theta_rho_pi(p) ++ emit_chi_iota(p, bcst, true);
    }
    return out;
}

// 1-way XMM: load 17 lanes from (%rsi) and XOR into xmm0..xmm16 (or load fresh if first).
fn emit_xmm_absorb(comptime first: bool) []const u8 {
    var out: []const u8 = "";
    for (0..8) |pair| {
        const off = pair * 16;
        const lo = 2 * pair;
        const hi = lo + 1;
        if (first) {
            out = out ++ std.fmt.comptimePrint(
                "vmovq {d}(%rsi), %xmm{d}\nvmovq {d}(%rsi), %xmm{d}\n",
                .{ off, lo, off + 8, hi },
            );
        } else {
            out = out ++ std.fmt.comptimePrint(
                "vmovq {d}(%rsi), %xmm25\nvmovq {d}(%rsi), %xmm26\n" ++
                    "vpxorq %xmm25, %xmm{d}, %xmm{d}\nvpxorq %xmm26, %xmm{d}, %xmm{d}\n",
                .{ off, off + 8, lo, lo, hi, hi },
            );
        }
    }
    if (first) {
        out = out ++ "vmovq 128(%rsi), %xmm16\n";
    } else {
        out = out ++ "vmovq 128(%rsi), %xmm25\nvpxorq %xmm25, %xmm16, %xmm16\n";
    }
    return out;
}

fn emit_xmm_store_digest(comptime dst_reg: []const u8) []const u8 {
    return std.fmt.comptimePrint(
        "vpunpcklqdq %xmm1, %xmm0, %xmm0\nvpunpcklqdq %xmm3, %xmm2, %xmm2\n" ++
            "vmovdqu %xmm0, 0({s})\nvmovdqu %xmm2, 16({s})\n",
        .{ dst_reg, dst_reg },
    );
}

fn emit_xmm_zero_lanes(comptime from: usize, comptime to: usize) []const u8 {
    var out: []const u8 = "";
    for (from..to) |i| {
        out = out ++ std.fmt.comptimePrint("vpxorq %xmm{d}, %xmm{d}, %xmm{d}\n", .{ i, i, i });
    }
    return out;
}

// Kernel 1a: nf_keccak_xmm_hash32(in, out, rc, pad)
fn emit_xmm_hash32() []const u8 {
    return "movq %rdx, %r10\n" ++
        "vmovq 0(%rdi), %xmm0\nvmovq 8(%rdi), %xmm1\n" ++
        "vmovq 16(%rdi), %xmm2\nvmovq 24(%rdi), %xmm3\n" ++
        "vmovq 0(%rcx), %xmm4\nvmovq 8(%rcx), %xmm16\n" ++
        emit_xmm_zero_lanes(5, 16) ++ emit_xmm_zero_lanes(17, 25) ++
        emit_permute_loop("xmm", "", true, ".Lkx32") ++
        emit_xmm_store_digest("%rsi") ++ "retq\n";
}

// Kernel 1b: nf_keccak_xmm_hash64(in, out, rc, pad)
fn emit_xmm_hash64() []const u8 {
    return "movq %rdx, %r10\n" ++
        "vmovq 0(%rdi), %xmm0\nvmovq 8(%rdi), %xmm1\n" ++
        "vmovq 16(%rdi), %xmm2\nvmovq 24(%rdi), %xmm3\n" ++
        "vmovq 32(%rdi), %xmm4\nvmovq 40(%rdi), %xmm5\n" ++
        "vmovq 48(%rdi), %xmm6\nvmovq 56(%rdi), %xmm7\n" ++
        "vmovq 0(%rcx), %xmm8\nvmovq 8(%rcx), %xmm16\n" ++
        emit_xmm_zero_lanes(9, 16) ++ emit_xmm_zero_lanes(17, 25) ++
        emit_permute_loop("xmm", "", true, ".Lkx64") ++
        emit_xmm_store_digest("%rsi") ++ "retq\n";
}

// Kernel 1c: nf_keccak_xmm_oneshot(full, full_blocks, tail, out, rc)
fn emit_xmm_oneshot() []const u8 {
    // Args: %rdi=full, %rsi=full_blocks, %rdx=tail, %rcx=out, %r8=rc
    return "movq %r8, %r10\nmovq %rsi, %r9\n" ++
        emit_xmm_zero_lanes(0, 25) ++
        "testq %r9, %r9\njz .Lkx1_tail\nmovq %rdi, %rsi\n.p2align 4\n.Lkx1_blk:\n" ++
        emit_xmm_absorb(false) ++
        emit_permute_loop("xmm", "", false, ".Lkx1_p") ++
        "addq $136, %rsi\ndecq %r9\njnz .Lkx1_blk\n.Lkx1_tail:\nmovq %rdx, %rsi\n" ++
        emit_xmm_absorb(false) ++
        emit_permute_loop("xmm", "", true, ".Lkx1_f") ++
        emit_xmm_store_digest("%rcx") ++ "retq\n";
}

// Kernel 1d: nf_keccak_xmm_permute(state: *[25]u64, rc: *const [24]u64)
fn emit_xmm_permute() []const u8 {
    var out: []const u8 = "movq %rsi, %r10\n";
    for (0..25) |i| {
        out = out ++ std.fmt.comptimePrint("vmovq {d}(%rdi), %xmm{d}\n", .{ i * 8, i });
    }
    out = out ++ emit_permute_loop("xmm", "", false, ".Lkxp");
    for (0..25) |i| {
        out = out ++ std.fmt.comptimePrint("vmovq %xmm{d}, {d}(%rdi)\n", .{ i, i * 8 });
    }
    return out ++ "retq\n";
}

// Kernel 2a: single-block 4-way YMM (0 ZMM!). Loads 17 lanes from (%rdi), writes 4 lanes to (%rsi).
fn emit_ymm_single() []const u8 {
    var out: []const u8 = "movq %rdx, %r10\n";
    for (0..17) |i| {
        out = out ++ std.fmt.comptimePrint("vmovdqu64 {d}(%rdi), %ymm{d}\n", .{ i * 32, i });
    }
    for (17..25) |i| {
        out = out ++ std.fmt.comptimePrint("vpxorq %ymm{d}, %ymm{d}, %ymm{d}\n", .{ i, i, i });
    }
    out = out ++ emit_permute_loop("ymm", "{1to4}", true, ".Lky4s");
    for (0..4) |i| {
        out = out ++ std.fmt.comptimePrint("vmovdqu64 %ymm{d}, {d}(%rsi)\n", .{ i, i * 32 });
    }
    return out ++ "vzeroupper\nretq\n";
}

// Kernel 2b: multi-block 4-way YMM (0 ZMM!). Keeps ymm0..24 live across blocks.
// Args: %rdi=blocks([n][17][4]u64), %rsi=n, %rdx=snaps([n][4][4]u64), %rcx=rc
fn emit_ymm_multi() []const u8 {
    var out: []const u8 = "movq %rcx, %r10\nmovq %rsi, %r9\n";
    for (0..25) |i| {
        out = out ++ std.fmt.comptimePrint("vpxorq %ymm{d}, %ymm{d}, %ymm{d}\n", .{ i, i, i });
    }
    out = out ++ ".p2align 4\n.Lky4m_blk:\n";
    for (0..17) |i| {
        out = out ++ std.fmt.comptimePrint(
            "vpxorq {d}(%rdi), %ymm{d}, %ymm{d}\n",
            .{ i * 32, i, i },
        );
    }
    out = out ++ emit_permute_loop("ymm", "{1to4}", false, ".Lky4m_p");
    for (0..4) |i| {
        out = out ++ std.fmt.comptimePrint("vmovdqu64 %ymm{d}, {d}(%rdx)\n", .{ i, i * 32 });
    }
    return out ++ "addq $544, %rdi\naddq $128, %rdx\ndecq %r9\njnz .Lky4m_blk\nvzeroupper\nretq\n";
}

// Kernel 3: 8-way ZMM single-block fast path for fixed 32B (AVX-512 4x8 transpose).
// nf_keccak_8way_zmm_32(in_ptrs, out, rc, pad)
fn emit_zmm_transpose_4x8_load() []const u8 {
    // Load 8 x 32B from pointers in (%rdi) into zmm0..zmm3 transposed (lane j = word j of 8 msgs).
    // Scratch: zmm4..zmm11 for 8 x 256-bit loads, then 4x4 transpose per 256b half.
    var out: []const u8 = "";
    for (0..8) |m| {
        out = out ++ std.fmt.comptimePrint(
            "movq {d}(%rdi), %rax\nvmovdqu (%rax), %ymm{d}\n",
            .{ m * 8, 4 + m },
        );
    }
    // Pair (m=0,4), (1,5), (2,6), (3,7) into zmm12..zmm15 via vinserti64x4
    for (0..4) |k| {
        out = out ++ std.fmt.comptimePrint(
            "vinserti64x4 $1, %ymm{d}, %zmm{d}, %zmm{d}\n",
            .{ 8 + k, 4 + k, 12 + k },
        );
    }
    // Now each zmm12+k holds [msg k (w0,w1,w2,w3), msg k+4 (w0,w1,w2,w3)].
    // Transpose 4x4 within each 256-bit lane:
    // t0 = unpcklo(r0,r1) = [m0.0,m1.0, m0.2,m1.2 | m4.0,m5.0, m4.2,m5.2]
    // t1 = unpckhi(r0,r1) = [m0.1,m1.1, m0.3,m1.3 | m4.1,m5.1, m4.3,m5.3]
    // t2 = unpcklo(r2,r3) = [m2.0,m3.0, m2.2,m3.2 | m6.0,m7.0, m6.2,m7.2]
    // t3 = unpckhi(r2,r3) = [m2.1,m3.1, m2.3,m3.3 | m6.1,m7.1, m6.3,m7.3]
    out = out ++
        \\vpunpcklqdq %zmm13, %zmm12, %zmm16
        \\vpunpckhqdq %zmm13, %zmm12, %zmm17
        \\vpunpcklqdq %zmm15, %zmm14, %zmm18
        \\vpunpckhqdq %zmm15, %zmm14, %zmm19
        \\vshufi64x2 $0x88, %zmm18, %zmm16, %zmm0
        \\vshufi64x2 $0x88, %zmm19, %zmm17, %zmm1
        \\vshufi64x2 $0xdd, %zmm18, %zmm16, %zmm2
        \\vshufi64x2 $0xdd, %zmm19, %zmm17, %zmm3
        \\
    ;
    // Wait: vshufi64x2 $0x88 puts 128b chunks [src1[0], src1[2], src2[0], src2[2]]!
    // Check: zmm16 chunks = [0:(m0.0,m1.0), 1:(m0.2,m1.2), 2:(m4.0,m5.0), 3:(m4.2,m5.2)]
    //        zmm18 chunks = [0:(m2.0,m3.0), 1:(m2.2,m3.2), 2:(m6.0,m7.0), 3:(m6.2,m7.2)]
    // We want zmm0 = [(m0.0,m1.0), (m2.0,m3.0), (m4.0,m5.0), (m6.0,m7.0)]!
    // With vshufi64x2 $0x88(zmm18, zmm16): lanes 0..1 come from zmm16 (chunks 0,2 -> m0,m1,m4,m5),
    // lanes 2..3 come from zmm18 (chunks 0,2 -> m2,m3,m6,m7)!
    // So chunk order is [m0,m1, m4,m5, m2,m3, m6,m7] — symmetric on store, so if store does the
    // exact inverse transpose it lands back at [m0, m1, m2, m3, m4, m5, m6, m7] with ZERO vpermpd!
    return out;
}

fn emit_zmm_transpose_4x8_store() []const u8 {
    // zmm0..3 have chunk order [m0,m1 | m4,m5 | m2,m3 | m6,m7] for w0..w3.
    return "" ++
        \\vpunpcklqdq %zmm1, %zmm0, %zmm16
        \\vpunpckhqdq %zmm1, %zmm0, %zmm17
        \\vpunpcklqdq %zmm3, %zmm2, %zmm18
        \\vpunpckhqdq %zmm3, %zmm2, %zmm19
        \\vmovdqu64 %xmm16, 0(%rsi)
        \\vmovdqu64 %xmm18, 16(%rsi)
        \\vmovdqu64 %xmm17, 32(%rsi)
        \\vmovdqu64 %xmm19, 48(%rsi)
        \\vextracti64x2 $2, %zmm16, 64(%rsi)
        \\vextracti64x2 $2, %zmm18, 80(%rsi)
        \\vextracti64x2 $2, %zmm17, 96(%rsi)
        \\vextracti64x2 $2, %zmm19, 112(%rsi)
        \\vextracti64x2 $1, %zmm16, 128(%rsi)
        \\vextracti64x2 $1, %zmm18, 144(%rsi)
        \\vextracti64x2 $1, %zmm17, 160(%rsi)
        \\vextracti64x2 $1, %zmm19, 176(%rsi)
        \\vextracti64x2 $3, %zmm16, 192(%rsi)
        \\vextracti64x2 $3, %zmm18, 208(%rsi)
        \\vextracti64x2 $3, %zmm17, 224(%rsi)
        \\vextracti64x2 $3, %zmm19, 240(%rsi)
        \\
    ;
}

fn emit_zmm_zero_lanes(comptime from: usize, comptime to: usize) []const u8 {
    var out: []const u8 = "";
    for (from..to) |i| {
        out = out ++ std.fmt.comptimePrint("vpxorq %zmm{d}, %zmm{d}, %zmm{d}\n", .{ i, i, i });
    }
    return out;
}

fn emit_zmm_hash32() []const u8 {
    return "movq %rdx, %r10\n" ++
        emit_zmm_transpose_4x8_load() ++
        "vpbroadcastq 0(%rcx), %zmm4\nvpbroadcastq 8(%rcx), %zmm16\n" ++
        emit_zmm_zero_lanes(5, 16) ++ emit_zmm_zero_lanes(17, 25) ++
        emit_permute_loop("zmm", "{1to8}", true, ".Lkz32") ++
        emit_zmm_transpose_4x8_store() ++
        "vzeroupper\nretq\n";
}

// Kernel 4a: single-block 8-way ZMM. Loads 17 lanes from (%rdi), stores 4 lanes to (%rsi).
fn emit_zmm_single() []const u8 {
    var out: []const u8 = "movq %rdx, %r10\n";
    for (0..17) |i| {
        out = out ++ std.fmt.comptimePrint("vmovdqu64 {d}(%rdi), %zmm{d}\n", .{ i * 64, i });
    }
    out = out ++ emit_zmm_zero_lanes(17, 25);
    out = out ++ emit_permute_loop("zmm", "{1to8}", true, ".Lkz8s");
    for (0..4) |i| {
        out = out ++ std.fmt.comptimePrint("vmovdqu64 %zmm{d}, {d}(%rsi)\n", .{ i, i * 64 });
    }
    return out ++ "vzeroupper\nretq\n";
}

// Kernel 4b: multi-block 8-way ZMM. Keeps zmm0..24 live across blocks; snapshots zmm0..3 per block.
// Args: %rdi=blocks([n][17][8]u64), %rsi=n, %rdx=snaps([n][4][8]u64), %rcx=rc
fn emit_zmm_multi() []const u8 {
    var out: []const u8 = "movq %rcx, %r10\nmovq %rsi, %r9\n" ++ emit_zmm_zero_lanes(0, 25);
    out = out ++ ".p2align 4\n.Lkz8m_blk:\n";
    for (0..17) |i| {
        out = out ++ std.fmt.comptimePrint(
            "vpxorq {d}(%rdi), %zmm{d}, %zmm{d}\n",
            .{ i * 64, i, i },
        );
    }
    out = out ++ emit_permute_loop("zmm", "{1to8}", false, ".Lkz8m_p");
    for (0..4) |i| {
        out = out ++ std.fmt.comptimePrint("vmovdqu64 %zmm{d}, {d}(%rdx)\n", .{ i, i * 64 });
    }
    return out ++ "addq $1088, %rdi\naddq $256, %rdx\ndecq %r9\njnz .Lkz8m_blk\nvzeroupper\nretq\n";
}

comptime {
    @setEvalBranchQuota(5_000_000);
    if (supported) {
        asm (".text\n" ++
                ".p2align 4\n.globl nf_keccak_xmm_hash32\nnf_keccak_xmm_hash32:\n" ++
                emit_xmm_hash32() ++
                ".p2align 4\n.globl nf_keccak_xmm_hash64\nnf_keccak_xmm_hash64:\n" ++
                emit_xmm_hash64() ++
                ".p2align 4\n.globl nf_keccak_xmm_oneshot\nnf_keccak_xmm_oneshot:\n" ++
                emit_xmm_oneshot() ++
                ".p2align 4\n.globl nf_keccak_xmm_permute\nnf_keccak_xmm_permute:\n" ++
                emit_xmm_permute() ++
                ".p2align 4\n.globl nf_keccak_4way_ymm_single\nnf_keccak_4way_ymm_single:\n" ++
                emit_ymm_single() ++
                ".p2align 4\n.globl nf_keccak_4way_ymm_multi\nnf_keccak_4way_ymm_multi:\n" ++
                emit_ymm_multi() ++
                ".p2align 4\n.globl nf_keccak_8way_zmm_32\nnf_keccak_8way_zmm_32:\n" ++
                emit_zmm_hash32() ++
                ".p2align 4\n.globl nf_keccak_8way_zmm_single\nnf_keccak_8way_zmm_single:\n" ++
                emit_zmm_single() ++
                ".p2align 4\n.globl nf_keccak_8way_zmm_multi\nnf_keccak_8way_zmm_multi:\n" ++
                emit_zmm_multi());
    }
}

extern fn nf_keccak_xmm_hash32(
    *const [32]u8,
    *[32]u8,
    *const [24]u64,
    *const [2]u64,
) callconv(.c) void;
extern fn nf_keccak_xmm_hash64(
    *const [64]u8,
    *[32]u8,
    *const [24]u64,
    *const [2]u64,
) callconv(.c) void;
extern fn nf_keccak_xmm_oneshot(
    [*]const u8,
    usize,
    *const [rate_bytes]u8,
    *[32]u8,
    *const [24]u64,
) callconv(.c) void;
extern fn nf_keccak_xmm_permute(*[25]u64, *const [24]u64) callconv(.c) void;
extern fn nf_keccak_4way_ymm_single(
    *const [17][4]u64,
    *[4][4]u64,
    *const [24]u64,
) callconv(.c) void;
extern fn nf_keccak_4way_ymm_multi(
    [*]const [17][4]u64,
    usize,
    [*][4][4]u64,
    *const [24]u64,
) callconv(.c) void;
extern fn nf_keccak_8way_zmm_32(
    *const [8][*]const u8,
    *[8][32]u8,
    *const [24]u64,
    *const [2]u64,
) callconv(.c) void;
extern fn nf_keccak_8way_zmm_single(
    *const [17][8]u64,
    *[4][8]u64,
    *const [24]u64,
) callconv(.c) void;
extern fn nf_keccak_8way_zmm_multi(
    [*]const [17][8]u64,
    usize,
    [*][4][8]u64,
    *const [24]u64,
) callconv(.c) void;

pub fn hash_32(data: *const [32]u8) [32]u8 {
    assert(has_avx512());
    var out: [32]u8 = undefined;
    nf_keccak_xmm_hash32(data, &out, &round_constants, &pad_const);
    return out;
}

pub fn hash_64(data: *const [64]u8) [32]u8 {
    assert(has_avx512());
    var out: [32]u8 = undefined;
    nf_keccak_xmm_hash64(data, &out, &round_constants, &pad_const);
    return out;
}

pub fn hash_oneshot(data: []const u8) [32]u8 {
    assert(has_avx512());
    if (data.len == 32) return hash_32(data[0..32]);
    if (data.len == 64) return hash_64(data[0..64]);
    const full_blocks = data.len / rate_bytes;
    const rem_off = full_blocks * rate_bytes;
    const rem = data[rem_off..];
    var tail: [rate_bytes]u8 = @splat(0);
    @memcpy(tail[0..rem.len], rem);
    tail[rem.len] ^= 0x01;
    tail[rate_bytes - 1] ^= 0x80;
    var out: [32]u8 = undefined;
    nf_keccak_xmm_oneshot(data.ptr, full_blocks, &tail, &out, &round_constants);
    return out;
}

pub fn permute(state: *[25]u64) void {
    assert(has_avx512());
    nf_keccak_xmm_permute(state, &round_constants);
}

fn fill_transposed(
    comptime width: usize,
    inputs: *const [width][]const u8,
    blk: usize,
    transposed: *[rate_lanes][width]u64,
) void {
    const off = blk * rate_bytes;
    for (0..width) |m| {
        const msg = inputs[m];
        if (off + rate_bytes <= msg.len) {
            for (0..rate_lanes) |lane| {
                transposed[lane][m] = std.mem.readInt(u64, msg[off + lane * 8 ..][0..8], .little);
            }
        } else if (off <= msg.len) {
            var pad: [rate_bytes]u8 = @splat(0);
            const tail = msg.len - off;
            @memcpy(pad[0..tail], msg[off..]);
            pad[tail] ^= 0x01;
            pad[rate_bytes - 1] ^= 0x80;
            for (0..rate_lanes) |lane| {
                transposed[lane][m] = std.mem.readInt(u64, pad[lane * 8 ..][0..8], .little);
            }
        } else {
            for (0..rate_lanes) |lane| transposed[lane][m] = 0;
        }
    }
}

const stack_blocks_max = 8;

fn write_digests(
    comptime width: usize,
    digest_lanes: *const [4][width]u64,
    out: *[width][32]u8,
) void {
    for (0..width) |m| {
        inline for (0..4) |lane| {
            std.mem.writeInt(u64, out[m][lane * 8 ..][0..8], digest_lanes[lane][m], .little);
        }
    }
}

pub fn hash_4way_varlen(inputs: *const [4][]const u8, out: *[4][32]u8) void {
    assert(has_avx512());
    var blocks: [4]usize = undefined;
    var max_blocks: usize = 0;
    for (0..4) |m| {
        blocks[m] = inputs[m].len / rate_bytes + 1;
        max_blocks = @max(max_blocks, blocks[m]);
    }
    if (max_blocks == 1) {
        var tr: [rate_lanes][4]u64 align(32) = undefined;
        var dg: [4][4]u64 align(32) = undefined;
        fill_transposed(4, inputs, 0, &tr);
        nf_keccak_4way_ymm_single(&tr, &dg, &round_constants);
        write_digests(4, &dg, out);
        return;
    }
    if (max_blocks <= stack_blocks_max) {
        var tr: [stack_blocks_max][rate_lanes][4]u64 align(32) = undefined;
        var snaps: [stack_blocks_max][4][4]u64 align(32) = undefined;
        for (0..max_blocks) |blk| fill_transposed(4, inputs, blk, &tr[blk]);
        nf_keccak_4way_ymm_multi(&tr, max_blocks, &snaps, &round_constants);
        for (0..4) |m| {
            const b = blocks[m] - 1;
            inline for (0..4) |lane| {
                std.mem.writeInt(u64, out[m][lane * 8 ..][0..8], snaps[b][lane][m], .little);
            }
        }
        return;
    }
    for (0..4) |m| out[m] = hash_oneshot(inputs[m]);
}

pub fn hash_8way_32(ptrs: *const [8][*]const u8, out: *[8][32]u8) void {
    assert(has_avx512());
    nf_keccak_8way_zmm_32(ptrs, out, &round_constants, &pad_const);
}

pub fn hash_8way_varlen(inputs: *const [8][]const u8, out: *[8][32]u8) void {
    assert(has_avx512());
    var all_32 = true;
    var blocks: [8]usize = undefined;
    var max_blocks: usize = 0;
    for (0..8) |m| {
        if (inputs[m].len != 32) all_32 = false;
        blocks[m] = inputs[m].len / rate_bytes + 1;
        max_blocks = @max(max_blocks, blocks[m]);
    }
    if (all_32) {
        var ptrs: [8][*]const u8 = undefined;
        for (0..8) |m| ptrs[m] = inputs[m].ptr;
        nf_keccak_8way_zmm_32(&ptrs, out, &round_constants, &pad_const);
        return;
    }
    if (max_blocks == 1) {
        var tr: [rate_lanes][8]u64 align(64) = undefined;
        var dg: [4][8]u64 align(64) = undefined;
        fill_transposed(8, inputs, 0, &tr);
        nf_keccak_8way_zmm_single(&tr, &dg, &round_constants);
        write_digests(8, &dg, out);
        return;
    }
    if (max_blocks <= stack_blocks_max) {
        var tr: [stack_blocks_max][rate_lanes][8]u64 align(64) = undefined;
        var snaps: [stack_blocks_max][4][8]u64 align(64) = undefined;
        for (0..max_blocks) |blk| fill_transposed(8, inputs, blk, &tr[blk]);
        nf_keccak_8way_zmm_multi(&tr, max_blocks, &snaps, &round_constants);
        for (0..8) |m| {
            const b = blocks[m] - 1;
            inline for (0..4) |lane| {
                std.mem.writeInt(u64, out[m][lane * 8 ..][0..8], snaps[b][lane][m], .little);
            }
        }
        return;
    }
    for (0..8) |m| out[m] = hash_oneshot(inputs[m]);
}
