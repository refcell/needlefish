//! ARMv8.2-A SHA3 (`eor3`, `rax1`, `xar`, `bcax`) Keccak-f[1600] acceleration.
//!
//! For 32-byte digests (`hash_32`, `hash_word_32`), uses an unrolled zero-`mov`
//! row-interleaved Pi+Chi schedule with specialized Round 0 (zero `fmov`) and
//! Row-0-only Round 23. For 64-byte digests and `permute`, uses the compact
//! in-register loop across `v0..v31` (with Row-0-only Round 23 for 64-byte digests).

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;

pub const supported: bool = builtin.cpu.arch == .aarch64 and
    std.Target.aarch64.featureSetHas(builtin.cpu.features, .sha3);

/// 24 Keccak-f[1600] round constants plus `0x8000000000000000` (lane-16 padding bit).
const round_constants: [25]u64 align(16) = .{
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    0x8000000000000000,
};

const loop_asm =
    ".p2align 6\n" ++
    "1:\n" ++
    // Theta column parities -> v25..v29.
    "eor3 v25.16b, v0.16b,  v5.16b,  v10.16b\n" ++
    "eor3 v26.16b, v1.16b,  v6.16b,  v11.16b\n" ++
    "eor3 v27.16b, v2.16b,  v7.16b,  v12.16b\n" ++
    "eor3 v28.16b, v3.16b,  v8.16b,  v13.16b\n" ++
    "eor3 v29.16b, v4.16b,  v9.16b,  v14.16b\n" ++
    "eor3 v25.16b, v25.16b, v15.16b, v20.16b\n" ++
    "eor3 v26.16b, v26.16b, v16.16b, v21.16b\n" ++
    "eor3 v27.16b, v27.16b, v17.16b, v22.16b\n" ++
    "eor3 v28.16b, v28.16b, v18.16b, v23.16b\n" ++
    "eor3 v29.16b, v29.16b, v19.16b, v24.16b\n" ++
    // Theta d[0..4] -> d0=v30, d1=v31, d2=v27, d3=v29, d4=v28 (v25, v26 free).
    "rax1 v30.2d, v29.2d, v26.2d\n" ++
    "rax1 v31.2d, v25.2d, v27.2d\n" ++
    "rax1 v29.2d, v27.2d, v29.2d\n" ++
    "rax1 v27.2d, v26.2d, v28.2d\n" ++
    "rax1 v28.2d, v28.2d, v25.2d\n" ++
    // Theta XOR + Rho + Pi along the single 24-lane Pi cycle (reverse order, zero spills).
    "eor v0.16b, v0.16b, v30.16b\n" ++
    "xar v25.2d, v1.2d,  v31.2d, #63\n" ++
    "xar v1.2d,  v6.2d,  v31.2d, #20\n" ++
    "xar v6.2d,  v9.2d,  v28.2d, #44\n" ++
    "xar v9.2d,  v22.2d, v27.2d, #3\n" ++
    "xar v22.2d, v14.2d, v28.2d, #25\n" ++
    "xar v14.2d, v20.2d, v30.2d, #46\n" ++
    "xar v20.2d, v2.2d,  v27.2d, #2\n" ++
    "xar v2.2d,  v12.2d, v27.2d, #21\n" ++
    "xar v12.2d, v13.2d, v29.2d, #39\n" ++
    "xar v13.2d, v19.2d, v28.2d, #56\n" ++
    "xar v19.2d, v23.2d, v29.2d, #8\n" ++
    "xar v23.2d, v15.2d, v30.2d, #23\n" ++
    "xar v15.2d, v4.2d,  v28.2d, #37\n" ++
    "xar v4.2d,  v24.2d, v28.2d, #50\n" ++
    "xar v24.2d, v21.2d, v31.2d, #62\n" ++
    "xar v21.2d, v8.2d,  v29.2d, #9\n" ++
    "xar v8.2d,  v16.2d, v31.2d, #19\n" ++
    "xar v16.2d, v5.2d,  v30.2d, #28\n" ++
    "xar v5.2d,  v3.2d,  v29.2d, #36\n" ++
    "xar v3.2d,  v18.2d, v29.2d, #43\n" ++
    "xar v18.2d, v17.2d, v27.2d, #49\n" ++
    "xar v17.2d, v11.2d, v31.2d, #54\n" ++
    "xar v11.2d, v7.2d,  v27.2d, #58\n" ++
    "xar v7.2d,  v10.2d, v30.2d, #61\n" ++
    "mov v10.16b, v25.16b\n" ++
    chi_asm ++
    // Iota + loop decrement.
    "ldr d25, [%[rc]], #8\n" ++
    "eor v0.8b, v0.8b, v25.8b\n" ++
    "subs %[cnt], %[cnt], #1\n" ++
    "b.ne 1b\n";

/// Chi across all 5 rows using v25..v30 scratch (shared by loop_asm and specialized Round 0).
const chi_asm =
    "mov v25.16b, v0.16b\n" ++
    "mov v26.16b, v1.16b\n" ++
    "mov v27.16b, v5.16b\n" ++
    "mov v28.16b, v6.16b\n" ++
    "mov v29.16b, v10.16b\n" ++
    "mov v30.16b, v11.16b\n" ++
    "bcax v0.16b,  v0.16b,  v2.16b,  v1.16b\n" ++
    "bcax v5.16b,  v5.16b,  v7.16b,  v6.16b\n" ++
    "bcax v10.16b, v10.16b, v12.16b, v11.16b\n" ++
    "bcax v1.16b,  v1.16b,  v3.16b,  v2.16b\n" ++
    "bcax v6.16b,  v6.16b,  v8.16b,  v7.16b\n" ++
    "bcax v11.16b, v11.16b, v13.16b, v12.16b\n" ++
    "bcax v2.16b,  v2.16b,  v4.16b,  v3.16b\n" ++
    "bcax v7.16b,  v7.16b,  v9.16b,  v8.16b\n" ++
    "bcax v12.16b, v12.16b, v14.16b, v13.16b\n" ++
    "bcax v3.16b,  v3.16b,  v25.16b, v4.16b\n" ++
    "bcax v8.16b,  v8.16b,  v27.16b, v9.16b\n" ++
    "bcax v13.16b, v13.16b, v29.16b, v14.16b\n" ++
    "bcax v4.16b,  v4.16b,  v26.16b, v25.16b\n" ++
    "bcax v9.16b,  v9.16b,  v28.16b, v27.16b\n" ++
    "bcax v14.16b, v14.16b, v30.16b, v29.16b\n" ++
    "mov v25.16b, v15.16b\n" ++
    "mov v26.16b, v16.16b\n" ++
    "mov v27.16b, v20.16b\n" ++
    "mov v28.16b, v21.16b\n" ++
    "bcax v15.16b, v15.16b, v17.16b, v16.16b\n" ++
    "bcax v20.16b, v20.16b, v22.16b, v21.16b\n" ++
    "bcax v16.16b, v16.16b, v18.16b, v17.16b\n" ++
    "bcax v21.16b, v21.16b, v23.16b, v22.16b\n" ++
    "bcax v17.16b, v17.16b, v19.16b, v18.16b\n" ++
    "bcax v22.16b, v22.16b, v24.16b, v23.16b\n" ++
    "bcax v18.16b, v18.16b, v25.16b, v19.16b\n" ++
    "bcax v23.16b, v23.16b, v27.16b, v24.16b\n" ++
    "bcax v19.16b, v19.16b, v26.16b, v25.16b\n" ++
    "bcax v24.16b, v24.16b, v28.16b, v27.16b\n";

const load_all_asm =
    "ldr d0,  [%[st], #0]\n" ++ "ldr d1,  [%[st], #8]\n" ++
    "ldr d2,  [%[st], #16]\n" ++ "ldr d3,  [%[st], #24]\n" ++
    "ldr d4,  [%[st], #32]\n" ++ "ldr d5,  [%[st], #40]\n" ++
    "ldr d6,  [%[st], #48]\n" ++ "ldr d7,  [%[st], #56]\n" ++
    "ldr d8,  [%[st], #64]\n" ++ "ldr d9,  [%[st], #72]\n" ++
    "ldr d10, [%[st], #80]\n" ++ "ldr d11, [%[st], #88]\n" ++
    "ldr d12, [%[st], #96]\n" ++ "ldr d13, [%[st], #104]\n" ++
    "ldr d14, [%[st], #112]\n" ++ "ldr d15, [%[st], #120]\n" ++
    "ldr d16, [%[st], #128]\n" ++ "ldr d17, [%[st], #136]\n" ++
    "ldr d18, [%[st], #144]\n" ++ "ldr d19, [%[st], #152]\n" ++
    "ldr d20, [%[st], #160]\n" ++ "ldr d21, [%[st], #168]\n" ++
    "ldr d22, [%[st], #176]\n" ++ "ldr d23, [%[st], #184]\n" ++
    "ldr d24, [%[st], #192]\n";

const store_all_asm =
    "str d0,  [%[st], #0]\n" ++ "str d1,  [%[st], #8]\n" ++
    "str d2,  [%[st], #16]\n" ++ "str d3,  [%[st], #24]\n" ++
    "str d4,  [%[st], #32]\n" ++ "str d5,  [%[st], #40]\n" ++
    "str d6,  [%[st], #48]\n" ++ "str d7,  [%[st], #56]\n" ++
    "str d8,  [%[st], #64]\n" ++ "str d9,  [%[st], #72]\n" ++
    "str d10, [%[st], #80]\n" ++ "str d11, [%[st], #88]\n" ++
    "str d12, [%[st], #96]\n" ++ "str d13, [%[st], #104]\n" ++
    "str d14, [%[st], #112]\n" ++ "str d15, [%[st], #120]\n" ++
    "str d16, [%[st], #128]\n" ++ "str d17, [%[st], #136]\n" ++
    "str d18, [%[st], #144]\n" ++ "str d19, [%[st], #152]\n" ++
    "str d20, [%[st], #160]\n" ++ "str d21, [%[st], #168]\n" ++
    "str d22, [%[st], #176]\n" ++ "str d23, [%[st], #184]\n" ++
    "str d24, [%[st], #192]\n";

/// Loads 32-byte input + Keccak padding and executes Round 0 directly (skipping 19 zero-lane
/// initializations and 9 Theta EOR3s), leaving 23 rounds for `loop_asm`.
const load_64_asm =
    "ldr d0, [%[in], #0]\n" ++ "ldr d1, [%[in], #8]\n" ++
    "ldr d2, [%[in], #16]\n" ++ "ldr d3, [%[in], #24]\n" ++
    "ldr d4, [%[in], #32]\n" ++ "ldr d5, [%[in], #40]\n" ++
    "ldr d6, [%[in], #48]\n" ++ "ldr d7, [%[in], #56]\n" ++
    "mov %[tmp], #1\n" ++ "fmov d8, %[tmp]\n" ++
    "mov %[tmp], #0x8000000000000000\n" ++ "fmov d16, %[tmp]\n" ++
    "movi v9.2d,  #0\n" ++ "movi v10.2d, #0\n" ++ "movi v11.2d, #0\n" ++
    "movi v12.2d, #0\n" ++ "movi v13.2d, #0\n" ++ "movi v14.2d, #0\n" ++
    "movi v15.2d, #0\n" ++ "movi v17.2d, #0\n" ++ "movi v18.2d, #0\n" ++
    "movi v19.2d, #0\n" ++ "movi v20.2d, #0\n" ++ "movi v21.2d, #0\n" ++
    "movi v22.2d, #0\n" ++ "movi v23.2d, #0\n" ++ "movi v24.2d, #0\n";

const compact_r23_asm =
    "eor3 v25.16b, v0.16b,  v5.16b,  v10.16b\n" ++
    "eor3 v26.16b, v1.16b,  v6.16b,  v11.16b\n" ++
    "eor3 v27.16b, v2.16b,  v7.16b,  v12.16b\n" ++
    "eor3 v28.16b, v3.16b,  v8.16b,  v13.16b\n" ++
    "eor3 v29.16b, v4.16b,  v9.16b,  v14.16b\n" ++
    "eor3 v25.16b, v25.16b, v15.16b, v20.16b\n" ++
    "eor3 v26.16b, v26.16b, v16.16b, v21.16b\n" ++
    "eor3 v27.16b, v27.16b, v17.16b, v22.16b\n" ++
    "eor3 v28.16b, v28.16b, v18.16b, v23.16b\n" ++
    "eor3 v29.16b, v29.16b, v19.16b, v24.16b\n" ++
    "ldr d5, [%[rc]]\n" ++
    "rax1 v30.2d, v29.2d, v26.2d\n" ++
    "rax1 v31.2d, v25.2d, v27.2d\n" ++
    "rax1 v29.2d, v27.2d, v29.2d\n" ++
    "rax1 v27.2d, v26.2d, v28.2d\n" ++
    "rax1 v28.2d, v28.2d, v25.2d\n" ++
    "eor v0.8b, v0.8b, v30.8b\n" ++
    "xar v1.2d, v6.2d,  v31.2d, #20\n" ++
    "xar v2.2d, v12.2d, v27.2d, #21\n" ++
    "xar v3.2d, v18.2d, v29.2d, #43\n" ++
    "xar v4.2d, v24.2d, v28.2d, #50\n" ++
    "bcax v6.16b, v0.16b, v2.16b, v1.16b\n" ++
    "bcax v7.16b, v1.16b, v3.16b, v2.16b\n" ++
    "bcax v8.16b, v2.16b, v4.16b, v3.16b\n" ++
    "bcax v9.16b, v3.16b, v0.16b, v4.16b\n" ++
    "eor v6.8b, v6.8b, v5.8b\n";

const loop_2way_asm =
    ".p2align 6\n" ++
    "1:\n" ++
    "eor3 v25.16b, v0.16b,  v5.16b,  v10.16b\n" ++
    "eor3 v26.16b, v1.16b,  v6.16b,  v11.16b\n" ++
    "eor3 v27.16b, v2.16b,  v7.16b,  v12.16b\n" ++
    "eor3 v28.16b, v3.16b,  v8.16b,  v13.16b\n" ++
    "eor3 v29.16b, v4.16b,  v9.16b,  v14.16b\n" ++
    "eor3 v25.16b, v25.16b, v15.16b, v20.16b\n" ++
    "eor3 v26.16b, v26.16b, v16.16b, v21.16b\n" ++
    "eor3 v27.16b, v27.16b, v17.16b, v22.16b\n" ++
    "eor3 v28.16b, v28.16b, v18.16b, v23.16b\n" ++
    "eor3 v29.16b, v29.16b, v19.16b, v24.16b\n" ++
    "rax1 v30.2d, v29.2d, v26.2d\n" ++
    "rax1 v31.2d, v25.2d, v27.2d\n" ++
    "rax1 v29.2d, v27.2d, v29.2d\n" ++
    "rax1 v27.2d, v26.2d, v28.2d\n" ++
    "rax1 v28.2d, v28.2d, v25.2d\n" ++
    "eor v0.16b, v0.16b, v30.16b\n" ++
    "xar v25.2d, v1.2d,  v31.2d, #63\n" ++
    "xar v1.2d,  v6.2d,  v31.2d, #20\n" ++
    "xar v6.2d,  v9.2d,  v28.2d, #44\n" ++
    "xar v9.2d,  v22.2d, v27.2d, #3\n" ++
    "xar v22.2d, v14.2d, v28.2d, #25\n" ++
    "xar v14.2d, v20.2d, v30.2d, #46\n" ++
    "xar v20.2d, v2.2d,  v27.2d, #2\n" ++
    "xar v2.2d,  v12.2d, v27.2d, #21\n" ++
    "xar v12.2d, v13.2d, v29.2d, #39\n" ++
    "xar v13.2d, v19.2d, v28.2d, #56\n" ++
    "xar v19.2d, v23.2d, v29.2d, #8\n" ++
    "xar v23.2d, v15.2d, v30.2d, #23\n" ++
    "xar v15.2d, v4.2d,  v28.2d, #37\n" ++
    "xar v4.2d,  v24.2d, v28.2d, #50\n" ++
    "xar v24.2d, v21.2d, v31.2d, #62\n" ++
    "xar v21.2d, v8.2d,  v29.2d, #9\n" ++
    "xar v8.2d,  v16.2d, v31.2d, #19\n" ++
    "xar v16.2d, v5.2d,  v30.2d, #28\n" ++
    "xar v5.2d,  v3.2d,  v29.2d, #36\n" ++
    "xar v3.2d,  v18.2d, v29.2d, #43\n" ++
    "xar v18.2d, v17.2d, v27.2d, #49\n" ++
    "xar v17.2d, v11.2d, v31.2d, #54\n" ++
    "xar v11.2d, v7.2d,  v27.2d, #58\n" ++
    "xar v7.2d,  v10.2d, v30.2d, #61\n" ++
    "mov v10.16b, v25.16b\n" ++
    chi_asm ++
    "ld1r {v25.2d}, [%[rc]], #8\n" ++
    "eor v0.16b, v0.16b, v25.16b\n" ++
    "subs %[cnt], %[cnt], #1\n" ++
    "b.ne 1b\n";

const compact_r23_2way_asm =
    "eor3 v25.16b, v0.16b,  v5.16b,  v10.16b\n" ++
    "eor3 v26.16b, v1.16b,  v6.16b,  v11.16b\n" ++
    "eor3 v27.16b, v2.16b,  v7.16b,  v12.16b\n" ++
    "eor3 v28.16b, v3.16b,  v8.16b,  v13.16b\n" ++
    "eor3 v29.16b, v4.16b,  v9.16b,  v14.16b\n" ++
    "eor3 v25.16b, v25.16b, v15.16b, v20.16b\n" ++
    "eor3 v26.16b, v26.16b, v16.16b, v21.16b\n" ++
    "eor3 v27.16b, v27.16b, v17.16b, v22.16b\n" ++
    "eor3 v28.16b, v28.16b, v18.16b, v23.16b\n" ++
    "eor3 v29.16b, v29.16b, v19.16b, v24.16b\n" ++
    "ld1r {v5.2d}, [%[rc]]\n" ++
    "rax1 v30.2d, v29.2d, v26.2d\n" ++
    "rax1 v31.2d, v25.2d, v27.2d\n" ++
    "rax1 v29.2d, v27.2d, v29.2d\n" ++
    "rax1 v27.2d, v26.2d, v28.2d\n" ++
    "rax1 v28.2d, v28.2d, v25.2d\n" ++
    "eor v0.16b, v0.16b, v30.16b\n" ++
    "xar v1.2d, v6.2d,  v31.2d, #20\n" ++
    "xar v2.2d, v12.2d, v27.2d, #21\n" ++
    "xar v3.2d, v18.2d, v29.2d, #43\n" ++
    "xar v4.2d, v24.2d, v28.2d, #50\n" ++
    "bcax v6.16b, v0.16b, v2.16b, v1.16b\n" ++
    "bcax v7.16b, v1.16b, v3.16b, v2.16b\n" ++
    "bcax v8.16b, v2.16b, v4.16b, v3.16b\n" ++
    "bcax v9.16b, v3.16b, v0.16b, v4.16b\n" ++
    "eor v6.16b, v6.16b, v5.16b\n";

const load_2way_all_asm =
    "ldp q0,  q1,  [%[st], #0]\n" ++ "ldp q2,  q3,  [%[st], #32]\n" ++
    "ldp q4,  q5,  [%[st], #64]\n" ++ "ldp q6,  q7,  [%[st], #96]\n" ++
    "ldp q8,  q9,  [%[st], #128]\n" ++ "ldp q10, q11, [%[st], #160]\n" ++
    "ldp q12, q13, [%[st], #192]\n" ++ "ldp q14, q15, [%[st], #224]\n" ++
    "ldp q16, q17, [%[st], #256]\n" ++ "ldp q18, q19, [%[st], #288]\n" ++
    "ldp q20, q21, [%[st], #320]\n" ++ "ldp q22, q23, [%[st], #352]\n" ++
    "ldr q24, [%[st], #384]\n";

const store_2way_all_asm =
    "stp q0,  q1,  [%[st], #0]\n" ++ "stp q2,  q3,  [%[st], #32]\n" ++
    "stp q4,  q5,  [%[st], #64]\n" ++ "stp q6,  q7,  [%[st], #96]\n" ++
    "stp q8,  q9,  [%[st], #128]\n" ++ "stp q10, q11, [%[st], #160]\n" ++
    "stp q12, q13, [%[st], #192]\n" ++ "stp q14, q15, [%[st], #224]\n" ++
    "stp q16, q17, [%[st], #256]\n" ++ "stp q18, q19, [%[st], #288]\n" ++
    "stp q20, q21, [%[st], #320]\n" ++ "stp q22, q23, [%[st], #352]\n" ++
    "str q24, [%[st], #384]\n";

const load_2way_17_asm =
    "ldp q0,  q1,  [%[in], #0]\n" ++ "ldp q2,  q3,  [%[in], #32]\n" ++
    "ldp q4,  q5,  [%[in], #64]\n" ++ "ldp q6,  q7,  [%[in], #96]\n" ++
    "ldp q8,  q9,  [%[in], #128]\n" ++ "ldp q10, q11, [%[in], #160]\n" ++
    "ldp q12, q13, [%[in], #192]\n" ++ "ldp q14, q15, [%[in], #224]\n" ++
    "ldr q16, [%[in], #256]\n" ++
    "movi v17.2d, #0\n" ++ "movi v18.2d, #0\n" ++ "movi v19.2d, #0\n" ++
    "movi v20.2d, #0\n" ++ "movi v21.2d, #0\n" ++ "movi v22.2d, #0\n" ++
    "movi v23.2d, #0\n" ++ "movi v24.2d, #0\n";

const store_2way_q6_9_asm =
    "stp q6, q7, [%[out], #0]\n" ++ "stp q8, q9, [%[out], #32]\n";

const load_2way_32_asm =
    "ldp q10, q11, [%[in0]]\n" ++
    "ldp q12, q13, [%[in1]]\n" ++
    "zip1 v0.2d, v10.2d, v12.2d\n" ++ "zip2 v1.2d, v10.2d, v12.2d\n" ++
    "zip1 v2.2d, v11.2d, v13.2d\n" ++ "zip2 v3.2d, v11.2d, v13.2d\n" ++
    "ld1r {v4.2d}, [%[rc]]\n" ++
    "add %[tmp], %[rc], #192\n" ++
    "ld1r {v16.2d}, [%[tmp]]\n" ++
    "movi v5.2d,  #0\n" ++ "movi v6.2d,  #0\n" ++ "movi v7.2d,  #0\n" ++
    "movi v8.2d,  #0\n" ++ "movi v9.2d,  #0\n" ++ "movi v10.2d, #0\n" ++
    "movi v11.2d, #0\n" ++ "movi v12.2d, #0\n" ++ "movi v13.2d, #0\n" ++
    "movi v14.2d, #0\n" ++ "movi v15.2d, #0\n" ++ "movi v17.2d, #0\n" ++
    "movi v18.2d, #0\n" ++ "movi v19.2d, #0\n" ++ "movi v20.2d, #0\n" ++
    "movi v21.2d, #0\n" ++ "movi v22.2d, #0\n" ++ "movi v23.2d, #0\n" ++
    "movi v24.2d, #0\n";

const store_2way_32_asm =
    "zip1 v0.2d, v6.2d, v7.2d\n" ++ "zip2 v1.2d, v6.2d, v7.2d\n" ++
    "zip1 v2.2d, v8.2d, v9.2d\n" ++ "zip2 v3.2d, v8.2d, v9.2d\n" ++
    "stp q0, q2, [%[out0]]\n" ++
    "stp q1, q3, [%[out1]]\n";

const store_out_6_9_asm =
    "str d6, [%[out], #0]\n" ++ "str d7, [%[out], #8]\n" ++
    "str d8, [%[out], #16]\n" ++ "str d9, [%[out], #24]\n";

const store_word_6_9_asm =
    "rev64 v9.8b, v9.8b\n" ++ "rev64 v8.8b, v8.8b\n" ++
    "rev64 v7.8b, v7.8b\n" ++ "rev64 v6.8b, v6.8b\n" ++
    "str d9, [%[out], #0]\n" ++ "str d8, [%[out], #8]\n" ++
    "str d7, [%[out], #16]\n" ++ "str d6, [%[out], #24]\n";

const opt32_r0_asm =
    \\ldr d0, [%[in], #0]
    \\ldr d1, [%[in], #8]
    \\ldr d2, [%[in], #16]
    \\ldr d3, [%[in], #24]
    \\ldr d4, [%[rc], #0]
    \\ldr d5, [%[rc], #192]
    \\movi v6.2d, #0
    \\eor v7.8b, v1.8b, v5.8b
    \\rax1 v26.2d, v0.2d, v2.2d
    \\rax1 v29.2d, v3.2d, v0.2d
    \\rax1 v28.2d, v2.2d, v4.2d
    \\rax1 v27.2d, v7.2d, v3.2d
    \\rax1 v25.2d, v4.2d, v7.2d
    \\eor v0.8b, v0.8b, v25.8b
    \\xar v7.2d, v6.2d, v26.2d, #20
    \\xar v8.2d, v6.2d, v27.2d, #21
    \\xar v9.2d, v6.2d, v28.2d, #43
    \\xar v10.2d, v6.2d, v29.2d, #50
    \\xar v3.2d, v3.2d, v28.2d, #36
    \\xar v11.2d, v6.2d, v29.2d, #44
    \\xar v12.2d, v6.2d, v25.2d, #61
    \\xar v5.2d, v5.2d, v26.2d, #19
    \\xar v13.2d, v6.2d, v27.2d, #3
    \\xar v1.2d, v1.2d, v26.2d, #63
    \\xar v14.2d, v6.2d, v27.2d, #58
    \\xar v15.2d, v6.2d, v28.2d, #39
    \\xar v16.2d, v6.2d, v29.2d, #56
    \\xar v17.2d, v6.2d, v25.2d, #46
    \\bcax v18.16b, v0.16b, v8.16b, v7.16b
    \\bcax v19.16b, v7.16b, v9.16b, v8.16b
    \\bcax v8.16b, v8.16b, v10.16b, v9.16b
    \\bcax v9.16b, v9.16b, v0.16b, v10.16b
    \\bcax v10.16b, v10.16b, v7.16b, v0.16b
    \\xar v20.2d, v4.2d, v29.2d, #37
    \\xar v21.2d, v6.2d, v25.2d, #28
    \\xar v22.2d, v6.2d, v26.2d, #54
    \\xar v23.2d, v6.2d, v27.2d, #49
    \\xar v24.2d, v6.2d, v28.2d, #8
    \\eor v18.8b, v18.8b, v4.8b
    \\xar v2.2d, v2.2d, v27.2d, #2
    \\xar v30.2d, v6.2d, v28.2d, #9
    \\xar v31.2d, v6.2d, v29.2d, #25
    \\xar v0.2d, v6.2d, v25.2d, #23
    \\xar v7.2d, v6.2d, v26.2d, #62
    \\bcax v4.16b, v3.16b, v12.16b, v11.16b
    \\bcax v6.16b, v11.16b, v5.16b, v12.16b
    \\bcax v12.16b, v12.16b, v13.16b, v5.16b
    \\bcax v5.16b, v5.16b, v3.16b, v13.16b
    \\bcax v13.16b, v13.16b, v11.16b, v3.16b
    \\bcax v25.16b, v1.16b, v15.16b, v14.16b
    \\bcax v26.16b, v14.16b, v16.16b, v15.16b
    \\bcax v15.16b, v15.16b, v17.16b, v16.16b
    \\bcax v16.16b, v16.16b, v1.16b, v17.16b
    \\bcax v17.16b, v17.16b, v14.16b, v1.16b
    \\bcax v27.16b, v20.16b, v22.16b, v21.16b
    \\bcax v28.16b, v21.16b, v23.16b, v22.16b
    \\bcax v22.16b, v22.16b, v24.16b, v23.16b
    \\bcax v23.16b, v23.16b, v20.16b, v24.16b
    \\bcax v24.16b, v24.16b, v21.16b, v20.16b
    \\bcax v29.16b, v2.16b, v31.16b, v30.16b
    \\bcax v3.16b, v30.16b, v0.16b, v31.16b
    \\bcax v31.16b, v31.16b, v7.16b, v0.16b
    \\bcax v0.16b, v0.16b, v2.16b, v7.16b
    \\bcax v7.16b, v7.16b, v30.16b, v2.16b
    \\eor3 v11.16b, v18.16b, v4.16b, v25.16b
    \\eor3 v1.16b, v19.16b, v6.16b, v26.16b
    \\eor3 v14.16b, v8.16b, v12.16b, v15.16b
    \\eor3 v20.16b, v9.16b, v5.16b, v16.16b
    \\eor3 v21.16b, v10.16b, v13.16b, v17.16b
;

const opt32_r1_22_asm =
    \\eor3 v11.16b, v11.16b, v27.16b, v29.16b
    \\eor3 v1.16b, v1.16b, v28.16b, v3.16b
    \\eor3 v14.16b, v14.16b, v22.16b, v31.16b
    \\eor3 v20.16b, v20.16b, v23.16b, v0.16b
    \\eor3 v21.16b, v21.16b, v24.16b, v7.16b
    \\rax1 v30.2d, v11.2d, v14.2d
    \\rax1 v2.2d, v1.2d, v20.2d
    \\rax1 v20.2d, v20.2d, v11.2d
    \\rax1 v11.2d, v21.2d, v1.2d
    \\rax1 v21.2d, v14.2d, v21.2d
    \\xar v6.2d, v6.2d, v30.2d, #20
    \\xar v15.2d, v15.2d, v2.2d, #21
    \\xar v7.2d, v7.2d, v20.2d, #50
    \\xar v13.2d, v13.2d, v20.2d, #44
    \\xar v28.2d, v28.2d, v30.2d, #19
    \\xar v31.2d, v31.2d, v2.2d, #3
    \\eor v18.8b, v18.8b, v11.8b
    \\xar v23.2d, v23.2d, v21.2d, #43
    \\xar v9.2d, v9.2d, v21.2d, #36
    \\xar v25.2d, v25.2d, v11.2d, #61
    \\xar v19.2d, v19.2d, v30.2d, #63
    \\xar v12.2d, v12.2d, v2.2d, #58
    \\xar v16.2d, v16.2d, v21.2d, #39
    \\xar v24.2d, v24.2d, v20.2d, #56
    \\xar v29.2d, v29.2d, v11.2d, #46
    \\bcax v1.16b, v18.16b, v15.16b, v6.16b
    \\bcax v14.16b, v6.16b, v23.16b, v15.16b
    \\bcax v15.16b, v15.16b, v7.16b, v23.16b
    \\bcax v23.16b, v23.16b, v18.16b, v7.16b
    \\bcax v7.16b, v7.16b, v6.16b, v18.16b
    \\ldr d18, [%[rc], #8]
    \\xar v10.2d, v10.2d, v20.2d, #37
    \\xar v4.2d, v4.2d, v11.2d, #28
    \\xar v26.2d, v26.2d, v30.2d, #54
    \\xar v22.2d, v22.2d, v2.2d, #49
    \\xar v0.2d, v0.2d, v21.2d, #8
    \\xar v8.2d, v8.2d, v2.2d, #2
    \\xar v5.2d, v5.2d, v21.2d, #9
    \\xar v17.2d, v17.2d, v20.2d, #25
    \\xar v27.2d, v27.2d, v11.2d, #23
    \\xar v3.2d, v3.2d, v30.2d, #62
    \\eor v1.8b, v1.8b, v18.8b
    \\bcax v18.16b, v9.16b, v25.16b, v13.16b
    \\bcax v6.16b, v13.16b, v28.16b, v25.16b
    \\bcax v25.16b, v25.16b, v31.16b, v28.16b
    \\bcax v28.16b, v28.16b, v9.16b, v31.16b
    \\bcax v31.16b, v31.16b, v13.16b, v9.16b
    \\bcax v9.16b, v19.16b, v16.16b, v12.16b
    \\bcax v13.16b, v12.16b, v24.16b, v16.16b
    \\bcax v16.16b, v16.16b, v29.16b, v24.16b
    \\bcax v24.16b, v24.16b, v19.16b, v29.16b
    \\bcax v29.16b, v29.16b, v12.16b, v19.16b
    \\bcax v19.16b, v10.16b, v26.16b, v4.16b
    \\bcax v12.16b, v4.16b, v22.16b, v26.16b
    \\bcax v26.16b, v26.16b, v0.16b, v22.16b
    \\bcax v22.16b, v22.16b, v10.16b, v0.16b
    \\bcax v0.16b, v0.16b, v4.16b, v10.16b
    \\bcax v10.16b, v8.16b, v17.16b, v5.16b
    \\bcax v4.16b, v5.16b, v27.16b, v17.16b
    \\bcax v17.16b, v17.16b, v3.16b, v27.16b
    \\bcax v27.16b, v27.16b, v8.16b, v3.16b
    \\bcax v3.16b, v3.16b, v5.16b, v8.16b
    \\eor3 v11.16b, v1.16b, v18.16b, v9.16b
    \\eor3 v30.16b, v14.16b, v6.16b, v13.16b
    \\eor3 v2.16b, v15.16b, v25.16b, v16.16b
    \\eor3 v21.16b, v23.16b, v28.16b, v24.16b
    \\eor3 v20.16b, v7.16b, v31.16b, v29.16b
    \\eor3 v11.16b, v11.16b, v19.16b, v10.16b
    \\eor3 v30.16b, v30.16b, v12.16b, v4.16b
    \\eor3 v2.16b, v2.16b, v26.16b, v17.16b
    \\eor3 v21.16b, v21.16b, v22.16b, v27.16b
    \\eor3 v20.16b, v20.16b, v0.16b, v3.16b
    \\rax1 v5.2d, v11.2d, v2.2d
    \\rax1 v8.2d, v30.2d, v21.2d
    \\rax1 v21.2d, v21.2d, v11.2d
    \\rax1 v11.2d, v20.2d, v30.2d
    \\rax1 v20.2d, v2.2d, v20.2d
    \\xar v6.2d, v6.2d, v5.2d, #20
    \\xar v16.2d, v16.2d, v8.2d, #21
    \\xar v3.2d, v3.2d, v21.2d, #50
    \\xar v31.2d, v31.2d, v21.2d, #44
    \\xar v12.2d, v12.2d, v5.2d, #19
    \\xar v17.2d, v17.2d, v8.2d, #3
    \\eor v1.8b, v1.8b, v11.8b
    \\xar v22.2d, v22.2d, v20.2d, #43
    \\xar v23.2d, v23.2d, v20.2d, #36
    \\xar v9.2d, v9.2d, v11.2d, #61
    \\xar v14.2d, v14.2d, v5.2d, #63
    \\xar v25.2d, v25.2d, v8.2d, #58
    \\xar v24.2d, v24.2d, v20.2d, #39
    \\xar v0.2d, v0.2d, v21.2d, #56
    \\xar v10.2d, v10.2d, v11.2d, #46
    \\bcax v30.16b, v1.16b, v16.16b, v6.16b
    \\bcax v2.16b, v6.16b, v22.16b, v16.16b
    \\bcax v16.16b, v16.16b, v3.16b, v22.16b
    \\bcax v22.16b, v22.16b, v1.16b, v3.16b
    \\bcax v3.16b, v3.16b, v6.16b, v1.16b
    \\ldr d1, [%[rc], #16]
    \\xar v7.2d, v7.2d, v21.2d, #37
    \\xar v18.2d, v18.2d, v11.2d, #28
    \\xar v13.2d, v13.2d, v5.2d, #54
    \\xar v26.2d, v26.2d, v8.2d, #49
    \\xar v27.2d, v27.2d, v20.2d, #8
    \\xar v15.2d, v15.2d, v8.2d, #2
    \\xar v28.2d, v28.2d, v20.2d, #9
    \\xar v29.2d, v29.2d, v21.2d, #25
    \\xar v19.2d, v19.2d, v11.2d, #23
    \\xar v4.2d, v4.2d, v5.2d, #62
    \\eor v30.8b, v30.8b, v1.8b
    \\bcax v1.16b, v23.16b, v9.16b, v31.16b
    \\bcax v6.16b, v31.16b, v12.16b, v9.16b
    \\bcax v9.16b, v9.16b, v17.16b, v12.16b
    \\bcax v12.16b, v12.16b, v23.16b, v17.16b
    \\bcax v17.16b, v17.16b, v31.16b, v23.16b
    \\bcax v23.16b, v14.16b, v24.16b, v25.16b
    \\bcax v31.16b, v25.16b, v0.16b, v24.16b
    \\bcax v24.16b, v24.16b, v10.16b, v0.16b
    \\bcax v0.16b, v0.16b, v14.16b, v10.16b
    \\bcax v10.16b, v10.16b, v25.16b, v14.16b
    \\bcax v14.16b, v7.16b, v13.16b, v18.16b
    \\bcax v25.16b, v18.16b, v26.16b, v13.16b
    \\bcax v13.16b, v13.16b, v27.16b, v26.16b
    \\bcax v26.16b, v26.16b, v7.16b, v27.16b
    \\bcax v27.16b, v27.16b, v18.16b, v7.16b
    \\bcax v7.16b, v15.16b, v29.16b, v28.16b
    \\bcax v18.16b, v28.16b, v19.16b, v29.16b
    \\bcax v29.16b, v29.16b, v4.16b, v19.16b
    \\bcax v19.16b, v19.16b, v15.16b, v4.16b
    \\bcax v4.16b, v4.16b, v28.16b, v15.16b
    \\eor3 v11.16b, v30.16b, v1.16b, v23.16b
    \\eor3 v5.16b, v2.16b, v6.16b, v31.16b
    \\eor3 v8.16b, v16.16b, v9.16b, v24.16b
    \\eor3 v20.16b, v22.16b, v12.16b, v0.16b
    \\eor3 v21.16b, v3.16b, v17.16b, v10.16b
    \\eor3 v11.16b, v11.16b, v14.16b, v7.16b
    \\eor3 v5.16b, v5.16b, v25.16b, v18.16b
    \\eor3 v8.16b, v8.16b, v13.16b, v29.16b
    \\eor3 v20.16b, v20.16b, v26.16b, v19.16b
    \\eor3 v21.16b, v21.16b, v27.16b, v4.16b
    \\rax1 v28.2d, v11.2d, v8.2d
    \\rax1 v15.2d, v5.2d, v20.2d
    \\rax1 v20.2d, v20.2d, v11.2d
    \\rax1 v11.2d, v21.2d, v5.2d
    \\rax1 v21.2d, v8.2d, v21.2d
    \\xar v6.2d, v6.2d, v28.2d, #20
    \\xar v24.2d, v24.2d, v15.2d, #21
    \\xar v4.2d, v4.2d, v20.2d, #50
    \\xar v17.2d, v17.2d, v20.2d, #44
    \\xar v25.2d, v25.2d, v28.2d, #19
    \\xar v29.2d, v29.2d, v15.2d, #3
    \\eor v30.8b, v30.8b, v11.8b
    \\xar v26.2d, v26.2d, v21.2d, #43
    \\xar v22.2d, v22.2d, v21.2d, #36
    \\xar v23.2d, v23.2d, v11.2d, #61
    \\xar v2.2d, v2.2d, v28.2d, #63
    \\xar v9.2d, v9.2d, v15.2d, #58
    \\xar v0.2d, v0.2d, v21.2d, #39
    \\xar v27.2d, v27.2d, v20.2d, #56
    \\xar v7.2d, v7.2d, v11.2d, #46
    \\bcax v5.16b, v30.16b, v24.16b, v6.16b
    \\bcax v8.16b, v6.16b, v26.16b, v24.16b
    \\bcax v24.16b, v24.16b, v4.16b, v26.16b
    \\bcax v26.16b, v26.16b, v30.16b, v4.16b
    \\bcax v4.16b, v4.16b, v6.16b, v30.16b
    \\ldr d30, [%[rc], #24]
    \\xar v3.2d, v3.2d, v20.2d, #37
    \\xar v1.2d, v1.2d, v11.2d, #28
    \\xar v31.2d, v31.2d, v28.2d, #54
    \\xar v13.2d, v13.2d, v15.2d, #49
    \\xar v19.2d, v19.2d, v21.2d, #8
    \\xar v16.2d, v16.2d, v15.2d, #2
    \\xar v12.2d, v12.2d, v21.2d, #9
    \\xar v10.2d, v10.2d, v20.2d, #25
    \\xar v14.2d, v14.2d, v11.2d, #23
    \\xar v18.2d, v18.2d, v28.2d, #62
    \\eor v5.8b, v5.8b, v30.8b
    \\bcax v30.16b, v22.16b, v23.16b, v17.16b
    \\bcax v6.16b, v17.16b, v25.16b, v23.16b
    \\bcax v23.16b, v23.16b, v29.16b, v25.16b
    \\bcax v25.16b, v25.16b, v22.16b, v29.16b
    \\bcax v29.16b, v29.16b, v17.16b, v22.16b
    \\bcax v22.16b, v2.16b, v0.16b, v9.16b
    \\bcax v17.16b, v9.16b, v27.16b, v0.16b
    \\bcax v0.16b, v0.16b, v7.16b, v27.16b
    \\bcax v27.16b, v27.16b, v2.16b, v7.16b
    \\bcax v7.16b, v7.16b, v9.16b, v2.16b
    \\bcax v2.16b, v3.16b, v31.16b, v1.16b
    \\bcax v9.16b, v1.16b, v13.16b, v31.16b
    \\bcax v31.16b, v31.16b, v19.16b, v13.16b
    \\bcax v13.16b, v13.16b, v3.16b, v19.16b
    \\bcax v19.16b, v19.16b, v1.16b, v3.16b
    \\bcax v3.16b, v16.16b, v10.16b, v12.16b
    \\bcax v1.16b, v12.16b, v14.16b, v10.16b
    \\bcax v10.16b, v10.16b, v18.16b, v14.16b
    \\bcax v14.16b, v14.16b, v16.16b, v18.16b
    \\bcax v18.16b, v18.16b, v12.16b, v16.16b
    \\eor3 v11.16b, v5.16b, v30.16b, v22.16b
    \\eor3 v28.16b, v8.16b, v6.16b, v17.16b
    \\eor3 v15.16b, v24.16b, v23.16b, v0.16b
    \\eor3 v21.16b, v26.16b, v25.16b, v27.16b
    \\eor3 v20.16b, v4.16b, v29.16b, v7.16b
    \\eor3 v11.16b, v11.16b, v2.16b, v3.16b
    \\eor3 v28.16b, v28.16b, v9.16b, v1.16b
    \\eor3 v15.16b, v15.16b, v31.16b, v10.16b
    \\eor3 v21.16b, v21.16b, v13.16b, v14.16b
    \\eor3 v20.16b, v20.16b, v19.16b, v18.16b
    \\rax1 v12.2d, v11.2d, v15.2d
    \\rax1 v16.2d, v28.2d, v21.2d
    \\rax1 v21.2d, v21.2d, v11.2d
    \\rax1 v11.2d, v20.2d, v28.2d
    \\rax1 v20.2d, v15.2d, v20.2d
    \\xar v6.2d, v6.2d, v12.2d, #20
    \\xar v0.2d, v0.2d, v16.2d, #21
    \\xar v18.2d, v18.2d, v21.2d, #50
    \\xar v29.2d, v29.2d, v21.2d, #44
    \\xar v9.2d, v9.2d, v12.2d, #19
    \\xar v10.2d, v10.2d, v16.2d, #3
    \\eor v5.8b, v5.8b, v11.8b
    \\xar v13.2d, v13.2d, v20.2d, #43
    \\xar v26.2d, v26.2d, v20.2d, #36
    \\xar v22.2d, v22.2d, v11.2d, #61
    \\xar v8.2d, v8.2d, v12.2d, #63
    \\xar v23.2d, v23.2d, v16.2d, #58
    \\xar v27.2d, v27.2d, v20.2d, #39
    \\xar v19.2d, v19.2d, v21.2d, #56
    \\xar v3.2d, v3.2d, v11.2d, #46
    \\bcax v28.16b, v5.16b, v0.16b, v6.16b
    \\bcax v15.16b, v6.16b, v13.16b, v0.16b
    \\bcax v0.16b, v0.16b, v18.16b, v13.16b
    \\bcax v13.16b, v13.16b, v5.16b, v18.16b
    \\bcax v18.16b, v18.16b, v6.16b, v5.16b
    \\ldr d5, [%[rc], #32]
    \\xar v4.2d, v4.2d, v21.2d, #37
    \\xar v30.2d, v30.2d, v11.2d, #28
    \\xar v17.2d, v17.2d, v12.2d, #54
    \\xar v31.2d, v31.2d, v16.2d, #49
    \\xar v14.2d, v14.2d, v20.2d, #8
    \\xar v24.2d, v24.2d, v16.2d, #2
    \\xar v25.2d, v25.2d, v20.2d, #9
    \\xar v7.2d, v7.2d, v21.2d, #25
    \\xar v2.2d, v2.2d, v11.2d, #23
    \\xar v1.2d, v1.2d, v12.2d, #62
    \\eor v28.8b, v28.8b, v5.8b
    \\bcax v5.16b, v26.16b, v22.16b, v29.16b
    \\bcax v6.16b, v29.16b, v9.16b, v22.16b
    \\bcax v22.16b, v22.16b, v10.16b, v9.16b
    \\bcax v9.16b, v9.16b, v26.16b, v10.16b
    \\bcax v10.16b, v10.16b, v29.16b, v26.16b
    \\bcax v26.16b, v8.16b, v27.16b, v23.16b
    \\bcax v29.16b, v23.16b, v19.16b, v27.16b
    \\bcax v27.16b, v27.16b, v3.16b, v19.16b
    \\bcax v19.16b, v19.16b, v8.16b, v3.16b
    \\bcax v3.16b, v3.16b, v23.16b, v8.16b
    \\bcax v8.16b, v4.16b, v17.16b, v30.16b
    \\bcax v23.16b, v30.16b, v31.16b, v17.16b
    \\bcax v17.16b, v17.16b, v14.16b, v31.16b
    \\bcax v31.16b, v31.16b, v4.16b, v14.16b
    \\bcax v14.16b, v14.16b, v30.16b, v4.16b
    \\bcax v4.16b, v24.16b, v7.16b, v25.16b
    \\bcax v30.16b, v25.16b, v2.16b, v7.16b
    \\bcax v7.16b, v7.16b, v1.16b, v2.16b
    \\bcax v2.16b, v2.16b, v24.16b, v1.16b
    \\bcax v1.16b, v1.16b, v25.16b, v24.16b
    \\eor3 v11.16b, v28.16b, v5.16b, v26.16b
    \\eor3 v12.16b, v15.16b, v6.16b, v29.16b
    \\eor3 v16.16b, v0.16b, v22.16b, v27.16b
    \\eor3 v20.16b, v13.16b, v9.16b, v19.16b
    \\eor3 v21.16b, v18.16b, v10.16b, v3.16b
    \\eor3 v11.16b, v11.16b, v8.16b, v4.16b
    \\eor3 v12.16b, v12.16b, v23.16b, v30.16b
    \\eor3 v16.16b, v16.16b, v17.16b, v7.16b
    \\eor3 v20.16b, v20.16b, v31.16b, v2.16b
    \\eor3 v21.16b, v21.16b, v14.16b, v1.16b
    \\rax1 v25.2d, v11.2d, v16.2d
    \\rax1 v24.2d, v12.2d, v20.2d
    \\rax1 v20.2d, v20.2d, v11.2d
    \\rax1 v11.2d, v21.2d, v12.2d
    \\rax1 v21.2d, v16.2d, v21.2d
    \\xar v6.2d, v6.2d, v25.2d, #20
    \\xar v27.2d, v27.2d, v24.2d, #21
    \\xar v1.2d, v1.2d, v20.2d, #50
    \\xar v10.2d, v10.2d, v20.2d, #44
    \\xar v23.2d, v23.2d, v25.2d, #19
    \\xar v7.2d, v7.2d, v24.2d, #3
    \\eor v28.8b, v28.8b, v11.8b
    \\xar v31.2d, v31.2d, v21.2d, #43
    \\xar v13.2d, v13.2d, v21.2d, #36
    \\xar v26.2d, v26.2d, v11.2d, #61
    \\xar v15.2d, v15.2d, v25.2d, #63
    \\xar v22.2d, v22.2d, v24.2d, #58
    \\xar v19.2d, v19.2d, v21.2d, #39
    \\xar v14.2d, v14.2d, v20.2d, #56
    \\xar v4.2d, v4.2d, v11.2d, #46
    \\bcax v12.16b, v28.16b, v27.16b, v6.16b
    \\bcax v16.16b, v6.16b, v31.16b, v27.16b
    \\bcax v27.16b, v27.16b, v1.16b, v31.16b
    \\bcax v31.16b, v31.16b, v28.16b, v1.16b
    \\bcax v1.16b, v1.16b, v6.16b, v28.16b
    \\ldr d28, [%[rc], #40]
    \\xar v18.2d, v18.2d, v20.2d, #37
    \\xar v5.2d, v5.2d, v11.2d, #28
    \\xar v29.2d, v29.2d, v25.2d, #54
    \\xar v17.2d, v17.2d, v24.2d, #49
    \\xar v2.2d, v2.2d, v21.2d, #8
    \\xar v0.2d, v0.2d, v24.2d, #2
    \\xar v9.2d, v9.2d, v21.2d, #9
    \\xar v3.2d, v3.2d, v20.2d, #25
    \\xar v8.2d, v8.2d, v11.2d, #23
    \\xar v30.2d, v30.2d, v25.2d, #62
    \\eor v12.8b, v12.8b, v28.8b
    \\bcax v28.16b, v13.16b, v26.16b, v10.16b
    \\bcax v6.16b, v10.16b, v23.16b, v26.16b
    \\bcax v26.16b, v26.16b, v7.16b, v23.16b
    \\bcax v23.16b, v23.16b, v13.16b, v7.16b
    \\bcax v7.16b, v7.16b, v10.16b, v13.16b
    \\bcax v13.16b, v15.16b, v19.16b, v22.16b
    \\bcax v10.16b, v22.16b, v14.16b, v19.16b
    \\bcax v19.16b, v19.16b, v4.16b, v14.16b
    \\bcax v14.16b, v14.16b, v15.16b, v4.16b
    \\bcax v4.16b, v4.16b, v22.16b, v15.16b
    \\bcax v15.16b, v18.16b, v29.16b, v5.16b
    \\bcax v22.16b, v5.16b, v17.16b, v29.16b
    \\bcax v29.16b, v29.16b, v2.16b, v17.16b
    \\bcax v17.16b, v17.16b, v18.16b, v2.16b
    \\bcax v2.16b, v2.16b, v5.16b, v18.16b
    \\bcax v18.16b, v0.16b, v3.16b, v9.16b
    \\bcax v5.16b, v9.16b, v8.16b, v3.16b
    \\bcax v3.16b, v3.16b, v30.16b, v8.16b
    \\bcax v8.16b, v8.16b, v0.16b, v30.16b
    \\bcax v30.16b, v30.16b, v9.16b, v0.16b
    \\eor3 v11.16b, v12.16b, v28.16b, v13.16b
    \\eor3 v25.16b, v16.16b, v6.16b, v10.16b
    \\eor3 v24.16b, v27.16b, v26.16b, v19.16b
    \\eor3 v21.16b, v31.16b, v23.16b, v14.16b
    \\eor3 v20.16b, v1.16b, v7.16b, v4.16b
    \\eor3 v11.16b, v11.16b, v15.16b, v18.16b
    \\eor3 v25.16b, v25.16b, v22.16b, v5.16b
    \\eor3 v24.16b, v24.16b, v29.16b, v3.16b
    \\eor3 v21.16b, v21.16b, v17.16b, v8.16b
    \\eor3 v20.16b, v20.16b, v2.16b, v30.16b
    \\rax1 v9.2d, v11.2d, v24.2d
    \\rax1 v0.2d, v25.2d, v21.2d
    \\rax1 v21.2d, v21.2d, v11.2d
    \\rax1 v11.2d, v20.2d, v25.2d
    \\rax1 v20.2d, v24.2d, v20.2d
    \\xar v6.2d, v6.2d, v9.2d, #20
    \\xar v19.2d, v19.2d, v0.2d, #21
    \\xar v30.2d, v30.2d, v21.2d, #50
    \\xar v7.2d, v7.2d, v21.2d, #44
    \\xar v22.2d, v22.2d, v9.2d, #19
    \\xar v3.2d, v3.2d, v0.2d, #3
    \\eor v12.8b, v12.8b, v11.8b
    \\xar v17.2d, v17.2d, v20.2d, #43
    \\xar v31.2d, v31.2d, v20.2d, #36
    \\xar v13.2d, v13.2d, v11.2d, #61
    \\xar v16.2d, v16.2d, v9.2d, #63
    \\xar v26.2d, v26.2d, v0.2d, #58
    \\xar v14.2d, v14.2d, v20.2d, #39
    \\xar v2.2d, v2.2d, v21.2d, #56
    \\xar v18.2d, v18.2d, v11.2d, #46
    \\bcax v25.16b, v12.16b, v19.16b, v6.16b
    \\bcax v24.16b, v6.16b, v17.16b, v19.16b
    \\bcax v19.16b, v19.16b, v30.16b, v17.16b
    \\bcax v17.16b, v17.16b, v12.16b, v30.16b
    \\bcax v30.16b, v30.16b, v6.16b, v12.16b
    \\ldr d12, [%[rc], #48]
    \\xar v1.2d, v1.2d, v21.2d, #37
    \\xar v28.2d, v28.2d, v11.2d, #28
    \\xar v10.2d, v10.2d, v9.2d, #54
    \\xar v29.2d, v29.2d, v0.2d, #49
    \\xar v8.2d, v8.2d, v20.2d, #8
    \\xar v27.2d, v27.2d, v0.2d, #2
    \\xar v23.2d, v23.2d, v20.2d, #9
    \\xar v4.2d, v4.2d, v21.2d, #25
    \\xar v15.2d, v15.2d, v11.2d, #23
    \\xar v5.2d, v5.2d, v9.2d, #62
    \\eor v25.8b, v25.8b, v12.8b
    \\bcax v12.16b, v31.16b, v13.16b, v7.16b
    \\bcax v6.16b, v7.16b, v22.16b, v13.16b
    \\bcax v13.16b, v13.16b, v3.16b, v22.16b
    \\bcax v22.16b, v22.16b, v31.16b, v3.16b
    \\bcax v3.16b, v3.16b, v7.16b, v31.16b
    \\bcax v31.16b, v16.16b, v14.16b, v26.16b
    \\bcax v7.16b, v26.16b, v2.16b, v14.16b
    \\bcax v14.16b, v14.16b, v18.16b, v2.16b
    \\bcax v2.16b, v2.16b, v16.16b, v18.16b
    \\bcax v18.16b, v18.16b, v26.16b, v16.16b
    \\bcax v16.16b, v1.16b, v10.16b, v28.16b
    \\bcax v26.16b, v28.16b, v29.16b, v10.16b
    \\bcax v10.16b, v10.16b, v8.16b, v29.16b
    \\bcax v29.16b, v29.16b, v1.16b, v8.16b
    \\bcax v8.16b, v8.16b, v28.16b, v1.16b
    \\bcax v1.16b, v27.16b, v4.16b, v23.16b
    \\bcax v28.16b, v23.16b, v15.16b, v4.16b
    \\bcax v4.16b, v4.16b, v5.16b, v15.16b
    \\bcax v15.16b, v15.16b, v27.16b, v5.16b
    \\bcax v5.16b, v5.16b, v23.16b, v27.16b
    \\eor3 v11.16b, v25.16b, v12.16b, v31.16b
    \\eor3 v9.16b, v24.16b, v6.16b, v7.16b
    \\eor3 v0.16b, v19.16b, v13.16b, v14.16b
    \\eor3 v20.16b, v17.16b, v22.16b, v2.16b
    \\eor3 v21.16b, v30.16b, v3.16b, v18.16b
    \\eor3 v11.16b, v11.16b, v16.16b, v1.16b
    \\eor3 v9.16b, v9.16b, v26.16b, v28.16b
    \\eor3 v0.16b, v0.16b, v10.16b, v4.16b
    \\eor3 v20.16b, v20.16b, v29.16b, v15.16b
    \\eor3 v21.16b, v21.16b, v8.16b, v5.16b
    \\rax1 v23.2d, v11.2d, v0.2d
    \\rax1 v27.2d, v9.2d, v20.2d
    \\rax1 v20.2d, v20.2d, v11.2d
    \\rax1 v11.2d, v21.2d, v9.2d
    \\rax1 v21.2d, v0.2d, v21.2d
    \\xar v6.2d, v6.2d, v23.2d, #20
    \\xar v14.2d, v14.2d, v27.2d, #21
    \\xar v5.2d, v5.2d, v20.2d, #50
    \\xar v3.2d, v3.2d, v20.2d, #44
    \\xar v26.2d, v26.2d, v23.2d, #19
    \\xar v4.2d, v4.2d, v27.2d, #3
    \\eor v25.8b, v25.8b, v11.8b
    \\xar v29.2d, v29.2d, v21.2d, #43
    \\xar v17.2d, v17.2d, v21.2d, #36
    \\xar v31.2d, v31.2d, v11.2d, #61
    \\xar v24.2d, v24.2d, v23.2d, #63
    \\xar v13.2d, v13.2d, v27.2d, #58
    \\xar v2.2d, v2.2d, v21.2d, #39
    \\xar v8.2d, v8.2d, v20.2d, #56
    \\xar v1.2d, v1.2d, v11.2d, #46
    \\bcax v9.16b, v25.16b, v14.16b, v6.16b
    \\bcax v0.16b, v6.16b, v29.16b, v14.16b
    \\bcax v14.16b, v14.16b, v5.16b, v29.16b
    \\bcax v29.16b, v29.16b, v25.16b, v5.16b
    \\bcax v5.16b, v5.16b, v6.16b, v25.16b
    \\ldr d25, [%[rc], #56]
    \\xar v30.2d, v30.2d, v20.2d, #37
    \\xar v12.2d, v12.2d, v11.2d, #28
    \\xar v7.2d, v7.2d, v23.2d, #54
    \\xar v10.2d, v10.2d, v27.2d, #49
    \\xar v15.2d, v15.2d, v21.2d, #8
    \\xar v19.2d, v19.2d, v27.2d, #2
    \\xar v22.2d, v22.2d, v21.2d, #9
    \\xar v18.2d, v18.2d, v20.2d, #25
    \\xar v16.2d, v16.2d, v11.2d, #23
    \\xar v28.2d, v28.2d, v23.2d, #62
    \\eor v9.8b, v9.8b, v25.8b
    \\bcax v25.16b, v17.16b, v31.16b, v3.16b
    \\bcax v6.16b, v3.16b, v26.16b, v31.16b
    \\bcax v31.16b, v31.16b, v4.16b, v26.16b
    \\bcax v26.16b, v26.16b, v17.16b, v4.16b
    \\bcax v4.16b, v4.16b, v3.16b, v17.16b
    \\bcax v17.16b, v24.16b, v2.16b, v13.16b
    \\bcax v3.16b, v13.16b, v8.16b, v2.16b
    \\bcax v2.16b, v2.16b, v1.16b, v8.16b
    \\bcax v8.16b, v8.16b, v24.16b, v1.16b
    \\bcax v1.16b, v1.16b, v13.16b, v24.16b
    \\bcax v24.16b, v30.16b, v7.16b, v12.16b
    \\bcax v13.16b, v12.16b, v10.16b, v7.16b
    \\bcax v7.16b, v7.16b, v15.16b, v10.16b
    \\bcax v10.16b, v10.16b, v30.16b, v15.16b
    \\bcax v15.16b, v15.16b, v12.16b, v30.16b
    \\bcax v30.16b, v19.16b, v18.16b, v22.16b
    \\bcax v12.16b, v22.16b, v16.16b, v18.16b
    \\bcax v18.16b, v18.16b, v28.16b, v16.16b
    \\bcax v16.16b, v16.16b, v19.16b, v28.16b
    \\bcax v28.16b, v28.16b, v22.16b, v19.16b
    \\eor3 v11.16b, v9.16b, v25.16b, v17.16b
    \\eor3 v23.16b, v0.16b, v6.16b, v3.16b
    \\eor3 v27.16b, v14.16b, v31.16b, v2.16b
    \\eor3 v21.16b, v29.16b, v26.16b, v8.16b
    \\eor3 v20.16b, v5.16b, v4.16b, v1.16b
    \\eor3 v11.16b, v11.16b, v24.16b, v30.16b
    \\eor3 v23.16b, v23.16b, v13.16b, v12.16b
    \\eor3 v27.16b, v27.16b, v7.16b, v18.16b
    \\eor3 v21.16b, v21.16b, v10.16b, v16.16b
    \\eor3 v20.16b, v20.16b, v15.16b, v28.16b
    \\rax1 v22.2d, v11.2d, v27.2d
    \\rax1 v19.2d, v23.2d, v21.2d
    \\rax1 v21.2d, v21.2d, v11.2d
    \\rax1 v11.2d, v20.2d, v23.2d
    \\rax1 v20.2d, v27.2d, v20.2d
    \\xar v6.2d, v6.2d, v22.2d, #20
    \\xar v2.2d, v2.2d, v19.2d, #21
    \\xar v28.2d, v28.2d, v21.2d, #50
    \\xar v4.2d, v4.2d, v21.2d, #44
    \\xar v13.2d, v13.2d, v22.2d, #19
    \\xar v18.2d, v18.2d, v19.2d, #3
    \\eor v9.8b, v9.8b, v11.8b
    \\xar v10.2d, v10.2d, v20.2d, #43
    \\xar v29.2d, v29.2d, v20.2d, #36
    \\xar v17.2d, v17.2d, v11.2d, #61
    \\xar v0.2d, v0.2d, v22.2d, #63
    \\xar v31.2d, v31.2d, v19.2d, #58
    \\xar v8.2d, v8.2d, v20.2d, #39
    \\xar v15.2d, v15.2d, v21.2d, #56
    \\xar v30.2d, v30.2d, v11.2d, #46
    \\bcax v23.16b, v9.16b, v2.16b, v6.16b
    \\bcax v27.16b, v6.16b, v10.16b, v2.16b
    \\bcax v2.16b, v2.16b, v28.16b, v10.16b
    \\bcax v10.16b, v10.16b, v9.16b, v28.16b
    \\bcax v28.16b, v28.16b, v6.16b, v9.16b
    \\ldr d9, [%[rc], #64]
    \\xar v5.2d, v5.2d, v21.2d, #37
    \\xar v25.2d, v25.2d, v11.2d, #28
    \\xar v3.2d, v3.2d, v22.2d, #54
    \\xar v7.2d, v7.2d, v19.2d, #49
    \\xar v16.2d, v16.2d, v20.2d, #8
    \\xar v14.2d, v14.2d, v19.2d, #2
    \\xar v26.2d, v26.2d, v20.2d, #9
    \\xar v1.2d, v1.2d, v21.2d, #25
    \\xar v24.2d, v24.2d, v11.2d, #23
    \\xar v12.2d, v12.2d, v22.2d, #62
    \\eor v23.8b, v23.8b, v9.8b
    \\bcax v9.16b, v29.16b, v17.16b, v4.16b
    \\bcax v6.16b, v4.16b, v13.16b, v17.16b
    \\bcax v17.16b, v17.16b, v18.16b, v13.16b
    \\bcax v13.16b, v13.16b, v29.16b, v18.16b
    \\bcax v18.16b, v18.16b, v4.16b, v29.16b
    \\bcax v29.16b, v0.16b, v8.16b, v31.16b
    \\bcax v4.16b, v31.16b, v15.16b, v8.16b
    \\bcax v8.16b, v8.16b, v30.16b, v15.16b
    \\bcax v15.16b, v15.16b, v0.16b, v30.16b
    \\bcax v30.16b, v30.16b, v31.16b, v0.16b
    \\bcax v0.16b, v5.16b, v3.16b, v25.16b
    \\bcax v31.16b, v25.16b, v7.16b, v3.16b
    \\bcax v3.16b, v3.16b, v16.16b, v7.16b
    \\bcax v7.16b, v7.16b, v5.16b, v16.16b
    \\bcax v16.16b, v16.16b, v25.16b, v5.16b
    \\bcax v5.16b, v14.16b, v1.16b, v26.16b
    \\bcax v25.16b, v26.16b, v24.16b, v1.16b
    \\bcax v1.16b, v1.16b, v12.16b, v24.16b
    \\bcax v24.16b, v24.16b, v14.16b, v12.16b
    \\bcax v12.16b, v12.16b, v26.16b, v14.16b
    \\eor3 v11.16b, v23.16b, v9.16b, v29.16b
    \\eor3 v22.16b, v27.16b, v6.16b, v4.16b
    \\eor3 v19.16b, v2.16b, v17.16b, v8.16b
    \\eor3 v20.16b, v10.16b, v13.16b, v15.16b
    \\eor3 v21.16b, v28.16b, v18.16b, v30.16b
    \\eor3 v11.16b, v11.16b, v0.16b, v5.16b
    \\eor3 v22.16b, v22.16b, v31.16b, v25.16b
    \\eor3 v19.16b, v19.16b, v3.16b, v1.16b
    \\eor3 v20.16b, v20.16b, v7.16b, v24.16b
    \\eor3 v21.16b, v21.16b, v16.16b, v12.16b
    \\rax1 v26.2d, v11.2d, v19.2d
    \\rax1 v14.2d, v22.2d, v20.2d
    \\rax1 v20.2d, v20.2d, v11.2d
    \\rax1 v11.2d, v21.2d, v22.2d
    \\rax1 v21.2d, v19.2d, v21.2d
    \\xar v6.2d, v6.2d, v26.2d, #20
    \\xar v8.2d, v8.2d, v14.2d, #21
    \\xar v12.2d, v12.2d, v20.2d, #50
    \\xar v18.2d, v18.2d, v20.2d, #44
    \\xar v31.2d, v31.2d, v26.2d, #19
    \\xar v1.2d, v1.2d, v14.2d, #3
    \\eor v23.8b, v23.8b, v11.8b
    \\xar v7.2d, v7.2d, v21.2d, #43
    \\xar v10.2d, v10.2d, v21.2d, #36
    \\xar v29.2d, v29.2d, v11.2d, #61
    \\xar v27.2d, v27.2d, v26.2d, #63
    \\xar v17.2d, v17.2d, v14.2d, #58
    \\xar v15.2d, v15.2d, v21.2d, #39
    \\xar v16.2d, v16.2d, v20.2d, #56
    \\xar v5.2d, v5.2d, v11.2d, #46
    \\bcax v22.16b, v23.16b, v8.16b, v6.16b
    \\bcax v19.16b, v6.16b, v7.16b, v8.16b
    \\bcax v8.16b, v8.16b, v12.16b, v7.16b
    \\bcax v7.16b, v7.16b, v23.16b, v12.16b
    \\bcax v12.16b, v12.16b, v6.16b, v23.16b
    \\ldr d23, [%[rc], #72]
    \\xar v28.2d, v28.2d, v20.2d, #37
    \\xar v9.2d, v9.2d, v11.2d, #28
    \\xar v4.2d, v4.2d, v26.2d, #54
    \\xar v3.2d, v3.2d, v14.2d, #49
    \\xar v24.2d, v24.2d, v21.2d, #8
    \\xar v2.2d, v2.2d, v14.2d, #2
    \\xar v13.2d, v13.2d, v21.2d, #9
    \\xar v30.2d, v30.2d, v20.2d, #25
    \\xar v0.2d, v0.2d, v11.2d, #23
    \\xar v25.2d, v25.2d, v26.2d, #62
    \\eor v22.8b, v22.8b, v23.8b
    \\bcax v23.16b, v10.16b, v29.16b, v18.16b
    \\bcax v6.16b, v18.16b, v31.16b, v29.16b
    \\bcax v29.16b, v29.16b, v1.16b, v31.16b
    \\bcax v31.16b, v31.16b, v10.16b, v1.16b
    \\bcax v1.16b, v1.16b, v18.16b, v10.16b
    \\bcax v10.16b, v27.16b, v15.16b, v17.16b
    \\bcax v18.16b, v17.16b, v16.16b, v15.16b
    \\bcax v15.16b, v15.16b, v5.16b, v16.16b
    \\bcax v16.16b, v16.16b, v27.16b, v5.16b
    \\bcax v5.16b, v5.16b, v17.16b, v27.16b
    \\bcax v27.16b, v28.16b, v4.16b, v9.16b
    \\bcax v17.16b, v9.16b, v3.16b, v4.16b
    \\bcax v4.16b, v4.16b, v24.16b, v3.16b
    \\bcax v3.16b, v3.16b, v28.16b, v24.16b
    \\bcax v24.16b, v24.16b, v9.16b, v28.16b
    \\bcax v28.16b, v2.16b, v30.16b, v13.16b
    \\bcax v9.16b, v13.16b, v0.16b, v30.16b
    \\bcax v30.16b, v30.16b, v25.16b, v0.16b
    \\bcax v0.16b, v0.16b, v2.16b, v25.16b
    \\bcax v25.16b, v25.16b, v13.16b, v2.16b
    \\eor3 v11.16b, v22.16b, v23.16b, v10.16b
    \\eor3 v26.16b, v19.16b, v6.16b, v18.16b
    \\eor3 v14.16b, v8.16b, v29.16b, v15.16b
    \\eor3 v21.16b, v7.16b, v31.16b, v16.16b
    \\eor3 v20.16b, v12.16b, v1.16b, v5.16b
    \\eor3 v11.16b, v11.16b, v27.16b, v28.16b
    \\eor3 v26.16b, v26.16b, v17.16b, v9.16b
    \\eor3 v14.16b, v14.16b, v4.16b, v30.16b
    \\eor3 v21.16b, v21.16b, v3.16b, v0.16b
    \\eor3 v20.16b, v20.16b, v24.16b, v25.16b
    \\rax1 v13.2d, v11.2d, v14.2d
    \\rax1 v2.2d, v26.2d, v21.2d
    \\rax1 v21.2d, v21.2d, v11.2d
    \\rax1 v11.2d, v20.2d, v26.2d
    \\rax1 v20.2d, v14.2d, v20.2d
    \\xar v6.2d, v6.2d, v13.2d, #20
    \\xar v15.2d, v15.2d, v2.2d, #21
    \\xar v25.2d, v25.2d, v21.2d, #50
    \\xar v1.2d, v1.2d, v21.2d, #44
    \\xar v17.2d, v17.2d, v13.2d, #19
    \\xar v30.2d, v30.2d, v2.2d, #3
    \\eor v22.8b, v22.8b, v11.8b
    \\xar v3.2d, v3.2d, v20.2d, #43
    \\xar v7.2d, v7.2d, v20.2d, #36
    \\xar v10.2d, v10.2d, v11.2d, #61
    \\xar v19.2d, v19.2d, v13.2d, #63
    \\xar v29.2d, v29.2d, v2.2d, #58
    \\xar v16.2d, v16.2d, v20.2d, #39
    \\xar v24.2d, v24.2d, v21.2d, #56
    \\xar v28.2d, v28.2d, v11.2d, #46
    \\bcax v26.16b, v22.16b, v15.16b, v6.16b
    \\bcax v14.16b, v6.16b, v3.16b, v15.16b
    \\bcax v15.16b, v15.16b, v25.16b, v3.16b
    \\bcax v3.16b, v3.16b, v22.16b, v25.16b
    \\bcax v25.16b, v25.16b, v6.16b, v22.16b
    \\ldr d22, [%[rc], #80]
    \\xar v12.2d, v12.2d, v21.2d, #37
    \\xar v23.2d, v23.2d, v11.2d, #28
    \\xar v18.2d, v18.2d, v13.2d, #54
    \\xar v4.2d, v4.2d, v2.2d, #49
    \\xar v0.2d, v0.2d, v20.2d, #8
    \\xar v8.2d, v8.2d, v2.2d, #2
    \\xar v31.2d, v31.2d, v20.2d, #9
    \\xar v5.2d, v5.2d, v21.2d, #25
    \\xar v27.2d, v27.2d, v11.2d, #23
    \\xar v9.2d, v9.2d, v13.2d, #62
    \\eor v26.8b, v26.8b, v22.8b
    \\bcax v22.16b, v7.16b, v10.16b, v1.16b
    \\bcax v6.16b, v1.16b, v17.16b, v10.16b
    \\bcax v10.16b, v10.16b, v30.16b, v17.16b
    \\bcax v17.16b, v17.16b, v7.16b, v30.16b
    \\bcax v30.16b, v30.16b, v1.16b, v7.16b
    \\bcax v7.16b, v19.16b, v16.16b, v29.16b
    \\bcax v1.16b, v29.16b, v24.16b, v16.16b
    \\bcax v16.16b, v16.16b, v28.16b, v24.16b
    \\bcax v24.16b, v24.16b, v19.16b, v28.16b
    \\bcax v28.16b, v28.16b, v29.16b, v19.16b
    \\bcax v19.16b, v12.16b, v18.16b, v23.16b
    \\bcax v29.16b, v23.16b, v4.16b, v18.16b
    \\bcax v18.16b, v18.16b, v0.16b, v4.16b
    \\bcax v4.16b, v4.16b, v12.16b, v0.16b
    \\bcax v0.16b, v0.16b, v23.16b, v12.16b
    \\bcax v12.16b, v8.16b, v5.16b, v31.16b
    \\bcax v23.16b, v31.16b, v27.16b, v5.16b
    \\bcax v5.16b, v5.16b, v9.16b, v27.16b
    \\bcax v27.16b, v27.16b, v8.16b, v9.16b
    \\bcax v9.16b, v9.16b, v31.16b, v8.16b
    \\eor3 v11.16b, v26.16b, v22.16b, v7.16b
    \\eor3 v13.16b, v14.16b, v6.16b, v1.16b
    \\eor3 v2.16b, v15.16b, v10.16b, v16.16b
    \\eor3 v20.16b, v3.16b, v17.16b, v24.16b
    \\eor3 v21.16b, v25.16b, v30.16b, v28.16b
    \\eor3 v11.16b, v11.16b, v19.16b, v12.16b
    \\eor3 v13.16b, v13.16b, v29.16b, v23.16b
    \\eor3 v2.16b, v2.16b, v18.16b, v5.16b
    \\eor3 v20.16b, v20.16b, v4.16b, v27.16b
    \\eor3 v21.16b, v21.16b, v0.16b, v9.16b
    \\rax1 v31.2d, v11.2d, v2.2d
    \\rax1 v8.2d, v13.2d, v20.2d
    \\rax1 v20.2d, v20.2d, v11.2d
    \\rax1 v11.2d, v21.2d, v13.2d
    \\rax1 v21.2d, v2.2d, v21.2d
    \\xar v6.2d, v6.2d, v31.2d, #20
    \\xar v16.2d, v16.2d, v8.2d, #21
    \\xar v9.2d, v9.2d, v20.2d, #50
    \\xar v30.2d, v30.2d, v20.2d, #44
    \\xar v29.2d, v29.2d, v31.2d, #19
    \\xar v5.2d, v5.2d, v8.2d, #3
    \\eor v26.8b, v26.8b, v11.8b
    \\xar v4.2d, v4.2d, v21.2d, #43
    \\xar v3.2d, v3.2d, v21.2d, #36
    \\xar v7.2d, v7.2d, v11.2d, #61
    \\xar v14.2d, v14.2d, v31.2d, #63
    \\xar v10.2d, v10.2d, v8.2d, #58
    \\xar v24.2d, v24.2d, v21.2d, #39
    \\xar v0.2d, v0.2d, v20.2d, #56
    \\xar v12.2d, v12.2d, v11.2d, #46
    \\bcax v13.16b, v26.16b, v16.16b, v6.16b
    \\bcax v2.16b, v6.16b, v4.16b, v16.16b
    \\bcax v16.16b, v16.16b, v9.16b, v4.16b
    \\bcax v4.16b, v4.16b, v26.16b, v9.16b
    \\bcax v9.16b, v9.16b, v6.16b, v26.16b
    \\ldr d26, [%[rc], #88]
    \\xar v25.2d, v25.2d, v20.2d, #37
    \\xar v22.2d, v22.2d, v11.2d, #28
    \\xar v1.2d, v1.2d, v31.2d, #54
    \\xar v18.2d, v18.2d, v8.2d, #49
    \\xar v27.2d, v27.2d, v21.2d, #8
    \\xar v15.2d, v15.2d, v8.2d, #2
    \\xar v17.2d, v17.2d, v21.2d, #9
    \\xar v28.2d, v28.2d, v20.2d, #25
    \\xar v19.2d, v19.2d, v11.2d, #23
    \\xar v23.2d, v23.2d, v31.2d, #62
    \\eor v13.8b, v13.8b, v26.8b
    \\bcax v26.16b, v3.16b, v7.16b, v30.16b
    \\bcax v6.16b, v30.16b, v29.16b, v7.16b
    \\bcax v7.16b, v7.16b, v5.16b, v29.16b
    \\bcax v29.16b, v29.16b, v3.16b, v5.16b
    \\bcax v5.16b, v5.16b, v30.16b, v3.16b
    \\bcax v3.16b, v14.16b, v24.16b, v10.16b
    \\bcax v30.16b, v10.16b, v0.16b, v24.16b
    \\bcax v24.16b, v24.16b, v12.16b, v0.16b
    \\bcax v0.16b, v0.16b, v14.16b, v12.16b
    \\bcax v12.16b, v12.16b, v10.16b, v14.16b
    \\bcax v14.16b, v25.16b, v1.16b, v22.16b
    \\bcax v10.16b, v22.16b, v18.16b, v1.16b
    \\bcax v1.16b, v1.16b, v27.16b, v18.16b
    \\bcax v18.16b, v18.16b, v25.16b, v27.16b
    \\bcax v27.16b, v27.16b, v22.16b, v25.16b
    \\bcax v25.16b, v15.16b, v28.16b, v17.16b
    \\bcax v22.16b, v17.16b, v19.16b, v28.16b
    \\bcax v28.16b, v28.16b, v23.16b, v19.16b
    \\bcax v19.16b, v19.16b, v15.16b, v23.16b
    \\bcax v23.16b, v23.16b, v17.16b, v15.16b
    \\eor3 v11.16b, v13.16b, v26.16b, v3.16b
    \\eor3 v31.16b, v2.16b, v6.16b, v30.16b
    \\eor3 v8.16b, v16.16b, v7.16b, v24.16b
    \\eor3 v21.16b, v4.16b, v29.16b, v0.16b
    \\eor3 v20.16b, v9.16b, v5.16b, v12.16b
    \\eor3 v11.16b, v11.16b, v14.16b, v25.16b
    \\eor3 v31.16b, v31.16b, v10.16b, v22.16b
    \\eor3 v8.16b, v8.16b, v1.16b, v28.16b
    \\eor3 v21.16b, v21.16b, v18.16b, v19.16b
    \\eor3 v20.16b, v20.16b, v27.16b, v23.16b
    \\rax1 v17.2d, v11.2d, v8.2d
    \\rax1 v15.2d, v31.2d, v21.2d
    \\rax1 v21.2d, v21.2d, v11.2d
    \\rax1 v11.2d, v20.2d, v31.2d
    \\rax1 v20.2d, v8.2d, v20.2d
    \\xar v6.2d, v6.2d, v17.2d, #20
    \\xar v24.2d, v24.2d, v15.2d, #21
    \\xar v23.2d, v23.2d, v21.2d, #50
    \\xar v5.2d, v5.2d, v21.2d, #44
    \\xar v10.2d, v10.2d, v17.2d, #19
    \\xar v28.2d, v28.2d, v15.2d, #3
    \\eor v13.8b, v13.8b, v11.8b
    \\xar v18.2d, v18.2d, v20.2d, #43
    \\xar v4.2d, v4.2d, v20.2d, #36
    \\xar v3.2d, v3.2d, v11.2d, #61
    \\xar v2.2d, v2.2d, v17.2d, #63
    \\xar v7.2d, v7.2d, v15.2d, #58
    \\xar v0.2d, v0.2d, v20.2d, #39
    \\xar v27.2d, v27.2d, v21.2d, #56
    \\xar v25.2d, v25.2d, v11.2d, #46
    \\bcax v31.16b, v13.16b, v24.16b, v6.16b
    \\bcax v8.16b, v6.16b, v18.16b, v24.16b
    \\bcax v24.16b, v24.16b, v23.16b, v18.16b
    \\bcax v18.16b, v18.16b, v13.16b, v23.16b
    \\bcax v23.16b, v23.16b, v6.16b, v13.16b
    \\ldr d13, [%[rc], #96]
    \\xar v9.2d, v9.2d, v21.2d, #37
    \\xar v26.2d, v26.2d, v11.2d, #28
    \\xar v30.2d, v30.2d, v17.2d, #54
    \\xar v1.2d, v1.2d, v15.2d, #49
    \\xar v19.2d, v19.2d, v20.2d, #8
    \\xar v16.2d, v16.2d, v15.2d, #2
    \\xar v29.2d, v29.2d, v20.2d, #9
    \\xar v12.2d, v12.2d, v21.2d, #25
    \\xar v14.2d, v14.2d, v11.2d, #23
    \\xar v22.2d, v22.2d, v17.2d, #62
    \\eor v31.8b, v31.8b, v13.8b
    \\bcax v13.16b, v4.16b, v3.16b, v5.16b
    \\bcax v6.16b, v5.16b, v10.16b, v3.16b
    \\bcax v3.16b, v3.16b, v28.16b, v10.16b
    \\bcax v10.16b, v10.16b, v4.16b, v28.16b
    \\bcax v28.16b, v28.16b, v5.16b, v4.16b
    \\bcax v4.16b, v2.16b, v0.16b, v7.16b
    \\bcax v5.16b, v7.16b, v27.16b, v0.16b
    \\bcax v0.16b, v0.16b, v25.16b, v27.16b
    \\bcax v27.16b, v27.16b, v2.16b, v25.16b
    \\bcax v25.16b, v25.16b, v7.16b, v2.16b
    \\bcax v2.16b, v9.16b, v30.16b, v26.16b
    \\bcax v7.16b, v26.16b, v1.16b, v30.16b
    \\bcax v30.16b, v30.16b, v19.16b, v1.16b
    \\bcax v1.16b, v1.16b, v9.16b, v19.16b
    \\bcax v19.16b, v19.16b, v26.16b, v9.16b
    \\bcax v9.16b, v16.16b, v12.16b, v29.16b
    \\bcax v26.16b, v29.16b, v14.16b, v12.16b
    \\bcax v12.16b, v12.16b, v22.16b, v14.16b
    \\bcax v14.16b, v14.16b, v16.16b, v22.16b
    \\bcax v22.16b, v22.16b, v29.16b, v16.16b
    \\eor3 v11.16b, v31.16b, v13.16b, v4.16b
    \\eor3 v17.16b, v8.16b, v6.16b, v5.16b
    \\eor3 v15.16b, v24.16b, v3.16b, v0.16b
    \\eor3 v20.16b, v18.16b, v10.16b, v27.16b
    \\eor3 v21.16b, v23.16b, v28.16b, v25.16b
    \\eor3 v11.16b, v11.16b, v2.16b, v9.16b
    \\eor3 v17.16b, v17.16b, v7.16b, v26.16b
    \\eor3 v15.16b, v15.16b, v30.16b, v12.16b
    \\eor3 v20.16b, v20.16b, v1.16b, v14.16b
    \\eor3 v21.16b, v21.16b, v19.16b, v22.16b
    \\rax1 v29.2d, v11.2d, v15.2d
    \\rax1 v16.2d, v17.2d, v20.2d
    \\rax1 v20.2d, v20.2d, v11.2d
    \\rax1 v11.2d, v21.2d, v17.2d
    \\rax1 v21.2d, v15.2d, v21.2d
    \\xar v6.2d, v6.2d, v29.2d, #20
    \\xar v0.2d, v0.2d, v16.2d, #21
    \\xar v22.2d, v22.2d, v20.2d, #50
    \\xar v28.2d, v28.2d, v20.2d, #44
    \\xar v7.2d, v7.2d, v29.2d, #19
    \\xar v12.2d, v12.2d, v16.2d, #3
    \\eor v31.8b, v31.8b, v11.8b
    \\xar v1.2d, v1.2d, v21.2d, #43
    \\xar v18.2d, v18.2d, v21.2d, #36
    \\xar v4.2d, v4.2d, v11.2d, #61
    \\xar v8.2d, v8.2d, v29.2d, #63
    \\xar v3.2d, v3.2d, v16.2d, #58
    \\xar v27.2d, v27.2d, v21.2d, #39
    \\xar v19.2d, v19.2d, v20.2d, #56
    \\xar v9.2d, v9.2d, v11.2d, #46
    \\bcax v17.16b, v31.16b, v0.16b, v6.16b
    \\bcax v15.16b, v6.16b, v1.16b, v0.16b
    \\bcax v0.16b, v0.16b, v22.16b, v1.16b
    \\bcax v1.16b, v1.16b, v31.16b, v22.16b
    \\bcax v22.16b, v22.16b, v6.16b, v31.16b
    \\ldr d31, [%[rc], #104]
    \\xar v23.2d, v23.2d, v20.2d, #37
    \\xar v13.2d, v13.2d, v11.2d, #28
    \\xar v5.2d, v5.2d, v29.2d, #54
    \\xar v30.2d, v30.2d, v16.2d, #49
    \\xar v14.2d, v14.2d, v21.2d, #8
    \\xar v24.2d, v24.2d, v16.2d, #2
    \\xar v10.2d, v10.2d, v21.2d, #9
    \\xar v25.2d, v25.2d, v20.2d, #25
    \\xar v2.2d, v2.2d, v11.2d, #23
    \\xar v26.2d, v26.2d, v29.2d, #62
    \\eor v17.8b, v17.8b, v31.8b
    \\bcax v31.16b, v18.16b, v4.16b, v28.16b
    \\bcax v6.16b, v28.16b, v7.16b, v4.16b
    \\bcax v4.16b, v4.16b, v12.16b, v7.16b
    \\bcax v7.16b, v7.16b, v18.16b, v12.16b
    \\bcax v12.16b, v12.16b, v28.16b, v18.16b
    \\bcax v18.16b, v8.16b, v27.16b, v3.16b
    \\bcax v28.16b, v3.16b, v19.16b, v27.16b
    \\bcax v27.16b, v27.16b, v9.16b, v19.16b
    \\bcax v19.16b, v19.16b, v8.16b, v9.16b
    \\bcax v9.16b, v9.16b, v3.16b, v8.16b
    \\bcax v8.16b, v23.16b, v5.16b, v13.16b
    \\bcax v3.16b, v13.16b, v30.16b, v5.16b
    \\bcax v5.16b, v5.16b, v14.16b, v30.16b
    \\bcax v30.16b, v30.16b, v23.16b, v14.16b
    \\bcax v14.16b, v14.16b, v13.16b, v23.16b
    \\bcax v23.16b, v24.16b, v25.16b, v10.16b
    \\bcax v13.16b, v10.16b, v2.16b, v25.16b
    \\bcax v25.16b, v25.16b, v26.16b, v2.16b
    \\bcax v2.16b, v2.16b, v24.16b, v26.16b
    \\bcax v26.16b, v26.16b, v10.16b, v24.16b
    \\eor3 v11.16b, v17.16b, v31.16b, v18.16b
    \\eor3 v29.16b, v15.16b, v6.16b, v28.16b
    \\eor3 v16.16b, v0.16b, v4.16b, v27.16b
    \\eor3 v21.16b, v1.16b, v7.16b, v19.16b
    \\eor3 v20.16b, v22.16b, v12.16b, v9.16b
    \\eor3 v11.16b, v11.16b, v8.16b, v23.16b
    \\eor3 v29.16b, v29.16b, v3.16b, v13.16b
    \\eor3 v16.16b, v16.16b, v5.16b, v25.16b
    \\eor3 v21.16b, v21.16b, v30.16b, v2.16b
    \\eor3 v20.16b, v20.16b, v14.16b, v26.16b
    \\rax1 v10.2d, v11.2d, v16.2d
    \\rax1 v24.2d, v29.2d, v21.2d
    \\rax1 v21.2d, v21.2d, v11.2d
    \\rax1 v11.2d, v20.2d, v29.2d
    \\rax1 v20.2d, v16.2d, v20.2d
    \\xar v6.2d, v6.2d, v10.2d, #20
    \\xar v27.2d, v27.2d, v24.2d, #21
    \\xar v26.2d, v26.2d, v21.2d, #50
    \\xar v12.2d, v12.2d, v21.2d, #44
    \\xar v3.2d, v3.2d, v10.2d, #19
    \\xar v25.2d, v25.2d, v24.2d, #3
    \\eor v17.8b, v17.8b, v11.8b
    \\xar v30.2d, v30.2d, v20.2d, #43
    \\xar v1.2d, v1.2d, v20.2d, #36
    \\xar v18.2d, v18.2d, v11.2d, #61
    \\xar v15.2d, v15.2d, v10.2d, #63
    \\xar v4.2d, v4.2d, v24.2d, #58
    \\xar v19.2d, v19.2d, v20.2d, #39
    \\xar v14.2d, v14.2d, v21.2d, #56
    \\xar v23.2d, v23.2d, v11.2d, #46
    \\bcax v29.16b, v17.16b, v27.16b, v6.16b
    \\bcax v16.16b, v6.16b, v30.16b, v27.16b
    \\bcax v27.16b, v27.16b, v26.16b, v30.16b
    \\bcax v30.16b, v30.16b, v17.16b, v26.16b
    \\bcax v26.16b, v26.16b, v6.16b, v17.16b
    \\ldr d17, [%[rc], #112]
    \\xar v22.2d, v22.2d, v21.2d, #37
    \\xar v31.2d, v31.2d, v11.2d, #28
    \\xar v28.2d, v28.2d, v10.2d, #54
    \\xar v5.2d, v5.2d, v24.2d, #49
    \\xar v2.2d, v2.2d, v20.2d, #8
    \\xar v0.2d, v0.2d, v24.2d, #2
    \\xar v7.2d, v7.2d, v20.2d, #9
    \\xar v9.2d, v9.2d, v21.2d, #25
    \\xar v8.2d, v8.2d, v11.2d, #23
    \\xar v13.2d, v13.2d, v10.2d, #62
    \\eor v29.8b, v29.8b, v17.8b
    \\bcax v17.16b, v1.16b, v18.16b, v12.16b
    \\bcax v6.16b, v12.16b, v3.16b, v18.16b
    \\bcax v18.16b, v18.16b, v25.16b, v3.16b
    \\bcax v3.16b, v3.16b, v1.16b, v25.16b
    \\bcax v25.16b, v25.16b, v12.16b, v1.16b
    \\bcax v1.16b, v15.16b, v19.16b, v4.16b
    \\bcax v12.16b, v4.16b, v14.16b, v19.16b
    \\bcax v19.16b, v19.16b, v23.16b, v14.16b
    \\bcax v14.16b, v14.16b, v15.16b, v23.16b
    \\bcax v23.16b, v23.16b, v4.16b, v15.16b
    \\bcax v15.16b, v22.16b, v28.16b, v31.16b
    \\bcax v4.16b, v31.16b, v5.16b, v28.16b
    \\bcax v28.16b, v28.16b, v2.16b, v5.16b
    \\bcax v5.16b, v5.16b, v22.16b, v2.16b
    \\bcax v2.16b, v2.16b, v31.16b, v22.16b
    \\bcax v22.16b, v0.16b, v9.16b, v7.16b
    \\bcax v31.16b, v7.16b, v8.16b, v9.16b
    \\bcax v9.16b, v9.16b, v13.16b, v8.16b
    \\bcax v8.16b, v8.16b, v0.16b, v13.16b
    \\bcax v13.16b, v13.16b, v7.16b, v0.16b
    \\eor3 v11.16b, v29.16b, v17.16b, v1.16b
    \\eor3 v10.16b, v16.16b, v6.16b, v12.16b
    \\eor3 v24.16b, v27.16b, v18.16b, v19.16b
    \\eor3 v20.16b, v30.16b, v3.16b, v14.16b
    \\eor3 v21.16b, v26.16b, v25.16b, v23.16b
    \\eor3 v11.16b, v11.16b, v15.16b, v22.16b
    \\eor3 v10.16b, v10.16b, v4.16b, v31.16b
    \\eor3 v24.16b, v24.16b, v28.16b, v9.16b
    \\eor3 v20.16b, v20.16b, v5.16b, v8.16b
    \\eor3 v21.16b, v21.16b, v2.16b, v13.16b
    \\rax1 v7.2d, v11.2d, v24.2d
    \\rax1 v0.2d, v10.2d, v20.2d
    \\rax1 v20.2d, v20.2d, v11.2d
    \\rax1 v11.2d, v21.2d, v10.2d
    \\rax1 v21.2d, v24.2d, v21.2d
    \\xar v6.2d, v6.2d, v7.2d, #20
    \\xar v19.2d, v19.2d, v0.2d, #21
    \\xar v13.2d, v13.2d, v20.2d, #50
    \\xar v25.2d, v25.2d, v20.2d, #44
    \\xar v4.2d, v4.2d, v7.2d, #19
    \\xar v9.2d, v9.2d, v0.2d, #3
    \\eor v29.8b, v29.8b, v11.8b
    \\xar v5.2d, v5.2d, v21.2d, #43
    \\xar v30.2d, v30.2d, v21.2d, #36
    \\xar v1.2d, v1.2d, v11.2d, #61
    \\xar v16.2d, v16.2d, v7.2d, #63
    \\xar v18.2d, v18.2d, v0.2d, #58
    \\xar v14.2d, v14.2d, v21.2d, #39
    \\xar v2.2d, v2.2d, v20.2d, #56
    \\xar v22.2d, v22.2d, v11.2d, #46
    \\bcax v10.16b, v29.16b, v19.16b, v6.16b
    \\bcax v24.16b, v6.16b, v5.16b, v19.16b
    \\bcax v19.16b, v19.16b, v13.16b, v5.16b
    \\bcax v5.16b, v5.16b, v29.16b, v13.16b
    \\bcax v13.16b, v13.16b, v6.16b, v29.16b
    \\ldr d29, [%[rc], #120]
    \\xar v26.2d, v26.2d, v20.2d, #37
    \\xar v17.2d, v17.2d, v11.2d, #28
    \\xar v12.2d, v12.2d, v7.2d, #54
    \\xar v28.2d, v28.2d, v0.2d, #49
    \\xar v8.2d, v8.2d, v21.2d, #8
    \\xar v27.2d, v27.2d, v0.2d, #2
    \\xar v3.2d, v3.2d, v21.2d, #9
    \\xar v23.2d, v23.2d, v20.2d, #25
    \\xar v15.2d, v15.2d, v11.2d, #23
    \\xar v31.2d, v31.2d, v7.2d, #62
    \\eor v10.8b, v10.8b, v29.8b
    \\bcax v29.16b, v30.16b, v1.16b, v25.16b
    \\bcax v6.16b, v25.16b, v4.16b, v1.16b
    \\bcax v1.16b, v1.16b, v9.16b, v4.16b
    \\bcax v4.16b, v4.16b, v30.16b, v9.16b
    \\bcax v9.16b, v9.16b, v25.16b, v30.16b
    \\bcax v30.16b, v16.16b, v14.16b, v18.16b
    \\bcax v25.16b, v18.16b, v2.16b, v14.16b
    \\bcax v14.16b, v14.16b, v22.16b, v2.16b
    \\bcax v2.16b, v2.16b, v16.16b, v22.16b
    \\bcax v22.16b, v22.16b, v18.16b, v16.16b
    \\bcax v16.16b, v26.16b, v12.16b, v17.16b
    \\bcax v18.16b, v17.16b, v28.16b, v12.16b
    \\bcax v12.16b, v12.16b, v8.16b, v28.16b
    \\bcax v28.16b, v28.16b, v26.16b, v8.16b
    \\bcax v8.16b, v8.16b, v17.16b, v26.16b
    \\bcax v26.16b, v27.16b, v23.16b, v3.16b
    \\bcax v17.16b, v3.16b, v15.16b, v23.16b
    \\bcax v23.16b, v23.16b, v31.16b, v15.16b
    \\bcax v15.16b, v15.16b, v27.16b, v31.16b
    \\bcax v31.16b, v31.16b, v3.16b, v27.16b
    \\eor3 v11.16b, v10.16b, v29.16b, v30.16b
    \\eor3 v7.16b, v24.16b, v6.16b, v25.16b
    \\eor3 v0.16b, v19.16b, v1.16b, v14.16b
    \\eor3 v21.16b, v5.16b, v4.16b, v2.16b
    \\eor3 v20.16b, v13.16b, v9.16b, v22.16b
    \\eor3 v11.16b, v11.16b, v16.16b, v26.16b
    \\eor3 v7.16b, v7.16b, v18.16b, v17.16b
    \\eor3 v0.16b, v0.16b, v12.16b, v23.16b
    \\eor3 v21.16b, v21.16b, v28.16b, v15.16b
    \\eor3 v20.16b, v20.16b, v8.16b, v31.16b
    \\rax1 v3.2d, v11.2d, v0.2d
    \\rax1 v27.2d, v7.2d, v21.2d
    \\rax1 v21.2d, v21.2d, v11.2d
    \\rax1 v11.2d, v20.2d, v7.2d
    \\rax1 v20.2d, v0.2d, v20.2d
    \\xar v6.2d, v6.2d, v3.2d, #20
    \\xar v14.2d, v14.2d, v27.2d, #21
    \\xar v31.2d, v31.2d, v21.2d, #50
    \\xar v9.2d, v9.2d, v21.2d, #44
    \\xar v18.2d, v18.2d, v3.2d, #19
    \\xar v23.2d, v23.2d, v27.2d, #3
    \\eor v10.8b, v10.8b, v11.8b
    \\xar v28.2d, v28.2d, v20.2d, #43
    \\xar v5.2d, v5.2d, v20.2d, #36
    \\xar v30.2d, v30.2d, v11.2d, #61
    \\xar v24.2d, v24.2d, v3.2d, #63
    \\xar v1.2d, v1.2d, v27.2d, #58
    \\xar v2.2d, v2.2d, v20.2d, #39
    \\xar v8.2d, v8.2d, v21.2d, #56
    \\xar v26.2d, v26.2d, v11.2d, #46
    \\bcax v7.16b, v10.16b, v14.16b, v6.16b
    \\bcax v0.16b, v6.16b, v28.16b, v14.16b
    \\bcax v14.16b, v14.16b, v31.16b, v28.16b
    \\bcax v28.16b, v28.16b, v10.16b, v31.16b
    \\bcax v31.16b, v31.16b, v6.16b, v10.16b
    \\ldr d10, [%[rc], #128]
    \\xar v13.2d, v13.2d, v21.2d, #37
    \\xar v29.2d, v29.2d, v11.2d, #28
    \\xar v25.2d, v25.2d, v3.2d, #54
    \\xar v12.2d, v12.2d, v27.2d, #49
    \\xar v15.2d, v15.2d, v20.2d, #8
    \\xar v19.2d, v19.2d, v27.2d, #2
    \\xar v4.2d, v4.2d, v20.2d, #9
    \\xar v22.2d, v22.2d, v21.2d, #25
    \\xar v16.2d, v16.2d, v11.2d, #23
    \\xar v17.2d, v17.2d, v3.2d, #62
    \\eor v7.8b, v7.8b, v10.8b
    \\bcax v10.16b, v5.16b, v30.16b, v9.16b
    \\bcax v6.16b, v9.16b, v18.16b, v30.16b
    \\bcax v30.16b, v30.16b, v23.16b, v18.16b
    \\bcax v18.16b, v18.16b, v5.16b, v23.16b
    \\bcax v23.16b, v23.16b, v9.16b, v5.16b
    \\bcax v5.16b, v24.16b, v2.16b, v1.16b
    \\bcax v9.16b, v1.16b, v8.16b, v2.16b
    \\bcax v2.16b, v2.16b, v26.16b, v8.16b
    \\bcax v8.16b, v8.16b, v24.16b, v26.16b
    \\bcax v26.16b, v26.16b, v1.16b, v24.16b
    \\bcax v24.16b, v13.16b, v25.16b, v29.16b
    \\bcax v1.16b, v29.16b, v12.16b, v25.16b
    \\bcax v25.16b, v25.16b, v15.16b, v12.16b
    \\bcax v12.16b, v12.16b, v13.16b, v15.16b
    \\bcax v15.16b, v15.16b, v29.16b, v13.16b
    \\bcax v13.16b, v19.16b, v22.16b, v4.16b
    \\bcax v29.16b, v4.16b, v16.16b, v22.16b
    \\bcax v22.16b, v22.16b, v17.16b, v16.16b
    \\bcax v16.16b, v16.16b, v19.16b, v17.16b
    \\bcax v17.16b, v17.16b, v4.16b, v19.16b
    \\eor3 v11.16b, v7.16b, v10.16b, v5.16b
    \\eor3 v3.16b, v0.16b, v6.16b, v9.16b
    \\eor3 v27.16b, v14.16b, v30.16b, v2.16b
    \\eor3 v20.16b, v28.16b, v18.16b, v8.16b
    \\eor3 v21.16b, v31.16b, v23.16b, v26.16b
    \\eor3 v11.16b, v11.16b, v24.16b, v13.16b
    \\eor3 v3.16b, v3.16b, v1.16b, v29.16b
    \\eor3 v27.16b, v27.16b, v25.16b, v22.16b
    \\eor3 v20.16b, v20.16b, v12.16b, v16.16b
    \\eor3 v21.16b, v21.16b, v15.16b, v17.16b
    \\rax1 v4.2d, v11.2d, v27.2d
    \\rax1 v19.2d, v3.2d, v20.2d
    \\rax1 v20.2d, v20.2d, v11.2d
    \\rax1 v11.2d, v21.2d, v3.2d
    \\rax1 v21.2d, v27.2d, v21.2d
    \\xar v6.2d, v6.2d, v4.2d, #20
    \\xar v2.2d, v2.2d, v19.2d, #21
    \\xar v17.2d, v17.2d, v20.2d, #50
    \\xar v23.2d, v23.2d, v20.2d, #44
    \\xar v1.2d, v1.2d, v4.2d, #19
    \\xar v22.2d, v22.2d, v19.2d, #3
    \\eor v7.8b, v7.8b, v11.8b
    \\xar v12.2d, v12.2d, v21.2d, #43
    \\xar v28.2d, v28.2d, v21.2d, #36
    \\xar v5.2d, v5.2d, v11.2d, #61
    \\xar v0.2d, v0.2d, v4.2d, #63
    \\xar v30.2d, v30.2d, v19.2d, #58
    \\xar v8.2d, v8.2d, v21.2d, #39
    \\xar v15.2d, v15.2d, v20.2d, #56
    \\xar v13.2d, v13.2d, v11.2d, #46
    \\bcax v3.16b, v7.16b, v2.16b, v6.16b
    \\bcax v27.16b, v6.16b, v12.16b, v2.16b
    \\bcax v2.16b, v2.16b, v17.16b, v12.16b
    \\bcax v12.16b, v12.16b, v7.16b, v17.16b
    \\bcax v17.16b, v17.16b, v6.16b, v7.16b
    \\ldr d7, [%[rc], #136]
    \\xar v31.2d, v31.2d, v20.2d, #37
    \\xar v10.2d, v10.2d, v11.2d, #28
    \\xar v9.2d, v9.2d, v4.2d, #54
    \\xar v25.2d, v25.2d, v19.2d, #49
    \\xar v16.2d, v16.2d, v21.2d, #8
    \\xar v14.2d, v14.2d, v19.2d, #2
    \\xar v18.2d, v18.2d, v21.2d, #9
    \\xar v26.2d, v26.2d, v20.2d, #25
    \\xar v24.2d, v24.2d, v11.2d, #23
    \\xar v29.2d, v29.2d, v4.2d, #62
    \\eor v3.8b, v3.8b, v7.8b
    \\bcax v7.16b, v28.16b, v5.16b, v23.16b
    \\bcax v6.16b, v23.16b, v1.16b, v5.16b
    \\bcax v5.16b, v5.16b, v22.16b, v1.16b
    \\bcax v1.16b, v1.16b, v28.16b, v22.16b
    \\bcax v22.16b, v22.16b, v23.16b, v28.16b
    \\bcax v28.16b, v0.16b, v8.16b, v30.16b
    \\bcax v23.16b, v30.16b, v15.16b, v8.16b
    \\bcax v8.16b, v8.16b, v13.16b, v15.16b
    \\bcax v15.16b, v15.16b, v0.16b, v13.16b
    \\bcax v13.16b, v13.16b, v30.16b, v0.16b
    \\bcax v0.16b, v31.16b, v9.16b, v10.16b
    \\bcax v30.16b, v10.16b, v25.16b, v9.16b
    \\bcax v9.16b, v9.16b, v16.16b, v25.16b
    \\bcax v25.16b, v25.16b, v31.16b, v16.16b
    \\bcax v16.16b, v16.16b, v10.16b, v31.16b
    \\bcax v31.16b, v14.16b, v26.16b, v18.16b
    \\bcax v10.16b, v18.16b, v24.16b, v26.16b
    \\bcax v26.16b, v26.16b, v29.16b, v24.16b
    \\bcax v24.16b, v24.16b, v14.16b, v29.16b
    \\bcax v29.16b, v29.16b, v18.16b, v14.16b
    \\eor3 v11.16b, v3.16b, v7.16b, v28.16b
    \\eor3 v4.16b, v27.16b, v6.16b, v23.16b
    \\eor3 v19.16b, v2.16b, v5.16b, v8.16b
    \\eor3 v21.16b, v12.16b, v1.16b, v15.16b
    \\eor3 v20.16b, v17.16b, v22.16b, v13.16b
    \\eor3 v11.16b, v11.16b, v0.16b, v31.16b
    \\eor3 v4.16b, v4.16b, v30.16b, v10.16b
    \\eor3 v19.16b, v19.16b, v9.16b, v26.16b
    \\eor3 v21.16b, v21.16b, v25.16b, v24.16b
    \\eor3 v20.16b, v20.16b, v16.16b, v29.16b
    \\rax1 v18.2d, v11.2d, v19.2d
    \\rax1 v14.2d, v4.2d, v21.2d
    \\rax1 v21.2d, v21.2d, v11.2d
    \\rax1 v11.2d, v20.2d, v4.2d
    \\rax1 v20.2d, v19.2d, v20.2d
    \\xar v6.2d, v6.2d, v18.2d, #20
    \\xar v8.2d, v8.2d, v14.2d, #21
    \\xar v29.2d, v29.2d, v21.2d, #50
    \\xar v22.2d, v22.2d, v21.2d, #44
    \\xar v30.2d, v30.2d, v18.2d, #19
    \\xar v26.2d, v26.2d, v14.2d, #3
    \\eor v3.8b, v3.8b, v11.8b
    \\xar v25.2d, v25.2d, v20.2d, #43
    \\xar v12.2d, v12.2d, v20.2d, #36
    \\xar v28.2d, v28.2d, v11.2d, #61
    \\xar v27.2d, v27.2d, v18.2d, #63
    \\xar v5.2d, v5.2d, v14.2d, #58
    \\xar v15.2d, v15.2d, v20.2d, #39
    \\xar v16.2d, v16.2d, v21.2d, #56
    \\xar v31.2d, v31.2d, v11.2d, #46
    \\bcax v4.16b, v3.16b, v8.16b, v6.16b
    \\bcax v19.16b, v6.16b, v25.16b, v8.16b
    \\bcax v8.16b, v8.16b, v29.16b, v25.16b
    \\bcax v25.16b, v25.16b, v3.16b, v29.16b
    \\bcax v29.16b, v29.16b, v6.16b, v3.16b
    \\ldr d3, [%[rc], #144]
    \\xar v17.2d, v17.2d, v21.2d, #37
    \\xar v7.2d, v7.2d, v11.2d, #28
    \\xar v23.2d, v23.2d, v18.2d, #54
    \\xar v9.2d, v9.2d, v14.2d, #49
    \\xar v24.2d, v24.2d, v20.2d, #8
    \\xar v2.2d, v2.2d, v14.2d, #2
    \\xar v1.2d, v1.2d, v20.2d, #9
    \\xar v13.2d, v13.2d, v21.2d, #25
    \\xar v0.2d, v0.2d, v11.2d, #23
    \\xar v10.2d, v10.2d, v18.2d, #62
    \\eor v4.8b, v4.8b, v3.8b
    \\bcax v3.16b, v12.16b, v28.16b, v22.16b
    \\bcax v6.16b, v22.16b, v30.16b, v28.16b
    \\bcax v28.16b, v28.16b, v26.16b, v30.16b
    \\bcax v30.16b, v30.16b, v12.16b, v26.16b
    \\bcax v26.16b, v26.16b, v22.16b, v12.16b
    \\bcax v12.16b, v27.16b, v15.16b, v5.16b
    \\bcax v22.16b, v5.16b, v16.16b, v15.16b
    \\bcax v15.16b, v15.16b, v31.16b, v16.16b
    \\bcax v16.16b, v16.16b, v27.16b, v31.16b
    \\bcax v31.16b, v31.16b, v5.16b, v27.16b
    \\bcax v27.16b, v17.16b, v23.16b, v7.16b
    \\bcax v5.16b, v7.16b, v9.16b, v23.16b
    \\bcax v23.16b, v23.16b, v24.16b, v9.16b
    \\bcax v9.16b, v9.16b, v17.16b, v24.16b
    \\bcax v24.16b, v24.16b, v7.16b, v17.16b
    \\bcax v17.16b, v2.16b, v13.16b, v1.16b
    \\bcax v7.16b, v1.16b, v0.16b, v13.16b
    \\bcax v13.16b, v13.16b, v10.16b, v0.16b
    \\bcax v0.16b, v0.16b, v2.16b, v10.16b
    \\bcax v10.16b, v10.16b, v1.16b, v2.16b
    \\eor3 v11.16b, v4.16b, v3.16b, v12.16b
    \\eor3 v18.16b, v19.16b, v6.16b, v22.16b
    \\eor3 v14.16b, v8.16b, v28.16b, v15.16b
    \\eor3 v20.16b, v25.16b, v30.16b, v16.16b
    \\eor3 v21.16b, v29.16b, v26.16b, v31.16b
    \\eor3 v11.16b, v11.16b, v27.16b, v17.16b
    \\eor3 v18.16b, v18.16b, v5.16b, v7.16b
    \\eor3 v14.16b, v14.16b, v23.16b, v13.16b
    \\eor3 v20.16b, v20.16b, v9.16b, v0.16b
    \\eor3 v21.16b, v21.16b, v24.16b, v10.16b
    \\rax1 v1.2d, v11.2d, v14.2d
    \\rax1 v2.2d, v18.2d, v20.2d
    \\rax1 v20.2d, v20.2d, v11.2d
    \\rax1 v11.2d, v21.2d, v18.2d
    \\rax1 v21.2d, v14.2d, v21.2d
    \\xar v6.2d, v6.2d, v1.2d, #20
    \\xar v15.2d, v15.2d, v2.2d, #21
    \\xar v10.2d, v10.2d, v20.2d, #50
    \\xar v26.2d, v26.2d, v20.2d, #44
    \\xar v5.2d, v5.2d, v1.2d, #19
    \\xar v13.2d, v13.2d, v2.2d, #3
    \\eor v4.8b, v4.8b, v11.8b
    \\xar v9.2d, v9.2d, v21.2d, #43
    \\xar v25.2d, v25.2d, v21.2d, #36
    \\xar v12.2d, v12.2d, v11.2d, #61
    \\xar v19.2d, v19.2d, v1.2d, #63
    \\xar v28.2d, v28.2d, v2.2d, #58
    \\xar v16.2d, v16.2d, v21.2d, #39
    \\xar v24.2d, v24.2d, v20.2d, #56
    \\xar v17.2d, v17.2d, v11.2d, #46
    \\bcax v18.16b, v4.16b, v15.16b, v6.16b
    \\bcax v14.16b, v6.16b, v9.16b, v15.16b
    \\bcax v15.16b, v15.16b, v10.16b, v9.16b
    \\bcax v9.16b, v9.16b, v4.16b, v10.16b
    \\bcax v10.16b, v10.16b, v6.16b, v4.16b
    \\ldr d4, [%[rc], #152]
    \\xar v29.2d, v29.2d, v20.2d, #37
    \\xar v3.2d, v3.2d, v11.2d, #28
    \\xar v22.2d, v22.2d, v1.2d, #54
    \\xar v23.2d, v23.2d, v2.2d, #49
    \\xar v0.2d, v0.2d, v21.2d, #8
    \\xar v8.2d, v8.2d, v2.2d, #2
    \\xar v30.2d, v30.2d, v21.2d, #9
    \\xar v31.2d, v31.2d, v20.2d, #25
    \\xar v27.2d, v27.2d, v11.2d, #23
    \\xar v7.2d, v7.2d, v1.2d, #62
    \\eor v18.8b, v18.8b, v4.8b
    \\bcax v4.16b, v25.16b, v12.16b, v26.16b
    \\bcax v6.16b, v26.16b, v5.16b, v12.16b
    \\bcax v12.16b, v12.16b, v13.16b, v5.16b
    \\bcax v5.16b, v5.16b, v25.16b, v13.16b
    \\bcax v13.16b, v13.16b, v26.16b, v25.16b
    \\bcax v25.16b, v19.16b, v16.16b, v28.16b
    \\bcax v26.16b, v28.16b, v24.16b, v16.16b
    \\bcax v16.16b, v16.16b, v17.16b, v24.16b
    \\bcax v24.16b, v24.16b, v19.16b, v17.16b
    \\bcax v17.16b, v17.16b, v28.16b, v19.16b
    \\bcax v19.16b, v29.16b, v22.16b, v3.16b
    \\bcax v28.16b, v3.16b, v23.16b, v22.16b
    \\bcax v22.16b, v22.16b, v0.16b, v23.16b
    \\bcax v23.16b, v23.16b, v29.16b, v0.16b
    \\bcax v0.16b, v0.16b, v3.16b, v29.16b
    \\bcax v29.16b, v8.16b, v31.16b, v30.16b
    \\bcax v3.16b, v30.16b, v27.16b, v31.16b
    \\bcax v31.16b, v31.16b, v7.16b, v27.16b
    \\bcax v27.16b, v27.16b, v8.16b, v7.16b
    \\bcax v7.16b, v7.16b, v30.16b, v8.16b
    \\eor3 v11.16b, v18.16b, v4.16b, v25.16b
    \\eor3 v1.16b, v14.16b, v6.16b, v26.16b
    \\eor3 v2.16b, v15.16b, v12.16b, v16.16b
    \\eor3 v21.16b, v9.16b, v5.16b, v24.16b
    \\eor3 v20.16b, v10.16b, v13.16b, v17.16b
    \\eor3 v11.16b, v11.16b, v19.16b, v29.16b
    \\eor3 v1.16b, v1.16b, v28.16b, v3.16b
    \\eor3 v2.16b, v2.16b, v22.16b, v31.16b
    \\eor3 v21.16b, v21.16b, v23.16b, v27.16b
    \\eor3 v20.16b, v20.16b, v0.16b, v7.16b
    \\rax1 v30.2d, v11.2d, v2.2d
    \\rax1 v8.2d, v1.2d, v21.2d
    \\rax1 v21.2d, v21.2d, v11.2d
    \\rax1 v11.2d, v20.2d, v1.2d
    \\rax1 v20.2d, v2.2d, v20.2d
    \\xar v6.2d, v6.2d, v30.2d, #20
    \\xar v16.2d, v16.2d, v8.2d, #21
    \\xar v7.2d, v7.2d, v21.2d, #50
    \\xar v13.2d, v13.2d, v21.2d, #44
    \\xar v28.2d, v28.2d, v30.2d, #19
    \\xar v31.2d, v31.2d, v8.2d, #3
    \\eor v18.8b, v18.8b, v11.8b
    \\xar v23.2d, v23.2d, v20.2d, #43
    \\xar v9.2d, v9.2d, v20.2d, #36
    \\xar v25.2d, v25.2d, v11.2d, #61
    \\xar v14.2d, v14.2d, v30.2d, #63
    \\xar v12.2d, v12.2d, v8.2d, #58
    \\xar v24.2d, v24.2d, v20.2d, #39
    \\xar v0.2d, v0.2d, v21.2d, #56
    \\xar v29.2d, v29.2d, v11.2d, #46
    \\bcax v1.16b, v18.16b, v16.16b, v6.16b
    \\bcax v2.16b, v6.16b, v23.16b, v16.16b
    \\bcax v16.16b, v16.16b, v7.16b, v23.16b
    \\bcax v23.16b, v23.16b, v18.16b, v7.16b
    \\bcax v7.16b, v7.16b, v6.16b, v18.16b
    \\ldr d18, [%[rc], #160]
    \\xar v10.2d, v10.2d, v21.2d, #37
    \\xar v4.2d, v4.2d, v11.2d, #28
    \\xar v26.2d, v26.2d, v30.2d, #54
    \\xar v22.2d, v22.2d, v8.2d, #49
    \\xar v27.2d, v27.2d, v20.2d, #8
    \\xar v15.2d, v15.2d, v8.2d, #2
    \\xar v5.2d, v5.2d, v20.2d, #9
    \\xar v17.2d, v17.2d, v21.2d, #25
    \\xar v19.2d, v19.2d, v11.2d, #23
    \\xar v3.2d, v3.2d, v30.2d, #62
    \\eor v1.8b, v1.8b, v18.8b
    \\bcax v18.16b, v9.16b, v25.16b, v13.16b
    \\bcax v6.16b, v13.16b, v28.16b, v25.16b
    \\bcax v25.16b, v25.16b, v31.16b, v28.16b
    \\bcax v28.16b, v28.16b, v9.16b, v31.16b
    \\bcax v31.16b, v31.16b, v13.16b, v9.16b
    \\bcax v9.16b, v14.16b, v24.16b, v12.16b
    \\bcax v13.16b, v12.16b, v0.16b, v24.16b
    \\bcax v24.16b, v24.16b, v29.16b, v0.16b
    \\bcax v0.16b, v0.16b, v14.16b, v29.16b
    \\bcax v29.16b, v29.16b, v12.16b, v14.16b
    \\bcax v14.16b, v10.16b, v26.16b, v4.16b
    \\bcax v12.16b, v4.16b, v22.16b, v26.16b
    \\bcax v26.16b, v26.16b, v27.16b, v22.16b
    \\bcax v22.16b, v22.16b, v10.16b, v27.16b
    \\bcax v27.16b, v27.16b, v4.16b, v10.16b
    \\bcax v10.16b, v15.16b, v17.16b, v5.16b
    \\bcax v4.16b, v5.16b, v19.16b, v17.16b
    \\bcax v17.16b, v17.16b, v3.16b, v19.16b
    \\bcax v19.16b, v19.16b, v15.16b, v3.16b
    \\bcax v3.16b, v3.16b, v5.16b, v15.16b
    \\eor3 v11.16b, v1.16b, v18.16b, v9.16b
    \\eor3 v30.16b, v2.16b, v6.16b, v13.16b
    \\eor3 v8.16b, v16.16b, v25.16b, v24.16b
    \\eor3 v20.16b, v23.16b, v28.16b, v0.16b
    \\eor3 v21.16b, v7.16b, v31.16b, v29.16b
    \\eor3 v11.16b, v11.16b, v14.16b, v10.16b
    \\eor3 v30.16b, v30.16b, v12.16b, v4.16b
    \\eor3 v8.16b, v8.16b, v26.16b, v17.16b
    \\eor3 v20.16b, v20.16b, v22.16b, v19.16b
    \\eor3 v21.16b, v21.16b, v27.16b, v3.16b
    \\rax1 v5.2d, v11.2d, v8.2d
    \\rax1 v15.2d, v30.2d, v20.2d
    \\rax1 v20.2d, v20.2d, v11.2d
    \\rax1 v11.2d, v21.2d, v30.2d
    \\rax1 v21.2d, v8.2d, v21.2d
    \\xar v6.2d, v6.2d, v5.2d, #20
    \\xar v24.2d, v24.2d, v15.2d, #21
    \\xar v3.2d, v3.2d, v20.2d, #50
    \\xar v31.2d, v31.2d, v20.2d, #44
    \\xar v12.2d, v12.2d, v5.2d, #19
    \\xar v17.2d, v17.2d, v15.2d, #3
    \\eor v1.8b, v1.8b, v11.8b
    \\xar v22.2d, v22.2d, v21.2d, #43
    \\xar v23.2d, v23.2d, v21.2d, #36
    \\xar v9.2d, v9.2d, v11.2d, #61
    \\xar v2.2d, v2.2d, v5.2d, #63
    \\xar v25.2d, v25.2d, v15.2d, #58
    \\xar v0.2d, v0.2d, v21.2d, #39
    \\xar v27.2d, v27.2d, v20.2d, #56
    \\xar v10.2d, v10.2d, v11.2d, #46
    \\bcax v30.16b, v1.16b, v24.16b, v6.16b
    \\bcax v8.16b, v6.16b, v22.16b, v24.16b
    \\bcax v24.16b, v24.16b, v3.16b, v22.16b
    \\bcax v22.16b, v22.16b, v1.16b, v3.16b
    \\bcax v3.16b, v3.16b, v6.16b, v1.16b
    \\ldr d1, [%[rc], #168]
    \\xar v7.2d, v7.2d, v20.2d, #37
    \\xar v18.2d, v18.2d, v11.2d, #28
    \\xar v13.2d, v13.2d, v5.2d, #54
    \\xar v26.2d, v26.2d, v15.2d, #49
    \\xar v19.2d, v19.2d, v21.2d, #8
    \\xar v16.2d, v16.2d, v15.2d, #2
    \\xar v28.2d, v28.2d, v21.2d, #9
    \\xar v29.2d, v29.2d, v20.2d, #25
    \\xar v14.2d, v14.2d, v11.2d, #23
    \\xar v4.2d, v4.2d, v5.2d, #62
    \\eor v30.8b, v30.8b, v1.8b
    \\bcax v1.16b, v23.16b, v9.16b, v31.16b
    \\bcax v6.16b, v31.16b, v12.16b, v9.16b
    \\bcax v9.16b, v9.16b, v17.16b, v12.16b
    \\bcax v12.16b, v12.16b, v23.16b, v17.16b
    \\bcax v17.16b, v17.16b, v31.16b, v23.16b
    \\bcax v23.16b, v2.16b, v0.16b, v25.16b
    \\bcax v31.16b, v25.16b, v27.16b, v0.16b
    \\bcax v0.16b, v0.16b, v10.16b, v27.16b
    \\bcax v27.16b, v27.16b, v2.16b, v10.16b
    \\bcax v10.16b, v10.16b, v25.16b, v2.16b
    \\bcax v2.16b, v7.16b, v13.16b, v18.16b
    \\bcax v25.16b, v18.16b, v26.16b, v13.16b
    \\bcax v13.16b, v13.16b, v19.16b, v26.16b
    \\bcax v26.16b, v26.16b, v7.16b, v19.16b
    \\bcax v19.16b, v19.16b, v18.16b, v7.16b
    \\bcax v7.16b, v16.16b, v29.16b, v28.16b
    \\bcax v18.16b, v28.16b, v14.16b, v29.16b
    \\bcax v29.16b, v29.16b, v4.16b, v14.16b
    \\bcax v14.16b, v14.16b, v16.16b, v4.16b
    \\bcax v4.16b, v4.16b, v28.16b, v16.16b
    \\eor3 v11.16b, v30.16b, v1.16b, v23.16b
    \\eor3 v5.16b, v8.16b, v6.16b, v31.16b
    \\eor3 v15.16b, v24.16b, v9.16b, v0.16b
    \\eor3 v21.16b, v22.16b, v12.16b, v27.16b
    \\eor3 v20.16b, v3.16b, v17.16b, v10.16b
    \\eor3 v11.16b, v11.16b, v2.16b, v7.16b
    \\eor3 v5.16b, v5.16b, v25.16b, v18.16b
    \\eor3 v15.16b, v15.16b, v13.16b, v29.16b
    \\eor3 v21.16b, v21.16b, v26.16b, v14.16b
    \\eor3 v20.16b, v20.16b, v19.16b, v4.16b
    \\rax1 v28.2d, v11.2d, v15.2d
    \\rax1 v16.2d, v5.2d, v21.2d
    \\rax1 v21.2d, v21.2d, v11.2d
    \\rax1 v11.2d, v20.2d, v5.2d
    \\rax1 v20.2d, v15.2d, v20.2d
    \\xar v6.2d, v6.2d, v28.2d, #20
    \\xar v0.2d, v0.2d, v16.2d, #21
    \\xar v4.2d, v4.2d, v21.2d, #50
    \\xar v17.2d, v17.2d, v21.2d, #44
    \\xar v25.2d, v25.2d, v28.2d, #19
    \\xar v29.2d, v29.2d, v16.2d, #3
    \\eor v30.8b, v30.8b, v11.8b
    \\xar v26.2d, v26.2d, v20.2d, #43
    \\xar v22.2d, v22.2d, v20.2d, #36
    \\xar v23.2d, v23.2d, v11.2d, #61
    \\xar v8.2d, v8.2d, v28.2d, #63
    \\xar v9.2d, v9.2d, v16.2d, #58
    \\xar v27.2d, v27.2d, v20.2d, #39
    \\xar v19.2d, v19.2d, v21.2d, #56
    \\xar v7.2d, v7.2d, v11.2d, #46
    \\bcax v5.16b, v30.16b, v0.16b, v6.16b
    \\bcax v15.16b, v6.16b, v26.16b, v0.16b
    \\bcax v0.16b, v0.16b, v4.16b, v26.16b
    \\bcax v26.16b, v26.16b, v30.16b, v4.16b
    \\bcax v4.16b, v4.16b, v6.16b, v30.16b
    \\ldr d30, [%[rc], #176]
    \\xar v3.2d, v3.2d, v21.2d, #37
    \\xar v1.2d, v1.2d, v11.2d, #28
    \\xar v31.2d, v31.2d, v28.2d, #54
    \\xar v13.2d, v13.2d, v16.2d, #49
    \\xar v14.2d, v14.2d, v20.2d, #8
    \\xar v24.2d, v24.2d, v16.2d, #2
    \\xar v12.2d, v12.2d, v20.2d, #9
    \\xar v10.2d, v10.2d, v21.2d, #25
    \\xar v2.2d, v2.2d, v11.2d, #23
    \\xar v18.2d, v18.2d, v28.2d, #62
    \\eor v5.8b, v5.8b, v30.8b
    \\bcax v30.16b, v22.16b, v23.16b, v17.16b
    \\bcax v6.16b, v17.16b, v25.16b, v23.16b
    \\bcax v23.16b, v23.16b, v29.16b, v25.16b
    \\bcax v25.16b, v25.16b, v22.16b, v29.16b
    \\bcax v29.16b, v29.16b, v17.16b, v22.16b
    \\bcax v22.16b, v8.16b, v27.16b, v9.16b
    \\bcax v17.16b, v9.16b, v19.16b, v27.16b
    \\bcax v27.16b, v27.16b, v7.16b, v19.16b
    \\bcax v19.16b, v19.16b, v8.16b, v7.16b
    \\bcax v7.16b, v7.16b, v9.16b, v8.16b
    \\bcax v8.16b, v3.16b, v31.16b, v1.16b
    \\bcax v9.16b, v1.16b, v13.16b, v31.16b
    \\bcax v31.16b, v31.16b, v14.16b, v13.16b
    \\bcax v13.16b, v13.16b, v3.16b, v14.16b
    \\bcax v14.16b, v14.16b, v1.16b, v3.16b
    \\bcax v3.16b, v24.16b, v10.16b, v12.16b
    \\bcax v1.16b, v12.16b, v2.16b, v10.16b
    \\bcax v10.16b, v10.16b, v18.16b, v2.16b
    \\bcax v2.16b, v2.16b, v24.16b, v18.16b
    \\bcax v18.16b, v18.16b, v12.16b, v24.16b
    \\eor3 v11.16b, v5.16b, v30.16b, v22.16b
    \\eor3 v28.16b, v15.16b, v6.16b, v17.16b
    \\eor3 v16.16b, v0.16b, v23.16b, v27.16b
    \\eor3 v20.16b, v26.16b, v25.16b, v19.16b
    \\eor3 v21.16b, v4.16b, v29.16b, v7.16b
;

const opt32_r23_raw_asm =
    \\eor3 v11.16b, v11.16b, v8.16b, v3.16b
    \\eor3 v28.16b, v28.16b, v9.16b, v1.16b
    \\eor3 v16.16b, v16.16b, v31.16b, v10.16b
    \\eor3 v20.16b, v20.16b, v13.16b, v2.16b
    \\eor3 v21.16b, v21.16b, v14.16b, v18.16b
    \\rax1 v12.2d, v11.2d, v16.2d
    \\rax1 v24.2d, v28.2d, v20.2d
    \\rax1 v20.2d, v20.2d, v11.2d
    \\rax1 v11.2d, v21.2d, v28.2d
    \\rax1 v21.2d, v16.2d, v21.2d
    \\ldr d28, [%[rc], #184]
    \\xar v6.2d, v6.2d, v12.2d, #20
    \\xar v27.2d, v27.2d, v24.2d, #21
    \\xar v18.2d, v18.2d, v20.2d, #50
    \\eor v5.8b, v5.8b, v11.8b
    \\xar v13.2d, v13.2d, v21.2d, #43
    \\bcax v16.16b, v5.16b, v27.16b, v6.16b
    \\bcax v11.16b, v6.16b, v13.16b, v27.16b
    \\bcax v12.16b, v27.16b, v18.16b, v13.16b
    \\bcax v24.16b, v13.16b, v5.16b, v18.16b
    \\eor v16.8b, v16.8b, v28.8b
    \\str d16, [%[out], #0]
    \\str d11, [%[out], #8]
    \\str d12, [%[out], #16]
    \\str d24, [%[out], #24]
;

const opt32_r23_word_asm =
    \\eor3 v11.16b, v11.16b, v8.16b, v3.16b
    \\eor3 v28.16b, v28.16b, v9.16b, v1.16b
    \\eor3 v16.16b, v16.16b, v31.16b, v10.16b
    \\eor3 v20.16b, v20.16b, v13.16b, v2.16b
    \\eor3 v21.16b, v21.16b, v14.16b, v18.16b
    \\rax1 v12.2d, v11.2d, v16.2d
    \\rax1 v24.2d, v28.2d, v20.2d
    \\rax1 v20.2d, v20.2d, v11.2d
    \\rax1 v11.2d, v21.2d, v28.2d
    \\rax1 v21.2d, v16.2d, v21.2d
    \\ldr d28, [%[rc], #184]
    \\xar v6.2d, v6.2d, v12.2d, #20
    \\xar v27.2d, v27.2d, v24.2d, #21
    \\xar v18.2d, v18.2d, v20.2d, #50
    \\eor v5.8b, v5.8b, v11.8b
    \\xar v13.2d, v13.2d, v21.2d, #43
    \\bcax v16.16b, v5.16b, v27.16b, v6.16b
    \\bcax v11.16b, v6.16b, v13.16b, v27.16b
    \\bcax v12.16b, v27.16b, v18.16b, v13.16b
    \\bcax v24.16b, v13.16b, v5.16b, v18.16b
    \\eor v16.8b, v16.8b, v28.8b
    \\rev64 v24.8b, v24.8b
    \\rev64 v12.8b, v12.8b
    \\rev64 v11.8b, v11.8b
    \\rev64 v16.8b, v16.8b
    \\str d24, [%[out], #0]
    \\str d12, [%[out], #8]
    \\str d11, [%[out], #16]
    \\str d16, [%[out], #24]
;

pub fn permute(state: *[25]u64) void {
    comptime assert(supported);
    assert(@intFromPtr(state) != 0);
    var rc_ptr: [*]const u64 = &round_constants;
    var count: u64 = 24;
    asm volatile (load_all_asm ++ loop_asm ++ store_all_asm
        : [rc] "+r" (rc_ptr),
          [cnt] "+r" (count),
        : [st] "r" (state),
        : .{
          .memory = true,
          .nzcv = true,
          .v0 = true,
          .v1 = true,
          .v2 = true,
          .v3 = true,
          .v4 = true,
          .v5 = true,
          .v6 = true,
          .v7 = true,
          .v8 = true,
          .v9 = true,
          .v10 = true,
          .v11 = true,
          .v12 = true,
          .v13 = true,
          .v14 = true,
          .v15 = true,
          .v16 = true,
          .v17 = true,
          .v18 = true,
          .v19 = true,
          .v20 = true,
          .v21 = true,
          .v22 = true,
          .v23 = true,
          .v24 = true,
          .v25 = true,
          .v26 = true,
          .v27 = true,
          .v28 = true,
          .v29 = true,
          .v30 = true,
          .v31 = true,
        });
}

pub fn hash_32(input: *const [32]u8) [32]u8 {
    comptime assert(supported);
    assert(@intFromPtr(input) != 0);
    var out: [32]u8 align(16) = undefined;
    const rc_ptr: [*]const u64 = &round_constants;
    asm volatile (opt32_r0_asm ++ "\n" ++ opt32_r1_22_asm ++ "\n" ++ opt32_r23_raw_asm
        :
        : [in] "r" (input),
          [out] "r" (&out),
          [rc] "r" (rc_ptr),
        : .{
          .memory = true,
          .v0 = true,
          .v1 = true,
          .v2 = true,
          .v3 = true,
          .v4 = true,
          .v5 = true,
          .v6 = true,
          .v7 = true,
          .v8 = true,
          .v9 = true,
          .v10 = true,
          .v11 = true,
          .v12 = true,
          .v13 = true,
          .v14 = true,
          .v15 = true,
          .v16 = true,
          .v17 = true,
          .v18 = true,
          .v19 = true,
          .v20 = true,
          .v21 = true,
          .v22 = true,
          .v23 = true,
          .v24 = true,
          .v25 = true,
          .v26 = true,
          .v27 = true,
          .v28 = true,
          .v29 = true,
          .v30 = true,
          .v31 = true,
        });
    return out;
}

pub fn hash_word_32(input: *const [32]u8, out: *u256) u32 {
    comptime assert(supported);
    assert(@intFromPtr(input) != 0 and @intFromPtr(out) != 0);
    const rc_ptr: [*]const u64 = &round_constants;
    asm volatile (opt32_r0_asm ++ "\n" ++ opt32_r1_22_asm ++ "\n" ++ opt32_r23_word_asm
        :
        : [in] "r" (input),
          [out] "r" (out),
          [rc] "r" (rc_ptr),
        : .{
          .memory = true,
          .v0 = true,
          .v1 = true,
          .v2 = true,
          .v3 = true,
          .v4 = true,
          .v5 = true,
          .v6 = true,
          .v7 = true,
          .v8 = true,
          .v9 = true,
          .v10 = true,
          .v11 = true,
          .v12 = true,
          .v13 = true,
          .v14 = true,
          .v15 = true,
          .v16 = true,
          .v17 = true,
          .v18 = true,
          .v19 = true,
          .v20 = true,
          .v21 = true,
          .v22 = true,
          .v23 = true,
          .v24 = true,
          .v25 = true,
          .v26 = true,
          .v27 = true,
          .v28 = true,
          .v29 = true,
          .v30 = true,
          .v31 = true,
        });
    return 0;
}

pub fn hash_64(input: *const [64]u8) [32]u8 {
    comptime assert(supported);
    assert(@intFromPtr(input) != 0);
    var out: [32]u8 align(16) = undefined;
    var rc_ptr: [*]const u64 = &round_constants;
    var count: u64 = 23;
    var tmp: u64 = undefined;
    asm volatile (load_64_asm ++ loop_asm ++ compact_r23_asm ++ store_out_6_9_asm
        : [rc] "+r" (rc_ptr),
          [cnt] "+r" (count),
          [tmp] "=&r" (tmp),
        : [in] "r" (input),
          [out] "r" (&out),
        : .{
          .memory = true,
          .nzcv = true,
          .v0 = true,
          .v1 = true,
          .v2 = true,
          .v3 = true,
          .v4 = true,
          .v5 = true,
          .v6 = true,
          .v7 = true,
          .v8 = true,
          .v9 = true,
          .v10 = true,
          .v11 = true,
          .v12 = true,
          .v13 = true,
          .v14 = true,
          .v15 = true,
          .v16 = true,
          .v17 = true,
          .v18 = true,
          .v19 = true,
          .v20 = true,
          .v21 = true,
          .v22 = true,
          .v23 = true,
          .v24 = true,
          .v25 = true,
          .v26 = true,
          .v27 = true,
          .v28 = true,
          .v29 = true,
          .v30 = true,
          .v31 = true,
        });
    return out;
}

pub fn hash_word_64(input: *const [64]u8, out: *u256) u32 {
    comptime assert(supported);
    assert(@intFromPtr(input) != 0 and @intFromPtr(out) != 0);
    var rc_ptr: [*]const u64 = &round_constants;
    var count: u64 = 23;
    var tmp: u64 = undefined;
    asm volatile (load_64_asm ++ loop_asm ++ compact_r23_asm ++ store_word_6_9_asm
        : [rc] "+r" (rc_ptr),
          [cnt] "+r" (count),
          [tmp] "=&r" (tmp),
        : [in] "r" (input),
          [out] "r" (out),
        : .{
          .memory = true,
          .nzcv = true,
          .v0 = true,
          .v1 = true,
          .v2 = true,
          .v3 = true,
          .v4 = true,
          .v5 = true,
          .v6 = true,
          .v7 = true,
          .v8 = true,
          .v9 = true,
          .v10 = true,
          .v11 = true,
          .v12 = true,
          .v13 = true,
          .v14 = true,
          .v15 = true,
          .v16 = true,
          .v17 = true,
          .v18 = true,
          .v19 = true,
          .v20 = true,
          .v21 = true,
          .v22 = true,
          .v23 = true,
          .v24 = true,
          .v25 = true,
          .v26 = true,
          .v27 = true,
          .v28 = true,
          .v29 = true,
          .v30 = true,
          .v31 = true,
        });
    return 0;
}

/// Permutes two independent Keccak-f[1600] states in parallel using 128-bit ARMv8.2 SHA3.
pub fn permute_2way(state: *[25][2]u64) void {
    comptime assert(supported);
    assert(@intFromPtr(state) != 0);
    var rc_ptr: [*]const u64 = &round_constants;
    var count: u64 = 24;
    asm volatile (load_2way_all_asm ++ loop_2way_asm ++ store_2way_all_asm
        : [rc] "+r" (rc_ptr),
          [cnt] "+r" (count),
        : [st] "r" (state),
        : .{
          .memory = true,
          .nzcv = true,
          .v0 = true,
          .v1 = true,
          .v2 = true,
          .v3 = true,
          .v4 = true,
          .v5 = true,
          .v6 = true,
          .v7 = true,
          .v8 = true,
          .v9 = true,
          .v10 = true,
          .v11 = true,
          .v12 = true,
          .v13 = true,
          .v14 = true,
          .v15 = true,
          .v16 = true,
          .v17 = true,
          .v18 = true,
          .v19 = true,
          .v20 = true,
          .v21 = true,
          .v22 = true,
          .v23 = true,
          .v24 = true,
          .v25 = true,
          .v26 = true,
          .v27 = true,
          .v28 = true,
          .v29 = true,
          .v30 = true,
          .v31 = true,
        });
}

/// Hashes two 32-byte inputs in parallel with zero staging buffer and pruned Round 23.
pub fn hash_2way_32(
    in0: *const [32]u8,
    in1: *const [32]u8,
    out0: *[32]u8,
    out1: *[32]u8,
) void {
    comptime assert(supported);
    assert(@intFromPtr(in0) != 0 and @intFromPtr(in1) != 0);
    var rc_ptr: [*]const u64 = &round_constants;
    var count: u64 = 23;
    var tmp: u64 = undefined;
    asm volatile (load_2way_32_asm ++ loop_2way_asm ++ compact_r23_2way_asm ++ store_2way_32_asm
        : [rc] "+r" (rc_ptr),
          [cnt] "+r" (count),
          [tmp] "=&r" (tmp),
        : [in0] "r" (in0),
          [in1] "r" (in1),
          [out0] "r" (out0),
          [out1] "r" (out1),
        : .{
          .memory = true,
          .nzcv = true,
          .v0 = true,
          .v1 = true,
          .v2 = true,
          .v3 = true,
          .v4 = true,
          .v5 = true,
          .v6 = true,
          .v7 = true,
          .v8 = true,
          .v9 = true,
          .v10 = true,
          .v11 = true,
          .v12 = true,
          .v13 = true,
          .v14 = true,
          .v15 = true,
          .v16 = true,
          .v17 = true,
          .v18 = true,
          .v19 = true,
          .v20 = true,
          .v21 = true,
          .v22 = true,
          .v23 = true,
          .v24 = true,
          .v25 = true,
          .v26 = true,
          .v27 = true,
          .v28 = true,
          .v29 = true,
          .v30 = true,
          .v31 = true,
        });
}

/// Hashes two single-block (<136B) pre-transposed inputs with pruned Round 23.
pub fn hash_2way_single(blocks: *const [17][2]u64, out: *[4][2]u64) void {
    comptime assert(supported);
    assert(@intFromPtr(blocks) != 0 and @intFromPtr(out) != 0);
    var rc_ptr: [*]const u64 = &round_constants;
    var count: u64 = 23;
    asm volatile (load_2way_17_asm ++ loop_2way_asm ++ compact_r23_2way_asm ++ store_2way_q6_9_asm
        : [rc] "+r" (rc_ptr),
          [cnt] "+r" (count),
        : [in] "r" (blocks),
          [out] "r" (out),
        : .{
          .memory = true,
          .nzcv = true,
          .v0 = true,
          .v1 = true,
          .v2 = true,
          .v3 = true,
          .v4 = true,
          .v5 = true,
          .v6 = true,
          .v7 = true,
          .v8 = true,
          .v9 = true,
          .v10 = true,
          .v11 = true,
          .v12 = true,
          .v13 = true,
          .v14 = true,
          .v15 = true,
          .v16 = true,
          .v17 = true,
          .v18 = true,
          .v19 = true,
          .v20 = true,
          .v21 = true,
          .v22 = true,
          .v23 = true,
          .v24 = true,
          .v25 = true,
          .v26 = true,
          .v27 = true,
          .v28 = true,
          .v29 = true,
          .v30 = true,
          .v31 = true,
        });
}

fn fill_2way_block(inputs: *const [2][]const u8, blk: usize, out: *[17][2]u64) void {
    const off = blk * 136;
    inline for (0..2) |m| {
        const msg = inputs[m];
        if (off + 136 <= msg.len) {
            for (0..17) |lane| {
                out[lane][m] = std.mem.readInt(u64, msg[off + lane * 8 ..][0..8], .little);
            }
        } else if (off <= msg.len) {
            var pad: [136]u8 = @splat(0);
            const rem = msg.len - off;
            @memcpy(pad[0..rem], msg[off..]);
            pad[rem] ^= 0x01;
            pad[135] ^= 0x80;
            for (0..17) |lane| {
                out[lane][m] = std.mem.readInt(u64, pad[lane * 8 ..][0..8], .little);
            }
        } else {
            for (0..17) |lane| out[lane][m] = 0;
        }
    }
}

/// Hashes two arbitrary-length inputs in parallel using 128-bit ARMv8.2 SHA3.
pub fn hash_2way_varlen(inputs: *const [2][]const u8, out: *[2][32]u8) void {
    comptime assert(supported);
    if (inputs[0].len == 32 and inputs[1].len == 32) {
        hash_2way_32(inputs[0][0..32], inputs[1][0..32], &out[0], &out[1]);
        return;
    }
    const b0 = inputs[0].len / 136 + 1;
    const b1 = inputs[1].len / 136 + 1;
    const max_blocks = @max(b0, b1);
    if (max_blocks == 1) {
        var tr: [17][2]u64 align(16) = undefined;
        var dg: [4][2]u64 align(16) = undefined;
        fill_2way_block(inputs, 0, &tr);
        hash_2way_single(&tr, &dg);
        inline for (0..2) |m| {
            inline for (0..4) |lane| {
                std.mem.writeInt(u64, out[m][lane * 8 ..][0..8], dg[lane][m], .little);
            }
        }
        return;
    }
    var state: [25][2]u64 align(16) = @splat(@splat(0));
    var tr: [17][2]u64 align(16) = undefined;
    for (0..max_blocks) |blk| {
        fill_2way_block(inputs, blk, &tr);
        for (0..17) |lane| {
            state[lane][0] ^= tr[lane][0];
            state[lane][1] ^= tr[lane][1];
        }
        permute_2way(&state);
        if (b0 == blk + 1) {
            inline for (0..4) |lane| {
                std.mem.writeInt(u64, out[0][lane * 8 ..][0..8], state[lane][0], .little);
            }
        }
        if (b1 == blk + 1) {
            inline for (0..4) |lane| {
                std.mem.writeInt(u64, out[1][lane * 8 ..][0..8], state[lane][1], .little);
            }
        }
    }
}

test "keccak_arm64 matches std Keccak256 on 32B, 64B, and permute" {
    if (!supported) return;
    var rng = std.Random.DefaultPrng.init(0x5eed_cafe_1600_2560);
    const rand = rng.random();
    for (0..64) |_| {
        var in32: [32]u8 = undefined;
        rand.bytes(&in32);
        var exp32: [32]u8 = undefined;
        std.crypto.hash.sha3.Keccak256.hash(&in32, &exp32, .{});
        try std.testing.expectEqualSlices(u8, &exp32, &hash_32(&in32));
        var word32: u256 = 0;
        try std.testing.expectEqual(@as(u32, 0), hash_word_32(&in32, &word32));
        try std.testing.expectEqual(std.mem.readInt(u256, &exp32, .big), word32);

        var in64: [64]u8 = undefined;
        rand.bytes(&in64);
        var exp64: [32]u8 = undefined;
        std.crypto.hash.sha3.Keccak256.hash(&in64, &exp64, .{});
        try std.testing.expectEqualSlices(u8, &exp64, &hash_64(&in64));
        var word64: u256 = 0;
        try std.testing.expectEqual(@as(u32, 0), hash_word_64(&in64, &word64));
        try std.testing.expectEqual(std.mem.readInt(u256, &exp64, .big), word64);

        var st: [25]u64 = @splat(0);
        @memcpy(std.mem.sliceAsBytes(st[0..8]), &in64);
        st[8] = 0x01;
        st[16] = 0x8000_0000_0000_0000;
        permute(&st);
        try std.testing.expectEqualSlices(u8, &exp64, std.mem.sliceAsBytes(st[0..4]));
    }
}
