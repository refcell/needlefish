//! ARMv8.2-A SHA3 (`eor3`, `rax1`, `xar`, `bcax`) Keccak-f[1600] acceleration.
//!
//! Keeps all 25 lanes in `v0..v24`, parity/`d` in `v25..v31`, and runs the 24-round loop
//! completely in-register with zero stack spills inside the loop.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;

pub const supported: bool = builtin.cpu.arch == .aarch64 and
    std.Target.aarch64.featureSetHas(builtin.cpu.features, .sha3);

const round_constants: [24]u64 align(16) = .{
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};

/// 24-round in-register Keccak-f[1600] loop over `v0..v24` using `rc` pointer and `cnt` counter.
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
const load_round0_32_asm =
    "ldr d0, [%[in], #0]\n" ++
    "ldr d1, [%[in], #8]\n" ++
    "ldr d2, [%[in], #16]\n" ++
    "ldr d3, [%[in], #24]\n" ++
    "mov %[tmp], #1\n" ++
    "fmov d4, %[tmp]\n" ++
    "mov %[tmp], #0x8000000000000000\n" ++
    "fmov d16, %[tmp]\n" ++
    "movi v31.2d, #0\n" ++
    "eor v25.16b, v1.16b, v16.16b\n" ++
    "rax1 v30.2d, v4.2d,  v25.2d\n" ++
    "rax1 v26.2d, v0.2d,  v2.2d\n" ++
    "rax1 v27.2d, v25.2d, v3.2d\n" ++
    "rax1 v29.2d, v2.2d,  v4.2d\n" ++
    "rax1 v28.2d, v3.2d,  v0.2d\n" ++
    "xar v10.2d, v1.2d,  v26.2d, #63\n" ++
    "xar v20.2d, v2.2d,  v27.2d, #2\n" ++
    "xar v5.2d,  v3.2d,  v29.2d, #36\n" ++
    "xar v15.2d, v4.2d,  v28.2d, #37\n" ++
    "xar v8.2d,  v16.2d, v26.2d, #19\n" ++
    "eor v0.16b, v0.16b, v30.16b\n" ++
    "xar v1.2d,  v26.2d, v31.2d, #20\n" ++
    "xar v2.2d,  v27.2d, v31.2d, #21\n" ++
    "xar v3.2d,  v29.2d, v31.2d, #43\n" ++
    "xar v4.2d,  v28.2d, v31.2d, #50\n" ++
    "xar v6.2d,  v28.2d, v31.2d, #44\n" ++
    "xar v7.2d,  v30.2d, v31.2d, #61\n" ++
    "xar v9.2d,  v27.2d, v31.2d, #3\n" ++
    "xar v11.2d, v27.2d, v31.2d, #58\n" ++
    "xar v12.2d, v29.2d, v31.2d, #39\n" ++
    "xar v13.2d, v28.2d, v31.2d, #56\n" ++
    "xar v14.2d, v30.2d, v31.2d, #46\n" ++
    "xar v16.2d, v30.2d, v31.2d, #28\n" ++
    "xar v17.2d, v26.2d, v31.2d, #54\n" ++
    "xar v18.2d, v27.2d, v31.2d, #49\n" ++
    "xar v19.2d, v29.2d, v31.2d, #8\n" ++
    "xar v21.2d, v29.2d, v31.2d, #9\n" ++
    "xar v22.2d, v28.2d, v31.2d, #25\n" ++
    "xar v23.2d, v30.2d, v31.2d, #23\n" ++
    "xar v24.2d, v26.2d, v31.2d, #62\n" ++
    chi_asm ++
    "ldr d25, [%[rc]], #8\n" ++
    "eor v0.8b, v0.8b, v25.8b\n";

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

const store_out_asm =
    "str d0, [%[out], #0]\n" ++ "str d1, [%[out], #8]\n" ++
    "str d2, [%[out], #16]\n" ++ "str d3, [%[out], #24]\n";

pub fn permute(state: *[25]u64) void {
    comptime assert(supported);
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

inline fn hash_fixed_raw(
    comptime load_asm: []const u8,
    comptime rounds: u64,
    input: [*]const u8,
) [32]u8 {
    comptime assert(supported);
    var out: [32]u8 align(16) = undefined;
    var rc_ptr: [*]const u64 = &round_constants;
    var count: u64 = rounds;
    var tmp: u64 = undefined;
    asm volatile (load_asm ++ loop_asm ++ store_out_asm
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

const store_word_asm =
    "rev64 v0.8b, v0.8b\n" ++ "rev64 v1.8b, v1.8b\n" ++
    "rev64 v2.8b, v2.8b\n" ++ "rev64 v3.8b, v3.8b\n" ++
    "str d0, [%[out], #24]\n" ++ "str d1, [%[out], #16]\n" ++
    "str d2, [%[out], #8]\n" ++ "str d3, [%[out], #0]\n";

inline fn hash_fixed_word(
    comptime load_asm: []const u8,
    comptime rounds: u64,
    input: [*]const u8,
    out: *u256,
) u32 {
    comptime assert(supported);
    var rc_ptr: [*]const u64 = &round_constants;
    var count: u64 = rounds;
    var tmp: u64 = undefined;
    asm volatile (load_asm ++ loop_asm ++ store_word_asm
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

pub fn hash_32(input: *const [32]u8) [32]u8 {
    return hash_fixed_raw(load_round0_32_asm, 23, input);
}

pub fn hash_64(input: *const [64]u8) [32]u8 {
    return hash_fixed_raw(load_64_asm, 24, input);
}

pub fn hash_word_32(input: *const [32]u8, out: *u256) u32 {
    return hash_fixed_word(load_round0_32_asm, 23, input, out);
}

pub fn hash_word_64(input: *const [64]u8, out: *u256) u32 {
    return hash_fixed_word(load_64_asm, 24, input, out);
}
