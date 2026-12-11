//! Cryptographic primitives for Base: hashes, curves, and EVM precompile math.
//! Mirrors the crypto pieces of base/base `crates/common/precompiles` and alloy/revm
//! dependencies, implemented from scratch on the Zig standard library only.

const std = @import("std");

pub const keccak = @import("keccak.zig");
pub const keccak256 = keccak.keccak256;
pub const sha256 = @import("sha256.zig");
pub const ripemd160 = @import("ripemd160.zig");
pub const blake2f = @import("blake2f.zig");
pub const secp256k1 = @import("secp256k1/root.zig");
pub const bench = @import("bench.zig");
pub const montgomery = @import("montgomery.zig");
pub const safegcd = @import("safegcd.zig");
pub const ct = @import("ct.zig");
pub const arm64_u256 = @import("arm64_u256.zig");
pub const x86_64_u256 = @import("x86_64_u256.zig");
pub const kzg = @import("kzg/root.zig");
pub const bls12_381 = @import("bls12_381/root.zig");
pub const bigint = @import("bigint.zig");
pub const modexp = @import("modexp.zig");
pub const p256 = @import("p256.zig");
pub const p256_x86 = @import("p256_x86.zig");
pub const precompile_p256verify = p256.precompile_p256verify;
pub const bn254 = @import("bn254/root.zig");
pub const pq = @import("pq/root.zig");
pub const scheme = @import("scheme/root.zig");

test {
    _ = @import("wycheproof_tests.zig");
    std.testing.refAllDecls(@This());
}
