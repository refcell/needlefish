//! Post-quantum cryptography primitives for needlefish (CNSA 2.0 + Ethereum/Base PQ).
//!
//! Zero external dependencies; implemented in TigerStyle Zig on top of `keccak.zig` and
//! `ct.zig`. `std.crypto` serves strictly as a differential test oracle and benchmark baseline.

const std = @import("std");

pub const shake = @import("shake.zig");
pub const ml_kem = @import("ml_kem.zig");
pub const hybrid_kem = @import("hybrid_kem.zig");
pub const ml_dsa = @import("ml_dsa.zig");
pub const bench_kem = @import("bench_kem.zig");
pub const bench_dsa = @import("bench_dsa.zig");
pub const lms = @import("lms.zig");
pub const bench_lms = @import("bench_lms.zig");

pub const Sha3_256 = shake.Sha3_256;
pub const Sha3_512 = shake.Sha3_512;
pub const Shake128 = shake.Shake128;
pub const Shake256 = shake.Shake256;

pub const MlKem512 = ml_kem.MlKem512;
pub const MlKem768 = ml_kem.MlKem768;
pub const MlKem1024 = ml_kem.MlKem1024;

pub const XWing = hybrid_kem.XWing;
pub const X25519MlKem1024 = hybrid_kem.X25519MlKem1024;

pub const MlDsa44 = ml_dsa.MlDsa44;
pub const MlDsa65 = ml_dsa.MlDsa65;
pub const MlDsa87 = ml_dsa.MlDsa87;

pub const LmsCnsa2 = lms.Cnsa2;
pub const LmsCnsa2Small = lms.Cnsa2Small;

test {
    std.testing.refAllDecls(@This());
}
