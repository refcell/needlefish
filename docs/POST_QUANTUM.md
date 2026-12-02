# Post-Quantum Cryptography in needlefish

This document records the post-quantum cryptography (PQC) architecture, assumptions,
standards alignment, and verification strategy for `needlefish`.

## Motivation & Standards Alignment

Following the NSA December 2, 2026 advisory calling for immediate transition to
post-quantum cryptography under **CNSA 2.0** and Ethereum / Base's post-quantum
roadmap, `needlefish` adopts CNSA 2.0 parameter sets and NIST FIPS standards while
preserving 100% backward compatibility with existing Ethereum/Base consensus, mainnet
block replay, and classical libp2p peers:

| Layer | Algorithm | Standard | CNSA 2.0 / Roadmap Role |
| --- | --- | --- | --- |
| XOF / Hash | SHA3-256, SHA3-512, SHAKE128, SHAKE256 (+ SIMD batch) | NIST FIPS 202 | Core sponge for ML-KEM / ML-DSA |
| Key Establishment | ML-KEM-1024 (+ 512/768) & Hybrid X25519+ML-KEM-1024 / X-Wing | NIST FIPS 203, CFRG C2PRI | P2P forward secrecy (harvest-now-decrypt-later protection) |
| Digital Signatures | ML-DSA-87 (+ 44/65) | NIST FIPS 204 | P2P peer authentication, PQ unsafe-block gossip, EVM precompiles |
| Stateful Hash Signatures | LMS SHA-256/192 (+ SHA-256/256) | NIST SP 800-208 / RFC 8554 | CNSA 2.0 software, genesis, snapshot, and upgrade artifact signing |
| EVM Verification | `VERIFY_MLDSA44` (`0x12`), `VERIFY_MLDSA65` (`0x13`), `VERIFY_MLDSA87` (`0x14`) | EIP-8355 (Draft) | On-chain PQ smart accounts and bridges (opt-in gated) |

## Recorded Assumptions & Design Decisions

1. **Zero external dependencies (AGENTS.md rule 4).**
   All PQ primitives live in `src/common/crypto/pq/` using only the Zig 0.17.1 standard
   library. `std.crypto` is used strictly as a differential test oracle and baseline for
   benchmarks, never as the hot-path implementation.
2. **Mainnet/testnet replay parity is sacred.**
   - EIP-8355 EVM precompiles (`0x12`, `0x13`, `0x14`) are gated behind an explicit
     opt-in flag (`BlockEnv.post_quantum_precompiles`, default `false`). Existing
     Ethereum forks (`Osaka`) and Base upgrades (`Azul`..`Zenith`) remain bit-identical.
   - Classical libp2p (`/noise`) and classical OP Stack unsafe-block gossip topics
     (`/optimism/<chain_id>/<v>/blocks`) remain fully supported for interoperability.
3. **Hybrid defense-in-depth + explicit cryptographic agility.**
   - libp2p transport adds `/noise-pq/1.0.0` implementing
     `Noise_XXhfs_25519+MLKEM1024_ChaChaPoly_SHA256`: classical X25519 DH combined with
     ephemeral ML-KEM-1024 (`ekem1` in message 1, `ckem1` in message 2, mixed into the
     Noise `SymmetricState` transcript via `MixHash` + `MixKey`), plus dual classical
     secp256k1 + ML-DSA-87 identity authentication binding the peer's classical `PeerId`
     and PQ identity key to the static key and transcript.
   - Negotiated via `multistream-select` with explicit operator policy
     `--p2p.pq.mode=off|prefer|require`:
     - `off`: classical `/noise` only (default for strict legacy parity).
     - `prefer`: offers `["/noise-pq/1.0.0", "/noise"]`, upgrading PQ peers while falling
       back to classical peers.
     - `require`: offers `["/noise-pq/1.0.0"]` only; rejects any classical downgrade.
4. **Post-Quantum Unsafe-Block Gossip.**
   - A quantum adversary able to run Shor's algorithm against secp256k1 could forge
     unsafe-block gossip messages in real time.
   - PQ gossip carries a hybrid signature (classical secp256k1 + CNSA 2.0 ML-DSA-87 over
     domain-separated `needlefish-pq-unsafe-block-v1 || chain_id || payload_hash`) on
     dedicated PQ block topics `/optimism/<chain_id>/<v>/blocks/pq`, controlled by
     `--p2p.pq.gossip=off|hybrid|require`.
5. **EIP-8355 over EIP-8051 for EVM ML-DSA precompiles.**
   - EIP-8355 covers all three FIPS 204 levels (`0x12` ML-DSA-44, `0x13` ML-DSA-65,
     `0x14` ML-DSA-87 — including CNSA 2.0 ML-DSA-87), uses standard compressed FIPS 204
     public keys (`pubkey || signature || message`), supports variable-length messages
     with empty context (`ctx = ""`), charges `BASE + 6 * ceil(max(0, L - PK - SIG) / 32)`
     with `BASE = 6500 / 9000 / 13500`, and always returns 32-byte `0x00..01` or
     `0x00..00` without reverting on invalid cryptographic input.
6. **Constant-time discipline & TigerStyle.**
   - Secret-dependent paths (ML-KEM implicit rejection, ML-DSA signing masks, message
     decoding) route masks through `src/common/crypto/ct.zig` (`ct.barrier`, `ct.equal`,
     `ct.select`) and zeroize secret stack temporaries with `std.crypto.secureZero`.
   - Static allocation, bounded loops, no recursion, functions <= 70 lines, lines <= 100
     columns, >= 2 assertions per function.

## Verification Proof Standard

Every component is proven with non-trivial verification:
- **Differential testing:** Byte-for-byte parity against Zig `std.crypto` oracles across
  thousands of seeded inputs and edge cases (including implicit-rejection ciphertexts,
  non-canonical encodings, context strings, and EIP-8355 vectors).
- **Benchmarks:** Head-to-head ReleaseFast ns/op comparisons against `std.crypto`, plus
  EVM precompile ns/gas DoS analysis against `ecrecover` (~9.5 ns/gas) and P2P handshake
  latency measurements.
- **Constant-time inspection:** ReleaseFast assembly checks for secret-handling routines.
- **Fuzzing:** Seeded + coverage-guided `std.testing.fuzz` targets for all decoders,
  verifiers, precompiles, and Noise/gossip parsers.
- **Deterministic Simulation Testing (DST):** Full cluster simulation with a simulated
  quantum adversary holding the sequencer's classical secp256k1 private key plus active
  downgrade attacks, crashes, partitions, restarts, and clock skew across deterministic
  seeds.
