# needlefish

[![Zig](https://img.shields.io/badge/Zig-0.17.1-F7A41D?style=for-the-badge&logo=zig&logoColor=white)](#installation)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey?style=for-the-badge&logo=linux&logoColor=white)](#installation)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen?style=for-the-badge)](#design)
[![Status](https://img.shields.io/badge/status-alpha-yellow?style=for-the-badge)](#status)
[![License](https://img.shields.io/badge/license-MIT-blue?style=for-the-badge)](LICENSE)

**[Base](https://base.org), the Ethereum L2, rewritten from scratch in Zig.**

needlefish is a complete Base node stack: execution client, rollup consensus node, block
builder, batcher, and fault-proof tooling, built on the Zig standard library and nothing
else. It is a ground-up port of [base/base](https://github.com/base/base) and keeps its
layout, so every crate there has an obvious home here. L2 blocks are full blocks at Base's
native 200 ms cadence.

<p align="center">
  <img src="docs/assets/base-up-demo.gif" width="800"
    alt="base up showing a live needlefish Base mainnet node: every block executed and checked">
</p>

## Highlights

- **Syncs Base mainnet.** A needlefish node has executed more than 2 million consecutive
  mainnet blocks from a verified snapshot, with every block's state root, receipts root, gas,
  bloom, and hash matching the canonical chain. Its safe and finalized heads match
  mainnet.base.org's.
- **Zero dependencies.** Keccak, secp256k1, BN254, BLS12-381, KZG, brotli, the EVM, the trie,
  the storage engine, devp2p, HTTP, and JSON-RPC are all implemented here.
- **Tested like a database.** Deterministic simulation of the whole cluster with fault
  injection, coverage-guided fuzzing of every decoder, and differential tests against public
  Ethereum vectors.
- **Fast (Kingfisher EVM).** Executes Base mainnet blocks 1.3x faster than base/base's node
  (revm), and Kingfisher — needlefish's 3-tier zero-dependency EVM (cold lazy-JUMPDEST + OSR,
  `preserve_none` TCO interpreter, and zero-LLVM native AArch64/x86_64 JIT) — outperforms
  Guillotine Beta across all three modes (1.46x JIT, 1.46x Warm,
  1.44x Cold), runs 2.34x faster than revmc (LLVM 22),
  and 2.5–11.5x faster than evm2, gevm, revm, evmone, ethrex, and geth. See
  the [benchmarks](#benchmarks).

## Status

needlefish runs on Base mainnet as a verifying node. The first one started from Base's public
reth snapshot at block 54528124 and accepted it only after recomputing the state root from
every account and storage slot. By November 13, 2026, it had executed 2.3 million
consecutive blocks. At the tip it executes the sequencer-signed block from Base's consensus
gossip network as soon as it arrives, checks it like any other block, and falls back to
execution-layer peers when gossip is late. Over its latest 44,000 blocks, 99% came from
gossip and the median lag was 22 ms (p90 59 ms, p99 284 ms). In the recording above,
`base up` shows 299 consecutive blocks in 60 s, every check passing, at 33 ms of lag on
average (median 23 ms, at most 273 ms). About 1 block in 500 still takes over a second, when
the disk it shares with other workloads is busy. Every 5 minutes, a sampler compares
balances, nonces, code, storage, and proofs at the head with the public chain; it has found
0 mismatches in 7,266 calls.

## Installation

```sh
git clone https://github.com/refcell/needlefish && cd needlefish
just release
```

`just release` needs [just](https://github.com/casey/just) and `curl`. It uses Zig 0.17.1 from
your `PATH`, or downloads it, and writes optimized binaries to `zig-out/bin`. There are no
other build dependencies and no tagged releases yet; build from `main`.

## Usage

Everything ships in one binary, `base`, with a subcommand for each of base/base's entry
points: `node`, `consensus`, `batcher`, `proposer`, `challenger`, `replay`, operator tools,
and more. Run `base` with no arguments to list them.

### Run a Base mainnet node

```sh
base up
```

`base up` takes a machine from nothing to a node at the tip of Base mainnet:

1. It checks the setup first: disk space, ports, and the L1 endpoints.
2. It downloads Base's latest public snapshot and imports it. The import recomputes the state
   root from every account and storage slot and requires it to match the snapshot block's
   header.
3. It runs the execution node, which executes and checks every block it gets from peers.
4. It runs the consensus node, which derives the safe and finalized heads from Ethereum L1.

Run it again to resume after an interruption; it never re-imports over a verified database.
On a datadir where a node is already running, it shows that node's live view instead. The
[mainnet guide](docs/MAINNET.md) covers the hardware it needs (about 3.5 TB of NVMe), each
step in detail, and the node's current limits.

### History and transactions

The execution node keeps a bounded window of history, not all of it. Started with
`--archive <file>`, it stores every block it executes on disk: the block, its transactions
and receipts, and the value each account, storage slot, and trie node had before the block
changed it. State queries (`eth_getBalance`, `eth_getCode`, `eth_getStorageAt`,
`eth_getTransactionCount`, `eth_call`, `eth_getProof`) then answer at any block in the
window, by number or by hash. Blocks, transactions, and receipts are served from the window
once they leave the 16,384-block in-memory ring.

The file has a fixed size, `--archive.size-gb` (default 512). On mainnet a block takes
about 343 KiB, or 141 GiB a day, so the default holds about 1.5 million blocks, or 3.6
days. When the file is full, the oldest blocks go. A block outside the window is refused
with an error that names the window. A full archive is out of reach for this design: at
today's density, mainnet's 56 million blocks would need about 20 TB, ten times the node's
whole database. A node that starts from a snapshot has also never executed the older
blocks. Use an archive endpoint for those.

`eth_sendRawTransaction` checks the transaction and adds it to the node's pool
(`txpool_status`, the `pending` nonce). With `--rollup.sequencer-http
https://mainnet-sequencer.base.org`, it also forwards the transaction to the Base sequencer
and returns the sequencer's answer, as base/base and op-geth do.

On a mainnet node that archived 23,754 blocks, 1,734 state answers at past blocks (balances,
nonces, code, storage, and `eth_call`, by number and by hash) and blocks, transactions, and
receipts from the archive all matched mainnet.base.org. Twenty `eth_getProof` answers
matched base.drpc.org exactly; mainnet.base.org does not serve proofs that old.

### Replay mainnet blocks

```sh
just replay        # fetch the latest 10 Base mainnet blocks and replay them offline
just replay 100    # the same for the latest 100
```

Replay fetches recent blocks and the state they touch from public RPC, re-executes them
offline, and checks every header field against the chain. It needs no snapshot and no disk
beyond a small cache. [Learn how replay works](docs/REPLAY.md).

### Differential fuzzing adapter

```sh
zig build -Doptimize=ReleaseSafe
zig-out/bin/base diff-adapter < requests.jsonl
```

`base diff-adapter` runs one block per JSON line on needlefish's block execution path, with
pre-state from a stateless witness, and answers with every header field, receipt, and state
change it computes. A differential fuzz harness compares those answers with base/base and
other clients. The protocol and its code live in `src/infra/diff_adapter`.

Its `trie` mode (base/base's `TRIE_PROTOCOL.md`) applies blocks of state writes given in
hashed key space to needlefish's own on-disk database in the request's `trie.dir`: disk mode,
committed as the node commits a block (`StateDb.commit_hashed`, `Database.commit_applied`),
with native unwinds and eth_getProof's proofs. Its `variants` are other root paths: `sparse`
(the stateless `SparseState`), `state-trie` (the in-memory `StateTrie`), `hash-builder` (the
whole state from scratch), `disk-small` (the primary's path over a database at the smallest
sizes the node allows, so it flushes and checkpoints every block and compacts every few),
`disk-small-reopen` (the same, restarted after every block, cleanly or as a crash), `disk-deep`
(blocks split into blocks of 8 + 8 writes over even smaller entries, so its trees reach level
2), and, when the request carries preimages, `node-address` (the durable node's address-keyed
path). Its coverage is `nf:edge:<index>` of the trie, state database and storage engine
functions only.

For coverage-guided fuzzing, build with `-Ddiff-coverage` and set `BASE_DIFF_COVERAGE=1`:

```sh
zig build -Doptimize=ReleaseSafe -Ddiff-coverage -p zig-out-coverage
BASE_DIFF_COVERAGE=1 zig-out-coverage/bin/base diff-adapter < requests.jsonl
```

Each response then carries `"coverage": {"nf:<feature>": <count>, ...}`, which the harness
does not compare:

- `nf:op:<opcode>:<fork>:d<depth>`: instructions by EVM fork and call depth bucket.
- `nf:exit:<opcode>:<outcome>`: the instruction that ended a frame's run, and how.
- `nf:pre:<address>:l<k>[w]:<result>`: precompile calls by input length (`2^(k-1)` up to
  `2^k` bytes, `w` for whole words) and result.
- `nf:native:<contract>:<selector>:<result>[:<revert selector>]`: native precompile calls;
  B-20 tokens appear by variant.
- `nf:tx:<type>:<outcome>`: transactions by type: `ok`, `failed`, or the rejection.
- `nf:edge:<index>`: compiler edge counters (`-ffuzz`, 8-bit, so counts wrap at 256) inside
  EVM and crypto functions, reset per request. Indices are stable for one binary only.

The flag needs an optimized build (the LLVM backend emits the counters), and it does not
change results. It instruments the whole `base` module, so the binary runs about 1.7x slower
with coverage off and 1.9x with it on (ReleaseSafe, synthetic fuzz requests). A request that
first fills a cache (code analysis, the warm-address set) can show a few more edges than the
same request later. Without the flag the hooks compile away; the variable then makes the adapter
exit with an error rather than report nothing.

The same `-Ddiff-coverage` build adds a `fuzz_coverage` JSON-RPC method to `base node`, on the
normal HTTP port, for a coverage-guided JSON-RPC fuzzer:

```sh
zig build -Doptimize=ReleaseSafe -Ddiff-coverage -p zig-out-coverage
zig-out-coverage/bin/base node --chain genesis.json --http.port 8545
curl -s localhost:8545 -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"fuzz_coverage","params":[]}'
```

It answers `{"counters": <kept counters>, "hits": [[index, count], ...]}`: every kept edge
counter hit since the previous call (or process start), by index, with its 8-bit count, and
then zeroes all counters. An index is the counter's position among the kept ones, stable for
one binary. Kept counters lie in functions named with one of the comma-separated prefixes in
`BASE_RPC_COVERAGE_PREFIXES`, by default the JSON-RPC serving code (HTTP, JSON-RPC, JSON, the
RPC handlers and tracers, block-store lookups, RLP and consensus types, the EVM, and crypto):
`utilities.http.,utilities.rpc.,utilities.json.,execution.rpc.,execution.node.block_store.,`
`common.rlp.,common.consensus.,execution.evm.,common.crypto.`. Counters are process-wide and
not atomic, so send requests one at a time. Block import and timers also run some kept code
(the EVM, RLP, the HTTP server), so discard the reading after the chain advances. Without the
flag the method does not exist (-32601).

### Local devnet

The devnet runs natively, with no Docker and no external L1: needlefish brings its own L1 dev
chain.

```sh
just devnet up       # generate configs and start every component
just devnet status   # processes and chain heads
just devnet smoke    # end to end: an L2 transaction is sequenced, batched, and derived
just devnet logs     # follow every log
just devnet down     # stop everything
just devnet reset    # wipe the devnet and start fresh
```

| Process | Command | Ports |
| --- | --- | --- |
| L1 dev chain | `base node --dev-l1` | http 8545, beacon 5052 |
| L2 sequencer EL | `base node` | http 9545, engine 9551 |
| L2 sequencer CL | `base consensus --sequencer` | rpc 7545 |
| Batcher | `base batcher` | metrics 7300 |
| L2 verifier EL | `base node` | http 10545, engine 10551 |
| L2 verifier CL | `base consensus` | rpc 8547 |

L1 is chain 900 with 2 s blocks; L2 is chain 901 with 200 ms blocks and every hardfork active
at genesis. Prefunded accounts come from the public dev mnemonic
`test test test test test test test test test test test junk`. Everything the devnet writes,
including its generated JWT secret, stays in a git-ignored `.devnet` directory. The
[devnet guide](docs/DEVNET.md) documents every process, flag, and the smoke test.

## Design

- **Zero dependencies.** Only the Zig standard library: no C libraries and no vendored code.
- **TigerStyle.** Assertions on every precondition, postcondition, and invariant; static
  allocation at startup; every loop and queue bounded; no recursion; short functions. Read
  the [style guide](docs/TIGER_STYLE.md).
- **Deterministic simulation testing.** All network, disk, time, and randomness go through an
  injected IO layer. The simulator runs the real components on simulated infrastructure with
  fault injection, and any run replays exactly from its seed.
- **Fuzzed.** Every decoder, parser, and state machine has a coverage-guided fuzz target and a
  seeded fuzz run that executes with the normal test suite.
- **io_uring.** Completion-based IO on Linux, kqueue on macOS, and the same API in simulation.

The [architecture overview](docs/ARCHITECTURE.md) shows how the pieces fit together.

## Benchmarks

### Kingfisher EVM vs modern EVMs (25 canonical workloads)

**Kingfisher** is needlefish's 3-tier zero-dependency EVM (`src/execution/evm/`): **Tier 0**
cold lazy-JUMPDEST with on-stack replacement (OSR), **Tier 1** `preserve_none` tail-call
direct-threaded 8-byte schedule with opcode fusions, and **Tier 2** zero-LLVM native AArch64/x86_64
JIT.

Measured December 4, 2026 (`58d1641`) on Apple Silicon (`ARM64_T6041`, macOS 27.2, Zig 0.17.1
`ReleaseFast`, P-core pinned via `taskpolicy -t 0 -l 0`) across all 25 canonical cross-EVM
workloads (21 from `alloy-rs/evm2` + 4 hot-loop benchmarks), 3 interleaved rounds per mode
with rotated engine order and 0-tolerance differential verification (**0 mismatches**
across 1,575 runs on `success`, exact `gas_used`, and byte-for-byte `output_hex`). Both
**Warm** and **Cold** run Kingfisher strictly in interpreter mode (`tier_mode = .interpreter`,
`jit_compiled = false`) to stay apples-to-apples with Guillotine (`enable_jit = false`), and all
competitors are compiled at maximum native performance (`evm2` Rust nightly TCO + fat LTO,
`revm`/`revmc` with GMP + `map-foldhash` + native, `evmone` `-O3 -mcpu=native` + LTO,
`gevm`/`geth` `GOARM64=v8.2`). Values are the 3-round median of per-run medians.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/bench/kingfisher-overview-dark.svg">
  <img src="docs/assets/bench/kingfisher-overview-light.svg" alt="Cross-EVM relative execution speed across JIT, Warm interpreter, and Cold first-run modes" width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/bench/kingfisher-vs-guillotine-dark.svg">
  <img src="docs/assets/bench/kingfisher-vs-guillotine-light.svg" alt="Per-workload speedup ratio of Kingfisher vs Guillotine Beta across all 25 workloads in JIT, Warm, and Cold modes" width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/bench/kingfisher-jit-pareto-dark.svg">
  <img src="docs/assets/bench/kingfisher-jit-pareto-light.svg" alt="Kingfisher 3-tier architecture and JIT compile latency vs steady-state execution time frontier" width="100%">
</picture>

<details>
<summary><strong>Summary table</strong> — geometric mean speedup across all 25 workloads (JIT, Warm, Cold)</summary>

| Mode | Kingfisher vs | Geomean speedup | Wins |
| --- | --- | ---: | ---: |
| **JIT** (Tier 2) | **Guillotine Beta JIT** (`9c591b5`) | **1.46x** | 25 / 25 |
| **JIT** (Tier 2) | **revmc** (`LLVM 22 + GMP/foldhash, 6860b6f7`) | **2.34x** | 25 / 25 |
| **Warm** (interp) | **Guillotine Beta** (`9c591b5`) | **1.46x** | 25 / 25 |
| **Warm** (interp) | evm2 (`e80df9c4, nightly TCO`) | **2.52x** | 25 / 25 |
| **Warm** (interp) | revm (`61eb0f23, GMP/foldhash`) | **3.58x** | 25 / 25 |
| **Warm** (interp) | gevm (`42d4e2f3, GOARM64=v8.2`) | **3.69x** | 25 / 25 |
| **Warm** (interp) | evmone Baseline (`v0.25.0, native+LTO`) | **3.74x** | 25 / 25 |
| **Warm** (interp) | ethrex-levm (`fc7d6925, native+LTO`) | **5.11x** | 25 / 25 |
| **Warm** (interp) | evmone Advanced (`v0.25.0, native+LTO`) | **6.67x** | 25 / 25 |
| **Warm** (interp) | geth (`bbafd66b, GOARM64=v8.2`) | **11.4x** | 25 / 25 |
| **Cold** (interp) | **Guillotine Beta** (`9c591b5`) | **1.44x** | 25 / 25 |
| **Cold** (interp) | evm2 (`e80df9c4, nightly TCO`) | **2.72x** | 25 / 25 |
| **Cold** (interp) | gevm (`42d4e2f3, GOARM64=v8.2`) | **3.00x** | 25 / 25 |
| **Cold** (interp) | evmone Baseline (`v0.25.0, native+LTO`) | **3.31x** | 25 / 25 |
| **Cold** (interp) | revm (`61eb0f23, GMP/foldhash`) | **3.91x** | 25 / 25 |
| **Cold** (interp) | evmone Advanced (`v0.25.0, native+LTO`) | **5.54x** | 25 / 25 |
| **Cold** (interp) | ethrex-levm (`fc7d6925, native+LTO`) | **9.06x** | 25 / 25 |
| **Cold** (interp) | geth (`bbafd66b, GOARM64=v8.2`) | **11.5x** | 25 / 25 |

</details>

<details>
<summary><strong>JIT breakdown</strong> — Tier 2 native compilation + steady-state execution (25 workloads)</summary>

| Workload | Gas | Kingfisher JIT (compile) | Guillotine JIT (compile) | revmc (compile) | vs Guillotine JIT | vs revmc |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `snailtracer` | 205,087,902 | **5.28 ms** (588.2 µs) | 7.65 ms (298.7 µs) | 13.43 ms (4.21 s) | **1.45x** | **2.54x** |
| `erc20_transfer` | 13,529,850 | **1.96 ms** (199.4 µs) | 2.34 ms (73.17 µs) | 2.49 ms (161.12 ms) | **1.20x** | **1.27x** |
| `hash_10k` | 2,572,907 | **1.32 ms** (68.83 µs) | 1.33 ms (8.12 µs) | 1.42 ms (10.89 ms) | **1.01x** | **1.07x** |
| `fibonacci` | 84,203 | **916 ns** (48.62 µs) | 1.04 µs (4.58 µs) | 1.29 µs (6.59 ms) | **1.14x** | **1.41x** |
| `factorial` | 87,203 | **1.12 µs** (47.17 µs) | 1.58 µs (5.38 µs) | 2.33 µs (6.81 ms) | **1.41x** | **2.07x** |
| `bswap64` | 21,986 | **167 ns** (81.38 µs) | 375 ns (13.33 µs) | 583 ns (13.03 ms) | **2.25x** | **3.49x** |
| `counter` | 43,363 | **208 ns** (63.62 µs) | 375 ns (7.67 µs) | 584 ns (8.31 ms) | **1.80x** | **2.81x** |
| `weth` | 51,318 | **584 ns** (164.9 µs) | 834 ns (60.08 µs) | 1.25 µs (99.48 ms) | **1.43x** | **2.14x** |
| `usdc_proxy` | 25,644 | **208 ns** (115.2 µs) | 334 ns (33.21 µs) | 708 ns (60.33 ms) | **1.61x** | **3.40x** |
| `fiat_token` | 23,445 | **167 ns** (706.7 µs) | 292 ns (485.2 µs) | 583 ns (658.99 ms) | **1.75x** | **3.49x** |
| `uniswap_v2_pair` | 23,568 | **167 ns** (419.1 µs) | 333 ns (240.0 µs) | 584 ns (367.19 ms) | **1.99x** | **3.50x** |
| `uniswap_v3_pool` | 79,765 | **1.17 µs** (1.01 ms) | 1.54 µs (644.3 µs) | 3.54 µs (955.59 ms) | **1.32x** | **3.04x** |
| `seaport` | 24,051 | **292 ns** (1.20 ms) | 417 ns (809.5 µs) | 750 ns (1.60 s) | **1.43x** | **2.57x** |
| `curve_stableswap` | 157,780 | **7.25 µs** (204.0 µs) | 11.42 µs (74.12 µs) | 15.96 µs (219.53 ms) | **1.57x** | **2.20x** |
| `burntpix` | 92,399,448 | **3.31 ms** (1.06 ms) | 4.21 ms (631.2 µs) | 5.71 ms (2.42 s) | **1.27x** | **1.72x** |
| `push0_proxy` | 23,652 | **167 ns** (37.88 µs) | 291 ns (4.50 µs) | 708 ns (5.55 ms) | **1.74x** | **4.24x** |
| `precompile_ecrecover` | 25,676 | **14.54 µs** (—) | 15.75 µs (—) | 16.46 µs (—) | **1.08x** | **1.13x** |
| `precompile_sha256` | 61,900 | **500 ns** (—) | 625 ns (—) | 1.12 µs (—) | **1.25x** | **2.25x** |
| `precompile_modexp` | 3,699,628 | **508.1 µs** (—) | 578.5 µs (—) | 681.9 µs (—) | **1.14x** | **1.34x** |
| `precompile_bn254_pairing` | 140,120 | **260.2 µs** (—) | 273.9 µs (—) | 560.8 µs (—) | **1.05x** | **2.16x** |
| `precompile_bls12_381` | 29,320 | **1.75 µs** (—) | 2.42 µs (—) | 3.04 µs (—) | **1.38x** | **1.74x** |
| `loop_arithmetic` | 154,141 | **20.79 µs** (48.62 µs) | 37.79 µs (5.21 µs) | 59.96 µs (6.55 ms) | **1.82x** | **2.88x** |
| `loop_memory` | 143,910 | **8.04 µs** (52.33 µs) | 8.79 µs (5.88 µs) | 12.46 µs (5.95 ms) | **1.09x** | **1.55x** |
| `loop_storage` | 427,409 | **5.29 µs** (46.25 µs) | 15.67 µs (5.50 µs) | 31.96 µs (7.28 ms) | **2.96x** | **6.04x** |
| `loop_staticcall` | 68,576 | **10.42 µs** (40.71 µs) | 17.83 µs (4.79 µs) | 44.46 µs (9.02 ms) | **1.71x** | **4.27x** |
| **Geometric mean** | | **median compile 98.27 µs** | median compile 23.27 µs | median compile 36.68 ms | **1.46x** | **2.34x** |

</details>

<details>
<summary><strong>Warm interpreter breakdown</strong> — strictly interpreter-only (<code>jit_compiled = false</code>, 9 engines × 25 workloads)</summary>

| Workload | Kingfisher | Guillotine | evm2 | revm | gevm | evmone-base | evmone-adv | ethrex | geth |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `snailtracer` | **12.44 ms** | 15.43 ms | 24.24 ms | 55.31 ms | 56.62 ms | 26.17 ms | 67.22 ms | 60.50 ms | 86.71 ms |
| `erc20_transfer` | **2.14 ms** | 2.61 ms | 2.86 ms | 4.09 ms | 4.83 ms | 5.98 ms | 6.85 ms | 4.96 ms | 10.48 ms |
| `hash_10k` | **1.36 ms** | 1.45 ms | 1.63 ms | 2.28 ms | 2.58 ms | 2.03 ms | 2.05 ms | 2.56 ms | 4.83 ms |
| `fibonacci` | **6.83 µs** | 8.54 µs | 15.21 µs | 38.25 µs | 38.12 µs | 16.38 µs | 21.21 µs | 44.25 µs | 53.83 µs |
| `factorial` | **5.38 µs** | 7.75 µs | 14.42 µs | 40.25 µs | 39.83 µs | 21.04 µs | 21.08 µs | 46.67 µs | 54.54 µs |
| `bswap64` | **209 ns** | 416 ns | 833 ns | 1.21 µs | 1.21 µs | 1.04 µs | 2.04 µs | 1.83 µs | 6.04 µs |
| `counter` | **167 ns** | 334 ns | 916 ns | 917 ns | 667 ns | 834 ns | 1.58 µs | 1.75 µs | 6.83 µs |
| `weth` | **708 ns** | 917 ns | 1.67 µs | 2.12 µs | 2.04 µs | 3.25 µs | 6.29 µs | 3.17 µs | 10.42 µs |
| `usdc_proxy` | **209 ns** | 333 ns | 1.04 µs | 959 ns | 958 ns | 1.46 µs | 3.79 µs | 2.46 µs | 8.92 µs |
| `fiat_token` | **167 ns** | 292 ns | 958 ns | 875 ns | 750 ns | 8.38 µs | 25.71 µs | 1.79 µs | 15.04 µs |
| `uniswap_v2_pair` | **208 ns** | 334 ns | 1.17 µs | 1.00 µs | 834 ns | 4.38 µs | 13.96 µs | 1.58 µs | 10.92 µs |
| `uniswap_v3_pool` | **3.25 µs** | 4.54 µs | 6.92 µs | 14.04 µs | 15.33 µs | 18.62 µs | 59.42 µs | 17.04 µs | 49.75 µs |
| `seaport` | **333 ns** | 458 ns | 1.08 µs | 1.12 µs | 1.04 µs | 10.46 µs | 46.54 µs | 2.00 µs | 18.67 µs |
| `curve_stableswap` | **14.04 µs** | 17.62 µs | 27.88 µs | 64.96 µs | 66.96 µs | 30.83 µs | 86.58 µs | 76.54 µs | 109.5 µs |
| `burntpix` | **7.50 ms** | 8.81 ms | 14.14 ms | 43.16 ms | 46.61 ms | 15.01 ms | 50.81 ms | 50.69 ms | 72.48 ms |
| `push0_proxy` | **167 ns** | 250 ns | 875 ns | 792 ns | 709 ns | 542 ns | 1.00 µs | 1.92 µs | 6.75 µs |
| `precompile_ecrecover` | **14.75 µs** | 16.04 µs | 16.38 µs | 16.46 µs | 16.67 µs | 16.17 µs | 16.25 µs | 16.83 µs | 20.92 µs |
| `precompile_sha256` | **459 ns** | 625 ns | 875 ns | 1.12 µs | 1.08 µs | 1.00 µs | 1.00 µs | 3.33 µs | 4.46 µs |
| `precompile_modexp` | **507.5 µs** | 575.2 µs | 709.3 µs | 698.6 µs | 1.02 ms | 975.8 µs | 1.01 ms | 980.0 µs | 979.1 µs |
| `precompile_bn254_pairing` | **260.6 µs** | 270.4 µs | 392.1 µs | 520.8 µs | 497.5 µs | 601.4 µs | 599.4 µs | 429.2 µs | 534.2 µs |
| `precompile_bls12_381` | **1.75 µs** | 2.42 µs | 3.04 µs | 3.12 µs | 2.92 µs | 3.00 µs | 2.96 µs | 3.71 µs | 6.79 µs |
| `loop_arithmetic` | **51.42 µs** | 78.50 µs | 88.17 µs | 116.2 µs | 122.4 µs | 85.21 µs | 87.42 µs | 135.6 µs | 169.0 µs |
| `loop_memory` | **15.08 µs** | 41.38 µs | 30.96 µs | 78.33 µs | 97.58 µs | 33.29 µs | 54.96 µs | 89.08 µs | 147.7 µs |
| `loop_storage` | **6.46 µs** | 16.88 µs | 34.08 µs | 51.12 µs | 46.88 µs | 36.54 µs | 45.54 µs | 65.04 µs | 247.5 µs |
| `loop_staticcall` | **8.58 µs** | 14.83 µs | 31.38 µs | 41.12 µs | 81.25 µs | 27.29 µs | 134.8 µs | 80.08 µs | 99.33 µs |
| **Kingfisher speedup (geomean)** | **1.00x** | **1.46x** | **2.52x** | **3.58x** | **3.69x** | **3.74x** | **6.67x** | **5.11x** | **11.4x** |

</details>

<details>
<summary><strong>Cold first-run breakdown</strong> — strictly interpreter-only, empty caches (<code>jit_compiled = false</code>, 9 engines × 25 workloads)</summary>

| Workload | Kingfisher | Guillotine | evm2 | revm | gevm | evmone-base | evmone-adv | ethrex | geth |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `snailtracer` | **12.24 ms** | 16.00 ms | 24.03 ms | 54.43 ms | 55.93 ms | 26.40 ms | 65.93 ms | 59.44 ms | 86.78 ms |
| `erc20_transfer` | **2.16 ms** | 2.68 ms | 2.98 ms | 4.05 ms | 4.72 ms | 5.95 ms | 6.80 ms | 4.97 ms | 10.00 ms |
| `hash_10k` | **1.34 ms** | 1.48 ms | 1.61 ms | 2.24 ms | 2.57 ms | 2.00 ms | 2.05 ms | 2.54 ms | 4.86 ms |
| `fibonacci` | **6.83 µs** | 9.00 µs | 15.12 µs | 41.79 µs | 37.21 µs | 16.17 µs | 20.29 µs | 43.08 µs | 59.17 µs |
| `factorial` | **5.50 µs** | 8.29 µs | 14.62 µs | 43.00 µs | 39.79 µs | 21.42 µs | 20.67 µs | 43.88 µs | 62.71 µs |
| `bswap64` | **417 ns** | 667 ns | 1.38 µs | 1.92 µs | 1.17 µs | 1.38 µs | 2.29 µs | 5.08 µs | 10.92 µs |
| `counter` | **292 ns** | 459 ns | 1.50 µs | 1.42 µs | 708 ns | 1.33 µs | 1.79 µs | 3.96 µs | 12.92 µs |
| `weth` | **958 ns** | 1.21 µs | 2.54 µs | 3.04 µs | 2.04 µs | 3.79 µs | 7.04 µs | 17.50 µs | 15.92 µs |
| `usdc_proxy` | **459 ns** | 625 ns | 1.71 µs | 1.79 µs | 958 ns | 2.21 µs | 4.33 µs | 12.08 µs | 15.54 µs |
| `fiat_token` | **292 ns** | 542 ns | 3.96 µs | 4.08 µs | 792 ns | 8.75 µs | 27.00 µs | 88.46 µs | 18.12 µs |
| `uniswap_v2_pair` | **375 ns** | 625 ns | 3.21 µs | 2.92 µs | 916 ns | 4.92 µs | 14.08 µs | 45.12 µs | 16.79 µs |
| `uniswap_v3_pool` | **5.75 µs** | 8.08 µs | 10.08 µs | 17.08 µs | 15.08 µs | 19.04 µs | 58.58 µs | 108.0 µs | 57.46 µs |
| `seaport` | **458 ns** | 666 ns | 4.79 µs | 4.83 µs | 1.12 µs | 10.62 µs | 44.62 µs | 96.29 µs | 24.96 µs |
| `curve_stableswap` | **22.12 µs** | 23.88 µs | 29.25 µs | 64.04 µs | 65.38 µs | 31.79 µs | 86.00 µs | 100.2 µs | 121.9 µs |
| `burntpix` | **7.93 ms** | 9.36 ms | 14.42 ms | 43.62 ms | 46.76 ms | 15.47 ms | 51.18 ms | 51.16 ms | 72.25 ms |
| `push0_proxy` | **209 ns** | 334 ns | 1.21 µs | 1.42 µs | 750 ns | 1.08 µs | 1.25 µs | 3.96 µs | 12.08 µs |
| `precompile_ecrecover` | **14.54 µs** | 16.04 µs | 16.62 µs | 16.88 µs | 16.29 µs | 16.38 µs | 16.62 µs | 17.67 µs | 22.54 µs |
| `precompile_sha256` | **500 ns** | 708 ns | 1.21 µs | 1.67 µs | 1.08 µs | 1.08 µs | 1.12 µs | 3.79 µs | 7.79 µs |
| `precompile_modexp` | **517.0 µs** | 570.6 µs | 704.5 µs | 685.1 µs | 995.3 µs | 958.9 µs | 982.3 µs | 969.0 µs | 978.3 µs |
| `precompile_bn254_pairing` | **260.7 µs** | 269.4 µs | 391.0 µs | 558.5 µs | 538.3 µs | 599.8 µs | 605.5 µs | 426.4 µs | 542.2 µs |
| `precompile_bls12_381` | **1.79 µs** | 2.54 µs | 3.33 µs | 3.62 µs | 2.92 µs | 3.17 µs | 3.21 µs | 4.25 µs | 9.71 µs |
| `loop_arithmetic` | **50.58 µs** | 78.42 µs | 91.21 µs | 113.2 µs | 119.0 µs | 81.58 µs | 85.29 µs | 140.0 µs | 176.4 µs |
| `loop_memory` | **14.88 µs** | 36.38 µs | 31.71 µs | 77.33 µs | 94.58 µs | 33.83 µs | 54.12 µs | 88.75 µs | 157.3 µs |
| `loop_storage` | **7.21 µs** | 20.04 µs | 33.88 µs | 49.71 µs | 46.58 µs | 36.12 µs | 42.83 µs | 88.92 µs | 293.9 µs |
| `loop_staticcall` | **9.00 µs** | 15.88 µs | 35.67 µs | 48.67 µs | 83.58 µs | 26.62 µs | 133.5 µs | 83.00 µs | 104.0 µs |
| **Kingfisher speedup (geomean)** | **1.00x** | **1.44x** | **2.72x** | **3.91x** | **3.00x** | **3.31x** | **5.54x** | **9.06x** | **11.5x** |

</details>

### Base mainnet blocks (Zen 5)

Measured on one core of an AMD Ryzen AI MAX+ 395 (Zen 5), mainnet blocks on November 18, 2026 (idle
machine) and EVM fixtures on November 13, with needlefish built `ReleaseSafe` (the shipped build) and
`ReleaseFast`, and the Rust side built for the same CPU. Each comparison names what it runs
on the other side:

| Workload | Compared with | needlefish | Other side | needlefish speedup (95% CI) |
| --- | --- | ---: | ---: | ---: |
| 100 Base mainnet blocks (53775088+), EVM execution per window | base/base node (`base-reth-node`'s block execution path, revm) | 104.3 ms | 135.8 ms | **1.30x** (1.27–1.32; `ReleaseFast` 1.36x) |
| Same blocks, execution + receipts root + state commit | base/base node (same path, with `merge_transitions`) | 108.6 ms | 141.8 ms | **1.31x** (1.27–1.32) |
| 31 standard EVM fixtures (evm2's suite), geometric mean | revm 43 | | | **1.94x** (`ReleaseFast` 2.11x) |
| 31 standard EVM fixtures (evm2's suite), geometric mean | evm2 (reth's new EVM, stable build) | | | **1.76x** |
| Synthetic devnet chain, `engine_newPayload` median (earlier run, 4-vCPU VM) | `base-reth-node` | 4.00 ms | 8.03 ms | **2.0x** |

- **Mainnet blocks.** Both sides execute the same blocks from the same pre-state, held in
  memory, single-threaded, with senders recovered beforehand. Every block must reproduce its
  canonical gas used and receipts root, or the run fails. The base/base side is the code
  `base-reth-node` runs on a new payload: its `BaseEvmConfig`, reth's `executor_for_block`,
  every transaction, the post-block changes and `merge_transitions`, built with the node's
  `asm-keccak` and `keccak-cache-global` features. Its database is replaced by an in-memory
  `CacheDB`, which favours it (a node reads accounts and slots from MDBX), and its precompile
  result cache is not installed. Times are medians of one pass over the window, over 10 fresh
  processes per side, on an idle machine. An earlier 1.39x, measured while other work kept
  the machine busy, overstated the lead and is replaced. State roots are not in this comparison: reth computes them against its
  database, and an offline harness for that does not exist yet.
- **EVM fixtures.** One transaction per case, repeated on a reused EVM after an untimed state
  reset, every engine reporting the same gas used. revm and evm2 run through evm2's own CLI at
  the pinned commit. The cases range from 21k-gas transfers (needlefish about 2x revm) to
  contract-heavy ones such as Uniswap, Curve, and Seaport (1.7–2.3x). A November 16 rerun
  of the current build under the same machine load measured 1.78x revm and 1.86x evm2; the
  older build measured lower against revm in that run too.
- **Not compared here.** Earlier versions of this table compared against base/base's fault
  proof executor (`base-proof-executor`), which re-hashes its whole trie on every block; that
  is not how a Base node runs. Those numbers stay in the
  [full report](docs/BENCHMARKS.md#proof-executor-comparison), labelled as such.

The [full benchmark report](docs/BENCHMARKS.md) has every case, the method, and scripts to
reproduce each number. Micro benchmarks run with `just bench` and are tracked in the
[performance notes](docs/PERF.md).

## Documentation

- [Mainnet guide](docs/MAINNET.md): run a node that syncs Base mainnet.
- [Replay](docs/REPLAY.md): re-execute mainnet blocks offline.
- [Devnet](docs/DEVNET.md): the local all-Zig devnet.
- [Architecture](docs/ARCHITECTURE.md): how the components fit together.
- [Benchmarks](docs/BENCHMARKS.md): methodology and full results.
- [Sync plan](docs/SYNC_PLAN.md): the road to a fully verified mainnet node.
- [Style guide](docs/TIGER_STYLE.md): the TigerStyle rules this codebase follows.

## Contributing

Run `just` to list every development recipe: tests, fuzzing, deterministic simulation, and
benchmarks. Read the [contributor guide](AGENTS.md) before opening a change; it covers the
rules every commit follows.

## License

needlefish is released under the [MIT License](LICENSE).
