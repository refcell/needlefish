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
  Guillotine Beta across all three modes (1.15x JIT, 1.18x Warm,
  1.11x Cold), runs 1.93x faster than revmc (LLVM 22),
  and 2.3–9.5x faster than evm2, gevm, revm, evmone, ethrex, and geth. See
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

Measured December 4, 2026 (`f0fe8a1`) on Apple Silicon (`ARM64_T6041`, macOS 27.2, Zig 0.17.1
`ReleaseFast`, P-core pinned via `taskpolicy -t 0 -l 0`) across all 25 canonical cross-EVM
workloads (21 from `alloy-rs/evm2` + 4 hot-loop benchmarks), 3 interleaved rounds per mode
with rotated engine order and 0-tolerance differential verification (**0 mismatches**
across 1,575 runs on `success`, exact `gas_used`, and byte-for-byte `output_hex`). Both
**Warm** and **Cold** run Kingfisher strictly in interpreter mode (`tier_mode = .interpreter`,
`jit_compiled = false`) to stay apples-to-apples with Guillotine (`enable_jit = false`). Values
are the 3-round median of per-run medians.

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
| **JIT** (Tier 2) | **Guillotine Beta JIT** (`9c591b5`) | **1.15x** | 21 / 25 |
| **JIT** (Tier 2) | **revmc** (`LLVM 22, 6860b6f7`) | **1.93x** | 24 / 25 |
| **Warm** (interp) | **Guillotine Beta** (`9c591b5`) | **1.18x** | 21 / 25 |
| **Warm** (interp) | evm2 (`e80df9c4, stable`) | **2.33x** | 24 / 25 |
| **Warm** (interp) | revm (`61eb0f23`) | **3.06x** | 24 / 25 |
| **Warm** (interp) | gevm (`42d4e2f3`) | **3.11x** | 24 / 25 |
| **Warm** (interp) | evmone Baseline (`v0.25.0`) | **3.57x** | 24 / 25 |
| **Warm** (interp) | ethrex-levm (`fc7d6925`) | **4.14x** | 24 / 25 |
| **Warm** (interp) | evmone Advanced (`v0.25.0`) | **5.48x** | 24 / 25 |
| **Warm** (interp) | geth (`bbafd66b`) | **9.47x** | 25 / 25 |
| **Cold** (interp) | **Guillotine Beta** (`9c591b5`) | **1.11x** | 17 / 25 |
| **Cold** (interp) | evm2 (`e80df9c4, stable`) | **2.41x** | 24 / 25 |
| **Cold** (interp) | gevm (`42d4e2f3`) | **2.44x** | 24 / 25 |
| **Cold** (interp) | evmone Baseline (`v0.25.0`) | **3.04x** | 24 / 25 |
| **Cold** (interp) | revm (`61eb0f23`) | **3.26x** | 24 / 25 |
| **Cold** (interp) | evmone Advanced (`v0.25.0`) | **4.46x** | 24 / 25 |
| **Cold** (interp) | ethrex-levm (`fc7d6925`) | **7.32x** | 25 / 25 |
| **Cold** (interp) | geth (`bbafd66b`) | **9.23x** | 25 / 25 |

</details>

<details>
<summary><strong>JIT breakdown</strong> — Tier 2 native compilation + steady-state execution (25 workloads)</summary>

| Workload | Gas | Kingfisher JIT (compile) | Guillotine JIT (compile) | revmc (compile) | vs Guillotine JIT | vs revmc |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `snailtracer` | 205,087,902 | **7.13 ms** (465.1 µs) | 7.26 ms (271.7 µs) | 12.83 ms (3.69 s) | **1.02x** | **1.80x** |
| `erc20_transfer` | 13,529,850 | **1.81 ms** (173.9 µs) | 2.11 ms (71.33 µs) | 2.30 ms (148.76 ms) | **1.17x** | **1.27x** |
| `hash_10k` | 2,572,907 | 1.25 ms (55.00 µs) | **1.18 ms** (7.88 µs) | 1.30 ms (9.95 ms) | 0.95x | **1.04x** |
| `fibonacci` | 84,203 | **958 ns** (42.62 µs) | 1.00 µs (5.12 µs) | 1.21 µs (5.74 ms) | **1.04x** | **1.26x** |
| `factorial` | 87,203 | **1.17 µs** (51.12 µs) | 1.38 µs (5.33 µs) | 2.25 µs (6.22 ms) | **1.18x** | **1.93x** |
| `bswap64` | 21,986 | **291 ns** (68.75 µs) | 417 ns (12.92 µs) | 542 ns (11.34 ms) | **1.43x** | **1.86x** |
| `counter` | 43,363 | **250 ns** (54.42 µs) | 292 ns (7.42 µs) | 625 ns (8.45 ms) | **1.17x** | **2.50x** |
| `weth` | 51,318 | **709 ns** (155.5 µs) | 834 ns (56.88 µs) | 1.12 µs (96.04 ms) | **1.18x** | **1.59x** |
| `usdc_proxy` | 25,644 | **334 ns** (107.0 µs) | **333 ns** (33.29 µs) | 625 ns (57.70 ms) | 1.00x | **1.87x** |
| `fiat_token` | 23,445 | **250 ns** (645.2 µs) | 292 ns (447.2 µs) | 541 ns (562.60 ms) | **1.17x** | **2.16x** |
| `uniswap_v2_pair` | 23,568 | **250 ns** (373.5 µs) | 292 ns (225.8 µs) | 542 ns (319.46 ms) | **1.17x** | **2.17x** |
| `uniswap_v3_pool` | 79,765 | 1.42 µs (910.2 µs) | **1.29 µs** (584.4 µs) | 3.21 µs (833.92 ms) | 0.91x | **2.26x** |
| `seaport` | 24,051 | **375 ns** (1.06 ms) | 458 ns (769.9 µs) | 708 ns (1.43 s) | **1.22x** | **1.89x** |
| `curve_stableswap` | 157,780 | **10.33 µs** (168.3 µs) | 11.08 µs (73.92 µs) | 14.00 µs (194.39 ms) | **1.07x** | **1.35x** |
| `burntpix` | 92,399,448 | **3.23 ms** (900.1 µs) | 4.00 ms (583.8 µs) | 5.41 ms (2.14 s) | **1.24x** | **1.68x** |
| `push0_proxy` | 23,652 | **250 ns** (36.96 µs) | **250 ns** (4.75 µs) | 708 ns (5.06 ms) | **1.00x** | **2.83x** |
| `precompile_ecrecover` | 25,676 | 17.21 µs (—) | **14.21 µs** (—) | 15.96 µs (—) | 0.83x | 0.93x |
| `precompile_sha256` | 61,900 | **541 ns** (—) | 583 ns (—) | 1.12 µs (—) | **1.08x** | **2.08x** |
| `precompile_modexp` | 3,699,628 | **490.3 µs** (—) | 551.5 µs (—) | 1.46 ms (—) | **1.12x** | **2.99x** |
| `precompile_bn254_pairing` | 140,120 | **237.1 µs** (—) | 250.0 µs (—) | 502.1 µs (—) | **1.05x** | **2.12x** |
| `precompile_bls12_381` | 29,320 | **2.21 µs** (—) | 2.25 µs (—) | 3.00 µs (—) | **1.02x** | **1.36x** |
| `loop_arithmetic` | 154,141 | **19.62 µs** (40.50 µs) | 32.29 µs (5.33 µs) | 58.29 µs (6.52 ms) | **1.65x** | **2.97x** |
| `loop_memory` | 143,910 | **7.50 µs** (39.58 µs) | 7.67 µs (4.71 µs) | 11.96 µs (5.82 ms) | **1.02x** | **1.59x** |
| `loop_storage` | 427,409 | **6.75 µs** (40.92 µs) | 15.54 µs (4.96 µs) | 30.62 µs (7.05 ms) | **2.30x** | **4.54x** |
| `loop_staticcall` | 68,576 | **11.04 µs** (38.38 µs) | 17.50 µs (5.25 µs) | 41.58 µs (8.07 ms) | **1.59x** | **3.77x** |
| **Geometric mean** | | **median compile 87.90 µs** | median compile 23.10 µs | median compile 34.52 ms | **1.15x** | **1.93x** |

</details>

<details>
<summary><strong>Warm interpreter breakdown</strong> — strictly interpreter-only (<code>jit_compiled = false</code>, 9 engines × 25 workloads)</summary>

| Workload | Kingfisher | Guillotine | evm2 | revm | gevm | evmone-base | evmone-adv | ethrex | geth |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `snailtracer` | **12.33 ms** | 14.62 ms | 30.37 ms | 52.98 ms | 55.17 ms | 30.38 ms | 61.22 ms | 56.26 ms | 80.79 ms |
| `erc20_transfer` | **2.10 ms** | 2.36 ms | 2.85 ms | 3.78 ms | 4.39 ms | 5.52 ms | 6.15 ms | 4.81 ms | 9.53 ms |
| `hash_10k` | 1.32 ms | **1.29 ms** | 1.62 ms | 2.05 ms | 2.38 ms | 1.84 ms | 1.93 ms | 2.46 ms | 4.52 ms |
| `fibonacci` | **6.75 µs** | 8.33 µs | 16.50 µs | 37.71 µs | 36.29 µs | 20.42 µs | 19.42 µs | 40.71 µs | 51.92 µs |
| `factorial` | **5.38 µs** | 7.58 µs | 17.62 µs | 40.46 µs | 39.83 µs | 21.12 µs | 21.96 µs | 44.08 µs | 56.88 µs |
| `bswap64` | **333 ns** | 416 ns | 1.00 µs | 1.21 µs | 1.21 µs | 1.12 µs | 2.00 µs | 1.75 µs | 6.00 µs |
| `counter` | **250 ns** | 334 ns | 958 ns | 792 ns | 708 ns | 875 ns | 1.58 µs | 1.62 µs | 5.88 µs |
| `weth` | **708 ns** | 833 ns | 1.75 µs | 2.04 µs | 2.04 µs | 3.58 µs | 6.54 µs | 3.12 µs | 10.54 µs |
| `usdc_proxy` | **333 ns** | **333 ns** | 1.12 µs | 959 ns | 958 ns | 1.50 µs | 3.58 µs | 1.96 µs | 8.96 µs |
| `fiat_token` | **250 ns** | **250 ns** | 1.00 µs | 875 ns | 750 ns | 8.96 µs | 25.42 µs | 1.50 µs | 15.21 µs |
| `uniswap_v2_pair` | **292 ns** | 334 ns | 1.04 µs | 958 ns | 834 ns | 4.96 µs | 13.88 µs | 1.58 µs | 10.42 µs |
| `uniswap_v3_pool` | 4.83 µs | **4.33 µs** | 9.42 µs | 13.29 µs | 14.67 µs | 21.83 µs | 56.79 µs | 17.00 µs | 47.67 µs |
| `seaport` | **417 ns** | 458 ns | 1.00 µs | 1.04 µs | 1.04 µs | 12.71 µs | 45.00 µs | 1.67 µs | 18.33 µs |
| `curve_stableswap` | **16.33 µs** | 17.38 µs | 41.92 µs | 63.83 µs | 65.17 µs | 43.83 µs | 77.12 µs | 75.29 µs | 111.0 µs |
| `burntpix` | **7.34 ms** | 8.61 ms | 22.81 ms | 42.15 ms | 45.75 ms | 29.63 ms | 49.01 ms | 49.57 ms | 70.46 ms |
| `push0_proxy` | **250 ns** | **250 ns** | 792 ns | 750 ns | 709 ns | 583 ns | 1.04 µs | 1.67 µs | 7.46 µs |
| `precompile_ecrecover` | 18.38 µs | **13.92 µs** | 16.00 µs | 16.75 µs | 16.67 µs | 16.54 µs | 16.54 µs | 17.79 µs | 21.33 µs |
| `precompile_sha256` | **625 ns** | **625 ns** | 917 ns | 1.17 µs | 1.12 µs | 1.00 µs | 1.00 µs | 3.38 µs | 4.50 µs |
| `precompile_modexp` | **507.1 µs** | 552.2 µs | 675.9 µs | 1.48 ms | 942.2 µs | 939.8 µs | 937.1 µs | 962.7 µs | 953.4 µs |
| `precompile_bn254_pairing` | 265.7 µs | **255.0 µs** | 379.1 µs | 514.0 µs | 518.1 µs | 583.5 µs | 576.0 µs | 398.4 µs | 470.3 µs |
| `precompile_bls12_381` | **1.96 µs** | 2.33 µs | 3.04 µs | 3.17 µs | 2.92 µs | 2.96 µs | 2.67 µs | 3.79 µs | 6.50 µs |
| `loop_arithmetic` | **44.88 µs** | 68.08 µs | 86.21 µs | 114.1 µs | 117.3 µs | 76.75 µs | 82.17 µs | 132.8 µs | 172.2 µs |
| `loop_memory` | **15.04 µs** | 40.12 µs | 41.17 µs | 77.71 µs | 100.7 µs | 61.17 µs | 56.50 µs | 88.92 µs | 149.5 µs |
| `loop_storage` | **7.96 µs** | 16.12 µs | 35.12 µs | 51.08 µs | 48.17 µs | 39.33 µs | 44.29 µs | 63.58 µs | 239.0 µs |
| `loop_staticcall` | **10.25 µs** | 13.04 µs | 34.08 µs | 42.33 µs | 85.00 µs | 35.38 µs | 132.5 µs | 84.62 µs | 97.21 µs |
| **Kingfisher speedup (geomean)** | **1.00x** | **1.18x** | **2.33x** | **3.06x** | **3.11x** | **3.57x** | **5.48x** | **4.14x** | **9.47x** |

</details>

<details>
<summary><strong>Cold first-run breakdown</strong> — strictly interpreter-only, empty caches (<code>jit_compiled = false</code>, 9 engines × 25 workloads)</summary>

| Workload | Kingfisher | Guillotine | evm2 | revm | gevm | evmone-base | evmone-adv | ethrex | geth |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `snailtracer` | **12.40 ms** | 15.85 ms | 31.37 ms | 53.02 ms | 54.02 ms | 31.33 ms | 61.33 ms | 56.74 ms | 83.92 ms |
| `erc20_transfer` | **2.04 ms** | 2.41 ms | 2.84 ms | 3.84 ms | 4.42 ms | 5.59 ms | 6.14 ms | 4.73 ms | 9.26 ms |
| `hash_10k` | **1.33 ms** | **1.33 ms** | 1.60 ms | 2.03 ms | 2.41 ms | 1.74 ms | 1.85 ms | 2.44 ms | 4.39 ms |
| `fibonacci` | **6.88 µs** | 8.62 µs | 18.46 µs | 41.75 µs | 37.21 µs | 20.12 µs | 22.88 µs | 43.46 µs | 58.83 µs |
| `factorial` | **5.62 µs** | 8.00 µs | 17.88 µs | 41.33 µs | 39.75 µs | 21.79 µs | 21.62 µs | 46.42 µs | 60.83 µs |
| `bswap64` | **542 ns** | 625 ns | 1.54 µs | 1.83 µs | 1.21 µs | 1.58 µs | 2.29 µs | 5.50 µs | 9.71 µs |
| `counter` | 459 ns | **417 ns** | 1.42 µs | 1.46 µs | 708 ns | 1.33 µs | 1.79 µs | 4.46 µs | 12.08 µs |
| `weth` | **1.17 µs** | 1.21 µs | 2.67 µs | 3.12 µs | 2.00 µs | 3.96 µs | 6.79 µs | 16.83 µs | 17.75 µs |
| `usdc_proxy` | 833 ns | **625 ns** | 1.96 µs | 1.96 µs | 1.00 µs | 2.04 µs | 4.08 µs | 11.83 µs | 14.71 µs |
| `fiat_token` | **500 ns** | 541 ns | 4.17 µs | 4.12 µs | 833 ns | 9.79 µs | 26.38 µs | 90.33 µs | 18.33 µs |
| `uniswap_v2_pair` | 584 ns | **542 ns** | 2.83 µs | 2.96 µs | 916 ns | 5.33 µs | 14.12 µs | 44.88 µs | 14.62 µs |
| `uniswap_v3_pool` | **7.83 µs** | **7.83 µs** | 12.71 µs | 16.96 µs | 15.29 µs | 23.46 µs | 61.21 µs | 106.4 µs | 56.88 µs |
| `seaport` | 667 ns | **625 ns** | 4.71 µs | 4.79 µs | 1.12 µs | 13.33 µs | 45.17 µs | 94.38 µs | 23.50 µs |
| `curve_stableswap` | 34.88 µs | **23.12 µs** | 43.58 µs | 66.46 µs | 66.67 µs | 46.21 µs | 85.25 µs | 102.2 µs | 123.9 µs |
| `burntpix` | **7.67 ms** | 8.89 ms | 22.49 ms | 42.42 ms | 45.25 ms | 28.39 ms | 47.27 ms | 50.44 ms | 70.85 ms |
| `push0_proxy` | 416 ns | **333 ns** | 1.29 µs | 1.42 µs | 750 ns | 1.12 µs | 1.25 µs | 3.04 µs | 10.62 µs |
| `precompile_ecrecover` | 17.79 µs | **14.04 µs** | 16.79 µs | 17.21 µs | 16.38 µs | 17.04 µs | 16.67 µs | 17.96 µs | 24.50 µs |
| `precompile_sha256` | **625 ns** | 709 ns | 1.21 µs | 1.71 µs | 1.08 µs | 1.21 µs | 1.12 µs | 3.96 µs | 7.58 µs |
| `precompile_modexp` | **498.2 µs** | 562.7 µs | 686.7 µs | 1.54 ms | 984.3 µs | 963.3 µs | 979.5 µs | 940.4 µs | 974.2 µs |
| `precompile_bn254_pairing` | 261.8 µs | **257.8 µs** | 386.1 µs | 526.9 µs | 544.7 µs | 588.8 µs | 595.3 µs | 422.5 µs | 615.4 µs |
| `precompile_bls12_381` | **2.12 µs** | 2.21 µs | 3.42 µs | 3.71 µs | 2.92 µs | 3.21 µs | 3.25 µs | 4.38 µs | 9.42 µs |
| `loop_arithmetic` | **45.12 µs** | 77.42 µs | 86.75 µs | 115.3 µs | 122.2 µs | 76.29 µs | 85.54 µs | 140.0 µs | 179.7 µs |
| `loop_memory` | **16.08 µs** | 35.08 µs | 40.96 µs | 81.92 µs | 101.9 µs | 60.04 µs | 56.92 µs | 90.00 µs | 151.5 µs |
| `loop_storage` | **8.92 µs** | 20.38 µs | 37.62 µs | 49.67 µs | 47.38 µs | 39.33 µs | 44.88 µs | 92.79 µs | 445.5 µs |
| `loop_staticcall` | **11.71 µs** | 15.46 µs | 37.50 µs | 44.58 µs | 86.79 µs | 39.00 µs | 138.2 µs | 86.46 µs | 106.3 µs |
| **Kingfisher speedup (geomean)** | **1.00x** | **1.11x** | **2.41x** | **3.26x** | **2.44x** | **3.04x** | **4.46x** | **7.32x** | **9.23x** |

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
