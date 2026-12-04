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
  `preserve_none` TCO interpreter, and zero-LLVM native AArch64/x86_64 JIT) — runs 1.19x faster
  than Guillotine Beta JIT (21/25 workloads) and 2.08x faster than revmc in JIT mode, and
  2.4-11.6x faster than gevm, evm2, evmone, revm, ethrex, and geth in Warm and Cold modes. See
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
direct-threaded interpreter with opcode fusions, and **Tier 2** zero-LLVM native AArch64/x86_64
JIT.

Measured December 4, 2026 on Apple Silicon (`ARM64_T6041`, macOS 27.2, Zig 0.17.1 `ReleaseFast`)
across all 25 canonical cross-EVM workloads (21 from `alloy-rs/evm2` + 4 hot-loop benchmarks),
3 interleaved rounds per mode with rotated engine order and 0-tolerance differential
verification (**0 mismatches** across 1,575 runs on `success`, exact `gas_used`, and
byte-for-byte `output_hex`). Both **Warm** and **Cold** run Kingfisher strictly in interpreter
mode (`tier_mode = .interpreter`, `jit_compiled = false`) to stay apples-to-apples with
Guillotine (`enable_jit = false`). Values are the 3-round median of per-run medians.

#### Summary (geometric mean across 25 workloads)

| Mode | Kingfisher vs | Geomean speedup | Wins | P-core floor (3-round min) |
| --- | --- | ---: | ---: | ---: |
| **JIT** | **Guillotine Beta JIT** (`9c591b5`) | **1.19x** | **21 / 25** | 1.17x (21/25) |
| **JIT** | **revmc** (LLVM 22, `6860b6f7`) | **2.08x** | **23 / 25** | 1.95x (23/25) |
| **Warm** (interp) | **Guillotine Beta** (`9c591b5`) | **0.97x** | 14 / 25 | **1.05x** (17/25) |
| **Warm** (interp) | **gevm** (`42d4e2f3`) | **2.36x** | 24 / 25 | 2.71x (24/25) |
| **Warm** (interp) | **evm2** (`e80df9c4`, stable) | **2.56x** | 24 / 25 | 2.58x (24/25) |
| **Warm** (interp) | **evmone Baseline** (`v0.25.0`) | **3.05x** | 23 / 25 | 3.38x (24/25) |
| **Warm** (interp) | **revm** (`61eb0f23`) | **3.42x** | 24 / 25 | 3.19x (24/25) |
| **Warm** (interp) | **ethrex-levm** (`fc7d6925`) | **4.13x** | 24 / 25 | 4.26x (24/25) |
| **Warm** (interp) | **evmone Advanced** (`v0.25.0`) | **4.78x** | 24 / 25 | 5.16x (24/25) |
| **Warm** (interp) | **geth** (`bbafd66b`) | **8.82x** | 24 / 25 | 9.59x (25/25) |
| **Cold** (interp) | **Guillotine Beta** (`9c591b5`) | **0.96x** | 13 / 25 | **1.07x** (17/25) |
| **Cold** (interp) | **gevm** (`42d4e2f3`) | **2.08x** | 21 / 25 | 2.36x (24/25) |
| **Cold** (interp) | **evm2** (`e80df9c4`, stable) | **2.76x** | 23 / 25 | 2.51x (24/25) |
| **Cold** (interp) | **evmone Baseline** (`v0.25.0`) | **2.77x** | 25 / 25 | 3.07x (24/25) |
| **Cold** (interp) | **revm** (`61eb0f23`) | **3.91x** | 24 / 25 | 3.61x (24/25) |
| **Cold** (interp) | **evmone Advanced** (`v0.25.0`) | **4.48x** | 24 / 25 | 4.51x (24/25) |
| **Cold** (interp) | **ethrex-levm** (`fc7d6925`) | **8.87x** | 25 / 25 | 8.10x (24/25) |
| **Cold** (interp) | **geth** (`bbafd66b`) | **11.58x** | 25 / 25 | 10.29x (25/25) |

*Note on host contention:* This 3-round run ran on a shared macOS host under background load
(load average 60–120), where macOS occasionally schedules short processes onto efficiency cores
(~2x slower); the P-core floor column shows the 3-round minimum per engine alongside the primary
3-round median.

#### JIT breakdown (Tier 2 native compilation + steady-state execution)

| Workload | Gas | Kingfisher JIT (compile) | Guillotine JIT (compile) | revmc (compile) | vs Guillotine JIT | vs revmc |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `snailtracer` | 205,087,902 | **8.43 ms** (1.03 ms) | 28.52 ms (398 µs) | 46.16 ms (18.74 s) | **3.39x** | **5.48x** |
| `erc20_transfer` | 13,529,850 | 2.71 ms (214 µs) | **2.54 ms** (81 µs) | 2.66 ms (527.18 ms) | 0.94x | 0.98x |
| `hash_10k` | 2,572,907 | **1.41 ms** (76 µs) | 1.44 ms (9 µs) | 1.52 ms (18.82 ms) | **1.02x** | **1.07x** |
| `fibonacci` | 84,203 | **1.08 µs** (52 µs) | 1.12 µs (6 µs) | 1.42 µs (8.68 ms) | **1.04x** | **1.31x** |
| `factorial` | 87,203 | **1.38 µs** (62 µs) | 1.71 µs (6 µs) | 2.58 µs (8.56 ms) | **1.24x** | **1.88x** |
| `bswap64` | 21,986 | **291 ns** (85 µs) | 375 ns (15 µs) | 666 ns (23.14 ms) | **1.29x** | **2.29x** |
| `counter` | 43,363 | **292 ns** (68 µs) | 375 ns (8 µs) | 625 ns (9.77 ms) | **1.28x** | **2.14x** |
| `weth` | 51,318 | **917 ns** (192 µs) | **917 ns** (67 µs) | 1.42 µs (125.10 ms) | **1.00x** | **1.55x** |
| `usdc_proxy` | 25,644 | **334 ns** (145 µs) | 375 ns (37 µs) | 833 ns (90.21 ms) | **1.12x** | **2.49x** |
| `fiat_token` | 23,445 | **291 ns** (771 µs) | 333 ns (571 µs) | 667 ns (2.06 s) | **1.14x** | **2.29x** |
| `uniswap_v2_pair` | 23,568 | **291 ns** (504 µs) | 334 ns (251 µs) | 708 ns (1.47 s) | **1.15x** | **2.43x** |
| `uniswap_v3_pool` | 79,765 | **1.54 µs** (1.08 ms) | 1.58 µs (674 µs) | 4.04 µs (4.04 s) | **1.03x** | **2.62x** |
| `seaport` | 24,051 | **458 ns** (1.31 ms) | 500 ns (982 µs) | 875 ns (7.25 s) | **1.09x** | **1.91x** |
| `curve_stableswap` | 157,780 | 13.29 µs (365 µs) | **12.38 µs** (84 µs) | 17.29 µs (998.55 ms) | 0.93x | **1.30x** |
| `burntpix` | 92,399,448 | **4.15 ms** (1.13 ms) | 7.28 ms (4.11 ms) | 6.27 ms (10.91 s) | **1.75x** | **1.51x** |
| `push0_proxy` | 23,652 | **292 ns** (44 µs) | **292 ns** (5 µs) | 834 ns (9.82 ms) | **1.00x** | **2.86x** |
| `precompile_ecrecover` | 25,676 | 19.25 µs (—) | **17.38 µs** (—) | 17.92 µs (—) | 0.90x | 0.93x |
| `precompile_sha256` | 61,900 | **625 ns** (—) | 667 ns (—) | 2.21 µs (—) | **1.07x** | **3.53x** |
| `precompile_modexp` | 3,699,628 | **548.62 µs** (—) | 615.92 µs (—) | 1.66 ms (—) | **1.12x** | **3.03x** |
| `precompile_bn254_pairing` | 140,120 | **288.62 µs** (—) | 292.46 µs (—) | 559.38 µs (—) | **1.01x** | **1.94x** |
| `precompile_bls12_381` | 29,320 | **2.38 µs** (—) | 2.62 µs (—) | 7.04 µs (—) | **1.11x** | **2.96x** |
| `loop_arithmetic` | 154,141 | **38.00 µs** (54 µs) | 40.17 µs (6 µs) | 64.38 µs (11.43 ms) | **1.06x** | **1.69x** |
| `loop_memory` | 143,910 | 12.58 µs (94 µs) | **9.58 µs** (6 µs) | 13.79 µs (10.10 ms) | 0.76x | **1.10x** |
| `loop_storage` | 427,409 | **6.67 µs** (51 µs) | 17.00 µs (6 µs) | 34.00 µs (11.78 ms) | **2.55x** | **5.10x** |
| `loop_staticcall` | 68,576 | **11.75 µs** (49 µs) | 18.88 µs (6 µs) | 45.62 µs (13.11 ms) | **1.61x** | **3.88x** |
| **Geometric mean** | | **median compile 120 µs** | median compile 26 µs | median compile 56.67 ms | **1.19x** | **2.08x** |

#### Warm interpreter breakdown (strictly interpreter-only, 9 engines)

| Workload | Kingfisher | Guillotine | evm2 | revm | gevm | evmone-base | evmone-adv | ethrex | geth |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `snailtracer` | **54.80 ms** | 68.44 ms | 159.20 ms | 297.05 ms | 150.19 ms | 189.12 ms | 347.10 ms | 298.46 ms | 195.26 ms |
| `erc20_transfer` | 3.01 ms | **2.84 ms** | 3.44 ms | 4.45 ms | 5.52 ms | 6.85 ms | 7.36 ms | 5.41 ms | 17.61 ms |
| `hash_10k` | **1.55 ms** | 1.56 ms | 1.89 ms | 2.40 ms | 2.78 ms | 2.13 ms | 2.21 ms | 2.86 ms | 11.08 ms |
| `fibonacci` | **8.21 µs** | 9.25 µs | 17.33 µs | 76.29 µs | 39.33 µs | 31.04 µs | 21.96 µs | 45.46 µs | 58.46 µs |
| `factorial` | **7.25 µs** | 8.62 µs | 50.54 µs | 43.67 µs | 42.62 µs | 39.04 µs | 22.08 µs | 81.54 µs | 61.08 µs |
| `bswap64` | **375 ns** | 458 ns | 2.04 µs | 2.42 µs | 1.25 µs | 1.17 µs | 4.08 µs | 3.88 µs | 6.75 µs |
| `counter` | **292 ns** | 375 ns | 2.08 µs | 1.67 µs | 708 ns | 917 ns | 1.71 µs | 1.75 µs | 7.50 µs |
| `weth` | 1.04 µs | **1.00 µs** | 2.75 µs | 4.29 µs | 2.17 µs | 3.79 µs | 7.04 µs | 6.71 µs | 24.75 µs |
| `usdc_proxy` | 417 ns | **375 ns** | 1.21 µs | 2.08 µs | 1.00 µs | 1.58 µs | 3.96 µs | 4.33 µs | 10.67 µs |
| `fiat_token` | 625 ns | **333 ns** | 2.12 µs | 1.83 µs | 792 ns | 9.92 µs | 26.96 µs | 1.58 µs | 16.25 µs |
| `uniswap_v2_pair` | **333 ns** | 375 ns | 2.25 µs | 2.08 µs | 1.79 µs | 5.12 µs | 14.58 µs | 3.42 µs | 13.71 µs |
| `uniswap_v3_pool` | 6.00 µs | **4.96 µs** | 20.29 µs | 14.88 µs | 16.12 µs | 39.83 µs | 63.25 µs | 29.96 µs | 112.38 µs |
| `seaport` | 958 ns | **500 ns** | 2.42 µs | 2.25 µs | 2.12 µs | 13.33 µs | 47.58 µs | 3.67 µs | 24.08 µs |
| `curve_stableswap` | 21.42 µs | **19.38 µs** | 96.54 µs | 137.58 µs | 70.79 µs | 47.29 µs | 90.62 µs | 138.83 µs | 261.54 µs |
| `burntpix` | **21.34 ms** | 35.27 ms | 110.68 ms | 204.25 ms | 74.07 ms | 168.99 ms | 237.74 ms | 199.98 ms | 109.80 ms |
| `push0_proxy` | 583 ns | **291 ns** | 1.00 µs | 833 ns | 750 ns | 1.42 µs | 2.25 µs | 1.54 µs | 8.17 µs |
| `precompile_ecrecover` | 48.04 µs | **17.38 µs** | 17.96 µs | 17.92 µs | 18.54 µs | 17.58 µs | 17.67 µs | 18.54 µs | 22.67 µs |
| `precompile_sha256` | 1.12 µs | **667 ns** | 1.62 µs | 2.25 µs | 1.17 µs | 1.08 µs | 1.88 µs | 7.67 µs | 4.96 µs |
| `precompile_modexp` | **548.83 µs** | 615.96 µs | 740.50 µs | 1.66 ms | 1.05 ms | 1.05 ms | 1.05 ms | 1.04 ms | 1.06 ms |
| `precompile_bn254_pairing` | **289.21 µs** | 291.62 µs | 424.96 µs | 574.50 µs | 556.92 µs | 645.54 µs | 647.38 µs | 474.33 µs | 532.50 µs |
| `precompile_bls12_381` | **2.46 µs** | 2.62 µs | 3.29 µs | 7.08 µs | 3.12 µs | 3.21 µs | 3.25 µs | 4.00 µs | 9.04 µs |
| `loop_arithmetic` | **75.25 µs** | 152.08 µs | 97.79 µs | 129.21 µs | 136.96 µs | 85.50 µs | 194.71 µs | 147.50 µs | 272.42 µs |
| `loop_memory` | **20.08 µs** | 44.50 µs | 45.04 µs | 87.54 µs | 111.21 µs | 68.42 µs | 60.96 µs | 102.33 µs | 161.71 µs |
| `loop_storage` | **9.75 µs** | 18.00 µs | 100.08 µs | 123.54 µs | 51.75 µs | 41.29 µs | 47.08 µs | 68.46 µs | 576.50 µs |
| `loop_staticcall` | 27.58 µs | **16.21 µs** | 76.71 µs | 99.08 µs | 89.38 µs | 37.71 µs | 152.54 µs | 195.04 µs | 229.92 µs |
| **Kingfisher speedup (geomean)** | **1.00x** | **0.97x** | **2.56x** | **3.42x** | **2.36x** | **3.05x** | **4.78x** | **4.13x** | **8.82x** |

#### Cold first-run breakdown (strictly interpreter-only, empty caches, 9 engines)

| Workload | Kingfisher | Guillotine | evm2 | revm | gevm | evmone-base | evmone-adv | ethrex | geth |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `snailtracer` | 77.23 ms | **65.72 ms** | 137.60 ms | 255.76 ms | 320.63 ms | 174.22 ms | 336.68 ms | 301.15 ms | 210.89 ms |
| `erc20_transfer` | 3.13 ms | **2.93 ms** | 3.32 ms | 4.42 ms | 5.31 ms | 6.90 ms | 13.63 ms | 5.34 ms | 21.37 ms |
| `hash_10k` | **1.54 ms** | 1.68 ms | 1.84 ms | 2.37 ms | 2.78 ms | 2.11 ms | 2.23 ms | 2.76 ms | 9.16 ms |
| `fibonacci` | 16.00 µs | **9.58 µs** | 53.12 µs | 42.88 µs | 39.50 µs | 21.79 µs | 55.92 µs | 77.21 µs | 62.21 µs |
| `factorial` | **7.58 µs** | 8.96 µs | 51.54 µs | 86.12 µs | 42.83 µs | 22.92 µs | 26.75 µs | 85.17 µs | 172.08 µs |
| `bswap64` | **667 ns** | 709 ns | 1.62 µs | 4.21 µs | 2.58 µs | 1.75 µs | 2.38 µs | 5.54 µs | 20.46 µs |
| `counter` | **500 ns** | 542 ns | 2.58 µs | 3.50 µs | 792 ns | 1.54 µs | 2.00 µs | 9.67 µs | 17.71 µs |
| `weth` | 1.46 µs | **1.33 µs** | 3.75 µs | 6.83 µs | 2.17 µs | 4.25 µs | 8.17 µs | 35.58 µs | 35.71 µs |
| `usdc_proxy` | 1.92 µs | **667 ns** | 4.33 µs | 4.25 µs | 1.08 µs | 3.96 µs | 8.33 µs | 12.79 µs | 27.50 µs |
| `fiat_token` | 1.25 µs | **583 ns** | 4.38 µs | 5.92 µs | 875 ns | 10.67 µs | 27.83 µs | 95.88 µs | 43.88 µs |
| `uniswap_v2_pair` | **625 ns** | 708 ns | 9.42 µs | 7.50 µs | 958 ns | 5.62 µs | 29.50 µs | 98.38 µs | 32.25 µs |
| `uniswap_v3_pool` | 18.25 µs | **8.75 µs** | 14.04 µs | 18.42 µs | 16.25 µs | 24.29 µs | 65.42 µs | 236.25 µs | 151.08 µs |
| `seaport` | 792 ns | **750 ns** | 15.25 µs | 12.50 µs | 1.21 µs | 21.42 µs | 48.21 µs | 106.21 µs | 73.79 µs |
| `curve_stableswap` | 39.12 µs | **25.88 µs** | 46.67 µs | 139.67 µs | 70.67 µs | 48.00 µs | 94.29 µs | 108.25 µs | 318.29 µs |
| `burntpix` | **12.13 ms** | 41.42 ms | 109.42 ms | 261.37 ms | 116.92 ms | 125.68 ms | 238.74 ms | 266.54 ms | 113.10 ms |
| `push0_proxy` | 458 ns | **375 ns** | 2.67 µs | 3.29 µs | 834 ns | 1.12 µs | 1.25 µs | 6.83 µs | 21.12 µs |
| `precompile_ecrecover` | 19.46 µs | **17.50 µs** | 19.04 µs | 18.50 µs | 17.79 µs | 61.33 µs | 17.83 µs | 64.42 µs | 77.75 µs |
| `precompile_sha256` | **667 ns** | 750 ns | 1.25 µs | 3.67 µs | 1.17 µs | 1.25 µs | 1.21 µs | 9.17 µs | 12.33 µs |
| `precompile_modexp` | **550.29 µs** | 616.33 µs | 737.75 µs | 1.65 ms | 1.05 ms | 1.05 ms | 1.05 ms | 1.05 ms | 1.09 ms |
| `precompile_bn254_pairing` | **289.04 µs** | 294.25 µs | 423.29 µs | 595.79 µs | 591.00 µs | 645.83 µs | 647.88 µs | 472.33 µs | 788.38 µs |
| `precompile_bls12_381` | **2.46 µs** | 2.71 µs | 7.50 µs | 8.46 µs | 3.12 µs | 3.38 µs | 3.38 µs | 9.88 µs | 11.54 µs |
| `loop_arithmetic` | **75.67 µs** | 84.83 µs | 134.75 µs | 128.62 µs | 131.62 µs | 86.08 µs | 185.00 µs | 298.88 µs | 195.92 µs |
| `loop_memory` | 46.00 µs | **44.71 µs** | 62.12 µs | 85.92 µs | 103.46 µs | 104.83 µs | 123.71 µs | 96.83 µs | 173.75 µs |
| `loop_storage` | **10.75 µs** | 21.79 µs | 39.88 µs | 52.83 µs | 117.67 µs | 42.88 µs | 46.58 µs | 249.38 µs | 712.04 µs |
| `loop_staticcall` | **14.12 µs** | 17.54 µs | 79.58 µs | 103.58 µs | 87.21 µs | 38.38 µs | 276.17 µs | 201.08 µs | 249.79 µs |
| **Kingfisher speedup (geomean)** | **1.00x** | **0.96x** | **2.76x** | **3.91x** | **2.08x** | **2.77x** | **4.48x** | **8.87x** | **11.58x** |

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
