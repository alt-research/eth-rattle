<p align="center">
  <img src="docs/images/logo.svg" width="120" alt="">
</p>

<h1 align="center">eth-rattle</h1>

<p align="center">
  <strong>An Ethereum execution core, proved to have no undefined behavior, down to its executable</strong>
</p>

<p align="center">
  <a href="#formal-verification"><img src="https://img.shields.io/badge/no_undefined_behavior-proved-brightgreen.svg" alt="No undefined behavior: proved"></a>
  <a href="#security"><img src="https://img.shields.io/badge/status-research%2C_unaudited-orange.svg" alt="Status: research, unaudited"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-blue.svg" alt="License: GPL-3.0"></a>
  <br>
  <a href="docs/EIPS.md"><img src="https://img.shields.io/badge/forks-Frontier_to_Amsterdam-627eea.svg?logo=ethereum&logoColor=white" alt="Forks: Frontier to Amsterdam"></a>
  <a href="docs/TESTS.md"><img src="https://img.shields.io/badge/official_tests-1.2_million_passed-brightgreen.svg?logo=ethereum&logoColor=white" alt="Official tests: 1.2 million passed"></a>
  <a href="#quickstart"><img src="https://img.shields.io/badge/builds_with-stable_Rust-b7410e.svg?logo=rust&logoColor=white" alt="Builds with stable Rust"></a>
  <a href="#checking-the-proofs"><img src="https://img.shields.io/badge/proofs-x86--64_Linux-333333.svg?logo=linux&logoColor=white" alt="Proofs: x86-64 Linux"></a>
  <a href="#design"><img src="https://img.shields.io/badge/dependencies-none-lightgrey.svg" alt="Dependencies: none"></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#how-it-works">How it works</a> &middot;
  <a href="#usage">Usage</a> &middot;
  <a href="#formal-verification">Formal verification</a> &middot;
  <a href="#tests">Tests</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#design">Design</a> &middot;
  <a href="#questions">Questions</a> &middot;
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

eth-rattle runs Ethereum blocks and checks them against their headers, under the
rules of every fork from Frontier to Amsterdam, which Sepolia and Hoodi have and mainnet gets
on 26 January 2027. For test networks of the Hegotá upgrade, it also has Bogota. It comes
with a client that runs beside a consensus client. It is written in the Rust dialect of
[Rattle][Rattle], a language whose compiler can prove the programs that it builds.

> [!WARNING]
> This is a research project that nobody has audited, and Rattle is a research preview
> with known holes. Do not run a validator or keep money with it.

| Claim | Basis |
|---|---|
| No run has undefined behavior, whatever its input | **Proved** by Rattle, for whole programs |
| It follows Ethereum's rules | **Tested** with all official tests, 620 blocks of mainnet and whole test networks. Not proved. |
| It never crashes on a bad block | **Tested** by fuzzing. Not proved. |

## Features

- ⚙️ **The whole EVM**, with gas, all precompiled contracts, and transactions of types
  0 to 4.
- 📦 **Whole blocks**: headers, fees, receipts, withdrawals, requests and state roots.
- 🔍 **Single blocks of mainnet**, with only the part of the state that each one needs.
  Every piece is checked by its hash. It also takes blocks in the form of EIP-8025, which is
  for proofs that a block is valid. Nobody has made such a proof with it yet.
- 🧪 **A client for test networks**: a consensus client can drive it through the Engine API.
  It checks blocks, makes them, follows the chain that it is told to, finds other nodes, and
  gets blocks or a whole state from them. It has followed mainnet, Hoodi and hegota-devnet-0.
- 💬 **JSON-RPC** over HTTP and WebSocket, with traces as from geth and from Parity's client.
- 🔐 **Its own cryptography**: secp256k1, P-256, BN254, BLS12-381 with pairings, KZG
  proofs, leanSPHINCS, and all hashes.
- 🛡️ **No dependencies, `unsafe`, axioms or foreign code**: the proofs rest on Rattle
  alone.

## Quickstart

For a pinned range, see [Witness regression](docs/WITNESS.md). It compares
both RPC methods and replays each block in a fresh process.

With [stable Rust](https://rustup.rs), on x86-64 Linux or macOS arm64:

```sh
git clone https://github.com/alt-research/eth-rattle.git
cd eth-rattle
cargo build --release

# Fetch two new blocks of mainnet with their state, and check them. URL is a node
# that has geth's debug_executionWitness.
python3 tools/fetch_blocks.py URL blocks 2
target/release/stateless blocks/*.json

# Compare their hashes with another node's, which shows that they are in the chain
target/release/stateless blocks/*.json | python3 tools/compare_hashes.py OTHER_URL
```

```text
26664417 0xd16455f42d3b5967613281bba363f77b950688a93513c48ead65eed784ab51c4 is valid, with 59983871 gas
26664418 0x236d0b040dc087cf2569acefd1ca27601fce7bda2ff5052565f8cf7f20e116bd is valid, with 53024608 gas
```

What Cargo builds has no proof. The programs in the
[releases](https://github.com/alt-research/eth-rattle/releases) for x86-64 Linux were built with
proofs, and [RELEASES.md](docs/RELEASES.md) says how to check that. To build them yourself, see
[Checking the proofs](#checking-the-proofs).

### With an AI agent

The repository has [skills](skills) for coding agents. In Claude Code, install them with:

```text
/plugin install eth-rattle --marketplace alt-research/eth-rattle
```

Then ask in your own words, or name a skill. In a checkout of this repository they load
without that.

| Skill | Ask for, as an example |
|---|---|
| 🔍 [`check-blocks`](skills/check-blocks/SKILL.md) | "Check the last 5 blocks of mainnet with eth-rattle" |
| 🛡️ [`check-proofs`](skills/check-proofs/SKILL.md) | "Build eth-rattle and check its proofs" |
| ✅ [`run-tests`](skills/run-tests/SKILL.md) | "Run the official tests for EIP-7702" |
| 🧪 [`run-client`](skills/run-client/SKILL.md) | "Run the eth-rattle client on blocks of hegota-devnet-0" |
| 🧩 [`add-eip`](skills/add-eip/SKILL.md) | "Add EIP-8565 to eth-rattle" |

## How it works

```mermaid
flowchart LR
    block["Block"] --> decode["Decode, and check<br/>the header"]
    witness["Witness<br/>headers, state, code"] --> hashes{"Do all hashes lead<br/>to the parent?"}
    hashes -- "yes" --> run["Run every<br/>transaction"]
    decode --> run
    run --> compare{"Same state root,<br/>receipts, gas, ..?"}
    compare -- "yes" --> valid(["valid"])
    compare -- "no" --> invalid(["isn't valid"])
    hashes -- "something is missing" --> unknown(["can't be checked"])
    run -- "something is missing" --> unknown
    classDef good fill:#2ea44f,stroke:#1a7f37,color:#ffffff
    classDef bad fill:#cf222e,stroke:#a40e26,color:#ffffff
    classDef maybe fill:#9a6700,stroke:#7d4e00,color:#ffffff
    class valid good
    class invalid bad
    class unknown maybe
```

This is `stateless`, which checks one block at a time. `import` does the same for a
chain of blocks, and keeps the whole state in memory. `client` gets its blocks from a
consensus client and from other execution clients, and keeps the state on disk.

### What is in the core

| | Part of an execution client | Here |
|---|---|---|
| ✅ | EVM, gas, precompiled contracts | All of it |
| ✅ | Blocks: headers, transactions, receipts, withdrawals, requests | All of it |
| ✅ | Engine API | `engine_newPayload` to version 6, also with a witness, `engine_forkchoiceUpdated` to 5, `engine_getPayload` to 6, `engine_getBlobs` to 4, `engine_getInclusionList` |
| ✅ | Amsterdam | [All of it](docs/EIPS.md#amsterdam-and-bogota) |
| ✅ | Bogota | [As on hegota-devnet-0](docs/EIPS.md#amsterdam-and-bogota) |
| 🟡 | Bogota's next version | [Hegotá devnet-1 rules](docs/EIPS.md#hegota-devnet-1) and [official test results](docs/TESTS.md#hegota-devnet-1). [Earlier interop runs](docs/TESTS.md#judged-by-other-clients) used the rules of 20 December. |
| 🟡 | State | From a genesis file or a witness. `client` keeps it on disk, with what is new in the last blocks in memory, and gets rid of old states while it runs. The largest that it has had is Hoodi's, with 48 million accounts. It keeps no old states for an archive. |
| 🟡 | Making blocks | In advance, by a thread of its own, and [ready in time](docs/TESTS.md#blocks-of-its-own) even if what waits for a block is slow. On each of two live test networks it made 60 in a row. In [a private network](docs/NETWORKS.md#a-private-network), validators proposed 95 of its blocks, which Geth, Reth, Besu and Nethermind accepted. |
| 🟡 | Transaction pool and JSON-RPC | Transactions from users and from other nodes, also with blobs. Blocks, receipts, logs, calls, fees and proofs [can be asked for](skills/run-client/SKILL.md#what-users-can-ask), also over WebSocket, with filters and subscriptions, and transactions can be traced in geth's way and in that of Parity's client. |
| 🟡 | Networking and sync between execution clients | `client` finds other nodes (discovery v4 and v5, and lists in the domain name system), connects to them, gets all blocks from them and runs each one. With `--sync snap` it gets a recent state from them instead (`snap/1`) and runs only the blocks after it. It gives its own states to others (`snap/1`, and `snap/2` without nodes of tries). It has got the states of [Hoodi](docs/TESTS.md#hoodi) and of hegota-devnet-0 from others, and [Geth has got one from it](docs/TESTS.md#geth-gets-a-state-from-this-client). |
| ✅ | Forks before the merge | [All of them](docs/EIPS.md#before-the-merge), but without a check of the proofs of work |

A consensus client has to say which blocks are in the chain, as for every execution client.
[Lighthouse has done that](docs/TESTS.md#beside-a-consensus-client) on hegota-devnet-0 and on
[Hoodi](docs/TESTS.md#hoodi).
[A script](tools/feed_payloads.py) can take its place for tests.

### What isn't there yet

The established clients have these, and this one doesn't:

- **A long time on mainnet.** It has followed mainnet [for three days](docs/TESTS.md#mainnet), when some
  blocks took it 8 to 13 seconds, and a slot has 12. It is [much faster
  now](docs/TESTS.md#beside-ethrex-on-mainnet), but this version hasn't run there for days yet.
- **Old states.** It removes old states while it runs, so it is no archive: a call or a proof
  for a block from long ago can't be answered.
- **Old blocks as files.** It gets old blocks from other nodes, and can't read or write the
  era files that clients exchange them in.
- **A proof from a zkVM.** `stateless --guest` checks a block in the form of EIP-8025, but so
  far nothing proves that run.
- **Some ways to ask.** There are no `txpool_` methods, no GraphQL and no IPC socket.
- **Proofs of work.** Blocks from before the merge are run, but their proofs of work aren't
  checked.
- **Images and other systems.** [Releases](https://github.com/alt-research/eth-rattle/releases)
  have programs for x86-64 Linux. There are no Docker images, and nothing for arm64 to download.
- **An audit.** Nobody outside has reviewed it.

## Usage

```sh
target/release/stateless BLOCK.json...           # single blocks with a witness
target/release/stateless --report BLOCK.json    # one checked result as JSON
target/release/stateless --guest MESSAGE         # one in the form of EIP-8025
target/release/import GENESIS.json CHAIN.rlp     # a chain from its first state
target/release/conformance blockchain PATH...    # official tests

# Check a stopped client or a consistent snapshot without running recovery.
target/release/client check-db --genesis GENESIS.json --data FOLDER
# Also check the table, hints, retained states and any published flat index.
target/release/client check-db --deep --genesis GENESIS.json --data FOLDER
# Write one structured report to stdout, including on failure.
target/release/client check-db --deep --json --genesis GENESIS.json --data FOLDER

# A client for a test network. See skills/run-client and docs/OPERATING.md for the rest.
target/release/client --genesis GENESIS.json --data FOLDER
```

See [Offline inspection](docs/OPERATING.md#offline-inspection) for the checks and their limits.

As a library, `execute_block` runs one block on top of its parent:

```rust
use chain::{Config, Head, execute_block};

let config = Config::mainnet();
// The parent's header, with the nodes and codes that the block needs
let parent = Head::from_witness(headers, nodes, codes).ok_or("a gap in the headers")?;
match execute_block(&config, &parent, &block) {
    Ok(head) => println!("valid, with {} gas", head.header.gas_used),
    Err(error) => println!("{error:?}"),
}
```

## Formal verification

| Code | Property | Tool | Caveats |
|---|---|---|---|
| `stateless`, `import`, `client` and `conformance`, with all crates and library code in them | No undefined behavior, for any input | Rattle, at commit [`3237c1496`][commit] | Trust, Panics, Resources, Build |

Caveats:

- **Trust**: a proof is as good as what it takes on trust, such as the proof checker
  and the model of the processor.
- **Panics**: an integer overflow or a bad index stops the program, which counts as
  defined behavior. Nothing proves that this never happens.
- **Resources**: a program can still run out of stack or memory.
- **Build**: this is about executables that Bazel built with proofs. One that Cargo
  built has none.

```mermaid
flowchart LR
    source["Sources<br/>crates, bin, tests"] --> front["Rattle's front end"]
    front --> middle["Program in<br/>Rattle's logic"]
    middle --> proofs["Proofs"]
    middle --> backend["Backend,<br/>itself verified"]
    backend --> exe["Executable"]
    proofs --> checker["AnTT's<br/>proof checker"]
    exe --> checker
    checker --> verdict(["Verdict: no<br/>undefined behavior"])
    classDef trusted stroke:#d29922,stroke-width:3px,stroke-dasharray:6 4
    classDef good fill:#2ea44f,stroke:#1a7f37,color:#ffffff
    class front,checker trusted
    class verdict good
```

The parts with a dashed edge are trusted. So are the models of the language, the
processor and Linux, Rattle's own executable, and the build. No proof in this repository
was written by hand: Rattle found all of them.

**What is not proved** is that any result is right. No contracts have been written for
the EVM, the cryptography or the tries. [SOUNDNESS.md](SOUNDNESS.md) goes through the
scope, the assumptions and the risks, and Rattle's [threat model][threat] applies to all
of this too.

### Checking the proofs

You need x86-64 Linux, about 16 GiB of memory,
[Bazelisk](https://github.com/bazelbuild/bazelisk), and Rattle beside this repository:

```sh
git clone https://github.com/anthropics/rattle.git ../rattle
git -C ../rattle checkout 3237c1496bb7566637d2bacf51c67d8c984d4e56
```

Build its compiler as [its README][building] says, which takes several hours once. Then
this builds everything and checks all proofs, with those of Rattle's library:

```sh
bazel build //...
```

Before the client was added, that took 14 minutes from nothing on 8 vCPUs of a 2.2 GHz
Xeon, and the machine used up to 13.6 GiB of memory. It ends with:

```text
INFO: Found 32 targets...
INFO: Build completed successfully
```

The build fails unless every proof checks. Next to each program is the executable that
its verdict is about, which has to be the same file:

```sh
cmp bazel-bin/bin/stateless/stateless bazel-bin/bin/stateless/stateless.verdict
```

## Tests

All of these were run with programs built with proofs:

| | Tests | Forks | Passed |
|---|---|---|---|
| ✅ | Official state tests | Frontier to Bogota | 418,163 of 418,163 |
| ✅ | Official blockchain tests | Frontier to Bogota | 482,667 of 482,667 |
| ✅ | Official tests of the Engine API, mostly the blockchain tests again | Paris to Bogota | 276,307 of 276,307 |
| ✅ | Official tests of how the client follows a chain that changes | Paris to Bogota | 918 of 918 |
| ✅ | Official tests of single transactions, and of the difficulty | Frontier to Bogota | 23,342 of 23,342 |
| ✅ | [Official blocks for proofs](docs/TESTS.md#blocks-as-a-proof-gets-them) (EIP-8025), in one message with the state that they need | Amsterdam | 26,804 of 26,804 |
| ✅ | [Official blocks that take the most time](docs/TESTS.md#blocks-that-take-the-most-time), with up to 150 million gas | Amsterdam | 8,521 of 8,521 |
| ✅ | [600 blocks of mainnet](docs/mainnet-blocks.csv) in a row, from December 2026 | BPO2 | 600 of 600 |
| ✅ | 20 older blocks of mainnet. One more [couldn't be checked](docs/TESTS.md#blocks-of-mainnet). | Paris to BPO2 | 20 of 20 |
| ✅ | [64 blocks of Sepolia](docs/TESTS.md#blocks-of-sepolia). Three more couldn't be checked. | Amsterdam | 64 of 64 |
| ✅ | [A chain of geth's](docs/TESTS.md#vectors-from-other-clients-repositories), with 600 blocks | Shanghai to Amsterdam | 600 of 600 |
| ✅ | [All 37,047 blocks of hegota-devnet-0](docs/TESTS.md#blocks-of-a-test-network) up to slot 37,200, through the Engine API | Amsterdam and Bogota | 37,047 of 37,047 |
| ✅ | Opcodes and precompiled contracts, from geth and nimbus | Mostly Osaka | 5,764 of 5,764 |

The first five rows are 1,201,397 tests in five collections: the newest release for mainnet
(tests v21.0.3)[^EEST], the one for Hegotá (tests-hegota-devnet v0.1.0), an older one (v5.4.0),
and the still older `tests` and `legacytests`. Many are in more than one of them. These commands
run the first:

```sh
C=bazel-bin/tests/conformance/conformance
$C state fixtures/state_tests
$C blockchain fixtures/blockchain_tests
$C engine fixtures/blockchain_tests_engine
$C reorg fixtures/blockchain_tests_engine_reorg
```

- [docs/TESTS.md](docs/TESTS.md): all commands and versions, what was skipped, the few
  samples that don't pass, and the controls with altered tests and blocks.
- [docs/NETWORKS.md](docs/NETWORKS.md): hive, a private network with other clients, what happens when
  nodes there stop or can't reach each other, and random blocks that other clients judge.
- [docs/EIPS.md](docs/EIPS.md): each EIP, with its code and its tests.

### In a network with other clients

<p align="center">
  <img src="docs/images/devnet.png" width="820" alt="The explorer of a private network. Six execution clients, two of them eth-rattle, are at the same block, but for Besu. Below are the latest blocks, with the client that made each one.">
</p>

On 20 and 21 December 2026, a private network with the rules of hegota-devnet-1 ran for 13 hours. It
was started with ethPandaOps' [ethereum-package](https://github.com/ethpandaops/ethereum-package) and
their images for that network: two nodes of this client, built with proofs, beside Reth, ethrex,
Nethermind and Besu, with Lighthouse, Lodestar and Teku. All had validators, and a program filled
the blocks with transactions. The picture is from the network's explorer,
[Dora](https://github.com/ethpandaops/dora), with the rows of this client marked.

- This client, Reth, ethrex and Nethermind had the same 3,250 blocks, through the change to Bogota,
  and the network finalized.
- This client made 811 of these blocks, with 293,299 transactions.
- Besu's image stopped at the first block of Bogota. It still looks for the contracts of
  hegota-devnet-0.

[docs/NETWORKS.md](docs/NETWORKS.md#a-private-network) has the commands for such a network.

## Benchmarks

20 blocks of mainnet (26664172 to 26664191, with 621 million gas), with the program that is built
with the proofs:

| | Processor time | Gas per second of it | Time that passes |
|---|---|---|---|
| `stateless` | 4.0 s | 155 million | 2.9 s |

This is the fastest of seven runs on a shared 2.25 GHz EPYC 7B12, where the slowest took 4.3 s.
It includes reading the JSON files and checking every witness, and a few threads share some of the
work. The program stops at an integer overflow. No other client was measured there.

On Hoodi, the client takes 10 ms for a block on average, with 106 million gas and the state on a
network disk. That is 10 billion gas per second with 32 processors. Reth takes 17 ms for the same
blocks, five times the processor time and twice the memory. Nethermind takes 17 to 19 ms for most of
them. A week before, on other blocks and processors, an older version took 13 ms, Reth and Nethermind
12 ms, Erigon 18 ms and Besu 57 ms.
[The tables](docs/TESTS.md#beside-other-clients) have all of these. But full blocks of Hoodi mostly repeat one
loop and change few slots, and their access lists let the client read the state ahead and run
transactions at the same time. Mainnet has no such lists before Amsterdam.

**On hegota-devnet-0**, a public test network with the rules of Bogota, all eight clients that
have an image for it ran the same blocks. eth-rattle checks a block in 3.4 ms on average, and
the next one, ethrex, in 7.0 ms. [The table](docs/TESTS.md#on-hegota-devnet-0) also has processor
time, memory, files and answers to users. eth-rattle is first on 15 of 17 counts, but Nimbus needs
4% less processor time, and Erigon 4% less memory. These blocks and this state are small.

**On mainnet**, the same 600 new blocks took eth-rattle [42
ms](docs/TESTS.md#beside-ethrex-on-mainnet) on average and ethrex 62 ms, with the state on a network
disk. The middle one took them 38 and 43 ms. eth-rattle needs a bit more than half of ethrex's
processor time there, and a seventh of its memory. But it reads more from the disk, and uses more
processor time until its answer. No other client was measured on mainnet.

**Some blocks are far slower.** Those full of operations on elliptic curves run at [15 to 50
million gas per second](docs/TESTS.md#blocks-that-take-the-most-time) on one thread. The slowest
one, with 150 million gas, takes 6.5 seconds that way, and a slot has 12. Since Amsterdam, a
block's access list lets the client run its transactions at the same time, and with nine
processors or more such a block takes about as long as its slowest transaction. With fewer
processors, such blocks can still hold the client up. Clients with fields in hand-written assembly
are faster at these.

## Design

```mermaid
flowchart TD
    stateless["bin/stateless"] --> chain
    import["bin/import"] --> genesis["genesis"] --> chain
    client["bin/client"] --> node["node<br/>chain, storage, Engine API"] --> engine
    client --> p2p["p2p<br/>discovery, RLPx, eth messages"] --> curves
    conformance["tests/conformance"] --> engine["engine<br/>payloads"] --> chain
    chain["chain<br/>blocks, transactions, receipts"] --> evm
    evm["evm<br/>interpreter, state, precompiled contracts"] --> curves["curves<br/>signatures, pairings, KZG"]
    evm --> sphincs["sphincs"] --> hashes
    evm --> trie["trie"] --> rlp["rlp"]
    evm --> hashes["hashes"]
    evm --> u256["u256"]
```

The arrows show the main dependencies. Outside this repository there is only Rattle's
standard library.

| Path | Contents |
|---|---|
| [`crates/evm`](crates/evm) | The EVM, its state with a journal, and all precompiled contracts |
| [`crates/chain`](crates/chain) | Transactions, headers, fees, receipts, withdrawals, requests, and whole blocks |
| [`crates/engine`](crates/engine) | What `engine_newPayload` checks, and the other parts of the Engine API's calls |
| [`crates/node`](crates/node) | The client without its server: forks, waiting blocks, the files on disk, the pool, and all answers |
| [`crates/p2p`](crates/p2p) | What execution clients say to each other: discovery v4 and v5, encrypted connections (RLPx), and `eth` in the versions 69 to 71 |
| [`crates/disk`](crates/disk) | Files for the state: pieces of data that are found by their hash, safe against a crash at any moment |
| [`crates/flat`](crates/flat) | A [flat state](docs/TESTS.md#a-flat-state) beside the tries: accounts and slots of recent states, each found with one read |
| [`crates/threads`](crates/threads) | Shares out work among threads |
| [`crates/trie`](crates/trie), [`crates/rlp`](crates/rlp) | Merkle-Patricia tries, also ones of which only some nodes are known, and RLP |
| [`crates/curves`](crates/curves) | secp256k1, P-256, BN254 and BLS12-381, with pairings, hashing to curves and KZG proofs |
| [`crates/sphincs`](crates/sphincs) | leanSPHINCS signatures, which quantum computers aren't known to break |
| [`crates/hashes`](crates/hashes), [`crates/u256`](crates/u256) | Keccak-256, SHA-256, RIPEMD-160, BLAKE2b's compression, and 256-bit integers |
| [`crates/json`](crates/json), [`crates/genesis`](crates/genesis) | JSON, and genesis files in geth's format |
| [`bin/`](bin) | `stateless`, `import` and `client` |
| [`tests/conformance`](tests/conformance) | Runs the test vectors that clients share |
| [`tools/`](tools) | Scripts that fetch, compare and alter blocks, feed them to the client, count tests, made the curves' constants, and build without proofs. Also what hive, ethereum-package and Prometheus need for this client, and a program that makes [random blocks](docs/NETWORKS.md#random-blocks-for-other-clients) for other clients to judge. |
| [`skills/`](skills) | Instructions for coding agents |

## Security

**Bugs that remain possible.** It could call a wrong block valid, or a right one
invalid. It could stop with a panic, or run out of memory. The proofs rule out
none of these, so the tests look for them.

**The client.** Don't put its ports for the consensus client and for users on a public address, and never use it for a validator with
real money. [SOUNDNESS.md](SOUNDNESS.md#what-the-client-takes-on-trust) says what it trusts.

**Side channels.** The curves don't run in constant time. That is fine for checking blocks, which
are public. AES, GCM and the comparison of codes do, and secret scalars are split with a fresh random
number for each use. That is meant for the key that names the node to others, and for no other. Never
sign transactions with this code.

**Reporting.** Please report security problems in private, as
[SECURITY.md](SECURITY.md) says.

## Questions

### Is it production-ready?

No, not for anything that has real money on it. It follows Hoodi beside Lighthouse, and it was
tried with [full disks, sudden ends and hostile nodes](docs/TESTS.md#when-something-goes-wrong).
But nobody outside has audited it, it has run for days and not for months, and its results are tested and not
proved. For that, use one of the
[established clients](https://ethereum.org/en/developers/docs/nodes-and-clients/).
To run it on a test network, see [OPERATING.md](docs/OPERATING.md).

### What does "no undefined behavior" give me that safe Rust doesn't?

Safe Rust rests on rustc, LLVM and the `unsafe` code in its standard library. Here, the
standard library and the compiler's backend are proved too, so the claim is about the
executable: a made-up block, witness or contract can't corrupt its memory. In return, you
trust Rattle's front end, its proof checker and its models, which are much younger.

### Do I have to trust the witness of a block?

No. Every piece of it is checked by its hash, starting from the block's parent. But only
its hash can tell whether the block is in the real chain, so compare that with a source
that you trust.

### Do I need Rattle to use it?

No. With Cargo it builds and runs like any other Rust program, but without the proofs.

### How does it relate to the other clients?

It learns from all of them, and its code is written anew. The rules follow the execution
specs[^EELS], and many test vectors are from the repositories of go-ethereum, nimbus-eth1,
ethrex, erigon, nethermind, besu, revm (reth's EVM) and phant.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has the checks to
run and the rules that keep the claims above true. `main` changes only through pull
requests.

## License and credits

Copyright (C) 2026 the eth-rattle authors. This is free software under the
[GNU General Public License, version 3](LICENSE), and comes with no warranty.

[THIRD_PARTY.md](THIRD_PARTY.md) lists what comes from elsewhere, with its license.

- The rules are from the [execution specs](https://github.com/ethereum/execution-specs),
  which are in the public domain (CC0).
- The constants of the curves are from RFC 9380[^RFC9380] and the KZG ceremony[^KZG].
- Building at O3 as a whole program is a tip from
  [Sidewinder](https://github.com/BrianBland/sidewinder), a node and block builder for Base
  in Rattle.
- The table of EIPs follows [eth2030](https://github.com/alt-research/eth2030), and the
  layout of this page also owes much to
  [mlkem-native](https://github.com/pq-code-package/mlkem-native).

[Rattle]: https://github.com/anthropics/rattle
[commit]: https://github.com/anthropics/rattle/commit/3237c1496bb7566637d2bacf51c67d8c984d4e56
[threat]: https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md
[building]: https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source

[^EEST]: Ethereum Foundation: Execution Spec Tests, release v21.0.3, <https://github.com/ethereum/execution-specs/releases/tag/tests%40v21.0.3>
[^EELS]: Ethereum Foundation: Ethereum Execution Layer Specification, <https://github.com/ethereum/execution-specs>
[^RFC9380]: Faz-Hernandez, Scott, Sullivan, Wahby, Wood: RFC 9380, Hashing to Elliptic Curves, <https://www.rfc-editor.org/rfc/rfc9380>
[^KZG]: Ethereum Foundation: KZG Ceremony, <https://github.com/ethereum/kzg-ceremony>
