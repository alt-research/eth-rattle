# EIPs

Each EIP that changed how blocks run or are checked, with where it is in the code. Those
since the merge come first, with how many of their own official tests pass, and then those
[from before it](#before-the-merge). The idea for this
table is from [eth2030](https://github.com/alt-research/eth2030/blob/master/docs/EIP_SPEC_IMPL.md).

For the forks up to Osaka, the tests are those in the EIP's folder in `fixtures_develop.tar.gz` of
[execution-spec-tests v5.4.0](TESTS.md#the-official-suite-before-that), run with the program
built with proofs. None of them fails. A dash means that the EIP has no folder of
its own there. Passing tests are evidence, and not a proof, that an EIP is done
right. To count them again:

```sh
tools/test_eips.sh bazel-bin/tests/conformance/conformance fixtures
```

| Fork | EIP | What it adds | Code | State tests | Blockchain tests |
|---|---|---|---|---|---|
| Paris | [3675](https://eips.ethereum.org/EIPS/eip-3675) | The merge: no proof of work | `validate` in [chain/header.rs](../crates/chain/src/header.rs) | – | – |
| Paris | [4399](https://eips.ethereum.org/EIPS/eip-4399) | PREVRANDAO | `block_values` in [evm/interpreter.rs](../crates/evm/src/interpreter.rs) | – | – |
| Paris | [7610](https://eips.ethereum.org/EIPS/eip-7610) | No creation over storage | `is_vacant` in [evm/state.rs](../crates/evm/src/state.rs) | 225 | 225 |
| Shanghai | [3651](https://eips.ethereum.org/EIPS/eip-3651) | Warm coinbase | `warm_up` in [chain/execute.rs](../crates/chain/src/execute.rs) | 72 | 72 |
| Shanghai | [3855](https://eips.ethereum.org/EIPS/eip-3855) | PUSH0 | `memory_and_flow` in [evm/interpreter.rs](../crates/evm/src/interpreter.rs) | 40 | 40 |
| Shanghai | [3860](https://eips.ethereum.org/EIPS/eip-3860) | Limit and price of init code | `prepare_create` in [evm/calls.rs](../crates/evm/src/calls.rs) | 248 | 248 |
| Shanghai | [4895](https://eips.ethereum.org/EIPS/eip-4895) | Withdrawals | `withdraw` in [chain/block.rs](../crates/chain/src/block.rs) | – | 196 |
| Cancun | [1153](https://eips.ethereum.org/EIPS/eip-1153) | Transient storage | `storage` in [evm/interpreter.rs](../crates/evm/src/interpreter.rs) | 369 | 375 |
| Cancun | [4788](https://eips.ethereum.org/EIPS/eip-4788) | Beacon block root | `run_block` in [chain/block.rs](../crates/chain/src/block.rs) | – | 194 |
| Cancun | [4844](https://eips.ethereum.org/EIPS/eip-4844) | Blobs, KZG point evaluation | `blob_base_fee`, `excess_blob_gas` in [chain/config.rs](../crates/chain/src/config.rs), `verify_blobs` in [curves/kzg.rs](../crates/curves/src/kzg.rs) | 3,295 | 6,991 |
| Cancun | [5656](https://eips.ethereum.org/EIPS/eip-5656) | MCOPY | `memory_and_flow` in [evm/interpreter.rs](../crates/evm/src/interpreter.rs) | 279 | 279 |
| Cancun | [6780](https://eips.ethereum.org/EIPS/eip-6780) | SELFDESTRUCT only in the same transaction | `self_destruct` in [evm/calls.rs](../crates/evm/src/calls.rs) | 469 | 536 |
| Cancun | [7516](https://eips.ethereum.org/EIPS/eip-7516) | BLOBBASEFEE | `block_values` in [evm/interpreter.rs](../crates/evm/src/interpreter.rs) | 13 | 14 |
| Prague | [2537](https://eips.ethereum.org/EIPS/eip-2537) | Precompiled contracts for BLS12-381 | `bls12381` in [evm/precompiles.rs](../crates/evm/src/precompiles.rs) | 1,986 | 1,986 |
| Prague | [2935](https://eips.ethereum.org/EIPS/eip-2935) | Hashes of old blocks in the state | `run_block` in [chain/block.rs](../crates/chain/src/block.rs) | – | 40 |
| Prague | [6110](https://eips.ethereum.org/EIPS/eip-6110) | Deposits | `add_deposits` in [chain/requests.rs](../crates/chain/src/requests.rs) | – | 151 |
| Prague | [7002](https://eips.ethereum.org/EIPS/eip-7002) | Withdrawals from contracts | `collect_requests` in [chain/block.rs](../crates/chain/src/block.rs) | – | 94 |
| Prague | [7251](https://eips.ethereum.org/EIPS/eip-7251) | Consolidations | `collect_requests` in [chain/block.rs](../crates/chain/src/block.rs) | – | 100 |
| Prague | [7623](https://eips.ethereum.org/EIPS/eip-7623) | Floor price of calldata | `intrinsic_gas` in [chain/execute.rs](../crates/chain/src/execute.rs) | 972 | 972 |
| Prague | [7685](https://eips.ethereum.org/EIPS/eip-7685) | Requests | `requests_hash` in [chain/requests.rs](../crates/chain/src/requests.rs) | – | 108 |
| Prague | [7691](https://eips.ethereum.org/EIPS/eip-7691) | More blobs | `mainnet` in [chain/config.rs](../crates/chain/src/config.rs) | – | – |
| Prague | [7702](https://eips.ethereum.org/EIPS/eip-7702) | Code for accounts with a key. Delegation to a precompile executes empty code. | `authorize` in [chain/execute.rs](../crates/chain/src/execute.rs) | 1,100 | 1,210 |
| Osaka | [7594](https://eips.ethereum.org/EIPS/eip-7594) | At most 6 blobs in a transaction, proofs of cells | `check_in_place` in [chain/execute.rs](../crates/chain/src/execute.rs), `verify_cells` in [curves/kzg.rs](../crates/curves/src/kzg.rs) | 10 | 12 |
| Osaka | [7823](https://eips.ethereum.org/EIPS/eip-7823) | Limit of MODEXP's input | `modexp` in [evm/modexp.rs](../crates/evm/src/modexp.rs) | 23 | 24 |
| Osaka | [7825](https://eips.ethereum.org/EIPS/eip-7825) | Gas limit of a transaction | `check_alone` in [chain/execute.rs](../crates/chain/src/execute.rs) | 40 | 44 |
| Osaka | [7883](https://eips.ethereum.org/EIPS/eip-7883) | Price of MODEXP | `price` in [evm/modexp.rs](../crates/evm/src/modexp.rs) | 764 | 765 |
| Osaka | [7892](https://eips.ethereum.org/EIPS/eip-7892) | Forks that only change blobs (BPO) | `rules_at` in [chain/config.rs](../crates/chain/src/config.rs) | – | – |
| Osaka | [7918](https://eips.ethereum.org/EIPS/eip-7918) | Floor of the blob base fee | `excess_blob_gas` in [chain/config.rs](../crates/chain/src/config.rs) | – | 115 |
| Osaka | [7934](https://eips.ethereum.org/EIPS/eip-7934) | Size limit of a block | `run_block` in [chain/block.rs](../crates/chain/src/block.rs) | – | 12 |
| Osaka | [7939](https://eips.ethereum.org/EIPS/eip-7939) | CLZ | `compute` in [evm/interpreter.rs](../crates/evm/src/interpreter.rs) | 598 | 599 |
| Osaka | [7951](https://eips.ethereum.org/EIPS/eip-7951) | P-256 signatures | `run_precompile` in [evm/precompiles.rs](../crates/evm/src/precompiles.rs) | 397 | 400 |

The archive also has tests of older EIPs, which run under the forks above:

| EIP | State tests | Blockchain tests |
|---|---|---|
| [145](https://eips.ethereum.org/EIPS/eip-145) | 15 | 15 |
| [152](https://eips.ethereum.org/EIPS/eip-152) | 585 | 585 |
| [196](https://eips.ethereum.org/EIPS/eip-196) | 20 | 20 |
| [197](https://eips.ethereum.org/EIPS/eip-197) | 10 | 10 |
| [198](https://eips.ethereum.org/EIPS/eip-198) | 195 | 195 |
| [1014](https://eips.ethereum.org/EIPS/eip-1014) | 120 | 124 |
| [1344](https://eips.ethereum.org/EIPS/eip-1344) | 20 | 20 |
| [1559](https://eips.ethereum.org/EIPS/eip-1559) | 5 | 5 |
| [2929](https://eips.ethereum.org/EIPS/eip-2929) | 5 | 184 |
| [2930](https://eips.ethereum.org/EIPS/eip-2930) | 2,665 | 2,665 |

## Amsterdam and Bogota

Amsterdam is on Sepolia since 6 October and on Hoodi since 15 December 2026. Mainnet gets it
on 26 January 2027, at 14:40:23 UTC, as the
[consensus specs](https://github.com/ethereum/consensus-specs/blob/master/configs/mainnet.yaml)
have it. [Blocks of Sepolia](TESTS.md#blocks-of-sepolia) are valid here.

Bogota is only on test networks, and its EIPs still change. There are two versions of it here. Which one
a network has shows in its first state, by the contracts for the keys of EIP-8483. A network that
creates them later can name its version in the genesis file, as `"hegotaDevnet": 0` or `1` in
`config`:

- **hegota-devnet-0**, as the
  [execution specs](https://github.com/ethereum/execution-specs/tree/f3ca78c) have it at
  f3ca78c. The tests counted below are those in the EIP's folder in
  `fixtures_hegota-devnet.tar.gz` of
  [tests-hegota-devnet v0.1.0](TESTS.md#the-official-suite-for-hegotá), run with the program
  built with proofs, from before hegota-devnet-1 was added. None of them fails. The blocks of
  that network, and 565 blocks of Amsterdam that geth made, are
  [valid here too](TESTS.md#blocks-of-a-test-network).
- **hegota-devnet-1**, [below](#hegota-devnet-1). The [first test release](https://github.com/ethereum/execution-specs/releases/tag/tests-hegota-devnet%40v1.0.0) came out on 22 December 2026.
  [TESTS.md](TESTS.md#hegota-devnet-1) says which rules have been checked.

| Fork | EIP | What it adds | Code | State tests | Blockchain tests |
|---|---|---|---|---|---|
| Amsterdam | [2780](https://eips.ethereum.org/EIPS/eip-2780) | Price of a transaction by what it does | `intrinsic_gas_since_amsterdam` in [chain/execute.rs](../crates/chain/src/execute.rs) | 608 | 653 |
| Amsterdam | [7708](https://eips.ethereum.org/EIPS/eip-7708) | Logs of transfers of ether | `transfer` in [evm/calls.rs](../crates/evm/src/calls.rs) | 203 | 213 |
| Amsterdam | [7778](https://eips.ethereum.org/EIPS/eip-7778) | Refunds don't count for a block's gas | `execute_transaction` in [chain/execute.rs](../crates/chain/src/execute.rs) | 1 | 239 |
| Amsterdam | [7843](https://eips.ethereum.org/EIPS/eip-7843) | SLOTNUM | `block_values` in [evm/interpreter.rs](../crates/evm/src/interpreter.rs) | 50 | 57 |
| Amsterdam | [7928](https://eips.ethereum.org/EIPS/eip-7928) | Block access lists | [evm/accesses.rs](../crates/evm/src/accesses.rs) | 182 | 2,607 |
| Amsterdam | [7954](https://eips.ethereum.org/EIPS/eip-7954) | Larger contracts | `max_code_size` in [evm/lib.rs](../crates/evm/src/lib.rs) | 136 | 163 |
| Amsterdam | [7976](https://eips.ethereum.org/EIPS/eip-7976), [7981](https://eips.ethereum.org/EIPS/eip-7981) | Higher floor price, also for access lists | `intrinsic_gas_since_amsterdam` in [chain/execute.rs](../crates/chain/src/execute.rs) | 1,268 | 1,283 |
| Amsterdam | [7997](https://eips.ethereum.org/EIPS/eip-7997) | A contract that creates others | Nothing to do: it is in the first state | 114 | 121 |
| Amsterdam | [8024](https://eips.ethereum.org/EIPS/eip-8024) | DUPN, SWAPN and EXCHANGE | `reach` in [evm/interpreter.rs](../crates/evm/src/interpreter.rs) | 860 | 866 |
| Amsterdam | [8037](https://eips.ethereum.org/EIPS/eip-8037) | Gas of its own for what adds to the state | `Meter` in [evm/gas.rs](../crates/evm/src/gas.rs) | 993 | 1,695 |
| Amsterdam | [8038](https://eips.ethereum.org/EIPS/eip-8038) | New prices for using the state | `store_since_amsterdam` in [evm/interpreter.rs](../crates/evm/src/interpreter.rs), and [evm/gas.rs](../crates/evm/src/gas.rs) | 602 | 613 |
| Amsterdam | [8246](https://eips.ethereum.org/EIPS/eip-8246) | SELFDESTRUCT burns nothing | `self_destruct` in [evm/calls.rs](../crates/evm/src/calls.rs) | 24 | 1,327 |
| Amsterdam | [8282](https://eips.ethereum.org/EIPS/eip-8282) | Requests of builders | `collect_requests` in [chain/block.rs](../crates/chain/src/block.rs) | – | 361 |
| Bogota | [7805](https://eips.ethereum.org/EIPS/eip-7805) | Lists of transactions that a block should have (FOCIL). The test networks don't use them yet, and there are no official tests. | [chain/listed.rs](../crates/chain/src/listed.rs) | – | – |
| Bogota | [7851](https://eips.ethereum.org/EIPS/eip-7851) | SETSELFDELEGATE, and accounts whose own key no longer counts | `set_self_delegate` in [evm/frames.rs](../crates/evm/src/frames.rs) | 871 | 1,063 |
| Bogota | [8141](https://eips.ethereum.org/EIPS/eip-8141) | Transactions made of frames, with proofs by secp256k1 or leanSPHINCS | `check_frames` in [chain/frames.rs](../crates/chain/src/frames.rs), `run_frames` in [evm/frames.rs](../crates/evm/src/frames.rs), and [sphincs](../crates/sphincs/src/lib.rs) | 1,794 | 1,856 |
| Bogota | [8151](https://eips.ethereum.org/EIPS/eip-8151) | ECRECOVER only for accounts that their key controls | `check_recovered` in [evm/calls.rs](../crates/evm/src/calls.rs) | 845 | 850 |
| Bogota | [8483](https://eips.ethereum.org/EIPS/eip-8483) | Requests for keys that withstand quantum computers | `collect_requests` in [chain/block.rs](../crates/chain/src/block.rs) | – | 138 |

### hegota-devnet-1

These rules follow the network's [plan](https://notes.ethereum.org/@ethpandaops/hegota-devnet-1)
of 19 December 2026, with the changes below. The rest are as above.

| EIP | What is different | As in |
|---|---|---|
| [4758](https://eips.ethereum.org/EIPS/eip-4758) | SENDALL (0xff) transfers the balance and halts, also in frames. Even a contract created in the same transaction survives. | [Execution specs at 2bec888d](https://github.com/ethereum/execution-specs/commit/2bec888d) and [EIPs #13001](https://github.com/ethereum/EIPs/pull/13001) |
| [7851](https://eips.ethereum.org/EIPS/eip-7851) | SETSELFDELEGATE also while a contract is created | [d108f5a9](https://github.com/ethereum/EIPs/blob/d108f5a9/EIPS/eip-7851.md) |
| [8141](https://eips.ethereum.org/EIPS/eip-8141) | Claims with keys and messages of 32 to 64 bytes, a signature hash of 40 bytes by SHAKE256, larger leanSPHINCS signatures | [d2bd6d42](https://github.com/ethereum/EIPs/blob/d2bd6d42/EIPS/eip-8141.md) and [#12932](https://github.com/ethereum/EIPs/pull/12932) at 4cebdca7 |
| 8141 | 48 gas instead of 64 for each byte of a signature, in the floor price | [cb3cde07](https://github.com/ethereum/EIPs/blob/cb3cde07/EIPS/eip-8141.md) |
| 8141 | Another form of the message that is signed, whose hash also names the transaction. Nodes call it by the hash of all its bytes. This was merged after the plan was written, in place of #12974, which the plan still names. | [c1f411a6](https://github.com/ethereum/EIPs/blob/c1f411a6/EIPS/eip-8141.md) |
| 8141 | One byte selects what the default code does. It delegates (`0x00`), changes the key in storage (`0x01`) or vouches for a signature (`0x02`). Only a delegation with the original key turned off can select the default code. | [Default code at 9d3f9505](https://github.com/ethereum/EIPs/blob/9d3f9505/EIPS/eip-8141.md#default-code) |
| 8141 | Fees fit in 128 bits and total gas in 32. APPROVE halts on nonce overflow and in a static call outside VERIFY. | [9d3f9505](https://github.com/ethereum/EIPs/blob/9d3f9505/EIPS/eip-8141.md) and [execution specs #4225](https://github.com/ethereum/execution-specs/pull/4225) at bfd75a3c |
| 8141 | Like a delegation to a precompile under EIP-7702, a delegation to a protocol verifier runs no code, even if the state has code there. | [Tests at d5e05124](https://github.com/ethereum/execution-specs/blob/d5e05124/tests/bogota/eip8141_frame_transactions/test_target_resolution.py) |
| [8151](https://eips.ethereum.org/EIPS/eip-8151) | A lower price, and no vouching with transient storage | [a6ff8bb4](https://github.com/ethereum/EIPs/blob/a6ff8bb4/EIPS/eip-8151.md) and [#12983](https://github.com/ethereum/EIPs/pull/12983) at a9c7e355 |
| [8163](https://eips.ethereum.org/EIPS/eip-8163) | The opcode 0xae stays invalid | Nothing to do |
| [8483](https://eips.ethereum.org/EIPS/eip-8483) | Other contracts, and room for them in the access list | [113fd339](https://github.com/ethereum/EIPs/blob/113fd339/EIPS/eip-8483.md) |
| [8565](https://eips.ethereum.org/EIPS/eip-8565) | VOUCH, with which an account stands by one signature: `vouch` in [evm/state.rs](../crates/evm/src/state.rs) | [b178fd67](https://github.com/ethereum/EIPs/blob/b178fd67/EIPS/eip-8565.md) |

Both networks charge 12,000 base gas for a frame transaction. The
[devnet-1 release notes](https://github.com/ethereum/execution-specs/releases/tag/tests-hegota-devnet%40v1.0.0)
defer the reduction to 9,000 in [EIPs #12966](https://github.com/ethereum/EIPs/pull/12966)
to devnet-2.

For EIP-8141 transactions the pool checks signatures and runs the validation prefix to
identify the payer. Before EIP-8288 it allows up to 100,000 execution gas and 500,000
state gas for that prefix.

### An experiment: EIP-8288

This experimental [EIP-8288](https://eips.ethereum.org/EIPS/eip-8288) profile uses
the proof-frame design of [EIPs #12787](https://github.com/ethereum/EIPs/pull/12787)
and [execution specs #4052](https://github.com/ethereum/execution-specs/pull/4052)
on hegota-devnet-1. The wire parameters below are specific to the local leanVM
protocol 13 network. The public mode-5 dependency triples and other leanVM versions
are incompatible. [Engine #1028](https://github.com/ethereum/execution-apis/pull/1028)
and [CL #5858](https://github.com/ethereum/consensus-specs/pull/5858) describe transport.

| Protocol 13 field | Encoding |
|---|---|
| Eligible type-6 frame | Mode 3, no flags, leanSPHINCS verifier at `0x81a3`, zero value and state gas, at least 23,600 execution gas including warm access |
| Inline data | `28 28` in hex, 40-byte nonzero key, 40-byte message, 6,772-byte signature |
| Elided data | Set flag `0x40`, keep the claim, replace the signature with its four-byte big-endian length `00 00 1a 74` |
| Signing digest | SHAKE256 with 40 bytes of output over the type byte and RLP signing encoding with proof lengths. An all-zero 40-byte message resolves to the digest. Its first 32 bytes identify the transaction. |
| `blockDepsHash` | Keccak-256 of the concatenated, byte-sorted, distinct `resolved_message ++ key` pairs of elided frames only, at most 87,381 pairs |
| `dependencyProofHash` | Keccak-256 of the bare aggregate, at most 1 MiB. The proof is empty exactly when nothing is elided. |

The [proposal at a5743469](https://github.com/ethereum/EIPs/blob/a57434695ae54070b00e6976cf06a1df7417eaed/EIPS/eip-8288.md)
specifies aggregation version 1, 32-byte messages and keys, 7,740-byte signatures
and a warm call cost of 13,300. Those values are incompatible with this network.
An aggregate has no version tag. Its bytes never select the verifier.

The chain pins `BLOCK_VERIFIER` for this experimental fork. Import reconstructs
the elided dependencies, checks both header commitments and passes the exact
ordered set to `Check::start_with`. The builder checks the result against its
original selection through the same [ProofVerifier](../crates/aggregate/src/lib.rs)
interface. The interface requires an ordered dependency type and bounds on size
and count. Empty, duplicate or unordered inputs fail before backend dispatch.
The chain handles blocks without elisions separately. Only the leanVM adapter
converts the consensus message-first list to a key-first list for the prover.

A future scheme would need a fork rule for extracting and committing its public
inputs and an implementation that verifies the complete statement. A generic
dependency would have to bind its verification key as well as its data. See
[the batching proposal](https://github.com/ethereum/EIPs/pull/12664),
[key authentication](https://github.com/ethereum/EIPs/pull/12667) and the
[discussion of polynomial openings](https://ethereum-magicians.org/t/eip-8288-frame-type-for-pq-sig-and-stark-aggregation/28723/16).
No generic proof scheme is activated here.

On hegota-devnet-1, `config.eip8288Time` activates protocol 13 at a Unix timestamp.
`config.frameGasTime` independently activates the EIP-8141 base of 9,000 on both
the intrinsic and floor paths. Neither time may precede `bogotaTime`. A shared time
makes one fork. The legacy `eip8288: true` activates aggregation at `bogotaTime`
unless an explicit activation time is present. False conflicts with an explicit
activation time. Omitting `frameGasTime` keeps the old price for historical replay.
Match the proof time to the CL epoch boundary. All EL participants must agree on
the gas schedule even when they use the same Engine versions.

Use `frame_signing_hash` to hash an already stripped EIP-8141 signing preimage.
This function cannot produce an executable transaction. Pool decoding requires
full signatures. Block decoding permits elision only for eligible P13 claims.

| What | Where |
|---|---|
| A transaction without its signatures. Its hash, its gas and all that it does stay the same. | `decode_in_block` and `leave_out` in [chain/transaction.rs](../crates/chain/src/transaction.rs) |
| Which signatures can be missing, two more hashes in the header, and the check of the proof beside the transactions | [chain/combined.rs](../crates/chain/src/combined.rs) |
| Making and checking the proof | [aggregate](../crates/aggregate/src/lib.rs), with [leanVM-rattle](https://github.com/jiayaoqijia/leanVM-rattle) |
| `engine_newPayloadV7`, `engine_getPayloadV8` and `engine_getPayloadBodies…V3` with `dependencyProof` | [engine/lib.rs](../crates/engine/src/lib.rs), [node/answer.rs](../crates/node/src/answer.rs) |
| One proof for the blocks that this client makes, if it runs with `--combine SIGNATURES` | [node/combine.rs](../crates/node/src/combine.rs) |

The public pool limits the prefix through combined sender approval to 100,000
execution gas and 500,000 state gas, including optional expiry and deployment.
It requires the current nonce and revalidates approvals on head changes.
Announcements and pooled transaction replies share this policy. Local P13
builders may keep private prefixes up to 300,000 execution gas and up to 16
consecutive transactions per non-delegating wallet. The admission limit of
16 distinct eligible dependencies per transaction does not limit block import.

Complete public P13 transactions use the existing execution peers.
The client sends NewPooledTransactionHashes, serves GetPooledTransactions
by payload hash and admits replies under the usual public pool rules.
The first gossip cycle for a new connection, including a reconnection,
takes a bounded snapshot of the public pool. The existing per-peer known
set suppresses duplicates. A disconnect retires outstanding requests for
that peer before another connection with the same key can be registered.
P13 does not negotiate eth/75 or exchange pending aggregate proofs.

Use `--listen` and/or `--peers` for execution networking. A local builder
can use `--combine 3 --proof-sidecar PATH --proof-backend cuda` with a
Revision 3 service for this execution genesis. GPU work and the private
Unix socket are independent of transaction propagation.

Proof-enabled builds use `engine_forkchoiceUpdatedV4` and the four-argument
`engine_newPayloadV7`. The private five-argument extension is rejected.
No inclusion list or consensus votes are needed to prepare or reuse proofs.

[draft8288](../crates/chain/src/draft8288.rs) implements isolated mode-5
candidate execution with caller-supplied commitment and verification parameters.
It charges every declaration, resolves zero messages and keeps original bytes
visible to the EVM. The public draft leaves `DEPS_HASH` and `AGGREGATED_VK`
unassigned. There is no production default or P13 conversion for this API.

On disk a packed block carries the proof after the sender and transaction metadata.
The checksum covers the proof. For these blocks the last index field holds both the
packed length and proof length. The client can also read the earlier EIP-8288 layout
with uncompressed blocks and a single proof length. Back up a data directory before
upgrading. Older clients cannot read the new packed records.

With 32 threads of a virtual machine, one proof takes this long. The check takes 34 to 42 ms,
however many signatures there are.

| Signatures | Their size | Fast proof | Small proof |
|---|---|---|---|
| 1 | 7 kB | 1.2 s, 272 kB | 1.5 s, 151 kB |
| 16 | 108 kB | 3.1 s, 260 kB | 5.7 s, 155 kB |
| 32 | 217 kB | 5.0 s, 316 kB | 7.9 s, 170 kB |
| 64 | 433 kB | 8.4 s, 332 kB | 14.2 s, 185 kB |
| 128, from four proofs of 32 | 867 kB | 13.4 s, 352 kB | 25.9 s, 193 kB |

The table above compares the two extremes of the prover. With `--combine N`, the
builder waits for at least N new distinct dependencies (minimum one). It counts repeated
frames separately when estimating the bytes saved. It skips work below 150,000 bytes
of estimated removable signature data. The builder estimates the time left at
job creation from the payload timestamp, then uses a monotonic clock. Engine
does not promise a fetch time. The estimate is capped at 24 seconds. A timestamp
more than 24 seconds in the past gets an 8-second replay window.

The local scheduler reserves 250 ms for assembly and verification. It estimates
cost from distinct claims, reuse of an earlier proof and an exponentially
weighted average of measured prover times. It tries log inverse rate 4 for up
to 40 claims, then 2 or 1 if the estimated savings cover the larger proof and
the work fits. A replacement must save bytes compared with both the inline
payload and any usable partial proof, including encoded transactions and proof.
Fetching freezes the best available payload without waiting for a running prover.
A slow measurement can prevent any later measurement on a fixed workload.
After 60 seconds without fresh data the scheduler can retry a job that fits
the cold estimate. Repeated misses double this interval up to 16 minutes.
A timely retry replaces the stale estimate. An in-flight proof may still
finish after fetch and update timing, without changing the returned payload.
These heuristics have no effect on block validity.

### Revision 3 GPU sidecar

The Rust client defaults to local proving with `--combine N`. An operator may
explicitly delegate speculative work on a protocol 13 development chain.

```sh
client --genesis genesis.json --data el --combine 3 \
  --proof-sidecar /private/relay.sock --proof-backend metal
```

Use a private directory for the Unix socket. Configure the existing leanVM-gpu
sidecar with its own mTLS identity, upstream and expected server name. The
coordinator must allow the EL genesis block hash as its 32-byte region,
generation 1, protocol 13 and the requested GPU policy (`metal` or `cuda`).
The client pins the guest, format, limits and recursive capabilities in
[revision3.rs](../bin/client/src/revision3.rs). The integration uses the
recursive subset of revision 3. It does not require resumable sessions,
proof references or pipelining.

**Privacy**. Enabling the socket authorizes sending resolved messages, public
keys and signatures of admitted transactions to the upstream before inclusion.
This includes transactions later evicted, replaced or omitted from a block.
Only use this with a trusted operator and permitted transaction flow.

* After admission, a bounded queue keeps up to 512 distinct claims. It drains
  a full leaf of 256 immediately. A partial leaf waits at least 250 ms and
  for a 50 ms gap since the last new claim, with a 450 ms age cap. Duplicate
  claims do not extend that wait. A worker sends
  `PRE3` without holding the node lock. Staging skips frames priced below
  the next base fee. Each pass has 2.5 seconds. A speculative recursive
  join needs at least 1.4 seconds left or it yields to the build queue.
  After an order, speculative work stops for that parent.
* The worker prioritizes available builds between batches. A running batch
  can delay selection. Each connection holds up to 32 tickets. A new session
  starts on overflow, and the builder can upload missing claims from the
  actual candidate. `SEL3` uses the ticket occurrence order, including zero
  bits for discarded claims. The block commitment keeps its own sorted order.
* The remote path uses rate 2 and the remaining block window with a 250 ms
  reserve. It does not train the CPU cost estimate. A session failure drops
  all tickets. The 500 ms background backoff does not block a new order.
  A fetched, superseded,
  expired or wrong-parent result cannot replace the candidate.
* Both providers return untrusted bytes. The EL checks them locally against
  its exact dependencies. Only smaller payloads qualify. If the provider is
  unavailable, the builder retains the best existing payload, initially the
  complete inline one. Fetch never waits on the socket or starts a CPU retry.

With a sidecar, [the EL proof cache](../bin/client/src/revision3/reuse.rs)
retains up to 16 locally verified results across parent changes and TLS
reconnects. The client pins its chain and P13 protocol on creation. A fork
change clears the cache and session. A new parent clears speculative
selection and ordering state. Only an exact match of sorted resolved claims
can supply a cached result directly. On partial matches the client chooses
children by newly covered claims, keeping each full statement and proof,
and proves any missing claims. It verifies the resulting AGG3 proof for
the exact target. A failed join may retry from signatures within the
original deadline. Cached results never bypass transaction execution.

With `RATTLE_P13_DIR` set, a 53-byte `builder` file from the CL allows the
client to skip speculative pool proofs for another proposer. `PLAN13`
records the decision. Only an unexpired record for this parent and the
immediately following slot applies. Missing or invalid hints preserve
normal preparation. Even a wrong hint cannot prevent the builder from
proving on demand.

`JOIN13` links a recursive output to its input proof hashes.
`REUSE13 warm=1` means a verified proof was ready at selection.
`early=1` means it was ready before the build order.

A nonzero `PRE3` tree count identifies reported GPU leaf work. A cached
`SEL3` may correctly report zero trees. Background trees are cumulative per
session. Use the verified proof hash and candidate hash to check actual
inclusion against the canonical body and header. A published candidate alone
does not establish inclusion.

### Dependency proof exchange

On chains configured for the experiment the client offers eth/74 alongside
69–71. The [EIP-8512 draft](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8512.md)
uses separate messages 0x16 and 0x17 indexed by block hash. The client checks
the request ID, message kind, position, size and header commitment before using
any entry. A malformed answer is discarded as a whole and the peer disconnected.
An empty string can mean an empty proof or an unavailable proof, depending on
the header. A short reply covers a prefix. The full sync path can get bodies
and proofs from different peers and retries missing proofs before execution.
The normal block validation path verifies the aggregate against the claims.
Trusted historical backfill can skip proofs for blocks it does not execute.

Replies stop adding entries at a soft 2 MiB or 64 items. Each connection has
a 4 MiB budget per second with a minimum charge of 256 KiB per lookup batch.
The experimental network supports the proof exchange subset. It reserves the
eth/72–73 cells messages, accepts shared and indexed requests and serves empty
cell sets. It skips type-3 gossip on these connections. Full sparse blob pool
support requires further work under [EIP-8070](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8070.md)
and [EIP-8408](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8408.md).
See [the interoperability tests](TESTS.md#protocol-13-proof-sync-and-finality).

The proofs of this repository say that leanVM-rattle has no undefined behavior either. They don't
say that nobody can make leanVM accept a wrong proof. That rests on leanVM's design, which is
still under review.

What is missing:

- If a block leaves the chain, its transactions without signatures don't go back to the pool.
- The rule for a proof from another version of leanVM. This takes only those of its protocol
  version 13, as in the package `py-lean-pq` 0.26.0.
- Shared proof propagation for pending transactions under the proposed [eth/75 split](https://github.com/ethereum/EIPs/pull/12784).

## Before the merge

The rules of mainnet from its first block on, for networks that have had these forks. All
official tests for them that clients share [pass](TESTS.md#the-forks-before-the-merge).

| Fork | EIP | What it adds | Code |
|---|---|---|---|
| Frontier | – | The first rules, with uncles, a reward for miners, and state roots in receipts | `pay_miners` in [chain/ommers.rs](../crates/chain/src/ommers.rs) |
| Homestead | [2](https://eips.ethereum.org/EIPS/eip-2) | A higher price of contracts, and only one signature for each transaction | `intrinsic_gas` in [chain/execute.rs](../crates/chain/src/execute.rs) |
| Homestead | [7](https://eips.ethereum.org/EIPS/eip-7) | DELEGATECALL | `prepare_call` in [evm/calls.rs](../crates/evm/src/calls.rs) |
| DAO fork | [779](https://eips.ethereum.org/EIPS/eip-779) | The move of The DAO's ether | `take_from_dao` in [chain/dao.rs](../crates/chain/src/dao.rs) |
| Tangerine Whistle | [150](https://eips.ethereum.org/EIPS/eip-150) | Higher prices, and 63 of 64 parts of the gas for calls | `before_berlin` in [evm/gas.rs](../crates/evm/src/gas.rs) |
| Spurious Dragon | [155](https://eips.ethereum.org/EIPS/eip-155) | The chain in signatures | `decode` in [chain/transaction.rs](../crates/chain/src/transaction.rs) |
| Spurious Dragon | [160](https://eips.ethereum.org/EIPS/eip-160) | The price of EXP | `exp_byte` in [evm/gas.rs](../crates/evm/src/gas.rs) |
| Spurious Dragon | [161](https://eips.ethereum.org/EIPS/eip-161) | No empty accounts | `finish_transaction` in [evm/state.rs](../crates/evm/src/state.rs) |
| Spurious Dragon | [170](https://eips.ethereum.org/EIPS/eip-170) | Limit of a contract's size | `deposit` in [evm/calls.rs](../crates/evm/src/calls.rs) |
| Byzantium | [100](https://eips.ethereum.org/EIPS/eip-100) | Uncles in the difficulty | `next_difficulty` in [chain/header.rs](../crates/chain/src/header.rs) |
| Byzantium | [140](https://eips.ethereum.org/EIPS/eip-140), [211](https://eips.ethereum.org/EIPS/eip-211), [214](https://eips.ethereum.org/EIPS/eip-214) | REVERT, RETURNDATASIZE, RETURNDATACOPY and STATICCALL | `added_in` in [evm/interpreter.rs](../crates/evm/src/interpreter.rs) |
| Byzantium | [196](https://eips.ethereum.org/EIPS/eip-196), [197](https://eips.ethereum.org/EIPS/eip-197), [198](https://eips.ethereum.org/EIPS/eip-198) | Precompiled contracts for BN254 and MODEXP | `run_precompile` in [evm/precompiles.rs](../crates/evm/src/precompiles.rs) |
| Byzantium | [649](https://eips.ethereum.org/EIPS/eip-649) | Less for miners, and a later difficulty bomb | `pay_miners` in [chain/ommers.rs](../crates/chain/src/ommers.rs) |
| Byzantium | [658](https://eips.ethereum.org/EIPS/eip-658) | The status in receipts | `encode` in [chain/receipt.rs](../crates/chain/src/receipt.rs) |
| Constantinople | [145](https://eips.ethereum.org/EIPS/eip-145), [1014](https://eips.ethereum.org/EIPS/eip-1014), [1052](https://eips.ethereum.org/EIPS/eip-1052) | SHL, SHR, SAR, CREATE2 and EXTCODEHASH | `added_in` in [evm/interpreter.rs](../crates/evm/src/interpreter.rs) |
| Constantinople | [1234](https://eips.ethereum.org/EIPS/eip-1234) | Less for miners, and a later difficulty bomb | `pay_miners` in [chain/ommers.rs](../crates/chain/src/ommers.rs) |
| Constantinople | [1283](https://eips.ethereum.org/EIPS/eip-1283) | Prices of SSTORE, which Petersburg took back ([1716](https://eips.ethereum.org/EIPS/eip-1716)) | `store_costs` in [evm/gas.rs](../crates/evm/src/gas.rs) |
| Istanbul | [152](https://eips.ethereum.org/EIPS/eip-152) | BLAKE2b | `blake2f` in [evm/precompiles.rs](../crates/evm/src/precompiles.rs) |
| Istanbul | [1108](https://eips.ethereum.org/EIPS/eip-1108), [1884](https://eips.ethereum.org/EIPS/eip-1884), [2200](https://eips.ethereum.org/EIPS/eip-2200) | Prices of BN254, of reading the state, and of SSTORE | `store_costs` in [evm/gas.rs](../crates/evm/src/gas.rs) |
| Istanbul | [1344](https://eips.ethereum.org/EIPS/eip-1344) | CHAINID | `block_values` in [evm/interpreter.rs](../crates/evm/src/interpreter.rs) |
| Istanbul | [2028](https://eips.ethereum.org/EIPS/eip-2028) | A lower price of calldata | `intrinsic_gas` in [chain/execute.rs](../crates/chain/src/execute.rs) |
| Berlin | [2565](https://eips.ethereum.org/EIPS/eip-2565) | The price of MODEXP | `price` in [evm/modexp.rs](../crates/evm/src/modexp.rs) |
| Berlin | [2718](https://eips.ethereum.org/EIPS/eip-2718), [2930](https://eips.ethereum.org/EIPS/eip-2930) | Types of transactions, and access lists | `has_type` in [chain/transaction.rs](../crates/chain/src/transaction.rs) |
| Berlin | [2929](https://eips.ethereum.org/EIPS/eip-2929) | Higher prices for what a transaction reads first | `access_cost` in [evm/calls.rs](../crates/evm/src/calls.rs) |
| London | [1559](https://eips.ethereum.org/EIPS/eip-1559), [3198](https://eips.ethereum.org/EIPS/eip-3198) | The base fee, and BASEFEE | `next_base_fee` in [chain/header.rs](../crates/chain/src/header.rs) |
| London | [3529](https://eips.ethereum.org/EIPS/eip-3529) | Lower refunds | `store_costs` in [evm/gas.rs](../crates/evm/src/gas.rs) |
| London | [3541](https://eips.ethereum.org/EIPS/eip-3541) | No new code that starts with 0xEF | `deposit` in [evm/calls.rs](../crates/evm/src/calls.rs) |
| Muir Glacier, London, Arrow Glacier, Gray Glacier | [2384](https://eips.ethereum.org/EIPS/eip-2384), [3554](https://eips.ethereum.org/EIPS/eip-3554), [4345](https://eips.ethereum.org/EIPS/eip-4345), [5133](https://eips.ethereum.org/EIPS/eip-5133) | Later difficulty bombs | `next_difficulty` in [chain/header.rs](../crates/chain/src/header.rs) |

**Proofs of work aren't checked**, as in geth today. A block from before the merge only needs
the right difficulty, uncles, gas, receipts and state. Anybody can make such blocks without
any work, so compare their hashes with those of a node that you trust. The merge itself has
to come at the right total difficulty
([EIP-3675](https://eips.ethereum.org/EIPS/eip-3675)).

## Not here

| EIP | Why |
|---|---|
| [7549](https://eips.ethereum.org/EIPS/eip-7549), [7917](https://eips.ethereum.org/EIPS/eip-7917) | They are for consensus clients. |
| [2124](https://eips.ethereum.org/EIPS/eip-2124), [6122](https://eips.ethereum.org/EIPS/eip-6122), [7642](https://eips.ethereum.org/EIPS/eip-7642), [778](https://eips.ethereum.org/EIPS/eip-778), [868](https://eips.ethereum.org/EIPS/eip-868), [1459](https://eips.ethereum.org/EIPS/eip-1459) | They are about networking. `bin/client` follows them. |
| [7910](https://eips.ethereum.org/EIPS/eip-7910) | It is about JSON-RPC, where `eth_config` follows it. |
| [8025](https://eips.ethereum.org/EIPS/eip-8025) | It is about proofs that a block is valid, which consensus clients may use. The program that such a proof is about is here, as `stateless --guest`, and [passes its tests](TESTS.md#blocks-as-a-proof-gets-them). It lives in [engine/guest.rs](../crates/engine/src/guest.rs). |
| [7935](https://eips.ethereum.org/EIPS/eip-7935) | It sets the gas limit that block builders aim for. Here that comes from the consensus client. |
| [8015](https://eips.ethereum.org/EIPS/eip-8015), [8365](https://eips.ethereum.org/EIPS/eip-8365) | They are in the Hegotá upgrade, but for consensus clients. |
