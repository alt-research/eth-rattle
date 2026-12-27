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

[EIP-8288](https://eips.ethereum.org/EIPS/eip-8288) lets a block leave out the leanSPHINCS
signatures of its transactions, 6,772 bytes each, and come with one proof for all of them. It
isn't planned for any fork, and may still change a lot. No network and no consensus client has it.
What is here follows two drafts of December 2026,
[EIPs #12787](https://github.com/ethereum/EIPs/pull/12787) and
[execution specs #4052](https://github.com/ethereum/execution-specs/pull/4052), on top of the
rules of hegota-devnet-1. The names in the Engine API are from
[execution APIs #1028](https://github.com/ethereum/execution-apis/pull/1028).

A network has these rules if `config` in its genesis file has `"eip8288": true`, from its
`bogotaTime` on. All other networks run as before.

| What | Where |
|---|---|
| A transaction without its signatures. Its hash, its gas and all that it does stay the same. | `decode_in_block` and `leave_out` in [chain/transaction.rs](../crates/chain/src/transaction.rs) |
| Which signatures can be missing, two more hashes in the header, and the check of the proof beside the transactions | [chain/combined.rs](../crates/chain/src/combined.rs) |
| Making and checking the proof | [aggregate](../crates/aggregate/src/lib.rs), with [leanVM-rattle](https://github.com/jiayaoqijia/leanVM-rattle) |
| `engine_newPayloadV7`, `engine_getPayloadV8` and `engine_getPayloadBodies…V3` with `dependencyProof` | [engine/lib.rs](../crates/engine/src/lib.rs), [node/answer.rs](../crates/node/src/answer.rs) |
| One proof for the blocks that this client makes, if it runs with `--combine SIGNATURES` | [node/combine.rs](../crates/node/src/combine.rs) |

The EIP-8288 pool allows 300,000 execution gas and 500,000 state gas through payment
approval, including the PROOF frames. A non-delegating contract wallet may queue up
to 16 consecutive frame transactions. These are local limits on admission to the pool.
The node checks blocks independently of what it has seen in the pool.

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

So a block gets smaller from about 25 signatures on with a small proof, and from about 50 with a
fast one. The client makes small ones up to 40 signatures. Until the proof is ready, whoever
fetches the block gets it with all signatures.

The proofs of this repository say that leanVM-rattle has no undefined behavior either. They don't
say that nobody can make leanVM accept a wrong proof. That rests on leanVM's design, which is
still under review.

What is missing:

- Other nodes can't ask for the proof, since no message between them has it. A block without its
  proof isn't invalid, but it waits until the consensus client brings the proof.
- If a block leaves the chain, its transactions without signatures don't go back to the pool.
- The rule for a proof from another version of leanVM. This takes only those of its protocol
  version 13, as in the package `py-lean-pq` 0.26.0.
- Shared proofs in the pool, which the EIP allows (eth/75).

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
