# Tests

What the programs were run on, how to do that again, and what came out. These
are tests and not proofs: see [the README](../README.md#formal-verification) for what
is proved.

"Rattle" is the programs built with proofs by Rattle 3237c14, on x86-64 Linux.
The programs are from the sources with these SHA-256 hashes. They ran the official tests of
hegota-devnet-0, hegota-devnet-1, v5.4.0 and the older suites, the blockchain tests of v21.0.3, the
tests with witnesses, 147 blocks of mainnet, and hive. The rest ran with earlier builds, also the
private networks and the random blocks in [NETWORKS.md](NETWORKS.md).

```sh
find crates bin tests -name '*.rs' | LC_ALL=C sort | xargs sha256sum | sha256sum
# 911ade037c4a0047f104823a8c588f6056a1c32d105d407f4f1f649eb359cc7f
sha256sum bazel-bin/{bin/stateless/stateless,bin/import/import,tests/conformance/conformance}
# 81d0f93ac913d149ce79cc9df32d624837f2563ac96cfa2dcbc9214bd04bc714
# 46e48e5d42cea1db4dfe74fca74a55fbfd6f999bde11377391adefe558c3ee11
# 3778cf154711546dc1f31a7d22be1c0fb2e47d402f18649585ab39bf1d63ffbb
sha256sum bazel-bin/bin/client/client
# 96a335b065eb59fc4a3e2a897185c46bbb5b8153699c64c74e720f20f89260e9
```

An earlier version was also built with stable rustc 1.98 on x86-64 Linux, in release
mode with overflow checks. For every file of the Hegotá archive below, that program
printed the same as the proved one.

## The newest official suite

Release [tests@v21.0.3](https://github.com/ethereum/execution-specs/releases/tag/tests%40v21.0.3)
of the execution specs, from 20 November 2026. It has all forks from Frontier to Amsterdam, with
the rules that mainnet gets in January 2027.

| Tests | Passed |
|---|---|
| State | 83,559 of 83,559 |
| Blockchain | 104,901 of 104,901 |
| Engine API | 83,694 of 83,694 |
| Syncing, as calls of the Engine API | 18 of 18 |
| Changes of the chain (`blockchain_tests_engine_reorg`) | 416 of 416 |
| Transaction | 750 of 750 |

```sh
sha256sum fixtures.tar.gz  # 46bd48fb71a23da084218fe856fe442ab0c8d00c85c1c1aead0d2a965804fd24
bazel-bin/tests/conformance/conformance reorg fixtures/blockchain_tests_engine_reorg
```

The other commands are those of the next section. These 273,338 tests ran here for the first time
on 19 December 2026, and all passed at once.

## The official suite before that

Both archives of release
[v5.4.0](https://github.com/ethereum/execution-spec-tests/releases/tag/v5.4.0) of
execution-spec-tests. `fixtures_stable.tar.gz` ends at Prague, and
`fixtures_develop.tar.gz` goes on to Osaka.

| Tests | Stable | Develop | Of these, for Osaka |
|---|---|---|---|
| State | 39,025 of 39,025 | 58,542 of 58,542 | 19,517 |
| Blockchain | 42,215 of 42,215 | 63,882 of 63,882 | 21,558 |
| Engine API | 42,234 of 42,234 | 63,920 of 63,920 | 21,577 |
| Transaction | 53 of 53 | 106 of 106 | 53 |

```sh
sha256sum fixtures_stable.tar.gz    # 92cf1b47ad12fb27163261fc3c1cea5df72439cab507983d06b56c94f8741909
sha256sum fixtures_develop.tar.gz   # 3e2b02d49fe903eda4fd8caca5cbf0d139c470e97e1de9a85299b1b034f97099
bazel-bin/tests/conformance/conformance state fixtures/state_tests
bazel-bin/tests/conformance/conformance blockchain fixtures/blockchain_tests
bazel-bin/tests/conformance/conformance engine fixtures/blockchain_tests_engine
bazel-bin/tests/conformance/conformance transaction fixtures/transaction_tests
```

Each command ends with a line such as `39025 passed, 0 failed`, after the number
of tests that it skipped for each fork. It exits with 0 if all that ran passed,
and with 1 also if none did. It runs one test after another, so on several cores
it is quicker to start it for parts of a folder.

- The table leaves out 5,014 state tests and 5,374 blockchain tests of each archive, for
  [forks before the merge](#the-forks-before-the-merge). They pass too.
- 4,680 of the develop archive's blockchain tests have a block that has to be
  refused, for the reason that the test names. In the tests for the Engine API,
  46 calls have to end in an error.
- The tests for the Engine API are mostly the blockchain tests again, as calls of
  `engine_newPayload`. The develop archive's 9 tests of syncing
  (`blockchain_tests_sync`) pass too, but no client is synced here. The folder
  `blockchain_tests_engine_x` wasn't run, since it has the same tests once more.
- BPO1 and BPO2 have few tests. Only 11 are about the step to one of them, and 12
  more are about BPO3 and BPO4, whose numbers come from the test.

## The official suite for Hegotá

The archive `fixtures_hegota-devnet.tar.gz` of release
[tests-hegota-devnet@v0.1.0](https://github.com/ethereum/execution-specs/releases/tag/tests-hegota-devnet%40v0.1.0)
of the execution specs. It is for the rules of hegota-devnet-0, and has tests for all
forks up to Bogota.

| Tests | All forks since the merge | Of these, for Amsterdam | For Bogota |
|---|---|---|---|
| State | 99,686 of 99,686 | 17,736 | 28,498 |
| Blockchain | 128,516 of 128,516 | 27,276 | 38,172 |
| Engine API | 128,648 of 128,648 | 27,319 | 38,221 |
| Syncing, as calls of the Engine API | 27 of 27 | 9 | 9 |
| Changes of the chain (`blockchain_tests_engine_reorg`) | 502 of 502 | 83 | 83 |
| Transaction | 572 of 572 | 94 | 173 |

The last two columns are without the tests for the step from one fork to another and
for forks that only change blobs.

```sh
sha256sum fixtures_hegota-devnet.tar.gz  # 481361a8c4e6accde005a3bf47bd14576a31c9dc331aa5d7bc9533c41a6e1f39
bazel-bin/tests/conformance/conformance reorg --hegota-devnet-0 fixtures/blockchain_tests_engine_reorg
```

Without `--hegota-devnet-0` after the kind of tests, those for Bogota run with the rules of
hegota-devnet-1, and many of them fail. The other commands are the same as above, but with it. The archive
takes 25 GB once it is unpacked, and 20 GB without `blockchain_tests_engine_x`, which has the same tests once
more.

- The table leaves out 31,478 state tests, 34,254 blockchain tests and 351 transaction tests
  for [forks before the merge](#the-forks-before-the-merge). They pass too, which makes
  424,034 in all. Skipped are 12 tests that need a network of clients.
- The tests of changes of the chain go to the code of `bin/client` that answers the
  consensus client, without HTTP. Since the client has receipts, the 270 questions of
  these tests about receipts, logs and the status of transactions are asked too. Where a
  test allows several answers, any of them counts.
- As a control, one expected answer was changed in copies of those tests: a head, a block,
  an account, a status, a latest valid block or an error. All 1,380 copies failed.
- When these tests first ran, 1,411 failed and 1,718 were skipped, almost all because of the
  runner. It didn't know the new names of the reasons or of some forks, took a wrong hash
  for transactions made of frames, and didn't look at the chain id of single transactions.
  No state root was wrong. In `crates/chain`, two checks moved or got a name of their own,
  so that a transaction with two faults is refused for the one that the specs name.

## Blocks as a proof gets them

[EIP-8025](https://eips.ethereum.org/EIPS/eip-8025) is about proofs that a block is valid, so that
others don't have to run it. The program inside of such a proof gets the block in one message with
the parts of the state that it needs, and answers with a root, a verdict and the chain's id.
Release [tests-zkevm@v21.0.7](https://github.com/ethereum/execution-specs/releases/tag/tests-zkevm%40v21.0.7)
of the execution specs has such messages for all its blocks of Amsterdam. Some of them are damaged
on purpose, or have made-up nodes of tries that lead to the right hashes.

| What | Result |
|---|---|
| Tests whose answers have to be the same byte for byte | 26,804 of 26,804 |
| Tests whose valid blocks come with a witness, which has to be the same as the one made here: the same nodes, codes and headers | 24,512 of 24,512, with 27,996 blocks |
| The archive's blockchain tests | 26,853 of 26,853 |
| Its tests for the Engine API | 26,898 of 26,898 |

```sh
sha256sum fixtures_zkevm.tar.gz  # 240685d8c50a0b8efbe9f911cd78c34552101124d99fb7add475deb6397a0e56
bazel-bin/tests/conformance/conformance guest fixtures/blockchain_tests
bazel-bin/tests/conformance/conformance witness fixtures/blockchain_tests
```

When they first ran, three tests failed and 82 witnesses had something that nobody needs. A node that is
so short that it belongs inside of another one was taken by its hash, as were an extension that
leads to a leaf, and a leaf that gets a path of the wrong length when the one beside it goes.
Nobody can put such nodes into a real state. The witnesses had code or nodes that the block
itself had made, if an older state had the same ones. Both are fixed. No such proof has been made
with `stateless` yet.

## Blocks that take the most time

Release
[tests-benchmark@v0.0.11](https://github.com/ethereum/execution-specs/releases/tag/tests-benchmark%40v0.0.11)
has blocks of up to 150 million gas that do one thing again and again, to find what a client is slow
at. All 8,521 tests of its folder `blockchain_tests` pass.

```sh
sha256sum fixtures_benchmark.tar.gz  # 7ed826b7e6fe9bbf66c027b417cde359ae50fcb3519728c85c1ee9f22c9c2807
bazel-bin/tests/conformance/conformance blockchain fixtures/blockchain_tests
```

These are the slowest of the blocks with 30 million gas, each on one thread of a shared 2.25 GHz
EPYC 7B12 with twelve of them at once, with the time for starting the program and reading the
file. No other client ran there to compare.

| What the block does | Million gas per second |
|---|---|
| KZG proofs of single points of a blob | 15 to 16 |
| Multiples of points of BN254 | 26 and more |
| Signatures, with ECRECOVER or P-256 | 28 and more |
| Pairings of BLS12-381 | 32 to 52 |
| Sums of many multiples of points of BLS12-381, in G2 | 33 to 49 |
| Numbers mapped to points of G2 | 38 |
| BLAKE2b | 39 and more |
| Pairings of BN254 | 41 and more |
| Sums of many multiples of points of BLS12-381, in G1 | 42 to 54 |
| Numbers mapped to points of G1 | 43 to 48 |

The operations on BLS12-381 and the pairings were 2 to 7 times slower before they took the
shorter ways that are usual: numbers split by a map of the curve, tables shared among the points
of a sum, one loop for all pairs of a pairing, and a last power with fewer steps. The fields are
still plain code without assembly, which a proof couldn't cover, so clients with hand-written
fields are faster at these. Pairings have become faster since: see [the longest
transactions](#the-longest-transactions).

Loops are another such thing. Code that runs often takes a second form
([steps.rs](../crates/evm/src/steps.rs)), 256 bytes at a time. It is cut at its jumps, with one check
of the gas and the stack for each part. Inside a part, the stack doesn't move: each step names the
places that it reads and writes, so most of PUSH, DUP, SWAP and POP need no step at all. Whatever this
form doesn't have, and every part whose check fails, runs byte by byte as before, so both ways give
the same. The idea of one check for each part is that of evmone's advanced interpreter. A test runs
random programs both ways, with gas that ends anywhere. All official tests of the tables above also
pass with a build in which every code runs in this form from its first jump on.

The loop that fills the blocks of Hoodi has 12 instructions and counts until its gas is nearly
gone. 60 calls of it with 16 million gas each took 1.64 s on one thread of a shared 2.2 GHz Xeon,
and took 0.52 s in an earlier version of this form, with the program that is built with the proofs. Of the 88 files
with benchmarks of single instructions, those for SWAP run 15% faster since then and those for
PUSH 6% slower, though they don't use this form: the compiler lays out the loop of the
interpreter differently. All 88 together take 1% less time, and the 20 blocks of mainnet the same.

From Amsterdam on, a block comes with a list of what each of its transactions changes (EIP-7928).
By this list, the client runs the transactions at the same time, each from the state that those
before it leave. Then it makes the list again from what they really did, and the two have to be
the same. These are the slowest of the blocks with 150 million gas, one transaction after another,
on the same machine. Each has nine transactions.

| What the block does | One after another |
|---|---|
| KZG proofs of single points of a blob | 6.5 s |
| Sums of 128 multiples of points in G2 | 3.0 s |
| Sums of 128 multiples of points in G1 | 2.7 s |
| Pairings of BN254, of zeros | 1.9 s |

By the list, with nine processors or more, such a block takes about as long as its slowest
transaction. That was measured before these operations became faster: the sums in G2 took 22.5
seconds then, and 2.6 seconds by the list with 32 processors.

A slot has 12 seconds, and a client should be done with a block in a few of them. On a machine
with few processors, anybody who pays for such blocks can still slow this client down for a
while. So can a block before Amsterdam, which has no list. A transaction can use 16.8 million gas
at most (EIP-7825), so one alone takes about 1.1 seconds at most.

| What | Result |
|---|---|
| Hegotá's official blockchain tests, with all forks. Each valid block that has a list also runs by it, which has to give the same, and then by lists with something wrong, which all have to be refused. | 162,770 of 162,770 |

```sh
target/release/conformance together --hegota-devnet-0 fixtures/blockchain_tests
```

## Blocks of its own

A validator's client has to make a block when the consensus client asks for one, in about a
second. Two kinds of tests look at that. They take the blocks of the official blockchain tests
apart, and give their transactions to the function that `engine_getPayload` uses.

| What | Result |
|---|---|
| Each valid block since the merge, made again from the same transactions, has the same hash. This is so with all of them asked for, and with those chosen that fit. From `fixtures_hegota-devnet.tar.gz`, as above | 119,322 of 119,322 tests that have such blocks |
| The same with `fixtures.tar.gz` of v21.0.3 and `fixtures_develop.tar.gz` of v5.4.0 | 77,288 of 77,288 and 60,069 of 60,069 |
| From the transactions of the slowest blocks, those with 60, 100 and 150 million gas of the section before, a block is ready within a second | 3,674 of 3,674. In an earlier run, with other tests on the same machine, 2 were late, by 0.06 and 0.13 seconds. |

```sh
target/release/conformance build --hegota-devnet-0 fixtures/blockchain_tests
target/release/conformance own fixtures/blockchain_tests/for_amsterdam_at_0150M
```

These are the times for the blocks with 150 million gas, with a program that rustc built, on a
shared 2.2 GHz Xeon with eight tests at once. To run such a block as a whole, one transaction after
another, took up to 27 seconds there, before the operations on curves became faster.

| Blocks | Middle | 99% | Longest |
|---|---|---|---|
| 1,229 | 415 ms | 617 ms | 743 ms |

The client chooses transactions for 400 ms, and leaves out each one that takes longer than 200 ms.
A precompiled contract can't be stopped, so it doesn't start one that may take longer than that with
3 million gas per second, which is slower than all in the table above.

A thread of its own makes the block as soon as the consensus client asks for one. Once there is one
to give, it makes better ones until one is fetched: when there are new transactions, or when the
time was over before all had their turn. Each of these may take 2 seconds, and the client goes on
with everything else meanwhile. If no block is ready 800 ms after somebody wants to fetch it, they
get one without transactions. geth works in this way too, but lets a transaction that has started
run to its end.

`tools/own_blocks.py` does what a consensus client does for a validator: it asks for a block on
each new head, fetches it when its slot starts, and gives it back to be checked. It ran next to
Lighthouse on two networks, with transactions from other nodes. On Hoodi, this was the client built
with proofs. On hegota-devnet-0, Cargo had built it, from slightly older sources.

| Network | Blocks in a row | Valid | Fetched in, middle | Longest | Gas of 59 of them | Gas of the network's own blocks in their place |
|---|---|---|---|---|---|---|
| Hoodi | 60 | 60 | 15 ms | 44 ms | 6,579 million | 6,298 million |
| hegota-devnet-0 | 60 | 60 | 8 ms | 12 ms | 462 million | 405 million |

The block is mostly there already when it is fetched, so this isn't the time that it takes to make
one. Nobody proposed these blocks, so no other client has checked them. Blocks that validators did
propose are in [a private network](NETWORKS.md#a-private-network).

The network's blocks may have been made earlier or later in the slot, with other transactions to
choose from. In 44 more slots on Hoodi, a script noted when each transaction came. Where the own
block had room for another 20 million gas, all that it lacked had come less than 0.7 seconds before
it was fetched, or later, or never by itself.

The official tests above keep the whole state in memory. So they couldn't show a mistake that only
such a run found: with 128 changes of accounts or slots or more, several threads look for the
state's new root, and while a block was being made, they didn't find what is only on disk. The
client then gave an older block with fewer transactions, which is valid too.
`makes_blocks_with_many_changes` in `crates/node/tests/building.rs` has that case now,
`failed_builds_total` in [the metrics](OPERATING.md#what-to-watch) counts such failures, and the
tool below ends with an error if there were any. Hoodi doesn't have this case: in 300 of its blocks,
none had more than 87 accounts or changed more than 44 slots.

```sh
python3 tools/own_blocks.py http://127.0.0.1:8551 http://127.0.0.1:8545 data/jwt.hex 60 12
```

A block that is left with less because of this is still valid, but pays the validator less.
Transactions of an inclusion list (EIP-7805) have no such limit, since the block needs them. And
this doesn't help with slow blocks that others make.

## The forks before the merge

The official tests for Frontier to London, and for all later forks in the same files. Both the
program that has proofs and one that rustc built ran them. With the Engine API's tests and
those of changes of the chain from both archives, this comes to 928,059 tests, and all pass.

| Tests | From | Passed |
|---|---|---|
| State | `fixtures_develop.tar.gz` and `fixtures_hegota-devnet.tar.gz`, as above, now with all forks | 63,556 of 63,556 and 131,164 of 131,164 |
| Blockchain | The same | 69,256 of 69,256 and 162,770 of 162,770 |
| Transaction | The same | 106 of 106 and 923 of 923 |
| State | [legacytests](https://github.com/ethereum/legacytests/tree/1f581b8c) 1f581b8c, `Constantinople` and `Cancun` | 31,291 of 31,291 and 108,593 of 108,593 |
| Blockchain | The same | 32,615 of 32,615 and 111,983 of 111,983 |
| Blockchain, transaction | [tests](https://github.com/ethereum/tests/tree/c67e485) c67e485 | 1,142 of 1,142 and 2,965 of 2,965 |
| The difficulty | The same, `DifficultyTests` | 18,598 of 18,598 |

```sh
target/release/conformance blockchain legacytests/Cancun/BlockchainTests
target/release/conformance difficulty tests/DifficultyTests
```

- Proofs of work [aren't checked](EIPS.md#before-the-merge), so a test that only has a wrong
  one would be accepted. None of these does.
- The old state tests expect that a miner gets no reward, but that its account is touched.
  The runner does that for them, as geth's does.

## Blocks of mainnet

`bin/stateless` runs a block on the part of the state that it needs, which is
verified by hash from the header of the block before it. The results are a state
root, a receipts root, the gas and so on, and a block is valid only if its header
has all of these.

| Blocks | Fork | Valid | Hash |
|---|---|---|---|
| 26664172 to 26664771, with 18.4 billion gas | BPO2 | 600 of 600 | The same at two other providers |
| 20 older ones | 2 or 3 from each fork since the merge, with the first one of each except Paris | 20 of 20 | The same at two other providers |

[mainnet-blocks.csv](mainnet-blocks.csv) lists all 620 with their hashes, so you can
compare them with any node. The 600 are all blocks in that range, with none left out.

One more old block, 21304397, couldn't be checked. Public nodes don't make witnesses of
old blocks, so these were put together by other means (see the end of this page), and a
part of that one's state wasn't to be had. The first block after the merge, 15537394, wasn't
tried.

To run new blocks, use a node that has geth's `debug_executionWitness`:

```sh
python3 tools/fetch_blocks.py URL blocks 10
bazel-bin/bin/stateless/stateless blocks/*.json
```

This prints a line such as `26664417 0xd164...51c4 is valid, with 59983871 gas`
for each block. Compare the hashes with those of a node that you trust, since a made-up
block on a made-up parent can be valid too:

```sh
bazel-bin/bin/stateless/stateless blocks/*.json | python3 tools/compare_hashes.py URL
```

As a control, `tools/alter_block.py` makes 17 altered copies of a block, which
all have to be refused, with a message that fits the change:

```sh
python3 tools/alter_block.py blocks/N.json altered
bazel-bin/bin/stateless/stateless altered/*.json
```

## Blocks of Sepolia

Sepolia has had Amsterdam since 6 October 2026. Public nodes there don't make witnesses, so
`tools/build_witnesses.py` puts them together: a block's access list says what it reads, and
`eth_getProof` gives that with its proof.

| Blocks | Valid | Hash |
|---|---|---|
| 67 blocks between 12371139 and 12371471, with 5.2 billion gas | 64 of 64 that could be checked | The same at another provider |

The other three, 12371243, 12371263 and 12371283, lack a node that only matters when
something beside it is removed. `stateless` says which one, and calls them neither valid nor
invalid.

```sh
python3 tools/build_witnesses.py URL blocks 60 12371139 4
bazel-bin/bin/stateless/stateless --genesis sepolia.json blocks/*.json
```

The first state of the network, from which `stateless` takes the dates of the forks, is
[`metadata/genesis.json`](https://github.com/eth-clients/sepolia/blob/main/metadata/genesis.json)
in eth-clients/sepolia.

## Blocks of a test network

`bin/client` was given the blocks of hegota-devnet-0, a public test network for the
Hegotá upgrade, with `tools/feed_payloads.py`. This stands in for a consensus client: it
calls `engine_newPayloadV5` and `engine_forkchoiceUpdatedV4` for each block. The network
starts with Amsterdam and goes on to Bogota at slot 645.

| What | Result |
|---|---|
| All blocks of slots 1 to 37,200, with 253.9 billion gas, with the client built with proofs | 37,047 of 37,047 valid |
| The same blocks from 16 other nodes, of geth, Reth, Erigon, Nimbus and ethrex, after the client was told of block 37,046 only, again with the client built with proofs | 37,046 of 37,046 valid, with the same head |
| Blocks that `Head::build` makes from the same transactions | 774 of 774 the same byte for byte, except for the extra data |
| Answers to users about 40 blocks and about 120 accounts, next to a public node's | The same in all fields that both have, except for `to` in the receipts of frame transactions. It is null here and in geth, and the sender in Nimbus. |

A block is valid only if its hash, state root, receipts root, gas, requests and access list
are all as the network has them. These blocks have 1,342,241 transactions. Of those,
1,311,471 are frame transactions, with 573,110 leanSPHINCS proofs and 741,726 of secp256k1.
One of the blocks, number 32,423, was replaced later, and the client followed. They can't
show that a wrong block is refused.

To run them again, with the network's
[genesis file](https://config.hegota-devnet-0.ethpandaops.io/el/genesis.json):

```sh
bazel-bin/bin/client/client --genesis genesis.json --data data &
python3 tools/feed_payloads.py --jwt data/jwt.hex --first 1 --last 37200 \
    --beacon https://beacon.hegota-devnet-0.ethpandaops.io
```

To get them from other nodes instead, give the client the names of some in `--peers`, and
hand it only the last block, with `--first 37200 --last 37200`.

### Beside a consensus client

On 19 December 2026, [Lighthouse](https://github.com/sigp/lighthouse) (v8.4.0-rc.2 at
facb45b2, from the image `ethpandaops/lighthouse:hegota-devnet-0`) drove the client built with
proofs on the live network. Both started from nothing, Lighthouse from a checkpoint.

| What | Result |
|---|---|
| Blocks from other nodes, up to the newest one | 39,107 in 341 s, on 32 cores and with the data in memory |
| After that | Lighthouse reports the head as verified, with no request that timed out. 21 new blocks took 9 ms in the middle, and 15 ms at most. |
| Other nodes that it was connected to at the end | 16: geth, Reth, Erigon, Nimbus and ethrex |
| Time for a question of a user during all that, asked again and again | 1 ms in the middle, 0.13 s for 99%, 0.19 s at most, of 5,434 |

On 23 December 2026, the newest version ran the same way, also built with proofs, beside the same
Lighthouse. The network had grown by then.

| What | Result |
|---|---|
| Blocks from other nodes | 64,562 in 1,066 s, with 0 invalid |
| After that | Lighthouse reports the head as verified for 70 minutes. Of the last 300 new blocks, the one in the middle took 7 ms, and the slowest 20 ms. |
| Other nodes that it was connected to | 22 |

Lighthouse's only errors came from its own backfill: other consensus clients sent it no old blocks
for one epoch.

Earlier runs found two faults that the tests above didn't:

- The thread that runs old blocks left the consensus client waiting for over 2 seconds, and
  Lighthouse gave up after one. It now lets others go first.
- geth's nodes for this network hang up when they get a frame transaction with blobs, which
  EIP-8141 allows. A node that leaves for that reason isn't sent any more of them.

This says nothing about a validator: see [Blocks of its own](#blocks-of-its-own) for that, and
[a private network](NETWORKS.md#a-private-network).

### Hoodi

[Hoodi](https://github.com/eth-clients/hoodi) is a public test network with mainnet's rules and
about a quarter of its state. On 19 December 2026, the client joined it with
`--sync snap --history 1024`, beside Lighthouse v8.4.0-rc.2 from a checkpoint. The machine has
32 cores, 128 GB of memory and a network disk.

| What | Result |
|---|---|
| The state after block 4,246,507, from nodes of Geth and Nethermind | 47,921,727 accounts and 246,085,577 slots in 54 minutes, with three newer states on the way. The client was stopped once in the middle, replaced by a faster one, and went on. |
| What was missing at the end, since the state had changed meanwhile | 5,761 nodes of tries, in under a minute |
| Files | 64 GB of data and 17 GB for finding it, or 9 GB in the form of [a newer version](#a-smaller-table) |
| Memory | 0.6 to 1.3 GB |
| The 117 blocks after that, up to the newest one | All valid, in 37 seconds |
| After that | Lighthouse reports the head as verified, and no block was called invalid |
| 705 blocks in a row while it followed the chain, of 106 million gas on average | 22 ms each on average, 143 ms at most, or 4.8 billion gas per second. Blocks there change little: of 300, none changed more than 44 slots. |
| Time for a question of a user while it followed the chain, asked again and again | 0.8 ms in the middle, 9 ms for 99%, 0.7 seconds at most, of 5,783 |
| A restart | 44 seconds, in which the blocks of the last 15 minutes ran again, and 16 more to get to the newest block |
| Removing old states with `admin_prune` | 385 million pieces copied in 42 minutes, and 55 GB instead of 64. Meanwhile 202 new blocks were valid, in 0.44 seconds each on average. The change to the new files held the client up for 29 ms. |
| Time for a question of a user during most of that, asked again and again | 1 ms in the middle, 39 ms for 99%, 2.8 seconds at most, of 17,005. Other tests ran on the same machine. |

Cargo built the program that got the state and removed the old ones. An earlier one built with
proofs gave the numbers for the questions while it followed the chain and for the restart, and the
newest one those for the 705 blocks.

### Mainnet

On 20 and 21 December 2026, the client joined mainnet with `--sync snap --history 1024`, beside
Lighthouse from a checkpoint. The machine has 32 processors (EPYC 7B12), 125 GB of memory and a
network disk.

| What | Result |
|---|---|
| The state from other nodes | 439,383,126 accounts and 1,685,764,631 slots in 3.1 hours |
| What was missing at the end, since the state had changed meanwhile | An earlier version looked for it for 5.5 hours without an end. Then the threads that look for it no longer waited for each other, and the rest took 10 minutes. |
| Files | 513 GB, of which 137 GB for finding the data, or 59 GB in the form of [a newer version](#a-smaller-table) |
| Memory | 1.0 to 1.6 GB, besides what the system keeps files in. [Newer versions need more](OPERATING.md#what-it-needs) |
| Blocks that it ran while it followed the chain | 1,763, all valid. Cargo built the programs for a part of them. |

Mainnet has no access lists yet. The version measured here ran transactions one after another, and
other threads ran them ahead only to read the state from the disk. (A newer one also [takes over what
they do](#transactions-ahead-of-their-block).) To see what that gives, three ways took turns of about
a minute in one running client. These are only new blocks, with 30 million gas on average:

| | Blocks | Average | In the middle | Slowest |
|---|---|---|---|---|
| Without reading ahead | 89 | 1.21 s | 1.15 s | 2.9 s |
| With only the first transaction of each sender ahead | 89 | 0.46 s | 0.35 s | 1.9 s |
| With all transactions ahead, as the client does it | 92 | 0.41 s | 0.26 s | 3.9 s |

Cargo built the program for this table, since the one with proofs can't be switched.

**Some blocks took as long as a slot, which is 12 seconds.** In an earlier and longer run, with
nothing ahead or only the first transaction of each sender, 41 of 481 blocks took over 3 seconds, 10
over 8, and the slowest 13. The eight slowest are full of large transactions to one contract. In the
six of them that were looked at more closely, one account sends several of these. The client now
runs all of them ahead, but no such block came while that was measured.

### Following mainnet with a flat state

Version 0.3.0 ran beside Lighthouse for 72 hours and 2 minutes, from 27 December 2026 at 18:47 UTC
until the scheduled stop on 30 December at 18:50 UTC. The client ran in one process and exited
with status 0. Its log had no invalid blocks or panics.

The client opened a [flat state](#a-flat-state) at block 26,713,621. At the first check it was
9,933 blocks behind a public node. The heads were first level 16 minutes and 1 second after
startup, at block 26,723,629. That time includes opening the files.

Every five minutes the watcher took the lower of the two head numbers, went back eight blocks and
compared both the block hash and the state root there. **All 864 comparisons agreed on both values.**
Starting with the first equal heads, the two nodes reported the same height at 823 of 861 checks.
The client was one block behind at 37 checks and five blocks ahead once. At the last check both
were at 26,745,000.

From the first check with equal heads until shutdown the client logged 21,391 calls to
`newPayload` that returned `VALID`. They covered all 21,380 heights from 26,723,630 through
26,745,009. Eleven heights had two calls with different block hash prefixes. Both calls count.
The client timed reading and inserting the payload. These times exclude `forkchoiceUpdated`.
The [offline replay](#beside-ethrex-on-mainnet) times the answer from outside the client.

| Live validation | Mean | Median | 95th percentile | 99th percentile | Slowest |
|---|---:|---:|---:|---:|---:|
| Time inside the client | 44.35 ms | 36 ms | 95 ms | 179 ms | 870 ms |

The slowest call was for block 26,739,358 with 40,242,288 gas. The mean was 30,361,973 gas per call.
The highest sampled resident memory was 11.64 GB. At the last check it was 11.49 GB. The client's
files grew from 548 to 593 GB and reached 648 GB during the run.

### A smaller table

The table that says where each node of the state is on the disk only grew to twice its size. With
mainnet's state it had 137 GB and was a third full, so most of it wasn't in memory, and finding a
node took one more read from the disk. Since version 3 of the files, a table can have any size and
is up to four fifths full.

| What, on 24 December 2026 | Old form | New form |
|---|---|---|
| Mainnet's table, after block 26,699,499 | 137.4 GB, made anew in 14 minutes | 58.7 GB, made from the old files in 17 minutes |
| Hoodi's table, after block 4,250,790 | 17.2 GB | 9.1 GB, made from the old files in 101 seconds |

A newer version reads the files of an older one, and makes its next table in the new form. On a copy
of Hoodi's files with each form, the older version and the newer one gave the same answers to
`eth_getProof` for all 207 accounts that sent or got something in the last 64 blocks: 165 with a
balance, 46 with code, 1,677 nodes of proofs and 61 slots with a value. On 23 December, the newer
version also followed Hoodi on the files of an older one, and `admin_prune` copied 385 million
pieces in 34 minutes, where the older one took 42. No block was called invalid.

Then three programs took turns, twice each, on the same 2,100 new blocks of mainnet, 26,699,500 to
26,701,599, on the network disk: one of 21 December, from before [transactions ran
ahead](#transactions-ahead-of-their-block); one of 23 December; and the same with the smaller table.
Each started again from a linked copy of the state after block 26,699,499, with no files in memory,
ran 1,800 blocks without a pause and then 300 one a second. The times are those of
`engine_newPayload`, and the reads are those from the disk during all 2,100 blocks.

| Program | First 1,800 blocks | The 300 after | In the middle | Slowest | Reads |
|---|---|---|---|---|---|
| Of 21 December | 543 and 543 ms | 344 and 350 ms | 263 and 262 ms | 5.4 and 5.9 s | 5.31 million |
| Of 23 December | 473 and 487 ms | 300 and 306 ms | 214 and 220 ms | 5.6 and 5.5 s | 5.30 million |
| The same with the smaller table | 464 and 468 ms | 282 and 287 ms | 203 and 203 ms | 5.0 and 5.1 s | 4.97 million |

So the smaller table makes blocks about 6% faster, with 6% fewer reads. Most of the time still goes
to reads of the nodes of the tries, one after another.

### One read for each node

The files find a node by its hash. That took one read of the table and another one of the node itself,
and only then is it known which node comes next. In blocks of mainnet, the longest row of reads that
wait for each other had 9.8 on average, and would have 5.3 without those of the table. Since version 4
of the files, a node says after its encoding where on the disk the nodes below it are, and an account's
leaf where its storage starts.
So one read is enough for each. If a node isn't there any more, for example since the state was
copied, its hash shows that, and the table still has it. Nobody outside sees these numbers: hashes,
proofs, witnesses and what other nodes get are as before.

Hoodi's state after block 4,250,790 with such numbers took 65.1 GB, and 61.7 without. The same program
ran the same 211 blocks from both, twice each, one block a second, with no files in memory at the start
and with tables of the same size:

| State, on 25 December 2026 | Reads during all blocks | Average | 95 of 100 blocks |
|---|---|---|---|
| Without places | 104,572 and 104,679 | 13.3 and 13.3 ms | 31.5 and 32.7 ms |
| With places | 53,338 and 53,440 | 9.9 and 9.8 ms | 16.9 and 16.3 ms |

Another program used the disk at the same time, so the times are less certain than the counts.

A small state gains less. The 2,001 blocks 70,000 to 72,000 of
hegota-devnet-0, three rounds in turns, each from a new copy of the state that wasn't in memory yet,
where the state takes 488 instead of 423 MB:

| State | Average | In the middle | 95 of 100 blocks |
|---|---|---|---|
| Without places | 3.53, 3.48, 3.53 ms | 3.02, 2.95, 2.96 ms | 6.1, 6.1, 6.4 ms |
| With places | 3.21, 3.14, 3.20 ms | 2.72, 2.74, 2.73 ms | 4.9, 4.9, 5.0 ms |

### Nodes next to those below them

A disk reads whole pages, and 16 kB take it about as long as 4. So it matters what is beside a node. A
copy of the state used to write the nodes of a trie level by level, a few thousand at a time. Then those below a
node were mostly 16 to 128 MB away. Now a node comes right after the last one below it, and for 97% of all
nodes, the others below it are less than 64 kB away. If the copy has 16 GB or more, a read of a node also gets
what is before it, 16 kB in all. The next node on the way down is often there. For ways from the root of Hoodi's
state to 1,500 random accounts, these are the reads that wait for each other after the first four nodes,
which are in memory anyway:

| Each read gets | Reads on the way |
|---|---|
| Only the node | 1.97 |
| Its pages | 1.69 |
| 16 kB up to its end | 1.12 |

The same program ran 211 blocks of Hoodi from copies of the same state, one block a second, with no files
in memory at the start, on 25 December 2026:

| State | Average | The slowest |
|---|---|---|
| In the old order | 9.9 ms | 43 ms |
| In the new order | 9.4 ms | 30 ms |

Whoever goes through the whole state gains more. Making a flat state of Hoodi took 18 minutes from the old
order, and 4 from the new one with 40 threads.

A state from other nodes comes in this order too, since each range of accounts and slots is written as its
part of the trie. For a state from an older version, `admin_prune` makes the copy.

### A flat state

With places, each node takes one read. But an account of mainnet is still below seven or more of them,
and each has to be there before anybody knows where the next one is. A slot's value often says which slot
comes next, and then no thread can look ahead. With [`--flat auto`](OPERATING.md#a-flat-state), values are in
a file of their own too. Its pages have 4 kB each, and a keyed hash of the address and the slot says which
one to read. Others work in a similar way: Geth calls it snapshots, and ethrex FlatKeyValue.

62 of 100 slots that mainnet's transactions had to wait for were empty. So a second file, with about one
byte for each value, says of 98 to 99 of 100 such slots that nothing is there, and then nobody
reads their page. It never says that of a slot that has a value. ethrex does the same with a
[Ribbon filter](https://arxiv.org/abs/2103.02515), and here it is a
[Bloom filter](https://dl.acm.org/doi/10.1145/362686.362692), whose bits for one page of values are next to each
other. For mainnet it has 2.6 GB, which the system keeps in memory.

The new state root still needs the nodes above whatever has changed. While a block runs, 16 threads
walk down to each account and slot as soon as something is written there for the first time.

What has changed since the file was made stays in memory, and in a log that is on the disk before the
tries' own files name the new state. After a million changes they go to the file. Readers may always
hear that nothing is known, and then they use the tries.

| Test | |
|---|---|
| Random chains with branches, saves that fail, and crashes, against maps with every state | `crates/flat/tests/random.rs` |
| A crash at any moment while pages change, with any part of what isn't safe yet on the disk | `a_crash_does_no_harm` in `crates/flat/src/base.rs` |
| Older tries, such as those of a backup, beside a file that was changing when the client ended | `a_changing_base_knows_no_older_state` in `crates/flat/src/lib.rs` |
| Twenty ways to break the rules for this on purpose | Each made one of these tests fail |
| All changes of random transactions have their nodes in memory at the end of a block | `knows_the_ways_to_all_changes` in `crates/evm/tests/disk.rs` |
| 395 blocks with and without a flat state, with four crashes in between | `keeps_a_flat_state` in `bin/client/tests/engine.rs` |
| The official tests with a flat state of each first block, where every answer is compared with the tries: 1,775,280 runs | None failed, and all of 47,453,329 answers were right |
| The same runs with the flat state's answers alone | None failed |

```sh
conformance blockchain --compare-flat FILES
conformance blockchain --flat FILES
```

Hoodi's 341 million accounts and slots took 18 minutes and less than 0.7 GB of memory. The file has
14.1 GB, beside tries of 65.1 GB. The same program ran the same 211 blocks twice each with and without
it, in turns, with no files in memory at the start:

| Hoodi, on 25 December 2026 | Reads during all blocks | Average | 95 of 100 blocks | The slowest |
|---|---|---|---|---|
| Without a flat state | 53,300 and 53,350 | 9.8 and 9.8 ms | 17.3 and 17.1 ms | 45 and 45 ms |
| With a flat state | 27,167 and 27,113 | 9.4 and 9.4 ms | 13.9 and 15.1 ms | 21 and 21 ms |

Another program used the disk at the same time, so the times are less certain than the counts.

Mainnet's took 1 hour and 25 minutes with 16 threads, after all nodes had been written in the new order. The
file has 87 GB, beside tries of 444 GB. These are the same 300 blocks each, one a second, with one turn for each
line:

| Mainnet, on 26 December 2026 | Average | Middle | 95 of 100 blocks | The slowest |
|---|---|---|---|---|
| After 1,900 blocks, without a flat state | 62.6 ms | 43.9 ms | 139 ms | 625 ms |
| With one | 55.4 ms | 39.7 ms | 134 ms | 525 ms |
| After 4,000 blocks, an older version without a flat state | 69.8 ms | 51.3 ms | 125 ms | 1,065 ms |
| With one | 63.5 ms | 43.9 ms | 110 ms | 1,093 ms |

The first of these had begun with one. But this test had shared the file with an earlier turn, which had
changed it. The client noticed that at its start, went on without the flat state, and called every block valid.

A state that is in memory doesn't gain anything. On hegota-devnet-0, whose tries have 42 MB, 1,201
blocks took 2.19 and 2.29 ms on average with a flat state, and 2.09 and 2.10 ms without one. So `--flat auto`
makes none below 16 GB.

### Packed blocks

Blocks, their access lists and their receipts are packed with Snappy's format before they go to the
disk, each by itself, if that makes them smaller. The index keeps 8 bytes of each transaction's hash
instead of 32, since the transaction itself says whether it is the right one. And only the newest
blocks stay in memory. Others are read when somebody asks for them. Who sent each transaction is kept
beside the block, with 20 bytes each. Working that out again took most of the time of an answer with
transactions or receipts. Reth and Erigon keep senders too.

| After the first 75,283 blocks of hegota-devnet-0, on 25 December 2026 | Before | Now |
|---|---|---|
| All files | 8,548 MB | 7,583 MB |
| Memory of its own after the start | 323 MB | 138 MB |
| The same after 2,000 more blocks | 469 MB | 202 to 293 MB |

The same 2,001 blocks, two rounds in turns, took 2.63 and 2.61 ms on average before, and 2.44 and
2.42 ms with packing, so that costs no time.

Older versions had two files, `blocks` and `index`, and would cut both at the first line that they
don't know. So the files are now in a folder with the name `blocks`, which an older version can't
open. Tests move the files of an older version, also after a stop in the middle of that.

### Slots that a transaction will read

A block without an access list doesn't say what its transactions read. Some read hundreds of slots, one
after another, and each one that isn't in memory is a wait for the disk. Once a transaction has waited
for four of them, scouts run it too, with guesses for what nobody has read yet. As soon as a scout wants
something, one of 32 threads reads it, while the scout goes on. It begins again with the real values,
until nothing new comes or the transaction is done.

A guess that is wrong often fails a check of the contract, and nothing after it would run. So a scout goes
back to the last branch then, and takes the other way.

One guess for all unknown slots isn't enough, since code goes other ways with other values. So there are
three scouts: such a slot holds 1, 0, or what the last known slot held that the same place in the code has
read. An account that nobody has read is either read at once, or taken for one that isn't there. The next
scout begins 1.5 ms after the last one, and only if the transaction still runs. There were six for a while. On
300 blocks of mainnet, the last three found 14% of what came from the disk and used 42% of the scouts' time,
and blocks took as long without them. Scouts that find little stop soon, because the transactions need
the processors too. ethrex had these ideas first, and tries its guesses one after another. What is kept are
values by the root of their storage, so they are right for any state, and what the scouts' runs gave is thrown
away.

A transaction can also name what it needs. Some ask over a hundred contracts one after another, and
the addresses of all are in the input. So a scout first reads every account that the input names.

### The next tries ahead

The root after a block needs all changes, so it used to come after the last transaction. But most blocks
wait for one or two long transactions in the end, when all others have run and the processors have little to do.
What those have left is known then, so a thread makes the next tries from that, with up to 8 threads, and
again whenever a transaction leaves something else. When the block has ended, only what is different
still has to change. A block gets at most 24 rounds of this, and those of mainnet took 12 or fewer.

300 blocks of mainnet took 98.9 and 99.6 ms on average with this, and 114.6 and 116.1 ms without it, in
turns on 26 December 2026. That was without a flat state, and with a build from Cargo, which is slower
than one with proofs.

Nothing of this has to be right. The root says all that is in a trie, whatever the way there. If it
isn't the one that the block has, the work is done again without this. ethrex also makes the tries while the
block runs.

The block doesn't wait for its helpers to end either: they notice within a few milliseconds that it
is over. What they still hold in memory can't change meanwhile, so new nodes are kept beside it, and
come together with the rest when nobody waits.

| Test | |
|---|---|
| Random blocks with and without a draft, also with wrong ones and with ones that stopped halfway | `commits_the_same_from_a_draft` in `crates/evm/src/draft.rs` |
| Random changes to many tries, some of them made ahead | `changes_many_tries_at_once` in `crates/trie/src/nodes.rs` |
| Nodes that were there already, and that only a draft still needs | `keeps_what_a_draft_has_found` there |
| Nodes that several copies share | `copies_share_the_layers` in `crates/trie/src/map.rs` |
| All reads for the root are there before it is made | `crates/evm/tests/disk.rs` |

### Many authorizations

A transaction of EIP-7702 can have hundreds of signatures, and finding out who made them is nearly all
the work with it. Several threads share that now, and whoever finds a signer does so for the pool, for
what runs ahead, and for the block.

Blocks made for this went through the Engine API on a computer with 32 processors, on 25 December
2026:

| Signatures in the block | Before | Now |
|---|---|---|
| 959 | 25 ms | 8.3 to 8.6 ms |
| More than 6,000 | 49 to 51 ms | 36 to 40 ms |

### Going over to a copy

Old states go away when a copy with only the newer ones takes the place of the files. Four waits for
the disk came while the node could do nothing else, so one block after each copy took about 60 ms
longer. Now the copy is made safe before, and all that needs a look at each node in memory comes before
the change too. The change itself takes less than 1 ms on hegota-devnet-0.

### At the start

At its start, the client reads the index of all blocks and checks whether the newest ones came to the
disk as a whole. Several threads now read the index, decode the headers and check the blocks, and
transactions are sorted once at the end instead of one by one. Only blocks after the state on disk are
checked, since all before it were safe on the disk before that state went there. The state and the
blocks are also opened at the same time. These are the times until the first answer, with the first
70,000 blocks of hegota-devnet-0, on 25 December 2026. Both versions took turns, three times:

| | Before | Now |
|---|---|---|
| With no file in memory | 4.0 to 4.2 s | 1.9 to 2.0 s |
| With all files in memory | 2.3 s | 0.7 s |
| Memory of its own after that | 316 to 318 MB | 223 to 262 MB |

### Transactions ahead of their block

Without an access list, nobody says which transactions of a block depend on each other. So other
threads run them ahead, each from the state before the block, and note all that it has read. When its
turn comes, the block compares that with what it has now. If all is the same, it takes over the
result, and otherwise it runs the transaction again. The threads also show each other what they write
to slots, so that a later transaction can start from that. These are only guesses, which the block
compares like all else. The idea is that of [Block-STM](https://arxiv.org/abs/2203.06871), which
ethrex uses for this too.

Two versions took turns on 140 blocks of mainnet from 26,687,119 on, with 267 transactions on
average, on 22 December 2026. The machine is as above, and all of the state was in memory. These are
the average times to check a block, without reading its file and witness. Rattle built both programs,
but without proofs, since they had clocks added:

| Processors | Before | Now | Slowest before | Slowest now |
|---|---|---|---|---|
| 32 | 84 ms | 42 ms | 252 ms | 162 ms |
| 8 | 85 ms | 42 ms | 250 ms | 158 ms |
| 4 | 91 ms | 53 ms | 257 ms | 164 ms |
| 2 | 104 ms | 78 ms | 268 ms | 173 ms |

With 32 processors, the block took over 90 of 100 transactions. Most of the others change the same
balances of USDT or USDC as one before them.

All of the state was in memory here. [On mainnet](#beside-ethrex-on-mainnet) it comes from a disk, and that takes
much of the time.

A block can be made so that each transaction depends on the one before. Then all of this is for
nothing. With the version of 23 December, such blocks took up to 5% longer than without it with 32
processors, 30% with four, and 50% with two.

A worse one was found on 28 December 2026. A thread that runs a transaction ahead has to notice that
what it has read is out of date, since the block may wait for it up to four times. It only asked at
jumps and calls. But a contract can have thousands of hashes in a line, and then the block waited up to
0.25 seconds each time. **Versions 0.1.0 to 0.3.0 have this weakness**, which costs such a block up to a
second. Now a thread also asks before each instruction that can take long. Each of these blocks has
transactions with 16 million gas that need nearly none of it, but use it up if they run too early. The
times are milliseconds for one block, the middle one of five runs in turns, with 16 of 32 processors
and other programs on the machine:

| What is in a line | Before | Now | Without threads |
|---|---|---|---|
| Long hashes | 953 | 53 | 29 to 31 |
| The same while it makes a contract | 631 | 28 | 16 |
| EXP | 111 | 13 | 26 to 27 |
| Reads of slots | 128 | 13 | 25 |
| Copies of code | 47 | 13 | 25 |
| Nothing: it hashes in a loop | 13 | 12 | 25 |

On one processor, 12 blocks of mainnet took the same 1.64 seconds before and after this change.
`lines_ask_too` in [evm/brake.rs](../crates/evm/src/brake.rs) counts how often such code asks, and
fails without any one of the five places where it does.

`takes_only_what_would_be_the_same` in [chain/together.rs](../crates/chain/src/together.rs) compares
both ways on 1,499 random blocks, whose transactions often depend on each other. It and
[ahead.rs](../crates/evm/tests/ahead.rs) also have to fail if any one of the comparisons is left out,
which was tried with 20 such changes.

### Nodes in memory

A client keeps the nodes of all states since the last one that it has saved. On mainnet, a block adds
about 7,000 nodes, and a save comes every 64 blocks, so that there are about 500,000 to 1,100,000.
They used to be in an ordered map. Now they are in a hash map, which finds them and takes new ones
sooner.

Also, all of them were copied if a block came while another thread still used the state, such as one
that makes a block or simulates transactions. Now the new nodes go to a second, small map until the
other thread has ended.

Two versions took turns on the same 140 blocks, on the same machine with 32 processors, on
23 December 2026. Rattle built both without proofs, since they had clocks added. For the last two rows,
550,000 more nodes were put into memory, as in a client on mainnet:

| | Before | Now |
|---|---|---|
| Only the nodes that the block needs | 40.1 ms | 38.0 ms |
| 550,000 more nodes | 45.1 ms | 40.2 ms |
| The same, while another thread uses the state | 165.8 ms | 40.0 ms |

While the hash map grows after a start, single blocks wait for that, up to 0.12 s once.

The program for this measurement had itself kept a copy of the state, which each block had to copy
first. Without that, both versions in the table of the last section would have been about 2 ms faster.

Making the tries while the transactions still run, as ethrex does, was tried too, with up to 8 more
threads. This took 2 ms less with all of the state in memory, and 2 of 246 ms with a simulated disk, so
it was left out.

### Roots beside other work

The root of a block's transactions depends on nothing else, so another thread makes it while they are
decoded and their signatures checked. The root of the receipts comes beside that of the state. Also, up
to 16 threads check the signatures, and not 8.

Again two versions took turns on the same 140 blocks, on 23 December 2026. The speed of the machine
changed between the rows, and was lowest for 8 processors, so only the numbers in one row can be
compared:

| | Before | Now |
|---|---|---|
| 32 processors | 30.7 ms | 28.7 ms |
| 32 processors and 550,000 more nodes | 32.7 ms | 30.8 ms |
| 8 processors | 47.3 ms | 46.1 ms |
| 4 processors | 37.7 ms | 37.7 ms |
| 2 processors | 55.4 ms | 55.5 ms |

With fewer than 4 processors, no other thread makes these roots, since that took 1 ms more.

### Saves of a large state

Every 64 blocks, what has changed goes to the disk. With mainnet's state, that is about 450,000 nodes.
Finding out which of them to write, and where those below them are, took more than a second, and the
next block had to wait for that. Geth, Reth and ethrex have a frozen layer of changes that another
thread writes. Now eth-rattle does the same: a thread gets the nodes as they are at that moment, and
its own view of the files. The state takes over the result in one short step, and the nodes that no
state needs any more go in the same way.

Both versions took a turn on the same 300 blocks of mainnet, 26,707,422 to 26,707,721, one a second,
on 25 December 2026. Each started from a new linked copy of the state on a network disk, with no files
in memory, and first ran the 300 blocks before these without a pause:

| `engine_newPayload` | Before | Now |
|---|---|---|
| The five blocks after a save | 1,341 to 1,662 ms | 66 to 262 ms |
| The 295 others, on average | 206 ms | 206 ms |
| All 300, on average | 227 ms | 205 ms |
| 95 of 100 blocks | 676 ms | 484 ms |
| Blocks that took over a second | 10 | 5 |

What is left is mostly waiting for the disk: a block needs about 2,470 reads.

### Until the block has ended

The threads that run transactions ahead went over a block four times and then ended, often long before
the block did. Now they go on until then: when a guess has changed, they run again what started from
it. They also read each transaction just before it runs, and prepare its receipt. So nobody waits for
all signatures any more. If a block has no use for most of what they do, each transaction runs ahead
only once.

A signature takes less time too. Of the point that it is checked with, only odd multiples are
prepared, and those of the generator are there from the start. Reading a transaction went from 104 to
71 µs in the middle. As a comparison, checking the signature alone takes libsecp256k1 (v0.7.0) 55 to
57 µs on this machine, and this code 66 µs.

Two versions took turns on the same 140 blocks on 23 December 2026. Again, only the numbers in one row
can be compared:

| | Before | Now | Middle before | Middle now |
|---|---|---|---|---|
| 32 processors | 37.7 ms | 30.9 ms | 34.2 ms | 26.3 ms |
| 8 processors | 38.3 ms | 31.9 ms | 34.9 ms | 28.7 ms |
| 4 processors | 49.5 ms | 43.2 ms | 48.3 ms | 41.2 ms |
| 2 processors | 78.6 ms | 73.3 ms | 75.7 ms | 71.7 ms |

With 32 processors, the block had to run 5 of its 267 transactions again, and 24 before. With two,
the helper threads have less time, and the gain comes mostly from reading each transaction just
before it runs.

### Fewer threads than processors

Threads that wait for each other can cost more than they bring. With more threads than processors, the
system stops some that have a result, and the block waits for them. Now an eighth of the processors
stays free for the block and what else it needs. More threads start only when many reads had to wait for
the disk. Several threads also list and add what a block has changed, for the root of the state.

120 blocks of mainnet on 29 December 2026, with 16 processors, six rounds in turns. The state was a
small one, with only what these blocks need, and in memory. A state of full size on a slow disk wasn't
measured with this version:

| On average | Block | Block and choice of the head |
|---|---|---|
| v0.3.1 | 27.1 ms | 27.8 ms |
| Now | 19.1 ms | 19.7 ms |
| ethrex 35.0.0 | 16.7 ms | 21.2 ms |

### The longest transactions

After that, a block took about as long as its longest transaction, and those check proofs of
rollups: a bn254 pairing of four pairs took 4 to 5 ms. Several things made the pairings faster.

- Whether a point of the twist has the right order follows from where the pairing's own loop
  ends, which it works out anyway. That saves a separate check of about 0.2 ms for each point.
  For BLS12-381 it is the check of Scott's note. For bn254 it is that the loop ends at
  -psi^3(q), and only points of the right order do. Only a point whose pair is at infinity still
  gets a check of its own.
- The loop works on all pairs at once, with one inversion for all of them in each step.
- The loop's count and the last power use signed digits.
- Each coefficient of a product in the tower is a sum of products that is reduced only once.
- The setup's points of KZG have their lines prepared, multiples of P-256's generator are in a
  table, and a number for bn254 is cut into two halves.

On one core, the same input each time, on 23 December 2026:

| Precompiled contract | Seconds for 20 million gas, before | Now |
|---|---|---|
| bn254 pairing | 0.506 | 0.266 |
| bn254 multiplication | 0.700 | 0.202 |
| Point evaluation (KZG) | 1.222 | 0.810 |
| P-256 signature | 0.661 | 0.351 |
| BLS12-381 pairing | 0.665 | 0.529 |
| BLS12-381 multiplication in G2 | 0.537 | 0.429 |
| BLS12-381 sum of multiples in G2 | 0.624 | 0.545 |
| BLS12-381 mapping to G2 | 0.556 | 0.519 |
| BLS12-381 addition in G2 | 0.435 | 0.377 |

The others stayed the same. A state also no longer copies its table of code for every thread
that runs ahead: all of them share one, and each adds what it reads.

A block with a list now reads, checks and runs its transactions in one round of threads. Before,
all threads first read what the list says, and only then did transactions start. Whoever first
needs a value now reads it for all.

The same 140 blocks of mainnet, two versions in turns, and 14 of them made again with Amsterdam's
rules and a list of what they change:

| | Before | Now | Middle before | Middle now |
|---|---|---|---|---|
| 140 blocks without lists | 30.9 ms | 28.9 ms | 27.1 ms | 26.3 ms |
| The slowest of them | 142.0 ms | 92.9 ms | | |
| 14 blocks with lists | 36.8 ms | 26.1 ms | 23.4 ms | 18.0 ms |

### Waiting less for each other

A block of hegota-devnet-0 is small, and its transactions prove who has sent them with signatures that
quantum computers aren't known to break. Such a block takes a few milliseconds, so it matters
who waits for what. On 24 and 25 December 2026, these things changed:

- The threads that work on a block wait for the next one, instead of starting for each. Starting took
  about 75 µs for each thread, so the last of 30 came when the first were nearly done.
- A block's list says what it reads and changes. So reading the state and making its new root begin
  before the first transaction, and go on while transactions run. Reading the payload, checking
  signatures and the roots of transactions and receipts also happen beside each other.
- A block takes what the checks of signatures have found from the pool, if its transactions were there.
- Up to four inputs of Keccak are hashed at once with AVX2: those of leanSPHINCS signatures, of the
  nodes of tries and of a block's transactions. The last step of that took one
  short hash from 592 to 446 ns, and one check of a leanSPHINCS signature from 253 to 187 µs.
- A save of the state, every 64 blocks, held up the consensus client for about 110 ms. Now it only does
  so for short steps. A call waited 789 µs on average for its turn, and now 45. With mainnet's state,
  those steps [were still too long](#saves-of-a-large-state).
- Blocks go to the disk in a thread of their own.

Two programs, both built with proofs, took turns on the 2,001 blocks 70,000 to 72,000 of hegota-devnet-0,
with 7.7 million gas and 43 transactions on average. Each time they started from a new copy of the
state, and got one block after another through the Engine API. In the first two rows, no files were
in memory at the start. In the last two they were, and each block's transactions came to the pool
before the block, except for the 4% with blobs. The machine has 32 processors (Intel Xeon at 2.20
GHz). These are the times for `engine_newPayload` in milliseconds, for each round:

| Program | Average | In the middle | 95 of 100 blocks |
|---|---|---|---|
| Before | 9.97, 10.21, 10.07 | 8.96, 9.01, 9.07 | 13.7, 14.0, 13.7 |
| Now | 2.57, 2.54, 2.53 | 2.06, 2.07, 2.03 | 4.4, 4.2, 4.2 |
| Before, with a filled pool | 9.79, 9.89 | 9.10, 9.05 | 13.3, 13.4 |
| Now, with a filled pool | 2.39, 2.20 | 1.94, 1.93 | 2.8, 2.7 |

Without a filled pool, the slowest block took 90 to 102 ms before, and 50 to 54 now.

What this doesn't say: these blocks are small. Blocks of mainnet have no lists before Amsterdam, and
most of their time goes to [reads from the disk](#a-smaller-table), which this doesn't change.

### The slowest blocks of mainnet

A block of mainnet mostly waits for its last few long transactions. Version 0.2.0 took a tenth longer than ethrex
for the block in the middle, but nearly half longer for the slowest twentieth. On 27 December 2026, these things changed:

- Scouts [go on past failed checks](#slots-that-a-transaction-will-read), and others read what they want while they run.
- A pairing or a blob's proof is nearly always right. A transaction that runs ahead goes on as if it
  were, while another thread finds out. If it isn't, that run doesn't count.
- A run begins again as soon as something that it has read is out of date, instead of at its end.
- A transaction runs ahead even if its sender gets its funds only in this block.
- Transactions with the highest gas limits begin first.
- Code that runs often takes [a faster form](#blocks-that-take-the-most-time), in which each step names its
  places on the stack.
- The fields of the curves are written for the machine code that Rattle makes of them: with masks instead
  of jumps, and each carry used right after its chain. ECRECOVER takes 50 instead of 66 µs, and a
  multiplication on BN254 52 instead of 67 µs.
- What a block reads for itself, such as the counts of requests and the slots of old hashes, is read before it
  comes. The idea is from Nethermind.
- Waking a thread takes a virtual machine some microseconds. Each first write to a slot did that, while others
  waited for the same lock. Now nobody wakes a thread while one is on its way, or with a lock held. In long
  transactions, an SSTORE took 14.5 µs on average before, and less than 3 µs after that.

[The comparison with ethrex](#beside-ethrex-on-mainnet) has the times before and after.

**A new table in the place of the old one** made one block of mainnet slow about once a day. When version 0.3.0 followed
the live network, 131 of its first 132 blocks took at most 75 ms, and one took 566 ms. Just then, a [new
table](#a-smaller-table) was complete, and the old file of 55 GB was removed while the block waited for the
node. The system frees all of such a file that it has in memory at once, and took 45 ms for each GB. Now
the files go after the thread has let go of the node, as in RocksDB. With tables of 1.2 to 2.1 GB, the node was
held for 87 to 148 ms before, and for 3 ms after that. A larger file for the [flat state](#a-flat-state) takes
the old one's place in the same way. The test is `an_old_table_goes_after_the_merge` in `crates/disk/src/lib.rs`.

| Test | |
|---|---|
| Random programs in both forms | `crates/evm/tests/steps.rs` and `crates/evm/tests/ways_to_run.rs` |
| Curves against their definitions, one bit at a time | `crates/evm/tests/curves.rs` |
| Fields at the largest numbers that they allow | `crates/curves/src/edges.rs` |
| Proofs that are wrong after a transaction has gone on | `nothing_counts_that_took_a_wrong_proof_to_be_right` in `crates/chain/src/together.rs` |
| Proofs that nobody has paid for take no time | `crates/evm/tests/unpaid_proofs.rs` |
| No work is left while all threads sleep | `crates/threads/src/sleepers.rs` |

### Beside other clients

On 20 and 21 December 2026, each client got the same 90 blocks of Hoodi, 4,250,701 to 4,250,790,
through the Engine API. They have 104 million gas and 38 transactions on average. The machine has 32
processors (EPYC 7B12), 125 GB of memory and a network disk. Each client ran alone, with its default
settings and without other nodes, from a state of its own. Each was started again for this, with no
files in memory, and first ran the 8 to 10 blocks before these. Then a block came every second. The
times are those for the answer to `engine_newPayload`, in milliseconds. Small blocks have less than
5 million gas, and full ones at least 190 million.

| Client | Small | Full | All | Slowest | Processor time per block | Own memory |
|---|---|---|---|---|---|---|
| Reth 2.12.1 | 9.4 | 15.0 | 12.3 | 37 | 0.33 s | 0.5 GB |
| Nethermind 2.3.0 | 5.8 | 17.4 | 11.9 | 41 | 0.21 s | 1.2 GB |
| eth-rattle, built with proofs | 8.3 | 17.5 | 13.2 | 41 | 0.10 s | 0.2 GB |
| Erigon 3.8.3 | 10.8 | 23.9 | 17.7 | 40 | 0.32 s | 1.7 GB |
| Besu 26.12.0 | 11.2 | 97.8 | 56.9 | 122 | 1.05 s | 4.3 GB |

Geth 1.17.11 only ran 100 earlier blocks, 4,250,581 to 4,250,680: 20.0 ms for all, where Reth took
12.1 and Nethermind 10.0.

What to keep in mind:

- The rows for Reth and eth-rattle are averages of three rounds each from 21 December, in turns and
  with a block every second. The other clients ran once, the day before. An older version of
  eth-rattle took 18.4 to 19 ms on both days, so the machine was about as fast.
- Full blocks of Hoodi mostly repeat one loop that burns gas, so they say little about mainnet.
- All these blocks have access lists (EIP-7928). Here, eth-rattle reads the state ahead and runs
  transactions at the same time by them. Without a list, as on mainnet before Amsterdam, it can only
  [guess](#transactions-ahead-of-their-block) which ones don't depend on each other.
- Besu and Nethermind compile their code while they run, so they get faster after more blocks than
  the few that they ran here.
- eth-rattle ran often while it was made faster, and its blocks were the same ones. Nobody tuned
  the other clients.

**On 27 December 2026, version 0.3.0 of eth-rattle took turns with Reth again**, three each. These were the 211
blocks 4,250,801 to 4,251,011, with 106 million gas on average, and the rest was as above. But the
machine has other processors now (Intel Xeon, 2.20 GHz), so these numbers can't be compared with those above.

| | eth-rattle 0.3.0 | Reth 2.12.1 |
|---|---|---|
| Small blocks | **6.7 to 7.0 ms** | 14.7 to 15.4 ms |
| Full blocks | **13.1 to 13.3 ms** | 18.0 to 18.7 ms |
| All | **10.0 to 10.1 ms** | 16.8 to 17.1 ms |
| Middle | **11.5 to 11.6 ms** | 15.5 to 15.7 ms |
| 95 of 100 blocks within | **15 ms** | 33 to 35 ms |
| The slowest | **34 to 36 ms** | 70 to 85 ms |
| Processor time per block | **0.14 s** | 0.72 to 0.74 s |
| Own memory | **0.3 GB** | 0.6 GB |

With the averages of the three turns, eth-rattle was faster on 207 of the 211 blocks. It had no flat state here.

**Nethermind followed on the same evening**, with a state that it had got from this client by `snap/1`, at a
later block. So this table has only the last 161 of these blocks, 4,250,851 to 4,251,011, for all three.
Nethermind had its three turns after the others and not between them, but in the same way: a fresh copy of its
files, nothing in memory, and 10 blocks before these.

| | eth-rattle 0.3.0 | Reth 2.12.1 | Nethermind 2.3.0 |
|---|---|---|---|
| Small blocks | **7.3 to 7.5 ms** | 13.9 to 14.9 ms | 9.2 to 9.9 ms |
| Full blocks | **13.2 to 13.4 ms** | 17.7 to 18.1 ms | 24.2 to 27.2 ms |
| All | **10.3 to 10.4 ms** | 16.1 to 16.4 ms | 17.5 to 19.1 ms |
| Middle | **11.6 to 11.9 ms** | 15.2 to 15.5 ms | 20.9 to 23.0 ms |
| 95 of 100 blocks within | **15 to 16 ms** | 28 to 29 ms | 28 to 32 ms |
| The slowest | **34 to 36 ms** | 70 to 85 ms | 42 to 52 ms |
| Processor time per block | **0.14 s** | 0.72 to 0.74 s | 1.12 to 1.16 s |
| Own memory | **0.3 GB** | 0.6 GB | 2.3 GB |

- With the averages of the turns, eth-rattle was faster than Reth on 157 of the 161 blocks, and than
  Nethermind on 149.
- A fourth turn of Nethermind, with its sync turned off, took 17.1 ms, with 34 ms for the slowest block. So
  work for the sync isn't what takes its time.
- On 20 December, Nethermind took 11.9 ms and 0.21 s of processor time per block, on other blocks and older
  processors. We don't know why it needs five times as much now. Its state was new and came in another
  way, so its own team may well get better numbers.
- Erigon, Besu and Geth haven't run again.

### On hegota-devnet-0

hegota-devnet-0 is a public test network with the rules of Bogota. Seven other clients have
[images](https://github.com/ethpandaops/hegota-devnets) for it. On 26 December 2026, all eight ran the
same blocks through the Engine API, three rounds in turns, on a computer with 32 processors (Xeon, 2.2
GHz), 125 GB of memory and a network disk. Each round began with copies of the same files, after block
83,263. A block has 7.3 million gas and 41 transactions on average. Each client ran alone, in a
container, with its default settings, without other nodes and with all blocks since the first one. In
each round, every client started with no files in memory and got 10 blocks to warm up, 200 blocks one a
second, and 300 without a pause. Then it made 60 blocks of its own from a pool with the transactions of
the next three blocks, and answered users. Each number is the middle of the rounds, and the best ones
are bold:

| Milliseconds, or as the row says | eth-rattle | Besu | Erigon | ethrex | Geth | Nethermind | Nimbus | Reth |
|---|---|---|---|---|---|---|---|---|
| `engine_newPayload`, one block a second | **3.4** | 17.0 | 14.3 | 7.0 | 9.0 | 7.7 | 19.9 | 17.1 |
| The slowest of those 200 | **5.9** | 59.1 | 205 | 10.8 | 17.3 | 30.6 | 59.6 | 33.5 |
| `engine_newPayload`, without a pause | **2.9** | 11.6 | 88.5 | 5.9 | 8.1 | 5.5 | 19.8 | 15.6 |
| `engine_forkchoiceUpdated` | **0.46** | 9.45 | 1.64 | 1.00 | 2.85 | 0.94 | 1.09 | 2.02 |
| Processor time per block, one a second | 26 | 197 | 1,209 | 44 | 63 | 111 | **25** | 345 |
| `engine_getPayload` | **1.9** | 6.7 | 11.3 | 7.6 | 3.2 | 2.4 | 5.5 | 2.0 |
| Transactions in that block | **123** | 47 | 45 | 50 | 45 | **123** | **123** | 49 |
| First answer after the start, s | **1.3** | 14.0 | 1.5 | 2.8 | 4.9 | 9.3 | 13.9 | 1.4 |
| Own memory, MB | 342 | 1,689 | **329** | 712 | 703 | 972 | 417 | 614 |
| Files, MB | **8,550** | 9,420 | 12,129 | 8,936 | 9,149 | 8,971 | 8,627 | 9,351 |

| One question at a time, ms | eth-rattle | Besu | Erigon | ethrex | Geth | Nethermind | Nimbus | Reth |
|---|---|---|---|---|---|---|---|---|
| `eth_blockNumber` | **0.14** | 0.53 | 0.22 | 0.19 | 0.28 | 0.20 | 0.45 | 0.17 |
| `eth_getBlockByNumber` | **2.17** | 3.56 | 3.54 | 3.78 | 3.90 | 2.66 | 4.82 | 2.92 |
| `eth_getBalance` | **0.17** | 0.48 | 0.26 | 0.22 | 0.39 | 0.24 | 0.51 | 0.26 |
| `eth_getTransactionReceipt` | **0.27** | 2.21 | 0.94 | 3.17 | 1.25 | 1.24 | 1.43 | 1.08 |
| `eth_getBlockReceipts` | **0.70** | 3.16 | 1.28 | 2.43 | 4.28 | 1.32 | 3.41 | 1.01 |
| `eth_getLogs` | **1.92** | 44.46 | 33.95 | 7.37 | 21.89 | 3.12 | 32.56 | 13.60 |
| `eth_getProof` | **0.22** | 0.84 | 0.49 | 0.53 | 0.48 | 0.45 | 0.67 | 0.67 |
| `eth_call` | **0.21** | 0.80 | 0.38 | 0.44 | 0.48 | 0.32 | 0.59 | 0.45 |
| `eth_feeHistory` | **1.96** | 9.13 | 2.82 | 2.74 | 8.63 | 16.39 | 22.08 | 4.27 |

Then 16 users asked the same questions as fast as they could, each with one connection, in three more
rounds. Each kind of question had one second to warm up and then three that count:

| Answers a second to 16 users | eth-rattle | Besu | Erigon | ethrex | Geth | Nethermind | Nimbus | Reth |
|---|---|---|---|---|---|---|---|---|
| `eth_blockNumber` | **301,094** | 22,345 | 102,207 | 87,292 | 80,380 | 70,358 | 3,892 | 204,557 |
| `eth_getBlockByNumber` | **63,212** | 5,278 | 18,517 | 47,894 | 3,796 | 3,774 | 249 | 19,979 |
| `eth_getBalance` | **230,788** | 35,978 | 84,078 | 76,776 | 62,810 | 113,621 | 3,694 | 69,033 |
| `eth_getTransactionReceipt` | **119,252** | 18,858 | 53,275 | 85,407 | 43,315 | 38,961 | 1,251 | 57,690 |
| `eth_getBlockReceipts` | **122,790** | 5,633 | 33,391 | 70,452 | 2,574 | 12,444 | 349 | 30,859 |
| `eth_getLogs` | **15,800** | 417 | 5,622 | 4,801 | 424 | 1,307 | 20 | 1,955 |
| `eth_getProof` | **150,216** | 25,436 | 41,014 | 44,820 | 42,099 | 92,722 | 2,698 | 40,629 |
| `eth_call` | **118,052** | 29,256 | 60,962 | 56,328 | 46,047 | 92,676 | 3,147 | 60,624 |
| `eth_feeHistory` | **124,859** | 18,854 | 22,901 | 47,017 | 589 | 10,414 | 34 | 989 |

The users are `tools/load`, a program with one thread for each. With users in Python, no client gave more
than about 60,000 answers a second, because the users were no faster:

```sh
cargo build --release --manifest-path tools/load/Cargo.toml
tools/load/target/release/load 8545 16 3 QUESTIONS
```

What to keep in mind:

- **These blocks and this state are small.** The state is in memory after a while, so this says
  nothing about mainnet, where only [ethrex was measured](#beside-ethrex-on-mainnet) too.
- The blocks have access lists and signatures of a new kind. The other clients' images are
  versions for a test network, not releases, and nobody tuned them.
- Clients that put fewer transactions into their own blocks have less to do for that.
- Erigon was busy with its files now and then, and said that it was syncing. The question was
  asked again until it had an answer, and that time counts. Without a pause, that was 17 to 19
  seconds for one block of each round. The other blocks took it 29 to 31 ms on average.
- Nethermind answered most of the questions of 16 users for `eth_feeHistory` with an error. Those
  don't count as answers.
- eth-rattle's answers were the same as those of Geth, Erigon and Nethermind, but for whole
  blocks: there each client writes the new kind of transactions in another way. Besu leaves most
  of it out, so its blocks have a tenth of the size.
- eth-rattle was made faster with these measurements, so it had an advantage that no other
  client had.
- eth-rattle was a build from some hours before version 0.2.0. After that came only
  fixes that a review had asked for. They cost no time: 1,201 other blocks of this network took 2.18 ms on
  average before them and 2.15 ms after, in four turns each.

### Beside ethrex on mainnet

**On mainnet, eth-rattle is faster on average now than version 35.0.0-rc.3 of ethrex.** On 27 December 2026,
the two took turns on the same new blocks, one a second through the Engine API. The computer has 32 processors
(Intel Xeon, 2.20 GHz), 125 GB of memory and a network disk. Both states are from the same block. Both clients
began with no files in memory, and first ran the 300 blocks before these without a pause. eth-rattle had a [flat
state](#a-flat-state) and tries in [the new order](#nodes-next-to-those-below-them). A block has 30.5 million gas on
average.

| Blocks 26,711,722 to 26,712,321, three turns each | eth-rattle | ethrex |
|---|---|---|
| Average | **41.8 to 42.4 ms** | 61.4 to 61.7 ms |
| Middle | **37.9 to 38.5 ms** | 42.7 to 43.6 ms |
| 95 of 100 blocks within | **79 to 83 ms** | 125 to 128 ms |
| The slowest | **171 to 355 ms** | 575 to 589 ms |
| Processor time until the answer | 478 to 485 ms | **342 to 345 ms** |
| Processor time for a block, with the work after it | **533 to 540 ms** | 992 to 1,005 ms |
| Reads from the disk for a block, with those after it | 983 to 985 | **558 to 561** |
| Memory of its own | **3.8 to 3.9 GB** | 28.1 GB |

eth-rattle was faster on 438 of these 600 blocks. A large part of the difference in the average is from 16 blocks,
for which ethrex took more than 0.3 seconds in each turn, and 0.56 on average. Without those, it is 41.3 ms against
47.9.

After 1,900 blocks without a pause, both have more in memory. This comparison has one turn each, and eth-rattle is version
0.3.0. The times below measure the answer to `newPayload`. The following call to `forkchoiceUpdated` was timed separately.

| Blocks 26,713,322 to 26,713,621 | eth-rattle | ethrex |
|---|---|---|
| Average | **36.2 ms** | 46.6 ms |
| Middle | **30.5 ms** | 35.9 ms |
| 95 of 100 blocks within | **75 ms** | 105 ms |
| The slowest | **218 ms** | 301 ms |
| Processor time for a block, with the work after it | **502 ms** | 878 ms |
| Reads from the disk for a block, with those after it | 995 | **619** |
| Memory of its own | **5.1 GB** | 34.6 GB |

eth-rattle answered `newPayload` sooner on 248 of these 300 blocks. Adding the time for `forkchoiceUpdated` on each
block gives averages of 36.6 ms for eth-rattle and 48.1 ms for ethrex, with eth-rattle faster on 257 blocks. The day
before, version 0.2.0 took 55.4 ms on average for `newPayload` on the same blocks, and ethrex 45.3 ms.

On 26 December, version 0.2.0 of eth-rattle was still slower on the same computer:

| Blocks 26,711,722 to 26,712,021, after 300 others | eth-rattle 0.2.0 | ethrex | eth-rattle on 27 December |
|---|---|---|---|
| Average | 63.6 to 64.3 ms | 51.5 to 52.2 ms | 43.0 to 44.3 ms |
| Middle | 53.9 to 55.4 ms | 48.2 to 50.3 ms | 39.8 to 40.6 ms |
| 95 of 100 blocks within | 156 to 157 ms | 108 to 112 ms | 101 to 111 ms |
| The slowest | 429 to 462 ms | 168 to 180 ms | 171 to 355 ms |

On these, ethrex took 52.0 to 52.2 ms again on 27 December.

What to keep in mind:

- ethrex writes down which pages it uses most, and reads up to 8 GB of them at the start. eth-rattle
  begins with nothing in memory.
- ethrex keeps many accounts and slots in memory of its own, and eth-rattle leaves that to the system.
- eth-rattle reads more from the disk, and uses more processors at once until its answer. On a computer with
  fewer of them, the result can be another one.
- This is one computer, and a few hours of mainnet. The last fixes of version 0.3.0 came after this comparison.
  With them, the same 600 blocks took 41.9 ms on average in one more turn.
- No other client was measured on mainnet.

## hegota-devnet-1

This network changes [some of Bogota's rules](EIPS.md#hegota-devnet-1).
The [first release](https://github.com/ethereum/execution-specs/releases/tag/tests-hegota-devnet%40v1.0.0)
keeps the base price at 12,000 gas. The test of the EIP's examples adds the
3,000 gas difference to both the intrinsic price and the floor.

| What | Where |
|---|---|
| Both hashes of 11 transactions from EIP-8141's own files, and their gas as another program works it out | `hashes_and_prices` in `crates/chain/tests/frames.rs` |
| An example with a signature of each kind, from a pull request for the EIP, and copies of it with one byte changed | `takes_both_kinds_of_signatures` there |
| Claims, accounts with a key in their storage, delegations, VOUCH, batches and the access list | Other tests there |
| SENDALL in a frame and in initcode, stack underflow, and delegations to precompiles and protocol verifiers | `sendall_in_frames`, `sendall_needs_a_beneficiary` and `delegation_to_a_builtin_runs_no_code` there |
| The selectors of the default code, vouching with a stored key, fee and gas limits, and APPROVE in a static call or at the last nonce | Five tests added there on 21 December 2026 |
| A block from the client with a request to EIP-8483's contract, signed by another program | `makes_blocks_with_the_rules_of_devnet_1` in `bin/client/tests/engine.rs` |
| A copy of a transaction with a wrong signature, which must not keep the right one out of the pool | `takes_only_right_signatures_of_frames` in `crates/node/tests/blobs.rs` |

```sh
cargo test --release -p chain -p node -p client
```

### Official tests for hegota-devnet-1

On 22 December 2026 we ran the Rattle build on all forks in the release.
These SHA-256 hashes identify the archive and the test runner.

```sh
sha256sum fixtures_hegota-devnet.tar.gz
# f463fc01d9b76d38de35dab0b23e88bbe6d153947b07b301d1d036c98207aadf
sha256sum bazel-bin/tests/conformance/conformance
# acb08944fd784d86d2acdfddd9839d8fb00745c6259ac095c49bcad2d3745a3a
```

| Kind | Passed | Failed | Skipped |
|---|---:|---:|---:|
| State | 135,241 | 0 | 0 |
| Blockchain | 166,861 | 0 | 0 |
| Engine API | 132,679 | 0 | 0 |
| Transaction | 960 | 0 | 0 |
| Reorg | 500 | 0 | 12 |
| Sync | 27 | 0 | 0 |
| **Total** | **436,268** | **0** | **12** |

The skipped cases need a network of clients. Run the commands for the
[earlier archive](#the-official-suite-for-hegotá) without `--hegota-devnet-0`.
As with that archive, omit `blockchain_tests_engine_x`, which duplicates the
Engine API fixtures. Use `engine` for `blockchain_tests_sync`.

The all-fork run caught a difference in EIP-7702. Before the fix, 848 cases failed
in each of the state, blockchain and Engine API runs across Prague, Osaka and
Amsterdam. Delegating to a precompile executes empty code even if the state
stores code at that address. `delegation_to_identity_returns_nothing` in
`crates/evm/tests/calls.rs` checks all four call instructions.

### Earlier tests from devnets/hegota/1

On 21 December, before the release, the generator at
[d5e05124](https://github.com/ethereum/execution-specs/tree/d5e051240fc8d221af4463a60cb6e83e1be104ff)
produced 13,115 cases. It marked 4,614 more as `frame-unconvertible`.
An earlier build with a base price of 9,000 passed 2,908 and failed 10,207.
A temporary build matched all 13,115 by using 12,000, omitting the two EIP-8483
requests and using the old four-byte selector. The release includes the requests
and the one-byte selectors.

### Tests generated from the development branch

Earlier on 21 December, before the [changes to default code and APPROVE](EIPS.md#hegota-devnet-1),
a run with `--hegota-devnet-0` used
[f3ca78c8](https://github.com/ethereum/execution-specs/tree/f3ca78c8) with
[#4200](https://github.com/ethereum/execution-specs/pull/4200),
[#4220](https://github.com/ethereum/execution-specs/pull/4220),
[#4173](https://github.com/ethereum/execution-specs/pull/4173) and
[#4205](https://github.com/ethereum/execution-specs/pull/4205) applied in that order.
All 3,608 state, 4,046 blockchain, 4,046 Engine API and 79 transaction cases passed.
Of the blockchain tests, 140 were newer than the last release. The generator failed
on 34 more cases and marked 4,395 as `frame-unconvertible`.

With [#4176](https://github.com/ethereum/execution-specs/pull/4176) added,
`test_system_address.py` and `test_static_validity.py` gave 65 state, 79 blockchain,
79 Engine API and 57 transaction cases. All passed. The generator marked 48 more
as `frame-unconvertible`. These runs are separate from the [released suite](#the-official-suite-for-hegotá).

### Random blocks

On 22 December 2026, with the new selectors, fee limits and checks on APPROVE, the client
built and ran 1,000 blocks again. They included 993 frame transactions with 4,217 frames.
All 1,000 blocks passed the client's own checks. To repeat the run with Cargo:

```sh
cargo build --release --manifest-path tools/random_blocks/Cargo.toml
tools/random_blocks/target/release/random_blocks 8141 60 1000 bin/client/tests/genesis-1.json out
```

Earlier runs covered 3.9 million blocks with 14 million valid frames and, with still older
rules, 8.3 million blocks with 30 million frames. Both ways gave the same block each time,
and nothing panicked. That finds crashes and contradictions, but not a rule that is misread.

### Judged by other clients

Others can find such a rule. So the client [makes blocks for them](NETWORKS.md#random-blocks-for-other-clients),
and the images that ethPandaOps has for this network say whether these are valid. A block counts as
valid only if its gas, its receipts, its access list, its requests and the state after it are all
the same.

With the rules of the first release, on 22 December 2026, the judges were Reth 4649ca0, ethrex
406c84b and Nethermind 822e1a8:

| Blocks | Judges | Result |
|---|---|---|
| 200,000 blocks with 162,613 frame transactions (685,985 frames) and 206,638 others, also with signatures by the accounts' own keys | Reth, ethrex and Nethermind | All valid |
| 30,000 transactions that had no place in a block, each alone | The same | All said the same of each, but for one with a wrong parity, as below |
| 10,000 blocks from a copy of this client that forgets what an account vouches for by the default code | Reth, ethrex and Nethermind | All three refused the same 265 |

In half of the 200,000 blocks a frame that vouches is often followed by one that asks ecRecover about
that signature. Before that was so, none of 10,000 blocks showed whether such a vouch counts.

Before the changes of 21 December to default code and APPROVE, they were Reth 15a6707, ethrex
2acc860 and Nethermind 51381a6, of 20 December 2026:

| Blocks | Judges | Result |
|---|---|---|
| 200,000 blocks with 158,239 frame transactions (630,829 frames) and 205,458 others | Reth, ethrex and Nethermind | All valid |
| 200,000 blocks with 227,672 frame transactions (957,235 frames) and 217,812 others, also with signatures by the accounts' own keys | Nethermind | All valid |
| 60,000 transactions that had no place in a block, each alone | The same for each half, and this client | All said the same of each, but for one |

- That one has a wrong parity in its signature. Nethermind's method for tests corrects it, and makes a
  block with the right one. But it refuses a block with the wrong one, as the others do.
- Signatures for a frame transaction are for a hash that EIP-8141 changed
  [late on 19 December](https://github.com/ethereum/EIPs/pull/12882). The images of Reth and ethrex
  of 20 December have the form before that, so they refused every block with such a signature.
  Nethermind's had the new one, and by 22 December all three did.
- Besu's image 284fa97 still looks for the contracts of hegota-devnet-0. So it refuses the first
  block of Bogota, also in the private network below.

Would a misread rule show? To see that, 23 copies of this client got one wrong rule each, and
made blocks for Nethermind. It refused some of each copy's blocks: for 19 of them among 3,000
blocks, and for the other four among 10,000. These are the wrong rules:

- **Prices**: one gas more for VOUCH or for a frame. SETSELFDELEGATE costs as much if nothing
  changes, or costs a write for a new account too. The account that a frame calls is cold
  when it should be warm, and the other way round. A delegation by the default code adds nothing to
  the state's gas. A proof leaves its verifier warm.
- **What is undone**: VOUCH stays after a revert, or ends with its frame. A failed batch keeps its
  changes, or goes on. Transient storage stays for the next frame.
- **What is allowed**: VOUCH or SETSELFDELEGATE in a static call, a delegation to the default code's
  address by the frame meant for that, an approval by the default code although the frame has data,
  a new key for the storage that hasn't signed.
- **What is seen**: a vouched signature counts as not vouched, or only if the value is 2. HASCLAIM
  ignores the size, or the longer hash of a key. TXPARAM gives one gas too much, and FRAMEPARAM
  the sum of both limits.

A private network with the rules of hegota-devnet-1 ran for 38 minutes, with two nodes of this
client beside Reth, ethrex, Nethermind and Besu. Besu stopped at the first block of Bogota. The others
had the same 165 blocks. This client made 46 of these, with 15,889 transactions. From the third
epoch on, it used all of its 28 turns to make one. The program that fills such networks doesn't make
frame transactions for hegota-devnet-1 yet, so there were none.

It ran once more, with the client as it was after the work on its speed (program f0ec1ec8). After 46
minutes, again all but Besu had the same blocks, 187 of them, and the consensus clients had
finalized epoch 5. This client had made 49 blocks with 17,658 transactions, Nethermind 46, ethrex 43
and Reth 40. Asked every 0.15 seconds over five slots, each node had a new block within 0.7 seconds
of the first one that had it. After 13 hours, all but Besu had the same 3,250 blocks. Nethermind had
made 827 of them, Reth 818, this client 811 with 293,299 transactions, and ethrex 785.
[The README](../README.md#in-a-network-with-other-clients) has a picture of the network's explorer.

### Read against other clients

The code was also read side by side with the EIPs, and with what others had by
19 December 2026: the open pull requests of the
[execution specs](https://github.com/ethereum/execution-specs/issues/4191) (4183, 4199, 4209
and 4214), and the branches for this network of nethermind (c262f1553), nimbus (f95dd33c8) and
reth (15a6707b3, with its EVM in
[a fork of evm2](https://github.com/Rimeeeeee/evm2/tree/cd5f00b1) at cd5f00b1). No difference
from reth's was found that could matter to a block. The others were older than the EIPs in some
places:

- In the execution specs' pull request, HASCLAIM takes a message of zeros as it is. In the EIP
  it stands for the signature hash.
- Some had the earlier transaction hash or the
  smaller leanSPHINCS signatures of hegota-devnet-0.

## The client

`bin/client/tests/engine.rs` starts the program and talks to it over HTTP. It goes through
tokens, making blocks, two forks of a chain, blocks that come before their parents, a
crash, wrong calls, more connections than it takes, and clients that find each other and
get blocks and transactions from each other. To test the program with proofs:

```sh
CLIENT=$PWD/bazel-bin/bin/client/client cargo test --release -p client
```

With `CLIENT` set, the integration tests choose explicit Engine, user RPC and peer ports.
Older clients can echo port zero or announce RPC before binding the peer ports. For a
peer listener the tests wait for a read-only `eth_chainId` reply before sending test traffic.
They retry startup only after exit code 1 and a bind conflict on a requested endpoint.
They never replay a test RPC. The busy-port test still checks the announcement directly,
so a client that announces readiness too early fails that test.

Without `CLIENT`, the tests still request port zero and use the announced addresses.
A wrapper should use `exec` for tests that signal the client or inspect its CPU and memory.
The harness stops the entire process group it starts.

`crates/sphincs/tests` has a leanSPHINCS signature from the test network. With a change to
any one of its bytes, of the key's or of the message's, it has to be refused.

### A recent state from other nodes

`bin/client/tests/snap` asks a client for parts of its states as geth's own tests do, and
lets new clients start with `--sync snap`: from another one of this client, from one that
answers wrongly in eight ways, from one that forgets the state in the middle, and from the
same folder after being killed 14 times. The ranges with their proofs have tests in
`crates/trie/src/range.rs`, with 20,000 random changes to right answers. None of them made
a wrong statement count as right.

On 19 December 2026 (UTC), a client built with cargo, not with proofs, got the state of
hegota-devnet-0 after block 38,105, with 13,035 accounts and about 74,300 slots: once only
from four nodes of Geth, in 4 seconds, and once only from three of ethrex, in 6 seconds. It
then got the 38,105 blocks before that without running them, and the next 65 were valid. It
was also killed in the middle and started again, with the same end. Nethermind's nodes took
only its first connection, so nothing is known about them alone.

### Geth gets a state from this client

On 20 December 2026, Geth 1.17.11 (8f1cb155) started from nothing, with the client built with
proofs as the only other node. The chain was the one of 600 blocks from Geth's own tests.

| What | Result |
|---|---|
| The client takes the 600 blocks over the Engine API | None is called invalid |
| Geth gets the state after block 536 over `snap/2` | 48 accounts, 1,622 slots and 5 codes, and then the 64 blocks after that |
| Proofs of accounts at the newest block, from both | The same for 34 of 34 |
| 20 more blocks that the client has made | Geth finds all of them valid |

That chain is small. Nobody has got a large state from this client yet.

### When something goes wrong

On 20 December 2026, a review looked for ways to stop the client: as another node, as a user, and
with a computer that fails. It found 13 faults. All are fixed, and these tests are there to keep
them so. All were also run without the fixes, and failed.

| What | Where |
|---|---|
| Nodes that lie about their newest block, have nothing, answer slowly, read slowly, never finish their greeting, take all places, or send the same or wrong transactions again and again | `bin/client/tests/snap/hostile.rs` |
| A second client in the same folder, a log that can't be written, files that a power cut has left half written, a restart followed by a change to a chain that leaves before the saved state, and transactions that take long when a block is due | `bin/client/tests/trouble` |
| Transactions that cost nothing or that an account can't pay for, a full pool, and those that can't be in any block | `crates/node/tests/pool.rs` |

- **A full disk.** The client ran on 25 disks from 12 kB to 12 MB, with its log on the same one,
  and got Geth's 600 blocks. Three were too small to start at all. With the others, no block was
  called invalid, the client went on running, and got to the newest block without a restart once
  there was more room. After a restart it had all 600 blocks.
- **A sudden end.** The provider of the machine that followed Hoodi took it away. It began to shut
  down but didn't get to the end, and its file system had to be recovered. The client started from
  its files and caught up, and no block was called invalid.
- **A power cut.** `tools/power_cuts/cut.sh` lets 16 clients write to a disk that is a file, and
  copies that file while the disk is frozen, so that the copy has only what had got there. In 20
  such copies there were 1,931 folders, some of them in several copies. The client started from each
  one, had no state older than the one that it had called saved, and took all blocks again. It had
  lost 120 blocks at most, which it gets from other nodes.
- **A power cut with a large state.** The same was done once with a client that followed Hoodi and
  had a state of 385 million parts. After the cut the client read all of it while it made new files,
  which took 41 minutes, and followed Hoodi meanwhile. Nothing was damaged.
- **A slow disk.** While three other programs filled the disk, the client took 110 blocks and saved
  one state, and somebody asked for a balance again and again. The save took about a second. The
  longest time without an answer was 90 ms, and 1.5 seconds before a thread of its own waited for
  the disk. `goes_on_while_it_saves` in `crates/node/tests/pool.rs` is the test.

No machine has really lost its power, and these cuts can't show what a drive does that loses data
which it has called written.

### Repeating storage interruptions

The disk and node tests use fresh folders. Run these from the repository root.

```sh
cargo test --release -p disk --lib cuts::
cargo test --release -p node --test chains restart_at_storage_boundaries -- --nocapture
bazel test //crates/disk:disk_test
```

- [Disk tests](../crates/disk/src/tests/cuts.rs) reopen 19 images of a save,
  a merge with a newer tail, or a copy with sorted runs and an old reader.
  These include a partial append, a torn candidate head, a partial table
  and an interrupted removal. They check which files the head names, read
  the surviving keys, commit again and reopen. Separate failure tests cover
  short writes, missing files, bad boundaries and a forced merge that fails.
- [Node tests](../crates/node/tests/chains/cuts.rs) stop only their own child
  with SIGKILL at nine barriers. They use real block execution, a flat index
  and, for the two table switches, enough pieces to trigger the production
  merge threshold. The parent compares the recovered state with an in-memory
  chain, continues through block 192, re-executes that block from its witness
  alone, saves and restarts again.

On Linux with a recent `strace`, also run the optional syscall tests.

```sh
cargo build --release -p disk --example power_cut
python3 tools/power_cuts/faults.py target/release/examples/power_cut
```

The [driver](../tools/power_cuts/faults.py) creates its own test folders
under the temporary directory. For each of the three operations it traces
one successful run, then injects EIO or SIGKILL at each fsync and at the
head rename, and ENOSPC at the first positional write. It expects a failed
rename to leave the previous head. A failed directory sync **after** the
rename must stop the writer and preserve both generations. The new name
is visible to a restarted process, but an actual power loss before that
sync could leave either name. A process kill does not discard the kernel's
page cache. The image tests model selected lost writes separately.

### A second review

On 27 December 2026, six reviews went through one part each: the EVM, the rules for blocks, the
cryptography, the network, the APIs, and the files and threads. The worst that they found:

- Transactions of type 0 that were cut in the wrong places made a block *valid* that Geth and Reth
  refuse. **Versions 0.1.0 and 0.2.0 have this fault.**
- A block could get a wrong state, and count as invalid, if three of its transactions made the same
  contract and one of them ran ahead of its turn. **So do they have this one.**
- One node could stop a client that was fetching a state, by hanging up about 50 times.
- Calls of precompiled contracts with large inputs, for which nobody had to pay, kept a block for
  seconds.

The others were less severe, such as questions of users that held up the consensus client,
transactions with frames that pushed out those of other accounts, and a client that didn't start any
more after a failed write and a power cut. All of these are fixed, and nearly all have a test that fails
without the fix. New are:

| What | Where |
|---|---|
| Random transactions, run in all the ways that the client has: alone, ahead, together, with an access list | `crates/evm/tests/ways_to_run.rs` |
| Blocks whose transactions depend on each other, also in chains, with changed bytes, and as official tests for other programs | `tools/random_blocks` with `--ways`, `--chains`, `--hostile` and `--tests` |
| Random chains with branches, saves, copies and restarts, against a chain without a disk | `crates/node/tests/chains.rs` |
| Random and changed packets and messages of other nodes | `crates/p2p/tests/fuzz.rs` |

Known and left as they are: the pool doesn't look for what frames may not do before somebody pays
(EIP-8141), users can add peers and remove old states, and ten nodes that announce a transaction and
never send it can delay it by about a minute.

Later that day, two more reviews went through what [makes the slowest blocks
faster](#the-slowest-blocks-of-mainnet), before it became part of a version. They found no wrong result, no
crash and no wait without an end:

| What | Runs without a difference |
|---|---|
| Two random contracts that call each other, with nearly full stacks, jumps to wrong places, and gas that is just enough or one less, in both forms of the interpreter | 3.45 million |
| Results of transactions that ran ahead in random blocks, against running each in its turn | 591,000, of which the block took 294,000 |
| ECRECOVER, P-256 and the contracts for BN254, BLS12-381 and KZG against revm-precompile 43.0.3, with the gas | Over 50 million |
| Multiples of points against the crates k256 and p256 and arkworks | 5.9 million |

But they found work that nobody had paid for. New code could get many windows of the faster form for little
gas, so 16 million gas took up to 0.46 seconds. Now a run has to do as much in the slow form first as making the
window takes, and the same took 0.06 seconds. Long lists of changed slots were compared one by one, and answers of
contracts were remembered that take less time to work out again.

The reviewers are the ones that wrote the client. What is missing is somebody outside who looks for
more, with more time. And it has run for days, not for months.

## Witnesses

`bin/client` can say what somebody needs of the state to run a block without having it, and
`bin/stateless` can run a block from that. Both were put to the test together:

| What | Result |
|---|---|
| All valid blocks of the official blockchain tests above, with all forks, run again from nothing but their witnesses. With half of a witness, each had to be called unknown, and neither valid nor invalid. Three of these blocks also count as unknown with a whole one, since it can't say which ommers the blocks before them have. | 336,246 of 336,246 |
| The last 240 of the first 12,366 blocks of hegota-devnet-0, from the client's JSON-RPC to `stateless` | 240 of 240 valid |

```sh
target/release/conformance witness fixtures/blockchain_tests
python3 tools/fetch_blocks.py http://127.0.0.1:8545 blocks 240 12120
target/release/stateless --genesis genesis.json blocks/*.json
```

## JSON-RPC

[execution-apis](https://github.com/ethereum/execution-apis) has a chain of 60 blocks with
recorded requests about it and geth's answers. `conformance rpc FOLDER` runs the chain, sends
each request to the client's code, and compares the answers.

468 of the 470 answers are the same. The two others:

- `eth_capabilities` describes how a node deletes old states, and this one has no such
  strategy.
- `txpool_content` comes after a block made from the pool. Here it took all six waiting transactions, in
  geth fewer, so the pools differ. The file only asks for the form.

Besu has recorded answers about two more chains: 882 requests about 33 blocks for the methods
that begin with `trace_`, and 377 answers of geth for its tracers about 39 blocks. Of the first
chain, Besu has only a list of the transactions, so its blocks were built again for this, and
have the recorded hashes. The answers are the same but for these differences, where the
clients don't agree with each other:

- After a revert, `trace_` methods also give the gas that the call has used and its output, as
  Erigon and Reth do. Besu has a member `revertReason` instead. Some errors have other names.
- `trace_callMany` runs each call as a transaction of its own. In Besu, a later one pays less
  for a slot that an earlier one has changed.
- In `vmTrace`, a CALL shows all the memory that its output may go to, as in Erigon.
- With `diffMode`, geth's `prestateTracer` gives a hash of zero for the code of accounts that
  have never been there. Here they aren't in the answer.

### Answers to users

An answer that needs only blocks doesn't need the node for long: it looks up where they are, and reads
and writes the answer while others go on. Answers about blocks that no longer change stay in memory
for a while, up to 128 MB of them, and up to 64 MB of what they are made from. Bytes are written as
hexadecimal digits with vectors of 32 bytes. An `eth_call` runs on a state of its own, so a long one
no longer holds up other users.

Most questions about the state are about the newest block. The first one after a block takes that state
from the node, and the others share it, so they don't need the node at all. `eth_blockNumber`,
`eth_chainId` and a few others never do.

A search for logs, or for past fees, often needs blocks that are only on the disk. Each gets a thread of
its own, up to 24 at once, since a disk answers many reads as fast as one. Nethermind has several threads
for this too. And the hashes of a block's transactions are beside it, so nobody has to read and hash the
transactions to say where a log comes from. These are searches over 21 blocks that weren't in memory:

| Search for logs, on 25 December 2026 | Time | From the disk |
|---|---|---|
| Blocks without hashes beside them, from an older version | 10.9 ms | 2,400 kB |
| With hashes, and 8 threads | 6.2 to 7.5 ms | 175 kB |
| With hashes, and up to 24 threads | 3.2 to 3.5 ms | 175 kB |

These are the times for the same questions about 3,570 blocks of hegota-devnet-0, on a computer with
32 processors, on 26 December 2026, with version 0.1.0 and the new one. The answers were the same, but for the
receipts of frame transactions: these no longer have fields for blobs, as in Geth, ethrex and Nethermind.

| Question | One at a time, version 0.1.0 | Now | Answers a second to 16 users, version 0.1.0 | Now |
|---|---|---|---|---|
| `eth_blockNumber` | 0.14 ms | 0.14 ms | 283,821 | 301,094 |
| `eth_getBlockByNumber`, with transactions | 3.00 ms | 2.17 ms | 643 | 63,212 |
| `eth_getBalance` | 0.17 ms | 0.17 ms | 88,353 | 230,788 |
| `eth_getTransactionReceipt` | 0.44 ms | 0.27 ms | 6,295 | 119,252 |
| `eth_getBlockReceipts` | 1.59 ms | 0.70 ms | 832 | 122,790 |
| `eth_getLogs`, over 20 blocks | 10.56 ms | 1.92 ms | 166 | 15,800 |
| `eth_getProof` | 0.21 ms | 0.22 ms | 35,810 | 150,216 |
| `eth_call` | 0.18 ms | 0.21 ms | 38,003 | 118,052 |
| `eth_feeHistory` | 8.11 ms | 1.96 ms | 135 | 124,859 |

[Other clients](#on-hegota-devnet-0) got the same questions.

## Vectors from other clients' repositories

| Vectors | From | Command | Passed |
|---|---|---|---|
| A chain of 24 Osaka blocks with 208 million gas | ethrex 0e65a28, `fixtures/pgo` | `import` | all 24 blocks |
| A chain of 600 blocks from Shanghai to Amsterdam, with each fork on the way | geth 07542c4, `cmd/devp2p/internal/ethtest/testdata` | `import` | all 600 blocks, of which 565 are of Amsterdam |
| Blockchain tests | phant 32ff91d, `src/tests/fixtures` | `conformance blockchain` | 84 of 84 |
| Opcodes | geth 07542c4, `core/vm/testdata` | `conformance opcodes` | 1,701 of 1,701 |
| Precompiled contracts, with gas | geth 07542c4, `core/vm/testdata/precompiles` | `conformance precompiles` | 1,883 of 1,883 |
| Precompiled contracts, with gas | nimbus 6f3b33a, `tests/fixtures/PrecompileTests` | `conformance precompiles` | 2,180 of 2,180 |
| Blobs and cells with their proofs, kept in `crates/curves/tests/kzg.txt` | c-kzg-4844 a751e2d, `tests` | `cargo test --release -p curves` | 237 of 237 |
| Blockchain tests | samples in execution-specs, revm, ethrex, erigon and nethermind | `conformance blockchain` | 9 of 12 |
| State tests | samples in nimbus, execution-specs, ethrex, erigon and besu | `conformance state` | 17 of 21 |

Those that don't pass:

- One of nimbus's files, `eest/P256Verify.json`, isn't valid JSON, because of a
  comma at its end. Its 10 tests aren't counted, and pass without that comma.
- One of ethrex's blockchain tests names a wrong reason on purpose, to test
  the runner.
- One of nethermind's is for Gnosis Chain, which has another chain id, and
  another has no first block.
- Three of erigon's state tests expect a transaction to be refused. It is, but
  they give the reason in their own words.
- One of erigon's has a first state that was edited by hand so that it no
  longer fits the result. erigon only runs it to see that it doesn't crash.

Two more state tests aren't counted: ethereumjs's sample gives no base fee, and
nethermind's is for Gnosis Chain.

### All that the clients' own tests have

On 27 December 2026, the tests that seven clients keep in their own code were read out and run against
eth-rattle, as far as they say something about Ethereum: also those that are written as code, like the tables of
Go, Java, C#, Rust and Nim. They are from Geth 3c308e7, Besu 7c0b305, Erigon b728284, ethrex bf29627, Nethermind
5c04054, Nimbus f9943b0 and Reth 83faa4a. For the EVM, evmone be2bba8 and revm 61eb0f2 came in place of Reth.

**The EVM**: instructions with their gas, precompiled contracts, whole transactions as `t8n` tools run them, and frame
transactions with their signatures. Many of those that are code were translated by hand.

| From | Passed | Differs | Not run |
|---|---|---|---|
| Geth | 3,849 | 1 | 17 |
| Erigon | 2,977 | 5 | 1 |
| Nimbus | 2,718 | 1 | 18 |
| Besu | 1,893 | 3 | 45 |
| ethrex | 7,287 | 0 | 218 |
| Nethermind | 2,609 | 0 | 257 |
| evmone, with 294,922 single checks | 710 | 0 | about 46 |
| revm | 152 | 0 | 45 |

**The chain and the network**: fork ids, first blocks, base fees, difficulties, node records, handshakes,
messages, proofs and roots of tries, encodings of transactions, and which transaction takes the place of
another in the pool.

| From | Passed | Differs | Not run |
|---|---|---|---|
| Nimbus | 18,732 | 2 | 0 |
| Geth | 1,997 | 0 | 240 |
| Erigon | 1,212 | 0 | 50 |
| ethrex | 430 | 0 | 87 |
| Nethermind | 372 | 4 | 117 |
| Besu | 280 | 1 | 157 |
| Reth | 50 | 0 | 93 |

**Questions and traces**, sent to `client` as its users and a consensus client would:

| From | Passed | Differs | Not run |
|---|---|---|---|
| Besu | 1,536 | 153 | 32 |
| Nethermind | 374 | 91 | 44 |
| Geth | 369 | 36 | 28 |
| Erigon | 120 | 20 | 32 |
| Reth | 20 | 4 | 0 |
| Nimbus | 6 | 1 | 1 |

The first runs had 11, 44 and 336 that differ. Faults of eth-rattle were behind some of these, and are fixed:

- A few old accounts have slots, but no nonce and no code. If a contract came to such an address and wrote to
  one of these slots, the block's access list was wrong. **On a network with Amsterdam, versions 0.1.0 and 0.2.0 refuse
  such a block.** Mainnet has about 28 such accounts, but a contract only gets such an address if
  somebody finds two inputs with the same hash.
- The client stayed connected to nodes that don't know a fork that has started, against EIP-2124.
- Files for a network that say `daoForkSupport` without a block for that fork, as Geth's for Sepolia, gave a
  fork at block 0.
- Node records without `id` were taken. To take the place of another, a transaction with frames had to offer more for
  each unit of gas, and not in all.
- `trace_rawTransaction` took transactions that no block could have, and `trace_call` and `trace_callMany`
  ignored changes of accounts and of the block.
- Some wrong requests had another error than the Engine API wants, or none.
- On hegota-devnet-0, a transaction with frames had the wrong hash if a claim in it could be none. No block can have
  such a transaction.

What still differs is mostly the form. The clients word their errors in their own ways, Besu and Nethermind have
their own forms of some traces, and a block that Besu makes isn't one that eth-rattle makes. Where two clients
expect different answers, eth-rattle can't have both. Some tests are wrong themselves: one of Besu takes a node that
EIP-2124 refuses, one of Erigon wants an empty account to go that can't be there since the merge, and one of Geth has
a root of zeros as its result. These are smaller differences that are known and left as they are:

- Requests without `jsonrpc`, and numbers with zeros in front, are taken. A request without an `id` gets an
  answer.
- Names that a filter for logs doesn't have are ignored.
- `eth_createAccessList` with only a tip has no price. `eth_simulateV1` wants fees for blobs also before Cancun.
- The reasons why a call was undone are only read in their usual place, and codes of `Panic` have no names.
- In traces with `stateOverrides`, BLOCKHASH of the block before a changed number is zero.
- A file for a network without `chainId` is for network 1, and one with extra data of more than 32 bytes is taken.

Not run were tests of what is inside a client, such as its database, its imports and the limits of its pool, of
networks such as Gnosis Chain and BSC, of old versions of messages, and of drafts of EIPs that have changed since.
For lack of time, some that are code were left out too. Nothing of these clients' code or data is in this repository.

## Against the specs

The code was also read side by side with Osaka in the
[execution specs](https://github.com/ethereum/execution-specs/tree/10b6ce9/src/ethereum/forks/osaka),
at 10b6ce9: gas, limits, system contracts, headers, transactions, delegations,
calls, opcodes, and the precompiled contracts' prices and checks of their input.
That found a block that was wrongly accepted, with a transaction of type 0
wrapped in a string, which no official test covers. It is refused now.

For the forks from Paris to Prague, and for BPO1 and BPO2, the same was done with
each change that the specs make from one fork to the next. Nothing else differed.
The specs let a block's number, time and gas limit pass 64 bits. Here such a
block is refused.

## Checks that can't be repeated from this repository

These were done once, with scripts that aren't here, so take them as notes.

- With one digit changed in the expected hash, 2,005 of 2,005 tests from the
  develop archive failed, as they should. So did 2,599 of 2,599 tests for the
  Engine API, with a change to a hash, to the blobs, to the method's version, or
  to the expected error.
- A fuzzer changed witnesses of small blocks at random, and made the hashes fit again. Of
  68,405 tries, none made the program panic. 5,499 changed nothing, 58 were valid because
  the block never needed what had changed, and all others were refused. An earlier run had
  found a panic, which is fixed.
- Two more fuzzers are for the new forks. One made blocks of random frame transactions and
  code, and ran each block again: 2.4 million blocks with 3.0 million accepted transactions,
  with no panic and the same result each time. The other sent 2.0 million altered calls to
  the client, which went on working.
- Before that, with slightly older sources: 5.8 million altered blocks, 230 million
  random programs and 17 million calls of precompiled contracts, with no panic.
- The witnesses of old blocks were put together from `eth_getProof` and traces of
  public archive nodes, since `debug_executionWitness` has no old blocks there.
