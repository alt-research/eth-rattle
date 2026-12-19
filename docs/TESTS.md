# Tests

What the programs were run on, how to do that again, and what came out. These
are tests and not proofs: see [the README](../README.md#formal-verification) for what
is proved.

"Rattle" is the programs built with proofs by Rattle 3237c14, on x86-64 Linux.
The programs are from these sources, and have these SHA-256 hashes. Two builds in
different folders made the same files:

```sh
find crates bin tests -name '*.rs' | LC_ALL=C sort | xargs sha256sum | sha256sum
# e4a914989fec1b9b8ee497e5ed7587a9cfb790ad23b15b47b3ad7dca00047897
sha256sum bazel-bin/{bin/stateless/stateless,bin/import/import,tests/conformance/conformance}
# 12902e3bdd663b4bd7068743fea8093df2202f0ef1e239d69d95370b1dc93b65
# b0ec184ac0f110d289327adcab868abbb6330386d7aff383c8d1c5d8a9e70d28
# be985b6e1feb12d0f748777a19acb76ab6243da2036fe420395f138fa7404fbb
```

The same sources were also built with stable rustc 1.98 on x86-64 Linux, in release
mode with overflow checks. For every file of the develop archive below, that program
prints the same as the proved one.

## The official suite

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

- In each archive, 5,014 state tests and 5,374 blockchain tests are skipped,
  since they are for forks before the merge.
- 4,680 of the develop archive's blockchain tests have a block that has to be
  refused, for the reason that the test names. In the tests for the Engine API,
  46 calls have to end in an error.
- The tests for the Engine API are mostly the blockchain tests again, as calls of
  `engine_newPayload`. The develop archive's 9 tests of syncing
  (`blockchain_tests_sync`) pass too, but no client is synced here. The folder
  `blockchain_tests_engine_x` wasn't run, since it has the same tests once more.
- BPO1 and BPO2 have few tests. Only 11 are about the step to one of them, and 12
  more are about BPO3 and BPO4, whose numbers come from the test.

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
part of that one's state wasn't to be had. The first block after the merge, 15537394,
isn't supported, since its parent is from before the merge.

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

## Vectors from other clients' repositories

| Vectors | From | Command | Passed |
|---|---|---|---|
| A chain of 24 Osaka blocks with 208 million gas | ethrex 0e65a28, `fixtures/pgo` | `import` | all 24 blocks |
| A chain from Shanghai to BPO2, with each fork on the way | geth 07542c4, `cmd/devp2p/internal/ethtest/testdata` | `import` | all 35 blocks before Amsterdam |
| Blockchain tests | phant 32ff91d, `src/tests/fixtures` | `conformance blockchain` | 84 of 84 |
| Opcodes | geth 07542c4, `core/vm/testdata` | `conformance opcodes` | 1,701 of 1,701 |
| Precompiled contracts, with gas | geth 07542c4, `core/vm/testdata/precompiles` | `conformance precompiles` | 1,866 of 1,866 |
| Precompiled contracts, with gas | nimbus 6f3b33a, `tests/fixtures/PrecompileTests` | `conformance precompiles` | 2,115 of 2,115 |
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
- Before that, with slightly older sources: 5.8 million altered blocks, 230 million
  random programs and 17 million calls of precompiled contracts, with no panic.
- The witnesses of old blocks were put together from `eth_getProof` and traces of
  public archive nodes, since `debug_executionWitness` has no old blocks there.
