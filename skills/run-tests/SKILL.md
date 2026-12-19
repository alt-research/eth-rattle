---
name: run-tests
description: Run Ethereum's official execution tests against eth-rattle, for all forks or for one EIP. Use when asked to test eth-rattle, to check a change to it, or to reproduce its numbers.
---

# Run the official tests

`cargo test` has only a few tests. What counts are the official ones, which aren't in this
repository.

## Get them

Ask before you download: `fixtures_develop.tar.gz` of release v5.4.0 of
[execution-spec-tests](https://github.com/ethereum/execution-spec-tests/releases/tag/v5.4.0)
has 423 MB, and takes 8 GB once it is unpacked. Put it in a new folder
outside the repository, and check it before you unpack it:

```sh
sha256sum fixtures_develop.tar.gz    # on a Mac: shasum -a 256
# 3e2b02d49fe903eda4fd8caca5cbf0d139c470e97e1de9a85299b1b034f97099
```

For Amsterdam and Bogota, take `fixtures_hegota-devnet.tar.gz` of release
[tests-hegota-devnet@v0.1.0](https://github.com/ethereum/execution-specs/releases/tag/tests-hegota-devnet%40v0.1.0)
of the execution specs instead. It has 1.86 GB, and takes 25 GB once it is unpacked. Its
hash and counts are in [docs/TESTS.md](../../docs/TESTS.md#the-official-suite-for-hegotá).

## Run them

```sh
cargo build --release
C=target/release/conformance    # or bazel-bin/tests/conformance/conformance
$C state FIXTURES/state_tests                       # 58542 passed, 0 failed
$C blockchain FIXTURES/blockchain_tests             # 63882 passed, 0 failed
$C engine FIXTURES/blockchain_tests_engine          # 63920 passed, 0 failed
$C reorg --hegota-devnet-0 FIXTURES/blockchain_tests_engine_reorg   # only in the archive for Hegotá
$C blockchain FIXTURES/blockchain_tests/osaka/eip7939_count_leading_zeros   # one EIP
tools/test_eips.sh $C FIXTURES                      # a count for each EIP
```

- Each program uses one core. For all tests, start it for several subfolders at once, and
  add up the counts.
- For the archive for Hegotá, put `--hegota-devnet-0` after the kind of tests. Otherwise those
  for Bogota run with the rules of hegota-devnet-1.
- Tests for forks before the merge are skipped, and counted as such.
- The exit code is 1 if a test fails, and also if a folder has only skipped tests. Go by
  the last line.

## What to say

Give the counts that passed, failed and were skipped, and which program ran them. Compare
them with [docs/TESTS.md](../../docs/TESTS.md). If some fail, name them with their errors. Never
change a test, or its expected result, to make it pass.
