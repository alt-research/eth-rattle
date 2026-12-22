---
name: run-tests
description: Run Ethereum's official execution tests against eth-rattle, for all forks or for one EIP. Use when asked to test eth-rattle, to check a change to it, or to reproduce its numbers.
---

# Run the official tests

`cargo test` has only a few tests. What counts are the official ones, which aren't in this
repository.

## Get them

Ask before you download: `fixtures.tar.gz` of release
[tests@v21.0.3](https://github.com/ethereum/execution-specs/releases/tag/tests%40v21.0.3) of the
execution specs has 945 MB, and takes 15 GB once it is unpacked. It has all forks up to
Amsterdam. Put it in a new folder outside the repository, and check it before you unpack it:

```sh
sha256sum fixtures.tar.gz    # on a Mac: shasum -a 256
# 46bd48fb71a23da084218fe856fe442ab0c8d00c85c1c1aead0d2a965804fd24
```

For Bogota, get `fixtures_hegota-devnet.tar.gz` from the release for the target network.
Check the archive's SHA-256 before unpacking it in a separate folder.

- [Devnet-1, v1.0.0](https://github.com/ethereum/execution-specs/releases/tag/tests-hegota-devnet%40v1.0.0)
  has its [hash and counts here](../../docs/TESTS.md#official-tests-for-hegota-devnet-1).
- [Devnet-0, v0.1.0](https://github.com/ethereum/execution-specs/releases/tag/tests-hegota-devnet%40v0.1.0)
  has its [hash and counts here](../../docs/TESTS.md#the-official-suite-for-hegotá).

The same page has older releases, and those for [proofs of blocks](../../docs/TESTS.md#blocks-as-a-proof-gets-them)
(kinds `guest` and `witness`) and for [slow blocks](../../docs/TESTS.md#blocks-that-take-the-most-time).

## Run them

```sh
cargo build --release
C=target/release/conformance    # or bazel-bin/tests/conformance/conformance
$C state FIXTURES/state_tests                       # 83559 passed, 0 failed
$C blockchain FIXTURES/blockchain_tests             # 104901 passed, 0 failed
$C engine FIXTURES/blockchain_tests_engine          # 83694 passed, 0 failed
$C reorg FIXTURES/blockchain_tests_engine_reorg     # 416 passed, 0 failed
$C blockchain FIXTURES/blockchain_tests/osaka/eip7939_count_leading_zeros   # one EIP
tools/test_eips.sh $C FIXTURES                      # a count for each EIP
```

- Each program uses one core. For all tests, start it for several subfolders at once, and
  add up the counts.
- Devnet-1 is the default for Bogota. Only for devnet-0, put `--hegota-devnet-0` after the kind of tests.
- The exit code is 1 if a test fails, and also if a folder has only skipped tests. Go by
  the last line.

## What to say

Give the counts that passed, failed and were skipped, and which program ran them. Compare
them with [docs/TESTS.md](../../docs/TESTS.md). If some fail, name them with their errors. Never
change a test, or its expected result, to make it pass.
