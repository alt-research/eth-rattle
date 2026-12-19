---
name: add-eip
description: Add or change an Ethereum rule in eth-rattle, such as a new EIP, opcode, precompiled contract, gas price or fork. Use when editing the EVM or the checks of blocks in this repository.
---

# Add an EIP

Read [CONTRIBUTING.md](../../CONTRIBUTING.md) first. Its rules keep the project's claims true.

## Find the rule

1. Read the EIP, and then the same rule in the
   [execution specs](https://github.com/ethereum/execution-specs), in the folder of its
   fork. Where they differ, the specs and their tests win. Note the commit that you read.
2. Find the place in the code. [docs/EIPS.md](../../docs/EIPS.md) names the function for
   each EIP so far, so start from one that is alike:

| Change | Where |
|---|---|
| A new fork | `Fork` in `crates/evm/src/env.rs`, `Rules` and `mainnet` in `crates/chain/src/config.rs`, `crates/genesis`, and `tests/conformance/src/fixture.rs` |
| An opcode | `crates/evm/src/interpreter.rs`, with its price in `gas.rs` |
| Calls and creations | `crates/evm/src/calls.rs` |
| A precompiled contract | `crates/evm/src/precompiles.rs` |
| A check of a transaction | `check_alone` and `check_in_place` in `crates/chain/src/execute.rs` |
| A header field or a block rule | `crates/chain/src/header.rs` and `block.rs` |
| The Engine API | `crates/engine/src/lib.rs` for what a call has in it, `crates/node/src/answer.rs` for the answers |

## Write it

- Guard it by fork, as in `if rules.fork >= Fork::Osaka`, so that older blocks stay as
  they are.
- Use plain loops, with no dependencies and no `unsafe`. Overflow and bad indexes panic,
  so use `checked_` or `saturating_` arithmetic on anything that comes from a block.
- If the state lacks something, report it as unknown, and don't take it for zero.
- A fork that only changes numbers for blobs needs just another `Rules` constant.

## Check it

1. `cargo fmt --check`, `cargo clippy --release --all-targets` and `cargo test --release`.
2. The EIP's official tests, and then all of them, with the skill `run-tests`. Old forks have
   to pass as before.
3. Break the new rule on purpose, and see that a test fails. Then put it back.
4. `bazel build //...` with proofs, if Rattle is there. If not, say that it wasn't done.

Then add the EIP to `docs/EIPS.md`, with the counts that you measured.
