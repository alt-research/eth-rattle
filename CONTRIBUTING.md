# Contributing

Issues and pull requests are welcome. For a security problem, please read
[SECURITY.md](SECURITY.md) first.

## Before you send a change

```sh
cargo fmt --check
cargo clippy --release --all-targets
cargo test --release
bazel build //...    # if you have Rattle
```

`cargo test` has only a few tests, so it says little by itself. What counts are the
official tests, which nothing runs for you, as there is no CI here. Please run those
that your change is about, as [docs/TESTS.md](docs/TESTS.md) says, and write in the
pull request which ones you ran and how many passed.

## Rules

- No dependencies but the one of `crates/aggregate`, no `unsafe`, no axioms, no foreign
  code and no unproved modules. The claims in the [README](README.md) rest on this.
- A change to Ethereum's rules names the EIP, or the part of the
  [execution specs](https://github.com/ethereum/execution-specs) that it follows. If
  it is a new EIP, add it to [docs/EIPS.md](docs/EIPS.md).
- Input can be hostile. A bad block or witness has to give an error, and never a
  panic.
- Write plain loops and short comments. People and the prover both have to follow
  the code. The sources have to compile with stable `rustc` too.
- Don't copy code from other clients. Ideas are fine, with credit. Anything else that
  comes from elsewhere goes into [THIRD_PARTY.md](THIRD_PARTY.md), with its license.
- If a number in the README or in `docs` changes, measure it again and say how.

## Commits and pull requests

- `main` changes only through pull requests, and its history is never rewritten.
- One change per pull request. Start a commit's subject with the part that it changes,
  such as `trie: refuse a leaf with a path of another length`.
- A bug fix comes with a test that fails without it.
- Coding agents are welcome, and the [skills](skills) are for them. You answer for what
  you send, so read it first, and only report tests that were really run.

By sending a change, you agree that it is under the
[GNU General Public License, version 3](LICENSE), like the rest.
