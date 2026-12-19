---
name: check-proofs
description: Build eth-rattle with Rattle and check its proofs of no undefined behavior. Use when asked to verify eth-rattle's claims, reproduce its verdicts, or build the proved executables.
---

# Check the proofs

## Before you start

Check these, and tell the user about any that is missing before you go on:

- x86-64 Linux, so `uname -sm` prints `Linux x86_64`. Nothing else can check the proofs.
  On a Mac, offer the tests instead, with the skill `run-tests`.
- AVX2, 16 GiB of memory and about 20 GB of free disk. Building Rattle's compiler takes
  more: see its README.
- [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`.
- Rattle in `../rattle`, at the commit that the top of `MODULE.bazel` names, with its
  compiler built.

If the compiler isn't built, warn the user that this takes several hours, and start only
if they agree. Follow "Building from source" in `../rattle/rattle/README.md`, and run it
in the background or in `tmux`.

## Steps

```sh
git -C ../rattle rev-parse HEAD      # has to be the commit in MODULE.bazel
git -C ../rattle status --short      # has to be empty
bazel build //...                    # about 15 minutes the first time, on 8 cores
for p in bin/stateless/stateless bin/import/import bin/client/client \
        tests/conformance/conformance; do
    cmp bazel-bin/$p bazel-bin/$p.verdict && echo "$p is proved"
done
grep -rnE "proved|axioms|cc_deps" --include=BUILD.bazel bin crates tests
grep -rnE "unsafe|extern" --include='*.rs' bin crates tests
```

The build fails unless every proof checks. It ends with `Found 32 targets` and `Build
completed successfully`. The last two commands have to print nothing: a hit may be an
unproved module, an axiom or foreign code.

For a result that matters, leave out old caches: `bazel --output_base=NEW_FOLDER build
//...`.

## What to say

- What is proved: no run of these four executables has undefined behavior, for any
  input, as long as what Rattle trusts is right.
- What is not: that any result is right, that the programs never panic, and anything that
  Cargo built.

Point to [SOUNDNESS.md](../../SOUNDNESS.md) for the rest. If a proof fails, quote the first
error, and don't get past it with `proved = False` or an axiom.
