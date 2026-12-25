# Releases

A release is a tag, `vVERSION`, with notes and one archive for x86-64 Linux:

| File | What it is |
|---|---|
| `eth-rattle-vVERSION-x86_64-linux.tar.gz` | `client`, `stateless`, `import` and `conformance`, built with proofs, and the licenses |
| `SHA256SUMS` | The archive's SHA-256 hash |

There are no builds for other systems, because the proofs are for x86-64 Linux alone. On macOS
arm64, `cargo build --release` builds the same sources without proofs.

All releases are for research. Nobody has audited them.

## Checking a release

The hash finds a broken download:

```sh
sha256sum -c SHA256SUMS
```

It comes from the same page as the archive, so it says nothing about who built it, and the
archives aren't signed. But anyone can build the same files. With Rattle in `../rattle`, as
[the README](../README.md#checking-the-proofs) says, in a clean checkout of the tag:

```sh
git checkout vVERSION
bazel build //...
tools/release.sh release
cat release/SHA256SUMS
```

The build checks every proof. The script stops unless each program is the very file that its
verdict is about, and then packs it. The same commit gives the same archive, byte for byte, if
`tar` and `gzip` work the same. The notes of a release also have the hashes of the programs.

## Making one

1. Set the version in `Cargo.toml`, `crates/node/src/answer.rs` and `.claude-plugin/plugin.json`.
2. Run all of [TESTS.md](TESTS.md) that the changes touch, and write the new hashes there.
3. Merge that into `main`, and tag the merge: `git tag -a vVERSION -m "eth-rattle vVERSION"`.
4. In a fresh clone of the tag, build and pack it as above, and compare the programs' hashes with
   those in TESTS.md.
5. Unpack the archive somewhere else, and let its `client` follow a network.
6. Publish the tag with both files, and with notes that say what changed, what was tested, and
   what wasn't.
