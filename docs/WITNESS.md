# Witness regression

A node can answer ordinary RPC calls and still leave a required trie node
out of a witness. This check compares the two user RPC methods and asks
a separate process to execute each block from the exported data alone.
It never fetches a missing node or adds a proof to make a replay pass.

## Capture

Use a trusted, synced eth-rattle user RPC with recent parent states. Witness
requests re-execute blocks and can be expensive. The default window is 64
blocks ending at the current finalized block. The tool processes one block
at a time with a delay between blocks. Files may be hundreds of MiB.

```sh
python3 tools/witness_regression.py capture "$RPC" --count 64 --end finalized > window.jsonl.gz
```

Run close to the node for better throughput. Only the Python standard
library is needed on the source host. For example, if SSH access is already
configured, the following streams the compressed archive to the workstation.

```sh
ssh -T "$HOST" 'python3 -B - capture http://127.0.0.1:8545 --delay 2' \
    < tools/witness_regression.py > window.jsonl.gz
```

Choose `--end NUMBER` for a specific last block. A captured hash pins
the requested end even while the chain advances. The tool checks the
parent links, reads each canonical block again after both exports and
checks the last block again before writing a completion record. A missing
state, a fork change or an interrupted stream must not shorten the window.
Use a fresh capture if this fails. Only `--end finalized` requests a
finalized boundary from the node. Other tags and numbers may still change.

The gzip stream contains metadata, one JSON line per block and a completion
record. Each block has the raw block by hash, the original
`debug_executionWitness` response by number and the four field digests
from `debug_executionWitnessByBlockHash`. The exporter checks equality
before writing. Header order is significant. State, code and keys are
sorted as bytes for comparison, preserving duplicates. Each item in a
digest has an eight-byte big-endian length before its bytes. No byte strings
in the exported witness are edited. A capture or RPC response is limited
to 200 MB per record.

## Replay

Build the current `stateless` program with Cargo or Rattle. To confirm
chain membership, supply the hash of the last block from a trusted
source, such as its finalized execution payload. Without this independent
check the capture only establishes agreement with the selected RPC.

```sh
cargo build --release -p stateless
python3 tools/witness_regression.py replay window.jsonl.gz \
    --count 64 --last-hash "$LAST_HASH" --stateless target/release/stateless \
    --reverse --controls > report.json
```

For a private network set `--chain ID` on both commands and pass
`--genesis FILE` on replay. Without that file the verifier uses its
built-in mainnet configuration. The tool checks the network identity,
height, hash, parent hash, parent state root, post-state root, receipts
root and gas used. Transaction counts in the report come from the source
RPC. Counts of nodes include repeats across blocks.

For each replay a fresh `stateless --report FILE` process reads the raw
block and witness in a temporary directory. It receives no source database,
RPC endpoint or expected output. It uses the normal block execution checks
and also checks that each supplied state item is a complete encoded trie
node with no trailing disk positions. It identifies the parent root node
by its index when present. Normal text and guest modes remain available.

`--reverse` runs every block again with reversed state and code order.
`--controls` requires at least two blocks and a suitable stateful block.
On one block it removes the parent root node, substitutes a different
parent chain and adds a node with an eight-byte suffix, in separate copies.
The expected results are `unknown`, `wrong_parent` and `malformed`.
An execution rule failure is `invalid`. A missing historical state during
capture is `unavailable`.

Check the exit code and the top-level `ok` field. Any failure gives a
nonzero exit, including a missing footer or a failed control after
successful replays. Replay writes JSON to stdout and progress to stderr.
The Rattle proofs cover the compiled programs under the assumptions in
[SOUNDNESS.md](../SOUNDNESS.md). The Python driver, RPC data and functional
correctness of the comparison are outside those proofs.

## Isolated Engine and storage tests

```sh
python3 -B tools/test_witness_regression.py
cargo test --release -p stateless --test headers
cargo test --release -p node --test flat
cargo test --release -p client --test engine first_import_witnesses
```

The Engine test builds a local chain, saves block 64 and imports blocks
65 to 128 on two other clients. Each receives the payload for the first
time via `engine_newPayloadWithWitnessV5` on the test network. The test
checks the reported flat index status, compares the encoded witness with
both user RPC representations, restarts the clients and repeats the RPC
lookups in descending order. Set `CLIENT` to the absolute path of the
Rattle-built client to exercise that binary. The node test also compares
witnesses after the node falls back from an incorrect flat index.
No Engine request is sent to the capture endpoint.
