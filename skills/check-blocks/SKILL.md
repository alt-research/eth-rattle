---
name: check-blocks
description: Check recent Ethereum mainnet blocks with eth-rattle, an independent execution core. Use when asked to verify, double-check or re-execute a mainnet block, to get a second opinion on a client's result, or to test a node's debug_executionWitness.
---

# Check blocks of mainnet

eth-rattle runs a block on the part of the state that it needs, and compares the result
with the block's header. Everything from the node is checked by hash.

## Before you start

- Work in a checkout of eth-rattle. If there is none, ask where to put one, then run
  `git clone https://github.com/alt-research/eth-rattle.git`.
- You need stable Rust, Python 3, `curl`, and the URL of a node with `debug_getRawBlock` and
  geth's `debug_executionWitness`. Ask the user for it. If they have none, offer to look
  for a public one, and say that its owner sees which blocks they ask for. A URL can hold
  a key, so don't repeat it in your answer.
- Nodes keep the state for about the last 100 blocks. For an older block, say that it
  needs an archive node that still makes witnesses.

## Steps

```sh
cargo build --release
python3 tools/fetch_blocks.py URL blocks 5            # the next 5 from 90 blocks back
python3 tools/fetch_blocks.py URL blocks 1 26664417   # or one block by its number
target/release/stateless blocks/*.json | python3 tools/compare_hashes.py OTHER_URL
```

For blocks of a test network, give its genesis file: `stateless --genesis genesis.json
blocks/*.json`. The URL can also be this repository's own client (see
[run-client](../run-client/SKILL.md)), which keeps the states of the last 256 blocks.

A node without `debug_executionWitness` will do for networks with Amsterdam, if it has
`eth_getBlockAccessList`, `eth_getProof` and `eth_getRawTransactionByHash`:
`python3 tools/build_witnesses.py URL blocks 5`.

`OTHER_URL` should be another provider's node, and any node will do. Without this step a
block is only known to follow from its parent, and not to be in the real chain.

## What the results mean

| Output | Meaning |
|---|---|
| `N HASH is valid, with G gas` | It follows from its parent by the rules. |
| `isn't valid: ERROR` | It breaks a rule, or eth-rattle has a bug, or it is from a fork after Amsterdam, whose rules eth-rattle only has for test networks. |
| `can't be checked: it lacks ..` | The witness is incomplete. This says nothing about the block. |
| `can't be checked: it has a bad node` | The witness is damaged. |
| `.. here, but .. there` | The two nodes disagree. Check the number with a third one. |

If a block from the real chain isn't valid, that is worth a report. Keep its file, try it
with another client, and open an issue with the number and the error.

## What to say

Give the numbers of blocks that were valid, not valid and not checked, and whether the
hashes agreed. A program that Cargo built has no proof, so don't call the result proved.
eth-rattle is unaudited research, so don't present it as the last word either.
