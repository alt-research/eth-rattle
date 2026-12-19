---
name: run-client
description: Run eth-rattle's client with the Engine API, by itself, on blocks of a test network, or beside a consensus client. Use when asked to start the eth-rattle client, join or replay a Hegotá test network, or try its JSON-RPC.
---

# Run the client

`client` is an execution client without a network of its own. A consensus client, or
`tools/feed_payloads.py` in its place, has to hand it every block.

## Before you start

- It is research that nobody has audited. Never use it with a validator that has real
  money, and tell the user so if they ask for that.
- It needs a genesis file in geth's format. Ask which network it is for. The state is kept
  in memory, so mainnet is out of reach.
- It knows the forks from Paris to Bogota. Bogota's rules are those of hegota-devnet-0, or
  those planned for hegota-devnet-1. It chooses by the contracts in the genesis file. Later
  test networks may have other rules. `docs/EIPS.md` has the versions.

## Start it

```sh
cargo build --release
target/release/client --genesis genesis.json --data data    # or bazel-bin/bin/client/client
```

It prints the hash of the first block. Compare that with the network's before you go on.
It makes a secret in `data/jwt.hex`, unless `--jwt` names a file. Never print the secret.
`--engine` and `--rpc` change the addresses, which are 127.0.0.1:8551 and 127.0.0.1:8545.
Don't put either on a public address.

## Give it blocks

With a consensus client for the same network, give that the address `http://127.0.0.1:8551`
and the same secret file, and have it sync from the first block. Blocks before a checkpoint
would be missing here, and nothing could fetch them.

Without one, from the beacon API of a node that has all blocks since Amsterdam:

```sh
python3 tools/feed_payloads.py --jwt data/jwt.hex --beacon URL --first 1 --last 2800
```

Without `--last` it goes on with each new block. It checks no signatures and no votes, so the
client then follows whatever that node says. `--keep FOLDER` keeps the blocks for another
run.

## What its lines mean

| Line | Meaning |
|---|---|
| `block N HASH is valid` | It follows from its parent by the rules. |
| `is invalid: REASON` | It breaks a rule, or eth-rattle has a bug, or the network has other rules. |
| `waits for those before it` | Its parent isn't here. The consensus client has to send it. |
| `saved the state` | A restart goes on from here. It runs all later blocks again. |

## What users can ask

`eth_chainId`, `eth_blockNumber`, `eth_syncing`, `eth_getBlockByNumber`,
`eth_getBlockByHash`, `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`,
`eth_getStorageAt`, `eth_sendRawTransaction`, `net_version`, `net_listening`,
`net_peerCount` and `web3_clientVersion`. There are no receipts, logs or `eth_call`. A
transaction that is sent here only gets into blocks that this client makes itself. One with
blobs has to bring them, since Osaka with proofs of their cells (EIP-7594).

## What to say

Give the number of blocks that were valid, the last slot, and which build ran. If a block of
the network is invalid here, keep it and its reason, and report it.
