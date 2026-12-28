---
name: run-client
description: Run eth-rattle's client with the Engine API, by itself, on blocks of a test network, or beside a consensus client. Use when asked to start the eth-rattle client, join or replay a Hegotá test network, or try its JSON-RPC.
---

# Run the client

`client` is an execution client. A consensus client, or `tools/feed_payloads.py` in its
place, says which block is the newest. The others come from there too, or from other
execution clients.

## Before you start

- It is research that nobody has audited. Never use it with a validator that has real
  money, and tell the user so if they ask for that.
- It needs a genesis file in geth's format. Ask which network it is for. It runs all
  blocks from the first one, unless it has `--sync snap`. It keeps the headers of all blocks
  that it has in memory, so a long chain also needs `--history N`. It has followed Hoodi that
  way. Nobody has tried mainnet, whose state is several times as large.
- It knows all forks from Frontier to Bogota. It checks no proofs of work. Bogota's rules are
  those of hegota-devnet-0 or hegota-devnet-1. It chooses by the contracts
  in the genesis file. Later test networks may have other rules. `docs/EIPS.md` has the
  versions.

## Start it

```sh
cargo build --release
target/release/client --genesis genesis.json --data data    # or bazel-bin/bin/client/client
```

It prints the hash of the first block. Compare that with the network's before you go on.
It makes a secret in `data/jwt.hex`, unless `--jwt` names a file. Never print the secret.
`--engine` and `--rpc` change the addresses, which are 127.0.0.1:8551 and 127.0.0.1:8545.
Don't put either on a public address. Users can call the machine by an address or as
`localhost`. For any other name, such as that of a container, add `--hosts NAME,...`.

To keep it running on a server, see `docs/OPERATING.md`: what it needs, a service file, what to
watch, full disks and upgrades. Only one client can use a folder at a time.

`http://127.0.0.1:8545/metrics` has numbers for Prometheus: the newest block, the other nodes,
the blocks and gas that were run, and how long that took.

## Connect it to other nodes

```sh
target/release/client --genesis genesis.json --data data \
    --listen 0.0.0.0:30303 --peers enode://KEY@ADDRESS:PORT,enode://...
```

It then gets the blocks from them that the consensus client wants and it doesn't have, back
to the first one, and runs all of them. Networks publish the names of their first nodes, and
`--peers` takes any number of them, with commas between, also as records (`enr:...`).
`--listen` lets others connect to it, and `admin_nodeInfo` gives its own name. With both
options it also asks those first nodes for more, over UDP on the same port (discovery v4 and
v5). One name is enough, but among the nodes of all networks, the few of a test network take
minutes to find. So give it all names that you have. Some networks also have a list of nodes
in the domain name system (EIP-1459), and `--peers` takes the name of such a list too, with
hundreds of nodes within seconds. This one is for Hoodi:

```text
enrtree://AKA3AM6LPBYEUDMVNU3BSVQJ5AD45Y7YPOHJLEF6W26QOE4VTUDPE@all.hoodi.ethdisco.net
```

The client keeps the names of those that it has found in `data/nodes`, and
calls them first after a restart.

## Start from a recent state

```sh
target/release/client --genesis genesis.json --data data \
    --listen 0.0.0.0:30303 --peers enode://KEY@ADDRESS:PORT,enode://... --sync snap
```

With `--sync snap`, a client with a new folder gets the state after a block 64 before the
newest one from the others, and runs only the blocks after that. It still gets all blocks
from the first one on, or with `--history N` only `N` before that one, which a long chain
needs. Say so when you give results: it hasn't checked the older blocks itself, but trusts
the consensus client that they were valid. Every part of the state is checked against that
block's state root, so the other nodes don't have to be trusted.

- The others have to speak `snap/1` (geth, Nethermind and ethrex do, for example, and so does
  this client) and have the state of that block. If nobody has it, the client says so after 5
  minutes and tries again.
- It has no receipts, logs or states from before that block. `eth_capabilities` says where
  they start.
- If it stops before it has the whole state, start it with the same options. It goes on from
  where it was at most 10 minutes before. Without `--sync snap` it would run all blocks from
  the first one.
- The option changes nothing in a folder in which blocks have been run.

## Faster blocks with a large state

`--flat auto` keeps accounts and slots in a file of their own too, where each takes one read, if the
tries have 16 GB or more. `--flat on` does it for any size, and `--flat off` is the default. The client
makes the file after its first start with this and runs blocks meanwhile. That can take hours, and
[needs room](../../docs/OPERATING.md#a-flat-state).

## For tests only

`--testing on` lets users make any block the head, with `testing_buildBlockV1` and
`testing_commitBlockV1`. Never use it on a network that others use. `docs/NETWORKS.md` says how to run
hive, and a private network with other clients.

## Give it blocks

With a consensus client for the same network, give that the address `http://127.0.0.1:8551`
and the same secret file. If it syncs from a checkpoint, the client needs `--peers` for the
blocks before that.

Without one, from the beacon API of a node that has all blocks since Amsterdam:

```sh
python3 tools/feed_payloads.py --jwt data/jwt.hex --beacon URL --first 1 --last 2800
```

Without `--last` it goes on with each new block. If the client has `--peers`, a first slot
close to the newest one is enough, since it gets the blocks before that by itself. The
script checks no signatures and no votes, so the client then follows whatever that node
says. `--keep FOLDER` keeps the blocks for another run.

## What its lines mean

| Line | Meaning |
|---|---|
| `block N HASH is valid` | It follows from its parent by the rules. |
| `is invalid: REASON` | It breaks a rule, or eth-rattle has a bug, or the network has other rules. The block is in `data/bad`. |
| `waits for those before it` | Its parent isn't here. It asks other nodes for it, if there are any. Otherwise the consensus client has to send it. |
| `peer NAME … is at block N` | It is connected to another node. |
| `gets N blocks up to M from other nodes` | It catches up. |
| `gets the state after block N from other nodes` | With `--sync snap`. Then it says every 8 seconds how much has come. |
| `goes on with the state after block N` | The sync takes long, so it changes to a newer state. Nothing is lost. |
| `has the state after block N` | That state is complete. |
| `saved the state` | A restart goes on from here. It runs all later blocks again. |
| `makes a flat state`, `the flat state has N values` | With `--flat`. It is in use from the second line on. |
| `doesn't use the flat state any more: REASON` | All goes on with the tries, a bit slower. The next start makes a new one. |
| `copies what is still needed of the state` | Most of the files in `data/tries` is for old states. It makes new files without them while it goes on, which needs room for one more state and can take hours. |
| `uses the new files` | The old ones are gone. |

## What users can ask

| About | Methods |
|---|---|
| The chain | `eth_chainId`, `eth_blockNumber`, `eth_syncing`, `net_version`, `net_listening`, `net_peerCount`, `admin_nodeInfo`, `admin_peers`, `admin_addPeer` and `admin_prune` (to get rid of old states now), both only at the consensus client's address or with `--admin on`, `web3_clientVersion`, `web3_sha3`, `eth_config`, `eth_capabilities`, `rpc_modules` |
| Blocks | `eth_getBlockByNumber`, `eth_getBlockByHash`, `eth_getHeaderByNumber`, `eth_getHeaderByHash`, `eth_getBlockReceipts`, the counts of transactions and uncles, the uncles, `debug_getRawHeader`, `debug_getRawBlock`, `debug_getRawReceipts`, `debug_getBadBlocks`. Since Amsterdam also `eth_getBlockAccessList` and `debug_getRawBlockAccessList` |
| Witnesses | `debug_executionWitness` and `debug_executionWitnessByBlockHash`, in geth's form, for `stateless` |
| Transactions | `eth_getTransactionByHash`, by block and index, `eth_getTransactionReceipt`, `eth_getRawTransactionByHash`, also by block and index, `debug_getRawTransaction`, `eth_fillTransaction`, `eth_sendRawTransaction`, `eth_sendRawTransactionSync` |
| Logs | `eth_getLogs`, over up to 20,000 blocks and with up to 10,000 logs |
| News | `eth_newBlockFilter`, `eth_newPendingTransactionFilter`, `eth_newFilter`, `eth_getFilterChanges`, `eth_getFilterLogs`, `eth_uninstallFilter`; over a WebSocket also `eth_subscribe` to `newHeads`, `logs`, `newPendingTransactions`, `transactionReceipts` and `syncing`, and `eth_unsubscribe` |
| The pool | `txpool_status`, `txpool_content`, `txpool_contentFrom`, `txpool_inspect` |
| Accounts | `eth_getBalance`, `eth_getTransactionCount` (also `pending`), `eth_getCode`, `eth_getStorageAt`, `eth_getStorageValues`, `eth_getProof`, `eth_accounts` |
| Calls | `eth_call`, `eth_estimateGas`, `eth_createAccessList` and `eth_simulateV1`, also with changes of the state and of the block, and with up to 50 million gas |
| Traces | `debug_traceCall`, `debug_traceTransaction`, `debug_traceBlockByNumber`, `debug_traceBlockByHash`, step by step or with `callTracer`, `flatCallTracer`, `prestateTracer`, `4byteTracer`, `noopTracer` or `muxTracer`, up to 256 MiB |
| Traces in the form of Parity's client | `trace_block`, `trace_transaction`, `trace_get`, `trace_filter` over up to 1,000 blocks, `trace_call`, `trace_callMany`, `trace_rawTransaction`, `trace_replayTransaction`, `trace_replayBlockTransactions`, with `trace`, `stateDiff` and `vmTrace` |
| Fees | `eth_gasPrice`, `eth_maxPriorityFeePerGas`, `eth_feeHistory`, `eth_baseFee`, `eth_blobBaseFee` |

- Accounts, calls, traces and witnesses work for the newest 256 blocks or more, since older
  states aren't kept.
- One answer may take 5 seconds. A user's question stops when the consensus client needs the
  node, and starts again after that.
- A WebSocket is at the same address as HTTP (`ws://127.0.0.1:8545`). Pages in a browser
  can't open one.
- A filter sees what happens after it was made. If nobody asks for a long time, it can go.
- A transaction that is sent here only gets into blocks that this client makes itself. One
  with blobs has to bring them, since Osaka with proofs of their cells (EIP-7594).

## What to say

Give the number of blocks that were valid, the last slot, and which build ran. If a block of
the network is invalid here, keep it and its reason, and report it.
