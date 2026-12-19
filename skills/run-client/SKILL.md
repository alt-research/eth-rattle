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
  blocks from the first one, so mainnet is out of reach.
- It knows all forks from Frontier to Bogota. It checks no proofs of work. Bogota's rules are
  those of hegota-devnet-0, or those planned for hegota-devnet-1. It chooses by the contracts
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

`http://127.0.0.1:8545/metrics` has numbers for Prometheus: the newest block, the other nodes,
the blocks and gas that were run, and how long that took.

## Connect it to other nodes

```sh
target/release/client --genesis genesis.json --data data \
    --listen 0.0.0.0:30303 --peers enode://KEY@ADDRESS:PORT,enode://...
```

It then gets the blocks from them that the consensus client wants and it doesn't have, back
to the first one, and runs all of them. Networks publish the names of their first nodes, and
`--peers` takes any number of them, with commas between. `--listen` lets others connect to
it, and `admin_nodeInfo` gives its own name. With both options it also asks those first
nodes for more, over UDP on the same port (discovery v4 and v5). One name is enough, but
among the nodes of all networks, the few of a test network take minutes to find. So give it
all names that you have.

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
| `is invalid: REASON` | It breaks a rule, or eth-rattle has a bug, or the network has other rules. |
| `waits for those before it` | Its parent isn't here. The consensus client has to send it. |
| `peer NAME … is at block N` | It is connected to another node. |
| `gets N blocks up to M from other nodes` | It catches up. |
| `saved the state` | A restart goes on from here. It runs all later blocks again. |

## What users can ask

| About | Methods |
|---|---|
| The chain | `eth_chainId`, `eth_blockNumber`, `eth_syncing`, `net_version`, `net_listening`, `net_peerCount`, `admin_nodeInfo`, `admin_peers`, `admin_addPeer`, `web3_clientVersion`, `web3_sha3`, `eth_config`, `eth_capabilities`, `rpc_modules` |
| Blocks | `eth_getBlockByNumber`, `eth_getBlockByHash`, `eth_getHeaderByNumber`, `eth_getHeaderByHash`, `eth_getBlockReceipts`, the counts of transactions and uncles, the uncles, `debug_getRawHeader`, `debug_getRawBlock`, `debug_getRawReceipts`, `debug_getBadBlocks`. Since Amsterdam also `eth_getBlockAccessList` and `debug_getRawBlockAccessList` |
| Witnesses | `debug_executionWitness` and `debug_executionWitnessByBlockHash`, in geth's form, for `stateless` |
| Transactions | `eth_getTransactionByHash`, by block and index, `eth_getTransactionReceipt`, `eth_getRawTransactionByHash`, also by block and index, `debug_getRawTransaction`, `eth_fillTransaction`, `eth_sendRawTransaction`, `eth_sendRawTransactionSync` |
| Logs | `eth_getLogs`, over up to 20,000 blocks and with up to 10,000 logs |
| News | `eth_newBlockFilter`, `eth_newPendingTransactionFilter`, `eth_newFilter`, `eth_getFilterChanges`, `eth_getFilterLogs`, `eth_uninstallFilter`; over a WebSocket also `eth_subscribe` to `newHeads`, `logs` and `newPendingTransactions`, and `eth_unsubscribe` |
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
