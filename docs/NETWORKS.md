# Testing with other clients

The official tests say whether one block is right. They don't say whether this client finds
others, gets their blocks, follows a change of the chain, or makes blocks that others accept.
For that there are two sets of tools that all client teams use: [hive](https://github.com/ethereum/hive),
and [ethereum-package](https://github.com/ethpandaops/ethereum-package) of ethPandaOps. This page has
how to use both with this client, and what came out.

| Question | What answers it | Takes |
|---|---|---|
| Does one block give the right result? | [The official tests](TESTS.md), and for each change `cargo test` | Minutes to 2 hours |
| Does it say the right things to one other node, or to a consensus client? | [Hive](#hive) | 2 to 20 minutes for a suite |
| Do others read a rule as this client does, if there are no tests yet? | [Random blocks](#random-blocks-for-other-clients) | 2 minutes for 10,000 blocks |
| Do several clients agree for hours, with all of them making blocks? | [A private network](#a-private-network) | 5 minutes to start |
| What happens when something breaks? | [Drills](#drills) in that network | Minutes each |
| Does it keep up with a network that others run? | [A public test network](TESTS.md#beside-a-consensus-client) | Days |

All of this needs Linux with Docker. 16 cores and 64 GB of memory are enough for six pairs of
clients.

## Hive

```sh
git clone https://github.com/ethereum/hive && (cd hive && go build .)
tools/hive/setup.sh hive bazel-bin/bin/client/client    # or target/release/client
cd hive
./hive --client eth-rattle --sim devp2p
./hive --client eth-rattle,go-ethereum --sim ethereum/sync
./hive --client eth-rattle --sim ethereum/rpc-compat
./hive --client eth-rattle --sim ethereum/engine
```

On 28 December 2026, with hive at 28abc34d and version 0.3.1 of the client, built with proofs:

| Suite | Passed | What it looks at |
|---|---|---|
| `devp2p` | 61 of 64 | Finding nodes (discovery v4 and v5), and what nodes say to each other (`eth`, `snap/1` and `snap/2`) |
| `ethereum/sync` | 12 of 12 | This client gets a chain from Geth and Geth from this client, by running all blocks and by getting a state |
| `ethereum/rpc-compat` | 471 of 471 | Answers to users, compared with recorded ones |
| `ethereum/engine` | 383 of 383 | What a consensus client says and asks, also with wrong blocks and changes of the chain |
| `ethereum/eels/consume-wirex`, tests of Bogota | 7,908 of 7,908 | Blocks that come from another node instead of the consensus client. 24 more are skipped: 22 chains of one block, and 2 that can't be sent between nodes. |

- The three of `devp2p` are two tests of discovery v5, `PingMultiIP` and `FindnodeWrongIP`, and the
  entry that stands for the whole group. They fail for Geth too on the machine that was used. Both
  send from a second address, and Linux there drops such packets (`rp_filter`).
- The tests of Bogota want the rules of hegota-devnet-0. Some don't show that in their first state,
  so tell the client, with a file `client.yaml` and `--client-file`:

  ```yaml
  - client: eth-rattle
    build_args: {hegota_devnet: "0"}
  ```

  ```sh
  ./hive --client eth-rattle --client-file client.yaml --sim ethereum/eels/consume-wirex \
      --sim.buildarg tag=hegota-devnet-0 --sim.parallelism 6 --client.checktimelimit 300s \
      --sim.limit '.*(7851|8141|8151|8483|fork_AmsterdamToBogotaAtTime15k).*' --sim.limit.exact=false
  ```

The first runs found faults that no other test had shown, though all official tests passed. Each one is
fixed, and has a test in this repository:

| What was wrong | Found by |
|---|---|
| A client that got the blocks it lacked stopped one before the newest, until the consensus client named that one again | `sync` |
| The descendants of an invalid block counted as "syncing" forever if they came from another node | `engine` |
| Among transactions with the same tip, the address decided which came first, and not the time | `engine` |
| The same transaction was asked of several nodes at once | `devp2p` |
| A network whose contracts for EIP-8483 come after its first block got the wrong version of Bogota | `consume-wirex` |
| An instruction that stops a transaction had a price in traces | `rpc-compat` |

## A private network

[`tools/devnet/network.yaml`](../tools/devnet/network.yaml) has six pairs of clients: this client
twice, Geth, Reth, Besu and Nethermind, with Lighthouse, Lodestar and Teku beside them. All have
validators, so all make blocks. A program fills these with transactions. It starts with the rules
of Amsterdam, and Bogota follows after 32 slots. It needs
[Kurtosis](https://docs.kurtosis.com/install).

```sh
tools/devnet/up.sh bazel-bin/bin/client/client    # about 5 minutes
python3 tools/devnet/look.py                      # do all agree, and who made which blocks?
kurtosis enclave rm -f rattle                     # the end
```

The package doesn't know this client yet. So `package.py` adds it to a copy of the package, under
its own name, `eth-rattle`, and `start.py` turns the package's options into those of this client.

The network comes with an explorer, [Dora](https://github.com/ethpandaops/dora). This shows its
address on the machine, which a browser there can open:

```sh
kurtosis port print rattle dora http
```

Its page "Execution clients" has the block that each node is at, and "Blocks" has the client that
made each one, in the column "Extra Data".

For the rules of [hegota-devnet-1](EIPS.md#hegota-devnet-1), the images in `network.yaml` have to end
in `hegota-devnet-1`, with ethrex's own in place of Geth's, and this has to come at the end:

```yaml
ethereum_genesis_generator_params:
  image: ethpandaops/ethereum-genesis-generator:6.2.15
```

[TESTS.md](TESTS.md#judged-by-other-clients) has what came out of that.

### With eth-cl-rattle

[eth-cl-rattle](https://github.com/alt-research/eth-cl-rattle) is a consensus client in Rattle.
[Its guide](https://github.com/alt-research/eth-cl-rattle/blob/main/docs/NETWORKS.md) says how to
make an image of it, with the name `eth-cl-rattle:hegota`. It also has two networks for
hegota-devnet-1: `hegota.yaml` with only these two clients, and `hegota-clients.yaml`, with others
beside them. With both repositories in one folder, this starts the second:

```sh
tools/devnet/up.sh bazel-bin/bin/client/client hegota ../eth-cl-rattle/devnet/hegota-clients.yaml
```

The package starts it as `ethlambda`, another consensus client that takes the same options. So
that's its name in the names of the containers.

**Stop Dora before post-quantum keys are registered** (EIP-8483). Its version of 22 December 2026
can't read a state with such keys, and asks the nodes for the same old states again and again.
[Its developers know](https://github.com/ethpandaops/dora/pull/980).

On that day, ten nodes ran for nearly five hours on one machine, with 64 validators each and the rules
of hegota-devnet-1. Four had this client, in a version from before it
[ran transactions ahead](TESTS.md#transactions-ahead-of-their-block), and four had eth-cl-rattle.
A program sent transactions all the time, and 14 validators got post-quantum keys. These are 9 epochs
with Dora, and 5 after it was stopped:

| Consensus client | Execution client | Blocks made | Sync messages | Blocks made, without Dora | Sync messages, without Dora |
|---|---|---|---|---|---|
| eth-cl-rattle | eth-rattle | 22 of 22 | 98% | 20 of 20 | 100% |
| eth-cl-rattle, with Teku's validators | eth-rattle | not running | | 19 of 19 | 100% |
| Lighthouse | eth-rattle | 40 of 40 | 98% | 20 of 20 | 100% |
| Nimbus | eth-rattle | 17 of 36 | 41% | 13 of 14 | 100% |
| eth-cl-rattle | ethrex | 22 of 22 | 98% | 6 of 6 | 100% |
| eth-cl-rattle, with Lighthouse's validators | Nethermind | 28 of 28 | 98% | 19 of 19 | 100% |
| ethlambda | ethrex | 31 of 31 | 98% | 16 of 16 | 100% |
| Prysm | Nethermind | 33 of 33 | 98% | 19 of 19 | 100% |
| Lodestar | Reth | 26 of 27 | 84% | 17 of 17 | 100% |
| Teku | Besu | 0 of 30 | 0% | 0 of 10 | 0% |

- Nimbus works out each old state that Dora asks for, and does nothing else meanwhile. So it began some
  slots up to 17 seconds late, and asked for its blocks too late. In 25 minutes with Dora, this client
  gave it 9 blocks, each within 28 ms, and one request has no answer in the recording. In the 45 minutes
  after that, nearly all without Dora, it gave 18 blocks within 26 ms, and no request was left open.
- Reth f5202ef crashed 42 times in 100 minutes (`SIGSEGV`), and no more in the 70 minutes after Dora
  was stopped. Whether Dora was the reason isn't known.
- Besu 15d54bf left the chain of the others at block 67, so Teku made no blocks.
- The machine was off for 54 minutes. All nodes went on from what they had saved, but Teku's validators
  only after the files `*.json.lock` beside their keys were gone.

### Drills

```sh
tools/devnet/swap.sh CLIENT el-2-eth-rattle-lighthouse    # another program in a running node
tools/devnet/split.sh 300                                 # two halves that can't reach each other
```

On 20 December 2026, this network ran for 100 minutes with the images of hegota-devnet-0. These are the
blocks up to number 459. No two clients had a different block after a drill was over.

| Made by | Blocks | Transactions | Million gas in each |
|---|---|---|---|
| Geth | 100 | 29,865 | 46.6 |
| This client, both nodes | 95 | 33,475 | 53.6 |
| Nethermind | 93 | 32,158 | 58.0 |
| Reth | 92 | 33,170 | 60.8 |
| Besu | 79 | 24,875 | 51.3 |

This client refused none of the others' blocks, and failed to make none of its own.

| What was done | What this client did |
|---|---|
| One node killed (`kill -9`), and started again after a minute | Was at the newest block as soon as Lighthouse talked to it again. Lighthouse waits up to 2 minutes before it tries, also with Nethermind. |
| One node cut from the network for 2 minutes | At the newest block 11 seconds later |
| A new pair of clients joins at block 217, with `--sync snap` | Had the state and the newest block after 39 seconds, with nodes of all five clients |
| Another program put into a running node | At the newest block after 8 and 10 seconds |
| Two halves for 5 minutes, with one of this client in each. Each half makes its own chain. | All six at the same block 26 seconds after that |
| Two halves for 4 minutes | Both were on the same chain again 15 seconds after that, with Geth, Reth and Nethermind. Besu stayed behind for 8 minutes: Teku couldn't get the blobs of the other half's blocks, until it was started again. |

## Random blocks for other clients

For a network whose official tests aren't out yet, others' programs are the best judges. The
client's own code makes blocks of random transactions here, and Reth, ethrex and Nethermind say
whether they are valid, each in Docker and without a consensus client:

```sh
cargo build --release --manifest-path tools/random_blocks/Cargo.toml
tools/random_blocks/target/release/random_blocks 1 400 10000 genesis.json out without-signed-frames
docker build -t eth-rattle:local tools/devnet    # with the client beside the Dockerfile
python3 tools/random_blocks/judge.py out --alone 1500
```

`genesis.json` is the file of a [private network](#a-private-network) with `bogotaTime` a few
seconds after its `timestamp`. The first number is the seed. The accounts of the first state are
of all kinds: with and without code, delegated, or with a key in their storage. The contracts use
what is new, such as APPROVE, HASCLAIM, VOUCH and SETSELFDELEGATE, in any order and often wrongly.
The transactions have frames, or are of type 2 or 4. With `--alone`, those that this client
leaves out go to all clients as well, so that it also shows if it refuses too much. That uses
`testing_buildBlockV1`, which is less strict than the check of a block: ethrex and Nethermind don't
look at the chain's number there, and Nethermind corrects a wrong parity of a signature. So a
difference there only counts if it is also one for a block with that transaction.

[TESTS.md](TESTS.md#hegota-devnet-1) has what came out for hegota-devnet-1.

The same program also looks for contradictions within this client. `--ways` runs each block in all
the ways that there are, `--chains` does that for chains of blocks on one state, and `--hostile` changes
bytes of blocks and witnesses. `--tests` writes blocks as official tests, for the `blocktest` of Geth or the
specs in Python. The [top of its source](../tools/random_blocks/src/main.rs) says what each one takes.

## Looking for the reason of a failure

- **An invalid block.** The folder `bad` in the data has the block, its access list and the reason.
  `debug_traceBlockByHash` here and at another client shows the first instruction that differs.
- **A node that falls behind.** The log names the blocks that it waits for, and says who left and
  why. [OPERATING.md](OPERATING.md#what-to-watch) has the numbers for Prometheus.
- **A suite of hive.** `hive/workspace/logs/eth-rattle` has the log of each client that was
  started, and `./hiveview --serve` shows the results.
- **Between the two clients of a pair.** With `snooper_params: {enabled: true}` in the network's
  file, the package puts a program between them that writes down each call.
