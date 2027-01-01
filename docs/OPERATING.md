# Running the client for a long time

For whoever keeps `client` running on a server. [`skills/run-client`](../skills/run-client/SKILL.md)
says how to start it and what its options mean, and [TESTS.md](TESTS.md) what it was tried with.

It is still research: nobody outside has audited it, it has followed mainnet for three days at most, and
nobody has made blocks with it for a live network. Don't let a validator with real money depend on it.

## What it needs

| | Hoodi, measured | Remarks |
|---|---|---|
| Processor | x86-64-v3, so from about 2013 on | The proved program runs on no older one. It uses all cores that it finds. |
| Memory | 0.5 to 1.3 GB | Leave room for more: waiting transactions, blobs and blocks may take 1.2 GB, the index of transactions 0.5 GB, and large questions of users some more. The system uses free memory to keep files in, which makes blocks faster. |
| Disk | 55 to 81 GB | It grows by what blocks change until the old states are removed. **Keep twice the size free**, see below. An SSD, since the state is read in small pieces all over the files. |
| Blocks | 16 kB each on average, so about 0.1 GB a day | They are never removed. |

Mainnet's state is several times as large: [513 GB of files](TESTS.md#mainnet). There, the client needs
much more memory too. Version 0.3.0 with a flat state had 9 GB one hour after it had caught up, and
10 GB a day later. It still went up by 1 to 2 GB a day, and we don't know yet where that ends. So use a
machine with at least 32 GB, watch `memory_bytes`, and start the client again if it takes too much.

## A flat state

With `--flat auto`, accounts and slots are also in a file of their own, `flat/base-N`, where each takes
one read instead of one for each level of a trie. [This makes blocks faster](TESTS.md#a-flat-state) if
the state is larger than the memory. Below 16 GB of tries nothing happens, since they are in memory
soon. `--flat on` makes the file for a state of any size.

- **Making it.** The client reads the whole state once after the first start with this option, and
  runs blocks meanwhile. If it is stopped before `the flat state has N values`, it begins again. Until then
  blocks take longer, on mainnet's state about twice as long.
- **Room.** Hoodi's state of 65 GB, with 341 million values, needs 15 GB more, and 25 GB while the file is
  made. For mainnet it is 87 GB, and 165 GB meanwhile. If there isn't enough, the client says so,
  removes what it has made of it, and goes on without it.
- **More room now and then.** What blocks change goes to the same file. Once that is too full, after the
  state has grown by about a third, all of it goes to a larger file, and the old one is removed after that. So
  as much room as for the file itself has to be free then too.
- **Starts without the option** remove the file. A flat state that has missed blocks is of no use.
- **It is never needed.** The tries stay complete, and roots, proofs and what other nodes get come
  only from them. If a block isn't valid with the flat state, it is run again without it before anybody
  hears that. If it is valid then, the client says so and doesn't use the flat state any more.
- **When it is given up.** `doesn't use the flat state any more: REASON` says why, for example that the disk is
  full, or that the chain has left the block whose state was saved last. Its files are gone then, and all goes on
  with the tries. The next start makes a new one.

`eth_rattle_flat_state` is 2 while it is in use, 1 while it is being made, and 0 without one.

## As a service

A file for systemd, `/etc/systemd/system/eth-rattle.service`, with your own paths and names:

```ini
[Unit]
Description=eth-rattle
Wants=network-online.target
After=network-online.target

[Service]
User=eth-rattle
ExecStart=/usr/local/bin/eth-rattle-client \
    --genesis /etc/eth-rattle/genesis.json --data /var/lib/eth-rattle \
    --listen 0.0.0.0:30303 --peers enode://KEY@ADDRESS:PORT,... \
    --sync snap --history 1024 --flat auto
Restart=always
RestartSec=2
LimitNOFILE=16384
StateDirectory=eth-rattle
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

- There is nothing to do before it stops. It may be killed at any moment, and so the signal of
  systemd is enough. After a start it runs again the blocks since the last saved state, which
  are at most a few minutes old.
- `Restart` is needed. If one thread stops in the middle of a change, the whole program ends
  rather than go on with what is half done.
- The consensus client needs the same secret, which is in `/var/lib/eth-rattle/jwt.hex`. Give it
  read access to that file only, or name another file with `--jwt`. If the file is ever empty, the
  client makes a new secret and says so. Then start the consensus client again too.
- The log goes to the journal. If it can't be written, the client goes on without it.

Open the port of `--listen` to everybody, for TCP and UDP. Keep the two others, 8551 and 8545, on
the machine itself: the first lets whoever has the secret choose the chain, and the second needs
no secret at all. If others should be able to ask your node, put a server before 8545 that limits how
much each can ask.

The client has limits of its own for one question, so that a few users can't take all of its memory:

- A search for logs ends with an error after 10,000 logs, or after 32 MiB of them as text. The second limit
  doesn't hold for a single block, so that users can always get what its logs have.
- A list of requests gets an error once its answers have 64 MB. If its sender hangs up, the rest doesn't run.
- All long answers together may take 1 GiB until they have been sent. Then others get an error.

Two methods change what the node does for everybody: `admin_addPeer` names another node to call, and
`admin_prune` has old states removed. They are at 8551, for whoever has the secret. `--admin on` also
lets users call them, at 8545. Version 0.3.0 and older ones always do, so keep 8545 closed there.

With `--listen 0.0.0.0:30303`, the client learns its address from other nodes. Until then its
node record omits the address and ports. Some discovery-only seeds require a UDP endpoint
in the first discovery v5 handshake. For a seed named with TCP port zero that has no record
yet, the client sends an earlier record with the unspecified address, the bound UDP port and
no TCP port. Behind a router or in a container, use `--public 203.0.113.5` or
`--public 203.0.113.5:30304` to give the address and port that others can reach.

## What to watch

`http://127.0.0.1:8545/metrics` has numbers for Prometheus. Their names begin with `eth_rattle_`.
[`tools/monitoring`](../tools/monitoring) has a file to start Prometheus with, and alerts for most of
the signs below. `promtool test rules alerts_test.yaml` checks those.

With `--sync snap`, `head_block` can stay at zero while the state is coming in. Check
`snap_phase`: 1 while getting account ranges, 2 while filling in what is missing, 0 outside
that work. **Neither 0 nor a `snap_account_progress_ratio` of 1 means the client is ready.**
The ratio estimates the fraction of the account hash space covered, in steps of 0.01.
It includes ranges saved before a restart, not the work still needed to heal the state
or run blocks.

`snap_accounts`, `snap_storage_slots` and `snap_trie_nodes` count accounts, storage slots
and extra trie nodes or codes received in this attempt, not unique items on disk.
`snap_last_progress_timestamp_seconds` is the Unix time of the last useful answer, or 0
before the first. These gauges update with the progress log (about every eight seconds)
and at phase changes. They keep the last sample when the attempt ends, even on failure,
and reset on a new attempt or process restart.

| Sign | What it means |
|---|---|
| `head_block` stays the same for a minute | Check `snap_phase` first. Otherwise the consensus client says nothing, or a block is missing. `highest_block` shows whether others are ahead. |
| `invalid_blocks_total` grows | On a public network this is most likely a bug here. Keep the folder and the log, and please [report it](../SECURITY.md). The folder `bad` in the data has the last 100 such blocks with the reasons, and `debug_getBadBlocks` gives some of them. |
| `block_seconds` grows | Blocks take longer to run. The consensus client needs them within a few seconds, so the buckets over 2 seconds should stay empty. The log has the gas and the time of each block. |
| `reorgs_total` grows quickly | Other nodes disagree about the newest block, or this one gets blocks late. |
| `memory_bytes` grows for days | On Hoodi and smaller networks it should level off within hours. On mainnet [it doesn't yet](#what-it-needs). |
| `failed_builds_total` grows | The client couldn't make a block for a validator. It gives an older or an empty one instead. The log says why, and it is a bug here. |
| `saved_block` stays far behind `head_block` | The state can't be written. The log says why. |
| `peers` is 0 for some minutes | The port is closed, or none of the names in `--peers` answers. |
| Less free space than `tries` takes | The old states can't be removed. |

## When the disk is full

No block is called invalid for that reason. The client answers the consensus client with an error
or `SYNCING`, writes the reason to the log, and tries again every 10 seconds. Once there is room
again, it goes on by itself, without a restart.

Old states are removed by copying what is still needed to new files while blocks go on. So there
has to be room for one more state. If there isn't, the new files are removed, and it tries again
an hour later. [`admin_prune`](#as-a-service) starts this now. How long that takes depends on the disk: with 40 threads
instead of the usual 8, Hoodi's state took 15 minutes and mainnet's 1 hour and 55 minutes.

That is with enough memory for the files. The copy reads the state in the order of its tries, so on
a disk with slow random reads and little memory it can take more than a day. Use an SSD.

## Copies, moves and upgrades

- **Copying the folder.** Stop the client first. A copy of files that change is worthless. Copy `flat` together
  with `tries`, or leave it out: the client makes it again if it doesn't fit.
- **What is in there.** `blocks` has the blocks, `tries` the state, `flat` the flat state if there is
  one, `nodes` the names of other nodes, `bad` the blocks that weren't valid, `jwt.hex` the secret,
  `nodekey.hex` the key that makes up the node's own name, and `lock` nothing. Two clients with the same
  `nodekey.hex` get in each other's way.
- **Only one client for one folder.** A second one ends with `another client uses this folder`.
  The lock goes away with the process, also after a crash, and so never has to be removed.
- **Another version.** Stop the client, put the new program in the place of the old one, and start it.
  Newer versions read the files of older ones. The other way around doesn't always work, so keep a copy
  of the folder if you may want to go back. Version 3 of the files [makes the table
  smaller](TESTS.md#a-smaller-table), and in version 4 [nodes say where others
  are](TESTS.md#one-read-for-each-node). Older versions refuse a folder that a newer one has written to.
  Blocks from before are read as they are, so [searches for logs](TESTS.md#answers-to-users) take longer
  there, and new ones [are packed](TESTS.md#packed-blocks). For this, the files `blocks` and `index`
  move into a folder `blocks`, so version 0.1.0 and older ones stop with `Is a directory` before they
  change anything.
- **Files from before version 4.** They work as before, but only nodes that are written from now on
  save a read. `admin_prune` copies the whole state, and after that all nodes do. They are also [next to
  those below them](TESTS.md#nodes-next-to-those-below-them) then. The state takes about 5% more room.
- **A new fork.** The genesis file says when forks start. Get the new file of the network and
  a version that knows the fork, before it starts.

## Offline inspection

Stop the client or use a consistent snapshot including the existing `lock` file.
Run the checker before restarting if you need to preserve a torn tail for inspection.

```sh
client check-db --genesis GENESIS.json --data FOLDER
```

The checker opens files for reading and tries to take the existing lock. It exits
before starting the node or opening network services. It never runs recovery or
completes a move from `blocks.new`. A missing lock, a live writer, a migration in
progress or an inconsistent record gives exit status 1. Keep a copy for diagnosis.

The checker reads state headers v1 through v4. It checks the table length against
the bucket count and walks the framing of merged and pending pieces. Snap progress
is reported as a byte count. It leaves the bytes uninterpreted.

It recognizes the old `blocks` and `index` files and the current `blocks/all` and
`blocks/index` layout. It doesn't look at `blocks/head`, which names the block that
was chosen last. A start without that file, or with a damaged one, takes the last
block. Both packed and unpacked records can occur in the same file. It checks
genesis and saved block identity, the block headers against the index, record
extents, stored checksums where present and lengths after Snappy expansion. It reads
one record at a time. An index payload over 16 MiB, a block over 1 GiB or a packed
part requiring over 1 GiB is refused.

For a packed block with N transactions, the fourth part can be empty, contain
20N bytes of sender addresses, 32N bytes of transaction hashes, or both arrays
in that order. The checker counts transactions in the block and compares their
fork-specific hashes with the index prefixes and any hashes in that part.
The default mode never opens the optional `flat` directory.

In the default mode, exit status 0 means the structural checks passed. The
report counts records without checksums. Merged pieces can outnumber live slots
because copying can put the same node near multiple parents. This mode checks
the lower bound on that count and leaves the identity of copies to deep mode.

### Deep inspection

```sh
client check-db --deep --genesis GENESIS.json --data FOLDER
```

This uses the same lock and adds four checks to the structural scan.

1. The checker reads every slot in the table named by the head. It verifies
   empty slots, probe paths including wraparound, exact merged piece boundaries,
   sizes, key prefixes, unique locations and the live count. Extra merged
   copies need an indexed record with the same full hash. Entries from an
   older crash beyond the committed end are counted separately. The pending
   log supplies a separate in-memory index, as on restart. Old tables and
   temporary runs never contribute to a lookup.
2. Every piece is checked against its content hash. A trie node can carry a
   suffix of positions outside its logical hash. Code can resemble a node
   or carry bytes resembling positions. For each nonzero hint the checker
   verifies the position, size and full target hash. A stale hint can fall
   back to an indexed copy. Even at the correct offset, a hint with the
   wrong length counts as stale. The checker reports these separately and
   follows the complete indexed copy, as in the reader fixed by #54.
   Earlier clients may still return truncated or padded bytes. An invalid
   table slot, a read error or a missing required target fails the check.
3. The block named by the head supplies the required state root, even if
   newer blocks are in the index. Following parent hashes over at most 256
   executed ancestors, the checker also walks each older root still present.
   It verifies account and storage paths, including inline children, and
   contract code. Shared pieces contribute once to the union of visited
   pieces. Counts of leaves describe traversed data, not a balance or a
   count of unique addresses.
4. If `flat/head` exists, the checker selects the base and walks committed
   logs back from the **saved** state root. It observes the in-progress
   merge marker, applies the newest change for each key, and accounts for
   deletions. It validates base pages and filter checksums, then compares
   the flat encoding of every account and nonzero storage slot with the
   corresponding trie value. This second walk follows shared storage once
   per account. The effective entry count also catches surplus keys. It
   stops at the first discrepancy. Older roots have no such comparison.

Exit status 1 covers missing required state, unavailable files and integrity
errors. Snap progress also gives status 1 in deep mode because completeness
cannot be established. The default mode can still inspect the framing.
A missing ancestor root alone cannot distinguish pruning from loss, so it
appears as absent. A missing descendant below a retained root fails the check.
Extra stale slots, stale hints outside required paths and pieces outside the
walk are reported and left in place. A successful deep scan does not establish
that every historical root was retained.

Allow time for a second block index pass on non-genesis states, full hashing
and random reads. Budget about one bit per 16 bytes of the pieces file for
record starts and another bitmap during table checking, plus 16 bytes per
pending record, two bytes per physical piece for traversal and buffer space.
The checker can consume substantial memory on a large database.

Flat checks require additional space for the log overlay, a log file being
decoded and the distinct keys in a run of overflow pages. A single log
over 1 GiB or an incomplete record fails inspection. A complete record
ahead of the saved root is allowed. Inspection never repairs a torn tail,
removes old generations, creates a writer or calls startup recovery.

Neither mode verifies sender identities or block execution. Keep older
binaries away from folders a newer client has written.
See [SOUNDNESS.md](../SOUNDNESS.md#disk-layout) for the proof boundary.

### Machine-readable inspection

```sh
client check-db --json --genesis GENESIS.json --data FOLDER
client check-db --deep --json --genesis GENESIS.json --data FOLDER
```

With `--json` the client writes exactly one JSON object on stdout, including
on errors. Exit codes are 0 for success, 1 for a failed inspection and 2 for
invalid arguments. The report has `schema_version: 1`, `mode` (`basic` or
`deep`), a boolean `ok` and an `error` which is null or contains `stage` and
`message`. A null section means it did not complete. Earlier results remain
available after a later failure.

| Section | Contents |
|---|---|
| `structure` | Block and piece counts, saved block hash, state root and Snap progress length |
| `table` | Total, live and stale slots, copies and pending records |
| `hints` | Nonzero, stale, wrong-length, recovered and unresolved hints. The first stale position is a decimal string to preserve all 64 bits |
| `state` | Reachable, absent and unknown ancestors and counts for the union of visited pieces |
| `flat` | Status and, when comparable, base and log generation, effective entry count, matched accounts and slots, and the first difference |

Check `flat.status` before relying on a comparison. Only `match` means the
saved trie and flat entries were compared successfully.

| Status | Meaning |
|---|---|
| `not_checked` | Basic mode or an earlier step stopped the inspection |
| `absent`, `no_head` | Optional index absent or no generation published. The trie checks can still pass |
| `stale` | The selected history cannot supply the saved root. No values were compared |
| `error` | Corrupt or unreadable data, or a failed walk |
| `mismatch` | Missing key, different value or different live entry count. Counts refer to matches before the first difference |
| `match` | All account and storage keys, values and the live count agree at the saved root |

## After a crash

[These](TESTS.md#when-something-goes-wrong) were tried: a kill, a full disk, a machine that went away
in the middle of its shutdown, and what is on a disk after its power is cut. At the start, the client
checks the newest blocks and drops those that never got to the disk as a whole. It then gets them again from
the consensus client or from other nodes. If the state itself is damaged, which a broken disk
could do, nothing finds that before it is read. Then remove the folder, but keep `jwt.hex` and
`nodekey.hex`, and start again with `--sync snap`.
