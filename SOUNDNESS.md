# Formal verification in eth-rattle: scope, assumptions, risks

This page says what the proofs are about, what they take for granted, and where
they could mislead you. Its outline follows
[mlkem-native's](https://github.com/pq-code-package/mlkem-native/blob/main/SOUNDNESS.md).

If you find a way to get a false proof, please report it as
[SECURITY.md](SECURITY.md) says.

## Overview

What you would like to know is: *this program accepts exactly the blocks that
Ethereum does, whatever it is given.* What is proved is much less: *no run of this
executable has undefined behavior.* Three gaps lie between the two.

```
   What you want                                  What is proved about it
  ┌──────────────────────────┐      Gap A       ┌──────────────────────────┐
  │ It follows Ethereum's    │<· · · · · · · · >│ It has no undefined      │
  │ rules, and can't be      │  Is this what    │ behavior                 │
  │ crashed or fooled        │  you wanted?     │                          │
  └──────────────────────────┘                  └────────────▲─────────────┘
                                                             │ Gap C
                                                             │ Can the proof
                                                             │ be wrong?
  ┌──────────────────────────┐      Gap B       ┌────────────┴─────────────┐
  │ The executable, on your  │<· · · · · · · · >│ A model of the program,  │
  │ processor and Linux      │  Does it behave  │ of x86-64 and of Linux   │
  │                          │  like this?      │                          │
  └──────────────────────────┘                  └──────────────────────────┘
```

## Gap A: is this what you wanted?

### What is covered

Every crate, and every line of the four programs `bin/stateless`, `bin/import`,
`bin/client` and `tests/conformance`, with the parts of Rattle's library that they use. There are no
unproved modules, no axioms, no foreign code and no `unsafe`. You can check that:

```bash
grep -rnE "proved|axioms|cc_deps" --include=BUILD.bazel bin crates tests
grep -rnE "unsafe|extern" --include='*.rs' bin crates tests
```

Both print nothing.

### Disk layout

The [pure layout functions](crates/disk/src/layout.rt) have total contracts over
[bytes and natural numbers](crates/disk/specs/Lib.antt). The
[header lemmas](crates/disk/proofs/Lib.antt) cover the v4 field and label
round trip and decoding the v1, v2 and v3 representations under their stated
word and offset bounds. Table length has a separate validity check and an upper
bound of 2^52 bytes. A successful piece step advances within the supplied limit.
Before publishing or recovering a pieces file, `recovery_end` accepts an
aligned index boundary and committed end only when they fit the file. Its
total contract proves the exact predicate and bounds the retained end
between the indexed prefix and the available bytes. `spare` builds on it
before a commit publishes an extent, and says whether to cut the file
back; see [Publishing a commit](#publishing-a-commit).
Record extents must start at the expected offset and fit their limit. For a
transaction count N up to 2^30, the extras length predicate accepts exactly 0,
20N, 32N or 52N bytes. The contract covers this length calculation. Counting
transactions and checking their hashes are separate operations.

The writer and the recovery scan use the same `position` function.
The upper 40 bits hold the start in 16-byte steps and the lower 24 the
payload length. The start must be nonzero, aligned and below 16 TiB.
The last piece can still end beyond that boundary. The contracts and
[lemmas](crates/disk/proofs/Lib.antt) prove that each accepted position
recovers both inputs uniquely, that its complete piece passes the range
check and that the encoded length and name pass the prefix check.

Four total contracts support deep inspection. `fits_piece` checks a committed
prefix and payload against an end offset using unbounded addition in its
specification. `hint_start` decodes a packed position and proves that an accepted
prefix starts at or after byte 16 and ends inside the committed file.
`hint_length` compares the low 24 bits of the position with the full
32-bit stored size.
`probe_reaches` checks the circular distance from a key's home bucket against
the supplied number of preceding full buckets. The proof assumes the inputs
to these predicates. It does not establish how a scan computed the run length,
that the target is a real record boundary, that all required trie edges
exist, or that the flat index and trie agree. The latter is a runtime
comparison against the saved root.

### Rebuilding the unmerged index

Both recovery and [offline inspection](docs/OPERATING.md#offline-inspection)
scan the committed tail. The [contracts](crates/disk/src/layout.rt) check
which 36-byte prefix fits in a window. On success, `scan_one` advances
to the next aligned boundary and, if requested, appends exactly the slot
for this record. Rejection changes neither the cursor nor the slot list.

[The tail lemmas](crates/disk/proofs/Tail.antt) compose these steps over
the prefixes observed at successive cursors. For a valid contiguous
sequence from the indexed boundary to the committed end, `rebuild`
returns one slot per physical occurrence in file order. It ignores
anything beyond that end. `reject` and `torn` rule out accepting just a
valid prefix of an incomplete scan. Given a permutation from sorting,
`indexed` preserves the multiplicity of every key and position pair.
The key uses only eight bytes of the name. Lookup still has to check
the full name.

These results assume faithful reads at the specified offsets and a
sort that permutes its input. They do not prove file selection, the
I/O loop, the sort implementation, RLP extraction,
absence of writes or crash durability. The label is opaque here.

### Finding a piece

The in-memory [lower bound](crates/disk/src/layout.rt) keeps the cut
inside the search interval. The interval shrinks on each iteration.
[Lookup.partition](crates/disk/proofs/Lookup.antt) supplies the cut for a
list ordered by short key, including repeated keys. A run on disk still
uses its own binary search over file reads.

Live and offline lookups share the table probe. The contracts cover
the home bucket, wraparound, slot decoding and the choice to stop,
skip or check a candidate. A zero key is valid. A zero position ends
the chain. The ring lemmas connect the full-bucket distance check to a
walk that reaches the destination within one revolution.

Given the observed slots in probe order and the file prefixes at their
positions, a successful candidate matches the full name and length.
A reachable match after occupied, nonmatching slots is found. A stale
hint falls through, while an attempted read that fails ends the search.
These proofs assume the supplied observations. They do not establish
file integrity, the layout of a table built by insertion, the I/O loops
or the contents of the pending in-memory hash map.

### Moving the disk index

The [recent list merge](crates/disk/src/layout.rt) has a decreasing
measure and a contract on the exact result. The [migration lemmas](crates/disk/proofs/Migration.antt)
prove that it preserves every input occurrence and the key order needed
by the lower bound. They also cover slot encoding and decoding. The
free-slot search checks the occupied prefix, including zero keys.

Each round splits the remaining ordered list at an exclusive limit.
The two slices reassemble to the input and the last round takes the
entire suffix. Its limit is 2^64, so even the largest key in a spill
run and every remaining source bucket are included.

For a fixed committed view, `rehashed` compares the logical lookup
before and after reordering and placing records. It allows a newer
tail in front of both indices. The model takes the occupied slots in
probe order. It assumes the transfer supplies each slot once, sorting
only reorders the batch, and each installation adds a slot without
overwriting an occupied one. Readable copies of a name must agree on
the logical payload, even if their locations differ. The theorem
excludes read errors because reordering can change which read fails.

The [placement proof](crates/disk/proofs/Placement.antt) discharges the
no-overwrite premise for a sequence of successful bucket writes starting
with an empty table. The batch and overflow paths call the same checked
`install`. A rejected write leaves the bucket unchanged. A successful
one replaces exactly 16 bytes at an empty position, reads back as the
input pair and preserves every other cell. Induction over writes to any
buckets, including wraparound, yields `Placed` and thus `rebuilt`.
This still requires that the transfer supplies the intended multiset and
that subsequent reads observe the current bucket. The proof does not
establish the absence of gaps in a damaged table, probe reachability
from the write trace, or rollback of previously completed batches.

Actual file reads, batched table writes and synchronization are outside
this proof. [Tests](crates/disk/src/tests/migration.rs)
compare the full slot multiset and reads across table resizing, an
overlapping save, a failed merge and retry, spill runs, old views and
reopening a relocated copy.

### Publishing an index during a save

The [switching lemmas](crates/disk/proofs/Switching.antt) cover admission,
the decision to publish, restore or ignore a result, the new header and
the decision to return entries from a saved snapshot. Only the owner
can start a merge. Only its own successful build can publish while no
save is active. Publication uses the captured boundary and retains the
latest committed end and base. A stale result can schedule removal only
in the same directory and strictly below the current generation. This
relies on generation numbers not going backwards during delayed cleanup.

The model takes the two owner callbacks in either order. For every
combination of save, build and publication success it keeps exactly the
selected tail and one copy of the batch, in the recent lists or the
installed table. The lookup theorem uses the placement proof above.
Lists represent occurrences before sorting. The result assumes faithful
worker identity, a matching save snapshot, serialized owner callbacks,
and the same read and ordering premises as migration. It does not verify
the file system, the thread scheduler or the surrounding node locks.
[Tests](crates/disk/src/tests/switching.rs) race building with saving
and deliver results in both orders, including after a directory reopens.

### Restarting an index switch

The candidate table and the table selected by the published head go
through the same [checked restart plan](crates/disk/src/layout.rt). It
requires the exact table size, validates the committed range, and says
which suffix to read and whether to trim. A failed scan or directory
sync returns before any recovery truncation or unlink.

The [recovery lemmas](crates/disk/proofs/Recovery.antt) show that the
plan is idempotent after trimming and that cleanup excludes both live
names. In the publication model the rename can leave either head
until directory sync. The old files must survive until then. Reopening
syncs the observed directory before cleanup, so the model also covers a
second interruption. For a merge with a newer saved tail, `replay`
composes the two prefix scans with placement. Both tables give the same
logical answers even though their replay intervals differ.

These are conditional guarantees about a single migration. The model
assumes ordered file operations, atomic replacement, working syncs,
faithful names and bytes, valid committed records, and the sorting and
read premises above. Length checks do not detect same-size corruption.
[Crash images](crates/disk/src/tests/recovery.rs) and [syscall
injection](tools/power_cuts/faults.py) exercise the I/O implementation.
The proofs do not establish filesystem or device behaviour.

### Publishing a commit

A commit appends pieces to the file, syncs it, writes a new head as
`head.new`, syncs that, renames it over `head` and syncs the folder.
Before the data is synced, [`spare`](crates/disk/src/layout.rt) checks
that the file holds the whole new extent, and says whether to cut off
what an aborted writer left beyond it. Its contract proves the exact
predicate. The fields of a head and its label are written and decoded
together, as the [header lemma](crates/disk/proofs/Lib.antt) shows.

The [publication lemmas](crates/disk/proofs/Publication.antt) model
where a commit was when the process stopped: writing, after the data
sync, after the new head is staged, after the rename and after the
folder sync. A restart reads `head` only, so until the folder is synced
it may find either name. For every stop and either outcome, the head a
restart finds names an extent that the file it names kept, and the
restart plan is that head's own: its table, its extent, and a cut only
when that file is longer. A copy names other files than the old head
does, each with its own kept length. What it reads into the index are
the pieces of that interval
alone. For a commit that keeps the table, one look at the file gives
the old pieces for the old interval, and the old pieces followed by the
new for the new one. A publication that stops before the rename leaves
the old head, however much of the new tail is in the file, and the
restart cuts back to the old extent. After the cut the same plan comes
back with nothing to cut. What `spare` accepted leaves a restart with
nothing to repair.

The model assumes that pieces before an extent are durable once their
sync is reported, that a rename replaces the name as a whole, that a
folder sync makes the name last, that nothing else writes to the
folder, and the same faithful reads as the tail lemmas. It says nothing
about the order of the file operations, which [tests](crates/disk/src/tests/publication.rs)
and [syscall injection](tools/power_cuts/faults.py) check for a commit
with and without a new table, or about what a device does when it loses
power.

### Starting the block store

`blocks/index` has a line for each block, which says where its block is in
`blocks/all`. A start reads the lines until one is torn or names bytes that
the block file doesn't hold, and cuts the rest off. Then it trusts only what a
sync made safe: [`safe_at`](crates/node/src/restart.rt) is the first line
after the block whose state is on the disk, and from there
[`whole_prefix`](crates/node/src/restart.rt) counts the lines whose blocks
are whole. Before either cut, [`may_cut`](crates/node/src/restart.rt) says
whether the block of the state on disk stays: it is among the last lines
before the cut, or it is before them, or all there is to a start is the first
block. The three contracts prove exactly these predicates.

The [restart lemmas](crates/node/proofs/Restart.antt) show what that gives.
Every line a start keeps after the safe mark is whole, and the first it lets
go isn't. A start that finds the block of the state among the last lines cuts
after it, whatever the lines after it hold. That block was made safe by a sync
before the state was saved, so its line and those before it are whole however
the node was stopped: a start keeps them and the whole ones after them.
Whatever a start keeps, it keeps the block of the state too, unless that is
the first block or lies before the last lines, and a start that would lose it
refuses. When the block lies before the last lines, a start finds it in the
whole index and cuts at the first line after it that isn't whole.

The model takes which lines are whole and where the index is damaged as
observations on the files, and the search for a block before the last lines as
faithful. It says nothing about the order of the file operations, about what a
device does when it loses power, or about the blocks before the safe mark,
which a start doesn't read. [Images](crates/node/src/store.rs) and the
[node tests](crates/node/tests/chains/cuts.rs) cut the files as a power cut
would.

### The order of a save

A state goes to the disk only after the block files were synced:
`Save::run` waits first, and `start_from` synces the store before it
commits. The safe mark says how far the files are surely on the disk,
and [`settled`](crates/node/src/store/mark.rt) is what a wait leaves of
it. A sync that failed takes it back to what it was when the last wait
began, since another wait may have moved it since, and marks the files
unsure. A sync that worked takes it to the newer of the two marks,
unless the files are unsure: then the wait fails and no state is saved
before a restart. [`must_sync`](crates/node/src/store/mark.rt) makes
the store sync itself once half as many blocks as a start checks have
come since the safe mark, so the last lines a start checks always
cover what may not be on the disk. Both contracts prove exactly these
predicates, and `Files::sync` and `Waiting::run` go through the first.

The [save lemmas](crates/node/proofs/Save.antt) model the store while
blocks come and waits begin and end. The safe mark never passes the
newest sync that worked, nor does what it was when the last wait
began; and unless the system may have lost something, it is that
sync's mark. Every step keeps this, so any run does. The wait before a
save begins after the block whose state it saves has come, and ends
well: its mark is past that block and becomes the safe mark. So the
block is before a sync that worked, which is what the restart lemmas
need: after a crash that leaves whole what a sync made safe, a start
keeps it.

The model takes a sync that worked to make every block before its mark
whole, however the power fails, and a failed one to say so. It says
nothing about a device that loses data it called written, or about the
order of the file operations, which [tests](crates/node/src/store.rs)
check for two waits that end in either order.

### Trie nodes and flat reads

The [trie codec](crates/trie/src/codec.rt) has total contracts for splitting
keys into nibbles, packing and decoding paths, and choosing the child
reference. The [path lemmas](crates/trie/proofs/Paths.antt) prove the path
round trip for valid digits and the 64-digit depth for a 32-byte key.
A child shorter than 32 bytes goes inline. A root is always hashed.

A v4 disk piece can hold a list followed by position hints. The list fits
in a piece, so its payload length takes at most three bytes. For a complete
list whose announced extent matches its length, the
[position lemmas](crates/trie/proofs/Positions.antt) prove that appending,
replacing or omitting the hints preserves the exact list bytes. This
preserves the input to any digest, the child reference and, given the same
nodes in the same order, the exported proof or witness. No injectivity
assumption on hashes is needed. This does not prove that a disk read finds
the right piece, that the contents of the list are valid, or that traversal
visits the right nodes. Code stored under its own hash can resemble a list
with a suffix. The guard that keeps such code intact is tested separately.

The [flat read functions](crates/flat/src/visible.rt) have total contracts
for selecting the last visible version, distinguishing a deletion from a
miss, and deciding when to bypass the trie. The
[read lemmas](crates/trie/proofs/Reads.antt) relate them to
[an ordered map](crates/trie/specs/State.antt) for one account or storage
trie. Start with the same base, apply the same history of valid changes,
and project the changes for one key into its flat versions. At any cutoff,
the flat answer equals the encoded map lookup. A later deletion hides the
base. Keeping only the last write at the same height preserves the answer.
If the decoder agrees at this lookup, the decoded read agrees too. A miss
in the fast path or a checked read takes its result from the trie.

These statements assume matching snapshots, key identities and histories.
They do not prove the account and slot codecs, the projection into the
index, its persistence or concurrent updates, or that the implementation
of trie traversal and updates realizes the map. The deep database check
still compares the two stored representations at runtime.

### Traversal and incremental state roots

For a single state or storage trie, keys are 32 bytes, entries are ordered
and distinct, and no stored value is empty. An empty write deletes the key.
The [reference function](crates/trie/specs/State.antt) takes RLP and the
digest as parameters. The ordered-map proofs need no hash injectivity.

- [Point reads](crates/trie/proofs/Walk.antt) follow the selected nibble
  at each depth, including the digits in an extension. Checking the suffix
  at a leaf gives exactly the map lookup. Distinct keys cannot still share
  a path after 64 steps. [Ordered traversal](crates/trie/proofs/Scan.antt)
  visits each entry once in key order. A prefix below the lower bound can
  be skipped safely.
- [Partitioning](crates/trie/proofs/Runs.antt) proves that on paths sorted
  by the current digit, each run consumes exactly one child's changes.
  Its remainder is the input for the next digit. The argument allows
  tombstones. [Distribution](crates/trie/proofs/Buckets.antt) proves that
  applying the edits before or after partitioning gives the same entries
  for each child, including when writes repeat.
- [Incremental encoding](crates/trie/proofs/Roots.antt) reuses clean
  subtrees and recursively encodes changed ones. The logical post-state
  determines which paths collapse and where the next branch is. Assuming
  that each reused encoding is correct at its depth and prefix, the
  resulting bytes agree with rebuilding from all entries. The
  [link lemmas](crates/trie/proofs/Links.antt) cover child references,
  the branch payload with the RLP empty final field, and hashing even a
  short root. [Batch.update](crates/trie/proofs/Batch.antt) relates this
  root to the original batch whenever sorting and deduplication preserve
  the last write at every key.

The distinction between a logical set of entries and a cached subtree,
and the argument from equal reads to equal roots, follow
[evm-rattle's Trie proofs](https://github.com/alt-research/evm-rattle/tree/e917654463e1754c625f648e96a56879e480676c/trie).
Here the entries are ordered and the client updates whole batches.

The [executable helpers](crates/trie/src/codec.rt) have total contracts
for key width and routing, prefix length and comparison, path joining
and packing, partition lengths, child counts and branch payloads.
[Steps](crates/trie/proofs/Steps.antt) relates path decisions and reads
after edits to the model. The client rejects mixed widths and changes
sent to the wrong partition.

### Disk reads, cache entries and compressed paths

The [disk reader](crates/disk/src/lib.rs) uses the contracted
[layout functions](crates/disk/src/layout.rt) when checking a position
or reading a piece from the index. `hint_start` bounds the read by the
committed end. Given the bytes returned by the read and the offset of
the record in that buffer, [exact-piece](crates/disk/proofs/Lib.antt)
proves that a successful extraction excludes readahead and header bytes.
It checks the full 32-byte name, the four recorded size bytes and the
24-bit size in the position. This name locates the record. The content
digest is checked separately.

The [cache functions](crates/trie/src/access.rt) operate directly on
the slot used by `Nodes::raw`. A partial key determines the candidate
index. Only a full key match permits a hit. On a generation change the
slot keeps the canonical node and drops its old hints. A failed digest
check leaves the previous occupant untouched. Code uses its full content
hash even when the storage name is different. A trie node must match
the digest of its canonical list, including on the uncached walk path.

[Cache.root](crates/trie/proofs/Cache.antt) supplies the clean-subtree
premise of [Batch.update](crates/trie/proofs/Batch.antt) for a trace of
successful resolutions. It assumes valid starting entries, the supplied
digest of the canonical bytes and that the observed encoding is the
expected one if their digests agree. This last condition is local to the
observed reads. There is no global axiom about hash collisions. The
invariant is preserved by hits and by fills with complete v4 records.

The [rewrite functions](crates/trie/src/rewrite.rt) check depths, select
edits that affect an extension, split a path at the shared prefix and
rejoin a surviving child. The [rewrite proofs](crates/trie/proofs/Rewrite.antt)
show that a skipped deletion cannot occur below the extension, a split
preserves all digits and prefix fusion preserves the encoding. The leaf
and branch cases agree with the reference node at the corresponding
depth. A retained branch reference must name the supplied branch.

### From RLP bytes through an update and a lookup

[Image.roundtrip](crates/trie/proofs/Image.antt) is the end-to-end
statement for one state or storage trie. Start with distinct, ordered
32-byte keys and a batch of writes. For any 32-byte query, the recursive
update gives the same root as rebuilding from the resulting map.
Walking the encoded records at that root returns the last value written
to the key or its original value if it was untouched. The empty byte
string represents absence, including after a deletion.

The statement has four parts.

1. [RLP frames](crates/rlp/specs/Frames.antt). A string or list with a
   payload length that fits in 64 bits parses back to the same payload,
   whole item and untouched suffix. This covers literal bytes, short
   lengths and all eight long length widths. The [executable functions](crates/rlp/src/frame.rt)
   write those encodings and classify headers for both the general reader
   and the trie.
2. [Node encoding](crates/trie/proofs/Wire.antt). On valid forms,
   decoding inverts encoding. Hash links carry 32 bytes and inline links
   carry a short list. An extension has a nonempty path and child.
   A branch has 16 children and a trailing empty string. The strict
   reader rejects a suffix. The disk parser returns the offset at which
   positions begin. This round trip concerns logical nodes, excluding
   the positions themselves.
3. [Recursive update](crates/trie/proofs/Updates.antt). Rebuilding dirty
   children and emitting the [concrete node encoding](crates/trie/src/wire.rt)
   at each level agrees with the incremental model. Empty slots contribute
   the RLP empty string. The root is hashed even when its list is short.
4. [Recursive lookup](crates/trie/proofs/Replay.antt). Each step uses the
   strict decoder and the same routing decision as lookup and proof
   collection. Extensions consume a matching prefix and require a branch.
   An absent key and a failed read have different results. The image
   proof derives the structural invariant for this walk from local
   read-back conditions. Its conservative bound is 129 steps, allowing
   two records per nibble and a final leaf or empty child.

The theorem assumes the old cache satisfies [Resolved](crates/trie/proofs/Cache.antt),
that normalization retains the last write for each key, and that the
new canonical frames are valid and readable at their references
(`Image.Saved`). In particular it assumes the correspondence of a
digest with the bytes read under that digest for the observations used.
It does not assume the result of a post-update query.

### Mutable trie updates

The [recursive client code](crates/trie/src/nodes/change.rt) now has
contracts on its actual return paths. An empty batch returns the original
link without changing `Nodes`. A successful return of an empty link implies
that every edit was a deletion. At a vacant subtree or leaf, the
[linear merge](crates/trie/proofs/Leaves.antt) gives the entries of the
updated ordered map for sorted, distinct edits.

For a branch, [the loop invariant](crates/trie/proofs/Mutable.antt) records
the consumed runs and the writes to the private child vector. On error
the vector has completed a prefix of that sweep. The caller discards it.
Earlier child calls may already have allocated nodes. On success each
[mask bit](crates/trie/proofs/Writeback.antt) is set exactly when the
corresponding logical link changed. A different disk position alone
leaves the bit clear. An unchanged branch can reuse its prior link.

[Branch.table](crates/trie/proofs/Branch.antt) relates the resulting
16 links to the updated map. It requires the old table to represent the
old subtrees, edits grouped in digit order, and the touched children to
return the model result for their actual slices. [Frames.root](crates/trie/proofs/Frames.antt)
discharges that last premise recursively for consecutive surviving
branches ending in leaves or empty subtrees. It covers inline children,
hashed children and the final conversion from link to root hash.

### Compressed trie updates

An extension can skip many digits. A split at the very first digit
can also create a branch without consuming any prefix. The
[compressed update theorem](crates/trie/proofs/Compressed.antt)
therefore counts physical update frames separately from the remaining
digits. Given a `Run`, `Compressed.root` proves the same `RootIs` statement
as `Frames.root` for updates that alternate forks and compressed paths.

- [Filter.partitioned](crates/trie/proofs/Filter.antt) relates the
  retained slice to the original batch. Removing deletions outside
  an existing extension preserves the updated map when the old keys
  share the path and the edits are sorted and distinct. Normalization
  matters if a batch inserts and then deletes a previously absent key.
- The client contract for `split_change` records the cut, initial table,
  child sweep and prefix attachment. [Seed.table](crates/trie/proofs/Seed.antt)
  recovers the canonical initial table from the old fork and suffix.
  Only the original edge is populated. An empty suffix reuses its link.
- [Spine.reattach](crates/trie/proofs/Spine.antt) proves that joining
  a prefix to a leaf, extension or fork produces the canonical form
  at the original depth. For a unary branch the digit comes from the
  occupancy scan. The implementation uses the decoded survivor directly,
  including when it must first check an untouched sibling for a witness.
  When the whole extension matches, the update also uses the children
  of the checked branch directly.

### Building a fresh subtree

Both a new subtree in an update and a range entirely covered by its
entries use [the same builder](crates/trie/src/nodes/change.rt). Its
[contracts](crates/trie/proofs/Construction.antt) record each form
given to the store and the input and output of each recursive call.
There is no trace allocation at run time.

- [Endpoints.interval](crates/trie/proofs/Endpoints.antt) proves that the
  common prefix of the first and last keys covers every intervening key.
  For two or more entries it ends at the first differing digit, before
  depth 64. The builder can skip that prefix in a single call.
- [Fresh.correct](crates/trie/proofs/Fresh.antt) proves the remaining
  suffix at a leaf and the exact table after each append at a branch.
  Every recursive slice is the group for that digit. At the end all
  16 slots have their canonical references and no entry remains.
  [Fresh.root](crates/trie/proofs/Fresh.antt) converts the returned link
  to the ordered map's root, including an empty tree or a short top node.
  A newly built subtree can now end a [compressed update](crates/trie/proofs/Compressed.antt).
- The internal builder returns an error on an exhausted path or unconsumed
  rows. [Accepted.impossible](crates/trie/proofs/Accepted.antt) rules out
  these errors, including in recursive calls, for ordered, distinct
  32-byte state keys with nonempty values and a matching prefix at a
  depth of at most 64. This argument needs no hash assumption.

The fresh root proof assumes that the observed hashes name the encoded
forms submitted to the store. It needs no old cache or assumed recursive
answers. The surrounding update theorem still requires normalization
of writes, a resolved cache, prefix coverage and local read-back evidence.
The contracts do not construct a complete run from every execution of
`Nodes::change`.

### Reading a new root

The [store](crates/trie/src/nodes/change.rt) prepares inline bytes or a
record whose only addition to the encoded form is a sequence of position
words. [Relocation](crates/trie/src/codec.rt) replaces those words on v4
frames. The read model takes a worker's private record first. Applying
it to a particular read or save requires that operation to consult the
same view, including any unpublished records.

[Readback](crates/trie/proofs/Readback.antt) models the private, shared,
deferred and disk records observed at one key. It proves that writing
one key leaves others alone, publication and settlement retain the
canonical bytes, and saving and reopening preserve them under new
positions. A duplicate retained by the parent must agree on the canonical
bytes. A cache slot must agree only if it is consulted and its key matches.

[Retained](crates/trie/proofs/Retained.antt) derives the earlier
`Image.Saved` condition from these local observations. `registered`
uses the prepared record, its key and the observed private insertion.
For each reachable link, `Prepared` requires a valid inline encoding
or a complete frame under the expected digest in the visible layer.
Given this layout, `fresh-read` and `changed-read` give the ordered-map
answer for a 32-byte key in the worker, after publication to the parent
with the cache bypassed, and after a successful save and cold reopen.
An absent key is a successful lookup with no value.

These results depend on observations of the maps, hashes and file.
They do not prove the implementation of the hash tables, the lifetime
of shared snapshots, disk persistence, scheduling, Keccak or a complete
block transition. The [regressions](crates/trie/src/consistency.rs)
exercise the Rust walk, witness collection, old roots and reopened
files. Termination of the full update remains open.

For stable Rust, the disk, flat, RLP and trie build scripts strip the
Rattle annotations from the same sources. Only Rattle builds carry the
proofs.

### What is not covered

| Property | What there is instead |
|---|---|
| Results are right: gas, state roots, which blocks are valid | [Tests](docs/TESTS.md), and reading the code next to the specs |
| The cryptography is right | Test vectors, and checks of the constants in `tools/gen_curve_constants.py` |
| It never panics | Rattle's checks turn a panic into a clean stop. Reading and fuzzing have found some (see below). |
| It ends | Running a contract uses up its gas, but nothing proves this |
| It has enough stack and memory | Nothing. Calls between contracts don't use the program's own stack. |
| It runs in constant time | Nothing, and it doesn't |
| The client stays correct with many threads, and after a crash | Tests. No undefined behavior means no data races, but a deadlock or a wrong order of writes would be possible. |
| What Cargo builds | Nothing. Those programs rely on `rustc`, like any Rust program. |

A panic matters more here than in most programs: in a validator, a block that stops
the client is an attack on the network. Two such panics, on made-up witnesses, were found and
fixed: one by reading the code (a leaf of a trie with a path of another length), and
one by fuzzing (a parent header with more blob gas than can exist).

### What "valid" means

`stateless` says that a block is *valid* if it follows from its parent by the
rules. It can't know whether the parent is in the real chain. A made-up block on a
made-up parent can be valid too, so compare the block's hash with a source that you
trust. If the witness lacks something that the block needs, the result is *can't be
checked*, and never *valid* or *isn't valid*. The same goes for a witness whose first header isn't
the block's parent, for a block from before Byzantium whose receipts need a part of the state that
isn't there, and for one with ommers if nobody can say which ommers the blocks before it had.

The rules for mainnet end with Amsterdam. It starts there on 26 January 2027, at time
1800974423, which is from the configuration in the
[consensus specs](https://github.com/ethereum/consensus-specs/blob/master/configs/mainnet.yaml).
If that moves, or once the next fork starts, an old version of this program would call good
blocks not valid, or bad ones valid.

For a block from before the merge, *valid* says even less: nothing checks its proof of work,
and geth doesn't do that today either. Anybody can make such a block.

The rules of Bogota are those of test networks. For hegota-devnet-0 they were checked with its
blocks and their official tests, but those EIPs still change, and few others have read this
code. For hegota-devnet-1 the [official tests](docs/TESTS.md#hegota-devnet-1) cover the
rules in the first test release. We still need blocks from the live network.

### What the client takes on trust

`client` checks every block that it gets, but it doesn't choose the chain. That is up to
the consensus client, as for any execution client.

- **Whoever has the secret** in its file `jwt.hex` can tell it which chain to follow.
  Nothing proves that it refuses everyone else. Tests check it.
- **Its own files.** The state is there. The client compares each node of the tries with its hash, and
  each page of the flat state with its sum, so a byte that the disk has changed leads to an error and
  not to a wrong value. That isn't meant against people: someone who can write to its folder can
  change the state.
  After a restart it runs the blocks since the last saved state again.
- **Other nodes** aren't trusted. It asks them for blocks by the hash that the consensus
  client has named, checks every header and body against its hash, and then runs the block.
  The same goes for a state that comes from them: each part of it has to fit the state root of
  a block that the consensus client has named. They can still cost it time and memory. There are
  limits for that, and [tests](docs/TESTS.md#when-something-goes-wrong) with nodes that lie, are
  slow, or ask for a lot. These were written by the same people as the client.
- **Users** need no token. By default only programs on the same machine can connect. One
  question can take 5 seconds and has to wait when the consensus client needs the node, but
  nothing limits how many questions they ask. Don't put it on a public address.
- **The way to the merge.** For a network with blocks from before the merge, the client adds up
  their difficulty, and takes a block without any only after the total of the genesis file.

## Gap B: does the real system behave like the model?

The proofs are about models of the language, of x86-64 and of Linux. They hold for a
real run only as far as these match:

- **The front end.** Rattle proves things about an intermediate form of the program.
  A bug in how it reads the source could mean that it proves them about another
  program than the one you read.
- **The processor.** It has to be an x86-64-v3 one that the model covers, with no
  bugs. The model is tested against real ones, and not proved to match.
- **Linux.** The kernel has to behave as Linux 6.18 is meant to, with no debugger
  attached, and with nobody writing to the program's memory.

Nothing checks these at run time. Rattle's
[threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
has the full lists.

## Gap C: can the proof be wrong?

- **The proof checker.** AnTT's kernel is new, and nobody has read all of it. Rattle's
  threat model lists known holes in Rattle, and points to those in AnTT.
- **The compiler's executable.** The sources of Rattle's backend are verified, but
  not the executable that you run, which comes out of a bootstrap.
- **The build.** Bazel, its rules and its caches are trusted. AnTT has
  accepted false statements because of stale files before, so for a result that
  matters, build once more in a new folder:

  ```bash
  bazel --output_base=/tmp/fresh build //...
  ```

- **Hostile sources.** Rattle doesn't defend against sources, build files or a
  machine that try to fool it.

As a small test of the prover, it was once given a function that reads through a
raw pointer without checking the index, and refused it.

## What would narrow the gaps

In the order in which it would help most:

1. Contracts for what is small and has a clear specification: `u256`, RLP, Keccak,
   and then the tries.
2. Proofs that the programs never panic, for any block and witness.
3. Contracts for single instructions of the EVM, against a formal specification.
