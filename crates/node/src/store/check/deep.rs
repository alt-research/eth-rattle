// The pieces file also contains old nodes, duplicate copies and arbitrary
// bytecode. Audit every committed record, but require children only where
// the saved state actually needs them.
use super::CheckReport;
use crate::show::{data, object, text};
use disk::{Hash, Hint, Inspection, Piece, ReadIndex};
use evm::{EMPTY_CODE_HASH, alternate_code_name};
use hashes::keccak256;
use json::to_hex;
use rlp::Reader;
use trie::EMPTY_ROOT;

#[derive(Default)]
struct Hints {
    total: u64,
    stale: u64,
    absent: u64,
    wrong_length: u64,
    first: Option<(u64, u64, Hash, bool, bool)>,
}

impl Hints {
    fn check(&mut self, table: &ReadIndex, at: u64, hash: &Hash, near: u64) -> Result<(), String> {
        if near == 0 {
            return Ok(());
        }
        self.total += 1;
        let length = match table.hint(hash, near)? {
            Hint::Hit(_) => return Ok(()),
            Hint::WrongLength => true,
            Hint::Miss => false,
        };
        self.stale += 1;
        if length {
            self.wrong_length += 1;
        }
        let found = table.find(hash)?.is_some();
        if !found {
            self.absent += 1;
        }
        if self.first.is_none() {
            self.first = Some((at, near, *hash, found, length));
        }
        Ok(())
    }

    fn audit(&mut self, table: &ReadIndex, at: u64, piece: &Piece) -> Result<(), String> {
        let raw = &piece.bytes;
        let hash = keccak256(raw);
        // This includes plain nodes and code which looks like a node
        // followed by hints. Code which is exactly a node has another key.
        if hash == piece.hash || (alternate_code_name(&hash) == piece.hash && trie::is_node(raw)) {
            return Ok(());
        }
        let plain = Reader::new(raw)
            .raw()
            .map_err(|_| String::from("piece hash mismatch"))?;
        if keccak256(plain) != piece.hash {
            return Err(String::from("piece hash mismatch"));
        }
        let (children, leaves) = trie::parts_below(raw)
            .map_err(|_| String::from("malformed node or position suffix"))?;
        for (hash, near) in children {
            self.check(table, at, &hash, near)?;
        }
        for (value, near) in leaves {
            if near != 0 {
                let (root, _) = account(&value)
                    .ok_or_else(|| String::from("position on a non-account leaf"))?;
                self.check(table, at, &root, near)?;
            }
        }
        Ok(())
    }
}

fn account(value: &[u8]) -> Option<(Hash, Hash)> {
    let mut r = Reader::of_list(value).ok()?;
    r.u64().ok()?;
    r.u256().ok()?;
    let parts = (r.hash().ok()?, r.hash().ok()?);
    r.finish().ok()?;
    Some(parts)
}

fn check_code(table: &ReadIndex, hash: &Hash) -> Result<usize, String> {
    let at = match table.find(hash)? {
        Some(at) => at,
        None => table
            .find(&alternate_code_name(hash))?
            .ok_or_else(|| format!("missing code {}", to_hex(hash)))?,
    };
    let piece = table.piece(at)?;
    // A real node may also serve as code. Ignore only its position suffix.
    let bytes = trie::without_places(hash, piece.bytes);
    if keccak256(&bytes) != *hash {
        return Err(format!("wrong code at byte {at} for {}", to_hex(hash)));
    }
    table.ordinal(at)
}

struct Needed {
    hash: Hash,
    near: u64,
    depth: usize,
    storage: bool,
    branch: bool,
}

#[derive(Default)]
struct Reached {
    nodes: u64,
    accounts: u64,
    values: u64,
    code: u64,
    seen: Vec<u16>,
}

// The low byte records 1 + depth and the trie kind. A node's encoding
// can also serve as contract code, so the last two flags are independent.
const STORAGE: u16 = 128;
const BRANCH: u16 = 256;
const CODE: u16 = 512;

fn walk(table: &ReadIndex, reached: &mut Reached, root: &Hash) -> Result<(), String> {
    if *root == EMPTY_ROOT {
        return Ok(());
    }
    // Do not expand shared storage subtries once per account. Remember
    // depth and kind as well, so sharing cannot hide a bad incoming edge.
    let mut pending = vec![Needed {
        hash: *root,
        near: 0,
        depth: 0,
        storage: false,
        branch: false,
    }];
    while let Some(Needed {
        hash,
        near,
        depth,
        storage,
        branch,
    }) = pending.pop()
    {
        let kind = if storage { "storage" } else { "account" };
        let at = table.locate(&hash, near)?.ok_or_else(|| {
            format!(
                "missing {kind} node {} at depth {depth} (place {near})",
                to_hex(&hash)
            )
        })?;
        let index = table.ordinal(at)?;
        let tag = 1 + depth as u16 + if storage { STORAGE } else { 0 };
        if reached.seen[index] & 255 != 0 {
            if reached.seen[index] & 255 != tag || (branch && reached.seen[index] & BRANCH == 0) {
                return Err(format!("inconsistent {kind} link at byte {at}"));
            }
            continue;
        }
        let piece = table.piece(at)?;
        let raw = &piece.bytes;
        let bad = || {
            format!(
                "invalid {kind} node {} at byte {at}, depth {depth}",
                to_hex(&hash)
            )
        };
        let plain = Reader::new(raw).raw().map_err(|_| bad())?;
        if keccak256(plain) != hash {
            return Err(bad());
        }
        let links = trie::state_links(raw, depth, branch).map_err(|_| bad())?;
        reached.seen[index] |= tag + if links.branch { BRANCH } else { 0 };
        reached.nodes += 1;
        for (hash, near, depth, branch) in links.hashes {
            pending.push(Needed {
                hash,
                near,
                depth,
                storage,
                branch,
            });
        }
        for (value, near) in links.values {
            if storage {
                let mut r = Reader::new(&value);
                if r.u256().map_err(|_| bad())?.is_zero() || !r.is_empty() || near != 0 {
                    return Err(bad());
                }
                reached.values += 1;
            } else {
                let (hash, code) = account(&value).ok_or_else(bad)?;
                reached.accounts += 1;
                if hash != EMPTY_ROOT {
                    pending.push(Needed {
                        hash,
                        near,
                        depth: 0,
                        storage: true,
                        branch: false,
                    });
                }
                if code != EMPTY_CODE_HASH {
                    let ordinal = check_code(table, &code)
                        .map_err(|e| format!("account at byte {at}: {e}"))?;
                    reached.seen[ordinal] |= CODE;
                    reached.code += 1;
                }
            }
        }
    }
    Ok(())
}

pub(super) fn check(
    table: &ReadIndex,
    state: &Inspection,
    number: u64,
    root: &Hash,
    older: &[(u64, Hash)],
    report: &mut CheckReport,
) -> Result<String, String> {
    use super::number as count;
    report.stage = "pieces";
    let mut at = table.first();
    let mut hints = Hints::default();
    while at < state.end {
        let piece = table.piece(at)?;
        hints
            .audit(table, at, &piece)
            .map_err(|e| format!("pieces at byte {at}: {e}"))?;
        at = piece.next;
    }
    let (first, detail) = match hints.first {
        Some((at, place, target, found, length)) => (
            object(vec![
                ("offset", count(at)),
                ("place", text(&place.to_string())),
                ("target", data(&target)),
                ("fallback", json::Json::Bool(found)),
                ("reason", text(if length { "length" } else { "position" })),
            ]),
            format!(
                "\nfirst stale hint at byte {at}: place {place}, target {}, fallback found: {found}",
                to_hex(&target)
            ),
        ),
        None => (json::Json::Null, String::new()),
    };
    report.hints = object(vec![
        ("nonzero", count(hints.total)),
        ("stale", count(hints.stale)),
        ("wrong_length", count(hints.wrong_length)),
        ("recovered", count(hints.stale - hints.absent)),
        ("without_fallback", count(hints.absent)),
        ("first", first),
    ]);
    report.stage = "state";
    let scan = format!(
        "table: {} slots scanned, {} live slots, {} stale slots, {} unindexed copies, {} pending pieces\n\
         pieces: {} hashes checked, {} nonzero hints, {} stale hints ({} without fallback), {} wrong-length hints{detail}",
        table.total_slots(),
        table.slots,
        table.stale,
        table.copies,
        table.pending,
        state.pieces,
        hints.total,
        hints.stale,
        hints.absent,
        hints.wrong_length
    );
    if state.progress_bytes != 0 {
        return Err(format!(
            "{scan}\nSnap in progress: saved state root reachability not checked"
        ));
    }
    let anchor = format!("saved block {number}, state root {}", to_hex(root));
    let mut reached = Reached {
        seen: vec![0; state.pieces as usize],
        ..Reached::default()
    };
    walk(table, &mut reached, root).map_err(|e| format!("{scan}\n{anchor}: {e}"))?;
    let mut absent = 0;
    for (height, hash) in older {
        if *hash != EMPTY_ROOT && table.find(hash)?.is_none() {
            absent += 1;
            continue;
        }
        walk(table, &mut reached, hash).map_err(|e| {
            format!(
                "{scan}\nretained block {height}, state root {}: {e}",
                to_hex(hash)
            )
        })?;
    }
    let outside = reached.seen.iter().filter(|tag| **tag == 0).count();
    let unknown = number.min(crate::node::KEPT_STATES) - older.len() as u64;
    report.state = object(vec![
        ("ancestors", count(older.len() as u64 - absent as u64)),
        ("absent", count(absent as u64)),
        ("unknown", count(unknown)),
        ("nodes", count(reached.nodes)),
        ("accounts", count(reached.accounts)),
        ("storage_leaves", count(reached.values)),
        ("code_references", count(reached.code)),
        ("outside_walk", count(outside as u64)),
    ]);
    Ok(format!(
        "{scan}\n{anchor} reachable\n\
         ancestors: {} reachable, {absent} roots absent (possibly pruned), {unknown} outside executed ancestry\n\
         union: {} stored nodes, {} account leaves, {} storage leaves, {} code references, {outside} pieces outside walk",
        older.len() - absent,
        reached.nodes,
        reached.accounts,
        reached.values,
        reached.code
    ))
}
