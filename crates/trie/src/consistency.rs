// Compare incremental nodes with a fresh whole trie and an ordered map.
// The expected walk is independent of trie encoding and path grouping.
use std::collections::BTreeMap;

use disk::Disk;

use crate::whole::Trie;
use crate::{Changes, EMPTY_ROOT, Nodes, Walk};

type Map = BTreeMap<Vec<u8>, Vec<u8>>;
type Root = [u8; 32];

fn edit(nodes: &mut Nodes, root: Root, state: &mut Map, changes: Changes) -> Root {
    for (key, value) in &changes {
        if value.is_empty() {
            state.remove(key);
        } else {
            state.insert(key.clone(), value.clone());
        }
    }
    let mut fresh = Trie::new();
    for (key, value) in state.iter() {
        fresh.insert(key, value.clone());
    }
    let next = nodes.update(&root, changes).unwrap();
    assert_eq!(next, fresh.root());
    next
}

fn check(nodes: &mut Nodes, root: &Root, state: &Map, from: &[u8]) {
    let mut walk = Walk::new(root, from);
    for (key, value) in state {
        if key.as_slice() >= from {
            assert_eq!(walk.next(nodes), Ok(Some((key.clone(), value.clone()))));
        }
    }
    assert_eq!(walk.next(nodes), Ok(None));
    let wanted = state.get(from).cloned();
    assert_eq!(nodes.get(root, from), Ok(wanted.clone()));
    let mut replay = Nodes::new();
    for raw in nodes.proof(root, from).unwrap() {
        replay.add(raw);
    }
    assert_eq!(replay.get(root, from), Ok(wanted));
}

/// The worker owns the new path until publication. A point lookup,
/// a proof and a walk must see the same private root in the meantime.
#[test]
fn worker_can_walk_its_unpublished_root() {
    let mut parent = Nodes::new();
    let mut old = Map::new();
    let key = vec![0x30; 32];
    let sibling = vec![0x90; 32];
    let base = edit(
        &mut parent,
        EMPTY_ROOT,
        &mut old,
        vec![(key.clone(), vec![1; 40]), (sibling.clone(), vec![2; 40])],
    );
    let mut worker = parent.share().unwrap();
    let mut current = old.clone();
    let root = edit(
        &mut worker,
        base,
        &mut current,
        vec![(key.clone(), vec![3; 40])],
    );
    assert_eq!(worker.get(&root, &key), Ok(Some(vec![3; 40])));
    assert!(!worker.proof(&root, &key).unwrap().is_empty());
    assert_eq!(
        parent.get(&root, &key),
        Err(crate::TrieError::Missing(root))
    );
    check(&mut worker, &root, &current, &[0; 32]);
    check(&mut worker, &root, &current, &sibling);
    check(&mut parent, &base, &old, &key);
    parent.add_own(worker.into_own());
    check(&mut parent, &root, &current, &[0; 32]);
    check(&mut parent, &base, &old, &key);
}

/// A save from a shared view must include its private path and retain
/// older children that are already on the destination disk.
#[test]
fn worker_can_save_its_unpublished_root() {
    let dir = std::env::temp_dir().join(format!("trie-worker-save-{}", std::process::id()));
    let path = dir.to_str().unwrap();
    let mut parent = Nodes::new();
    let mut old = Map::new();
    let key = vec![0x31; 32];
    let sibling = vec![0x3f; 32];
    let base = edit(
        &mut parent,
        EMPTY_ROOT,
        &mut old,
        vec![(key.clone(), vec![7; 40]), (sibling.clone(), vec![9; 40])],
    );
    let (mut disk, _) = Disk::open(path).unwrap();
    parent.write(&mut disk, &base, None).unwrap();
    disk.commit(&base).unwrap();
    drop(parent);
    let mut parent = Nodes::on(disk);
    let mut worker = parent.share().unwrap();
    let mut current = old.clone();
    let root = edit(
        &mut worker,
        base,
        &mut current,
        vec![(key.clone(), vec![8; 40])],
    );
    assert_eq!(worker.get(&root, &key), Ok(Some(vec![8; 40])));
    let mut disk = parent.take_disk().unwrap();
    let written = worker.write(&mut disk, &root, None).unwrap();
    disk.commit(&root).unwrap();
    drop((disk, worker, parent));
    let (disk, label) = Disk::open(path).unwrap();
    assert_eq!(label, Some(root.to_vec()));
    let mut reopened = Nodes::on(disk);
    assert_eq!(reopened.get(&root, &key), Ok(Some(vec![8; 40])));
    assert!(written.contains(&root));
    check(&mut reopened, &root, &current, &[0; 32]);
    check(&mut reopened, &base, &old, &[0; 32]);
    drop(reopened);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Snapshot isolation, duplicate publication, settlement and a cold reopen
/// must all preserve the canonical bytes, including the unchanged sibling.
#[test]
fn worker_proof_and_witness_survive_publication_and_reopen() {
    let dir = std::env::temp_dir().join(format!("trie-worker-views-{}", std::process::id()));
    let path = dir.to_str().unwrap();
    let (mut disk, _) = Disk::open(path).unwrap();
    let mut old = Map::new();
    let a = vec![0x41; 32];
    let mut b = a.clone();
    b[31] += 1;
    let c = vec![0xab; 32];
    let mut parent = Nodes::new();
    let base = edit(
        &mut parent,
        EMPTY_ROOT,
        &mut old,
        vec![(a.clone(), vec![1; 40]), (c.clone(), vec![3; 40])],
    );
    parent.write(&mut disk, &base, None).unwrap();
    disk.commit(&base).unwrap();
    let mut parent = Nodes::on(disk);
    let mut observer = parent.share().unwrap();
    let mut worker = parent.share().unwrap();
    let mut duplicate = worker.share_on();
    let mut current = old.clone();
    let root = edit(
        &mut worker,
        base,
        &mut current,
        vec![(a.clone(), vec![4]), (b.clone(), vec![2; 40])],
    );
    let mut second = old.clone();
    assert_eq!(
        edit(
            &mut duplicate,
            base,
            &mut second,
            vec![(b.clone(), vec![2; 40]), (a.clone(), vec![4])]
        ),
        root
    );
    let inspect = |nodes: &mut Nodes| {
        check(nodes, &base, &old, &a);
        check(nodes, &root, &current, &[0; 32]);
        check(nodes, &root, &current, &b);
        nodes.start_uses();
        for key in [&a, &b, &c] {
            assert_eq!(nodes.get(&root, key), Ok(current.get(key).cloned()));
        }
        let witness = nodes.take_uses().unwrap();
        assert!(!witness.is_empty());
        (nodes.proof(&root, &b).unwrap(), witness)
    };
    let expected = inspect(&mut worker);
    assert_eq!(inspect(&mut duplicate), expected);
    parent.add_own(worker.into_own());
    parent.add_own(duplicate.into_own());
    parent.settle();
    assert_eq!(inspect(&mut parent), expected);
    assert_eq!(
        observer.get(&root, &a),
        Err(crate::TrieError::Missing(root))
    );
    check(&mut observer, &base, &old, &a);
    drop(observer);
    parent.settle();
    assert_eq!(inspect(&mut parent), expected);
    let mut disk = parent.take_disk().unwrap();
    let written = parent.write(&mut disk, &root, None).unwrap();
    disk.commit(&root).unwrap();
    parent.forget(&written);
    parent.set_disk(disk);
    assert_eq!(inspect(&mut parent), expected);
    drop(parent);
    let (disk, label) = Disk::open(path).unwrap();
    assert_eq!(label, Some(root.to_vec()));
    assert_eq!(inspect(&mut Nodes::seen(disk.view())), expected);
    assert_eq!(inspect(&mut Nodes::on(disk)), expected);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn split_and_collapse_at_every_state_depth() {
    for depth in 0..64 {
        let mut nodes = Nodes::new();
        let mut state = Map::new();
        let a = vec![0; 32];
        let mut b = a.clone();
        let mut missing = a.clone();
        let step = if depth % 2 == 0 { 16 } else { 1 };
        b[depth / 2] = 15 * step;
        missing[depth / 2] = 7 * step;
        let first = edit(
            &mut nodes,
            EMPTY_ROOT,
            &mut state,
            vec![(a.clone(), vec![1])],
        );
        let both = edit(
            &mut nodes,
            first,
            &mut state,
            vec![
                (b.clone(), vec![5; 40]),
                (a.clone(), vec![]),
                (a.clone(), vec![1]),
            ],
        );
        let old = state.clone();
        for key in [&a, &missing, &b] {
            check(&mut nodes, &both, &state, key);
        }
        let one = edit(
            &mut nodes,
            both,
            &mut state,
            vec![(missing.clone(), vec![]), (b.clone(), vec![])],
        );
        assert_eq!(one, first);
        check(&mut nodes, &one, &state, &b);
        let gone = edit(&mut nodes, one, &mut state, vec![(a.clone(), vec![])]);
        assert_eq!(gone, EMPTY_ROOT);
        check(&mut nodes, &gone, &state, &a);
        check(&mut nodes, &both, &old, &b);
    }
}

#[test]
fn all_children_on_disk_and_one_survivor() {
    let dir = std::env::temp_dir().join(format!("trie-runs-{}", std::process::id()));
    let folder = dir.to_str().unwrap();
    let mut nodes = Nodes::new();
    let mut state = Map::new();
    let mut updates = Vec::new();
    for d in (0..16).rev() {
        for low in [0, 15] {
            let mut key = vec![0; 32];
            key[0] = d << 4;
            key[31] = low;
            updates.push((key, vec![d + 1; if low == 0 { 1 } else { 40 }]));
        }
    }
    let root = edit(&mut nodes, EMPTY_ROOT, &mut state, updates);
    let (mut disk, _) = Disk::open(folder).unwrap();
    nodes.write(&mut disk, &root, None).unwrap();
    disk.commit(&root).unwrap();
    drop(disk);
    drop(nodes);
    let (disk, _) = Disk::open(folder).unwrap();
    let mut nodes = Nodes::on(disk);
    for survivor in 0..16 {
        let mut now = state.clone();
        let mut batch = Vec::new();
        for key in state.keys() {
            if key[0] >> 4 != survivor {
                batch.push((key.clone(), Vec::new()));
            }
        }
        let next = edit(&mut nodes, root, &mut now, batch);
        let mut start = vec![0; 32];
        start[0] = survivor << 4;
        check(&mut nodes, &next, &now, &start);
        start[31] = 7;
        check(&mut nodes, &next, &now, &start);
        check(&mut nodes, &root, &state, &start);
    }
    drop(nodes);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Insert into the middle of a persisted extension, then remove the
/// intruder. The surviving child is a branch or another extension.
#[test]
fn disk_extension_splits_and_rejoins_at_each_digit() {
    let dir = std::env::temp_dir().join(format!("trie-split-{}", std::process::id()));
    let folder = dir.to_str().unwrap();
    let mut maker = Nodes::new();
    let mut base = Map::new();
    let left = vec![0; 32];
    let mut right = left.clone();
    right[31] = 15;
    let old = edit(
        &mut maker,
        EMPTY_ROOT,
        &mut base,
        vec![(left.clone(), vec![1]), (right.clone(), vec![2; 40])],
    );
    let (mut disk, _) = Disk::open(folder).unwrap();
    maker.write(&mut disk, &old, None).unwrap();
    disk.commit(&old).unwrap();
    drop((maker, disk));
    let (disk, _) = Disk::open(folder).unwrap();
    let mut nodes = Nodes::on(disk);
    for depth in 0..63 {
        let mut state = base.clone();
        let mut outsider = left.clone();
        outsider[depth / 2] = if depth % 2 == 0 { 0xe0 } else { 0x0e };
        let mut absent = outsider.clone();
        absent[0] |= 0x80;
        absent[31] = 5;
        let changes = vec![(absent, Vec::new()), (outsider.clone(), vec![3; 32])];
        nodes.start_uses();
        let split = edit(&mut nodes, old, &mut state, changes.clone());
        let mut replay = Nodes::new();
        for raw in nodes.take_uses().unwrap() {
            replay.add(raw);
        }
        assert_eq!(replay.update(&old, changes), Ok(split));
        check(&mut nodes, &split, &state, &outsider);
        let joined = edit(&mut nodes, split, &mut state, vec![(outsider, Vec::new())]);
        assert_eq!(joined, old);
        check(&mut nodes, &joined, &base, &left);
    }
    drop(nodes);
    std::fs::remove_dir_all(dir).unwrap();
}

/// A single batch can split a path and then collapse that very fork.
/// The only survivor may be a new leaf or another compressed path.
#[test]
fn split_then_collapse_in_one_batch() {
    let left = vec![0; 32];
    let mut right = left.clone();
    right[31] = 1;
    let mut original = Map::new();
    let mut nodes = Nodes::new();
    let root = edit(
        &mut nodes,
        EMPTY_ROOT,
        &mut original,
        vec![(left.clone(), vec![1; 40]), (right.clone(), vec![2; 40])],
    );
    for at in 0..63 {
        let mut outside = left.clone();
        outside[at / 2] = if at % 2 == 0 { 0xf0 } else { 0x0f };
        let mut second = outside.clone();
        second[31] |= 2;
        for pair in [false, true] {
            let mut state = original.clone();
            let mut batch = vec![
                (outside.clone(), vec![]),
                (left.clone(), vec![]),
                (second.clone(), vec![6; 40]),
                (outside.clone(), vec![9]),
                (right.clone(), vec![]),
            ];
            if !pair {
                batch.push((second.clone(), vec![]));
            }
            nodes.start_trial();
            nodes.start_uses();
            let wanted = edit(&mut nodes, root, &mut state, batch.clone());
            let witness = nodes.take_uses().unwrap();
            nodes.end_trial();
            let mut independent = Nodes::new();
            for raw in witness {
                independent.add(raw);
            }
            assert_eq!(independent.update(&root, batch), Ok(wanted));
            check(&mut independent, &wanted, &state, &left);
            check(&mut independent, &wanted, &state, &outside);
            check(&mut nodes, &root, &original, &left);
        }
    }
}

/// The same builder runs on a vacant subtree and on a full range with
/// no supplied proof. Exercise every possible first differing nibble.
#[test]
fn fresh_ranges_agree_at_every_split() {
    for depth in 0..64 {
        let mut nodes = Nodes::new();
        let mut state = Map::new();
        let mut changes = Vec::new();
        for digit in (0..16u8).rev() {
            let mut key = vec![0xab; 32];
            let byte = &mut key[depth / 2];
            if depth % 2 == 0 {
                *byte = (digit << 4) | (*byte & 15);
            } else {
                *byte = (*byte & 240) | digit;
            }
            changes.push((key.clone(), vec![1]));
            changes.push((key.clone(), Vec::new()));
            changes.push((key, vec![digit + 1; 28 + usize::from(digit % 2)]));
        }
        let root = edit(&mut nodes, EMPTY_ROOT, &mut state, changes);
        let mut entries: Changes = state.clone().into_iter().collect();
        let range = crate::check_range(&root, &[0; 32], &entries, &[]).unwrap();
        assert!(!range.has_more);
        assert!(range.partial.is_empty());
        let mut replay = Nodes::new();
        for (hash, raw) in range.whole {
            assert_eq!(replay.add(raw), hash);
        }
        check(&mut replay, &root, &state, &[0; 32]);
        for (key, value) in &entries {
            assert_eq!(replay.get(&root, key), Ok(Some(value.clone())));
        }
        entries.remove(7);
        assert!(crate::check_range(&root, &[0; 32], &entries, &[]).is_err());
    }
}

/// With 63 digits in common both leaf suffixes are empty. A value of
/// 28 bytes gives a 31-byte leaf, while 29 bytes gives a 32-byte leaf.
#[test]
fn fresh_inline_boundary_survives_leaf_replacement() {
    let mut nodes = Nodes::new();
    let mut state = Map::new();
    let a = vec![0; 32];
    let mut b = a.clone();
    b[31] = 15;
    let entries = vec![(a.clone(), vec![7; 28]), (b.clone(), vec![8; 29])];
    let root = edit(&mut nodes, EMPTY_ROOT, &mut state, entries);
    let short = nodes.proof(&root, &a).unwrap();
    let long = nodes.proof(&root, &b).unwrap();
    assert_eq!(short.len(), 2);
    assert_eq!(long.len(), 3);
    assert_eq!(long[2].len(), 32);
    let mut from_one = Map::new();
    let one = edit(
        &mut nodes,
        EMPTY_ROOT,
        &mut from_one,
        vec![(b.clone(), vec![8; 29])],
    );
    let rebuilt = edit(
        &mut nodes,
        one,
        &mut from_one,
        vec![(a.clone(), vec![7; 28])],
    );
    assert_eq!(rebuilt, root);
    assert_eq!(nodes.proof(&rebuilt, &a).unwrap(), short);
    check(&mut nodes, &rebuilt, &from_one, &b);
    assert_eq!(
        edit(&mut nodes, root, &mut state, vec![(a, vec![]), (b, vec![])]),
        EMPTY_ROOT
    );
    assert!(crate::check_range(&EMPTY_ROOT, &[0; 32], &[], &[]).is_ok());
}
