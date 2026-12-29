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
