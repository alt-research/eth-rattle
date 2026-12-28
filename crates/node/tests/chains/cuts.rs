// An abrupt exit at a named boundary, without unwinding the node or its
// writers. Loss of unsynced bytes is tested separately in the disk crate.
use super::*;
use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const SEED: u64 = 7301;
const CUT: &str = "ETH_RATTLE_CHAINS_CUT";

fn stop(tester: &Tester) -> ! {
    fs::write(format!("{}/ready", tester.folder), []).unwrap();
    // EOF if the parent dies instead.
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    panic!("parent went away");
}

fn writer(cut: &str) {
    let mut t = Tester::new(SEED, true);
    for _ in 0..3 {
        t.fill();
    }
    assert!(t.node().flat().unwrap().is_ready());
    let first = t.grow(0, 64);
    t.finalized = first;
    t.follow(first);
    assert!(t.node().save().unwrap());
    assert_eq!(t.node().saved(), 64);

    // Use the production merge threshold, without any test-only switches
    // on the node. These small objects are like old, unreferenced code.
    let merge = if cut.starts_with("merge-") {
        let label = t.chain.hash(first);
        let disk = t.node().nodes().disk().unwrap();
        for i in 0..1u64 << 20 {
            let value = i.to_be_bytes();
            disk.add(&keccak256(&value), &value).unwrap();
        }
        disk.commit(&label).unwrap();
        Some(t.node().start_merge().unwrap())
    } else {
        None
    };
    // Start a copy before the next save. It must pick up both states.
    t.copy(true);
    let copier = t.copier.take().unwrap();
    let last = t.grow(first, 64);
    t.finalized = last;
    t.follow(last);
    let save = t.node().start_save().unwrap().unwrap();
    if cut == "save-started" {
        stop(&t);
    }
    let blocked = format!("{}/0/tries/head.new", t.folder);
    if cut == "save-failed" {
        fs::create_dir(&blocked).unwrap();
    }
    let saved = std::thread::spawn(move || save.run()).join().unwrap();
    if cut == "save-failed" {
        // Flat has written its record but the trie head is still old.
        assert!(t.node().end_save(saved).is_err());
        fs::remove_dir(blocked).unwrap();
        stop(&t);
    }
    if cut == "save-published" {
        assert_eq!(t.node().saved(), 64);
        stop(&t);
    }
    t.node().end_save(saved).unwrap();
    assert_eq!(t.node().saved(), 128);
    if let Some(merge) = merge {
        let reader = t.node().view().unwrap();
        merge.run().unwrap();
        if cut == "merge-prepared" {
            stop(&t);
        }
        let left = t.node().end_merge(merge, Ok(())).unwrap();
        assert!(left.is_in_use());
        assert!(
            reader
                .find(&keccak256(&0u64.to_be_bytes()))
                .unwrap()
                .is_some()
        );
        stop(&t);
    }

    loop {
        match t.node().next_round(&copier, 1).unwrap() {
            Round::Copy(views) => {
                copier.work(&views[0]);
                copier.end_round().unwrap();
            }
            Round::Finish(label) => {
                assert_eq!(label, t.chain.hash(last));
                let mut prepared = copier.prepare(t.node().start_moving()).unwrap();
                if cut == "copy-prepared" {
                    stop(&t);
                }
                copier.finish(&label).unwrap();
                if cut == "copy-published" {
                    stop(&t);
                }
                let old = t.node().use_copy_apart(&copier, &mut prepared).unwrap();
                if cut == "copy-installed" {
                    stop(&t);
                }
                old.remove();
                assert_eq!(cut, "copy-cleaned");
                stop(&t);
            }
        }
    }
}

fn interrupted(cut: &str) -> std::path::PathBuf {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "cuts::restart_at_storage_boundaries",
            "--nocapture",
        ])
        .env(CUT, cut)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let dir = test_dir(SEED, true, child.id());
    let start = Instant::now();
    while !dir.join("ready").exists() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("{cut}: writer exited early, {status}");
        }
        if start.elapsed() > Duration::from_secs(90) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{cut}: no checkpoint");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child.kill().unwrap();
    assert_eq!(child.wait().unwrap().signal(), Some(9));
    dir
}

fn same_state(node: &mut Node, chain: &Chain, index: usize) {
    let block = &chain.blocks[index];
    let hash = chain.hash(index);
    let found = node.block(&hash).unwrap();
    assert_eq!(found.header.state_root, block.header.state_root);
    assert_eq!(found.header.receipts_root, block.header.receipts_root);
    let state = node.state(&hash).unwrap();
    assert_eq!(state.root(), block.header.state_root);
    assert_eq!(values(state), block.values);
    assert!(state.problem().is_none());
}

#[test]
fn restart_at_storage_boundaries() {
    if let Ok(cut) = std::env::var(CUT) {
        return writer(&cut);
    }
    let mut chain = Chain::new(true);
    let mut random = Random(SEED);
    for i in 0..192 {
        chain.add(i, &mut random);
    }
    for cut in [
        "save-started",
        "save-failed",
        "save-published",
        "merge-prepared",
        "merge-published",
        "copy-prepared",
        "copy-published",
        "copy-installed",
        "copy-cleaned",
    ] {
        let dir = interrupted(cut);
        let folder = dir.join("0");
        let folder = folder.to_str().unwrap();
        let old = matches!(cut, "save-started" | "save-failed");
        let saved = if old { 64 } else { 128 };
        let tries = format!("{folder}/tries");
        assert_eq!(
            disk::Disk::label(&tries).unwrap().unwrap(),
            chain.hash(saved)
        );
        let mut node = open(folder, true);
        assert_eq!(node.saved(), saved as u64, "{cut}");
        // The published copy and the old disk carry the same label.
        // Check which actual file survived the switch as well.
        let copied = matches!(cut, "copy-published" | "copy-installed" | "copy-cleaned");
        let generation = if copied { 1 } else { 0 };
        assert_eq!(
            node.nodes().disk().unwrap().path(),
            format!("{tries}/pieces-{generation}")
        );
        if cut.starts_with("merge-") {
            let table = if cut == "merge-published" { 1 } else { 0 };
            assert!(Path::new(&format!("{tries}/table-{table}")).exists());
        }
        assert!(node.flat().unwrap().is_ready());
        let head = node.head_header().number as usize;
        if cut == "save-started" {
            assert!((64..=128).contains(&head));
        } else {
            assert_eq!(head, 128, "{cut}");
        }
        assert_eq!(node.head, chain.hash(head));
        same_state(&mut node, &chain, 64);
        same_state(&mut node, &chain, head);
        if cut.starts_with("merge-") {
            let view = node.view().unwrap();
            for i in [0u64, 1, (1 << 19) - 1, (1 << 20) - 1] {
                let value = i.to_be_bytes();
                assert_eq!(view.get(&keccak256(&value)).unwrap().unwrap(), value);
            }
        }
        println!("{cut}: saved {saved}, restored {head}");

        // Continue from the recovered chain, including any unconfirmed
        // blocks the first cut lost. Check an independent witness replay.
        for i in head + 1..=192 {
            assert_eq!(node.insert(chain.blocks[i].payload.clone()), Status::Valid);
        }
        let hash = chain.hash(192);
        assert!(
            node.choose(&Forkchoice {
                head: hash,
                safe: hash,
                finalized: hash
            }) == Choice::Taken
        );
        let bytes = &chain.blocks[192].payload.block;
        let witness = node.witness(&chain.hash(191), bytes).unwrap().unwrap();
        let headers = witness
            .headers
            .iter()
            .map(|raw| Header::decode(raw, &chain.config).unwrap().0)
            .collect();
        let parent = Head::from_witness(headers, witness.nodes, witness.codes).unwrap();
        let replay = chain::execute_block(&chain.config, &parent, bytes).unwrap();
        assert_eq!(replay.header.hash, hash);
        assert!(node.save().unwrap());
        drop(node);
        let mut node = open(folder, true);
        assert_eq!(node.head, hash);
        assert_eq!(node.saved(), 192);
        same_state(&mut node, &chain, 192);
        drop(node);
        fs::remove_dir_all(dir).unwrap();
    }
}
