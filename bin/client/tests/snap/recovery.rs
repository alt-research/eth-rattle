// A block remains known after pruning even when no local state can
// reach it. A real peer still has the state of the other branch.
use super::*;

fn accept(client: &Client, block: &Json) {
    wait_until(
        "the block stays unexecuted",
        &|| match status(&client.insert(block)) {
            "VALID" => true,
            "SYNCING" => false,
            other => panic!("unexpected status {other}"),
        },
    );
    assert!(is_at(client, block));
}

fn compare_head(client: &Client, peer: &Client, number: u64) {
    let height = format!("{number:#x}");
    assert_eq!(client.text("eth_blockNumber", "[]"), height);
    assert_eq!(peer.text("eth_blockNumber", "[]"), height);
    assert_eq!(state_root(client, "latest"), state_root(peer, "latest"));
    // Also read state. Matching headers alone say nothing about
    // whether the account from the latest withdrawal can be read.
    let address = to_hex(&keccak256(&(1000 + number).to_be_bytes())[..20]);
    let query = format!("[\"{address}\",\"latest\"]");
    let balance = peer.text("eth_getBalance", &query);
    assert_ne!(balance, "0x0");
    assert_eq!(client.text("eth_getBalance", &query), balance);
}

fn pruned_fork(backup: Option<&Client>) -> (Client, Client, Json) {
    make_fork(backup, 1)
}

fn make_fork(backup: Option<&Client>, accounts: u64) -> (Client, Client, Json) {
    let peer = Client::start_with(folder("retained"), GENESIS, &["--listen", "127.0.0.1:0"]);
    let mut client = Client::start("pruned");
    for i in 1..=10 {
        let block = grow(&peer, i..=i, 1);
        accept(&client, &block);
        if let Some(other) = backup {
            accept(other, &block);
        }
    }
    let original = grow(&client, 11..=522, 1);
    client.restart(&[]);
    wait_until("original chain", &|| is_at(&client, &original));

    // Execute both forks locally. The common ancestor is well
    // outside the window of saved states kept on the original fork.
    let mut branch = Json::Null;
    for slot in 1011..=1384 {
        branch = grow(&peer, slot..=slot, if slot == 1384 { 1 } else { accounts });
        accept(&client, &branch);
        if let Some(other) = backup {
            accept(other, &branch);
        }
    }
    compare_head(&client, &peer, 384);
    assert!(is_at(&client, &original));
    assert_eq!(prune(&client), "Starting");
    wait_until("old generation remains", &|| {
        !client.folder.join("tries/pieces-0").exists()
    });

    client.restart(&["--listen", "127.0.0.1:0", "--flat", "on"]);
    assert_eq!(client.text("net_peerCount", "[]"), "0x0");
    (client, peer, branch)
}

#[test]
fn recovers_a_pruned_fork_from_a_peer() {
    let (mut client, peer, branch) = pruned_fork(None);
    // Select the pruned parent and submit the child just once,
    // before there is any peer. Neither call is retried to make progress.
    assert!(is_at(&client, &branch));
    let root = state_root(&peer, "latest");
    let child = grow(&peer, 1385..=1385, 1);
    assert_eq!(status(&client.insert(&child)), "SYNCING");
    assert!(!is_at(&client, &child));
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&requests);
    let between = Between::start(
        &peer,
        Box::new(move |kind, question, _, answer| {
            if kind == snap::GET_NODES {
                let mut message = Reader::of_list(question).unwrap();
                message.raw().unwrap();
                assert_eq!(message.hash().unwrap(), root);
                observed.fetch_add(1, Ordering::SeqCst);
            }
            Some(answer)
        }),
    );
    client.engine("admin_addPeer", &format!("[\"{}\"]", between.name));
    wait_until("the queued child was not executed", &|| {
        client.text("eth_blockNumber", "[]") == format!("{:#x}", 385)
    });
    assert!(requests.load(Ordering::SeqCst) > 0);
    assert_eq!(status(&client.insert(&child)), "VALID");
    compare_head(&client, &peer, 385);
    for n in 386..=400 {
        let slot = 1000 + n;
        let block = grow(&peer, slot..=slot, 1);
        assert_eq!(status(&client.insert(&block)), "VALID");
        assert!(is_at(&client, &block));
        compare_head(&client, &peer, n);
    }
    client.restart(&["--flat", "on"]);
    assert_eq!(client.text("net_peerCount", "[]"), "0x0");
    compare_head(&client, &peer, 400);
}

/// Both peers are connected before the reorg. Only the first one
/// initially speaks snap/1. Lose it during healing, with a child queued.
#[test]
fn switches_peers_during_recovery() {
    let backup = Client::start_with(folder("backup"), GENESIS, &["--listen", "127.0.0.1:0"]);
    let (client, primary, branch) = pruned_fork(Some(&backup));
    compare_head(&backup, &primary, 384);
    let root = state_root(&backup, "latest");
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&requests);
    let queued = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let submitted = Arc::clone(&queued);
    let first = Between::serve(
        &primary,
        Box::new(move |kind, question, _, answer| {
            if kind == snap::GET_NODES {
                let mut message = Reader::of_list(question).unwrap();
                message.raw().unwrap();
                assert_eq!(message.hash().unwrap(), root);
                assert!(
                    snap::read_answer_strings(&answer)
                        .unwrap()
                        .iter()
                        .any(|bytes| !bytes.is_empty())
                );
                // The first four answers went through. Close the connection
                // on the fifth and never accept another call to this peer.
                if seen.fetch_add(1, Ordering::SeqCst) == 4 {
                    wait_until("child not submitted", &|| submitted.load(Ordering::SeqCst));
                    return None;
                }
            }
            Some(answer)
        }),
        1,
    );
    let connect = |name: &str, count: &str| {
        client.engine("admin_addPeer", &format!("[\"{name}\"]"));
        wait_until("peer not connected", &|| {
            client.text("net_peerCount", "[]") == count
        });
    };
    connect(&first.name, "0x1");
    connect(&enode(&backup), "0x2");
    let child = grow(&backup, 1385..=1385, 1);
    assert!(is_at(&client, &branch));
    assert_eq!(status(&client.insert(&child)), "SYNCING");
    assert!(!is_at(&client, &child));
    queued.store(true, Ordering::SeqCst);
    wait_until("primary did not reach the cutoff", &|| {
        requests.load(Ordering::SeqCst) == 5
    });
    // No further peer, payload or fork choice calls until the child runs.
    wait_until("backup did not take over", &|| {
        client.text("eth_blockNumber", "[]") == "0x181"
    });
    assert_eq!(client.text("net_peerCount", "[]"), "0x1");
    assert_eq!(status(&client.insert(&child)), "VALID");
    compare_head(&client, &backup, 385);
    for n in 386..=640 {
        let slot = 1000 + n;
        let block = grow(&backup, slot..=slot, 1);
        assert_eq!(status(&client.insert(&block)), "VALID");
        assert!(is_at(&client, &block));
        compare_head(&client, &backup, n);
    }
}

#[test]
fn uses_a_retained_peer_when_the_first_has_pruned_the_root() {
    let (client, backup, branch) = pruned_fork(None);
    let (primary, other, old) = pruned_fork(None);
    assert_eq!(hash_of(&branch), hash_of(&old));
    drop(other);
    let root = state_root(&backup, "latest");
    let asked = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&asked);
    let first = Between::start(
        &primary,
        Box::new(move |kind, question, _, answer| {
            if kind == snap::GET_NODES {
                let mut message = Reader::of_list(question).unwrap();
                message.raw().unwrap();
                assert_eq!(message.hash().unwrap(), root);
                assert!(snap::read_answer_strings(&answer).unwrap().is_empty());
                seen.fetch_add(1, Ordering::SeqCst);
            }
            Some(answer)
        }),
    );
    client.engine("admin_addPeer", &format!("[\"{}\"]", first.name));
    wait_until("first not connected", &|| {
        client.text("net_peerCount", "[]") == "0x1"
    });
    client.engine("admin_addPeer", &format!("[\"{}\"]", enode(&backup)));
    wait_until("backup not connected", &|| {
        client.text("net_peerCount", "[]") == "0x2"
    });
    let child = grow(&backup, 1385..=1385, 1);
    assert!(is_at(&client, &branch));
    assert_eq!(status(&client.insert(&child)), "SYNCING");
    assert!(!is_at(&client, &child));
    wait_until("pruned peer not asked", &|| {
        asked.load(Ordering::SeqCst) > 0
    });
    wait_until("backup did not supply the missing state", &|| {
        client.text("eth_blockNumber", "[]") == "0x181"
    });
    assert_eq!(client.text("net_peerCount", "[]"), "0x2");
    assert_eq!(status(&client.insert(&child)), "VALID");
    compare_head(&client, &backup, 385);
    for n in 386..=640 {
        let slot = 1000 + n;
        let block = grow(&backup, slot..=slot, 1);
        assert_eq!(status(&client.insert(&block)), "VALID");
        assert!(is_at(&client, &block));
        compare_head(&client, &backup, n);
    }
}

/// Stop after a private write has reached the file but before the root
/// is published. On a cold start only the last committed state may win.
#[test]
fn restarts_after_a_partial_recovery_write() {
    // Build more than one buffer of missing trie nodes.
    let (mut client, peer, branch) = make_fork(None, 64);
    let root = state_root(&peer, "latest");
    let saved = state_root(&client, "latest");
    let head = client.folder.join("tries/head");
    let committed = std::fs::read(&head).unwrap();
    // The head names the active pieces file even during a generation change.
    let id = u64::from_le_bytes(committed[8..16].try_into().unwrap());
    let pieces = client.folder.join(format!("tries/pieces-{id}"));
    let end = pieces.metadata().unwrap().len();
    let reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cut = Arc::clone(&reached);
    let (send, receive) = std::sync::mpsc::channel::<()>();
    let hold = std::sync::Mutex::new(receive);
    let first = Between::serve(
        &peer,
        Box::new(move |kind, request, _, answer| {
            if kind == snap::GET_NODES {
                let mut message = Reader::of_list(request).unwrap();
                message.raw().unwrap();
                assert_eq!(message.hash().unwrap(), root);
                if pieces.metadata().unwrap().len() > end {
                    cut.store(true, Ordering::SeqCst);
                    let _ = hold.lock().unwrap().recv_timeout(Duration::from_secs(60));
                    return None;
                }
            }
            Some(answer)
        }),
        1,
    );
    let child = grow(&peer, 1385..=1385, 1);
    assert!(is_at(&client, &branch));
    assert_eq!(status(&client.insert(&child)), "SYNCING");
    assert!(!is_at(&client, &child));
    client.engine("admin_addPeer", &format!("[\"{}\"]", first.name));
    wait_until("no partial disk write", &|| reached.load(Ordering::SeqCst));
    assert_eq!(std::fs::read(&head).unwrap(), committed);
    client.stop();
    drop(send);
    let path = std::mem::take(&mut client.folder);
    drop(client);
    let mut client =
        Client::start_with(path, GENESIS, &["--listen", "127.0.0.1:0", "--flat", "on"]);
    assert_eq!(state_root(&client, "latest"), saved);
    assert_eq!(client.text("net_peerCount", "[]"), "0x0");
    assert_eq!(std::fs::read(&head).unwrap(), committed);
    // The consensus client repeats its choice and queued child after a crash.
    assert!(is_at(&client, &branch));
    assert_eq!(status(&client.insert(&child)), "SYNCING");
    assert!(!is_at(&client, &child));
    client.engine("admin_addPeer", &format!("[\"{}\"]", enode(&peer)));
    wait_until("child did not execute after restart", &|| {
        client.text("eth_blockNumber", "[]") == "0x181"
    });
    assert_eq!(status(&client.insert(&child)), "VALID");
    compare_head(&client, &peer, 385);
    for n in 386..=640 {
        let slot = 1000 + n;
        let next = grow(&peer, slot..=slot, 1);
        assert_eq!(status(&client.insert(&next)), "VALID");
        assert!(is_at(&client, &next));
        compare_head(&client, &peer, n);
    }
    client.restart(&["--flat", "on"]);
    assert_eq!(client.text("net_peerCount", "[]"), "0x0");
    compare_head(&client, &peer, 640);
}
