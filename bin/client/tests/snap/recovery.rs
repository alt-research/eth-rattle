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

#[test]
fn recovers_a_pruned_fork_from_a_peer() {
    let peer = Client::start_with(folder("retained"), GENESIS, &["--listen", "127.0.0.1:0"]);
    let mut client = Client::start("pruned");
    for i in 1..=10 {
        accept(&client, &grow(&peer, i..=i, 1));
    }
    let original = grow(&client, 11..=522, 1);
    client.restart(&[]);
    wait_until("original chain", &|| is_at(&client, &original));

    // Execute both forks locally. The common ancestor is well
    // outside the window of saved states kept on the original fork.
    let mut branch = Json::Null;
    for slot in 1011..=1384 {
        branch = grow(&peer, slot..=slot, 1);
        accept(&client, &branch);
    }
    compare_head(&client, &peer, 384);
    assert!(is_at(&client, &original));
    assert_eq!(prune(&client), "Starting");
    wait_until("old generation remains", &|| {
        !client.folder.join("tries/pieces-0").exists()
    });

    // Select the pruned parent and submit the child just once,
    // before there is any peer. Neither call is retried to make progress.
    client.restart(&["--listen", "127.0.0.1:0", "--flat", "on"]);
    assert_eq!(client.text("net_peerCount", "[]"), "0x0");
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
