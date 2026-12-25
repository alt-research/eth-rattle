// What users ask has to give way to the consensus layer.

use std::sync::atomic::Ordering;
use std::time::Duration;

use json::Json;
use node::Node;

const GENESIS: &[u8] = include_bytes!("../../../bin/client/tests/genesis.json");

/// Asks for a call of a contract that stops after many loops.
fn ask(node: &mut Node, method: &str) -> Json {
    // Counts down from 100,000.
    let code = "0x620186a05b600190038060045700";
    let text = format!(
        r#"{{"id":1,"method":"{method}","params":[{{"to":"0x00000000000000000000000000000000000000aa"}},
        "latest",{{"0x00000000000000000000000000000000000000aa":{{"code":"{code}"}}}}]}}"#
    );
    let request = json::parse(text.as_bytes()).unwrap();
    node::respond(node, &request, false, &mut Vec::new())
}

#[test]
fn stops_for_more_urgent_things() {
    let file = json::parse(GENESIS).unwrap();
    let (config, first) = genesis::read(&file).unwrap();
    let folder = std::env::temp_dir().join(format!("eth-rattle-questions-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let (mut node, _) = Node::open(config, first, folder.to_str().unwrap()).unwrap();

    for method in ["eth_call", "eth_estimateGas", "eth_createAccessList"] {
        let answer = ask(&mut node, method);
        assert!(answer.get("result").is_some(), "{answer:?}");
        assert!(!node.has_stopped);

        // Calls run beside the node, so they look at how many requests are being answered.
        node.busy.fetch_add(1, Ordering::SeqCst);
        assert!(ask(&mut node, method).get("error").is_some());
        assert!(node.has_stopped);
        node.busy.fetch_sub(1, Ordering::SeqCst);

        node.patience = Duration::ZERO;
        assert!(ask(&mut node, method).get("error").is_some());
        // Asking again wouldn't help.
        assert!(!node.has_stopped);
        node.patience = Duration::from_secs(5);
    }
    std::fs::remove_dir_all(&folder).unwrap();
}
