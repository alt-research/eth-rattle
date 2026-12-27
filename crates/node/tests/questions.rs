// What users ask has to give way to the consensus layer.

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use json::{Json, parse};
use node::{Node, Reply, begin};

const GENESIS: &[u8] = include_bytes!("../../../bin/client/tests/genesis.json");

fn open(name: &str) -> (Node, PathBuf) {
    let file = json::parse(GENESIS).unwrap();
    let (config, first) = genesis::read(&file).unwrap();
    let name = format!("eth-rattle-questions-{name}-{}", std::process::id());
    let folder = std::env::temp_dir().join(name);
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let (node, _) = Node::open(config, first, folder.to_str().unwrap()).unwrap();
    (node, folder)
}

fn respond(node: &mut Node, method: &str, parameters: &str) -> Json {
    let text = format!("{{\"id\":1,\"method\":\"{method}\",\"params\":{parameters}}}");
    let request = json::parse(text.as_bytes()).unwrap();
    node::respond(node, &request, false, &mut Vec::new())
}

/// Asks for a call of a contract that stops after many loops.
fn ask(node: &mut Node, method: &str) -> Json {
    // Counts down from 100,000.
    let code = "0x620186a05b600190038060045700";
    let parameters = format!(
        r#"[{{"to":"0x00000000000000000000000000000000000000aa"}},
        "latest",{{"0x00000000000000000000000000000000000000aa":{{"code":"{code}"}}}}]"#
    );
    respond(node, method, &parameters)
}

#[test]
fn stops_for_more_urgent_things() {
    let (mut node, folder) = open("calls");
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

/// Showing what calls do can take longer than the calls.
#[test]
fn traces_stop_for_more_urgent_things() {
    let (mut node, folder) = open("traces");
    let ways = [r#"["trace"]"#, r#"["stateDiff"]"#, r#"["vmTrace"]"#];
    let tracers = [
        "{}",
        r#"{"tracer":"callTracer"}"#,
        r#"{"tracer":"flatCallTracer"}"#,
    ];
    // The first ends after some loops, and the second when its gas is gone.
    let some = r#"{"gas":"0x100000","data":"0x6103e85b600190038060045700"}"#;
    let endless = r#"{"gas":"0x2faf080","data":"0x5b600056"}"#;
    let mut questions = Vec::new();
    for call in [some, endless] {
        for way in ways {
            questions.push((call, "trace_call", format!("[{call},{way}]")));
            let many = vec![format!("[{call},{way}]"); 1000].join(",");
            questions.push((call, "trace_callMany", format!("[[{many}]]")));
        }
        for tracer in tracers {
            let parameters = format!("[{call},\"latest\",{tracer}]");
            questions.push((call, "debug_traceCall", parameters));
        }
    }
    for (call, method, parameters) in &questions {
        if *call == some && *method != "trace_callMany" {
            let answer = respond(&mut node, method, parameters);
            assert!(answer.get("result").is_some(), "{answer:?}");
            assert!(!node.has_stopped);
        }
        let start = Instant::now();
        node.busy.fetch_add(1, Ordering::SeqCst);
        assert!(
            respond(&mut node, method, parameters)
                .get("error")
                .is_some()
        );
        assert!(node.has_stopped);
        node.busy.fetch_sub(1, Ordering::SeqCst);

        node.patience = Duration::from_millis(20);
        let answer = respond(&mut node, method, parameters);
        if *call == endless {
            assert!(answer.get("error").is_some());
            assert!(!node.has_stopped);
        }
        node.patience = Duration::from_secs(5);
        let time = start.elapsed();
        assert!(time < Duration::from_secs(5), "{method} takes {time:?}");
    }
    std::fs::remove_dir_all(&folder).unwrap();
}

/// Nothing can stop a precompiled contract once it runs, and with all the gas that a call can
/// have, it takes longer than the consensus layer waits. So whatever runs calls needs the node
/// only at the start.
#[test]
fn calls_run_without_the_node() {
    let (mut node, folder) = open("without");
    let call = r#"{"data":"0x00"}"#;
    let blocks = format!(r#"[{{"blockStateCalls":[{{"calls":[{call}]}}]}}]"#);
    for (method, parameters) in [
        ("eth_call", format!("[{call}]")),
        ("eth_estimateGas", format!("[{call}]")),
        ("eth_createAccessList", format!("[{call}]")),
        ("eth_fillTransaction", format!("[{call}]")),
        ("eth_simulateV1", blocks),
        ("debug_traceCall", format!("[{call},\"latest\"]")),
        ("trace_call", format!("[{call},[\"trace\"]]")),
        ("trace_callMany", format!("[[[{call},[\"trace\"]]]]")),
    ] {
        let request = format!("{{\"id\":7,\"method\":\"{method}\",\"params\":{parameters}}}");
        let request = parse(request.as_bytes()).unwrap();
        let reply = begin(&mut node, &request, None);
        assert!(matches!(reply, Reply::Planned(..)), "{method}");
        // Another question that comes between doesn't matter.
        respond(
            &mut node,
            "eth_getBalance",
            "[\"0x0000000000000000000000000000000000000000\"]",
        );
        let answer = reply.finish().unwrap();
        assert!(answer.get("result").is_some(), "{method}: {answer:?}");
    }
    std::fs::remove_dir_all(&folder).unwrap();
}
