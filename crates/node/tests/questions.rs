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

/// Since Amsterdam, a byte of new code costs 1530 gas, so that the largest contract needs
/// more gas than a call may use for anything else.
#[test]
fn calls_can_make_the_largest_contract() {
    let (mut node, folder) = open("largest");
    // Returns so many zeros as its code.
    let create = |size: usize, more: &str| {
        let gas = r#""gas":"0xbebc200","#;
        format!(r#"{{{}"data":"0x62{size:06x}5ff3"{more}}}"#, gas)
    };
    let used = |answer: &Json| {
        let text = answer.get("result").unwrap().text().unwrap();
        u64::from_str_radix(&text[2..], 16).unwrap()
    };
    let largest = create(65_536, "");
    let answer = respond(&mut node, "eth_call", &format!("[{largest}]"));
    assert_eq!(
        answer.get("result").unwrap().text().unwrap().len(),
        2 + 2 * 65_536
    );
    let gas = used(&respond(
        &mut node,
        "eth_estimateGas",
        &format!("[{largest}]"),
    ));
    assert!(gas > 65_536 * 1530 && gas < 105_000_000, "{gas}");
    // What it says is enough, and half of it isn't.
    for (gas, is_enough) in [(gas, true), (gas / 2, false)] {
        let call = format!(r#"[{{"gas":"{gas:#x}","data":"0x620100005ff3"}}]"#);
        let answer = respond(&mut node, "eth_call", &call);
        assert_eq!(answer.get("result").is_some(), is_enough, "{answer:?}");
    }
    let larger = create(65_537, "");
    for method in ["eth_call", "eth_estimateGas"] {
        let answer = respond(&mut node, method, &format!("[{larger}]"));
        assert!(answer.get("error").is_some(), "{answer:?}");
    }
    // Simulated calls stay at 50 million, which is in their hashes if they name no gas.
    let block = r#"[{"returnFullTransactions":true,"blockStateCalls":[
        {"blockOverrides":{"gasLimit":"0xbebc200"},"calls":[{"data":"0x"},{"data":"0x"}]}]}]"#;
    let answer = respond(&mut node, "eth_simulateV1", block);
    let block = &answer.get("result").unwrap().items()[0];
    let gas_of = |list: &str, i: usize, name: &str| {
        let text = block.get(list).unwrap().items()[i].get(name).unwrap();
        u64::from_str_radix(&text.text().unwrap()[2..], 16).unwrap()
    };
    assert_eq!(gas_of("transactions", 0, "gas"), 50_000_000);
    let rest = 50_000_000 - gas_of("calls", 0, "gasUsed");
    assert_eq!(gas_of("transactions", 1, "gas"), rest);

    // All else has as much gas as before: this returns what is left at its start.
    let left = r#"[{"gas":"0xbebc200","to":"0x00000000000000000000000000000000000000aa"},
        "latest",{"0x00000000000000000000000000000000000000aa":{"code":"0x5a5f5260205ff3"}}]"#;
    let gas = used(&respond(&mut node, "eth_call", left));
    assert!(gas < 50_000_000 && gas > 49_900_000, "{gas}");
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

/// Whoever reads that a call has too little gas tries again with more.
#[test]
fn simulations_say_why_a_call_has_failed() {
    let (mut node, folder) = open("reasons");
    let address = "0x00000000000000000000000000000000000000aa";
    for (code, wanted) in [
        ("0xfe", "invalid opcode: INVALID"),
        ("0x01", "stack underflow (0 <=> 2)"),
        ("0x5f56", "invalid jump destination"),
        ("0x5b5f56", "out of gas"),
        ("0x5f5ffd", "execution reverted"),
    ] {
        let parameters = format!(
            r#"[{{"blockStateCalls":[{{"stateOverrides":{{"{address}":{{"code":"{code}"}}}},
            "calls":[{{"gas":"0x186a0","to":"{address}"}},{{"gas":"0x186a0","to":"0x{}"}}]}}]}}]"#,
            "bb".repeat(20)
        );
        let answer = respond(&mut node, "eth_simulateV1", &parameters);
        let calls = answer.get("result").map(Json::items).unwrap()[0].get("calls");
        let calls = calls.map(Json::items).unwrap();
        let error = calls[0].get("error").unwrap();
        assert_eq!(error.get("message").and_then(Json::text), Some(wanted));
        assert!(calls[1].get("error").is_none());
    }
    let _ = std::fs::remove_dir_all(folder);
}
