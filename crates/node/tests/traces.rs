// What the traces of go-ethereum's and Parity's clients show of small contracts.

use json::{Json, write};
use node::Node;

const GENESIS: &[u8] = include_bytes!("../../../bin/client/tests/genesis.json");

fn start(name: &str) -> (Node, std::path::PathBuf) {
    let (config, first) = genesis::read(&json::parse(GENESIS).unwrap()).unwrap();
    let folder =
        std::env::temp_dir().join(format!("eth-rattle-traces-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let (node, _) = Node::open(config, first, folder.to_str().unwrap()).unwrap();
    (node, folder)
}

fn ask(node: &mut Node, method: &str, parameters: &str) -> Json {
    let text = format!(r#"{{"id":1,"method":"{method}","params":{parameters}}}"#);
    let request = json::parse(text.as_bytes()).unwrap();
    let answer = write(&node::respond(node, &request, false, &mut Vec::new()));
    json::parse(answer.as_bytes()).unwrap()
}

/// A part of an answer, such as `0.action.gas`.
fn part(answer: &Json, path: &str) -> String {
    let mut at = answer;
    for name in path.split('.') {
        at = match name.parse::<usize>() {
            Ok(index) => &at.items()[index],
            Err(_) => at.get(name).unwrap_or(&Json::Null),
        };
    }
    write(at).replace('"', "")
}

fn check(answer: &Json, wanted: &[(&str, &str)]) {
    for (path, value) in wanted {
        assert_eq!(part(answer, path), *value, "{path} of {}", write(answer));
    }
}

/// Traces a call of 0xaa. That asks SHA-256 for four bytes, then calls 0xbb with the same four
/// and 32 more, which reverts.
fn trace(node: &mut Node, options: &str) -> Json {
    let code = "0x6312345678\
                60e01b\
                600052\
                60006000600460006002\
                5afa50\
                6000600060246000600060bb\
                5af15000";
    let parameters = format!(
        r#"[{{"to":"0x00000000000000000000000000000000000000aa","data":"0xaabbccdd"}},"latest",
        {{{options},"stateOverrides":{{
        "0x00000000000000000000000000000000000000aa":{{"code":"{code}"}},
        "0x00000000000000000000000000000000000000bb":{{"code":"0x60006000fd"}}}}}}]"#
    );
    ask(node, "debug_traceCall", &parameters)
}

#[test]
fn shows_calls_in_a_flat_list() {
    let (mut node, folder) = start("flat");
    let answer = trace(&mut node, r#""tracer":"flatCallTracer""#);
    let calls = answer.get("result").unwrap();
    assert_eq!(calls.items().len(), 2);
    let target = "0x00000000000000000000000000000000000000bb";
    check(
        calls,
        &[
            ("0.subtraces", "1"),
            ("0.traceAddress", "[]"),
            ("0.error", "null"),
            ("0.result.output", "0x"),
            ("0.transactionHash", "null"),
            ("1.type", "call"),
            ("1.traceAddress", "[0]"),
            ("1.action.callType", "call"),
            ("1.action.to", target),
            ("1.error", "execution reverted"),
            ("1.result.gasUsed", "0x6"),
        ],
    );

    let options = r#""tracer":"flatCallTracer","tracerConfig":
        {"convertParityErrors":true,"includePrecompiles":true}"#;
    let answer = trace(&mut node, options);
    let calls = answer.get("result").unwrap();
    assert_eq!(calls.items().len(), 3);
    check(
        calls,
        &[
            ("0.subtraces", "2"),
            ("1.action.callType", "staticcall"),
            ("2.traceAddress", "[1]"),
            ("2.error", "Reverted"),
        ],
    );
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn runs_several_tracers_at_once() {
    let (mut node, folder) = start("several");
    let options = r#""tracer":"muxTracer","tracerConfig":
        {"4byteTracer":{},"callTracer":{"onlyTopCall":true},"noopTracer":{}}"#;
    let answer = trace(&mut node, options);
    check(
        &answer,
        &[
            ("result.4byteTracer", "{0x12345678-32:1,0xaabbccdd-0:1}"),
            ("result.callTracer.type", "CALL"),
            ("result.callTracer.calls", "null"),
            ("result.noopTracer", "{}"),
        ],
    );
    // The same tracer twice would only make the answer larger.
    for own in [
        r#"{"noopTracer":{},"noopTracer":{}}"#,
        r#"{"muxTracer":{}}"#,
    ] {
        let options = format!(r#""tracer":"muxTracer","tracerConfig":{own}"#);
        assert!(trace(&mut node, &options).get("error").is_some());
    }
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn traces_calls_that_follow_each_other() {
    let (mut node, folder) = start("parity");
    // It creates a contract that adds 1 to its slot 0, and calls that twice. The address is the
    // first one of the account zero.
    let contract = "0xbd770416a3345f91e4b34576cb804a576fa48eb1";
    let wanted = r#"["trace","stateDiff","vmTrace"]"#;
    let parameters = format!(
        r#"[[[{{"gas":"0xfffff","data":"0x6860005460010160005560005260096017f3"}},{wanted}],
        [{{"gas":"0xfffff","to":"{contract}"}},{wanted}],
        [{{"gas":"0xfffff","to":"{contract}"}},["trace"]]],"latest"]"#
    );
    let answer = ask(&mut node, "trace_callMany", &parameters);
    let key = "0x0000000000000000000000000000000000000000000000000000000000000000";
    let slot = format!("result.1.stateDiff.{contract}.storage.{key}.*.to");
    let one = "0x0000000000000000000000000000000000000000000000000000000000000001";
    let code = format!("result.0.stateDiff.{contract}.code.+");
    check(
        &answer,
        &[
            ("result.0.trace.0.type", "create"),
            ("result.0.trace.0.result.address", contract),
            ("result.0.trace.0.result.code", "0x600054600101600055"),
            (&code, "0x600054600101600055"),
            ("result.1.trace.0.action.callType", "call"),
            ("result.1.trace.0.traceAddress", "[]"),
            (&slot, one),
            ("result.1.vmTrace.code", "0x600054600101600055"),
            ("result.1.vmTrace.ops.1.pc", "2"),
            ("result.1.vmTrace.ops.1.cost", "2100"),
            ("result.1.vmTrace.ops.1.ex.push", "[0x0]"),
            ("result.1.vmTrace.ops.5.ex.store.key", "0x0"),
            ("result.1.vmTrace.ops.5.ex.store.val", "0x1"),
            ("result.2.stateDiff", "null"),
            ("result.2.vmTrace", "null"),
            ("result.2.trace.0.error", "null"),
        ],
    );
    std::fs::remove_dir_all(&folder).unwrap();
}

/// Accounts and the block can be different for calls in this form too.
#[test]
fn changes_come_before_the_calls() {
    let (mut node, folder) = start("changed-calls");
    // It gives the block's number.
    let to = "0x3333333333333333333333333333333333333333";
    let call = format!(r#"{{"to":"{to}","gas":"0xfffff"}}"#);
    let changes = format!(r#"{{"{to}":{{"code":"0x4360005260206000f3"}}}},{{"number":"0x2a"}}"#);
    let output = |path: &str| format!("{path}.trace.0.result.output");
    let number = "0x000000000000000000000000000000000000000000000000000000000000002a";
    let one = format!(r#"[{call},["trace"],"latest",{changes}]"#);
    let answer = ask(&mut node, "trace_call", &one);
    check(&answer, &[(&output("result"), number)]);
    let many = format!(r#"[[[{call},["trace"]],[{call},["trace"]]],"latest",{changes}]"#);
    let answer = ask(&mut node, "trace_callMany", &many);
    check(
        &answer,
        &[(&output("result.0"), number), (&output("result.1"), number)],
    );
    let plain = format!(r#"[{call},["trace"],"latest",null]"#);
    let answer = ask(&mut node, "trace_call", &plain);
    check(&answer, &[(&output("result"), "0x")]);

    // What isn't known has to be an error.
    let wrong = format!(r#"[{call},["trace"],"latest",{{"{to}":{{"kode":"0x"}}}}]"#);
    let answer = ask(&mut node, "trace_call", &wrong);
    check(&answer, &[("error.code", "-32602")]);
    let answer = ask(
        &mut node,
        "debug_traceCall",
        &format!(r#"[{call},"latest",{{"txIndex":"0x0"}}]"#),
    );
    check(&answer, &[("error.code", "-32602")]);
    std::fs::remove_dir_all(&folder).unwrap();
}

/// What is in a request, and is almost right.
#[test]
fn reads_requests_strictly() {
    let (mut node, folder) = start("strict");
    let topic = format!("0x{}", "11".repeat(32));
    let logs = format!(r#"[{{"fromBlock":"0x0","topics":[[null,"{topic}"]]}}]"#);
    let answer = ask(&mut node, "eth_getLogs", &logs);
    check(&answer, &[("result", "[]"), ("error", "null")]);
    for address in ["0x123", &format!("0x{}", "1".repeat(39))] {
        let answer = ask(
            &mut node,
            "eth_getBalance",
            &format!(r#"["{address}","latest"]"#),
        );
        check(&answer, &[("error.code", "-32602")]);
    }
    for (id, code) in [
        ("[1]", "-32600"),
        ("{}", "-32600"),
        ("\"a\"", "null"),
        ("null", "null"),
    ] {
        let text = format!(r#"{{"id":{id},"method":"eth_chainId","params":[]}}"#);
        let request = json::parse(text.as_bytes()).unwrap();
        let answer = node::respond(&mut node, &request, false, &mut Vec::new());
        check(&answer, &[("error.code", code)]);
    }
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn shows_what_an_instruction_could_not_pay() {
    let (mut node, folder) = start("unpaid");
    // PUSH1 0, SLOAD with 1,000 gas.
    let parameters = r#"[{"gas":"0x3e80","to":"0x00000000000000000000000000000000000000aa"},
        "latest",{"stateOverrides":{"0x00000000000000000000000000000000000000aa":
        {"code":"0x600054"}}}]"#;
    let answer = ask(&mut node, "debug_traceCall", parameters);
    check(
        &answer,
        &[
            ("result.failed", "true"),
            ("result.structLogs.1.op", "SLOAD"),
            ("result.structLogs.1.gasCost", "0"),
            ("result.structLogs.1.error", "out of gas"),
        ],
    );
    std::fs::remove_dir_all(&folder).unwrap();
}
