// What a trace shows of a call, and that it leaves the state as it was.

use std::collections::BTreeMap;

use chain::{Changes, Config, Head, Header, Limits, MAINNET_DEPOSIT_CONTRACT, Rules, Transaction};
use evm::{Address, REVERTED, State, Trace, TraceOptions};
use u256::U256;

const SENDER: Address = [1; 20];
const CALLER: Address = [0xaa; 20];
const CALLEE: Address = [0xbb; 20];

fn head() -> (Config, Head) {
    let config = Config {
        chain_id: 1,
        deposit_contract: MAINNET_DEPOSIT_CONTRACT,
        before_merge: Vec::new(),
        terminal_difficulty: u256::ZERO,
        dao_block: None,
        other_blocks: Vec::new(),
        forks: vec![(0, Rules::CANCUN)],
        end: None,
    };
    let mut state = State::new();
    let ether = U256::from_u64(1_000_000_000_000_000_000);
    state.insert_account(SENDER, 4, ether, Vec::new(), BTreeMap::new());
    // It writes 7 to slot 1, logs nothing, calls the other one with a value of 5 and
    // 10000 gas, and logs nothing again.
    let mut code = vec![0x60, 0x07, 0x60, 0x01, 0x55, 0x5f, 0x5f, 0xa0];
    code.extend_from_slice(&[0x5f, 0x5f, 0x5f, 0x5f, 0x60, 0x05, 0x73]);
    code.extend_from_slice(&CALLEE);
    code.extend_from_slice(&[0x61, 0x27, 0x10, 0xf1, 0x5f, 0x5f, 0xa0]);
    let mut slots = BTreeMap::new();
    slots.insert(u256::ONE, U256::from_u64(6));
    state.insert_account(CALLER, 1, U256::from_u64(9), code, slots);
    // This logs nothing, reads slot 2 and reverts with a byte.
    let code = vec![0x5f, 0x5f, 0xa0, 0x60, 0x02, 0x54, 0x60, 0x01, 0x5f, 0xfd];
    state.insert_account(CALLEE, 1, u256::ZERO, code, BTreeMap::new());
    let header = Header {
        state_root: state.commit().unwrap(),
        gas_limit: 30_000_000,
        ..Header::default()
    };
    (config, Head::new(header, state))
}

fn trace(options: &TraceOptions) -> Trace {
    let (config, mut head) = head();
    let call = Transaction {
        kind: 2,
        chain_id: Some(1),
        nonce: 0,
        max_priority_fee: u256::ZERO,
        max_fee: u256::ZERO,
        gas: 100_000,
        to: Some(CALLER),
        value: u256::ZERO,
        data: Vec::new(),
        access_list: Vec::new(),
        max_blob_fee: u256::ZERO,
        blob_hashes: Vec::new(),
        authorizations: Vec::new(),
        sender: SENDER,
        frames: None,
    };
    let root = head.state.root();
    let changes = Changes::default();
    let trial = head
        .attempt(&config, &changes, &call, Limits::default())
        .unwrap();
    let trace = head
        .trace_attempt(&config, &changes, &call, options)
        .unwrap();
    assert!(trial.success && head.state.trace.is_none());
    assert_eq!(head.state.root(), root);
    assert_eq!(head.state.slot(&CALLER, &u256::ONE), U256::from_u64(6));
    assert_eq!(trace.gas.paid, trial.gas_used);
    assert_eq!(trace.calls[0].gas_used, trial.gas_used);
    trace
}

#[test]
fn shows_calls() {
    let options = TraceOptions {
        nested: true,
        logs: true,
        ..TraceOptions::default()
    };
    let trace = trace(&options);
    assert!(trace.steps.is_empty());
    assert_eq!(trace.calls.len(), 2);
    let (outer, inner) = (&trace.calls[0], &trace.calls[1]);
    assert_eq!((outer.from, outer.to), (SENDER, Some(CALLER)));
    assert_eq!((outer.gas, &outer.error), (100_000, &None));
    let mut places = Vec::new();
    for log in &outer.logs {
        places.push((log.index, log.position));
    }
    assert_eq!(places, [(0, 0), (1, 1)]);
    assert_eq!((inner.from, inner.to), (CALLER, Some(CALLEE)));
    assert_eq!((inner.op, inner.parent), (0xf1, Some(0)));
    assert_eq!(inner.value, U256::from_u64(5));
    // The stipend comes on top.
    assert_eq!(inner.gas, 12_300);
    // LOG0, SLOAD, the memory, and three for each PUSH but two for PUSH0.
    assert_eq!(inner.gas_used, 375 + 2100 + 3 + 2 * 3 + 3 * 2);
    assert_eq!(inner.error.as_deref(), Some(REVERTED));
    assert_eq!(inner.output, [0]);
}

#[test]
fn shows_accounts_before_and_after() {
    let options = TraceOptions {
        accounts: true,
        ..TraceOptions::default()
    };
    let accounts = trace(&options).accounts;
    let (before, after) = (&accounts.before, &accounts.after);
    // The sender, the coinbase and the contracts.
    assert_eq!(before.len(), 4);
    assert_eq!((before[&SENDER].nonce, after[&SENDER].nonce), (4, 5));
    assert_eq!(before[&CALLER].slots[&u256::ONE], U256::from_u64(6));
    assert_eq!(after[&CALLER].slots[&u256::ONE], U256::from_u64(7));
    assert_eq!(after[&CALLER].balance, U256::from_u64(9));
    assert_eq!(before[&CALLEE], after[&CALLEE]);
    assert_eq!(before[&CALLEE].slots.len(), 1);
}
