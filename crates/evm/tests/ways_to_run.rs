// Random transactions in every way that a block can run them: one after another byte by byte
// and in the fast form, for a trace, on a witness, with what has run ahead, and by the block's
// access list. All have to give the same.
//
// The variables EVM_SEED and EVM_ROUNDS choose other ones.

use std::fmt::Write;
use std::sync::Arc;

use disk::Disk;
use evm::{
    Accesses, Address, Block, Changes, Drafting, Evm, Fork, Guesses, Hash, Known, Left, Making,
    Meter, Plan, State, Trace, TraceOptions, Transaction, create_address, delegation_to,
    warm_precompiles,
};
use hashes::keccak256;
use threads::Crew;
use trie::Nodes;
use u256::U256;

/// 1 to 4 send transactions, 5 to 9 have code, 10 to 12 are nobody, and this one gets the fees.
const COINBASE: Address = [13; 20];
/// How many init codes there are, each at one place for each creator.
const INITS: u64 = 7;

#[derive(Clone)]
struct Random {
    now: u64,
    /// How many contracts and init codes come up. If they are few, transactions meet more often.
    contracts: u64,
    inits: u64,
    first_init: u64,
}

impl Random {
    fn new(seed: u64) -> Random {
        let mut random = Random {
            now: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
            contracts: 5,
            inits: INITS,
            first_init: 0,
        };
        random.contracts = random.next(5) + 1;
        random.inits = random.next(INITS) + 1;
        random.first_init = random.next(INITS);
        random
    }

    fn next(&mut self, below: u64) -> u64 {
        self.now ^= self.now << 13;
        self.now ^= self.now >> 7;
        self.now ^= self.now << 17;
        (self.now >> 11) % below
    }

    fn contract(&mut self) -> u8 {
        self.next(self.contracts) as u8 + 5
    }

    fn init(&mut self) -> Vec<u8> {
        init((self.first_init + self.next(self.inits)) % INITS)
    }

    fn address(&mut self) -> Address {
        match self.next(12) {
            0..=3 => place(self.contract(), &self.init()),
            4 => {
                // SHA-256 or identity
                let mut out = [0; 20];
                out[19] = 2 * self.next(2) as u8 + 2;
                out
            }
            5..=8 => [self.contract(); 20],
            _ => [self.next(13) as u8 + 1; 20],
        }
    }
}

/// Puts code together.
#[derive(Default)]
struct Code(Vec<u8>);

impl Code {
    fn ops(&mut self, ops: &[u8]) -> &mut Code {
        self.0.extend_from_slice(ops);
        self
    }

    /// PUSH1 to PUSH32
    fn push(&mut self, bytes: &[u8]) -> &mut Code {
        self.0.push(0x5f + bytes.len() as u8);
        self.ops(bytes)
    }

    fn number(&mut self, number: u64) -> &mut Code {
        let bytes = number.to_be_bytes();
        let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(7);
        self.push(&bytes[start..])
    }

    /// PUSH2 with a place that `land` fills in, and JUMP or JUMPI.
    fn jump(&mut self, op: u8) -> usize {
        self.push(&[0, 0]).ops(&[op]);
        self.0.len() - 3
    }

    fn land(&mut self, hole: usize) {
        let place = self.0.len() as u16;
        self.0[hole..hole + 2].copy_from_slice(&place.to_be_bytes());
        self.0.push(0x5b);
    }

    /// Puts bytes to the start of the memory.
    fn store(&mut self, bytes: &[u8]) -> &mut Code {
        for (index, word) in bytes.chunks(32).enumerate() {
            let mut whole = [0; 32];
            whole[..word.len()].copy_from_slice(word);
            self.push(&whole).number(32 * index as u64).ops(&[0x52]);
        }
        self
    }
}

/// The code of a contract that others create.
fn runtime(which: u64) -> Vec<u8> {
    let mut code = Code::default();
    match which {
        // Adds 1 to slot 0 and returns it.
        0 => code.ops(&[
            0x60, 1, 0x60, 0, 0x54, 0x01, 0x80, 0x60, 0, 0x55, 0x60, 0, 0x52, 0x60, 32, 0x60, 0,
            0xf3,
        ]),
        // Gives everything to the caller and goes away.
        1 => code.ops(&[0x33, 0xff]),
        // Pays 1 to the coinbase, and stores what it has left itself.
        2 => code
            .ops(&[0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 1])
            .push(&COINBASE)
            .ops(&[0x5a, 0xf1, 0x50, 0x30, 0x31, 0x60, 1, 0x55]),
        // Clears slot 0 and fails if there was nothing.
        3 => {
            code.ops(&[0x60, 0, 0x54, 0x60, 0, 0x60, 0, 0x55]);
            let hole = code.jump(0x57);
            code.ops(&[0x60, 0, 0x60, 0, 0xfd]);
            code.land(hole);
            &mut code
        }
        _ => &mut code,
    };
    code.0
}

/// Code that creates a contract. The new contract reads its slots first, which are empty.
fn init(which: u64) -> Vec<u8> {
    let mut code = Code::default();
    match which {
        // Goes away before there is any code.
        5 => return code.ops(&[0x60, 3, 0x60, 1, 0x55, 0x33, 0xff]).0.clone(),
        6 => return code.ops(&[0x60, 0, 0x54, 0x60, 0, 0x60, 0, 0xfd]).0.clone(),
        _ => {}
    }
    code.ops(&[0x60, 0, 0x54, 0x60, 7, 0x01, 0x60, 0, 0x55]);
    code.ops(&[0x33, 0x31, 0x60, 1, 0x55]);
    let runtime = runtime(which);
    let size = runtime.len() as u8;
    let start = code.0.len() as u8 + 12;
    code.ops(&[0x60, size, 0x60, start, 0x60, 0, 0x39]);
    code.ops(&[0x60, size, 0x60, 0, 0xf3]).ops(&runtime);
    code.0
}

/// Where CREATE2 puts it for one of the accounts.
fn place(creator: u8, init: &[u8]) -> Address {
    let mut bytes = vec![0xff];
    bytes.extend([creator; 20]);
    bytes.extend([0; 32]);
    bytes.extend(keccak256(init));
    let mut out = [0; 20];
    out.copy_from_slice(&keccak256(&bytes)[12..]);
    out
}

fn create2(code: &mut Code, init: &[u8], value: u64) {
    code.store(init).number(0).number(init.len() as u64);
    code.number(0).number(value).ops(&[0xf5]);
}

/// Adds something that leaves the stack as it was.
fn part(random: &mut Random, code: &mut Code, fork: Fork, depth: u64) {
    let (from, to) = (random.next(4), random.next(4));
    match random.next(if depth == 0 { 33 } else { 25 }) {
        // Adds 1 to a slot, and puts that into another one.
        0..=2 => {
            code.number(from).ops(&[0x54, 0x60, 1, 0x01]);
            code.number(to).ops(&[0x55]);
        }
        3 => {
            code.number(random.next(3)).number(to).ops(&[0x55]);
        }
        // The balance of an account, the size of its code, or its hash.
        4 | 5 => {
            let op = [0x31, 0x31, 0x3b, 0x3f][random.next(4) as usize];
            code.push(&random.address())
                .ops(&[op])
                .number(to)
                .ops(&[0x55]);
        }
        6 => {
            let op = [0x47, 0x5a, 0x34, 0x33, 0x32, 0x3d, 0x59, 0x3a][random.next(8) as usize];
            code.ops(&[op]).number(to).ops(&[0x55]);
        }
        // Calls somebody with some gas, and stores whether that has worked.
        7..=11 => {
            let op = [0xf1, 0xf1, 0xf2, 0xf4, 0xfa][random.next(5) as usize];
            code.number(32 * random.next(2)).number(32 * random.next(3));
            code.number(random.next(70)).number(random.next(40));
            if op == 0xf1 || op == 0xf2 {
                code.number([0, 0, 1, 3, 500_000][random.next(5) as usize]);
            }
            code.push(&random.address());
            if random.next(3) == 0 {
                code.ops(&[0x5a]);
            } else {
                code.number(random.next(60_000));
            }
            code.ops(&[op]).number(to).ops(&[0x55]);
        }
        // Creates a contract, always at the same place or at a new one, and maybe calls it.
        12..=15 => {
            let init = random.init();
            let value = random.next(3) / 2;
            if random.next(4) == 0 {
                code.store(&init).number(init.len() as u64).number(0);
                code.number(value).ops(&[0xf0]);
            } else {
                create2(code, &init, value);
            }
            match random.next(3) {
                0 => code.ops(&[0x50]),
                1 => code.number(to).ops(&[0x55]),
                _ => code
                    .ops(&[0x60, 32, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x85])
                    .ops(&[0x5a, 0xf1, 0x50, 0x50]),
            };
        }
        // Transient storage
        16 if fork >= Fork::Cancun => {
            code.number(from).ops(&[0x5c]).number(from).ops(&[0x54]);
            code.ops(&[0x01, 0x60, 1, 0x01]).number(to).ops(&[0x5d]);
        }
        // Memory and its hash
        16 | 17 => {
            code.number(from).ops(&[0x54]).number(random.next(200));
            code.ops(&[0x52]).number(random.next(100)).number(to);
            code.ops(&[0x20]).number(to).ops(&[0x55]);
        }
        18 => {
            code.number(from).number(random.next(64)).number(to);
            code.ops(&[0xa1]);
        }
        // Copies somebody's code, and what the last call has returned.
        19 => {
            code.number(random.next(64))
                .number(random.next(9))
                .number(to);
            code.push(&random.address()).ops(&[0x3c]);
            code.ops(&[0x3d, 0x60, 0]).number(to).ops(&[0x3e]);
        }
        20 => {
            let op = [0x40, 0x35, 0x51][random.next(3) as usize];
            code.number(random.next(4)).ops(&[op]).number(to);
            code.ops(&[0x55]);
        }
        // Ends if a slot has a value, in one way or another.
        21 | 22 => {
            code.number(from).ops(&[0x54, 0x15]);
            let hole = code.jump(0x57);
            end(random, code);
            code.land(hole);
        }
        23 => {
            code.push(&random.address()).ops(&[0xff]);
        }
        24 => {
            code.number(random.next(300)).number(random.next(300));
            code.ops(&[[0x02, 0x03, 0x04, 0x0a, 0x10, 0x18, 0x1b][random.next(7) as usize]]);
            code.number(to).ops(&[0x55]);
        }
        // Does something if a slot has a value or has none, or if the caller says so.
        25..=30 => {
            code.number(from);
            code.ops(&[[0x54, 0x35][random.next(2) as usize]]);
            if random.next(2) == 0 {
                code.ops(&[0x15]);
            }
            let hole = code.jump(0x57);
            for _ in 0..random.next(3) + 1 {
                part(random, code, fork, depth + 1);
            }
            code.land(hole);
        }
        // Does something many times.
        _ => {
            code.number([2, 5, 40, 200][random.next(4) as usize]);
            let start = code.0.len() as u16;
            code.ops(&[0x5b]);
            for _ in 0..random.next(3) {
                part(random, code, fork, depth + 1);
            }
            code.ops(&[0x60, 1, 0x90, 0x03, 0x80]);
            code.push(&start.to_be_bytes()).ops(&[0x57, 0x50]);
        }
    }
}

fn end(random: &mut Random, code: &mut Code) {
    match random.next(6) {
        0 => code.ops(&[0x60, 40, 0x60, 0, 0xfd]),
        1 => code.ops(&[0xfe]),
        2 => code.ops(&[0x60, 40, 0x60, 0, 0xf3]),
        _ => code.ops(&[0x00]),
    };
}

fn some_code(random: &mut Random, fork: Fork) -> Vec<u8> {
    let mut code = Code::default();
    if random.next(2) == 0 {
        // One transaction can fill a slot, and with that change what the next one does.
        let key = random.next(4);
        code.number(random.next(4)).ops(&[0x35, 0x15]);
        let hole = code.jump(0x57);
        code.number(1).number(key).ops(&[0x55]);
        code.land(hole);
        code.number(key).ops(&[0x54]);
        let hole = code.jump(0x57);
        part(random, &mut code, fork, 1);
        code.land(hole);
    }
    for _ in 0..random.next(5) + 1 {
        part(random, &mut code, fork, 0);
    }
    end(random, &mut code);
    code.0
}

struct Sent {
    sender: Address,
    nonce: u64,
    /// Nothing, for a creation.
    to: Option<Address>,
    value: U256,
    data: Vec<u8>,
    gas: u64,
    fee: U256,
}

fn some_transaction(random: &mut Random, fork: Fork) -> Sent {
    let creates = random.next(8) == 0;
    let value = match random.next(4) {
        0 => random.next(5),
        1 => random.next(3_000_000),
        _ => 0,
    };
    Sent {
        sender: [random.next(4) as u8 + 1; 20],
        nonce: 0,
        to: if creates {
            None
        } else {
            Some(random.address())
        },
        value: U256::from_u64(value),
        data: if creates {
            some_code(random, fork)
        } else {
            // What CALLDATALOAD finds at 0 to 3 is often nothing.
            let mut data = vec![0; 32];
            data.push(random.next(2) as u8);
            data.resize(32 + random.next(4) as usize, 1);
            data
        },
        gas: random.next(600_000),
        fee: U256::from_u64(random.next(100_000)),
    }
}

/// The first contract calls the second one unless somebody has told it not to. That one creates a
/// third one, always at the same place, where the first one looks as well.
fn add_factory(state: &mut State, init: &[u8]) {
    let mut code = Code::default();
    code.ops(&[0x60, 1, 0x35, 0x15]);
    let hole = code.jump(0x57);
    code.ops(&[0x60, 1, 0x60, 0, 0x55]);
    code.land(hole);
    code.ops(&[0x60, 0, 0x54]);
    let hole = code.jump(0x57);
    code.ops(&[0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0]);
    code.push(&[6; 20]).ops(&[0x5a, 0xf1]);
    code.land(hole);
    code.push(&place(6, init)).ops(&[0x31]);
    state.set_code(&[5; 20], code.0);
    let mut code = Code::default();
    create2(&mut code, init, 0);
    state.set_code(&[6; 20], code.0);
}

fn some_state(random: &mut Random, fork: Fork) -> State {
    let mut state = State::new();
    for number in 1..=4 {
        let address = [number; 20];
        state.set_balance(&address, U256::from_u64(random.next(4_000_000)));
        if fork >= Fork::Prague && random.next(3) == 0 {
            state.set_code(&address, delegation_to(&random.address()));
            state.set_nonce(&address, 1);
        }
    }
    // If the account for the fees is new, no two transactions go together.
    if random.next(8) > 0 {
        state.set_balance(&COINBASE, U256::from_u64(random.next(1000) + 1));
    }
    for number in 5..=9 {
        let address = [number; 20];
        state.set_balance(&address, U256::from_u64(random.next(4)));
        state.set_nonce(&address, random.next(2));
        state.set_code(&address, some_code(random, fork));
        for _ in 0..random.next(3) {
            let (key, value) = (random.next(4), random.next(3));
            state.set_slot(&address, U256::from_u64(key), U256::from_u64(value));
        }
    }
    if random.next(4) == 0 {
        random.contracts = 2;
        add_factory(&mut state, &random.init());
    }
    state.finish_transaction(fork);
    state.commit().unwrap();
    state
}

/// Runs one, and says all that comes of it but what the state has afterwards. Gives nothing if it
/// can't pay.
fn run(state: &mut State, fork: Fork, sent: &Sent) -> Option<String> {
    let block = Block {
        chain_id: 1,
        number: 2,
        timestamp: 3,
        coinbase: COINBASE,
        gas_limit: 30_000_000,
        base_fee: u256::ONE,
        prev_randao: [6; 32],
        blob_base_fee: u256::ONE,
        slot_number: 4,
        hashes: vec![(1, [8; 32]), (0, [7; 32])],
        has_all_hashes: false,
    };
    let transaction = Transaction {
        origin: sent.sender,
        gas_price: U256::from_u64(5),
        blob_hashes: Vec::new(),
    };
    let nonce = state.nonce(&sent.sender);
    if !state.can_pay(&sent.sender, &sent.fee.wrapping_add(&sent.value)) {
        state.drop_transaction();
        return None;
    }
    state.pay(&sent.sender, &sent.fee);
    state.set_nonce(&sent.sender, nonce + 1);
    state.warm_address(&sent.sender);
    state.warm_address(&COINBASE);
    warm_precompiles(state, fork);
    let snapshot = state.snapshot();
    let is_amsterdam = fork >= Fork::Amsterdam;
    let gas = Meter::new(sent.gas, if is_amsterdam { 400_000 } else { 0 });
    let mut evm = Evm {
        state: &mut *state,
        block: &block,
        transaction: &transaction,
        fork,
        frames: None,
    };
    let (from, value) = (sent.sender, sent.value);
    let outcome = match sent.to {
        Some(to) => {
            evm.state.warm_address(&to);
            evm.call(from, to, value, sent.data.clone(), gas, false)
        }
        None => {
            let to = create_address(&from, nonce);
            evm.state.warm_address(&to);
            evm.create(from, to, value, sent.data.clone(), gas)
        }
    };
    let mut out = String::new();
    match outcome {
        Ok(outcome) => {
            let (success, halted) = (outcome.success, outcome.halted);
            write!(out, "{success} {halted} {:?} ", outcome.gas).unwrap();
            write!(out, "{:?} {}", outcome.output, state.refund()).unwrap();
        }
        Err(_) => {
            state.revert(&snapshot);
            out.push_str("halted before it started");
        }
    }
    state.add_balance(&COINBASE, &sent.fee);
    write!(out, " {:?}", state.finish_transaction(fork)).unwrap();
    assert_eq!(state.problem(), None);
    Some(out)
}

/// Some transactions, with what they do one after another.
struct Expected {
    fork: Fork,
    sent: Vec<Sent>,
    outcomes: Vec<String>,
    list: Arc<Accesses>,
    root: Hash,
}

fn run_alone(state: &mut State, fork: Fork, sent: Vec<Sent>) -> Expected {
    let mut alone = state.share().unwrap();
    alone.hot_after = u64::MAX;
    if fork >= Fork::Amsterdam {
        alone.start_accesses();
        alone.end_part();
    }
    let (mut all, mut outcomes) = (Vec::new(), Vec::new());
    for mut sent in sent {
        sent.nonce = alone.nonce(&sent.sender);
        if let Some(outcome) = run(&mut alone, fork, &sent) {
            alone.end_part();
            all.push(sent);
            outcomes.push(outcome);
        }
    }
    Expected {
        fork,
        sent: all,
        outcomes,
        list: Arc::new(alone.take_accesses()),
        root: alone.commit().unwrap(),
    }
}

/// Runs them one after another in a state that somebody has made ready.
fn run_again(state: &mut State, expected: &Expected, how: &str) {
    for (index, sent) in expected.sent.iter().enumerate() {
        let found = run(state, expected.fork, sent);
        let wanted = Some(&expected.outcomes[index]);
        assert_eq!(found.as_ref(), wanted, "{how}, transaction {index}");
    }
    assert_eq!(state.commit(), Ok(expected.root), "{how}");
}

/// In the fast form from some number of jumps on, and with a trace.
fn run_in_other_forms(random: &mut Random, state: &mut State, expected: &Expected) {
    let mut fast = state.share().unwrap();
    fast.hot_after = [0, 0, 3][random.next(3) as usize];
    run_again(&mut fast, expected, "the fast form");

    let mut traced = state.share().unwrap();
    let is_whole = random.next(2) == 0;
    let options = TraceOptions {
        steps: true,
        limit: random.next(2) as usize * 100,
        stack: is_whole,
        memory: is_whole,
        returned: is_whole,
        storage: is_whole,
        effects: random.next(2) == 0,
        nested: random.next(4) > 0,
        codes: is_whole,
        logs: is_whole,
        accounts: is_whole,
    };
    let room = [3_000, 100_000, 10_000_000][random.next(3) as usize];
    traced.trace = Some(Box::new(Trace::new(&options, room, 0)));
    run_again(&mut traced, expected, "with a trace");
}

/// On nothing but what a witness has.
fn run_on_witness(state: &mut State, expected: &Expected) {
    let root = state.root();
    let mut own = state.share().unwrap();
    own.start_trial();
    own.start_witness();
    run_again(&mut own, expected, "for a witness");
    let witness = own.take_witness().unwrap();
    own.end_trial(root);
    let mut nodes = Nodes::new();
    for node in witness.nodes {
        nodes.add(node);
    }
    let mut small = State::at_root(root, nodes, witness.codes);
    run_again(&mut small, expected, "on a witness");
}

/// What a transaction has done ahead.
type Ahead = Option<(String, Left)>;

/// Runs one ahead, unless it would do the same as before.
fn run_ahead(
    own: &mut State,
    expected: &Expected,
    guesses: &Arc<Guesses>,
    index: usize,
    turn: &mut Ahead,
) {
    let mut known = Changes::default();
    guesses.show_changes(&mut known);
    if turn
        .as_mut()
        .is_some_and(|(_, left)| !left.has_become_old(&known))
    {
        return;
    }
    let sent = &expected.sent[index];
    let guesses = Some((Arc::clone(guesses), index));
    own.start_ahead(&sent.sender, sent.nonce, guesses);
    let outcome = run(own, expected.fork, sent);
    let left = own.end_ahead();
    if let (Some(outcome), Some(left)) = (outcome, left) {
        left.show(turn.as_ref().map(|(_, old)| old));
        *turn = Some((outcome, left));
    }
}

/// With what has run ahead, in any order, with some left out and some more often. Says how many
/// were of use.
fn run_with_ahead(random: &mut Random, state: &mut State, expected: &Expected) -> usize {
    let mut own = state.share().unwrap();
    if random.next(2) == 0 {
        let known = Arc::new(Known::default());
        state.known = Some(Arc::clone(&known));
        own.known = Some(known);
    }
    state.notes_writes = true;
    let count = expected.sent.len();
    let guesses = Arc::new(Guesses::new());
    let mut turns: Vec<Ahead> = Vec::new();
    turns.resize_with(count, || None);
    for _ in 0..random.next(3 * count as u64 + 1) {
        let index = random.next(count as u64) as usize;
        run_ahead(&mut own, expected, &guesses, index, &mut turns[index]);
    }
    let mut drafting = Drafting::new(own.share_on());
    let mut taken = 0;
    for (index, sent) in expected.sent.iter().enumerate() {
        if random.next(3) == 0 {
            drafting.go_on(&guesses, 4, &|| false, &|_| {});
        }
        let found = match turns[index].take() {
            Some((outcome, left)) if state.could_take(&left) => {
                taken += 1;
                state.take_left(left);
                outcome
            }
            ahead => {
                let outcome = run(state, expected.fork, sent).unwrap();
                let left = ahead.as_ref().map(|(_, left)| left);
                state.correct(left, &guesses, index);
                outcome
            }
        };
        assert_eq!(
            found, expected.outcomes[index],
            "ahead, transaction {index}"
        );
        for _ in 0..random.next(3) {
            if index + 1 < count {
                let next = index + 1 + random.next((count - index - 1) as u64) as usize;
                run_ahead(&mut own, expected, &guesses, next, &mut turns[next]);
            }
        }
    }
    let draft = drafting.draft().map(|draft| (draft, expected.root));
    state.known = None;
    assert_eq!(state.commit_from(draft), Ok(expected.root), "ahead");
    taken
}

/// Whether a block with this list is right, if its transactions go by the list. Then the state is
/// the one after it.
fn goes_by(crew: &Crew, state: &mut State, expected: &Expected, list: &Arc<Accesses>) -> bool {
    let plan = Arc::new(Plan::new(list, state));
    let mut own = state.lead(&plan).unwrap().follow();
    state.start_accesses();
    state.end_part();
    let lead = Arc::new(state.lead(&plan).unwrap());
    let making = Arc::new(Making::new(list, &plan, &lead));
    let made = crew.share_out(Arc::clone(&making), making.pieces(), 3);
    making.end();
    drop(lead);
    // In any order, so why not in this one.
    let mut parts = Vec::new();
    for (index, sent) in expected.sent.iter().enumerate().rev() {
        own.start_part(index as u64 + 1);
        let outcome = run(&mut own, expected.fork, sent);
        own.end_part();
        if own.is_off_plan() || outcome.is_none() {
            return false;
        }
        parts.push((outcome, own.take_accesses()));
    }
    let mut outcomes = Vec::new();
    for (outcome, accesses) in parts.into_iter().rev() {
        outcomes.extend(outcome);
        state.add_part(accesses);
    }
    if !state.agrees_with(list) {
        return false;
    }
    state.follow(&plan);
    state.finish_transaction(expected.fork);
    state.end_part();
    if state.take_accesses().accounts != list.accounts {
        return false;
    }
    assert_eq!(outcomes, expected.outcomes);
    // It can give up, and then one thread does all of it.
    let root = state.join(&making, made);
    assert_eq!(state.commit_list(list, &plan, root), Ok(expected.root));
    true
}

/// A list with something wrong in it.
fn spoil(random: &mut Random, list: &Accesses, parts: u64) -> Accesses {
    let mut list = list.clone();
    let part = random.next(parts + 2);
    let value = U256::from_u64(random.next(4));
    let place = random.next(list.accounts.len() as u64) as usize;
    let address = *list.accounts.keys().nth(place).unwrap();
    if random.next(5) == 0 {
        list.accounts.remove(&address);
        return list;
    }
    let account = list.accounts.get_mut(&address).unwrap();
    let mut keys: Vec<U256> = account.slots.keys().copied().collect();
    keys.push(value);
    let key = keys[random.next(keys.len() as u64) as usize];
    // Another value, one more, or one less.
    let mut change = |changes: &mut Vec<(u64, U256)>| match random.next(3) {
        0 if !changes.is_empty() => {
            let place = random.next(changes.len() as u64) as usize;
            changes[place].1 = changes[place].1.wrapping_add(&u256::ONE);
        }
        1 if !changes.is_empty() => {
            let place = random.next(changes.len() as u64) as usize;
            changes.remove(place);
        }
        _ => {
            changes.retain(|(other, _)| *other != part);
            changes.push((part, value));
            changes.sort_by_key(|(part, _)| *part);
        }
    };
    match part % 4 {
        0 => change(&mut account.balances),
        1 | 2 => change(account.slots.entry(key).or_default()),
        _ if !account.nonces.is_empty() => account.nonces[0].1 += 1,
        _ if !account.codes.is_empty() => account.codes[0].1.push(0),
        _ => {
            if account.slots.remove(&key).is_none() {
                account.slots.insert(key, Vec::new());
            }
        }
    }
    list
}

fn from_variable(name: &str, usual: u64) -> u64 {
    match std::env::var(name) {
        Ok(value) => value.parse().unwrap(),
        Err(_) => usual,
    }
}

/// The second one of these creates a contract when it runs ahead, and only looks for it in the
/// block, since the first one has told it so. The third one creates it.
#[test]
fn creates_what_another_would_have_created() {
    let mut taken = 0;
    for which in 0..INITS {
        let mut state = State::new();
        for number in 1..=3 {
            state.set_balance(&[number; 20], U256::from_u64(1000));
        }
        state.set_balance(&COINBASE, u256::ONE);
        add_factory(&mut state, &init(which));
        state.finish_transaction(Fork::Osaka);
        let root = state.commit().unwrap();
        let mut all = Vec::new();
        for (sender, to, told) in [(1, 5, 1), (2, 5, 0), (3, 6, 0)] {
            let mut data = vec![0; 33];
            data[32] = told;
            all.push(Sent {
                sender: [sender; 20],
                nonce: 0,
                to: Some([to; 20]),
                value: u256::ZERO,
                data,
                gas: 600_000,
                fee: U256::from_u64(10),
            });
        }
        let expected = run_alone(&mut state, Fork::Osaka, all);
        for seed in 0..50 {
            taken += run_with_ahead(&mut Random::new(seed), &mut state, &expected);
            state.go_to(root);
        }
    }
    assert!(taken > 200, "{taken}");
}

#[test]
fn all_ways_give_the_same() {
    let forks = [
        Fork::Byzantium,
        Fork::Istanbul,
        Fork::London,
        Fork::Shanghai,
        Fork::Cancun,
        Fork::Osaka,
        Fork::Amsterdam,
        Fork::Amsterdam,
        Fork::Amsterdam,
        Fork::Bogota,
        Fork::Bogota1,
        Fork::Bogota1,
    ];
    let folder = std::env::temp_dir().join(format!("ways-to-run-{}", std::process::id()));
    let crew = Crew::new();
    let first = from_variable("EVM_SEED", 1);
    let (mut count, mut good, mut taken, mut refused) = (0, 0, 0, 0);
    for seed in first..first + from_variable("EVM_ROUNDS", 200) {
        let mut random = Random::new(seed);
        let fork = forks[random.next(forks.len() as u64) as usize];
        println!("seed {seed}, {fork:?}");
        // One that has only its tries in memory, to compare with.
        let mut plain = some_state(&mut random.clone(), fork);
        let mut state = some_state(&mut random, fork);
        if random.next(8) == 0 {
            let _ = std::fs::remove_dir_all(&folder);
            let [disk, flat] = ["disk", "flat"].map(|name| folder.join(name));
            state.set_disk(Disk::open(disk.to_str().unwrap()).unwrap().0);
            state.save(&plain.root(), b"1").unwrap();
            state.make_flat(flat.to_str().unwrap(), [7; 16]).unwrap();
        }
        for _ in 0..random.next(4) + 1 {
            let root = state.root();
            let size = random.next(10) + 2;
            let sent = (0..size).map(|_| some_transaction(&mut random, fork));
            let expected = run_alone(&mut plain, fork, sent.collect());
            count += expected.sent.len();
            for outcome in &expected.outcomes {
                good += outcome.starts_with("true") as usize;
            }
            run_in_other_forms(&mut random, &mut state, &expected);
            run_on_witness(&mut state, &expected);
            // The last of these leaves the state for the next block.
            state.lead_flat();
            if expected.sent.is_empty() {
                run_again(&mut state, &expected, "nothing");
            } else if fork < Fork::Amsterdam {
                taken += run_with_ahead(&mut random, &mut state, &expected);
            } else {
                for _ in 0..4 {
                    let parts = expected.sent.len() as u64;
                    let list = Arc::new(spoil(&mut random, &expected.list, parts));
                    if list.accounts != expected.list.accounts {
                        assert!(!goes_by(&crew, &mut state, &expected, &list));
                        state.go_to(root);
                        refused += 1;
                    }
                }
                assert!(goes_by(&crew, &mut state, &expected, &expected.list));
            }
            state.publish();
            run_again(&mut plain, &expected, "for the next block");
        }
    }
    let _ = std::fs::remove_dir_all(&folder);
    println!("{count} transactions, {good} good, {taken} taken, {refused} lists refused");
    // Enough of them do what they are for.
    if count > 1000 {
        assert!(good > count / 3 && taken > count / 20 && refused > count / 20);
    }
}
