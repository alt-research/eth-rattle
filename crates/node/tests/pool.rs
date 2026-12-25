// Which transactions the pool takes, and which go when there is no room.

use std::thread::sleep;
use std::time::Duration;

use engine::Forkchoice;
use evm::{Fork, Hash};
use genesis::read;
use hashes::keccak256;
use json::{Json, parse};
use node::{Choice, Node, Round, begin};
use p2p::{Key, Random};
use rlp::{put_bytes, put_list, put_u64};

const GENESIS: &str = include_str!("../../../bin/client/tests/genesis-1.json");
const GENESIS_TIME: u64 = 1_800_000_000;
const GWEI: u64 = 1_000_000_000;
/// As many as fit.
const MOST: usize = 4096;

/// An account of these tests, by its number.
struct Account {
    key: Key,
}

impl Account {
    fn new(number: u64, random: &mut Random) -> Account {
        let mut secret = [7; 32];
        secret[..8].copy_from_slice(&(number + 1).to_be_bytes());
        Account {
            key: Key::new(secret, random).unwrap(),
        }
    }

    fn address(&self) -> Vec<u8> {
        keccak256(&self.key.public)[12..].to_vec()
    }

    /// A transfer with a tip and the highest fee in wei.
    fn transfer(&self, nonce: u64, tip: u64, fee: u64, gas: u64, random: &mut Random) -> Vec<u8> {
        let mut fields = Vec::new();
        for number in [1337, nonce, tip, fee, gas] {
            put_u64(&mut fields, number);
        }
        put_bytes(&mut fields, &[0xaa; 20]);
        put_u64(&mut fields, 1);
        put_bytes(&mut fields, &[]);
        put_list(&mut fields, &[]);
        let mut message = vec![2];
        put_list(&mut message, &fields);
        let made = self.key.sign(&keccak256(&message), random);
        put_u64(&mut fields, made.odd as u64);
        for part in [made.r, made.s] {
            let start = part.iter().position(|byte| *byte != 0).unwrap();
            put_bytes(&mut fields, &part[start..]);
        }
        let mut out = vec![2];
        put_list(&mut out, &fields);
        out
    }
}

struct Tester {
    node: Node,
    genesis: Json,
    folder: String,
    accounts: Vec<Account>,
    random: Random,
}

impl Drop for Tester {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

impl Tester {
    /// Starts with so many accounts, each of which has so many gwei.
    fn start(name: &str, count: u64, balance: u64) -> Tester {
        Tester::start_with(name, count, balance, None)
    }

    /// The same, but the account that gets all transfers has this code.
    fn start_with(name: &str, count: u64, balance: u64, code: Option<&str>) -> Tester {
        let mut random = Random::new([5; 32]);
        let mut accounts = Vec::new();
        let mut genesis = parse(GENESIS.as_bytes()).unwrap();
        for number in 0..count {
            let account = Account::new(number, &mut random);
            let balance = balance as u128 * GWEI as u128;
            let funds = vec![(String::from("balance"), Json::Text(format!("{balance:#x}")))];
            if let Json::Object(members) = &mut genesis {
                for (name, value) in members.iter_mut() {
                    if let ("alloc", Json::Object(alloc)) = (name.as_str(), value) {
                        let name = json::to_hex(&account.address());
                        alloc.push((name, Json::Object(funds.clone())));
                    }
                }
            }
            accounts.push(account);
        }
        if let (Some(code), Json::Object(members)) = (code, &mut genesis) {
            for (name, value) in members.iter_mut() {
                if let ("alloc", Json::Object(alloc)) = (name.as_str(), value) {
                    let members = [("balance", "0x1"), ("code", code)];
                    let members = members
                        .map(|(name, value)| (String::from(name), Json::Text(String::from(value))));
                    alloc.push((json::to_hex(&[0xaa; 20]), Json::Object(members.to_vec())));
                }
            }
        }
        let (config, first) = read(&genesis).unwrap();
        let folder = std::env::temp_dir().join(format!("pool-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = String::from(folder.to_str().unwrap());
        Tester {
            node: Node::open(config, first, &folder).unwrap().0,
            genesis,
            folder,
            accounts,
            random,
        }
    }

    /// Reads everything from the disk again, as after a crash. Returns how many blocks have to
    /// run again.
    fn restart(&mut self) -> usize {
        let (config, first) = read(&self.genesis).unwrap();
        let (node, order) = Node::open(config, first, &self.folder).unwrap();
        self.node = node;
        for hash in &order {
            assert!(self.node.restore(hash).unwrap());
        }
        order.len()
    }

    fn send(&mut self, account: usize, nonce: u64, tip: u64) -> Result<(), String> {
        self.send_with(account, nonce, tip, 10 * GWEI, 21_000)
    }

    fn send_with(
        &mut self,
        account: usize,
        nonce: u64,
        tip: u64,
        fee: u64,
        gas: u64,
    ) -> Result<(), String> {
        let raw = self.accounts[account].transfer(nonce, tip, fee, gas, &mut self.random);
        self.node.add_transaction(raw).map(|_| ())
    }

    fn refuses(&mut self, result: Result<(), String>, reason: &str) {
        let problem = result.unwrap_err();
        assert!(problem.contains(reason), "{problem}");
    }

    /// The nonces of an account's transactions here.
    fn nonces(&mut self, account: usize) -> Vec<u64> {
        let address = self.accounts[account].address();
        let mut out = Vec::new();
        for (sender, nonce, _, _) in self.node.pool_content() {
            if sender[..] == address[..] {
                out.push(nonce);
            }
        }
        out
    }

    fn go_to(&mut self, head: Hash) {
        self.finalize(head, [0; 32]);
    }

    fn finalize(&mut self, head: Hash, finalized: Hash) {
        let choice = Forkchoice {
            head,
            safe: finalized,
            finalized,
        };
        assert!(self.node.choose(&choice) == Choice::Taken);
    }

    /// Adds a block so many seconds after the first one, with the best transactions. Returns
    /// how many it has.
    fn add_block(&mut self, seconds: u64) -> usize {
        self.fill_block(seconds).len()
    }

    /// The same, but returns the transactions.
    fn fill_block(&mut self, seconds: u64) -> Vec<Vec<u8>> {
        let wanted = chain::Attributes {
            timestamp: GENESIS_TIME + seconds,
            prev_randao: [1; 32],
            coinbase: [2; 20],
            withdrawals: Vec::new(),
            parent_beacon_root: [3; 32],
            slot_number: seconds / 12,
            gas_limit: 60_000_000,
            listed: Vec::new(),
        };
        let head = self.node.head;
        let (built, _) = self
            .node
            .build_on(&head, &wanted, None, Vec::new())
            .unwrap();
        assert!(built.fork >= Fork::Amsterdam);
        self.node.commit(&built).unwrap();
        built.transactions
    }
}

#[test]
fn wants_something_for_its_room() {
    let mut tester = Tester::start("cheap", 1, 1_000_000_000);
    let result = tester.send(0, 0, 0);
    tester.refuses(result, "underpriced");
    let result = tester.send_with(0, 0, 0, 0, 21_000);
    tester.refuses(result, "underpriced");
    let result = tester.send_with(0, 0, GWEI, 10 * GWEI, 20_000);
    tester.refuses(result, "IntrinsicGas");

    tester.send_with(0, 0, 1000, 2000, 30_000).unwrap();
    for (tip, fee) in [(1000, 2000), (1099, 3000), (3000, 2199), (1001, 2001)] {
        let tip = std::cmp::min(tip, fee);
        let result = tester.send_with(0, 0, tip, fee, 31_000);
        tester.refuses(result, "underpriced");
    }
    tester.send_with(0, 0, 1100, 2200, 30_000).unwrap();
    assert_eq!(tester.node.pooled(), 1);
}

#[test]
fn adds_up_what_an_account_has_to_pay() {
    // Enough for two and a half of them.
    let mut tester = Tester::start("funds", 1, 5 * 21_000 * 5);
    for nonce in 0..2 {
        tester.send(0, nonce, GWEI).unwrap();
    }
    let result = tester.send(0, 2, GWEI);
    tester.refuses(result, "insufficient funds");
    // One in the place of another doesn't count twice.
    tester.send_with(0, 1, 2 * GWEI, 11 * GWEI, 21_000).unwrap();
    assert_eq!(tester.nonces(0), [0, 1]);
}

/// Somebody with many accounts fills the pool for hardly any money.
#[test]
fn makes_room_for_those_that_offer_more() {
    let mut tester = Tester::start("full", 66, 1_000_000_000);
    for account in 0..64 {
        for nonce in 0..64 {
            tester.send(account, nonce, 5 + account as u64).unwrap();
        }
    }
    assert_eq!(tester.node.pooled(), MOST);
    // The same or less isn't enough, however often somebody asks.
    for tip in [1, 5] {
        let result = tester.send(64, 0, tip);
        tester.refuses(result, "offer more");
    }
    // Nor is a high tip for one that can't be in a block yet, or whose fee is too low.
    let result = tester.send(64, 1, GWEI);
    tester.refuses(result, "offer more");
    let result = tester.send_with(64, 0, 1000, 1000, 21_000);
    tester.refuses(result, "offer more");
    assert_eq!(tester.node.pooled(), MOST);

    tester.send(64, 0, GWEI).unwrap();
    assert_eq!(tester.nonces(64), [0]);
    // All that went were the last ones of the account that offers the least.
    assert_eq!(tester.node.pooled(), MOST + 1 - 64);
    assert!(tester.nonces(0).is_empty());
    assert_eq!(tester.nonces(1).len(), 64);
    for nonce in 1..64 {
        tester.send(64, nonce, GWEI).unwrap();
    }
    assert_eq!(tester.node.pooled(), MOST);
    tester.send(65, 0, 2 * GWEI).unwrap();
    assert!(tester.nonces(1).is_empty());

    // The block has the good ones, and they make room.
    let count = tester.add_block(12);
    assert!(count > 1000, "{count}");
    assert!(tester.nonces(64).is_empty() && tester.nonces(65).is_empty());
}

/// One account can have as many as fit if none is missing between them, but only until
/// others want the room.
#[test]
fn long_rows_have_to_go_first() {
    let mut tester = Tester::start("rows", 2, 4_000_000_000);
    for nonce in 0..MOST as u64 {
        tester.send(0, nonce, 2 * GWEI).unwrap();
    }
    let result = tester.send(1, 65, GWEI);
    tester.refuses(result, "nonce too high");
    // What offers less than they do has more right to be here.
    tester.send(1, 0, 1000).unwrap();
    assert_eq!(tester.nonces(1), [0]);
    let left = tester.nonces(0);
    assert_eq!(left.len(), MOST - 64);
    assert_eq!(left.last(), Some(&(MOST as u64 - 65)));
    let result = tester.send(0, MOST as u64, 5 * GWEI);
    tester.refuses(result, "nonce too high");
}

/// Otherwise somebody could get ahead of others for nothing, with an address that sorts better.
#[test]
fn older_ones_go_first_for_the_same_tip() {
    let mut tester = Tester::start("order", 6, 1_000_000_000);
    let mut sent = Vec::new();
    for account in [4, 1, 5, 0, 3] {
        let account = &tester.accounts[account];
        let raw = account.transfer(0, GWEI, 10 * GWEI, 21_000, &mut tester.random);
        tester.node.add_transaction(raw.clone()).unwrap();
        sent.push(raw);
    }
    let account = &tester.accounts[2];
    let raw = account.transfer(0, 2 * GWEI, 10 * GWEI, 21_000, &mut tester.random);
    tester.node.add_transaction(raw.clone()).unwrap();
    sent.insert(0, raw);
    assert!(tester.fill_block(12) == sent);
}

/// The pool remembers what senders have. A block changes that, and so does another one in
/// its place.
#[test]
fn knows_what_blocks_have_changed() {
    let mut tester = Tester::start("changed", 3, 1_000_000_000);
    let first = tester.node.head;
    tester.send(0, 0, GWEI).unwrap();
    tester.send(1, 1, GWEI).unwrap();
    // Only the first block has one of this account.
    tester.send(2, 0, GWEI).unwrap();
    assert_eq!(tester.add_block(12), 2);
    assert!(tester.nonces(0).is_empty() && tester.nonces(2).is_empty());
    for nonce in 1..4 {
        tester.send(0, nonce, GWEI).unwrap();
        assert_eq!(tester.add_block(12 * (nonce + 1)), 1);
        assert!(tester.nonces(0).is_empty());
        assert_eq!(tester.nonces(1), [1]);
    }
    // None of them has happened in the other chain.
    let longest = tester.node.head;
    tester.go_to(first);
    assert_eq!(tester.nonces(0), [0, 1, 2, 3]);
    assert_eq!(tester.nonces(2), [0]);
    // This is several blocks at once, and the last one hasn't changed all that the others have.
    tester.go_to(longest);
    assert!(tester.nonces(0).is_empty() && tester.nonces(2).is_empty());
    assert_eq!(tester.nonces(1), [1]);
}

/// What can't be in a block doesn't stay for ever.
#[test]
fn forgets_what_is_stuck() {
    let mut tester = Tester::start("stuck", 2, 1_000_000_000);
    tester.send(0, 1, GWEI).unwrap();
    // Too cheap for now, but somebody may still want it.
    tester.send_with(1, 0, 1, 1, 21_000).unwrap();
    tester.add_block(3 * 3600);
    assert_eq!(tester.nonces(0), [1]);
    tester.add_block(3 * 3600 + 12);
    assert!(tester.nonces(0).is_empty());
    assert_eq!(tester.nonces(1), [0]);
}

/// Blocks come while the disk is slow with a state.
#[test]
fn goes_on_while_it_saves() {
    let mut tester = Tester::start("saves", 2, 1_000_000_000);
    tester.node.saves_apart = true;
    let mut hashes = Vec::new();
    for number in 0..70 {
        tester.send(0, number, GWEI).unwrap();
        assert_eq!(tester.add_block(12 * (number + 1)), 1);
        let head = tester.node.head;
        hashes.push(head);
        tester.go_to(head);
    }
    assert!(tester.node.start_save().unwrap().is_none());
    tester.finalize(hashes[69], hashes[64]);
    let save = tester.node.start_save().unwrap().unwrap();
    assert!(tester.node.is_saving());
    for number in 70..80 {
        tester.send(0, number, GWEI).unwrap();
        tester.send(1, number - 70, GWEI).unwrap();
        assert_eq!(tester.add_block(12 * (number + 1)), 2);
        let head = tester.node.head;
        hashes.push(head);
        tester.finalize(head, hashes[64]);
        assert!(tester.node.start_save().unwrap().is_none());
    }
    // Without the last part it is as if the computer had stopped before.
    assert_eq!(tester.restart(), 80);
    assert_eq!(tester.node.head, hashes[79]);
    tester.node.saves_apart = true;
    drop(save);

    tester.finalize(hashes[79], hashes[64]);
    let save = tester.node.start_save().unwrap().unwrap();
    tester.send(0, 80, GWEI).unwrap();
    assert_eq!(tester.add_block(12 * 81), 1);
    let head = tester.node.head;
    tester.finalize(head, hashes[64]);
    let saved = save.run();
    tester.node.end_save(saved).unwrap();
    assert!(!tester.node.is_saving());
    tester.send(1, 10, GWEI).unwrap();
    assert_eq!(tester.add_block(12 * 82), 1);
    let head = tester.node.head;
    tester.finalize(head, hashes[64]);
    // Those after the state on disk.
    assert_eq!(tester.restart(), 82 - 65);
    assert_eq!(tester.node.head, head);

    // Now a block comes between all steps, and others read what was there before.
    tester.node.saves_apart = true;
    for number in 81..=82 {
        hashes.push(tester.node.at_number(number).unwrap());
    }
    let mut add = |tester: &mut Tester, number: u64, sure: usize| {
        tester.send(1, number - 71, GWEI).unwrap();
        assert_eq!(tester.add_block(12 * (number + 1)), 1);
        let head = tester.node.head;
        hashes.push(head);
        tester.finalize(head, hashes[sure]);
    };
    for number in 82..140 {
        add(&mut tester, number, 64);
    }
    add(&mut tester, 140, 130);
    let save = tester.node.start_save().unwrap().unwrap();
    add(&mut tester, 141, 130);
    let saved = save.run();
    add(&mut tester, 142, 130);
    let forget = tester.node.end_save_apart(saved).unwrap().unwrap();
    assert!(tester.node.is_saving() && tester.node.start_save().unwrap().is_none());
    add(&mut tester, 143, 130);
    let reached = forget.run();
    add(&mut tester, 144, 130);
    drop(tester.node.end_forget(reached).unwrap());
    assert!(!tester.node.is_saving());
    add(&mut tester, 145, 130);
    let head = tester.node.head;
    assert_eq!(tester.restart(), 146 - 131);
    assert_eq!(tester.node.head, head);
}

/// Blocks come while the states go to new files, also between the last round and the change to
/// them. If the computer stops there, the new files are in use after a restart.
#[test]
fn goes_on_while_it_copies() {
    for has_crash in [false, true] {
        let mut tester = Tester::start(&format!("copies-{has_crash}"), 1, 1_000_000_000);
        let mut hashes = Vec::new();
        let mut add = |tester: &mut Tester, count: u64, least_sure: usize| {
            for _ in 0..count {
                let number = hashes.len() as u64;
                tester.send(0, number, GWEI).unwrap();
                assert_eq!(tester.add_block(12 * (number + 1)), 1);
                let head = tester.node.head;
                hashes.push(head);
                let sure = hashes[hashes.len().saturating_sub(least_sure)];
                tester.finalize(head, sure);
            }
        };
        add(&mut tester, 70, 2);
        tester.node.saves_apart = true;
        assert!(tester.node.want_copy());
        let copier = tester.node.start_copy().unwrap().unwrap();
        let mut rounds = 0;
        let newest = loop {
            match tester.node.next_round(&copier, 2).unwrap() {
                Round::Copy(views) => {
                    rounds += 1;
                    for view in &views {
                        copier.work(view);
                    }
                    copier.end_round().unwrap();
                    if rounds == 1 {
                        // There is a new state on the disk for the next round.
                        add(&mut tester, 70, 2);
                        assert!(tester.node.save().unwrap());
                    }
                }
                Round::Finish(newest) => break newest,
            }
        };
        assert_eq!(rounds, 2);
        add(&mut tester, 70, 2);
        // It is time for that, but it would go to the old files.
        assert!(tester.node.is_saving());
        assert!(!tester.node.save().unwrap());
        copier.finish(&newest).unwrap();
        add(&mut tester, 3, 2);
        assert!(!tester.node.save().unwrap());
        if !has_crash {
            tester.node.use_copy(&copier).unwrap().remove();
            tester.node.end_copy();
            assert!(!tester.node.is_saving());
            add(&mut tester, 3, 2);
            assert!(tester.node.save().unwrap());
            add(&mut tester, 3, 2);
        }
        // Somebody who gives up removes nothing that a restart needs.
        copier.remove();
        let head = tester.node.head;
        tester.restart();
        assert_eq!(tester.node.head, head);
        add(&mut tester, 70, 2);
    }
}

/// How many transactions run on the state after the head, if any have to.
fn rehearse(node: &mut Node) -> Option<usize> {
    let rehearsed = node.start_rehearsal()?.run();
    let count = rehearsed.done.len();
    node.end_rehearsal(rehearsed);
    Some(count)
}

/// What waits runs once on each new state, and nothing comes of that.
#[test]
fn tries_what_waits_on_each_state() {
    let again = Duration::from_millis(600);
    let mut tester = Tester::start("tries", 3, 1_000_000_000);
    assert_eq!(rehearse(&mut tester.node), None);
    // The second one of an account runs as if the first one were done.
    for (account, nonce) in [(0, 0), (0, 1), (1, 0)] {
        tester.send(account, nonce, GWEI).unwrap();
    }
    let root = tester.node.head_header().state_root;
    assert_eq!(rehearse(&mut tester.node), Some(3));
    assert_eq!(tester.node.head_header().state_root, root);
    sleep(again);
    assert_eq!(rehearse(&mut tester.node), None);
    // A new one runs without the others, but not at once.
    tester.send(2, 0, GWEI).unwrap();
    assert_eq!(rehearse(&mut tester.node), Some(1));

    // The consensus layer stops them, and the rest comes later.
    tester.send(1, 1, GWEI).unwrap();
    sleep(again);
    let rehearsal = tester.node.start_rehearsal().unwrap();
    tester.node.stop_rehearsal();
    let rehearsed = rehearsal.run();
    assert_eq!(rehearsed.done.len(), 0);
    tester.node.end_rehearsal(rehearsed);
    assert!(rehearse(&mut tester.node).is_none());
    sleep(again);
    assert_eq!(rehearse(&mut tester.node), Some(1));

    // All of them are still here for a block, and what waits after that runs again.
    tester.send(0, 2, GWEI).unwrap();
    assert_eq!(tester.add_block(12), 6);
    tester.send(0, 3, GWEI).unwrap();
    assert_eq!(rehearse(&mut tester.node), Some(1));
}

/// The code of a contract is in memory after that, and nobody has to read it again.
#[test]
fn finds_codes_before_a_block_needs_them() {
    let mut tester = Tester::start_with("codes", 2, 1_000_000_000, Some("0x5f5450"));
    // Now the code is only on the disk.
    tester.restart();
    tester.send_with(0, 0, GWEI, 10 * GWEI, 50_000).unwrap();
    let mut found = Vec::new();
    for _ in 0..2 {
        let rehearsed = tester.node.start_rehearsal().unwrap().run();
        assert_eq!(rehearsed.done.len(), 1);
        found.push(rehearsed.codes.len());
        tester.node.end_rehearsal(rehearsed);
        tester
            .send_with(1, 0, GWEI, 10 * GWEI, 50_000)
            .unwrap_or_default();
        sleep(Duration::from_millis(600));
    }
    assert_eq!(found, [1, 0]);
    assert_eq!(tester.add_block(12), 2);
}

/// Questions can have read codes in the old files that a copy lacks. If the node took them for
/// saved ones, no save would write them any more.
#[test]
fn forgets_codes_of_the_old_files() {
    let mut tester = Tester::start_with("old-codes", 1, 1_000_000_000, Some("0x5f5450"));
    // Now the code is only on the disk.
    tester.restart();
    assert_eq!(tester.add_block(12), 0);
    let ask = |node: &mut Node, method: &str| {
        let contract = json::to_hex(&[0xaa; 20]);
        let text =
            format!("{{\"id\":1,\"method\":\"{method}\",\"params\":[\"{contract}\",\"latest\"]}}");
        let request = parse(text.as_bytes()).unwrap();
        json::write(&begin(node, &request, None).finish().unwrap())
    };
    assert!(ask(&mut tester.node, "eth_getCode").contains("0x5f5450"));
    assert!(tester.node.want_copy());
    let copier = tester.node.start_copy().unwrap().unwrap();
    let newest = loop {
        match tester.node.next_round(&copier, 1).unwrap() {
            Round::Copy(views) => copier.work(&views[0]),
            Round::Finish(newest) => break newest,
        }
        copier.end_round().unwrap();
    };
    copier.finish(&newest).unwrap();
    tester.node.use_copy(&copier).unwrap().remove();
    tester.node.end_copy();
    // The next question brings what others have read.
    assert!(ask(&mut tester.node, "eth_getBalance").contains("0x1"));
    tester.send_with(0, 0, GWEI, 10 * GWEI, 50_000).unwrap();
    let rehearsed = tester.node.start_rehearsal().unwrap().run();
    // It comes from the new files.
    assert_eq!(rehearsed.codes.len(), 1);
    tester.node.end_rehearsal(rehearsed);
}

/// Nobody can keep the node busy with transactions that use a lot of gas.
#[test]
fn tries_only_as_much_as_some_blocks_have() {
    // It loops until there is no gas left.
    let mut tester = Tester::start_with("loops", 8, 1 << 40, Some("0x5b5f56"));
    let gas = 1 << 24;
    for account in 0..8 {
        for nonce in 0..16 {
            tester
                .send_with(account, nonce, GWEI, 10 * GWEI, gas)
                .unwrap();
        }
    }
    let most = 2 * tester.node.head_header().gas_limit;
    let rehearsed = tester.node.start_rehearsal().unwrap().run();
    let count = rehearsed.done.len() as u64;
    assert_eq!(rehearsed.gas, count * gas);
    // Those that were under way when there was no gas left are more than that.
    assert!(rehearsed.gas >= most && count < 128, "{count}");
    tester.node.end_rehearsal(rehearsed);
    sleep(Duration::from_millis(600));
    assert_eq!(rehearse(&mut tester.node), None);
    // On the next state, others can run.
    assert!(tester.add_block(12) > 0);
    assert!(rehearse(&mut tester.node).is_some());
}

/// The numbers of blocks belong to one chain, so nobody gets its fees for a block of another.
#[test]
fn tells_the_fees_of_one_chain_only() {
    let mut tester = Tester::start("fees", 1, 1_000_000_000);
    let first = tester.node.head;
    tester.send(0, 0, GWEI).unwrap();
    assert_eq!(tester.add_block(12), 1);
    let one = tester.node.head;
    let ask = |node: &mut Node, newest: &str| {
        let text = format!(
            "{{\"id\":1,\"method\":\"eth_feeHistory\",\"params\":[\"0x2\",\"{newest}\",[50]]}}"
        );
        let request = parse(text.as_bytes()).unwrap();
        json::write(&begin(node, &request, None).finish().unwrap())
    };
    let fees = ask(&mut tester.node, "latest");
    assert!(fees.contains("\"reward\""), "{fees}");
    assert_eq!(ask(&mut tester.node, &json::to_hex(&one)), fees);

    // The other one has no transactions.
    tester.go_to(first);
    let wanted = chain::Attributes {
        timestamp: GENESIS_TIME + 24,
        prev_randao: [1; 32],
        coinbase: [2; 20],
        withdrawals: Vec::new(),
        parent_beacon_root: [3; 32],
        slot_number: 2,
        gas_limit: 60_000_000,
        listed: Vec::new(),
    };
    let (built, _) = tester
        .node
        .build_on(&first, &wanted, Some(&[]), Vec::new())
        .unwrap();
    tester.node.commit(&built).unwrap();
    let other = tester.node.head;
    assert_ne!(other, one);
    let others = ask(&mut tester.node, "latest");
    assert_ne!(others, fees);
    let refused = ask(&mut tester.node, &json::to_hex(&one));
    assert!(refused.contains("isn't in the chain"), "{refused}");
    tester.go_to(one);
    assert_eq!(ask(&mut tester.node, "latest"), fees);
}

/// A block can have many more logs than anybody gets.
#[test]
fn gives_no_more_logs_than_there_is_room_for() {
    // Writes empty logs until there is little gas left.
    let code = "0x5b5f5fa05a611000105f5700";
    let mut tester = Tester::start_with("logs", 1, 1_000_000_000, Some(code));
    for (nonce, gas) in [(0, 3_000_000), (1, 6_000_000)] {
        tester.send_with(0, nonce, GWEI, 10 * GWEI, gas).unwrap();
        assert_eq!(tester.add_block(12 * (nonce + 1)), 1);
    }
    let mut ask = |from: u64, to: u64| {
        let text = format!(
            "{{\"id\":1,\"method\":\"eth_getLogs\",\"params\":[{{\"fromBlock\":\"{from:#x}\",\
             \"toBlock\":\"{to:#x}\"}}]}}"
        );
        let request = parse(text.as_bytes()).unwrap();
        let answer = begin(&mut tester.node, &request, None).finish().unwrap();
        json::write(&answer)
    };
    let some = ask(1, 1);
    let count = some.matches("\"logIndex\"").count();
    assert!((5_000..10_000).contains(&count), "{count}");
    for (from, to) in [(2, 2), (1, 2)] {
        assert!(ask(from, to).contains("more than 10000 logs"));
    }
}
