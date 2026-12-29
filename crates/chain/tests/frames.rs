// The frames of EIP-8141 as on hegota-devnet-1, with the EIPs that go with them.

use std::collections::BTreeMap;

use chain::{Receipt, blob_hashes, leave_out, payload_hash, transaction_hash};
use chain::{Rules, Transaction, TransactionError, Usage, check_alone, execute_transaction};
use evm::{Address, Block, FrameError, FrameReceipt, State};
use hashes::keccak256;
use rlp::{put_bytes, put_list, put_u64, put_u256};
use u256::U256;

const DEFAULT: u64 = 0;
const VERIFY: u64 = 1;
const SENDER: u64 = 2;
const PROOF: u64 = 3;
/// The flags to agree to everything, and to go on as a batch.
const APPROVE: u64 = 3;
const BATCH: u64 = 4;

const FAILURE: u8 = 0;
const SUCCESS: u8 = 1;
const SKIPPED: u8 = 2;

/// For one new slot, and for an account's first delegation.
const SLOT_STATE: u64 = 64 * 1530;
const DELEGATION_STATE: u64 = 23 * 1530;

/// The contract that approves all its transactions.
const WALLET: Address = [0x11; 20];
/// Those that a test calls.
const ONE: Address = [0x21; 20];
const TWO: Address = [0x22; 20];
const THREE: Address = [0x23; 20];
/// A verifier that accepts everything.
const TRUSTING: Address = [0x31; 20];

fn hex(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 2 <= text.len() {
        out.push(u8::from_str_radix(&text[i..i + 2], 16).unwrap());
        i += 2;
    }
    out
}

fn protocol_address(end: u8) -> Address {
    let mut out = [0; 20];
    out[18] = 0x81;
    out[19] = end;
    out
}

/// The account of the private key 1.
fn signer() -> Address {
    let mut out = [0; 20];
    out.copy_from_slice(&hex("7e5f4552091a69125d5dfcb7b8c2659029395bdf"));
    out
}

fn word(address: &Address) -> Vec<u8> {
    let mut out = vec![0; 12];
    out.extend_from_slice(address);
    out
}

/// A signature by the private key 1 with the nonce 1, which is for tests only.
/// The nonce's point is the key's, the curve's generator.
fn sign(hash: &[u8]) -> (u8, Vec<u8>) {
    let order = U256::from_be_slice(&hex(
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
    ));
    let r = U256::from_be_slice(&hex(
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    ));
    let mut s = U256::from_be_slice(hash).add_mod(&r, &order);
    let other = order.wrapping_sub(&s);
    let mut is_odd = 0;
    if other < s {
        s = other;
        is_odd = 1;
    }
    let mut out = r.to_be_bytes().to_vec();
    out.extend_from_slice(&s.to_be_bytes());
    (is_odd, out)
}

#[derive(Clone)]
struct Frame {
    mode: u64,
    flags: u64,
    to: Vec<u8>,
    gas: u64,
    state_gas: u64,
    value: u64,
    data: Vec<u8>,
}

fn frame(mode: u64, flags: u64, to: &[u8], data: &[u8]) -> Frame {
    Frame {
        mode,
        flags,
        to: to.to_vec(),
        gas: if mode == PROOF { 30_000 } else { 300_000 },
        state_gas: if mode == PROOF { 0 } else { 1_000_000 },
        value: 0,
        data: data.to_vec(),
    }
}

fn call(to: &Address, data: &[u8]) -> Frame {
    frame(SENDER, 0, to, data)
}

/// The sender agrees to everything.
fn approve() -> Frame {
    frame(VERIFY, APPROVE, &[], &[])
}

fn claim(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = vec![key.len() as u8, message.len() as u8];
    out.extend_from_slice(key);
    out.extend_from_slice(message);
    out
}

/// A proof that nobody checks.
fn trusted(key: &[u8], message: &[u8]) -> Frame {
    frame(PROOF, 0, &TRUSTING, &claim(key, message))
}

fn encode(sender: &Address, nonce: u64, frames: &[Frame]) -> Vec<u8> {
    let mut all = Vec::new();
    for frame in frames {
        let mut limits = Vec::new();
        put_u64(&mut limits, frame.gas);
        put_u64(&mut limits, frame.state_gas);
        let mut fields = Vec::new();
        put_u64(&mut fields, frame.mode);
        put_u64(&mut fields, frame.flags);
        put_bytes(&mut fields, &frame.to);
        put_list(&mut fields, &limits);
        put_u64(&mut fields, frame.value);
        put_bytes(&mut fields, &frame.data);
        put_list(&mut all, &fields);
    }
    let mut fees = Vec::new();
    put_u256(&mut fees, &U256::from_u64(1_000_000_000_000_000));
    put_u256(&mut fees, &U256::from_u64(1));
    let mut fields = Vec::new();
    put_u64(&mut fields, 1);
    put_list(&mut fields, &[]);
    put_u64(&mut fields, nonce);
    put_bytes(&mut fields, sender);
    put_list(&mut fields, &all);
    put_list(&mut fields, &fees);
    put_list(&mut fields, &[]);
    let mut out = vec![6];
    put_list(&mut out, &fields);
    out
}

/// The same, where the first frame is the signature of the private key 1.
fn encode_signed(nonce: u64, frames: &[Frame]) -> Vec<u8> {
    let mut data = claim(&word(&signer()), &[0; 32]);
    data.extend_from_slice(&[0; 65]);
    let mut all = vec![frame(PROOF, 0, &protocol_address(0xa1), &data)];
    all.extend_from_slice(frames);
    let unsigned = encode(&signer(), nonce, &all);
    let transaction = Transaction::decode(&unsigned, Rules::BOGOTA1.fork).unwrap();
    let (is_odd, signature) = sign(&transaction.frames.unwrap().signature_hash[..32]);
    all[0].data[66] = is_odd;
    all[0].data[67..].copy_from_slice(&signature);
    encode(&signer(), nonce, &all)
}

/// All accounts have enough to pay with.
fn accounts(contracts: &[(Address, Vec<u8>)]) -> State {
    let mut state = State::new();
    let mut add = |address: Address, code: Vec<u8>| {
        let balance = U256::from_u64(1_000_000_000_000_000_000);
        state.insert_account(address, 0, balance, code, BTreeMap::new());
    };
    add(signer(), Vec::new());
    add(WALLET, hex("60035f5faa"));
    add(TRUSTING, hex("00"));
    for (address, code) in contracts {
        add(*address, code.clone());
    }
    state.commit().unwrap();
    state
}

fn block() -> Block {
    Block {
        chain_id: 1,
        number: 1,
        timestamp: 1000,
        coinbase: [0xcc; 20],
        gas_limit: 60_000_000,
        base_fee: U256::from_u64(7),
        prev_randao: [0; 32],
        blob_base_fee: U256::from_u64(1),
        slot_number: 1,
        hashes: Vec::new(),
        has_all_hashes: false,
    }
}

fn run_with(rules: &Rules, state: &mut State, raw: &[u8]) -> Result<Receipt, TransactionError> {
    let transaction = Transaction::decode(raw, rules.fork)?;
    execute_transaction(state, &block(), rules, &transaction, &mut Usage::default())
}

/// What each frame has done.
fn run(state: &mut State, raw: &[u8]) -> Vec<FrameReceipt> {
    let receipt = run_with(&Rules::BOGOTA1, state, raw).unwrap();
    receipt.frames.unwrap().1
}

fn is_invalid(state: &mut State, raw: &[u8]) -> bool {
    run_with(&Rules::BOGOTA1, state, raw).is_err()
}

fn slot(state: &mut State, address: &Address, key: u64) -> u64 {
    let value = state.slot(address, &U256::from_u64(key));
    value.to_u64().unwrap()
}

fn code(state: &mut State, address: &Address) -> Vec<u8> {
    let place = state.code_of(address);
    state.code(place).bytes.clone()
}

/// The hashes are those that EIP-8141 has: the one that is signed, which is also the
/// transaction's, and the one that nodes announce. The gas is worked out from its
/// formulas by a program that shares nothing with this one.
#[test]
fn hashes_and_prices() {
    let text = include_str!("frame-transactions.txt");
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let raw = hex(fields[0]);
        let rules = Rules::BOGOTA1;
        let transaction = Transaction::decode(&raw, rules.fork).unwrap();
        let (intrinsic, floor) = check_alone(&rules, &transaction).unwrap();
        // The EIP vectors use 9,000 base gas. Devnet-1 keeps 12,000 for both prices.
        assert_eq!(intrinsic, fields[3].parse::<u64>().unwrap() + 3000);
        assert_eq!(floor, fields[4].parse::<u64>().unwrap() + 3000);
        let hash = transaction.frames.unwrap().signature_hash.to_vec();
        assert_eq!(hash, hex(fields[1]));
        assert_eq!(hash[..32], transaction_hash(&raw, rules.fork));
        assert_eq!(hex(fields[2]), payload_hash(&raw, rules.fork));
    }
    assert_eq!(text.lines().count(), 11);

    // No transaction may say that one of its proofs isn't there. 0x80 is no flag.
    let raw = hex(text.lines().nth(2).unwrap().split(' ').next().unwrap());
    let at = raw.windows(3).position(|part| part == [3, 0x80, 0x94]);
    let mut other = raw.clone();
    other[at.unwrap() + 1] = 0x40;
    assert!(Transaction::decode(&raw, Rules::BOGOTA1.fork).is_ok());
    assert!(Transaction::decode(&other, Rules::BOGOTA1.fork).is_err());
}

#[test]
fn limits_frame_fees_and_total_gas() {
    let raw = encode(&WALLET, 0, &[approve()]);
    let rules = Rules::BOGOTA1;
    let mut tx = Transaction::decode(&raw, rules.fork).unwrap();
    let most = U256::from_u128(u128::MAX);
    let over = most.wrapping_add(&U256::from_u64(1));
    for (fee, tip) in [(most, most), (over, most), (most, over)] {
        let inner = tx.frames.as_mut().unwrap();
        inner.max_fee = fee;
        inner.max_priority_fee = tip;
        assert_eq!(check_alone(&rules, &tx).is_ok(), fee == most && tip == most);
        assert!(check_alone(&Rules::BOGOTA, &tx).is_ok());
    }

    // Either the floor or the intrinsic gas plus execution can be the larger.
    for gas in [0, 300_000] {
        let mut frame = approve();
        frame.gas = gas;
        frame.state_gas = 1 << 31;
        let raw = encode(&WALLET, 0, &[frame]);
        let mut tx = Transaction::decode(&raw, rules.fork).unwrap();
        let (intrinsic, floor) = check_alone(&rules, &tx).unwrap();
        let limit = u32::MAX as u64 - floor.max(intrinsic + gas);
        tx.frames.as_mut().unwrap().frames[0].state_gas = limit;
        assert!(check_alone(&rules, &tx).is_ok());
        tx.frames.as_mut().unwrap().frames[0].state_gas += 1;
        assert_eq!(check_alone(&rules, &tx), Err(TransactionError::GasOverCap));
        assert!(check_alone(&Rules::BOGOTA, &tx).is_ok());
    }

    // A sum that exceeds 64 bits also exceeds the gas limit.
    for (gas, state_gas) in [(u64::MAX, 0), (1, u64::MAX)] {
        let mut frame = approve();
        frame.gas = gas;
        frame.state_gas = state_gas;
        let raw = encode(&WALLET, 0, &[approve(), frame]);
        let tx = Transaction::decode(&raw, rules.fork).unwrap();
        assert_eq!(check_alone(&rules, &tx), Err(TransactionError::GasOverCap));
    }
}

#[test]
fn approval_checks_the_current_nonce() {
    // CREATE uses the last nonce before APPROVE tries to collect payment.
    let mut state = accounts(&[(ONE, hex("5f5f5ff05060035f5faa"))]);
    let nonce = u64::MAX - 1;
    state.set_nonce(&ONE, nonce);
    state.finish_transaction(Rules::BOGOTA1.fork);
    state.commit().unwrap();
    let frames = [frame(DEFAULT, APPROVE, &[], &[])];
    let raw = encode(&ONE, nonce, &frames);
    let error = run_with(&Rules::BOGOTA1, &mut state, &raw).err();
    assert_eq!(error, Some(TransactionError::Frame(FrameError::NoPayer)));
}

#[test]
fn approval_halts_in_static_calls_outside_verify() {
    // A halt spends all 65,535 gas sent to the static call. A revert returns most.
    let mut state = accounts(&[(ONE, passes_on(0xfa, &TWO)), (TWO, hex("60035f5faa"))]);
    let raw = encode(&WALLET, 0, &[approve(), call(&ONE, &[])]);
    let old = run_with(&Rules::BOGOTA, &mut state.clone(), &raw).unwrap();
    let before = old.frames.unwrap().1[1].gas;
    let done = run(&mut state, &raw);
    assert_eq!(done[1].status, SUCCESS);
    assert!(done[1].gas > before + 65_000);
}

/// Code that puts some bytes into the memory, from its start on.
fn puts(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let mut part = [0u8; 32];
        let size = 32.min(bytes.len() - at);
        part[..size].copy_from_slice(&bytes[at..at + size]);
        out.push(0x7f);
        out.extend_from_slice(&part);
        out.extend_from_slice(&[0x60, at as u8, 0x52]);
        at += 32;
    }
    out
}

/// A signature by the private key 1 with the nonce 1, which is for tests only.
fn test_signature(hash: &[u8]) -> (u64, U256, U256) {
    let number = |digits| U256::from_be_slice(&hex(digits));
    let order = number("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let r = number("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    let s = U256::from_be_slice(hash).add_mod(&r, &order);
    let other = order.wrapping_sub(&s);
    if other < s { (1, r, other) } else { (0, r, s) }
}

/// A blob transaction with these hashes.
fn blob_transaction(hashes: &[[u8; 32]]) -> Vec<u8> {
    let mut fields = Vec::new();
    for number in [1, 0, 1_000_000_000, 5_000_000_000, 100_000] {
        put_u64(&mut fields, number);
    }
    put_bytes(&mut fields, &[0xaa; 20]);
    put_u64(&mut fields, 7);
    put_bytes(&mut fields, &[1, 2, 3]);
    put_list(&mut fields, &[]);
    put_u64(&mut fields, 1_000_000_000);
    let mut list = Vec::new();
    for hash in hashes {
        put_bytes(&mut list, hash);
    }
    put_list(&mut fields, &list);
    let mut message = vec![3];
    put_list(&mut message, &fields);
    let (parity, r, s) = test_signature(&keccak256(&message));
    put_u64(&mut fields, parity);
    put_u256(&mut fields, &r);
    put_u256(&mut fields, &s);
    let mut out = vec![3];
    put_list(&mut out, &fields);
    out
}

/// The same frame transaction with other blob hashes, which are its last field.
fn with_blobs(raw: &[u8], hashes: &[[u8; 32]]) -> Vec<u8> {
    let mut items = rlp::Reader::of_list(&raw[1..]).unwrap();
    let mut fields = Vec::new();
    for _ in 0..6 {
        fields.extend_from_slice(items.raw().unwrap());
    }
    let mut list = Vec::new();
    for hash in hashes {
        put_bytes(&mut list, hash);
    }
    put_list(&mut fields, &list);
    let mut out = vec![6];
    put_list(&mut out, &fields);
    out
}

/// The blob hashes that are read without the rest of a transaction are those of the
/// whole one.
#[test]
fn blob_hashes_alone() {
    let fork = Rules::BOGOTA1.fork;
    let lines = include_str!("frame-transactions.txt").lines();
    let mut frames: Vec<Vec<u8>> = lines
        .map(|line| hex(line.split(' ').next().unwrap()))
        .collect();
    frames.push(hex(include_str!("both-signatures.txt").trim()));
    let hashes = [[0x01; 32], [0x02; 32], [0x03; 32]];
    let mut all = Vec::new();
    for count in 0..=3 {
        all.push(blob_transaction(&hashes[..count]));
        for raw in &frames {
            all.push(with_blobs(raw, &hashes[..count]));
        }
    }
    for raw in &all {
        let whole = Transaction::decode(raw, fork).unwrap();
        assert_eq!(blob_hashes(raw).unwrap(), whole.blob_hashes);
    }
    assert_eq!(blob_hashes(&all[all.len() - 1]).unwrap(), hashes.to_vec());
    // Other types have none, and a list that isn't whole is wrong.
    assert!(blob_hashes(&[2, 0xc1, 0x01]).unwrap().is_empty());
    let raw = blob_transaction(&hashes);
    assert!(blob_hashes(&raw[..raw.len() - 1]).is_err());
}

/// EIP-8141's example with a signature of each kind. Its sender is a contract,
/// which agrees if it finds both claims. They name the hash that was signed, as it is
/// from before that hash got its newest form.
#[test]
fn takes_both_kinds_of_signatures() {
    let raw = hex(include_str!("both-signatures.txt").trim());
    let transaction = Transaction::decode(&raw, Rules::BOGOTA1.fork).unwrap();
    let frames = transaction.frames.unwrap().frames;
    assert_eq!(frames[0].to, Some(protocol_address(0xa1)));
    assert_eq!(frames[1].to, Some(protocol_address(0xa3)));
    let mut claims = frames[0].data[..66].to_vec();
    claims.extend_from_slice(&frames[1].data[..82]);
    let mut wallet = puts(&claims);
    wallet.extend(hex("60425f6181a1b4")); // HASCLAIM(0x81a1, 0, 66)
    wallet.extend(hex("605260426181a3b4")); // HASCLAIM(0x81a3, 66, 82)
    wallet.extend(hex("166003025f5faa")); // APPROVE(0, 0, 3 * (both))
    let mut state = accounts(&[(WALLET, wallet)]);
    state.set_nonce(&WALLET, 7);
    state.finish_transaction(Rules::BOGOTA1.fork);
    state.commit().unwrap();

    // Any other byte makes one of the signatures wrong.
    for at in [140, 400, 5000, 7000] {
        let mut other = raw.clone();
        other[at] ^= 1;
        let result = run_with(&Rules::BOGOTA1, &mut state, &other);
        let expected = TransactionError::Frame(FrameError::Proof);
        assert_eq!(result.err(), Some(expected));
    }
    let done = run(&mut state, &raw);
    assert_eq!(done.len(), 4);
    for receipt in &done {
        assert_eq!(receipt.status, SUCCESS);
    }
    // A proof uses all the gas of its frame.
    assert_eq!(done[0].gas, frames[0].gas);
    assert_eq!(done[1].gas, frames[1].gas);
}

/// With EIP-8288, the block can have one proof instead of a transaction's signature of
/// leanSPHINCS. Nothing that the transaction does or costs shows that.
#[test]
fn does_the_same_without_a_signature() {
    let rules = Rules::BOGOTA8288;
    let raw = hex(include_str!("both-signatures.txt").trim());
    let shorter = leave_out(&raw, rules.fork, |_| true).unwrap();
    // The size of the signature takes 4 bytes, and two sizes of lists take 2 less.
    assert!(shorter.len() + 6772 < raw.len() + 8 && shorter.len() + 6772 > raw.len() - 8);
    assert_eq!(
        leave_out(&shorter, rules.fork, |_| false),
        Some(shorter.clone())
    );
    assert_eq!(leave_out(&raw, rules.fork, |_| false), None);
    assert_eq!(leave_out(&raw, Rules::BOGOTA1.fork, |_| true), None);
    assert!(Transaction::decode(&shorter, rules.fork).is_err());
    assert!(Transaction::decode_from(&shorter, rules.fork, [0; 20]).is_err());
    assert!(Transaction::decode_in_block(&shorter, Rules::BOGOTA1.fork).is_err());
    let hash = transaction_hash(&raw, rules.fork);
    assert_eq!(hash, transaction_hash(&shorter, rules.fork));

    // This wallet agrees, and then somebody stores what the proof's frame looks like: its
    // flags, the size of its data and the scope that it may approve.
    let whole = Transaction::decode(&raw, rules.fork).unwrap();
    let less = Transaction::decode_in_block(&shorter, rules.fork).unwrap();
    assert_eq!(check_alone(&rules, &whole), check_alone(&rules, &less));
    let mut frames = Vec::new();
    for frame in &whole.frames.as_ref().unwrap().frames[..2] {
        let to = frame.to.unwrap();
        frames.push(self::frame(PROOF, 0, &to, &frame.data));
    }
    frames.push(approve());
    let mut looks = Vec::new();
    for what in 0..9u8 {
        looks.extend_from_slice(&[0x60, what, 0x60, 1, 0xb3, 0x60, what, 0x55]);
    }
    frames.push(call(&ONE, &[]));
    let start = accounts(&[(ONE, looks)]);
    let raw = encode(&WALLET, 0, &frames);
    let shorter = leave_out(&raw, rules.fork, |_| true).unwrap();
    let mut results = Vec::new();
    for bytes in [&raw, &shorter] {
        let mut state = start.clone();
        let mut transaction = Transaction::decode_in_block(bytes, rules.fork).unwrap();
        // The signatures are of another transaction.
        for frame in &mut transaction.frames.as_mut().unwrap().frames[..2] {
            frame.is_proved = Some(true);
        }
        let mut usage = Usage::default();
        let done = execute_transaction(&mut state, &block(), &rules, &transaction, &mut usage);
        let slots: Vec<u64> = (0..9).map(|key| slot(&mut state, &ONE, key)).collect();
        state.finish_transaction(rules.fork);
        results.push((format!("{done:?}"), slots, state.commit().unwrap()));
    }
    assert_eq!(results[0], results[1]);
    assert!(results[0].0.starts_with("Ok"), "{}", results[0].0);
    assert!(results[0].1.contains(&(82 + 6772)), "{:?}", results[0].1);
}

/// Only a whole leanSPHINCS signature with enough gas can be missing.
#[test]
fn what_can_be_missing() {
    let fork = Rules::BOGOTA8288.fork;
    // EIP-8141 has these, which are no valid transactions. The proofs would be too short.
    for line in include_str!("without-proofs.txt").lines() {
        assert!(Transaction::decode(&hex(line), fork).is_err());
        assert!(Transaction::decode_in_block(&hex(line), fork).is_err());
    }
    let mut data = claim(&[1; 40], &[2; 40]);
    data.extend_from_slice(&6772u32.to_be_bytes());
    let right = frame(PROOF, 0x40, &protocol_address(0xa3), &data);
    let is_fine = |frame: &Frame| {
        let raw = encode(&WALLET, 0, &[frame.clone(), approve()]);
        assert!(Transaction::decode(&raw, fork).is_err());
        assert!(Transaction::decode_in_block(&raw, Rules::BOGOTA1.fork).is_err());
        Transaction::decode_in_block(&raw, fork).is_ok()
    };
    assert!(is_fine(&right));
    let change = |make: &dyn Fn(&mut Frame)| {
        let mut other = right.clone();
        make(&mut other);
        is_fine(&other)
    };
    assert!(change(&|frame| frame.gas = 23_600));
    assert!(!change(&|frame| frame.gas = 23_599));
    assert!(!change(&|frame| frame.state_gas = 1));
    assert!(!change(&|frame| frame.value = 1));
    assert!(!change(&|frame| frame.flags = 0x41));
    assert!(!change(&|frame| frame.flags = 0x80));
    for mode in [DEFAULT, VERIFY, SENDER] {
        assert!(!change(&|frame| frame.mode = mode));
    }
    for to in [&protocol_address(0xa1)[..], &TRUSTING, &[]] {
        assert!(!change(&|frame| frame.to = to.to_vec()));
    }
    // Another size, no size, more than that, a key of zeros, and other claims.
    assert!(!change(&|frame| frame.data[85] ^= 1));
    assert!(!change(&|frame| frame.data[82] = 1));
    assert!(!change(&|frame| frame.data.truncate(82)));
    assert!(!change(&|frame| frame.data.push(0)));
    assert!(!change(&|frame| frame.data[2..42].fill(0)));
    for (key, message) in [(32, 40), (40, 32), (41, 40), (40, 41)] {
        let mut data = claim(&vec![1; key], &vec![2; message]);
        data.extend_from_slice(&6772u32.to_be_bytes());
        assert!(!change(&|frame| frame.data = data.clone()));
    }
    // A message of zeros stands for the transaction itself.
    assert!(change(&|frame| frame.data[42..82].fill(0)));
}

#[test]
fn an_account_without_code_signs() {
    let mut state = accounts(&[]);
    let mut send = call(&ONE, &[]);
    send.value = 5;
    let raw = encode_signed(0, &[approve(), send]);
    let mut other = raw.clone();
    let end = other.len();
    other[end - 1] = 0xc1;
    assert!(is_invalid(&mut state, &other));
    let done = run(&mut state, &raw);
    assert_eq!(done[1].gas, 100);
    assert_eq!(done[2].status, SUCCESS);
    assert_eq!(state.nonce(&signer()), 1);
    assert_eq!(state.balance(&ONE).to_u64(), Some(5));
    // Not again, and not without a signature.
    assert!(is_invalid(&mut state, &raw));
    assert!(is_invalid(&mut state, &encode(&signer(), 1, &[approve()])));
}

#[test]
fn refuses_wrong_claims() {
    let mut state = accounts(&[]);
    let mut try_with = |data: Vec<u8>| {
        let proof = frame(PROOF, 0, &TRUSTING, &data);
        is_invalid(&mut state, &encode(&WALLET, 0, &[proof, approve()]))
    };
    for (key, message) in [(31, 32), (65, 32), (32, 31), (32, 65)] {
        assert!(try_with(claim(&vec![1; key], &vec![1; message])));
    }
    assert!(try_with(Vec::new()));
    assert!(try_with(vec![32]));
    assert!(try_with(claim(&[0; 32], &[1; 32])));
    let mut short = claim(&[1; 40], &[1; 40]);
    short.pop();
    assert!(try_with(short));
    assert!(!try_with(claim(&[1; 64], &[1; 64])));
}

/// Asks for the claim in the data, after its verifier, and keeps the answer plus
/// one.
fn asks() -> Vec<u8> {
    hex("602036038060205f375f5f35b46001015f5500")
}

#[test]
fn finds_claims() {
    let mut state = accounts(&[(ONE, asks())]);
    let key = [7; 33];
    let literal = [9; 41];
    let zeros = [0; 41];
    let proofs = [
        trusted(&key, &literal),
        trusted(&key, &[0; 32]),
        trusted(&key, &[0; 40]),
        trusted(&key, &zeros),
    ];
    let mut nonce = 0;
    let mut ask = |verifier: Vec<u8>, claim: Vec<u8>| {
        let mut data = verifier;
        data.extend_from_slice(&claim);
        let mut frames = proofs.to_vec();
        frames.push(approve());
        frames.push(call(&ONE, &data));
        let raw = encode(&WALLET, nonce, &frames);
        nonce += 1;
        let done = run(&mut state, &raw);
        assert_eq!(done[5].status, SUCCESS);
        slot(&mut state, &ONE, 0) - 1
    };
    let right = word(&TRUSTING);
    assert_eq!(ask(right.clone(), claim(&key, &literal)), 1);
    assert_eq!(ask(right.clone(), claim(&key, &[0; 32])), 1);
    assert_eq!(ask(right.clone(), claim(&key, &[0; 40])), 1);
    assert_eq!(ask(right.clone(), claim(&key, &zeros)), 1);
    assert_eq!(ask(right.clone(), claim(&key, &[0; 33])), 0);
    assert_eq!(ask(right.clone(), claim(&key, &[9; 40])), 0);
    assert_eq!(ask(right.clone(), claim(&[7; 32], &literal)), 0);
    // The same bytes, split at another place.
    let mut other = claim(&key, &literal);
    other[0] += 1;
    other[1] -= 1;
    assert_eq!(ask(right.clone(), other), 0);
    // A byte too many, which no length in the claim speaks of.
    let mut longer = claim(&key, &literal);
    longer.push(0);
    assert_eq!(ask(right.clone(), longer), 0);
    // All of the word has to be the verifier's address.
    let mut wide = right.clone();
    wide[0] = 1;
    assert_eq!(ask(wide, claim(&key, &literal)), 0);
    assert_eq!(ask(word(&TWO), claim(&key, &literal)), 0);
}

/// The gas of a frame that calls some code at a new address.
fn gas_of(text: &str) -> u64 {
    let mut state = accounts(&[(ONE, hex(text))]);
    let frames = [approve(), call(&ONE, &[])];
    let done = run(&mut state, &encode(&WALLET, 0, &frames));
    assert_eq!(done[1].status, SUCCESS);
    done[1].gas - 3000
}

#[test]
fn prices_claims() {
    // Three pushes, then 3 gas, 3 for each word and 3 for each new word of the
    // memory.
    assert_eq!(gas_of("60425f6001b400"), 8 + 3 + 3 * 3 + 3 * 3);
    assert_eq!(gas_of("60825f6001b400"), 8 + 3 + 3 * 5 + 3 * 5);
    // No claim has these sizes, so nothing is read, wherever it is.
    assert_eq!(gas_of("60415f6001b400"), 8 + 3);
    assert_eq!(gas_of("60835f6001b400"), 8 + 3);
    let far = "ff".repeat(32);
    assert_eq!(gas_of(&format!("60417f{far}6001b45900")), 9 + 3 + 2);
}

/// The signature hash isn't a parameter any more.
#[test]
fn gives_no_signature_hash() {
    let mut state = accounts(&[(ONE, hex("6008b000")), (TWO, hex("6009b000"))]);
    let frames = [approve(), call(&ONE, &[]), call(&TWO, &[])];
    let done = run(&mut state, &encode(&WALLET, 0, &frames));
    assert_eq!(done[1].status, FAILURE);
    assert_eq!(done[2].status, SUCCESS);
}

/// SENDALL without a beneficiary halts exceptionally, even in a frame.
#[test]
fn sendall_needs_a_beneficiary() {
    // Calls the contract, and keeps the result plus one and the size of what it
    // has returned.
    let mut caller = hex("5f5f5f5f5f73");
    caller.extend_from_slice(&ONE);
    caller.extend(hex("61fffff16001015f553d60015500"));
    let mut state = accounts(&[(ONE, hex("ff")), (TWO, caller)]);
    let frames = [approve(), call(&ONE, &[]), call(&TWO, &[])];
    let done = run(&mut state, &encode(&WALLET, 0, &frames));
    assert_eq!(done[1].status, FAILURE);
    assert_eq!(done[1].gas, 300_000);
    assert_eq!(done[2].status, SUCCESS);
    assert_eq!(slot(&mut state, &TWO, 0), 1);
    assert_eq!(slot(&mut state, &TWO, 1), 0);
}

#[test]
fn sendall_in_frames() {
    let mut send = hex("73");
    send.extend_from_slice(&TWO);
    send.push(0xff);
    let mut state = accounts(&[(ONE, send.clone()), (TWO, Vec::new())]);
    let raw = encode(&WALLET, 0, &[approve(), call(&ONE, &[])]);
    assert_eq!(run(&mut state, &raw)[1].status, SUCCESS);
    assert_eq!(state.balance(&ONE).to_u64(), Some(0));
    assert_eq!(
        state.balance(&TWO).to_u64(),
        Some(2_000_000_000_000_000_000)
    );
    assert_eq!(code(&mut state, &ONE), send);

    // Set a slot and halt during construction. Only the old rules delete it.
    let mut init = hex("60015f55");
    init.extend(send);
    for (rules, expected) in [(&Rules::BOGOTA, 0), (&Rules::BOGOTA1, 1)] {
        let mut state = accounts(&[(ONE, creates(&init))]);
        let receipt = run_with(rules, &mut state, &raw).unwrap();
        assert_eq!(receipt.frames.unwrap().1[1].status, SUCCESS);
        let created = state.slot(&ONE, &U256::from_u64(0));
        assert!(!created.is_zero());
        let address = created.to_address();
        assert_eq!(state.nonce(&address), expected);
        assert_eq!(slot(&mut state, &address, 0), expected);
    }
}

/// A signature for the precompiled contract, by the private key 1.
fn recoverable(message: &[u8]) -> Vec<u8> {
    let hash = keccak256(message);
    let (is_odd, signature) = sign(&hash);
    let mut out = hash.to_vec();
    out.extend_from_slice(&[0; 31]);
    out.push(27 + is_odd);
    out.extend_from_slice(&signature);
    out
}

/// Keeps what ecRecover says about the data, and what it costs.
fn recovers() -> Vec<u8> {
    // CALLDATACOPY(0, 0, 128), then GAS around STATICCALL(50000, 1, 0, 128, 128, 32).
    let mut out = hex("60805f5f375a602060806080");
    out.extend(hex("5f600161c350fa505a90036001556080515f5500"));
    out
}

#[test]
fn vouches_for_signatures() {
    // Stores 1 for the key that is in the data.
    let vouch = hex("60015f35a500");
    let old_way = hex("60015f355d00");
    let signature = recoverable(b"a message");
    let key = keccak256(&signature).to_vec();
    let mut other = key.clone();
    other[31] ^= 1;
    let find = |code: &[u8], key: &[u8], after: &[Frame]| {
        let mut state = accounts(&[
            (signer(), code.to_vec()),
            (ONE, recovers()),
            (TWO, code.to_vec()),
            (THREE, hex("5f5ffd")),
        ]);
        let mut frames = vec![approve(), call(&TWO, key), call(&signer(), key)];
        if !after.is_empty() {
            frames[2].flags = BATCH;
        }
        frames.extend_from_slice(after);
        frames.push(call(&ONE, &signature));
        let done = run(&mut state, &encode(&WALLET, 0, &frames));
        assert_eq!(done.last().unwrap().status, SUCCESS);
        let found = state.slot(&ONE, &U256::from_u64(0)).to_be_bytes();
        (found[12..] == signer(), slot(&mut state, &ONE, 1))
    };
    // It lasts for all frames, but costs no more than without it.
    let (found, gas) = find(&vouch, &key, &[]);
    assert!(found);
    let (found, gas_without) = find(&vouch, &other, &[]);
    assert!(!found);
    assert_eq!(gas, gas_without);
    // It goes with a batch that fails.
    assert!(!find(&vouch, &key, &[call(&THREE, &[])]).0);
    assert!(find(&vouch, &key, &[call(&TWO, &key)]).0);
    // Transient storage has nothing to do with it.
    assert!(!find(&old_way, &key, &[]).0);

    // An account without code needs none.
    let mut state = accounts(&[(ONE, recovers())]);
    let frames = [approve(), call(&ONE, &signature)];
    run(&mut state, &encode(&WALLET, 0, &frames));
    assert_eq!(state.slot(&ONE, &U256::from_u64(0)).to_address(), signer());
    // 2800, with an access and seven small instructions.
    let cheap = slot(&mut state, &ONE, 1);
    let mut state = accounts(&[(ONE, recovers())]);
    let raw = encode(&WALLET, 0, &frames);
    run_with(&Rules::BOGOTA, &mut state, &raw).unwrap();
    assert_eq!(slot(&mut state, &ONE, 1), cheap + 200);
}

/// Calls a contract with all the data, and keeps the result plus one.
fn passes_on(op: u8, to: &Address) -> Vec<u8> {
    let mut out = hex("365f5f375f5f365f");
    if op == 0xf1 || op == 0xf2 {
        out.push(0x5f);
    }
    out.push(0x73);
    out.extend_from_slice(to);
    out.extend_from_slice(&[0x61, 0xff, 0xff, op]);
    out.extend(hex("60010160ff5500"));
    out
}

/// An account vouches with its own code, which can come from a library, and not
/// in a static call.
#[test]
fn vouches_only_for_itself() {
    let signature = recoverable(b"a message");
    let key = keccak256(&signature).to_vec();
    let vouch = hex("60015f35a500");
    let try_with = |op: u8, code: Vec<u8>, input: &[u8]| {
        let mut state = accounts(&[
            (signer(), passes_on(op, &THREE)),
            (THREE, code),
            (ONE, recovers()),
        ]);
        let first = call(&signer(), &key);
        let frames = [approve(), first, call(&ONE, input)];
        let done = run(&mut state, &encode(&WALLET, 0, &frames));
        assert_eq!(done[1].status, SUCCESS);
        let found = state.slot(&ONE, &U256::from_u64(0)).to_address();
        (slot(&mut state, &signer(), 255) - 1, found == signer())
    };
    assert_eq!(try_with(0xf4, vouch.clone(), &signature), (1, true));
    assert_eq!(try_with(0xf2, vouch.clone(), &signature), (1, true));
    assert_eq!(try_with(0xf1, vouch.clone(), &signature), (1, false));
    assert_eq!(try_with(0xfa, vouch.clone(), &signature), (0, false));
    // It can be taken back, and is undone if the call fails.
    let back = hex("60015f35a55f5f35a500");
    assert_eq!(try_with(0xf4, back, &signature), (1, false));
    let reverts = hex("60015f35a55f5ffd");
    assert_eq!(try_with(0xf4, reverts, &signature), (0, false));
    // Any value but zero will do.
    let large = hex("5f195f35a500");
    assert_eq!(try_with(0xf4, large, &signature), (1, true));
    // It is for this signature only.
    let mut other = signature.clone();
    other[0] ^= 1;
    assert_eq!(try_with(0xf4, vouch, &other), (1, false));
}

/// What ecRecover reads beyond the data is zero, and it ignores what is too much.
#[test]
fn vouches_for_the_bytes_that_count() {
    // ecRecover with all of the data, whose answer is kept.
    let recover = hex("365f5f376020610100365f60015afa50610100515f5500");
    // A signature that ends with a zero.
    let mut message = 0u64;
    let signature = loop {
        let signature = recoverable(&message.to_be_bytes());
        if signature[127] == 0 {
            break signature;
        }
        message += 1;
    };
    let key = keccak256(&signature).to_vec();
    let mut long = signature.clone();
    long.push(7);
    for input in [&signature[..127], &signature, &long] {
        let mut state = accounts(&[(signer(), hex("60015f35a500")), (ONE, recover.clone())]);
        let mut frames = vec![approve(), call(&ONE, input)];
        run(&mut state, &encode(&WALLET, 0, &frames));
        assert!(state.slot(&ONE, &U256::from_u64(0)).is_zero());
        frames.insert(1, call(&signer(), &key));
        run(&mut state, &encode(&WALLET, 1, &frames));
        let found = state.slot(&ONE, &U256::from_u64(0)).to_address();
        assert_eq!(found, signer());
    }
}

/// Code that delegates from within, and the same for a contract's creation.
fn delegates_to(target: &Address) -> Vec<u8> {
    let mut out = vec![0x73];
    out.extend_from_slice(target);
    out.push(0xa7);
    out
}

fn keyless_delegation(target: &Address) -> Vec<u8> {
    let mut out = hex("ef0101");
    out.extend_from_slice(target);
    out
}

#[test]
fn delegation_to_a_builtin_runs_no_code() {
    let mut identity = [0; 20];
    identity[19] = 4;
    for target in [identity, protocol_address(0xa1), protocol_address(0xa3)] {
        let delegation = keyless_delegation(&target);
        let mut state = accounts(&[(ONE, delegation.clone()), (target, hex("fe"))]);
        let raw = encode(&WALLET, 0, &[approve(), call(&ONE, &[])]);
        assert_eq!(run(&mut state, &raw)[1].status, SUCCESS);

        // Even code that would approve the transaction must be ignored.
        let mut state = accounts(&[(ONE, delegation), (target, hex("60035f5faa"))]);
        assert!(is_invalid(&mut state, &encode(&ONE, 0, &[approve()])));
    }
}

/// Creates a contract from some code, and keeps its address.
fn creates(code: &[u8]) -> Vec<u8> {
    let mut out = puts(code);
    out.extend_from_slice(&[0x60, code.len() as u8]);
    out.extend(hex("5f5ff05f5500"));
    out
}

#[test]
fn creates_delegated_accounts() {
    // It can be a library that delegates.
    let library = delegates_to(&THREE);
    let mut through = hex("5f5f5f5f73");
    through.extend_from_slice(&TWO);
    through.extend(hex("5af4"));
    let mut with_code = through.clone();
    with_code.extend(hex("60015ff3"));
    let creator = |start: &[u8], rules: &Rules| {
        let mut state = accounts(&[(ONE, creates(start)), (TWO, library.clone())]);
        let frames = [approve(), call(&ONE, &[])];
        let raw = encode(&WALLET, 0, &frames);
        let receipt = run_with(rules, &mut state, &raw).unwrap();
        let done = receipt.frames.unwrap().1;
        assert_eq!(done[1].status, SUCCESS);
        let found = state.slot(&ONE, &U256::from_u64(0));
        if found.is_zero() {
            return None;
        }
        let state_gas = done[1].state_gas;
        Some((code(&mut state, &found.to_address()), state_gas))
    };
    // A new account with 23 bytes of code, and the slot.
    let expected = Some((
        keyless_delegation(&THREE),
        120 * 1530 + DELEGATION_STATE + SLOT_STATE,
    ));
    assert_eq!(creator(&library, &Rules::BOGOTA1), expected);
    assert_eq!(creator(&through, &Rules::BOGOTA1), expected);
    // The last word counts, and only its last 20 bytes.
    let mut twice = delegates_to(&TWO);
    twice[0] = 0x74;
    twice.insert(1, 1);
    let mut again = hex("5f5f5f5f73");
    again.extend_from_slice(&TWO);
    again.extend(hex("5af450"));
    again.extend(twice);
    assert_eq!(again.len(), 51);
    assert_eq!(
        creator(&again, &Rules::BOGOTA1).map(|found| found.0),
        Some(keyless_delegation(&TWO))
    );
    // Not if there is other code to store.
    assert_eq!(creator(&with_code, &Rules::BOGOTA1), None);
    assert_eq!(creator(&library, &Rules::BOGOTA), None);
}

fn key_slot(index: u64) -> U256 {
    let first = U256::from_be_slice(&hex(
        "4cf110af0614b7abfdf5bfd60516d2af6541bc1d8bea938b4179b8d8c495c500",
    ));
    first.wrapping_add(&U256::from_u64(index))
}

/// What an account has in its slots for a key.
fn record(state: &mut State, address: &Address) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..3 {
        out.extend_from_slice(&state.slot(address, &key_slot(i)).to_be_bytes());
    }
    out
}

fn expected_record(key: &[u8]) -> Vec<u8> {
    let mut out = TRUSTING.to_vec();
    out.push(key.len() as u8);
    out.extend_from_slice(key);
    out.resize(96, 0);
    out
}

/// The sender takes another key.
fn set_key(key: &[u8]) -> Frame {
    let mut data = vec![1];
    data.extend_from_slice(&TRUSTING);
    data.extend_from_slice(key);
    frame(SENDER, 0, &[], &data)
}

fn set_delegate(target: &Address) -> Frame {
    let mut data = vec![0];
    data.extend_from_slice(target);
    frame(SENDER, 0, &[], &data)
}

#[test]
fn dispatches_default_code() {
    let mut old = hex("ca5eb5e1");
    old.extend_from_slice(&WALLET);
    let mut state = accounts(&[]);
    let frames = [
        approve(),
        call(&signer(), &old),
        call(&signer(), &[0]),
        call(&signer(), &[1]),
        call(&signer(), &[2]),
        call(&signer(), &[3]),
        call(&ONE, &[0]),
    ];
    let done = run(&mut state, &encode_signed(0, &frames));
    let statuses: Vec<_> = done[2..].iter().map(|receipt| receipt.status).collect();
    assert_eq!(
        statuses,
        [SUCCESS, FAILURE, FAILURE, FAILURE, SUCCESS, SUCCESS]
    );
    assert!(code(&mut state, &signer()).is_empty());

    // An ordinary EIP-7702 delegation to the same address has no default code.
    let mut ordinary = keyless_delegation(&protocol_address(0x41));
    ordinary[2] = 0;
    let mut state = accounts(&[(signer(), ordinary)]);
    assert!(is_invalid(&mut state, &encode_signed(0, &[approve()])));
}

#[test]
fn vouches_with_a_stored_key() {
    let signature = recoverable(b"with the default code");
    let mut data = vec![2];
    data.extend_from_slice(&keccak256(&signature));
    data.extend_from_slice(&[0; 32]);
    let clear = call(&signer(), &data);
    data[33] = 1;
    let vouch = call(&signer(), &data);
    let mut state = accounts(&[(ONE, recovers()), (TWO, hex("5f5ffd"))]);
    let proof = trusted(&[5; 32], &[0; 32]);
    let frames = [proof.clone(), approve(), set_key(&[5; 32])];
    run(&mut state, &encode_signed(0, &frames));

    let check = |state: &mut State, nonce, operations: &[Frame], expected: bool| {
        let mut frames = vec![proof.clone(), approve()];
        frames.extend_from_slice(operations);
        frames.push(call(&ONE, &signature));
        let done = run(state, &encode(&signer(), nonce, &frames));
        assert_eq!(done.last().unwrap().status, SUCCESS);
        let found = state.slot(&ONE, &U256::from_u64(0)).to_be_bytes();
        assert_eq!(found[12..] == signer(), expected);
        done
    };
    let done = check(&mut state, 1, std::slice::from_ref(&vouch), true);
    assert_eq!(done[2].status, SUCCESS);
    assert_eq!(done[2].gas, 100 + 2 * 100 + 100);
    assert_eq!(done[2].state_gas, 0);
    check(&mut state, 2, &[], false);
    check(&mut state, 3, &[vouch.clone(), clear], false);
    let mut short = vouch.clone();
    short.gas = 399;
    let done = check(&mut state, 4, &[short], false);
    assert_eq!((done[2].status, done[2].gas), (FAILURE, 399));
    let mut batch = vouch;
    batch.flags = BATCH;
    check(&mut state, 5, &[batch, call(&TWO, &[])], false);
}

#[test]
fn changes_keys() {
    let me = signer();
    let default = protocol_address(0x41);
    let mut state = accounts(&[(ONE, hex("00"))]);

    // A key has to have signed too, by one of the two hashes.
    let unsigned = trusted(&[5; 43], &[1; 32]);
    let raw = encode_signed(0, &[unsigned, approve(), set_key(&[5; 43])]);
    let done = run(&mut state, &raw);
    assert_eq!((done[3].status, done[3].gas), (FAILURE, 100));
    assert_eq!(code(&mut state, &me), Vec::<u8>::new());

    // The access, the delegation, and two slots as SSTORE has them.
    let signed = trusted(&[5; 43], &[0; 40]);
    let raw = encode_signed(1, &[signed, approve(), set_key(&[5; 43])]);
    let done = run(&mut state, &raw);
    assert_eq!(done[3].status, SUCCESS);
    assert_eq!(done[3].gas, 100 + 9000 + 2 * (2100 + 10000));
    assert_eq!(done[3].state_gas, DELEGATION_STATE + 2 * SLOT_STATE);
    assert_eq!(code(&mut state, &me), keyless_delegation(&default));
    assert_eq!(record(&mut state, &me), expected_record(&[5; 43]));

    // The old key is off.
    assert!(is_invalid(&mut state, &encode_signed(2, &[approve()])));
    let by = |nonce: u64, proofs: &[Frame], frames: &[Frame]| {
        let mut all = proofs.to_vec();
        all.push(approve());
        all.extend_from_slice(frames);
        encode(&signer(), nonce, &all)
    };
    // Reading the new one costs two slots, and later less.
    let old = trusted(&[5; 43], &[0; 32]);
    let long = trusted(&[6; 64], &[0; 32]);
    let frames = [call(&ONE, &[]), set_key(&[6; 64])];
    assert!(is_invalid(
        &mut state,
        &by(2, std::slice::from_ref(&long), &[])
    ));
    let done = run(&mut state, &by(2, &[old.clone(), long.clone()], &frames));
    assert_eq!(done[2].gas, 100 + 2 * 2100);
    assert_eq!(done[3].status, SUCCESS);
    assert_eq!(done[4].status, SUCCESS);
    // Two slots that are there change, and one is new.
    assert_eq!(
        done[4].gas,
        100 + 2 * 100 + 2 * (100 + 10000) + 2100 + 10000
    );
    assert_eq!(done[4].state_gas, SLOT_STATE);
    assert_eq!(record(&mut state, &me), expected_record(&[6; 64]));
    assert!(is_invalid(
        &mut state,
        &by(3, std::slice::from_ref(&old), &[])
    ));

    // A shorter key leaves the third slot as it is. If the batch fails, all
    // is as before, and within the batch the new key counts.
    let third = trusted(&[8; 32], &[0; 40]);
    let proofs = [long.clone(), third.clone()];
    let mut change = set_key(&[8; 32]);
    change.flags = BATCH;
    let mut back = set_key(&[6; 64]);
    back.flags = BATCH;
    let frames = [
        change.clone(),
        back,
        set_delegate(&default),
        call(&ONE, &[]),
    ];
    let done = run(&mut state, &by(3, &proofs, &frames));
    assert_eq!(done[2].gas, 100 + 3 * 2100);
    let last: Vec<u8> = done[3..].iter().map(|receipt| receipt.status).collect();
    assert_eq!(last, [SUCCESS, SUCCESS, FAILURE, SUCCESS]);
    assert_eq!(record(&mut state, &me), expected_record(&[6; 64]));

    let done = run(&mut state, &by(4, &proofs, &[set_key(&[8; 32])]));
    assert_eq!(done[3].status, SUCCESS);
    let mut expected = expected_record(&[8; 32]);
    expected[64..].copy_from_slice(&expected_record(&[6; 64])[64..]);
    assert_eq!(record(&mut state, &me), expected);

    // It can go on to a wallet.
    let proofs = [third];
    let done = run(&mut state, &by(5, &proofs, &[set_delegate(&[0; 20])]));
    assert_eq!(done[2].status, FAILURE);
    let frames = [set_delegate(&WALLET)];
    let done = run(&mut state, &by(6, &proofs, &frames));
    assert_eq!(
        (done[2].status, done[2].gas),
        (SUCCESS, 100 + 2 * 100 + 9000)
    );
    assert_eq!(done[2].state_gas, 0);
    assert_eq!(code(&mut state, &me), keyless_delegation(&WALLET));
}

/// An account that doesn't exist yet can delegate, if someone else pays.
#[test]
fn starts_accounts_that_others_pay_for() {
    // Agrees to pay, and to nothing else.
    let mut state = accounts(&[(TWO, hex("60015f5faa")), (ONE, hex("5f5ffd"))]);
    state.set_balance(&signer(), U256::from_u64(0));
    state.finish_transaction(Rules::BOGOTA1.fork);
    state.commit().unwrap();
    let execution = frame(VERIFY, 2, &[], &[]);
    let payment = frame(VERIFY, 1, &TWO, &[]);
    let new_account = 120 * 1530;

    // The one who comes first pays for the new account.
    let frames = [execution.clone(), set_delegate(&THREE), payment.clone()];
    let mut before = state.clone();
    let done = run(&mut before, &encode_signed(0, &frames));
    assert_eq!((done[2].status, done[2].gas), (SUCCESS, 9100));
    assert_eq!(done[2].state_gas, new_account + DELEGATION_STATE);
    assert_eq!(done[3].state_gas, 0);
    assert_eq!(code(&mut before, &signer()), keyless_delegation(&THREE));
    assert_eq!(before.nonce(&signer()), 1);

    let frames = [execution.clone(), payment.clone(), set_delegate(&THREE)];
    let mut after = state.clone();
    let done = run(&mut after, &encode_signed(0, &frames));
    assert_eq!(done[2].state_gas, new_account);
    assert_eq!(done[3].state_gas, DELEGATION_STATE);

    // One gas less, of either kind, is too little.
    for (gas, state_gas) in [(9099, new_account), (9100, new_account - 1)] {
        let mut change = set_delegate(&THREE);
        change.gas = gas;
        change.state_gas = state_gas + DELEGATION_STATE;
        let frames = [execution.clone(), change, payment.clone()];
        let mut other = state.clone();
        let done = run(&mut other, &encode_signed(0, &frames));
        assert_eq!((done[2].status, done[2].gas), (FAILURE, gas));
        assert_eq!(code(&mut other, &signer()), Vec::<u8>::new());
    }

    // It is undone with its batch, and then the payer's frame pays after all.
    let mut change = set_delegate(&THREE);
    change.flags = BATCH;
    let frames = [execution, change, call(&ONE, &[]), payment];
    let done = run(&mut state, &encode_signed(0, &frames));
    assert_eq!((done[2].status, done[2].state_gas), (SUCCESS, 0));
    assert_eq!(done[3].status, FAILURE);
    assert_eq!(done[4].state_gas, new_account);
    assert_eq!(code(&mut state, &signer()), Vec::<u8>::new());
}

/// Ether for an account that doesn't exist pays for it. Without enough of it
/// the frame fails, for the price of the access.
#[test]
fn pays_with_frames() {
    let mut state = accounts(&[]);
    let mut send = call(&ONE, &[]);
    send.value = 5;
    let mut much = send.clone();
    much.value = 2_000_000_000_000_000_000;
    let frames = [approve(), send.clone(), send, much];
    let done = run(&mut state, &encode(&WALLET, 0, &frames));
    assert_eq!((done[1].gas, done[1].state_gas), (3000, 120 * 1530));
    assert_eq!((done[2].gas, done[2].state_gas), (100, 0));
    assert_eq!((done[3].gas, done[3].status), (100, FAILURE));
    assert_eq!((done[1].logs.len(), done[3].logs.len()), (1, 0));
}

/// The block's access list has the slots with the key, and never the address
/// that stands for an account without code.
#[test]
fn lists_what_keys_touch() {
    let me = signer();
    let mut state = accounts(&[(ONE, hex("00"))]);
    let mut list = |raw: &[u8]| {
        state.start_accesses();
        state.end_part();
        run(&mut state, raw);
        state.end_part();
        let accesses = state.take_accesses();
        assert!(!accesses.accounts.contains_key(&protocol_address(0x41)));
        assert!(!accesses.accounts.contains_key(&protocol_address(0xa1)));
        assert!(accesses.accounts.contains_key(&TRUSTING));
        accesses.accounts[&me].clone()
    };
    let first = trusted(&[5; 32], &[0; 40]);
    let second = trusted(&[6; 64], &[0; 40]);
    let mine = list(&encode_signed(
        0,
        &[first.clone(), approve(), set_key(&[5; 32])],
    ));
    assert_eq!(mine.slots.len(), 2);
    assert_eq!(mine.slots[&key_slot(0)].len(), 1);
    assert_eq!(mine.slots[&key_slot(1)].len(), 1);
    let expected = keyless_delegation(&protocol_address(0x41));
    assert_eq!(mine.codes, [(1, expected)]);
    assert_eq!(mine.nonces, [(1, 1)]);

    // It reads two slots, and only looks at the third to write it.
    let frames = [first, second.clone(), approve(), set_key(&[6; 64])];
    let mine = list(&encode(&me, 1, &frames));
    assert_eq!(mine.slots.len(), 3);
    assert!(mine.slots.values().all(|changes| changes.len() == 1));
    assert!(mine.codes.is_empty());
    let mine = list(&encode(&me, 2, &[second, approve()]));
    assert_eq!(mine.slots.len(), 3);
    assert!(mine.slots.values().all(Vec::is_empty));

    // Vouching leaves no trace.
    let mut state = accounts(&[(ONE, hex("60015f35a500"))]);
    state.start_accesses();
    run(
        &mut state,
        &encode(&WALLET, 0, &[approve(), call(&ONE, &[])]),
    );
    state.end_part();
    let accesses = state.take_accesses();
    assert!(accesses.accounts[&ONE].slots.is_empty());
}

/// A batch whose second frame fails skips the rest.
#[test]
fn skips_the_rest_of_a_batch() {
    let mut state = accounts(&[(ONE, hex("60015f5500")), (TWO, hex("5f5ffd"))]);
    let mut first = call(&ONE, &[]);
    first.flags = BATCH;
    let mut second = frame(DEFAULT, 0, &TWO, &[]);
    second.flags = BATCH;
    let frames = [approve(), first, second, call(&ONE, &[]), call(&ONE, &[])];
    let done = run(&mut state, &encode(&WALLET, 0, &frames));
    let statuses: Vec<u8> = done.iter().map(|receipt| receipt.status).collect();
    assert_eq!(statuses, [SUCCESS, SUCCESS, FAILURE, SKIPPED, SUCCESS]);
    assert_eq!(slot(&mut state, &ONE, 0), 1);
}

#[test]
fn draft_dependencies_are_charged_per_declaration_and_isolated_from_p13() {
    use chain::draft8288::inspect;
    let mut triple = [0; 96];
    triple[31] = 16;
    triple[95] = 42;
    let make = |count: usize| {
        let mut dep = frame(5, 0, &[], &triple.repeat(count));
        dep.gas = 3000 * count as u64;
        dep.state_gas = 0;
        dep
    };
    let raw = |dep: Frame| encode(&WALLET, 0, &[dep, approve()]);
    let one = inspect(&raw(make(1))).unwrap();
    let two = inspect(&raw(make(2))).unwrap();
    assert_eq!(two.dependencies.len(), 1);
    assert_eq!(two.dependencies[0][..32], two.hash);
    assert_ne!(one.hash, two.hash);
    assert_eq!(two.proof_gas, 60000);
    assert_eq!(two.intrinsic - one.intrinsic, 30000 + 4 * (94 + 2 * 4));
    assert_eq!(two.floor - one.floor, 30000 + 96 * 64);
    // Test-only statement oracle. This exercises EVM behavior and cannot be
    // selected by any live fork or by the P13 verifier.
    struct Fixture([u8; 32]);
    impl chain::draft8288::Parameters for Fixture {
        fn deps_hash(&self, sorted: &[[u8; 64]]) -> [u8; 32] {
            keccak256(&sorted.concat())
        }
        fn verify_aggregate(&self, root: [u8; 32], proof: &[u8]) -> bool {
            root == self.0 && proof == b"fixture"
        }
    }
    let root = keccak256(&two.dependencies.concat());
    // Copy 96 bytes from the dependency frame. Require scheme=16, the
    // literal zero message, FRAMEPARAM mode=5, and the original length 192.
    let mut code = hex("5f60605f5fb25f51601014602051151660025fb36005141660045fb360c01416");
    let dest = code.len() + 6;
    code.extend_from_slice(&[0x60, dest as u8, 0x57, 0x5f, 0x5f, 0xfd, 0x5b]);
    code.extend_from_slice(&hex("60035f5faa"));
    let mut state = accounts(&[(WALLET, code)]);
    let mut run = |proof: &[u8]| {
        chain::draft8288::execute(
            &Fixture(root),
            &mut state,
            &block(),
            &[raw(make(2))],
            root,
            keccak256(proof),
            proof,
        )
    };
    assert!(run(b"").is_err());
    assert!(run(b"bad").is_err());
    assert!(run(&vec![0; chain::MOST_PROOF_SIZE + 1]).is_err());
    let receipts = run(b"fixture").unwrap();
    let receipt = &receipts[0].frames.as_ref().unwrap().1[0];
    assert_eq!(
        (
            receipt.status,
            receipt.gas,
            receipt.state_gas,
            receipt.logs.len()
        ),
        (1, 6000, 0, 0)
    );
    assert!(inspect(&raw(make(256))).is_ok());
    assert!(inspect(&raw(make(257))).is_err());
    assert!(inspect(&raw(make(0))).is_err());
    assert!(Transaction::decode_in_block(&raw(make(1)), Rules::BOGOTA8288.fork).is_err());
    for index in 0..8 {
        let mut dep = make(1);
        match index {
            0 => dep.flags = 1,
            1 => dep.state_gas = 1,
            2 => dep.gas += 1,
            3 => dep.value = 1,
            4 => dep.data[31] = 17,
            5 => dep.data[0] = 1,
            6 => dep.data.push(0),
            _ => dep.to = vec![0; 20],
        }
        assert!(inspect(&raw(dep)).is_err());
    }
    assert!(
        inspect(&encode(
            &WALLET,
            0,
            &[frame(0, BATCH, &[], &[]), make(1), approve()]
        ))
        .is_err()
    );
}
