// Blocks with one proof for the signatures that they leave out (EIP-8288): one node makes
// them, and another one that hasn't seen the signatures checks them.

use std::sync::Once;

use aggregate::combine;
use chain::{Transaction, encode_block};
use evm::Fork;
use json::{Json, hex, parse, to_hex, write};
use lean_vm::lean_sphincs::LeanSphincsExpandedSecretKey;
use node::{Node, Status, respond};
use rlp::{put_bytes, put_list, put_u64};

const GENESIS: &str = include_str!("../../../bin/client/tests/genesis-1.json");
const NO_BLOCK: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
/// keccak256 of nothing.
const OF_NOTHING: &str = "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";
/// Contracts that approve all their transactions.
const WALLETS: [[u8; 20]; 3] = [[0x11; 20], [0x12; 20], [0x13; 20]];

// Enough savings for a compact proof, within the pool's pre-payment gas limit.
const NINE: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8, 9];

static READY: Once = Once::new();

struct Tester {
    node: Node,
    folder: String,
}

impl Drop for Tester {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn text(value: &Json) -> String {
    String::from(value.text().unwrap())
}

fn field(value: &Json, name: &str) -> String {
    text(value.get(name).unwrap_or_else(|| panic!("{name}")))
}

/// Replaces a member of an object, or adds it.
fn set(object: &mut Json, name: &str, value: Json) {
    if let Json::Object(members) = object {
        members.retain(|(other, _)| other != name);
        members.push((String::from(name), value));
    }
}

fn genesis_file() -> Json {
    let mut genesis = parse(GENESIS.as_bytes()).unwrap();
    let mut config = genesis.get("config").unwrap().clone();
    set(&mut config, "bogotaTime", parse(b"0").unwrap());
    set(&mut config, "eip8288", Json::Bool(true));
    set(&mut genesis, "config", config);
    let mut alloc = genesis.get("alloc").unwrap().clone();
    for wallet in WALLETS {
        let account = br#"{"balance":"0xde0b6b3a7640000","code":"0x60035f5faa"}"#;
        set(&mut alloc, &to_hex(&wallet), parse(account).unwrap());
    }
    set(&mut genesis, "alloc", alloc);
    genesis
}

fn open(folder: &str) -> Node {
    let (config, first) = genesis::read(&genesis_file()).unwrap();
    let (mut node, order) = Node::open(config, first, folder).unwrap();
    for hash in &order {
        node.restore(hash).unwrap();
    }
    node
}

impl Tester {
    fn start(name: &str) -> Tester {
        READY.call_once(|| aggregate::prepare(0));
        let folder = std::env::temp_dir().join(format!("combined-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = String::from(folder.to_str().unwrap());
        Tester {
            node: open(&folder),
            folder,
        }
    }

    fn ask_for(&mut self, method: &str, parameters: &str) -> Json {
        let request = format!("{{\"id\":1,\"method\":\"{method}\",\"params\":{parameters}}}");
        let request = parse(request.as_bytes()).unwrap();
        let answer = respond(&mut self.node, &request, true, &mut Vec::new());
        parse(write(&answer).as_bytes()).unwrap()
    }

    fn call(&mut self, method: &str, parameters: &str) -> Json {
        let answer = self.ask_for(method, parameters);
        match answer.get("result") {
            Some(result) => result.clone(),
            None => panic!("{method}: {}", write(&answer)),
        }
    }

    fn head(&mut self) -> String {
        let block = self.call("eth_getBlockByNumber", "[\"latest\",false]");
        field(&block, "hash")
    }

    /// Makes a block the head, and asks for the next one if there is a slot for it.
    fn choose(&mut self, head: &str, slot: Option<u64>) -> Json {
        let attributes = match slot {
            Some(slot) => {
                let time = 1_800_000_000 + 12 * slot;
                format!(
                    "{{\"timestamp\":\"{time:#x}\",\"prevRandao\":\"{NO_BLOCK}\",\
                     \"suggestedFeeRecipient\":\"0x{}\",\"withdrawals\":[],\
                     \"parentBeaconBlockRoot\":\"{NO_BLOCK}\",\"slotNumber\":\"{slot:#x}\",\
                     \"targetGasLimit\":\"0x3938700\"}}",
                    "fe".repeat(20)
                )
            }
            None => String::from("null"),
        };
        let parameters = format!(
            "[{{\"headBlockHash\":\"{head}\",\"safeBlockHash\":\"{NO_BLOCK}\",\
             \"finalizedBlockHash\":\"{NO_BLOCK}\"}},{attributes}]"
        );
        self.call("engine_forkchoiceUpdatedV4", &parameters)
    }

    fn send(&mut self, raw: &[u8]) -> String {
        text(&self.call("eth_sendRawTransaction", &format!("[\"{}\"]", to_hex(raw))))
    }

    /// Makes the next block in a thread's stead, with one proof if there are enough
    /// signatures, and fetches it.
    fn make(&mut self, slot: u64) -> Json {
        self.node.has_builder = true;
        let head = self.head();
        let chosen = self.choose(&head, Some(slot));
        let id = chosen.get("payloadId").unwrap().clone();
        let mut builder = self.node.start_build().unwrap();
        let built = builder.run().unwrap();
        self.node.end_build(&builder, built);
        if let Some(combiner) = self.node.start_combine() {
            let combined = combiner.run().unwrap();
            self.node.end_combine(&combiner, combined);
        }
        self.call("engine_getPayloadV8", &format!("[{}]", write(&id)))
    }

    /// What the node says to a payload with some requests.
    fn give(&mut self, payload: &Json, requests: &Json) -> Json {
        let parameters = format!("[{},[],\"{NO_BLOCK}\",{}]", write(payload), write(requests));
        self.ask_for("engine_newPayloadV7", &parameters)
    }

    fn status(&mut self, payload: &Json, requests: &Json) -> String {
        let answer = self.give(payload, requests);
        match answer.get("result") {
            Some(result) => field(result, "status"),
            None => panic!("{}", write(&answer)),
        }
    }
}

/// The frame that has a signature or the claim, with a mode, flags, a target and data.
struct Frame(u64, u64, Vec<u8>, Vec<u8>);

fn encode(wallet: &[u8; 20], nonce: u64, frames: &[Frame]) -> Vec<u8> {
    let mut all = Vec::new();
    for Frame(mode, flags, to, data) in frames {
        let mut limits = Vec::new();
        put_u64(&mut limits, 30_000);
        put_u64(&mut limits, 0);
        let mut fields = Vec::new();
        put_u64(&mut fields, *mode);
        put_u64(&mut fields, *flags);
        put_bytes(&mut fields, to);
        put_list(&mut fields, &limits);
        put_u64(&mut fields, 0);
        put_bytes(&mut fields, data);
        put_list(&mut all, &fields);
    }
    let mut fees = Vec::new();
    put_u64(&mut fees, 10_000_000_000_000_000);
    put_u64(&mut fees, 1);
    let mut fields = Vec::new();
    put_u64(&mut fields, 1337);
    put_list(&mut fields, &[]);
    put_u64(&mut fields, nonce);
    put_bytes(&mut fields, wallet);
    put_list(&mut fields, &all);
    put_list(&mut fields, &fees);
    put_list(&mut fields, &[]);
    let mut out = vec![6];
    put_list(&mut out, &fields);
    out
}

/// A transaction with a signature of itself by each of these keys, and one of a message that
/// several transactions can have.
fn transaction(wallet: &[u8; 20], nonce: u64, seeds: &[u8], message: Option<[u8; 40]>) -> Vec<u8> {
    let verifier = hex(&format!("{}81a3", "00".repeat(18))).unwrap();
    let make = |hash: [u8; 40]| {
        let mut frames = Vec::new();
        for (index, seed) in seeds.iter().enumerate() {
            let key = LeanSphincsExpandedSecretKey::new(&[*seed; 32]);
            let own = message.filter(|_| index == 0);
            let mut data = vec![40, 40];
            data.extend_from_slice(&key.public_key().to_bytes());
            data.extend_from_slice(&own.unwrap_or([0; 40]));
            data.extend_from_slice(&key.sign(&own.unwrap_or(hash)).to_bytes());
            frames.push(Frame(3, 0, verifier.clone(), data));
        }
        frames.push(Frame(1, 3, Vec::new(), Vec::new()));
        encode(wallet, nonce, &frames)
    };
    let unsigned = Transaction::decode(&make([0; 40]), Fork::Bogota8288).unwrap();
    make(unsigned.frames.unwrap().signature_hash)
}

fn proof_of(payload: &Json) -> Vec<u8> {
    hex(&field(payload, "dependencyProof")).unwrap()
}

fn error_code(answer: &Json) -> String {
    write(answer.get("error").unwrap().get("code").unwrap())
}

#[test]
fn another_node_takes_a_block_without_signatures() {
    let mut one = Tester::start("one");
    let mut two = Tester::start("two");
    one.node.combine_from = Some(3);
    let first = one.head();
    assert_eq!(first, two.head());

    // 27 signatures with one explicit dependency shared by two wallets.
    let shared = Some([9; 40]);
    let whole = [
        transaction(&WALLETS[0], 0, NINE, shared),
        transaction(&WALLETS[1], 0, NINE, shared),
        transaction(&WALLETS[2], 0, NINE, None),
    ];
    let hashes: Vec<String> = whole.iter().map(|raw| one.send(raw)).collect();
    let made = one.make(1);
    let payload = made.get("executionPayload").unwrap().clone();
    let requests = made.get("executionRequests").unwrap().clone();
    let transactions = payload.get("transactions").unwrap().items();
    assert_eq!(transactions.len(), 3);
    let size: usize = transactions.iter().map(|raw| text(raw).len() / 2).sum();
    assert!(size < 4000, "{size}");
    let proof = proof_of(&payload);
    assert!(proof.len() > 100_000);
    assert!(proof.len() + size < whole.iter().map(Vec::len).sum::<usize>());

    // The proof isn't part of the hash of the block by itself, but its hash is.
    let mut other = payload.clone();
    let mut wrong = proof.clone();
    wrong[70_000] ^= 1;
    set(&mut other, "dependencyProof", Json::Text(to_hex(&wrong)));
    assert_eq!(two.status(&other, &requests), "INVALID");
    // Do not accept a quantity or unprefixed hex as DATA.
    for malformed in ["", "00", "0x0", "0x01a", "0xgg"] {
        set(&mut other, "dependencyProof", Json::Text(malformed.into()));
        assert_eq!(error_code(&two.give(&other, &requests)), "-32602");
    }
    let unprefixed = to_hex(&proof)[2..].to_string();
    set(&mut other, "dependencyProof", Json::Text(unprefixed));
    assert_eq!(error_code(&two.give(&other, &requests)), "-32602");
    // More than one MiB is too much, whatever the hashes are.
    let long = Json::Text(to_hex(&vec![0; (1 << 20) + 1]));
    set(&mut other, "dependencyProof", long);
    assert_eq!(two.status(&other, &requests), "INVALID");
    if let Json::Object(members) = &mut other {
        members.retain(|(name, _)| name != "dependencyProof");
    }
    assert_eq!(error_code(&two.give(&other, &requests)), "-32602");
    // The version before this one has no place for the proof.
    let parameters = format!("[{},[],\"{NO_BLOCK}\",{}]", write(&other), write(&requests));
    let answer = two.ask_for("engine_newPayloadV5", &parameters);
    assert_eq!(error_code(&answer), "-38005");

    // None of that keeps the right one away.
    assert_eq!(two.status(&payload, &requests), "VALID");
    assert_eq!(one.status(&payload, &requests), "VALID");
    let block = field(&payload, "blockHash");
    for tester in [&mut one, &mut two] {
        tester.choose(&block, None);
        assert_eq!(tester.head(), block);
        for (index, hash) in hashes.iter().enumerate() {
            let receipt = tester.call("eth_getTransactionReceipt", &format!("[\"{hash}\"]"));
            assert_eq!(field(&receipt, "status"), "0x1");
            assert_eq!(field(&receipt, "transactionIndex"), format!("{index:#x}"));
        }
        // The pool has none of them anymore.
        assert_eq!(tester.node.pooled(), 0);
    }
    let header = two.call("eth_getBlockByNumber", "[\"latest\",false]");
    let sum = to_hex(&hashes::keccak256(&proof));
    assert_eq!(field(&header, "dependencyProofHash"), sum);

    // Both have the proof, also after a new start.
    two.node = open(&two.folder);
    two.choose(&block, None);
    for tester in [&mut one, &mut two] {
        let bodies = tester.call(
            "engine_getPayloadBodiesByHashV3",
            &format!("[[\"{block}\"]]"),
        );
        assert_eq!(proof_of(&bodies.items()[0]), proof);
        let bodies = tester.call("engine_getPayloadBodiesByRangeV3", "[\"0x1\",\"0x1\"]");
        assert_eq!(proof_of(&bodies.items()[0]), proof);
    }

    // The next block has too few signatures, so it has them itself.
    two.send(&transaction(&WALLETS[0], 1, &[5, 6], None));
    two.node.combine_from = Some(3);
    let made = two.make(2);
    let payload = made.get("executionPayload").unwrap().clone();
    assert_eq!(proof_of(&payload).len(), 0);
    let requests = made.get("executionRequests").unwrap().clone();
    assert_eq!(one.status(&payload, &requests), "VALID");
    let block = field(&payload, "blockHash");
    one.choose(&block, None);
    let header = one.call("eth_getBlockByNumber", "[\"latest\",false]");
    assert_eq!(field(&header, "dependencyProofHash"), OF_NOTHING);
    assert_eq!(field(&header, "blockDepsHash"), OF_NOTHING);
}

/// The proof grows with the block that waits to be fetched.
#[test]
fn goes_on_when_there_are_more_signatures() {
    let mut tester = Tester::start("more");
    tester.node.has_builder = true;
    tester.node.combine_from = Some(2);
    let head = tester.head();
    for wallet in &WALLETS {
        tester.send(&transaction(wallet, 0, NINE, None));
    }
    let chosen = tester.choose(&head, Some(1));
    let id = write(chosen.get("payloadId").unwrap());
    let build = |tester: &mut Tester| {
        let mut builder = tester.node.start_build().unwrap();
        let built = builder.run().unwrap();
        tester.node.end_build(&builder, built);
    };
    build(&mut tester);
    let combiner = tester.node.start_combine().unwrap();
    // Nobody else has to make the same proof.
    assert!(tester.node.start_combine().is_none());
    let combined = combiner.run().unwrap();
    // Meanwhile there is a better block. It still has the signatures of the first.
    tester.send(&transaction(&WALLETS[1], 1, &[3], None));
    std::thread::sleep(std::time::Duration::from_millis(600));
    build(&mut tester);
    tester.node.end_combine(&combiner, combined);
    // One more is too few for another proof.
    assert!(tester.node.start_combine().is_none());
    let made = tester.call("engine_getPayloadV8", &format!("[{id}]"));
    let payload = made.get("executionPayload").unwrap().clone();
    let sizes: Vec<usize> = payload
        .get("transactions")
        .unwrap()
        .items()
        .iter()
        .map(|raw| text(raw).len() / 2)
        .collect();
    assert_eq!(sizes.len(), 4);
    assert_eq!(sizes.iter().filter(|size| **size > 6772).count(), 1);
    assert!(!proof_of(&payload).is_empty());
    let requests = made.get("executionRequests").unwrap().clone();
    assert_eq!(tester.status(&payload, &requests), "VALID");
}

/// Blocks from other nodes come without the proof, since those have no message for it.
#[test]
fn a_block_without_its_proof_is_not_invalid() {
    let mut one = Tester::start("without");
    let mut two = Tester::start("later");
    one.node.combine_from = Some(1);
    for wallet in &WALLETS {
        one.send(&transaction(wallet, 0, NINE, None));
    }
    let made = one.make(1);
    let payload = made.get("executionPayload").unwrap().clone();
    let requests = made.get("executionRequests").unwrap().clone();
    let parameters = format!(
        "[{},[],\"{NO_BLOCK}\",{}]",
        write(&payload),
        write(&requests)
    );
    let parameters = parse(parameters.as_bytes()).unwrap();
    let (config, _) = genesis::read(&genesis_file()).unwrap();
    let mut parsed = engine::read_payload(&config, 7, parameters.items(), None).unwrap();
    let proof = parsed.combined_proof.take();
    assert_eq!(two.node.insert(parsed.clone()), Status::Waiting);
    parsed.combined_proof = proof;
    assert_eq!(two.node.insert(parsed), Status::Valid);
}

/// Here all hashes fit, so only the check of the proof itself can find what is wrong.
#[test]
fn wrong_proofs_with_the_right_hashes() {
    let mut tester = Tester::start("wrong");
    tester.node.has_builder = true;
    let head = tester.head();
    tester.send(&transaction(&WALLETS[0], 0, &[1, 2], None));
    tester.choose(&head, Some(1));
    let mut builder = tester.node.start_build().unwrap();
    let built = builder.run().unwrap();
    let signatures = built.signatures();
    assert_eq!(signatures.len(), 2);
    let all: Vec<_> = signatures.iter().map(|(signed, _)| *signed).collect();
    let right = combine(&all, &[], &signatures, false).unwrap().proof;
    // Keep the same proof and item count while changing just the message or
    // the key. Both are public input, even when the commitment is recomputed.
    for byte in [39, 79] {
        let mut changed = all.clone();
        changed[0][byte] ^= 1;
        changed.sort();
        assert!(!aggregate::verify(&chain::BLOCK_VERIFIER, &right, &changed));
    }
    let mut reversed = all.clone();
    reversed.reverse();
    assert!(!aggregate::verify(
        &chain::BLOCK_VERIFIER,
        &right,
        &reversed
    ));
    assert!(aggregate::proves(&right, &reversed));
    assert!(aggregate::verify(&chain::BLOCK_VERIFIER, &right, &all));
    let one = combine(&all[..1], &[], &signatures[..1], false)
        .unwrap()
        .proof;
    let mut bent = right.clone();
    bent[right.len() / 2] ^= 1;
    let mut longer = right.clone();
    longer.push(0);

    let mut add = |all: &[_], proof: &[u8]| {
        let shorter = built.leave_out(all, proof).unwrap();
        let header = shorter.header.encode(shorter.fork);
        let block = encode_block(&header, &shorter.transactions, Some(&[]));
        tester.node.add_block_with(&block, Some(proof))
    };
    // One that is about something else, one with another bit, and one that isn't whole.
    for proof in [&one, &bent, &longer, &right[1..].to_vec()] {
        assert_eq!(add(&all, proof), Err(String::from("CombinedProof")));
    }
    assert!(add(&all, &right).is_ok());
    // It can also be about some of the signatures. Then the block has the others.
    assert!(add(&all[..1], &one).is_ok());
    assert!(built.leave_out(&all[..0], &right).is_none());
    let mut unknown = all.clone();
    unknown[1][79] ^= 1;
    assert!(built.leave_out(&unknown, &right).is_none());
}

#[test]
fn proof_budget_includes_warm_access_in_pool() {
    let mut one = Tester::start("warm-budget");
    // Use an explicit message so that changing only the gas limit keeps the signature valid.
    let mut raw = transaction(&WALLETS[0], 0, &[4], Some([9; 40]));
    let at = raw
        .windows(3)
        .position(|w| w == [0x82, 0x75, 0x30])
        .unwrap()
        + 1;
    raw[at..at + 2].copy_from_slice(&23_599u16.to_be_bytes());
    let answer = one.ask_for("eth_sendRawTransaction", &format!("[\"{}\"]", to_hex(&raw)));
    assert_eq!(error_code(&answer), "-32000");
    raw[at..at + 2].copy_from_slice(&23_600u16.to_be_bytes());
    one.send(&raw);
}

#[test]
fn several_proofs_before_payment() {
    let mut tester = Tester::start("prefix");
    // One VERIFY after the PROOF frames. Each budgets 30,000 gas.
    let seeds = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let over = transaction(&WALLETS[0], 0, &seeds, None);
    let answer = tester.ask_for(
        "eth_sendRawTransaction",
        &format!("[\"{}\"]", to_hex(&over)),
    );
    assert_eq!(error_code(&answer), "-32000");
    let at_limit = transaction(&WALLETS[0], 0, &seeds[..9], None);
    tester.send(&at_limit);
}

#[test]
fn a_wallet_can_queue_consecutive_frames_for_one_proof() {
    let mut tester = Tester::start("wallet-queue");
    tester.node.combine_from = Some(2);
    let first = transaction(&WALLETS[0], 0, NINE, None);
    let second = transaction(&WALLETS[0], 1, NINE, None);
    let gap = tester.ask_for(
        "eth_sendRawTransaction",
        &format!("[\"{}\"]", to_hex(&second)),
    );
    assert_eq!(error_code(&gap), "-32000");
    tester.send(&first);
    tester.send(&second);
    tester.send(&transaction(&WALLETS[0], 2, NINE, None));
    let made = tester.make(1);
    let payload = made.get("executionPayload").unwrap();
    assert_eq!(payload.get("transactions").unwrap().items().len(), 3);
    assert!(!proof_of(payload).is_empty());
    assert_eq!(
        tester.status(payload, made.get("executionRequests").unwrap()),
        "VALID"
    );
}

#[test]
fn a_small_batch_stays_inline_even_with_a_low_threshold() {
    let mut tester = Tester::start("inline");
    tester.node.combine_from = Some(3);
    let mut whole = Vec::new();
    for wallet in &WALLETS {
        let raw = transaction(wallet, 0, &NINE[..6], None);
        tester.send(&raw);
        whole.push(Json::Text(to_hex(&raw)));
    }
    let made = tester.make(1);
    let payload = made.get("executionPayload").unwrap();
    assert_eq!(proof_of(payload).len(), 0);
    assert_eq!(
        write(payload.get("transactions").unwrap()),
        write(&Json::List(whole))
    );
    assert_eq!(
        tester.status(payload, made.get("executionRequests").unwrap()),
        "VALID"
    );
}

#[test]
fn a_finished_proof_must_actually_save_bytes() {
    let mut tester = Tester::start("break-even");
    tester.node.combine_from = Some(1);
    tester.node.has_builder = true;
    for wallet in &WALLETS {
        tester.send(&transaction(wallet, 0, NINE, None));
    }
    let head = tester.head();
    let chosen = tester.choose(&head, Some(1));
    let id = write(chosen.get("payloadId").unwrap());
    let mut builder = tester.node.start_build().unwrap();
    let built = builder.run().unwrap();
    let signatures = built.signatures();
    let all: Vec<_> = signatures.iter().map(|(signed, _)| *signed).collect();
    let fast = combine(&all, &[], &signatures, false).unwrap();
    assert!(fast.proof.len() > built.transactions.iter().map(Vec::len).sum::<usize>());
    tester.node.end_build(&builder, built);
    let combiner = tester.node.start_combine().unwrap();
    tester.node.end_combine(&combiner, fast);
    let made = tester.call("engine_getPayloadV8", &format!("[{id}]"));
    let payload = made.get("executionPayload").unwrap();
    assert!(proof_of(payload).is_empty());
    assert_eq!(payload.get("transactions").unwrap().items().len(), 3);
    assert_eq!(
        tester.status(payload, made.get("executionRequests").unwrap()),
        "VALID"
    );
}

#[test]
fn admission_counts_distinct_dependencies_per_transaction_only() {
    let fork = Fork::Bogota8288;
    let mut seeds: Vec<_> = (1..=16).collect();
    let make = |seeds: &[u8]| transaction(&WALLETS[0], 0, seeds, None);
    assert!(node::Offer::read(&make(&seeds), fork).is_ok());
    seeds.push(1);
    assert!(node::Offer::read(&make(&seeds), fork).is_ok());
    seeds[16] = 17;
    let raw = make(&seeds);
    assert!(Transaction::decode_in_block(&raw, fork).is_ok());
    assert!(
        matches!(node::Offer::read(&raw, fork), Err(reason) if reason.contains("distinct signature dependencies"))
    );
}

// Protocol 13 interoperability vector from the two ELs. One explicit message
// and one zero message, resolved against the 40-byte signing digest.
// Expected hashes independently computed with hashlib and Keccak-256.
#[test]
fn protocol_13_elided_frame_commitment() {
    let encoded = concat!(
        "06f90120820539c080941111111111111111111111111111111111111111f8f9f875034094000000",
        "00000000000000000000000000000081a3c48275308080b85628280714f6b7273be10c1a80722d05",
        "0bcaf4209269d2c72146b997826536aa3bf26e35e4cf7628a6a2dc09090909090909090909090909",
        "09090909090909090909090909090909090909090909090909090900001a74f87503409400000000",
        "000000000000000000000000000081a3c48275308080b856282898d9f3b2a481cc51a30b7f192fb2",
        "6b01be89440adbc30ef07e821d26828034e35e1f4ec24f4b2e0e0000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000001a74ca010380c48275308080",
        "80c9872386f26fc1000001c0",
    );

    let tx = hex(encoded).unwrap();
    let fork = Fork::Bogota8288;
    let frames = Transaction::decode_in_block(&tx, fork)
        .unwrap()
        .frames
        .unwrap();
    assert_eq!(
        to_hex(&frames.signature_hash),
        "0x84d407d0fbaf5bc65b52a967bdf6c17a540b0d905d3099725fb507ba37941a168395275163a2ac51"
    );
    assert_eq!(
        chain::transaction_hash(&tx, fork),
        frames.signature_hash[..32]
    );
    assert!(Transaction::decode(&tx, fork).is_err());
    let claims = chain::left_out(&[&tx, &tx], fork).unwrap();
    assert_eq!(claims.len(), 2);
    assert_eq!(
        to_hex(&chain::hash_of_signed(&claims)),
        "0x42149c8c5c7fe79731820059ac20bbe2fba87d4fcd9ed4d26bfc7c5251308dd4"
    );
}

#[test]
fn rejected_provider_cannot_displace_inline_payload() {
    struct Wrong;
    impl node::ProofProvider for Wrong {
        fn prove(&mut self, _: &node::Combiner) -> Result<Vec<u8>, String> {
            Ok(vec![1, 2, 3])
        }
    }

    let mut t = Tester::start("provider");
    t.node.has_builder = true;
    t.node.combine_from = Some(3);
    t.node.enable_staging();
    let head = t.head();
    for wallet in &WALLETS {
        t.send(&transaction(wallet, 0, NINE, None));
    }
    let chosen = t.choose(&head, Some(1));
    let id = write(chosen.get("payloadId").unwrap());
    let mut builder = t.node.start_build().unwrap();
    let built = builder.run().unwrap();
    t.node.end_build(&builder, built);
    let job = t.node.start_combine().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(260));
    assert_eq!(t.node.take_staged().unwrap(), job.claims());
    assert!(t.node.take_staged().is_none());
    assert!(job.run_with(&mut Wrong).is_err());
    let made = t.call("engine_getPayloadV8", &format!("[{id}]"));
    let payload = made.get("executionPayload").unwrap();
    assert!(proof_of(payload).is_empty());
    assert_eq!(payload.get("transactions").unwrap().items().len(), 3);
    assert_eq!(
        t.status(payload, made.get("executionRequests").unwrap()),
        "VALID"
    );
}

#[test]
fn reconnect_inventory_only_advertises_public_payloads() {
    let mut t = Tester::start("public-inventory");
    let raw = transaction(&WALLETS[0], 0, &[1, 2], None);
    t.send(&raw);
    t.send(&transaction(&WALLETS[0], 1, &[1, 2], None));
    t.send(&transaction(&WALLETS[1], 0, &[1, 2, 3, 4, 5, 6], None));
    assert!(t.node.take_fresh().is_empty());
    let expected = vec![(6, raw.len(), chain::payload_hash(&raw, Fork::Bogota8288))];
    assert_eq!(t.node.pool_announcements(), expected);
    assert_eq!(t.node.pool_announcements(), expected);
    assert_eq!(t.node.whole_transaction(&expected[0].2), Some(raw));
}

#[test]
fn public_frame_relay_and_private_building() {
    let mut t = Tester::start("frame-public-policy");
    t.node.peers.push(node::Neighbor {
        enode: String::new(),
        name: "offline".into(),
        address: String::new(),
        own_address: String::new(),
        has_called: false,
        version: 74,
    });
    let fork = Fork::Bogota8288;
    for (nonce, seeds, public) in [
        (0, &[1, 2][..], true),
        (1, &[1, 2][..], false),
        (2, &[1, 2, 3, 4, 5, 6][..], false),
    ] {
        let raw = transaction(&WALLETS[0], nonce, seeds, None);
        assert_eq!(node::Offer::from_peer(&raw, fork).is_ok(), seeds.len() == 2);
        t.send(&raw);
        assert_eq!(t.node.take_fresh().len(), usize::from(public));
        assert_eq!(
            t.node
                .whole_transaction(&chain::payload_hash(&raw, fork))
                .is_some(),
            public
        );
    }
    let payload = t.make(1);
    assert_eq!(
        payload
            .get("executionPayload")
            .unwrap()
            .get("transactions")
            .unwrap()
            .items()
            .len(),
        3
    );
}

#[test]
fn gas_repricing_is_independent_of_aggregation() {
    let raw = transaction(&WALLETS[0], 0, &[1, 2], None);
    let gas = |f| chain::most_frame_gas(f, &Transaction::decode(&raw, f).unwrap()).unwrap();
    assert_eq!(gas(Fork::Bogota1), gas(Fork::Bogota8288));
    assert_eq!(gas(Fork::Bogota9000), gas(Fork::Bogota8288V2));
    assert_eq!(gas(Fork::Bogota8288) - gas(Fork::Bogota8288V2), 3000);
}

// ethereum/EIPs assets/eip-8141/transaction-hash-vectors.json, CC0, blob 860af74d4ffe46b24a0c43c6533cc300ab153d77.
#[test]
fn frame_signing_projections_are_not_authorizations() {
    let vectors = parse(include_bytes!("eip8141-vectors.json")).unwrap();
    assert_eq!(vectors.items().len(), 13);
    for v in vectors.items() {
        let raw = hex(&field(v, "rawTransaction")).unwrap();
        let valid = v.get("validTransaction") != Some(&Json::Bool(false));
        for f in [
            Fork::Bogota1,
            Fork::Bogota9000,
            Fork::Bogota8288,
            Fork::Bogota8288V2,
        ] {
            assert_eq!(Transaction::decode(&raw, f).is_ok(), valid);
            assert_eq!(Transaction::decode_in_block(&raw, f).is_ok(), valid);
            if let Some(hash) = v.get("txHash") {
                assert_eq!(to_hex(&chain::transaction_hash(&raw, f)), text(hash));
                assert_eq!(
                    to_hex(&chain::frame_signing_hash(&raw, f).unwrap()),
                    field(v, "wideSigHash")
                );
            }
            if let Some(hash) = v.get("payloadHash") {
                assert_eq!(to_hex(&chain::payload_hash(&raw, f)), text(hash));
            }
        }
    }
}

#[test]
fn recursive_builder_selection() {
    let mut t = Tester::start("recursive-builder");
    for wallet in &WALLETS {
        t.send(&transaction(wallet, 0, NINE, None));
    }
    t.node.has_builder = true;
    t.node.combine_from = Some(3);
    let head = t.head();
    let chosen = t.choose(&head, Some(1));
    let id = write(chosen.get("payloadId").unwrap());
    let mut builder = t.node.start_build().unwrap();
    let built = builder.run().unwrap();
    t.node.end_build(&builder, built);
    let job = t.node.start_combine().unwrap();
    // A cached proof for a subset cannot replace the final proof.
    let first = &job.claims()[..9];
    let keys: Vec<_> = first.iter().map(|c| c.0).collect();
    let child = aggregate::combine_at_rate(&keys, &[], first, 2).unwrap();
    struct Supplied(Vec<u8>);
    impl node::ProofProvider for Supplied {
        fn prove(&mut self, _: &node::Combiner) -> Result<Vec<u8>, String> {
            Ok(self.0.clone())
        }
    }
    assert!(job.run_with(&mut Supplied(child.proof.clone())).is_err());
    let keys: Vec<_> = job.claims().iter().map(|(key, _)| *key).collect();
    let fresh: Vec<_> = job
        .claims()
        .iter()
        .filter(|(key, _)| child.all.binary_search(key).is_err())
        .cloned()
        .collect();
    let combined = aggregate::combine_at_rate(&keys, &[child], &fresh, 4).unwrap();
    let subset: Vec<_> = fresh.iter().map(|(key, _)| *key).collect();
    assert_eq!(subset.len(), 18);
    let partial =
        aggregate::combine_at_rate(&subset, std::slice::from_ref(&combined), &[], 2).unwrap();
    assert!(aggregate::proves(&partial.proof, &subset));
    assert!(job.run_with(&mut Supplied(partial.proof)).is_err());
    let mut supplied = Supplied(combined.proof);
    let proof = job.run_with(&mut supplied).unwrap();
    assert!(t.node.end_combine(&job, proof).is_some());
    let made = t.call("engine_getPayloadV8", &format!("[{id}]"));
    let payload = made.get("executionPayload").unwrap();
    assert_eq!(proof_of(payload), supplied.0);
    assert_eq!(
        t.status(payload, made.get("executionRequests").unwrap()),
        "VALID"
    );
}

#[test]
fn restricted_prefix_is_local_and_future_nonce_is_not_public() {
    let mut t = Tester::start("private-opcode");
    let fork = Fork::Bogota8288;
    let first = transaction(&WALLETS[0], 0, &[1], None);
    t.send(&first);
    let ahead = transaction(&WALLETS[0], 1, &[2], None);
    let offer = node::Offer::from_peer(&ahead, fork).unwrap();
    assert!(t.node.take_offer(&offer, true).is_err());
    let mut genesis = genesis_file();
    let mut alloc = genesis.get("alloc").unwrap().clone();
    // TIMESTAMP, POP, then combined APPROVE.
    set(
        &mut alloc,
        &to_hex(&WALLETS[0]),
        parse(br#"{"balance":"0xde0b6b3a7640000","code":"0x425060035f5faa"}"#).unwrap(),
    );
    set(&mut genesis, "alloc", alloc);
    let (config, head) = genesis::read(&genesis).unwrap();
    let (mut node, _) = Node::open(config, head, &format!("{}-restricted", t.folder)).unwrap();
    let offer = node::Offer::from_peer(&first, fork).unwrap();
    assert!(node.take_offer(&offer, true).is_err());
    assert!(node.offer_transaction(&first, true).is_ok());
    assert!(node.whole_transaction(offer.name()).is_none());
    drop(node);
    std::fs::remove_dir_all(format!("{}-restricted", t.folder)).unwrap();
}

#[test]
fn frame_peer_faults_are_distinct_from_policy() {
    let f = Fork::Bogota8288;
    let bad = transaction(&WALLETS[0], 0, &[1], None);
    let mut corrupted = bad.clone();
    corrupted[250] ^= 1;
    assert!(matches!(
        node::Offer::from_peer(&corrupted, f),
        Err(node::Rejection::InvalidFrame(_))
    ));
    assert!(matches!(
        node::Offer::from_peer(&bad[..bad.len() - 1], f),
        Err(node::Rejection::InvalidFrame(_))
    ));
    assert!(matches!(
        node::Offer::from_peer(&transaction(&WALLETS[0], 0, NINE, None), f),
        Err(node::Rejection::Other(_))
    ));
    assert!(matches!(
        node::Offer::from_peer(&bad, Fork::Amsterdam),
        Err(node::Rejection::Other(_))
    ));
}

#[test]
fn activation_uses_child_time_and_rejects_legacy_payload_version() {
    let mut g = genesis_file();
    let mut cfg = g.get("config").unwrap().clone();
    for field in ["eip8288Time", "frameGasTime"] {
        set(&mut cfg, field, parse(b"1800000012").unwrap());
    }
    set(&mut g, "config", cfg);
    let (config, first) = genesis::read(&g).unwrap();
    let path = std::env::temp_dir().join(format!("cross-fork-{}", std::process::id()));
    let folder = path.to_str().unwrap().to_owned();
    let (node, _) = Node::open(config, first, &folder).unwrap();
    let mut t = Tester { node, folder };
    assert_eq!(t.node.fork(), Fork::Bogota1);
    t.send(&transaction(&WALLETS[0], 0, &[1, 2], None));
    let made = t.make(1);
    let payload = made.get("executionPayload").unwrap();
    let requests = made.get("executionRequests").unwrap();
    let params = format!("[{},[],\"{NO_BLOCK}\",{}]", write(payload), write(requests));
    assert!(
        t.ask_for("engine_newPayloadV6", &params)
            .get("error")
            .is_some()
    );
    assert_eq!(t.status(payload, requests), "VALID");
    t.choose(&field(payload, "blockHash"), None);
    assert_eq!(t.node.fork(), Fork::Bogota8288V2);
}

#[test]
fn aggregation_has_no_private_inclusion_list_parameter() {
    let mut builder = Tester::start("il-builder");
    let mut verifier = Tester::start("il-verifier");
    let head = builder.head();
    let head_only = format!(
        r#"[{{"headBlockHash":"{head}","safeBlockHash":"{NO_BLOCK}","finalizedBlockHash":"{NO_BLOCK}"}},null]"#
    );
    let legacy = builder.ask_for("engine_forkchoiceUpdatedV5", &head_only);
    assert_eq!(
        write(legacy.get("error").unwrap().get("code").unwrap()),
        "-38005"
    );
    let standard = builder.call("engine_forkchoiceUpdatedV4", &head_only);
    assert!(
        standard
            .get("payloadStatus")
            .unwrap()
            .get("inclusionListSatisfied")
            .is_none()
    );
    let built = builder.make(1);
    let payload = write(built.get("executionPayload").unwrap());
    let requests = write(built.get("executionRequests").unwrap());
    let extra = format!(r#"[{payload},[],"{NO_BLOCK}",{requests},[]]"#);
    let err = verifier.ask_for("engine_newPayloadV7", &extra);
    assert!(err.get("error").is_some());
    let params = format!(r#"[{payload},[],"{NO_BLOCK}",{requests}]"#);
    let status = verifier.call("engine_newPayloadV7", &params);
    assert_eq!(field(&status, "status"), "VALID");
    assert!(status.get("inclusionListSatisfied").is_none());
}
