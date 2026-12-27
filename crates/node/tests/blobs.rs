// The whole way of blob transactions: from users into the pool, from there into this
// node's own blocks with their blobs, and back if a block leaves the chain. Also what
// the pool does with frames, whose signatures others can change.

use chain::{BLOB_GAS, Transaction};
use engine::read_payload;
use evm::Fork;
use hashes::{keccak256, sha256};
use json::{Json, hex, parse, to_hex, write};
use node::{Neighbor, Node, has_right_proofs, respond};
use rlp::{Reader, put_bytes, put_list, put_u64, put_u256};
use trie::ordered_root;
use u256::U256;

const GENESIS: &str = include_str!("../../../bin/client/tests/genesis-1.json");
const GENESIS_TIME: u64 = 1_800_000_000;
const SLOT_TIME: u64 = 12;
/// The tests of c-kzg-4844, which have blobs with proofs.
const KZG_TESTS: &str = include_str!("../../curves/tests/kzg.txt");
/// The account of the private key 1.
const SENDER: &str = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
const NO_BLOCK: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

struct Blob {
    blob: Vec<u8>,
    commitment: Vec<u8>,
    /// The one for the whole blob.
    proof: Vec<u8>,
    cell_proofs: Vec<Vec<u8>>,
}

impl Blob {
    fn hash(&self) -> Vec<u8> {
        let mut hash = sha256(&self.commitment);
        hash[0] = 1;
        hash.to_vec()
    }
}

/// What a test of c-kzg-4844 has in one of its columns.
fn column(function: &str, test: &str, index: usize) -> &'static str {
    for line in KZG_TESTS.lines() {
        let parts: Vec<&str> = line.split(' ').collect();
        if parts[0] == function && parts[1] == test {
            return parts[index];
        }
    }
    panic!("no test {function} {test}");
}

/// A blob with the same value everywhere. All its proofs are the point at
/// infinity.
fn simple(value: u8) -> Blob {
    let mut blob = [0; 32].to_vec();
    blob[31] = value;
    let test = format!("correct_proof_{}", value / 2);
    let commitment = hex(column("verify_blob_kzg_proof", &test, 4)).unwrap();
    let mut infinity = vec![0; 48];
    infinity[0] = 0xc0;
    Blob {
        blob: blob.repeat(4096),
        commitment,
        proof: infinity.clone(),
        cell_proofs: vec![infinity; 128],
    }
}

/// A blob with a single one, whose proofs all differ.
fn real() -> Blob {
    let mut blob = vec![0; 131_072];
    blob[32 * 3211 + 31] = 1;
    let mut cell_proofs = Vec::new();
    for proof in column("verify_cell_kzg_proof_batch", "valid_6", 6).split(',') {
        cell_proofs.push(hex(proof).unwrap());
    }
    let whole = "verify_blob_kzg_proof";
    Blob {
        blob,
        commitment: hex(column(whole, "correct_proof_6", 4)).unwrap(),
        proof: hex(column(whole, "correct_proof_6", 5)).unwrap(),
        cell_proofs,
    }
}

/// A signature by the private key 1 with the nonce 1, which is for tests only.
fn sign(hash: &[u8]) -> (u64, U256, U256) {
    let number = |digits| U256::from_be_slice(&hex(digits).unwrap());
    let order = number("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let r = number("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    let s = U256::from_be_slice(hash).add_mod(&r, &order);
    let other = order.wrapping_sub(&s);
    if other < s { (1, r, other) } else { (0, r, s) }
}

/// A list of the fields of a blob transaction, with prices that are this many
/// times one gwei.
fn fields(nonce: u64, price: u64, blobs: &[&Blob]) -> Vec<u8> {
    let mut fields = Vec::new();
    put_u64(&mut fields, 1337);
    put_u64(&mut fields, nonce);
    put_u64(&mut fields, price * 1_000_000_000);
    put_u64(&mut fields, price * 5_000_000_000);
    put_u64(&mut fields, 100_000);
    put_bytes(&mut fields, &[0xaa; 20]);
    put_u64(&mut fields, 7);
    put_bytes(&mut fields, &[]);
    put_list(&mut fields, &[]);
    put_u64(&mut fields, price * 1_000_000_000);
    let mut hashes = Vec::new();
    for blob in blobs {
        put_bytes(&mut hashes, &blob.hash());
    }
    put_list(&mut fields, &hashes);
    let mut message = vec![3];
    put_list(&mut message, &fields);
    let (parity, r, s) = sign(&keccak256(&message));
    put_u64(&mut fields, parity);
    put_u256(&mut fields, &r);
    put_u256(&mut fields, &s);
    let mut out = Vec::new();
    put_list(&mut out, &fields);
    out
}

/// A transaction as blocks have it.
fn plain(nonce: u64, price: u64, blobs: &[&Blob]) -> String {
    to_hex(&[vec![3], fields(nonce, price, blobs)].concat())
}

fn put_all<'a>(out: &mut Vec<u8>, items: impl Iterator<Item = &'a Vec<u8>>) {
    let mut list = Vec::new();
    for item in items {
        put_bytes(&mut list, item);
    }
    put_list(out, &list);
}

/// A transaction with its blobs, as users send it.
fn wrap(fields: Vec<u8>, blobs: &[&Blob], with_cells: bool) -> String {
    let mut parts = fields;
    if with_cells {
        put_u64(&mut parts, 1);
    }
    put_all(&mut parts, blobs.iter().map(|blob| &blob.blob));
    put_all(&mut parts, blobs.iter().map(|blob| &blob.commitment));
    if with_cells {
        put_all(&mut parts, blobs.iter().flat_map(|blob| &blob.cell_proofs));
    } else {
        put_all(&mut parts, blobs.iter().map(|blob| &blob.proof));
    }
    let mut out = vec![3];
    put_list(&mut out, &parts);
    to_hex(&out)
}

fn wrapped(nonce: u64, price: u64, blobs: &[&Blob]) -> String {
    wrap(fields(nonce, price, blobs), blobs, true)
}

struct Tester {
    node: Node,
    folder: String,
    /// The versions of `engine_forkchoiceUpdated`, `engine_getPayload` and
    /// `engine_newPayload` that fit the fork.
    versions: [u64; 3],
}

impl Drop for Tester {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn at<'a>(value: &'a Json, path: &[&str]) -> &'a Json {
    let mut value = value;
    for name in path {
        value = match value.get(name) {
            Some(next) => next,
            None => panic!("no {name} in {:.200}", write(value)),
        };
    }
    value
}

fn text(value: &Json) -> &str {
    value.text().unwrap()
}

fn hash_of(made: &Json) -> String {
    String::from(text(at(made, &["executionPayload", "blockHash"])))
}

fn hex_of(items: &[&Blob]) -> Vec<String> {
    items.iter().map(|blob| to_hex(&blob.hash())).collect()
}

impl Tester {
    /// Starts with a block where these forks start at other times.
    fn start(name: &str, times: &[(&str, Option<u64>)], versions: [u64; 3]) -> Tester {
        let mut genesis = parse(GENESIS.as_bytes()).unwrap();
        if let Json::Object(members) = &mut genesis {
            let config = members.iter_mut().find(|(name, _)| name == "config");
            if let Some((_, Json::Object(config))) = config {
                config.retain(|(name, _)| !times.iter().any(|(changed, _)| changed == name));
                for (name, time) in times {
                    if let Some(time) = time {
                        config.push((String::from(*name), Json::Number(time.to_string())));
                    }
                }
            }
        }
        let (config, first) = genesis::read(&genesis).unwrap();
        let folder = std::env::temp_dir().join(format!("blobs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let folder = String::from(folder.to_str().unwrap());
        Tester {
            node: Node::open(config, first, &folder).unwrap().0,
            folder,
            versions,
        }
    }

    /// The whole answer to a call.
    fn ask(&mut self, method: &str, parameters: &str) -> Json {
        let request = format!("{{\"id\":1,\"method\":\"{method}\",\"params\":{parameters}}}");
        let request = parse(request.as_bytes()).unwrap();
        let answer = respond(&mut self.node, &request, true, &mut Vec::new());
        parse(write(&answer).as_bytes()).unwrap()
    }

    fn call(&mut self, method: &str, parameters: &str) -> Json {
        at(&self.ask(method, parameters), &["result"]).clone()
    }

    fn code(&mut self, method: &str, parameters: &str) -> String {
        write(at(&self.ask(method, parameters), &["error", "code"]))
    }

    fn send(&mut self, raw: &str) -> Result<String, String> {
        let answer = self.ask("eth_sendRawTransaction", &format!("[\"{raw}\"]"));
        match answer.get("result") {
            Some(hash) => Ok(String::from(text(hash))),
            None => Err(String::from(text(at(&answer, &["error", "message"])))),
        }
    }

    fn refuses(&mut self, raw: &str, reason: &str) {
        let problem = self.send(raw).unwrap_err();
        assert!(problem.contains(reason), "{problem}");
    }

    fn first(&mut self) -> String {
        let block = self.call("eth_getBlockByNumber", "[\"0x0\",false]");
        String::from(text(at(&block, &["hash"])))
    }

    /// Makes `head` the head. Returns the name of the next block, if one is
    /// wanted.
    fn choose(&mut self, head: &str, slot: Option<u64>) -> Json {
        let attributes = match slot {
            None => String::from("null"),
            Some(slot) => {
                let newer = if self.versions[0] >= 4 {
                    format!(",\"slotNumber\":\"{slot:#x}\",\"targetGasLimit\":\"0x3938700\"")
                } else {
                    String::new()
                };
                format!(
                    "{{\"timestamp\":\"{:#x}\",\"prevRandao\":\"{NO_BLOCK}\",\
                     \"suggestedFeeRecipient\":\"0x{}\",\"withdrawals\":[],\
                     \"parentBeaconBlockRoot\":\"{NO_BLOCK}\"{newer}}}",
                    GENESIS_TIME + SLOT_TIME * slot,
                    "fe".repeat(20),
                )
            }
        };
        let chosen = self.call(
            &format!("engine_forkchoiceUpdatedV{}", self.versions[0]),
            &format!(
                "[{{\"headBlockHash\":\"{head}\",\"safeBlockHash\":\"{NO_BLOCK}\",\
                 \"finalizedBlockHash\":\"{NO_BLOCK}\"}},{attributes}]"
            ),
        );
        assert_eq!(text(at(&chosen, &["payloadStatus", "status"])), "VALID");
        at(&chosen, &["payloadId"]).clone()
    }

    /// Has the node make the block of a slot after `parent`.
    fn make(&mut self, parent: &str, slot: u64) -> Json {
        let id = self.choose(parent, Some(slot));
        let method = format!("engine_getPayloadV{}", self.versions[1]);
        self.call(&method, &format!("[{}]", write(&id)))
    }

    /// Hands a block to the node, which checks the hashes of the blobs.
    fn insert(&mut self, made: &Json, blobs: &[&Blob]) {
        let status = self.offer(made, blobs);
        assert_eq!(text(at(&status, &["status"])), "VALID");
    }

    /// The same, but returns what the node says.
    fn offer(&mut self, made: &Json, blobs: &[&Blob]) -> Json {
        let payload = write(at(made, &["executionPayload"]));
        let mut hashes = Vec::new();
        for hash in hex_of(blobs) {
            hashes.push(Json::Text(hash));
        }
        let hashes = write(&Json::List(hashes));
        let requests = match made.get("executionRequests") {
            Some(requests) => format!(",{}", write(requests)),
            None => String::new(),
        };
        self.call(
            &format!("engine_newPayloadV{}", self.versions[2]),
            &format!("[{payload},{hashes},\"{NO_BLOCK}\"{requests}]"),
        )
    }

    /// A block with another transaction in the place of its only one, and the hash that fits.
    fn swap(&mut self, made: &Json, old: &[u8], new: &[u8]) -> Json {
        let config = self.node.config.clone();
        let mut parameters = vec![at(made, &["executionPayload"]).clone(), Json::List(vec![])];
        parameters.push(Json::Text(String::from(NO_BLOCK)));
        parameters.push(at(made, &["executionRequests"]).clone());
        let version = self.versions[2];
        let payload = read_payload(&config, version, &parameters, None).unwrap();
        let header = Reader::of_list(&payload.block)
            .unwrap()
            .raw()
            .unwrap()
            .to_vec();
        let (from, to) = (ordered_root(&[old.to_vec()]), ordered_root(&[new.to_vec()]));
        let place = header.windows(32).position(|part| part == from).unwrap();
        let changed = [&header[..place], &to, &header[place + 32..]].concat();
        let text = write(made).replace(&to_hex(old), &to_hex(new));
        let text = text.replace(&to_hex(&keccak256(&header)), &to_hex(&keccak256(&changed)));
        parse(text.as_bytes()).unwrap()
    }

    /// Asks for blobs by their hashes.
    fn blobs(&mut self, version: u64, blobs: &[&Blob], more: &str) -> Json {
        let hashes = hex_of(blobs).join("\",\"");
        self.call(
            &format!("engine_getBlobsV{version}"),
            &format!("[[\"{hashes}\"]{more}]"),
        )
    }
}

fn check_bundle(made: &Json, blobs: &[&Blob], with_cells: bool) {
    let mut proofs = Vec::new();
    for blob in blobs {
        if with_cells {
            proofs.extend(blob.cell_proofs.iter().map(|proof| to_hex(proof)));
        } else {
            proofs.push(to_hex(&blob.proof));
        }
    }
    let commitments: Vec<String> = blobs.iter().map(|blob| to_hex(&blob.commitment)).collect();
    let contents: Vec<String> = blobs.iter().map(|blob| to_hex(&blob.blob)).collect();
    for (name, wanted) in [
        ("commitments", commitments),
        ("proofs", proofs),
        ("blobs", contents),
    ] {
        let items = at(made, &["blobsBundle", name]).items();
        let found: Vec<&str> = items.iter().map(text).collect();
        assert!(found == wanted, "{name}");
    }
    let used = at(made, &["executionPayload", "blobGasUsed"]);
    assert_eq!(text(used), format!("{:#x}", BLOB_GAS * blobs.len() as u64));
}

/// On a chain that starts with Amsterdam.
#[test]
fn makes_blocks_with_blobs() {
    let (zeros, twos, one) = (simple(0), simple(2), real());
    let mut tester = Tester::start("cells", &[], [4, 6, 5]);
    let first = tester.first();

    // What is wrong stays out.
    let two = [&one, &twos];
    tester.refuses(&plain(0, 1, &two), "without its blobs");
    tester.refuses(&wrap(fields(0, 1, &two), &two, false), "another fork");
    tester.refuses(&wrap(fields(0, 1, &two), &[&twos, &one], true), "hashes");
    tester.refuses(&wrap(fields(0, 1, &two), &[&one], true), "hashes");
    tester.refuses(&wrapped(0, 1, &[]), "NoBlobs");
    tester.refuses(&wrapped(0, 1, &[&twos; 7]), "too many blobs");
    tester.refuses(&wrapped(0, 1_000_000, &two), "insufficient funds");
    let mut broken = real();
    broken.cell_proofs.swap(100, 101);
    tester.refuses(&wrapped(0, 1, &[&twos, &broken]), "proofs");
    let mut broken = real();
    broken.blob[0] = 1;
    tester.refuses(&wrapped(0, 1, &[&twos, &broken]), "proofs");
    broken.blob[0] = 0xff;
    tester.refuses(&wrapped(0, 1, &[&twos, &broken]), "proofs");
    broken.blob.pop();
    tester.refuses(&wrapped(0, 1, &[&twos, &broken]), "not a transaction");
    let cut = wrapped(0, 1, &two);
    tester.refuses(&cut[..cut.len() - 2], "not a transaction");
    assert_eq!(tester.node.pooled(), 0);

    let hash = tester.send(&wrapped(0, 1, &two)).unwrap();
    let raw = plain(0, 1, &two);
    assert_eq!(hash, to_hex(&keccak256(&hex(&raw).unwrap())));
    assert_eq!(tester.send(&wrapped(0, 1, &two)), Ok(hash.clone()));
    let other = tester.send(&wrapped(1, 1, &[&zeros])).unwrap();
    assert_eq!(tester.node.pooled(), 2);

    // Users see the transaction without its blobs.
    let shown = tester.call("eth_getTransactionByHash", &format!("[\"{hash}\"]"));
    assert_eq!(at(&shown, &["blockHash"]), &Json::Null);
    assert_eq!(text(at(&shown, &["from"])), SENDER);
    assert_eq!(text(at(&shown, &["type"])), "0x3");
    assert_eq!(text(at(&shown, &["hash"])), hash);
    assert_eq!(text(at(&shown, &["maxFeePerBlobGas"])), "0x3b9aca00");
    let hashes = at(&shown, &["blobVersionedHashes"]).items();
    let hashes: Vec<&str> = hashes.iter().map(text).collect();
    assert_eq!(hashes, hex_of(&two));
    let bytes = tester.call("eth_getRawTransactionByHash", &format!("[\"{hash}\"]"));
    assert_eq!(text(&bytes), raw);

    // Other clients only count it there, since they have another pool for blobs.
    let content = write(&tester.call("txpool_content", "[]"));
    assert_eq!(content, "{\"pending\":{},\"queued\":{}}");
    let count = write(&tester.call("txpool_status", "[]"));
    assert_eq!(count, "{\"pending\":\"0x2\",\"queued\":\"0x0\"}");

    // The block has both, with their blobs in the same order.
    let all = [&one, &twos, &zeros];
    tester.node.is_for_tests = true;
    let wanted = format!(
        "[\"{first}\",{{\"timestamp\":\"{:#x}\",\"prevRandao\":\"{NO_BLOCK}\",\"withdrawals\":[],\
         \"suggestedFeeRecipient\":\"{SENDER}\",\"parentBeaconBlockRoot\":\"{NO_BLOCK}\",\
         \"slotNumber\":\"0x1\",\"targetGasLimit\":\"0x3938700\"}}]",
        GENESIS_TIME + SLOT_TIME,
    );
    check_bundle(&tester.call("testing_buildBlockV1", &wanted), &all, true);
    let block = tester.make(&first, 1);
    let transactions = at(&block, &["executionPayload", "transactions"]).items();
    assert_eq!(transactions.len(), 2);
    assert_eq!(text(&transactions[0]), raw);
    check_bundle(&block, &all, true);
    tester.insert(&block, &all);

    // A block beside it, from before anyone sent something.
    let mut empty = Tester::start("empty", &[], [4, 6, 5]);
    let beside = empty.make(&first, 2);
    check_bundle(&beside, &[], true);
    tester.insert(&beside, &[]);

    tester.choose(&hash_of(&block), None);
    assert_eq!(tester.node.pooled(), 0);
    let shown = tester.call("eth_getTransactionByHash", &format!("[\"{other}\"]"));
    assert_eq!(text(at(&shown, &["blockHash"])), hash_of(&block));
    // The blobs are still there, and so the transactions can come back.
    assert_ne!(tester.blobs(2, &all, ""), Json::Null);
    tester.refuses(&wrapped(0, 1, &two), "nonce too low");
    tester.choose(&hash_of(&beside), None);
    assert_eq!(tester.node.pooled(), 2);
    let block = tester.make(&hash_of(&beside), 3);
    check_bundle(&block, &all, true);
    tester.insert(&block, &all);
}

#[test]
fn gives_blobs_to_the_consensus_layer() {
    let (zeros, twos, one) = (simple(0), simple(2), real());
    let mut tester = Tester::start("get", &[], [4, 6, 5]);
    tester.send(&wrapped(0, 1, &[&one, &twos])).unwrap();
    let whole = |blob: &Blob| {
        let proofs: Vec<String> = blob.cell_proofs.iter().map(|proof| to_hex(proof)).collect();
        let proofs = proofs.join("\",\"");
        format!(
            "{{\"blob\":\"{}\",\"proofs\":[\"{proofs}\"]}}",
            to_hex(&blob.blob)
        )
    };

    // Version 2 gives all or nothing.
    let found = write(&tester.blobs(2, &[&twos, &one], ""));
    assert!(found == format!("[{},{}]", whole(&twos), whole(&one)));
    assert_eq!(tester.blobs(2, &[&twos, &zeros], ""), Json::Null);
    assert_eq!(write(&tester.call("engine_getBlobsV2", "[[]]")), "[]");
    let found = write(&tester.blobs(3, &[&twos, &zeros, &one], ""));
    assert!(found == format!("[{},null,{}]", whole(&twos), whole(&one)));
    assert_eq!(write(&tester.blobs(3, &[&zeros; 2], "")), "[null,null]");

    // Version 4 has cells. These are 0, 50 and 127.
    let mut columns = [0; 16];
    (columns[0], columns[6], columns[15]) = (1, 4, 0x80);
    let columns = format!(",\"{}\"", to_hex(&columns));
    let found = tester.blobs(4, &[&zeros, &one], &columns);
    assert_eq!(found.items()[0], Json::Null);
    let cells = at(&found.items()[1], &["blob_cells"]).items();
    let proofs = at(&found.items()[1], &["proofs"]).items();
    assert_eq!((cells.len(), proofs.len()), (3, 3));
    assert_eq!(text(&cells[0]), to_hex(&one.blob[..2048]));
    assert_eq!(text(&cells[1]), to_hex(&one.blob[50 * 2048..51 * 2048]));
    assert_eq!(text(&cells[2]).len(), 2 + 2 * 2048);
    assert_ne!(text(&cells[2]), to_hex(&[0; 2048]));
    for (proof, column) in proofs.iter().zip([0, 50, 127]) {
        assert_eq!(text(proof), to_hex(&one.cell_proofs[column]));
    }

    // Too many, wrong parameters, and the version for older forks.
    let one = format!("\"{NO_BLOCK}\",");
    let most = format!("[{}]", one.repeat(128).trim_end_matches(','));
    let more = format!("[{}]", one.repeat(129).trim_end_matches(','));
    let found = tester.call("engine_getBlobsV3", &format!("[{most}]"));
    assert_eq!(found.items().len(), 128);
    for version in [2, 3] {
        let method = format!("engine_getBlobsV{version}");
        assert_eq!(tester.code(&method, &format!("[{more}]")), "-38004");
    }
    let method = "engine_getBlobsV4";
    let code = tester.code(method, &format!("[{more}{columns}]"));
    assert_eq!(code, "-38004");
    assert_eq!(tester.code(method, &format!("[{most}]")), "-32602");
    assert_eq!(tester.code(method, &format!("[{most},\"0x01\"]")), "-32602");
    let code = tester.code("engine_getBlobsV1", &format!("[{most}]"));
    assert_eq!(code, "-38005");

    // While blocks are missing, there are none.
    let unknown = "11".repeat(32);
    let choice = format!(
        "[{{\"headBlockHash\":\"0x{unknown}\",\"safeBlockHash\":\"{NO_BLOCK}\",\
         \"finalizedBlockHash\":\"{NO_BLOCK}\"}},null]"
    );
    tester.call("engine_forkchoiceUpdatedV4", &choice);
    assert_eq!(tester.blobs(3, &[&twos], ""), Json::Null);
}

#[test]
fn wants_twice_the_price_to_replace_blobs() {
    let (zeros, twos) = (simple(0), simple(2));
    let mut tester = Tester::start("replace", &[], [4, 6, 5]);
    let first = tester.first();
    tester.send(&wrapped(0, 2, &[&zeros])).unwrap();
    tester.refuses(&wrapped(0, 2, &[&twos]), "underpriced");
    tester.refuses(&wrapped(0, 3, &[&twos]), "underpriced");
    tester.send(&wrapped(0, 4, &[&twos])).unwrap();
    assert_eq!(tester.node.pooled(), 1);
    // The other one is gone, with its blob.
    let found = tester.blobs(3, &[&zeros, &twos], "");
    assert_eq!(found.items()[0], Json::Null);
    assert_ne!(found.items()[1], Json::Null);
    let block = tester.make(&first, 1);
    check_bundle(&block, &[&twos], true);

    // An account can't have too many.
    for nonce in 1..16 {
        tester.send(&wrapped(nonce, 1, &[&zeros])).unwrap();
    }
    tester.refuses(&wrapped(16, 1, &[&zeros]), "of this account");
    tester.send(&wrapped(15, 2, &[&zeros])).unwrap();
}

/// With one proof for each blob, up to Osaka.
#[test]
fn makes_blocks_with_older_proofs() {
    let (zeros, twos, one) = (simple(0), simple(2), real());
    let osaka = GENESIS_TIME + 3 * SLOT_TIME;
    let times = [
        ("pragueTime", Some(osaka - SLOT_TIME)),
        ("osakaTime", Some(osaka)),
        ("bpo1Time", None),
        ("bpo2Time", None),
        ("amsterdamTime", None),
        ("bogotaTime", None),
    ];
    let mut tester = Tester::start("older", &times, [3, 3, 3]);
    let first = tester.first();
    let send = |tester: &mut Tester, nonce, blobs: &[&Blob]| {
        tester.send(&wrap(fields(nonce, 1, blobs), blobs, false))
    };
    tester.refuses(&wrapped(0, 1, &[&one]), "another fork");
    let mut broken = real();
    broken.proof = twos.commitment.clone();
    assert!(send(&mut tester, 0, &[&broken]).is_err());
    let four = [&one, &twos, &one, &zeros];
    send(&mut tester, 0, &four).unwrap();
    send(&mut tester, 1, &[&twos, &one, &zeros]).unwrap();
    send(&mut tester, 2, &[&one]).unwrap();

    let found = write(&tester.blobs(1, &[&one, &broken, &twos], ""));
    let wanted = |blob: &Blob| {
        let (blob, proof) = (to_hex(&blob.blob), to_hex(&blob.proof));
        format!("{{\"blob\":\"{blob}\",\"proof\":\"{proof}\"}}")
    };
    assert!(found == format!("[{},{},{}]", wanted(&one), wanted(&one), wanted(&twos)));
    let found = write(&tester.blobs(1, &[&zeros], ""));
    assert!(found == format!("[{}]", wanted(&zeros)));
    assert_eq!(tester.blobs(2, &[&one], ""), Json::Null);
    let none = tester.call("engine_getBlobsV1", &format!("[[\"{NO_BLOCK}\"]]"));
    assert_eq!(write(&none), "[null]");

    // Cancun has at most six blobs in a block, so the second one has to wait.
    let block = tester.make(&first, 1);
    check_bundle(&block, &four, false);
    tester.insert(&block, &four);
    tester.versions = [3, 4, 4];
    let block = tester.make(&hash_of(&block), 2);
    let rest = [&twos, &one, &zeros, &one];
    check_bundle(&block, &rest, false);
    tester.insert(&block, &rest);
    tester.choose(&hash_of(&block), None);

    // Osaka's first block can't have blobs with such proofs.
    send(&mut tester, 3, &[&one]).unwrap();
    tester.versions = [3, 5, 4];
    let block = tester.make(&hash_of(&block), 3);
    check_bundle(&block, &[], true);
    tester.insert(&block, &[]);
    assert_eq!(tester.node.pooled(), 1);
    tester.choose(&hash_of(&block), None);
    assert_eq!(tester.node.pooled(), 0);
    tester.send(&wrapped(3, 1, &[&one])).unwrap();
    let block = tester.make(&hash_of(&block), 4);
    check_bundle(&block, &[&one], true);
    tester.insert(&block, &[&one]);
}

/// Somebody who is told of new transactions.
fn neighbor() -> Neighbor {
    Neighbor {
        enode: String::new(),
        name: String::new(),
        address: String::new(),
        own_address: String::new(),
        has_called: false,
        version: 71,
    }
}

/// A transaction with two frames: this signature by the private key 1, and the
/// sender's approval.
fn framed(signature: &[u8]) -> Vec<u8> {
    let sender = hex(SENDER).unwrap();
    // The claim: 32 bytes each for the key, and for zeros that stand for the hash.
    let mut data = vec![32, 32];
    data.resize(14, 0);
    data.extend_from_slice(&sender);
    data.resize(66, 0);
    data.extend_from_slice(signature);
    let mut verifier = vec![0; 18];
    verifier.extend_from_slice(&[0x81, 0xa1]);
    let mut frames = Vec::new();
    for (mode, flags, to, gas, data) in
        [(3, 0, verifier, 3100, data), (1, 3, vec![], 50_000, vec![])]
    {
        let mut fields = Vec::new();
        put_u64(&mut fields, mode);
        put_u64(&mut fields, flags);
        put_bytes(&mut fields, &to);
        let mut limits = Vec::new();
        put_u64(&mut limits, gas);
        put_u64(&mut limits, 0);
        put_list(&mut fields, &limits);
        put_u64(&mut fields, 0);
        put_bytes(&mut fields, &data);
        put_list(&mut frames, &fields);
    }
    let mut fees = Vec::new();
    put_u64(&mut fees, 10_000_000_000_000_000);
    put_u64(&mut fees, 1_000_000_000);
    let mut fields = Vec::new();
    put_u64(&mut fields, 1337);
    put_list(&mut fields, &[]);
    put_u64(&mut fields, 0);
    put_bytes(&mut fields, &sender);
    put_list(&mut fields, &frames);
    put_list(&mut fields, &fees);
    put_list(&mut fields, &[]);
    let mut raw = vec![6];
    put_list(&mut raw, &fields);
    raw
}

/// Two copies of a transaction with other signatures have the same hash. So a wrong
/// one must not keep the right one out, and nodes name each by all its bytes.
#[test]
fn takes_only_right_signatures_of_frames() {
    let mut tester = Tester::start("frames", &[], [4, 6, 5]);
    tester.node.peers = vec![neighbor()];
    let mut parent = tester.first();
    for slot in 1..=3 {
        let block = tester.make(&parent, slot);
        tester.insert(&block, &[]);
        parent = hash_of(&block);
    }
    // Now Bogota is in force.
    tester.choose(&parent, None);
    let wrong = framed(&[0; 65]);
    let frames = Transaction::decode(&wrong, Fork::Bogota1).unwrap().frames;
    let hash = &frames.unwrap().signature_hash[..32];
    let (is_odd, r, s) = sign(hash);
    let mut signature = vec![is_odd as u8];
    signature.extend_from_slice(&r.to_be_bytes());
    signature.extend_from_slice(&s.to_be_bytes());
    let right = framed(&signature);

    tester.refuses(
        &to_hex(&wrong),
        "not a valid transaction: a signature is wrong",
    );
    assert_eq!(tester.node.pooled(), 0);
    assert_eq!(tester.send(&to_hex(&right)), Ok(to_hex(hash)));
    assert_eq!(tester.node.pooled(), 1);
    let name = keccak256(&right);
    assert_eq!(tester.node.take_fresh(), vec![(6, right.len(), name)]);
    assert_eq!(tester.node.whole_transaction(&name), Some(right.clone()));
    assert!(tester.node.has_payload(&name));
    let mut own = [0; 32];
    own.copy_from_slice(hash);
    assert_eq!(tester.node.waiting_transaction(&own), Some(&right[..]));
    assert_eq!(tester.node.whole_transaction(&own), None);
    assert!(!tester.node.has_payload(&own));

    // And it works.
    let block = tester.make(&parent, 4);
    let transactions = at(&block, &["executionPayload", "transactions"]);
    assert_eq!(write(transactions), format!("[\"{}\"]", to_hex(&right)));

    // That it has seen the right signature doesn't help a block with the wrong one.
    assert_eq!(tester.node.seen().len(), 1);
    let changed = tester.swap(&block, &right, &wrong);
    let status = tester.offer(&changed, &[]);
    assert_eq!(text(at(&status, &["status"])), "INVALID");
    let problem = text(at(&status, &["validationError"]));
    assert!(problem.contains("Proof"), "{problem}");
    tester.insert(&block, &[]);
    tester.choose(&hash_of(&block), None);
    assert_eq!(tester.node.pooled(), 0);
    assert!(tester.node.seen().is_empty());
}

/// As `bin/client` does it for other nodes.
#[test]
fn passes_blobs_on() {
    let (twos, one) = (simple(2), real());
    let mut tester = Tester::start("peers", &[], [4, 6, 5]);
    tester.node.peers = vec![neighbor()];
    let sent = hex(&wrapped(0, 1, &[&one, &twos])).unwrap();
    let mut wrong = real();
    wrong.cell_proofs[5] = twos.cell_proofs[5].clone();
    let wrong = hex(&wrapped(0, 1, &[&wrong, &twos])).unwrap();

    // Nothing is taken before somebody has checked the proofs.
    for raw in [&sent, &wrong] {
        assert_eq!(tester.node.offer_transaction(raw, false), Ok(None));
    }
    assert_eq!(tester.node.pooled(), 0);
    assert!(has_right_proofs(&sent) && !has_right_proofs(&wrong));
    assert!(!has_right_proofs(&sent[..sent.len() - 1]) && !has_right_proofs(&[3]));
    let added = tester.node.offer_transaction(&sent, true);
    let hash = added.unwrap().unwrap();
    // Now they are known, and nobody has to hear of them twice.
    let again = tester.node.offer_transaction(&sent, false);
    assert_eq!(again, Ok(Some(hash)));
    let plain = hex(&plain(0, 1, &[&one, &twos])).unwrap();
    assert_eq!(tester.node.waiting_transaction(&hash), Some(&plain[..]));
    assert!(tester.node.whole_transaction(&hash) == Some(sent.clone()));
    let announced = tester.node.take_fresh();
    assert_eq!(announced, vec![(3, sent.len(), hash)]);

    // Neither nothing nor any part of a transaction is one.
    tester.refuses("0x", "not a transaction");
    for size in [1, 2, 5, 300, 131_500, sent.len() - 1] {
        assert!(tester.node.add_transaction(sent[..size].to_vec()).is_err());
    }
    // Nor is anything else a reason to stop. The blobs are between the first bytes and the last.
    let mut state = 1u64;
    for _ in 0..1000 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let number = (state >> 33) as usize;
        let at = match number % 3 {
            0 => sent.len() - 1 - number / 8 % 12_000,
            _ => number / 8 % 250,
        };
        let mut changed = sent.clone();
        changed[at] = [0, 0x7f, 0x80, 0xb8, 0xc0, 0xff, 1, (number >> 16) as u8][number % 8];
        let _ = tester.node.offer_transaction(&changed, false);
    }
}
