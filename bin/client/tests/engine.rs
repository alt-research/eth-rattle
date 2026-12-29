// Starts the client and talks to it over HTTP, as a consensus client and users
// do. All blocks are the client's own. With the variable `CLIENT`, this tests
// another build of it, such as the one by Rattle.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hashes::{hmac_sha256, keccak256};
use json::{Json, hex, parse, to_hex, write};
use p2p::discovery5::{Kind, Message, Packet, log_in, opening, ordinary};
use p2p::{Key, Random, Record};
use rlp::{put_bytes, put_list, put_u64};

mod snap;
mod trouble;
mod witnesses;

const GENESIS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/genesis.json");
/// The same with the contracts of hegota-devnet-1, and so with its rules.
const GENESIS_1: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/genesis-1.json");
const GENESIS_TIME: u64 = 1_800_000_000;
const NO_BLOCK: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

// Two transfers of 12,345 wei with nonces 0 and 1.
const TRANSFERS: [&str; 2] = [
    "0x02f86f82053980843b9aca0084b2d05e00830493e09400000000000000000000000000000000c0ffee00\
     82303980c080a0bbcd1d2aebafa2bdf572dcb1fddd0e9f0ec0159ef29ccbfad520e541ae607180a0739711c7\
     3942035b6f0d72ff8a977fdbb101a38c5e7f9c1c450e4e69627f41c6",
    "0x02f86f82053901843b9aca0084b2d05e00830493e09400000000000000000000000000000000c0ffee00\
     82303980c080a052ccd6344eeac6a14b6422de558e90050fe388ae66f2c64311ccc04f2afe2097a036211f7f\
     c53aee79402c13ccc1e34db1315381a764393f6b096ba396ed77d7bf",
];
// Frames that prove the private key 1, agree to pay, and ask for a validator's
// keys to be joined with another one's, with the transaction's hash.
const KEY_REQUEST: &str = "0x06f90187820539c080947e5f4552091a69125d5dfcb7b8c2659029395bdff9015bf8a203809400000000\
     000000000000000000000000000081a1c48275308080b88320200000000000000000000000007e5f455209\
     1a69125d5dfcb7b8c2659029395bdf00000000000000000000000000000000000000000000000000000000\
     000000000179be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179821470bcd2419\
     a17f7ac89f1c4aec3455371ee933c3cb49018417274b36b0df35ca010380c4822710808080f8aa02809488\
     74c93c00294137fc7f76089058d1cdf40a8483c883030d40831e84808701c6bf52634000b880b1b1b1b1b1\
     b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1\
     0000000000000000000000000000000000000000000000000000000000000000b2b2b2b2b2b2b2b2b2b2b2\
     b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2cd872386f26f\
     c10000843b9aca00c0";
const KEY_REQUEST_HASH: &str = "0x64fa8db3e209a2d42f96fe4de68cc0a280f3f6d7bdaf2e60e1c8b5e6828d4a74";
// The fields of a transaction with one blob, which has only zeros. This one is of the
// account of the private key 1, for the second first block.
const BLOB_FIELDS: &str = "0xf89582053980843b9aca0085012a05f200830186a094aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
     0780c0843b9aca00e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c44401401a0\
     79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798a070872a008a7e61a11915c0\
     59d7dacbf9a4aa11534368e779091d304e918fec8a";
const BLOB_HASH: &str = "0x010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014";
const SENDER: &str = "0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f";
const RECEIVER: &str = "0x00000000000000000000000000000000c0ffee00";

struct Client {
    process: Child,
    folder: PathBuf,
    engine: String,
    rpc: String,
    secret: Vec<u8>,
}

/// An address that no other test here has got, since they run side by side. Its
/// port is below those that the system gives to outgoing connections. Nothing
/// opens it to see whether it is free: a client that another test starts just then
/// would have it open too, for a moment.
fn next_address() -> String {
    const FIRST: u16 = 10_000;
    const RANGES: u16 = 198;
    const SIZE: u16 = 100;
    static PORTS: Mutex<(u16, Vec<TcpListener>)> = Mutex::new((FIRST, Vec::new()));
    let mut ports = PORTS.lock().unwrap();
    let (next, taken) = &mut *ports;
    if (*next - FIRST).is_multiple_of(SIZE) {
        // Other processes may run these tests too. This one keeps the first port of each
        // of its ranges open, so that they see that it is taken.
        let start = (std::process::id() % RANGES as u32) as u16;
        let mut ranges = (0..RANGES).map(|i| FIRST + (start + i) % RANGES * SIZE);
        let range = ranges.find_map(|port| TcpListener::bind(("127.0.0.1", port)).ok());
        let range = range.expect("no ports are left");
        *next = range.local_addr().unwrap().port() + 1;
        taken.push(range);
    }
    *next += 1;
    format!("127.0.0.1:{}", *next - 1)
}

fn now() -> u64 {
    let time = SystemTime::now().duration_since(UNIX_EPOCH);
    time.unwrap().as_secs()
}

/// Sends a request on its own connection, and returns the status and the body.
fn post(address: &str, token: Option<&str>, body: &str) -> (u32, String) {
    let mut stream = TcpStream::connect(address).unwrap();
    let mut head = format!(
        "POST / HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n\
         Connection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(token) = token {
        head.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    stream
        .write_all(format!("{head}\r\n{body}").as_bytes())
        .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, String::from(body))
}

fn base64(bytes: &[u8]) -> String {
    let letters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for part in bytes.chunks(3) {
        let mut bits = 0u32;
        for i in 0..3 {
            bits = bits << 8 | *part.get(i).unwrap_or(&0) as u32;
        }
        for i in 0..=part.len() {
            out.push(letters[(bits >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

fn token(secret: &[u8], issued: u64) -> String {
    let claims = format!("{{\"iat\":{issued}}}");
    let text = format!(
        "{}.{}",
        base64(b"{\"alg\":\"HS256\",\"typ\":\"JWT\"}"),
        base64(claims.as_bytes())
    );
    let code = base64(&hmac_sha256(secret, text.as_bytes()));
    format!("{text}.{code}")
}

fn request(method: &str, parameters: &str) -> String {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"{method}\",\"params\":{parameters}}}")
}

/// A new path even when another process runs the same test.
fn temporary(name: &str) -> PathBuf {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = format!("eth-rattle-{name}-{}-{number}", std::process::id());
    std::env::temp_dir().join(name)
}

fn folder(name: &str) -> PathBuf {
    let folder = temporary(name);
    let _ = std::fs::remove_dir_all(&folder);
    folder
}

/// Several clients may read this file, even after a restart.
struct GenesisFile(String);

impl GenesisFile {
    fn new(name: &str, text: &str) -> Self {
        loop {
            let mut path = temporary(name);
            path.add_extension("json");
            let mut file = match std::fs::File::create_new(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                result => result.unwrap(),
            };
            let genesis = Self(path.into_os_string().into_string().unwrap());
            file.write_all(text.as_bytes()).unwrap();
            return genesis;
        }
    }
}

impl std::ops::Deref for GenesisFile {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl Drop for GenesisFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn generated_genesis_files_are_independent() {
    let first = GenesisFile::new("same", "first");
    let second = GenesisFile::new("same", "second");
    let path = PathBuf::from(&*first);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "first");
    drop(first);
    assert!(!path.exists());
    assert_eq!(std::fs::read_to_string(&*second).unwrap(), "second");
}

struct StartupFailure {
    status: ExitStatus,
    log: String,
    error: String,
}

impl StartupFailure {
    fn address_in_use(&self, external: bool) -> bool {
        if self.status.code() != Some(1) {
            return false;
        }
        if self.log.lines().any(|line| {
            line.split_once(' ')
                .and_then(|(_, message)| message.strip_prefix("address already in use: "))
                .is_some_and(|address| address.parse::<SocketAddr>().is_ok())
        }) {
            return true;
        }
        // Older clients only print "<socket address>: <system error>" on stderr.
        external && self.error.lines().any(legacy_bind_conflict)
    }
}

fn legacy_bind_conflict(line: &str) -> bool {
    let Some((address, error)) = line.split_once(": ") else {
        return false;
    };
    let Some((_, number)) = error.rsplit_once(" (os error ") else {
        return false;
    };
    let Some(code) = number.strip_suffix(')').and_then(|n| n.parse().ok()) else {
        return false;
    };
    address.parse::<SocketAddr>().is_ok()
        && std::io::Error::from_raw_os_error(code).kind() == std::io::ErrorKind::AddrInUse
}

// A CLIENT wrapper may have started its own child. Stop the isolated group on failure.
fn abort_start(process: &mut Child) {
    let _ = Command::new("kill")
        .args(["-KILL", "--", &format!("-{}", process.id())])
        .status();
    let _ = process.kill();
    let _ = process.wait();
}

/// Drain both pipes even after the caller has received the ready message.
fn read_startup(
    input: impl Read + Send + 'static,
    errors: bool,
    sender: mpsc::SyncSender<(bool, String)>,
) {
    std::thread::spawn(move || {
        for line in BufReader::new(input).lines().map_while(Result::ok) {
            if errors {
                eprintln!("{line}");
            }
            let _ = sender.send((errors, line));
        }
    });
}

/// Wait for the client's own report. Another process may be listening on a busy port.
fn startup(command: &mut Command, end: Instant) -> Result<(Child, String, String), StartupFailure> {
    let mut process = command
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (sender, receiver) = mpsc::sync_channel(32);
    read_startup(process.stdout.take().unwrap(), false, sender.clone());
    read_startup(process.stderr.take().unwrap(), true, sender);
    let mut log = String::new();
    let mut error = String::new();
    while Instant::now() < end {
        let left = end.saturating_duration_since(Instant::now());
        let (errors, line) = match receiver.recv_timeout(left) {
            Ok(line) => line,
            Err(mpsc::RecvTimeoutError::Timeout) => break,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if let Some(status) = process.try_wait().unwrap() {
                    return Err(StartupFailure { status, log, error });
                }
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
        };
        if !errors
            && let Some((_, message)) = line.split_once(' ')
            && let Some(addresses) = message.strip_prefix("the consensus client can connect to ")
            && let Some((engine, rpc)) = addresses.split_once(", and users to ")
        {
            return Ok((process, engine.to_string(), rpc.to_string()));
        }
        let text = if errors { &mut error } else { &mut log };
        if text.len() < 64 * 1024 {
            text.push_str(&line);
            text.push('\n');
        }
    }
    abort_start(&mut process);
    panic!("timed out waiting for client readiness\n{log}{error}");
}

impl Client {
    /// Starts in a new folder.
    fn start(name: &str) -> Client {
        Client::start_in(folder(name), GENESIS)
    }

    fn start_in(folder: PathBuf, genesis: &str) -> Client {
        Client::start_with(folder, genesis, &[])
    }

    fn start_with(folder: PathBuf, genesis: &str, options: &[&str]) -> Client {
        Self::start_using(folder, genesis, |command| {
            command.args(options);
        })
    }

    fn start_using(folder: PathBuf, genesis: &str, configure: impl FnMut(&mut Command)) -> Client {
        Self::try_start(folder, genesis, configure).unwrap_or_else(|failure| {
            panic!(
                "client exited before readiness: {}\n{}{}",
                failure.status, failure.log, failure.error
            )
        })
    }

    fn try_start(
        folder: PathBuf,
        genesis: &str,
        mut configure: impl FnMut(&mut Command),
    ) -> Result<Client, StartupFailure> {
        let external = std::env::var_os("CLIENT");
        let program = external
            .as_deref()
            .unwrap_or(env!("CARGO_BIN_EXE_client").as_ref());
        // Earlier builds echo port zero instead of reporting the port they got.
        let address = || match &external {
            Some(_) => next_address(),
            None => String::from("127.0.0.1:0"),
        };
        let end = Instant::now() + Duration::from_secs(60);
        let (process, engine, rpc) = loop {
            let mut command = Command::new(program);
            let (engine, rpc) = (address(), address());
            command
                .args(["--genesis", genesis, "--data", folder.to_str().unwrap()])
                .args(["--engine", &engine, "--rpc", &rpc]);
            configure(&mut command);
            match startup(&mut command, end) {
                Ok((mut process, actual, users))
                    if external.is_some() && (engine != actual || rpc != users) =>
                {
                    abort_start(&mut process);
                    panic!("expected {engine} and {rpc}, client announced {actual} and {users}");
                }
                Ok(ready) => break ready,
                Err(failure)
                    if failure.address_in_use(external.is_some()) && Instant::now() < end => {}
                Err(failure) => return Err(failure),
            }
        };
        let secret = std::fs::read_to_string(folder.join("jwt.hex")).unwrap();
        Ok(Client {
            process,
            folder,
            engine,
            rpc,
            secret: hex(&secret).unwrap(),
        })
    }

    fn stop(&mut self) {
        self.process.kill().unwrap();
        self.process.wait().unwrap();
    }

    /// Starts it again with the same files, after a crash.
    fn restart(&mut self, options: &[&str]) {
        // A block is written just after the answer. Whoever wants all of it waits for that.
        self.user("debug_getRawReceipts", "[\"latest\"]");
        self.user("debug_getRawBlock", "[\"latest\"]");
        self.stop();
        let mut old = Client::start_with(self.folder.clone(), GENESIS, options);
        std::mem::swap(self, &mut old);
        // They stay.
        old.folder = PathBuf::new();
    }

    /// The whole answer to a call by the consensus layer.
    fn engine(&self, method: &str, parameters: &str) -> Json {
        let token = token(&self.secret, now());
        let (status, body) = post(&self.engine, Some(&token), &request(method, parameters));
        assert_eq!(status, 200);
        parse(body.as_bytes()).unwrap()
    }

    /// The whole answer to a user's call.
    fn user(&self, method: &str, parameters: &str) -> Json {
        let (status, body) = post(&self.rpc, None, &request(method, parameters));
        assert_eq!(status, 200);
        parse(body.as_bytes()).unwrap()
    }

    /// The text that a user's call returns.
    fn text(&self, method: &str, parameters: &str) -> String {
        let answer = self.user(method, parameters);
        String::from(at(&answer, &["result"]).text().unwrap())
    }

    /// The block whose transaction this is, as its receipt says.
    fn block_of(&self, transaction: &str) -> Option<String> {
        let answer = self.user("eth_getTransactionReceipt", &format!("[\"{transaction}\"]"));
        match at(&answer, &["result"]) {
            Json::Null => None,
            receipt => Some(String::from(at(receipt, &["blockHash"]).text().unwrap())),
        }
    }

    fn choose(&self, head: &str, attributes: &str) -> Json {
        let choice = format!(
            "[{{\"headBlockHash\":\"{head}\",\"safeBlockHash\":\"{NO_BLOCK}\",\
             \"finalizedBlockHash\":\"{NO_BLOCK}\"}},{attributes}]"
        );
        self.engine("engine_forkchoiceUpdatedV4", &choice)
    }

    /// Has the client make the block of a slot after `parent`, which becomes the
    /// head, and returns what `engine_getPayload` gives.
    fn make(&self, parent: &str, slot: u64) -> Json {
        let chosen = self.choose(parent, &attributes(slot));
        assert_eq!(status(at(&chosen, &["result", "payloadStatus"])), "VALID");
        let id = at(&chosen, &["result", "payloadId"]).text().unwrap();
        let made = self.engine("engine_getPayloadV6", &format!("[\"{id}\"]"));
        at(&made, &["result"]).clone()
    }

    /// Hands over a block that a client has made.
    fn insert(&self, made: &Json) -> Json {
        let payload = write(at(made, &["executionPayload"]));
        let requests = write(at(made, &["executionRequests"]));
        let root = beacon_root();
        let answer = self.engine(
            "engine_newPayloadV5",
            &format!("[{payload},[],\"{root}\",{requests}]"),
        );
        at(&answer, &["result"]).clone()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }
}

fn beacon_root() -> String {
    format!("0x{}", "ab".repeat(32))
}

fn attributes(slot: u64) -> String {
    format!(
        "{{\"timestamp\":\"{:#x}\",\"prevRandao\":\"0x{}\",\
         \"suggestedFeeRecipient\":\"0x{}\",\"parentBeaconBlockRoot\":\"{}\",\
         \"slotNumber\":\"{slot:#x}\",\"targetGasLimit\":\"0x3938700\",\"withdrawals\":[\
         {{\"index\":\"{slot:#x}\",\"validatorIndex\":\"0x7\",\"address\":\"0x{}\",\
         \"amount\":\"0x5\"}}]}}",
        GENESIS_TIME + 12 * slot,
        "12".repeat(32),
        "fe".repeat(20),
        beacon_root(),
        "c0".repeat(20),
    )
}

fn at<'a>(value: &'a Json, path: &[&str]) -> &'a Json {
    let mut value = value;
    for name in path {
        value = match value.get(name) {
            Some(next) => next,
            None => panic!("no {name} in {}", write(value)),
        };
    }
    value
}

fn status(value: &Json) -> &str {
    at(value, &["status"]).text().unwrap()
}

fn hash_of(made: &Json) -> String {
    let hash = at(made, &["executionPayload", "blockHash"]);
    String::from(hash.text().unwrap())
}

#[test]
fn says_how_it_is_started() {
    let run = Command::new(env!("CARGO_BIN_EXE_client")).output().unwrap();
    assert!(!run.status.success());
    let text = String::from_utf8(run.stderr).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines[..2],
        [
            "usage: client check-db [--deep] [--json] --genesis GENESIS.json --data FOLDER",
            "   or: client --genesis GENESIS.json --data FOLDER [--jwt FILE]",
        ]
    );
    let more = &lines[2..];
    assert!(
        more.iter()
            .all(|line| line.starts_with("              [--"))
    );
    assert!(!text.contains('\\'));
}

#[test]
fn only_with_the_secret() {
    let client = Client::start("secret");
    let call = request("eth_chainId", "[]");
    let good = token(&client.secret, now());
    assert_eq!(post(&client.engine, Some(&good), &call).0, 200);
    assert_eq!(post(&client.engine, None, &call).0, 401);
    let old = token(&client.secret, now() - 100);
    assert_eq!(post(&client.engine, Some(&old), &call).0, 401);
    let other = token(&[1; 32], now());
    assert_eq!(post(&client.engine, Some(&other), &call).0, 401);

    let known = client.engine("engine_exchangeCapabilities", "[[]]");
    let known = write(at(&known, &["result"]));
    for method in ["newPayloadV5", "forkchoiceUpdatedV4", "getPayloadV6"] {
        assert!(known.contains(&format!("\"engine_{method}\"")));
    }
    // Users can't do what the consensus layer can.
    let refused = client.user("engine_exchangeCapabilities", "[[]]");
    assert_eq!(write(at(&refused, &["error", "code"])), "-32601");
    assert_eq!(client.text("eth_chainId", "[]"), "0x539");
}

#[test]
fn makes_blocks_and_takes_them() {
    let mut client = Client::start("makes");
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let first = String::from(at(&first, &["result", "hash"]).text().unwrap());

    // The second one can't be in a block before the first.
    client.text("eth_sendRawTransaction", &format!("[\"{}\"]", TRANSFERS[1]));
    let one = client.make(&first, 1);
    assert_eq!(write(at(&one, &["executionPayload", "transactions"])), "[]");
    let name = client.text("eth_sendRawTransaction", &format!("[\"{}\"]", TRANSFERS[0]));
    let inserted = client.insert(&one);
    assert_eq!(status(&inserted), "VALID");
    let two = client.make(&hash_of(&one), 2);
    let transactions = at(&two, &["executionPayload", "transactions"]);
    assert_eq!(transactions.items().len(), 2);
    assert_ne!(at(&two, &["blockValue"]).text(), Some("0x0"));
    assert_eq!(status(&client.insert(&two)), "VALID");
    // Again, which changes nothing.
    assert_eq!(status(&client.insert(&two)), "VALID");
    client.choose(&hash_of(&two), "null");

    let latest = client.user("eth_getBlockByNumber", "[\"latest\",true]");
    let latest = at(&latest, &["result"]);
    assert_eq!(at(latest, &["hash"]).text().unwrap(), hash_of(&two));
    let shown = &at(latest, &["transactions"]).items()[0];
    assert_eq!(at(shown, &["hash"]).text().unwrap(), name);
    assert_eq!(at(shown, &["from"]).text().unwrap(), SENDER);
    let of_receiver = format!("[\"{RECEIVER}\",\"latest\"]");
    assert_eq!(client.text("eth_getBalance", &of_receiver), "0x6072");
    let of_sender = format!("[\"{SENDER}\",\"latest\"]");
    assert_eq!(client.text("eth_getTransactionCount", &of_sender), "0x2");
    let before = format!("[\"{RECEIVER}\",\"0x1\"]");
    assert_eq!(client.text("eth_getBalance", &before), "0x0");
    // The withdrawals of both blocks, in wei.
    let withdrawn = format!("[\"0x{}\",\"latest\"]", "c0".repeat(20));
    assert_eq!(client.text("eth_getBalance", &withdrawn), "0x2540be400");

    // The bodies are there for other consensus clients.
    let bodies = client.engine("engine_getPayloadBodiesByRangeV2", "[\"0x1\",\"0x9\"]");
    let bodies = at(&bodies, &["result"]).items();
    assert_eq!(bodies.len(), 2);
    assert_eq!(at(&bodies[1], &["transactions"]), transactions);
    assert_eq!(
        at(&bodies[1], &["blockAccessList"]),
        at(&two, &["executionPayload", "blockAccessList"])
    );

    // On into Bogota, whose first slot is the third.
    let three = client.make(&hash_of(&two), 3);
    assert_eq!(status(&client.insert(&three)), "VALID");
    client.choose(&hash_of(&three), "null");
    assert_eq!(client.text("eth_blockNumber", "[]"), "0x3");
    // Whoever reads a block waits until it is in the files.
    let of_three = format!("[\"{}\"]", hash_of(&three));
    let bodies = client.engine("engine_getPayloadBodiesByHashV2", &format!("[{of_three}]"));
    assert_eq!(at(&bodies, &["result"]).items().len(), 1);

    // All of it is still there after a crash.
    client.stop();
    let folder = client.folder.clone();
    let again = Client::start_in(folder, GENESIS);
    assert_eq!(again.text("eth_blockNumber", "[]"), "0x3");
    assert_eq!(again.text("eth_getBalance", &of_receiver), "0x6072");
    let four = again.make(&hash_of(&three), 4);
    assert_eq!(status(&again.insert(&four)), "VALID");
}

fn number(value: &Json) -> u64 {
    let digits = value.text().unwrap().strip_prefix("0x").unwrap();
    u64::from_str_radix(digits, 16).unwrap()
}

/// The hash of the first transaction in a block.
fn hash_of_transaction(client: &Client, block: &str) -> String {
    let shown = client.user(
        "eth_getTransactionByBlockHashAndIndex",
        &format!("[\"{block}\",\"0x0\"]"),
    );
    String::from(at(&shown, &["result", "hash"]).text().unwrap())
}

#[test]
fn makes_blocks_with_the_rules_of_devnet_1() {
    let client = Client::start_in(folder("frames"), GENESIS_1);
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let mut parent = String::from(at(&first, &["result", "hash"]).text().unwrap());
    for slot in 1..=3 {
        let made = client.make(&parent, slot);
        assert_eq!(status(&client.insert(&made)), "VALID");
        parent = hash_of(&made);
    }
    client.choose(&parent, "null");
    let name = client.text("eth_sendRawTransaction", &format!("[\"{KEY_REQUEST}\"]"));
    assert_eq!(name, KEY_REQUEST_HASH);
    let made = client.make(&parent, 4);
    let transactions = at(&made, &["executionPayload", "transactions"]);
    assert_eq!(transactions.items().len(), 1);
    // Who has asked, the two keys, and no threshold.
    let expected = format!(
        "0x057e5f4552091a69125d5dfcb7b8c2659029395bdf{}{}{}0000",
        "b1".repeat(48),
        "00".repeat(32),
        "b2".repeat(48),
    );
    let requests = at(&made, &["executionRequests"]).items();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].text(), Some(expected.as_str()));
    assert_eq!(status(&client.insert(&made)), "VALID");
    client.choose(&hash_of(&made), "null");
    let latest = client.user("eth_getBlockByNumber", "[\"latest\",false]");
    let names = at(&latest, &["result", "transactions"]).items();
    assert_eq!(names[0].text(), Some(KEY_REQUEST_HASH));
}

#[test]
fn switches_between_forks() {
    let client = Client::start("forks");
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let first = String::from(at(&first, &["result", "hash"]).text().unwrap());
    // 1 - 2 - 3, and 4 after 1.
    let one = client.make(&first, 1);
    client.insert(&one);
    let two = client.make(&hash_of(&one), 2);
    client.insert(&two);
    client.text("eth_sendRawTransaction", &format!("[\"{}\"]", TRANSFERS[0]));
    let three = client.make(&hash_of(&two), 3);
    assert_eq!(status(&client.insert(&three)), "VALID");
    client.choose(&hash_of(&three), "null");
    let of_receiver = format!("[\"{RECEIVER}\",\"latest\"]");
    assert_eq!(client.text("eth_getBalance", &of_receiver), "0x3039");

    let sent = hash_of_transaction(&client, &hash_of(&three));
    assert_eq!(client.block_of(&sent), Some(hash_of(&three)));
    // This has the first block as the head.
    let four = client.make(&hash_of(&one), 4);
    assert_eq!(status(&client.insert(&four)), "VALID");
    assert_eq!(client.block_of(&sent), None);
    assert_eq!(client.text("eth_getBalance", &of_receiver), "0x0");
    // When it left the chain, the transfer went back to those that wait, and so
    // it is in the new block too.
    client.choose(&hash_of(&four), "null");
    assert_eq!(client.text("eth_blockNumber", "[]"), "0x2");
    assert_eq!(client.block_of(&sent), Some(hash_of(&four)));
    assert_eq!(client.text("eth_getBalance", &of_receiver), "0x3039");
    let three_again = client.user("eth_getBlockByNumber", "[\"0x3\",false]");
    assert_eq!(at(&three_again, &["result"]), &Json::Null);
    client.choose(&hash_of(&three), "null");
    assert_eq!(client.block_of(&sent), Some(hash_of(&three)));

    // A finalized block has to be before the head.
    let choice = format!(
        "[{{\"headBlockHash\":\"{}\",\"safeBlockHash\":\"{}\",\"finalizedBlockHash\":\"{}\"}}]",
        hash_of(&three),
        hash_of(&two),
        hash_of(&four)
    );
    let refused = client.engine("engine_forkchoiceUpdatedV4", &choice);
    assert_eq!(write(at(&refused, &["error", "code"])), "-38002");
    assert_eq!(client.text("eth_blockNumber", "[]"), "0x3");
}

/// The consensus layer lists transactions that a block has to have if it can (EIP-7805).
#[test]
fn takes_lists_of_transactions() {
    let client = Client::start("wanted");
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let first = String::from(at(&first, &["result", "hash"]).text().unwrap());
    let insert = |made: &Json, listed: &[&str]| {
        let payload = write(at(made, &["executionPayload"]));
        let requests = write(at(made, &["executionRequests"]));
        let (root, listed) = (beacon_root(), listed.join("\",\""));
        let parameters = format!("[{payload},[],\"{root}\",{requests},[\"{listed}\"]]");
        let answer = client.engine("engine_newPayloadV6", &parameters);
        let result = at(&answer, &["result"]);
        let has_listed = at(result, &["inclusionListSatisfied"]).clone();
        (String::from(status(result)), has_listed)
    };
    let choose = |head: &str, attributes: &str| {
        let choice = format!(
            "[{{\"headBlockHash\":\"{head}\",\"safeBlockHash\":\"{NO_BLOCK}\",\
             \"finalizedBlockHash\":\"{NO_BLOCK}\"}},{attributes}]"
        );
        let answer = client.engine("engine_forkchoiceUpdatedV5", &choice);
        at(&answer, &["result"]).clone()
    };
    let make = |parent: &str, slot: u64, listed: &[&str]| {
        let mut wanted = attributes(slot);
        wanted.pop();
        let listed = listed.join("\",\"");
        wanted.push_str(&format!(",\"inclusionListTransactions\":[\"{listed}\"]}}"));
        let chosen = choose(parent, &wanted);
        let id = String::from(at(&chosen, &["payloadId"]).text().unwrap());
        let made = client.engine("engine_getPayloadV6", &format!("[\"{id}\"]"));
        at(&made, &["result"]).clone()
    };
    let transactions = |made: &Json| {
        let all = at(made, &["executionPayload", "transactions"]).items();
        let texts: Vec<String> = all.iter().map(write).collect();
        texts.join(",")
    };
    let valid = |has_listed: bool| (String::from("VALID"), Json::Bool(has_listed));
    let [one, two] = TRANSFERS;
    // Not even a transaction, one with a wrong signature, and one with frames.
    let mut wrong = String::from(one);
    wrong.replace_range(one.len() - 2.., "c7");
    let rest = ["0x00", "0xc0", "0x", wrong.as_str(), KEY_REQUEST];

    // The fork with lists starts at slot 3. The second transfer can only come after the first.
    let empty = make(&first, 3, &rest);
    assert_eq!(transactions(&empty), "");
    let hash = hash_of(&empty);
    let taken = |chosen: &Json| at(chosen, &["payloadStatus", "inclusionListSatisfied"]).clone();
    assert_eq!(taken(&choose(&hash, "null")), Json::Null);
    assert_eq!(insert(&empty, &rest), valid(true));
    assert_eq!(insert(&empty, &[two]), valid(true));
    assert_eq!(insert(&empty, &[two, "0x00", one]), valid(false));
    let chosen = choose(&hash, "null");
    assert_eq!(status(at(&chosen, &["payloadStatus"])), "VALID");
    assert_eq!(taken(&chosen), Json::Bool(false));
    assert_eq!(insert(&empty, &[two]), valid(true));
    assert_eq!(taken(&choose(&hash, "null")), Json::Bool(true));

    let full = make(&first, 4, &[two, "0x00", one, &wrong]);
    assert_eq!(transactions(&full), format!("\"{one}\",\"{two}\""));
    assert_eq!(insert(&full, &[two, one, one]), valid(true));
    let half = make(&first, 5, &[one]);
    assert_eq!(insert(&half, &[one]), valid(true));
    assert_eq!(insert(&half, &[two, one]), valid(false));

    // A block that waits keeps its list, and a wrong one has none.
    let last = make(&hash_of(&half), 6, &[]);
    let other = write(&last).replace("\"blockNumber\":\"0x2\"", "\"blockNumber\":\"0x3\"");
    let invalid = insert(&parse(other.as_bytes()).unwrap(), &[one]);
    assert_eq!(invalid, (String::from("INVALID"), Json::Null));
    assert_eq!(insert(&last, &[one]), valid(true));
    assert_eq!(insert(&last, &[two]), valid(false));

    // What the pool has, except for frames.
    assert_eq!(
        write(at(
            &client.engine("engine_getInclusionListV1", "[]"),
            &["result"]
        )),
        "[]"
    );
    choose(&first, "null");
    for raw in [one, two, KEY_REQUEST] {
        client.user("eth_sendRawTransaction", &format!("[\"{raw}\"]"));
    }
    let listed = client.engine("engine_getInclusionListV1", "[]");
    assert_eq!(
        write(at(&listed, &["result"])),
        format!("[\"{one}\",\"{two}\"]")
    );

    // Newer versions need the lists, and older ones don't have them.
    let refused = client.engine("engine_forkchoiceUpdatedV5", &{
        let choice = format!(
            "{{\"headBlockHash\":\"{first}\",\"safeBlockHash\":\"{NO_BLOCK}\",\
             \"finalizedBlockHash\":\"{NO_BLOCK}\"}}"
        );
        format!("[{choice},{}]", attributes(9))
    });
    assert_eq!(write(at(&refused, &["error", "code"])), "-38003");
}

#[test]
fn makes_any_block_only_for_tests() {
    let wanted = format!("[{},[],\"0x\"]", attributes(1));
    let usual = Client::start("usual");
    let answer = usual.user("testing_commitBlockV1", &wanted);
    assert_eq!(
        at(&answer, &["error", "code"]),
        &Json::Number(String::from("-32601"))
    );
    assert_eq!(usual.text("eth_blockNumber", "[]"), "0x0");

    let options = ["--testing", "on"];
    let client = Client::start_with(folder("testing"), GENESIS, &options);
    let answer = client.user("testing_commitBlockV1", &wanted);
    assert!(answer.get("result").is_some(), "{}", write(&answer));
    assert_eq!(client.text("eth_blockNumber", "[]"), "0x1");
}

#[test]
fn waits_for_missing_blocks() {
    let maker = Client::start("maker");
    let first = maker.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let first = String::from(at(&first, &["result", "hash"]).text().unwrap());
    let mut blocks = Vec::new();
    let mut parent = first;
    for slot in 1..=6 {
        let made = maker.make(&parent, slot);
        maker.insert(&made);
        parent = hash_of(&made);
        blocks.push(made);
    }

    let client = Client::start("waits");
    for block in &blocks[1..] {
        assert_eq!(status(&client.insert(block)), "SYNCING");
    }
    let chosen = client.choose(&parent, "null");
    assert_eq!(status(at(&chosen, &["result", "payloadStatus"])), "SYNCING");
    assert!(client.user("eth_syncing", "[]").get("result") != Some(&Json::Bool(false)));
    assert_eq!(status(&client.insert(&blocks[0])), "VALID");
    // Nobody has to tell it again.
    wait_until("it doesn't go to the head", &|| {
        client.text("eth_blockNumber", "[]") == "0x6"
    });
    let chosen = client.choose(&parent, "null");
    assert_eq!(status(at(&chosen, &["result", "payloadStatus"])), "VALID");
    assert!(client.user("eth_syncing", "[]").get("result") == Some(&Json::Bool(false)));
}

/// The consensus layer may only know the last of some blocks when an earlier one turns out to
/// be invalid, so this has to go for those after it too.
#[test]
fn refuses_what_comes_after_an_invalid_block() {
    let maker = Client::start("lastvalid");
    let first = maker.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let first = String::from(at(&first, &["result", "hash"]).text().unwrap());
    let other_root = format!("0x{}", "ab".repeat(32));
    let (mut parent, mut bad_parent) = (first.clone(), first.clone());
    let mut blocks = Vec::new();
    for slot in 1..=4 {
        let made = maker.make(&parent, slot);
        maker.insert(&made);
        let hash = hash_of(&made);
        maker.choose(&hash, "null");
        // The first one gets another state root, and so all of them another hash.
        let root = at(&made, &["executionPayload", "stateRoot"]).text();
        let (name, old, new) = match slot {
            1 => ("stateRoot", root.unwrap(), other_root.as_str()),
            _ => ("parentHash", parent.as_str(), bad_parent.as_str()),
        };
        let header = maker.text("debug_getRawHeader", "[\"latest\"]");
        let header = header.replace(&old[2..], &new[2..]);
        let bad = to_hex(&keccak256(&hex(&header).unwrap()));
        // The hash of the parent is in the list of what the block changes too.
        let member = |value: &str| format!("\"{name}\":\"{value}\"");
        let text = write(&made).replace(&member(old), &member(new));
        let text = text.replace(&hash, &bad);
        blocks.push(parse(text.as_bytes()).unwrap());
        (parent, bad_parent) = (hash, bad);
    }

    let client = Client::start("refuses");
    for block in blocks[1..].iter().rev() {
        assert_eq!(status(&client.insert(block)), "SYNCING");
    }
    let chosen = client.choose(&bad_parent, "null");
    assert_eq!(status(at(&chosen, &["result", "payloadStatus"])), "SYNCING");
    assert_eq!(status(&client.insert(&blocks[0])), "INVALID");
    let chosen = client.choose(&bad_parent, "null");
    let refused = at(&chosen, &["result", "payloadStatus"]);
    assert_eq!(status(refused), "INVALID");
    assert_eq!(
        at(refused, &["latestValidHash"]).text(),
        Some(first.as_str())
    );
    assert_eq!(status(&client.insert(&blocks[3])), "INVALID");
}

fn wait_until(what: &str, is_done: &dyn Fn() -> bool) {
    let start = Instant::now();
    while !is_done() {
        assert!(start.elapsed() < Duration::from_secs(30), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The name by which other nodes can call a client.
fn enode(client: &Client) -> String {
    name(client, "enode")
}

/// One of its names: `enode`, or `enr` for its record.
fn name(client: &Client, form: &str) -> String {
    let info = client.user("admin_nodeInfo", "[]");
    String::from(at(&info, &["result", form]).text().unwrap())
}

/// Only a discovery-only seed without our record needs the bootstrap endpoint.
#[test]
fn discovery_before_learning_our_address() {
    let mut random = Random::new([17; 32]);
    let boot = Key::fresh(&mut random);
    let id = keccak256(&boot.public);
    for (listen, seed_ip, tcp, known) in [
        ("0.0.0.0:0", "127.0.0.1", 0, 0),
        ("0.0.0.0:0", "::ffff:127.0.0.1", 0, 0),
        #[cfg(target_os = "linux")]
        ("[::ffff:0.0.0.0]:0", "127.0.0.1", 0, 0),
        ("[::]:0", "::1", 0, 0),
        ("0.0.0.0:0", "127.0.0.1", 0, 1),
        ("0.0.0.0:0", "127.0.0.1", 30303, 0),
        ("127.0.0.1:0", "127.0.0.1", 0, 0),
    ] {
        let ip: std::net::IpAddr = seed_ip.parse().unwrap();
        let socket = UdpSocket::bind((ip.to_canonical(), 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let addr = socket.local_addr().unwrap();
        let seed = format!(
            "enode://{}@{}?discport={}",
            &to_hex(&boot.public)[2..],
            SocketAddr::new(ip, tcp),
            addr.port()
        );
        let client = Client::start_with(
            folder("wildcard"),
            GENESIS,
            &["--listen", listen, "--peers", &seed],
        );
        let own: SocketAddr = enode(&client).split_once('@').unwrap().1.parse().unwrap();
        assert_eq!(
            own.ip(),
            listen.parse::<SocketAddr>().unwrap().ip().to_canonical()
        );
        let current = Record::read_name(&name(&client, "enr")).unwrap();
        if own.ip().is_unspecified() {
            assert_eq!((current.ip, current.udp, current.tcp), (None, 0, 0));
        }
        let receive = || {
            let mut bytes = [0; 1500];
            loop {
                let (n, from) = socket.recv_from(&mut bytes).unwrap();
                if let Some(packet) = Packet::open(&bytes[..n], &id) {
                    return (packet, from);
                }
            }
        };
        let (first, from) = receive();
        let who =
            p2p::discovery5::challenge(&keccak256(&current.key), &first.nonce, known, &mut random);
        socket.send_to(&who.0, from).unwrap();
        let (reply, sender) = receive();
        assert_eq!(from, sender);
        let Kind::Login(login) = reply.kind else {
            panic!("expected a handshake")
        };
        let sent = login.record().unwrap();
        if own.ip().is_unspecified() && tcp == 0 && known == 0 {
            assert_eq!((sent.key, sent.fork), (current.key, current.fork));
            assert_eq!(sent.number + 1, current.number);
            assert_eq!(
                (sent.ip, sent.udp, sent.tcp),
                (Some(own.ip()), own.port(), 0)
            );
            assert!(sent.place().is_none());
        } else {
            assert_eq!(sent, current);
        }
    }
}

#[test]
fn a_mapped_public_wildcard_still_needs_an_address() {
    let client = Client::start_with(
        folder("mapped-wildcard"),
        GENESIS,
        &[
            "--listen",
            "127.0.0.1:0",
            "--public",
            "[::ffff:0.0.0.0]:30303",
        ],
    );
    assert!(enode(&client).ends_with("@0.0.0.0:30303"));
    let record = Record::read_name(&name(&client, "enr")).unwrap();
    assert_eq!((record.ip, record.udp, record.tcp), (None, 0, 0));
}

/// Keep the port from the successful attempt so the test can check what is advertised.
fn start_public(public: &str, mut address: impl FnMut() -> String) -> (Client, u16) {
    let mut listen = String::new();
    let client = Client::start_using(folder("hidden"), GENESIS, |command| {
        listen = address();
        command.args(["--listen", &listen, "--public", public]);
    });
    (client, listen.parse::<SocketAddr>().unwrap().port())
}

#[test]
fn retries_with_a_new_peer_port() {
    let busy = UdpSocket::bind("127.0.0.1:0").unwrap();
    let taken = busy.local_addr().unwrap();
    let mut first = Some(taken.to_string());
    let (client, port) = start_public("203.0.113.5", || first.take().unwrap_or_else(next_address));
    assert_ne!(port, taken.port());
    assert!(enode(&client).ends_with(&format!("@203.0.113.5:{port}")));
}

/// Each of three clients is only told of the one before it.
#[test]
fn finds_other_nodes() {
    let first = Client::start_with(folder("first"), GENESIS, &["--listen", "127.0.0.1:0"]);
    let start = |folder_name: &str, peer: &str| {
        let options = ["--listen", "127.0.0.1:0", "--peers", peer];
        Client::start_with(folder(folder_name), GENESIS, &options)
    };
    let second = start("second", &enode(&first));
    let third = start("third", &name(&second, "enr"));
    wait_until("not all find each other", &|| {
        [&first, &second, &third]
            .iter()
            .all(|client| client.text("net_peerCount", "[]") == "0x2")
    });
    let others = second.user("admin_peers", "[]");
    let others = at(&others, &["result"]).items();
    assert_eq!(others.len(), 2);
    for other in others {
        assert!(
            at(other, &["name"])
                .text()
                .unwrap()
                .starts_with("eth-rattle/")
        );
    }

    // What others are told may be another address than the one where it listens.
    for (public, advertised) in [("203.0.113.5", None), ("203.0.113.5:9", Some(9))] {
        let (hidden, port) = start_public(public, next_address);
        let wanted = format!("203.0.113.5:{}", advertised.unwrap_or(port));
        assert!(enode(&hidden).ends_with(&format!("@{wanted}")));
        let record = Record::read_name(&name(&hidden, "enr")).unwrap();
        let place = record.place().unwrap();
        assert_eq!(SocketAddr::new(place.ip, place.udp).to_string(), wanted);
        assert_eq!(place.tcp, place.udp);
        let info = hidden.user("admin_nodeInfo", "[]");
        let info = at(&info, &["result"]);
        assert_eq!(at(info, &["listenAddr"]).text(), Some(wanted.as_str()));
        assert_eq!(at(info, &["ip"]).text(), Some("203.0.113.5"));
        assert_eq!(write(at(info, &["protocols", "eth", "network"])), "1337");
    }

    // A fourth has nobody to call until its owner names one.
    let mut fourth = Client::start_with(folder("fourth"), GENESIS, &["--listen", "127.0.0.1:0"]);
    assert_eq!(fourth.text("net_peerCount", "[]"), "0x0");
    let wrong = fourth.engine("admin_addPeer", "[\"enode://00@127.0.0.1:1\"]");
    assert!(wrong.get("error").is_some());
    let wrong = fourth.engine("admin_addPeer", "[\"enr:-IS4QHCYrYZbAKWCBRlAy5zz\"]");
    assert!(wrong.get("error").is_some());
    fourth.engine("admin_addPeer", &format!("[\"{}\"]", name(&first, "enr")));
    wait_until("it doesn't call the node", &|| {
        fourth.text("net_peerCount", "[]") != "0x0"
    });

    // It calls the node again after a restart.
    let path = fourth.folder.join("nodes");
    let name = enode(&first);
    wait_until("it doesn't note the node", &|| {
        std::fs::read_to_string(&path).is_ok_and(|names| names.contains(&name))
    });
    fourth.stop();
    let options = ["--listen", "127.0.0.1:0"];
    let again = Client::start_with(fourth.folder.clone(), GENESIS, &options);
    wait_until("it has forgotten the node", &|| {
        again.text("net_peerCount", "[]") != "0x0"
    });
}

/// A v4 bootnode must receive our pong before it answers requests for its record.
#[test]
fn waits_for_the_reverse_ping() {
    use p2p::discovery::{Packet, Place, Signed};
    let mut random = Random::new([27; 32]);
    let key = Key::fresh(&mut random);
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let addr = socket.local_addr().unwrap();
    let boot = format!(
        "enode://{}@127.0.0.1:0?discport={}",
        &to_hex(&key.public)[2..],
        addr.port()
    );
    let _client = Client::start_with(
        folder("reverse-ping"),
        GENESIS,
        &["--listen", "127.0.0.1:0", "--peers", &boot],
    );
    let end = Instant::now() + Duration::from_secs(8);
    let receive = || loop {
        assert!(Instant::now() < end, "no v4 answer");
        let mut bytes = [0; 1500];
        let (n, from) = socket.recv_from(&mut bytes).unwrap();
        if let Some(signed) = Signed::open(&bytes[..n]) {
            return (signed, from);
        }
    };
    let (first, from) = receive();
    assert!(matches!(first.packet, Packet::Ping { .. }));
    let place = |at: SocketAddr| Place {
        ip: at.ip(),
        udp: at.port(),
        tcp: 0,
    };
    let mut send = |packet: Packet| {
        let (hash, bytes) = packet.seal(&key, &place(addr), &place(from), now() + 20, &mut random);
        socket.send_to(&bytes, from).unwrap();
        hash
    };
    send(Packet::Pong {
        ping: first.hash,
        seen: None,
        number: Some(1),
    });
    let ping = send(Packet::Ping {
        tcp: 0,
        number: Some(1),
    });
    assert!(matches!(receive().0.packet, Packet::Pong{ping:answer,..} if answer==ping));
    // Lose the first request. There must be another without waiting for the next ping.
    for _ in 0..2 {
        while !matches!(receive().0.packet, Packet::AskRecord) {}
    }
}

/// Takes the part of a node that the client doesn't know yet, and asks for its record.
#[test]
fn speaks_the_newer_discovery() {
    let client = Client::start_with(folder("newer"), GENESIS, &["--listen", "127.0.0.1:0"]);
    let name = enode(&client);
    let (key, address) = name["enode://".len()..].split_once('@').unwrap();
    let key: [u8; 64] = hex(&format!("0x{key}")).unwrap().try_into().unwrap();
    let address: SocketAddr = address.parse().unwrap();

    let mut random = Random::new([7; 32]);
    let own = Key::fresh(&mut random);
    let (id, to) = (keccak256(&own.public), keccak256(&key));
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let take = || {
        let mut buffer = [0; 2000];
        let (size, from) = socket.recv_from(&mut buffer).unwrap();
        assert_eq!(from, address);
        Packet::open(&buffer[..size], &id).unwrap()
    };

    let first = opening(&id, &to, &[1; 12], &mut random);
    socket.send_to(&first, address).unwrap();
    let challenge = take();
    assert_eq!(challenge.nonce, [1; 12]);
    assert!(matches!(challenge.kind, Kind::Challenge { number: 0 }));
    // It doesn't make another one as long as this can be answered.
    socket.send_to(&first, address).unwrap();
    assert_eq!(take().head, challenge.head);

    let place = p2p::discovery::Place {
        ip: "0.0.0.0".parse().unwrap(),
        udp: 0,
        tcp: 0,
    };
    let fork = p2p::eth::ForkId {
        sum: [0; 4],
        next: 0,
    };
    let record = p2p::make_record(&own, &place, &fork, 1, &mut random);
    let ping = Message::Ping(1).encode(b"ping");
    let head = &challenge.head;
    let (login, session) = log_in(&own, &key, head, &record, &[2; 12], &ping, &mut random).unwrap();
    socket.send_to(&login, address).unwrap();
    let answer = Message::decode(&take().read(&session).unwrap()).unwrap();
    let seen = socket.local_addr().unwrap();
    let number = match answer {
        (Message::Pong { number, seen: at }, name) => {
            assert_eq!((at, &name[..]), ((seen.ip(), seen.port()), &b"ping"[..]));
            number
        }
        other => panic!("{other:?}"),
    };

    // It has one node at the distance 0, which is itself, and none at 1.
    for (distance, count) in [(0, 1), (1, 0)] {
        let find = Message::Find(vec![distance]).encode(b"find");
        let packet = ordinary(&id, &to, &session, &[3; 12], &find, &mut random);
        socket.send_to(&packet, address).unwrap();
        match Message::decode(&take().read(&session).unwrap()).unwrap() {
            (Message::Nodes { total, records }, name) => {
                assert_eq!((total, records.len(), &name[..]), (1, count, &b"find"[..]));
                for bytes in &records {
                    let record = Record::read(bytes).unwrap();
                    assert_eq!((record.key, record.number), (key, number));
                    assert_eq!((record.tcp, record.udp), (address.port(), address.port()));
                    assert!(record.fork.is_some());
                }
            }
            other => panic!("{other:?}"),
        }
    }

    // What it can't read gets another challenge.
    let unknown = opening(&id, &to, &[5; 12], &mut random);
    socket.send_to(&unknown, address).unwrap();
    let challenge = take();
    assert_eq!(challenge.nonce, [5; 12]);
    assert!(matches!(challenge.kind, Kind::Challenge { number: 0 }));
}

/// One client has the blocks, and the other is only told of the last one.
#[test]
fn gets_blocks_and_transactions_from_others() {
    let maker = Client::start_with(folder("server"), GENESIS, &["--listen", "127.0.0.1:0"]);
    let first = maker.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let mut parent = String::from(at(&first, &["result", "hash"]).text().unwrap());
    let mut last = Json::Null;
    for slot in 1..=200 {
        std::thread::scope(|scope| {
            let sent = format!("[\"{}\",9000]", TRANSFERS[0]);
            let maker = &maker;
            let waiting = (slot == 150)
                .then(|| scope.spawn(move || maker.user("eth_sendRawTransactionSync", &sent)));
            if waiting.is_some() {
                wait_until("the transaction isn't there", &|| {
                    let pool = maker.user("txpool_status", "[]");
                    at(&pool, &["result", "pending"]).text() == Some("0x1")
                });
            }
            last = maker.make(&parent, slot);
            maker.insert(&last);
            parent = hash_of(&last);
            if let Some(waiting) = waiting {
                maker.choose(&parent, "null");
                let receipt = waiting.join().unwrap();
                let number = at(&receipt, &["result", "blockNumber"]).text();
                assert_eq!(number, Some("0x96"));
            }
        });
    }
    maker.choose(&parent, "null");

    let client = Client::start_with(folder("follower"), GENESIS, &["--peers", &enode(&maker)]);
    assert_eq!(status(&client.insert(&last)), "SYNCING");
    wait_until("it doesn't catch up", &|| {
        let chosen = client.choose(&parent, "null");
        status(at(&chosen, &["result", "payloadStatus"])) == "VALID"
    });
    for client in [&maker, &client] {
        assert_eq!(client.text("eth_blockNumber", "[]"), "0xc8");
        assert_eq!(client.text("net_peerCount", "[]"), "0x1");
    }
    let latest = format!("[\"{RECEIVER}\",\"latest\"]");
    assert_eq!(client.text("eth_getBalance", &latest), "0x3039");
    let receipts = |client: &Client| write(&client.user("eth_getBlockReceipts", "[\"0x96\"]"));
    assert_eq!(receipts(&maker), receipts(&client));

    // No block comes that could have it.
    let sent = format!("[\"{}\",300]", TRANSFERS[1]);
    let sent = client.user("eth_sendRawTransactionSync", &sent);
    let sent = at(&sent, &["error", "data"]).text().unwrap();
    wait_until("the transaction doesn't arrive", &|| {
        let answer = maker.user("eth_getTransactionByHash", &format!("[\"{sent}\"]"));
        at(&answer, &["result"]) != &Json::Null
    });
}

/// Blobs go from one client to the other, and from there to its consensus client.
#[test]
fn gets_blobs_from_others() {
    let options = ["--listen", "127.0.0.1:0"];
    let client = Client::start_with(folder("blobs"), GENESIS_1, &options);
    let info = client.user("admin_nodeInfo", "[]");
    let name = at(&info, &["result", "enode"]).text().unwrap();
    let sender = Client::start_with(folder("sender"), GENESIS_1, &["--peers", name]);
    wait_until("they don't connect", &|| {
        sender.text("net_peerCount", "[]") == "0x1"
    });

    // The commitment to zeros is the point at infinity, and so are the proofs.
    let mut infinity = vec![0; 48];
    infinity[0] = 0xc0;
    let mut parts = hex(BLOB_FIELDS).unwrap();
    put_u64(&mut parts, 1);
    for (item, count) in [(&vec![0; 131_072], 1), (&infinity, 1), (&infinity, 128)] {
        let mut list = Vec::new();
        for _ in 0..count {
            put_bytes(&mut list, item);
        }
        put_list(&mut parts, &list);
    }
    let mut raw = vec![3];
    put_list(&mut raw, &parts);
    let sent = sender.text("eth_sendRawTransaction", &format!("[\"{}\"]", to_hex(&raw)));

    let hashes = format!("[[\"{BLOB_HASH}\"]]");
    wait_until("the blob doesn't arrive", &|| {
        let answer = client.engine("engine_getBlobsV2", &hashes);
        at(&answer, &["result"]) != &Json::Null
    });
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let first = at(&first, &["result", "hash"]).text().unwrap();
    let made = client.make(first, 1);
    let transactions = at(&made, &["executionPayload", "transactions"]).items();
    let raw = hex(transactions[0].text().unwrap()).unwrap();
    assert_eq!(to_hex(&keccak256(&raw)), sent);
    assert_eq!(at(&made, &["blobsBundle", "proofs"]).items().len(), 128);
}

#[test]
fn refuses_what_is_wrong() {
    let client = Client::start("wrong");
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let first = String::from(at(&first, &["result", "hash"]).text().unwrap());
    let made = client.make(&first, 1);

    // A payload whose hash is of another one.
    let text = write(&made).replace("\"gasUsed\":\"0x0\"", "\"gasUsed\":\"0x1\"");
    let changed = parse(text.as_bytes()).unwrap();
    assert_ne!(changed, made);
    let answer = client.insert(&changed);
    assert_eq!(status(&answer), "INVALID");
    assert_eq!(at(&answer, &["latestValidHash"]), &Json::Null);

    let code = |answer: Json| write(at(&answer, &["error", "code"]));
    // This version isn't for this fork, and that payload was never asked for.
    let payload = write(at(&made, &["executionPayload"]));
    let root = beacon_root();
    let old = client.engine(
        "engine_newPayloadV4",
        &format!("[{payload},[],\"{root}\",[]]"),
    );
    assert_eq!(code(old), "-32602");
    let unknown = client.engine("engine_getPayloadV6", "[\"0x0102030405060708\"]");
    assert_eq!(code(unknown), "-38001");
    // The time isn't after the parent's.
    assert_eq!(code(client.choose(&first, &attributes(0))), "-38003");
    let wrong = attributes(1).replace("\"slotNumber\":\"0x1\",", "");
    assert_eq!(code(client.choose(&first, &wrong)), "-38003");
    let wrong = attributes(1).replace("\"slotNumber\":\"0x1\",", "\"slotNumber\":true,");
    assert_eq!(code(client.choose(&first, &wrong)), "-38003");

    let (status, body) = post(&client.rpc, None, "{");
    assert_eq!(status, 200);
    assert!(body.contains("-32700"));
    let many = format!(
        "[{},{}]",
        request("eth_chainId", "[]"),
        request("eth_nope", "[]")
    );
    let (_, body) = post(&client.rpc, None, &many);
    assert_eq!(parse(body.as_bytes()).unwrap().items().len(), 2);
}

/// What else users ask about blocks and waiting transactions.
#[test]
fn shows_lists_and_bad_blocks() {
    let mut client = Client::start("lists");
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let first = String::from(at(&first, &["result", "hash"]).text().unwrap());
    let empty = client.user("eth_getBlockAccessList", "[\"0x0\"]");
    assert_eq!(at(&empty, &["result"]).items().len(), 0);

    // A transaction with only its value and receiver, for its sender to sign.
    let wanted = format!("[{{\"from\":\"{SENDER}\",\"to\":\"{RECEIVER}\",\"value\":\"0x3039\"}}]");
    let filled = client.user("eth_fillTransaction", &wanted);
    let filled = at(&filled, &["result"]);
    let raw = hex(at(filled, &["raw"]).text().unwrap()).unwrap();
    assert_eq!(raw[0], 2);
    assert_eq!(at(filled, &["tx", "nonce"]).text(), Some("0x0"));
    assert!(number(at(filled, &["tx", "gas"])) >= 21_000);
    assert!(number(at(filled, &["tx", "maxFeePerGas"])) > 1_000_000_000);

    let transfer = client.text("eth_sendRawTransaction", &format!("[\"{}\"]", TRANSFERS[0]));
    let lines = client.user("txpool_inspect", "[]");
    let lines = write(at(&lines, &["result", "pending"]));
    assert!(
        lines.contains("0x00000000000000000000000000000000C0FfeE00: 12345 wei + 300000 gas"),
        "{lines}"
    );
    let made = client.make(&first, 1);
    assert_eq!(status(&client.insert(&made)), "VALID");
    client.choose(&hash_of(&made), "null");
    let index = "[\"0x1\",\"0x0\"]";
    let raw = client.text("eth_getRawTransactionByBlockNumberAndIndex", index);
    assert_eq!(raw, TRANSFERS[0]);
    assert_eq!(client.block_of(&transfer), Some(hash_of(&made)));

    // What the transfer has changed.
    let raw = client.text("debug_getRawBlockAccessList", "[\"latest\"]");
    let payload = at(&made, &["executionPayload"]);
    assert_eq!(Some(raw.as_str()), at(payload, &["blockAccessList"]).text());
    let list = client.user("eth_getBlockAccessList", "[\"latest\"]");
    let list = at(&list, &["result"]).items();
    let account = |address: &str| {
        let is_it = |account: &&Json| at(account, &["address"]).text() == Some(address);
        list.iter().find(is_it).unwrap()
    };
    assert_eq!(
        write(at(account(RECEIVER), &["balanceChanges"])),
        "[{\"index\":\"0x1\",\"value\":\"0x3039\"}]"
    );
    assert_eq!(
        write(at(account(SENDER), &["nonceChanges"])),
        "[{\"index\":\"0x1\",\"value\":\"0x1\"}]"
    );
    let unknown = client.user("eth_getBlockAccessList", "[\"0x9\"]");
    assert_eq!(at(&unknown, &["result"]), &Json::Null);
    let unknown = client.user("debug_getRawBlockAccessList", "[\"0x9\"]");
    assert_eq!(write(at(&unknown, &["error", "code"])), "-32001");

    // What somebody without the state needs for the block, from the header before it on.
    let witness = client.user("debug_executionWitness", "[\"0x1\"]");
    let witness = at(&witness, &["result"]);
    let headers = at(witness, &["headers"]).items();
    assert_eq!(headers.len(), 1);
    let parent = hex(headers[0].text().unwrap()).unwrap();
    assert_eq!(to_hex(&keccak256(&parent)), first);
    let first_block = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let root = at(&first_block, &["result", "stateRoot"]).text().unwrap();
    let is_root = |node: &Json| to_hex(&keccak256(&hex(node.text().unwrap()).unwrap())) == root;
    assert!(at(witness, &["state"]).items().iter().any(is_root));
    assert!(!at(witness, &["codes"]).items().is_empty());

    // The consensus layer can get the same with the status, encoded and in order.
    let sorted = |name: &str| {
        let mut all = Vec::new();
        for item in at(witness, &[name]).items() {
            all.push(hex(item.text().unwrap()).unwrap());
        }
        all.sort();
        let mut items = Vec::new();
        for item in &all {
            put_bytes(&mut items, item);
        }
        items
    };
    let mut fields = Vec::new();
    for items in [parent, sorted("codes"), sorted("state"), Vec::new()] {
        put_list(&mut fields, &items);
    }
    let mut encoded = Vec::new();
    put_list(&mut encoded, &fields);
    let requests = write(at(&made, &["executionRequests"]));
    let (payload_text, root_text) = (write(payload), beacon_root());
    let answer = client.engine(
        "engine_newPayloadWithWitnessV5",
        &format!("[{payload_text},[],\"{root_text}\",{requests}]"),
    );
    let answer = at(&answer, &["result"]);
    assert_eq!(status(answer), "VALID");
    assert_eq!(
        at(answer, &["witness"]).text(),
        Some(to_hex(&encoded).as_str())
    );

    // The same block with another state root, and the hash that this gives.
    let root = at(payload, &["stateRoot"]).text().unwrap();
    let other_root = format!("0x{}", "ab".repeat(32));
    let header = client.text("debug_getRawHeader", "[\"latest\"]");
    let header = hex(&header.replace(&root[2..], &other_root[2..])).unwrap();
    let bad = to_hex(&keccak256(&header));
    let text = write(&made).replace(root, &other_root);
    let text = text.replace(&hash_of(&made), &bad);
    let answer = client.insert(&parse(text.as_bytes()).unwrap());
    assert_eq!(status(&answer), "INVALID");
    let found = client.user("debug_getBadBlocks", "[]");
    let found = at(&found, &["result"]).items();
    assert_eq!(found.len(), 1);
    assert_eq!(at(&found[0], &["hash"]).text(), Some(bad.as_str()));
    let shown = at(&found[0], &["block", "stateRoot"]).text();
    assert_eq!(shown, Some(other_root.as_str()));

    // It stays on the disk, with the reason.
    let name = client.folder.join(format!("bad/0000000001-1-{bad}.txt"));
    let reason = std::fs::read_to_string(name).unwrap();
    assert!(reason.starts_with(&format!("block 1 {bad}\nafter {first}\n")));
    client.stop();
    let again = Client::start_in(client.folder.clone(), GENESIS);
    let kept = again.user("debug_getBadBlocks", "[]");
    assert_eq!(
        write(at(&kept, &["result"]).items()[0].get("hash").unwrap()),
        format!("\"{bad}\"")
    );
}

/// What users ask about transactions, with the two transfers in the second block.
#[test]
fn answers_users() {
    let mut client = Client::start("users");
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let first = String::from(at(&first, &["result", "hash"]).text().unwrap());
    let one = client.make(&first, 1);
    client.insert(&one);
    let sent: Vec<String> = TRANSFERS
        .iter()
        .map(|raw| client.text("eth_sendRawTransaction", &format!("[\"{raw}\"]")))
        .collect();
    let waiting = client.user("eth_getTransactionByHash", &format!("[\"{}\"]", sent[1]));
    assert_eq!(at(&waiting, &["result", "blockHash"]), &Json::Null);
    assert_eq!(client.block_of(&sent[1]), None);
    let pending = format!("[\"{SENDER}\",\"pending\"]");
    assert_eq!(client.text("eth_getTransactionCount", &pending), "0x2");
    let two = client.make(&hash_of(&one), 2);
    client.insert(&two);
    client.choose(&hash_of(&two), "null");

    // Both receipts, one by one and together.
    let all = client.user("eth_getBlockReceipts", "[\"0x2\"]");
    let all = at(&all, &["result"]).items();
    assert_eq!(all.len(), 2);
    let mut gas = 0;
    for (i, receipt) in all.iter().enumerate() {
        let alone = client.user("eth_getTransactionReceipt", &format!("[\"{}\"]", sent[i]));
        assert_eq!(at(&alone, &["result"]), receipt);
        assert_eq!(at(receipt, &["status"]).text(), Some("0x1"));
        assert_eq!(at(receipt, &["to"]).text(), Some(RECEIVER));
        assert_eq!(at(receipt, &["blockNumber"]).text(), Some("0x2"));
        let number = |name| number(at(receipt, &[name]));
        gas += number("gasUsed");
        assert_eq!(number("cumulativeGasUsed"), gas);
        assert_eq!(number("transactionIndex"), i as u64);
    }

    // Since Amsterdam a transfer leaves a log.
    let wanted = format!(
        "{{\"fromBlock\":\"0x0\",\"toBlock\":\"latest\",\"topics\":[null,\"0x{}{}\"]}}",
        "0".repeat(24),
        &SENDER[2..]
    );
    let logs = client.user("eth_getLogs", &format!("[{wanted}]"));
    let logs = at(&logs, &["result"]).items();
    assert_eq!(logs.len(), 2);
    assert_eq!(at(&logs[1], &["logIndex"]).text(), Some("0x1"));
    assert_eq!(at(&logs[1], &["transactionHash"]).text(), Some(&*sent[1]));
    assert_eq!(&logs[1], &at(&all[1], &["logs"]).items()[0]);
    let others = wanted.replace(&SENDER[2..], &RECEIVER[2..]);
    let others = client.user("eth_getLogs", &format!("[{others}]"));
    assert_eq!(at(&others, &["result"]).items().len(), 0);

    // The same transfer again takes as much gas as the second one did.
    let transfer = format!("{{\"from\":\"{SENDER}\",\"to\":\"{RECEIVER}\",\"value\":\"0x3039\"}}");
    let estimate = client.user("eth_estimateGas", &format!("[{transfer}]"));
    let estimate = number(at(&estimate, &["result"]));
    let used = number(at(&all[1], &["gasUsed"]));
    assert!(
        estimate >= used && estimate <= used + used / 60,
        "{estimate} for {used}"
    );
    let poor = transfer
        .replace(SENDER, RECEIVER)
        .replace("0x3039", "0xffffffff");
    let poor = client.user("eth_estimateGas", &format!("[{poor}]"));
    assert_eq!(
        at(&poor, &["error", "code"]),
        &Json::Number(String::from("-32000"))
    );

    // Calls: one that returns 42, and one that gives a reason why it fails.
    let returned = client.text("eth_call", "[{\"data\":\"0x602a5f5260205ff3\"},\"latest\"]");
    assert_eq!(returned, format!("0x{}2a", "0".repeat(62)));
    let reason = format!("08c379a0{:064x}{:064x}{:0<64}", 32, 2, "6e6f");
    let failing = format!("0x6064600a5f3960645ffd{reason}");
    let failed = client.user(
        "eth_call",
        &format!("[{{\"input\":\"{failing}\"}},\"latest\"]"),
    );
    let error = at(&failed, &["error"]);
    assert_eq!(at(error, &["code"]), &Json::Number(String::from("3")));
    assert_eq!(
        at(error, &["message"]).text(),
        Some("execution reverted: no")
    );
    assert_eq!(at(error, &["data"]).text(), Some(&*format!("0x{reason}")));
    let endless = client.user(
        "eth_call",
        "[{\"data\":\"0x5b5f56\",\"gas\":\"0xfffff\"},\"latest\"]",
    );
    assert_eq!(
        at(&endless, &["error", "code"]),
        &Json::Number(String::from("-32000"))
    );
    // Nothing of that has changed the state.
    let of_receiver = format!("[\"{RECEIVER}\",\"latest\"]");
    assert_eq!(client.text("eth_getBalance", &of_receiver), "0x6072");

    // The proof of an account starts at the state's root.
    let proof = client.user("eth_getProof", &format!("[\"{SENDER}\",[],\"latest\"]"));
    let root = &at(&proof, &["result", "accountProof"]).items()[0];
    let root = keccak256(&root.bytes().unwrap());
    let head = client.user("eth_getBlockByNumber", "[\"latest\",false]");
    let wanted = at(&head, &["result", "stateRoot"]).bytes().unwrap();
    assert_eq!(root.as_slice(), wanted);

    // The fees of three blocks, with the prices for a fourth.
    let fees = client.user("eth_feeHistory", "[\"0x5\",\"latest\",[0,50,99.5]]");
    let fees = at(&fees, &["result"]);
    assert_eq!(at(fees, &["oldestBlock"]).text(), Some("0x0"));
    assert_eq!(at(fees, &["baseFeePerGas"]).items().len(), 4);
    let rewards = at(fees, &["reward"]).items();
    assert_eq!(write(&rewards[1]), "[\"0x0\",\"0x0\",\"0x0\"]");
    assert_eq!(rewards[2].items()[1].text(), Some("0x3b9aca00"));

    // Receipts are there after a restart too.
    client.stop();
    let again = Client::start_in(client.folder.clone(), GENESIS);
    let restored = again.user("eth_getBlockReceipts", "[\"0x2\"]");
    assert_eq!(at(&restored, &["result"]).items(), all);
}

/// Sends a whole request, and returns the whole answer.
fn talk(address: &str, request: &str) -> String {
    let mut stream = TcpStream::connect(address).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

#[test]
fn gives_numbers_to_programs_that_watch_it() {
    let client = Client::start_with(
        folder("metrics"),
        GENESIS,
        &["--hosts", "a.example, B.example"],
    );
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let first = at(&first, &["result", "hash"]).text().unwrap();
    assert_eq!(status(&client.insert(&client.make(first, 1))), "VALID");
    let ask = |address: &str, host: &str| {
        let request = format!("GET /metrics HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        talk(address, &request)
    };
    for host in [
        client.rpc.as_str(),
        "localhost",
        "a.example:8545",
        "b.example",
    ] {
        let answer = ask(&client.rpc, host);
        assert!(answer.starts_with("HTTP/1.1 200 "), "{host}: {answer}");
        assert!(
            answer.contains("\neth_rattle_valid_blocks_total 1\n"),
            "{answer}"
        );
        assert!(answer.contains("\n# TYPE eth_rattle_head_block gauge\n"));
        for line in [
            concat!("build_info{version=\"", env!("CARGO_PKG_VERSION"), "\"} 1"),
            "block_seconds_bucket{le=\"8.000\"} 1",
            "block_seconds_bucket{le=\"+Inf\"} 1",
            "block_seconds_count 1",
            "reorgs_total 0",
        ] {
            assert!(answer.contains(&format!("eth_rattle_{line}\n")), "{answer}");
        }
        assert!(!answer.contains("\neth_rattle_disk_bytes 0\n"), "{answer}");
    }
    // A page could have given this name the address of this machine.
    assert!(ask(&client.rpc, "evil.example:8545").starts_with("HTTP/1.1 403 "));
    assert!(ask(&client.engine, &client.engine).starts_with("HTTP/1.1 401 "));
}

/// Whether the client's flat state is in use, 1 while it is being made, or 0 without one.
fn flat_state(client: &Client) -> u64 {
    let host = &client.rpc;
    let request = format!("GET /metrics HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let answer = talk(host, &request);
    let name = "\neth_rattle_flat_state ";
    let (_, rest) = answer.split_once(name).unwrap();
    rest.lines().next().unwrap().parse().unwrap()
}

/// With a flat state, all blocks give the same, also after crashes.
#[test]
fn keeps_a_flat_state() {
    let on = ["--flat", "on"];
    let mut client = Client::start_with(folder("flat"), GENESIS, &on);
    let other = Client::start("not-flat");
    assert_eq!(flat_state(&other), 0);
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let mut parent = String::from(at(&first, &["result", "hash"]).text().unwrap());
    client.text("eth_sendRawTransaction", &format!("[\"{}\"]", TRANSFERS[0]));
    client.text("eth_sendRawTransaction", &format!("[\"{}\"]", TRANSFERS[1]));
    let mut slot = 0;
    // Every 64 blocks, the state goes to the disk.
    for blocks in [100, 90, 5, 70] {
        wait_until("the flat state is made", &|| flat_state(&client) == 2);
        for _ in 0..blocks {
            slot += 1;
            let made = client.make(&parent, slot);
            for client in [&client, &other] {
                assert_eq!(status(&client.insert(&made)), "VALID");
            }
            parent = hash_of(&made);
        }
        for client in [&client, &other] {
            client.choose(&parent, "null");
        }
        assert_eq!(flat_state(&client), 2);
        if blocks == 90 {
            // Without it for some blocks, it is too old, and has to be made again.
            client.restart(&[]);
            assert_eq!(flat_state(&client), 0);
            assert!(!client.folder.join("flat").exists());
            // The state is far too small for one.
            client.restart(&["--flat", "auto"]);
            assert_eq!(flat_state(&client), 0);
            assert!(!client.folder.join("flat").exists());
            for _ in 0..130 {
                slot += 1;
                let made = client.make(&parent, slot);
                assert_eq!(status(&client.insert(&made)), "VALID");
                assert_eq!(status(&other.insert(&made)), "VALID");
                parent = hash_of(&made);
            }
            client.choose(&parent, "null");
        }
        client.restart(&on);
    }
    for address in [RECEIVER, SENDER, &format!("0x{}", "c0".repeat(20))] {
        let question = format!("[\"{address}\",\"latest\"]");
        let balance = client.text("eth_getBalance", &question);
        assert_eq!(balance, other.text("eth_getBalance", &question));
        assert_ne!(balance, "0x0");
    }
}

/// The user's side of a WebSocket.
struct Socket(TcpStream);

impl Socket {
    /// Asks for one, and returns it with the status.
    fn open(client: &Client, more: &str) -> (Socket, u32) {
        let mut stream = TcpStream::connect(&client.rpc).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let head = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive, Upgrade\r\n\
             Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{more}\r\n",
            client.rpc
        );
        stream.write_all(head.as_bytes()).unwrap();
        let mut answer = Vec::new();
        while !answer.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            answer.push(byte[0]);
        }
        let answer = String::from_utf8(answer).unwrap();
        let status = answer.split(' ').nth(1).unwrap().parse().unwrap();
        assert!(status != 101 || answer.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        (Socket(stream), status)
    }

    fn send(&mut self, first: u8, data: &[u8]) {
        let mask = [1, 2, 3, 4];
        let mut frame = vec![first, 0x80 | 126];
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        if data.len() < 126 {
            frame = vec![first, 0x80 | data.len() as u8];
        }
        frame.extend_from_slice(&mask);
        for (i, byte) in data.iter().enumerate() {
            frame.push(byte ^ mask[i % 4]);
        }
        self.0.write_all(&frame).unwrap();
    }

    fn next(&mut self) -> (u8, Vec<u8>) {
        let mut head = [0; 2];
        self.0.read_exact(&mut head).unwrap();
        let mut size = head[1] as usize;
        if size == 126 {
            let mut long = [0; 2];
            self.0.read_exact(&mut long).unwrap();
            size = u16::from_be_bytes(long) as usize;
        }
        let mut data = vec![0; size];
        self.0.read_exact(&mut data).unwrap();
        (head[0], data)
    }

    fn message(&mut self) -> Json {
        let (first, data) = self.next();
        assert_eq!(first, 0x81);
        parse(&data).unwrap()
    }

    /// Subscribes, and returns the name of the subscription.
    fn subscribe(&mut self, parameters: &str) -> String {
        self.send(0x81, request("eth_subscribe", parameters).as_bytes());
        let answer = self.message();
        String::from(at(&answer, &["result"]).text().unwrap())
    }

    /// The next news, which has to be for this subscription.
    fn news(&mut self, subscription: &str) -> Json {
        let message = self.message();
        assert_eq!(at(&message, &["method"]).text(), Some("eth_subscription"));
        let name = at(&message, &["params", "subscription"]).text();
        assert_eq!(name, Some(subscription), "{}", write(&message));
        at(&message, &["params", "result"]).clone()
    }
}

#[test]
fn tells_users_the_news() {
    let client = Client::start("news");
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let first = String::from(at(&first, &["result", "hash"]).text().unwrap());
    let blocks = client.text("eth_newBlockFilter", "[]");
    let waiting = client.text("eth_newPendingTransactionFilter", "[]");
    let logs = client.text("eth_newFilter", "[{\"fromBlock\":\"0x1\"}]");
    let others = client.text(
        "eth_newFilter",
        &format!("[{{\"address\":\"{SENDER}\",\"topics\":[]}}]"),
    );
    let changes = |filter: &str| {
        let answer = client.user("eth_getFilterChanges", &format!("[\"{filter}\"]"));
        at(&answer, &["result"]).items().to_vec()
    };
    let hashes = |blocks: &[&str]| -> Vec<Json> {
        let text = |block: &&str| Json::Text(String::from(*block));
        blocks.iter().map(text).collect()
    };
    for filter in [&blocks, &waiting, &logs, &others] {
        assert!(changes(filter).is_empty());
    }
    // Nobody can guess the names of the others' filters.
    let number = |filter: &str| u64::from_str_radix(&filter[2..], 16).unwrap();
    for (one, next) in [(&blocks, &waiting), (&waiting, &logs), (&logs, &others)] {
        assert!(number(one).abs_diff(number(next)) > 1 << 20);
    }

    // A page in a browser can't listen, and HTTP has no subscriptions.
    assert_eq!(Socket::open(&client, "Origin: http://a.b\r\n").1, 403);
    let refused = client.user("eth_subscribe", "[\"newHeads\"]");
    assert_eq!(write(at(&refused, &["error", "code"])), "-32601");
    let (mut socket, found) = Socket::open(&client, "");
    assert_eq!(found, 101);
    let new_waiting = socket.subscribe("[\"newPendingTransactions\"]");
    let new_logs = socket.subscribe("[\"logs\",{}]");
    // This one comes at once, and then only when it changes.
    let syncing = socket.subscribe("[\"syncing\"]");
    assert_eq!(socket.news(&syncing), Json::Bool(false));

    // A transfer makes a log since Amsterdam.
    let transfer = client.text("eth_sendRawTransaction", &format!("[\"{}\"]", TRANSFERS[0]));
    assert_eq!(socket.news(&new_waiting).text(), Some(transfer.as_str()));
    // The same once more is no news.
    client.text("eth_sendRawTransaction", &format!("[\"{}\"]", TRANSFERS[0]));
    let one = client.make(&first, 1);
    let other = client.make(&first, 2);
    let (hash, other_hash) = (hash_of(&one), hash_of(&other));
    assert_eq!(status(&client.insert(&one)), "VALID");
    assert_eq!(status(&client.insert(&other)), "VALID");
    assert!(changes(&blocks).is_empty());
    client.choose(&hash, "null");
    let log = socket.news(&new_logs);
    assert_eq!(at(&log, &["blockHash"]).text(), Some(hash.as_str()));
    assert_eq!(
        at(&log, &["transactionHash"]).text(),
        Some(transfer.as_str())
    );
    assert_eq!(at(&log, &["removed"]), &Json::Bool(false));
    assert_eq!(changes(&blocks), hashes(&[&hash]));
    assert_eq!(changes(&waiting), hashes(&[&transfer]));
    assert_eq!(changes(&logs), std::slice::from_ref(&log));
    for filter in [&blocks, &waiting, &logs, &others] {
        assert!(changes(filter).is_empty());
    }
    let found = client.user("eth_getFilterLogs", &format!("[\"{logs}\"]"));
    assert_eq!(at(&found, &["result"]).items(), [log]);

    // A message in two frames, with a ping between them.
    let text = request("eth_unsubscribe", &format!("[\"{new_waiting}\"]"));
    socket.send(0x01, &text.as_bytes()[..20]);
    socket.send(0x89, b"hello");
    socket.send(0x80, &text.as_bytes()[20..]);
    assert_eq!(socket.next(), (0x8a, b"hello".to_vec()));
    assert_eq!(at(&socket.message(), &["result"]), &Json::Bool(true));
    let heads = socket.subscribe("[\"newHeads\"]");
    let wanted = format!("[\"transactionReceipts\",{{\"transactionHashes\":[\"{transfer}\"]}}]");
    let its_receipt = socket.subscribe(&wanted);
    let wanted = format!("[\"transactionReceipts\",{{\"transactionHashes\":[\"{hash}\"]}}]");
    socket.subscribe(&wanted);
    let receipts = socket.subscribe("[\"transactionReceipts\"]");

    // Another block takes the place of the first, with the same transfer.
    client.choose(&other_hash, "null");
    let mut old = socket.news(&new_logs);
    assert_eq!(at(&old, &["blockHash"]).text(), Some(hash.as_str()));
    assert_eq!(at(&old, &["removed"]), &Json::Bool(true));
    let new = socket.news(&new_logs);
    assert_eq!(at(&new, &["blockHash"]).text(), Some(other_hash.as_str()));
    assert_eq!(at(&new, &["removed"]), &Json::Bool(false));
    let head = socket.news(&heads);
    assert_eq!(at(&head, &["hash"]).text(), Some(other_hash.as_str()));
    assert_eq!(at(&head, &["number"]).text(), Some("0x1"));
    let found = client.user("eth_getTransactionReceipt", &format!("[\"{transfer}\"]"));
    let found = [at(&found, &["result"]).clone()];
    assert_eq!(
        at(&found[0], &["blockHash"]).text(),
        Some(other_hash.as_str())
    );
    assert_eq!(socket.news(&its_receipt).items(), found);
    assert_eq!(socket.news(&receipts).items(), found);
    assert_eq!(changes(&logs), [old.clone(), new]);
    assert_eq!(changes(&blocks), hashes(&[&other_hash]));

    let gone = client.user("eth_uninstallFilter", &format!("[\"{logs}\"]"));
    assert_eq!(at(&gone, &["result"]), &Json::Bool(true));
    old = client.user("eth_getFilterChanges", &format!("[\"{logs}\"]"));
    assert_eq!(
        at(&old, &["error", "message"]).text(),
        Some("filter not found")
    );
    socket.send(0x88, &[3, 232]);
    assert_eq!(socket.next(), (0x88, vec![3, 232]));
}

#[test]
fn users_cannot_shut_out_the_consensus_client() {
    let client = Client::start("crowd");
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let first = at(&first, &["result", "hash"]).text().unwrap();
    let mut silent = Vec::new();
    for _ in 0..150 {
        silent.push(TcpStream::connect(&client.rpc).unwrap());
    }
    std::thread::sleep(Duration::from_millis(300));
    let chosen = client.choose(first, "null");
    assert_eq!(status(at(&chosen, &["result", "payloadStatus"])), "VALID");

    // Once they leave, there is room again.
    drop(silent);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(client.text("eth_chainId", "[]"), "0x539");
}

/// The same for those that connect where the consensus client does. They have no token, but
/// they don't have to say so. Some even send the head of a request, a byte now and then.
#[test]
fn whoever_has_no_token_cannot_shut_out_the_consensus_client() {
    let client = Client::start("strangers");
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let first = at(&first, &["result", "hash"]).text().unwrap();
    let mut silent = Vec::new();
    for i in 0..300 {
        let mut stream = TcpStream::connect(&client.engine).unwrap();
        if i % 2 == 0 {
            // The other side may have ended this connection already.
            let _ = stream.write_all(b"POST / HTTP/1.1\r\n");
        }
        silent.push(stream);
    }
    std::thread::sleep(Duration::from_millis(300));
    let start = Instant::now();
    let chosen = client.choose(first, "null");
    assert_eq!(status(at(&chosen, &["result", "payloadStatus"])), "VALID");
    assert!(start.elapsed() < Duration::from_secs(5));
}

/// Users can't manage the node, unless its owner wants that.
#[test]
fn only_the_owner_manages_the_node() {
    let code = |answer: &Json| write(at(answer, &["error", "code"]));
    let closed = Client::start("managed");
    let open = Client::start_with(folder("managed-open"), GENESIS, &["--admin", "on"]);
    for (method, parameters) in [("admin_prune", "[]"), ("admin_addPeer", "[\"enode://00\"]")] {
        assert_eq!(code(&closed.user(method, parameters)), "-32601");
        // In a list and over a WebSocket it is the same.
        let list = format!("[{}]", request(method, parameters));
        let (_, body) = post(&closed.rpc, None, &list);
        assert_eq!(code(&parse(body.as_bytes()).unwrap().items()[0]), "-32601");
        let (mut socket, _) = Socket::open(&closed, "");
        socket.send(0x81, request(method, parameters).as_bytes());
        let (_, answer) = socket.next();
        assert_eq!(code(&parse(&answer).unwrap()), "-32601");
    }
    let is_done = |answer: Json| at(&answer, &["result"]).text() == Some("Disabled");
    assert!(is_done(closed.engine("admin_prune", "[]")));
    assert!(is_done(open.user("admin_prune", "[]")));
}

/// WebSockets can stay for ever, but they don't take all places.
#[test]
fn sockets_cannot_shut_out_users() {
    let client = Client::start("sockets");
    let mut sockets = Vec::new();
    let mut refused = 0;
    for _ in 0..130 {
        let (mut socket, status) = Socket::open(&client, "");
        if status == 503 {
            refused += 1;
            continue;
        }
        assert_eq!(status, 101);
        let wish = request("eth_subscribe", "[\"newHeads\"]");
        socket.send(0x81, wish.as_bytes());
        let (_, answer) = socket.next();
        assert!(parse(&answer).unwrap().get("result").is_some());
        sockets.push(socket);
    }
    assert_eq!((sockets.len(), refused), (96, 34));
    assert_eq!(client.text("eth_chainId", "[]"), "0x539");
    // Once one leaves, there is room again.
    sockets.pop();
    wait_until("there is no room", &|| Socket::open(&client, "").1 == 101);

    // There is only one version of the protocol.
    let old = format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 8\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        client.rpc
    );
    let answer = send_raw(&client, old.as_bytes());
    assert!(answer.starts_with("HTTP/1.1 426 "), "{answer}");
    assert!(answer.contains("sec-websocket-version: 13\r\n"), "{answer}");
}

/// Sends some bytes to the users' address, and returns all that comes back.
fn send_raw(client: &Client, bytes: &[u8]) -> String {
    let mut stream = TcpStream::connect(&client.rpc).unwrap();
    // The client may end the connection before it has read all.
    let _ = stream.write_all(bytes);
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    String::from_utf8(answer).unwrap()
}

#[test]
fn reads_all_forms_of_a_body() {
    let client = Client::start("bodies");
    let head = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n";
    let call = request("eth_chainId", "[]");
    let whole = format!("{head}Content-Length: {}\r\n\r\n{call}", call.len());
    let mut chunks = format!("{head}Transfer-Encoding: chunked\r\n\r\n");
    for part in call.as_bytes().chunks(7) {
        let part = std::str::from_utf8(part).unwrap();
        chunks.push_str(&format!("{:x};a=b\r\n{part}\r\n", part.len()));
    }
    chunks.push_str("0\r\nMore: 1\r\n\r\n");
    // All of these come at once, and each has its own answer.
    let answers = send_raw(
        &client,
        [&whole[..], &chunks, &whole, &chunks].concat().as_bytes(),
    );
    assert_eq!(answers.matches("HTTP/1.1 200 ").count(), 4, "{answers}");
    assert_eq!(answers.matches("\"0x539\"").count(), 4, "{answers}");
    // Or byte by byte.
    let mut stream = TcpStream::connect(&client.rpc).unwrap();
    stream.set_nodelay(true).unwrap();
    for byte in chunks.as_bytes() {
        stream.write_all(&[*byte]).unwrap();
        std::thread::sleep(Duration::from_micros(200));
    }
    let mut start = [0; 12];
    stream.read_exact(&mut start).unwrap();
    assert_eq!(&start, b"HTTP/1.1 200");

    // What some other program could read in another way has no answer, and nothing after it does.
    for line in [
        "Content-Length : 5",
        "Content-Length: +5",
        " Content-Length: 5",
        "Content-Length: 5\nA: b",
        "Transfer-Encoding: chunked\r\nContent-Length: 5",
        "Transfer-Encoding: chunked, chunked",
        "Host: localhost",
    ] {
        let text = format!("{head}{line}\r\n\r\n0\r\n\r\n{whole}");
        assert_eq!(send_raw(&client, text.as_bytes()), "", "{line}");
    }
    // The body of this isn't the next request.
    let text = format!(
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{whole}",
        whole.len()
    );
    let answer = send_raw(&client, text.as_bytes());
    assert_eq!(answer.matches("HTTP/1.1 ").count(), 1, "{answer}");
}

/// Many small parts take little more time than one large one.
#[test]
fn small_parts_are_little_work() {
    let client = Client::start("parts");
    let text = format!("[{}1]", "0,".repeat(500_000));
    let mut body = String::from(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
    );
    for byte in text.chars() {
        body.push_str("1\r\n");
        body.push(byte);
        body.push_str("\r\n");
    }
    body.push_str("0\r\n\r\n");
    let start = Instant::now();
    let answer = send_raw(&client, body.as_bytes());
    let time = start.elapsed();
    assert!(time < Duration::from_secs(4), "{time:?}");
    // There are more values than a user has a use for.
    assert!(answer.contains("too many values"), "{answer}");

    let (mut socket, status) = Socket::open(&client, "");
    assert_eq!(status, 101);
    // These are answers to pings that never were.
    let frames = [0x8a, 0x80, 1, 2, 3, 4].repeat(3_000_000);
    let start = Instant::now();
    socket.0.write_all(&frames).unwrap();
    socket.send(0x81, request("eth_chainId", "[]").as_bytes());
    let answer = socket.message();
    let time = start.elapsed();
    assert_eq!(at(&answer, &["result"]).text(), Some("0x539"));
    assert!(time < Duration::from_secs(3), "{time:?}");
}

/// A list of requests ends early if whoever has sent it hangs up, since nobody reads the answers.
#[test]
fn lists_end_with_their_connection() {
    let mut client = Client::start("lists");
    let list = |last: &str| {
        let mut all = vec![request("eth_call", "[{\"data\":\"0x5b5f56\"}]"); 40];
        all.push(request("eth_sendRawTransaction", &format!("[\"{last}\"]")));
        format!("[{}]", all.join(","))
    };
    let body = list(TRANSFERS[0]);
    let mut stream = TcpStream::connect(&client.rpc).unwrap();
    let head = format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n",
        client.rpc,
        body.len()
    );
    stream
        .write_all(format!("{head}{body}").as_bytes())
        .unwrap();
    drop(stream);
    // This one is as long and began later.
    let (_, body) = post(&client.rpc, None, &list(TRANSFERS[1]));
    let answers = parse(body.as_bytes()).unwrap();
    assert_eq!(answers.items().len(), 41);
    let is_there = |raw: &str| {
        let hash = to_hex(&keccak256(&hex(raw).unwrap()));
        let found = client.user("eth_getTransactionByHash", &format!("[\"{hash}\"]"));
        at(&found, &["result"]) != &Json::Null
    };
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        (is_there(TRANSFERS[0]), is_there(TRANSFERS[1])),
        (false, true)
    );
    client.stop();
}

/// The most memory that a process has had so far, in megabytes, if the system says that.
fn most_memory(process: u32) -> Option<u64> {
    let all = std::fs::read_to_string(format!("/proc/{process}/status")).ok()?;
    let line = all.lines().find(|line| line.starts_with("VmHWM:"))?;
    let size: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(size / 1024)
}

/// Many users ask at once for what takes the most time and memory. The consensus client gives up
/// on some answers after a second.
#[test]
fn expensive_questions_leave_room_for_the_consensus_client() {
    let mut client = Client::start("expensive");
    // 40 million rounds of the contract at 9, a loop without end, and one that returns 100 kB.
    let rounds = "{\"data\":\"0x6302625a0060e01b5f5260405f60d55f60095afa00\"}";
    let endless = "{\"data\":\"0x5b5f56\"}";
    let returns = "{\"gas\":\"0xf000\",\"data\":\"0x620186a05ffd\"}";
    let returns = vec![returns; 800].join(",");
    let simulation = |calls: &str| format!("[{{\"blockStateCalls\":[{{\"calls\":[{calls}]}}]}}]");
    let questions = [
        request("eth_simulateV1", &simulation(rounds)),
        request("debug_traceCall", &format!("[{rounds},\"latest\"]")),
        request("trace_call", &format!("[{rounds},[\"trace\"]]")),
        request("eth_call", &format!("[{rounds}]")),
        request("eth_fillTransaction", &format!("[{rounds}]")),
        request("eth_simulateV1", &simulation(&returns)),
        request("debug_traceCall", &format!("[{endless},\"latest\"]")),
        request(
            "trace_call",
            &format!("[{endless},[\"trace\",\"vmTrace\"]]"),
        ),
    ];
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let mut parent = String::from(at(&first, &["result", "hash"]).text().unwrap());
    let is_over = std::sync::atomic::AtomicBool::new(false);
    let (mut worst, mut memory) = (Duration::ZERO, None);
    std::thread::scope(|scope| {
        for i in 0..48 {
            let (address, questions, is_over) = (client.rpc.clone(), &questions, &is_over);
            scope.spawn(move || {
                let mut turn = i;
                while !is_over.load(Ordering::SeqCst) {
                    let body = &questions[turn % questions.len()];
                    let text = format!(
                        "POST / HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\
                         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    // The client ends before the last of them has an answer.
                    if let Ok(mut stream) = TcpStream::connect(&address) {
                        let _ = stream.write_all(text.as_bytes());
                        let _ = stream.read_to_end(&mut Vec::new());
                    }
                    turn += 1;
                }
            });
        }
        std::thread::sleep(Duration::from_millis(500));
        let start = Instant::now();
        let mut slot = 1;
        while start.elapsed() < Duration::from_secs(9) {
            // Each of these is a few requests.
            let step = Instant::now();
            let made = client.make(&parent, slot);
            worst = std::cmp::max(worst, step.elapsed());
            let step = Instant::now();
            assert_eq!(status(&client.insert(&made)), "VALID");
            parent = hash_of(&made);
            client.choose(&parent, "null");
            worst = std::cmp::max(worst, step.elapsed());
            slot += 1;
            // Each request stops the calls, which need some time to use much memory.
            std::thread::sleep(Duration::from_millis(1500));
        }
        is_over.store(true, Ordering::SeqCst);
        memory = most_memory(client.process.id());
        client.stop();
    });
    println!("{worst:?}, {memory:?} MB");
    assert!(worst < Duration::from_secs(1), "{worst:?}");
    assert!(memory.is_none_or(|size| size < 1024), "{memory:?} MB");
}
