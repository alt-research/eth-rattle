// An execution client. A consensus client beside it hands over the blocks:
//
//     client --genesis GENESIS.json --data FOLDER [--jwt FILE]
//            [--engine ADDRESS:PORT] [--rpc ADDRESS:PORT] [--import CHAIN.rlp]
//
// The last file has encoded blocks one after another, as geth's `export` writes
// them. The client runs them first, and starts with the last one.
//
// It has no peers of its own, so it knows only what the consensus client tells
// it and what users send to it.

mod http;
mod token;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::Connection;
use json::{Json, to_hex};
use node::{Node, Status};

/// At one address. Those of users don't take any from the consensus layer.
const MOST_CONNECTIONS: usize = 128;
/// For how many seconds a connection may stay silent.
const PATIENCE: u64 = 120;
/// The longest body of a request: of the consensus layer, and of users.
const MOST_BYTES: [usize; 2] = [256_000_000, 4_000_000];

struct Options {
    genesis: String,
    data: String,
    jwt: String,
    engine: String,
    rpc: String,
    import: String,
}

/// What all connections use.
struct Shared {
    node: Mutex<Node>,
    /// Only one user at a time waits for the node, so that the consensus layer
    /// never waits for more than one of their requests.
    users: Mutex<()>,
    secret: Vec<u8>,
}

impl Shared {
    fn node(&self) -> MutexGuard<'_, Node> {
        match self.node.lock() {
            Ok(node) => node,
            // Another thread has died with the node half changed.
            Err(_) => std::process::exit(1),
        }
    }
}

fn now() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(time) => time.as_secs(),
        Err(_) => 0,
    }
}

fn tell(lines: &[String]) {
    for line in lines {
        println!("{} {line}", now());
    }
}

/// Answers the requests on a connection until it ends.
fn serve(shared: &Shared, stream: TcpStream, is_engine: bool) -> std::io::Result<()> {
    let patience = Some(Duration::from_secs(PATIENCE));
    stream.set_read_timeout(patience)?;
    stream.set_write_timeout(patience)?;
    stream.set_nodelay(true)?;
    let mut connection = Connection::new(stream);
    while let Some(head) = connection.head()? {
        // Nobody can send a long body without the token.
        if is_engine {
            let is_valid = match &head.token {
                Some(token) => token::is_valid(token, &shared.secret, now()),
                None => false,
            };
            if !is_valid {
                return connection.answer("401 Unauthorized", "text/plain", b"no token", false);
            }
        }
        if !head.is_post {
            return connection.answer("405 Method Not Allowed", "text/plain", b"", false);
        }
        // Web pages can't send this type to another site without asking.
        if !head.is_json {
            let status = "415 Unsupported Media Type";
            return connection.answer(status, "text/plain", b"", false);
        }
        let most = if is_engine {
            MOST_BYTES[0]
        } else {
            MOST_BYTES[1]
        };
        let body = connection.body(&head, most)?;
        let mut news = Vec::new();
        let answer = match json::parse(&body) {
            Ok(request) => respond(shared, &request, is_engine, &mut news),
            Err(_) => not_json(),
        };
        tell(&news);
        let text = json::write(&answer);
        connection.answer("200 OK", "application/json", text.as_bytes(), head.keeps)?;
        if !head.keeps {
            break;
        }
    }
    Ok(())
}

/// Answers a request or a list of them. Between two of a list others get their
/// turn.
fn respond(shared: &Shared, request: &Json, is_engine: bool, news: &mut Vec<String>) -> Json {
    let mut one = |request: &Json| {
        let turn = if is_engine {
            None
        } else {
            match shared.users.lock() {
                Ok(turn) => Some(turn),
                Err(_) => std::process::exit(1),
            }
        };
        let answer = node::respond(&mut shared.node(), request, is_engine, news);
        drop(turn);
        answer
    };
    match request {
        Json::List(requests) if !requests.is_empty() && requests.len() <= node::MOST_IN_BATCH => {
            let mut out = Vec::with_capacity(requests.len());
            for request in requests {
                out.push(one(request));
            }
            Json::List(out)
        }
        _ => one(request),
    }
}

fn not_json() -> Json {
    let error = vec![
        (String::from("code"), Json::Number(String::from("-32700"))),
        (
            String::from("message"),
            Json::Text(String::from("not valid JSON")),
        ),
    ];
    Json::Object(vec![
        (String::from("jsonrpc"), Json::Text(String::from("2.0"))),
        (String::from("id"), Json::Null),
        (String::from("error"), Json::Object(error)),
    ])
}

/// Takes connections for ever, each on its own thread.
fn listen(shared: Arc<Shared>, listener: TcpListener, is_engine: bool) {
    let connections = Arc::new(AtomicUsize::new(0));
    loop {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if connections.fetch_add(1, Ordering::SeqCst) >= MOST_CONNECTIONS {
            connections.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let shared = Arc::clone(&shared);
        let connections = Arc::clone(&connections);
        thread::spawn(move || {
            // A client that leaves in the middle is no problem of the node.
            let _ = serve(&shared, stream, is_engine);
            connections.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// Runs blocks whose parents have come after them, and saves the state now and
/// then.
fn work(shared: &Shared) {
    loop {
        let done = shared.node().step();
        match done {
            Some((number, hash, status)) => {
                let line = match status {
                    Status::Valid => String::from("is valid"),
                    Status::Waiting => String::from("waits for those before it"),
                    Status::Invalid { reason, .. } => format!("is invalid: {reason}"),
                    Status::Failed(problem) => problem,
                };
                tell(&[format!("block {number} {} {line}", to_hex(&hash[..4]))]);
                // The others get their turn.
                thread::sleep(Duration::from_millis(1));
            }
            None => {
                let saved = shared.node().save();
                match saved {
                    Ok(true) => tell(&[String::from("saved the state")]),
                    Ok(false) => (),
                    Err(problem) => tell(&[problem]),
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

fn options(arguments: &[String]) -> Option<Options> {
    let mut options = Options {
        genesis: String::new(),
        data: String::new(),
        jwt: String::new(),
        engine: String::from("127.0.0.1:8551"),
        rpc: String::from("127.0.0.1:8545"),
        import: String::new(),
    };
    let mut i = 1;
    while i < arguments.len() {
        let value = arguments.get(i + 1)?.clone();
        match arguments[i].as_str() {
            "--genesis" => options.genesis = value,
            "--data" => options.data = value,
            "--jwt" => options.jwt = value,
            "--engine" => options.engine = value,
            "--rpc" => options.rpc = value,
            "--import" => options.import = value,
            _ => return None,
        }
        i += 2;
    }
    if options.genesis.is_empty() || options.data.is_empty() {
        return None;
    }
    if options.jwt.is_empty() {
        options.jwt = format!("{}/jwt.hex", options.data);
    }
    Some(options)
}

/// The secret in a file. If there is no such file, makes one.
fn secret(path: &str) -> Result<Vec<u8>, String> {
    let fail = |error: std::io::Error| format!("{path}: {error}");
    if !std::fs::exists(path).map_err(fail)? {
        let mut secret = [0u8; 32];
        let mut random = std::fs::File::open("/dev/urandom").map_err(fail)?;
        random.read_exact(&mut secret).map_err(fail)?;
        write_private(path, to_hex(&secret).as_bytes()).map_err(fail)?;
    }
    let text = std::fs::read(path).map_err(fail)?;
    let text = std::str::from_utf8(&text).unwrap_or("").trim();
    match json::hex(text) {
        Some(secret) if secret.len() == 32 => Ok(secret),
        _ => Err(format!("{path}: this has to be 32 bytes in hexadecimal")),
    }
}

/// Writes a new file that only its owner can read.
fn write_private(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)
}

fn run(options: &Options) -> Result<(), String> {
    let path = &options.genesis;
    let text = std::fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    let file = json::parse(&text)
        .map_err(|error| format!("{path}: not valid JSON at byte {}", error.0))?;
    let (config, first) = genesis::read(&file).map_err(|error| format!("{path}: {error}"))?;
    tell(&[format!(
        "chain {}, first block {}",
        config.chain_id,
        to_hex(&first.header.hash)
    )]);

    let (mut node, order) = Node::open(config, first, &options.data)?;
    let secret = secret(&options.jwt)?;
    let mut count = 0;
    for hash in &order {
        if node.restore(hash)? {
            count += 1;
            if count % 1000 == 0 {
                tell(&[format!("has run {count} blocks from the disk")]);
            }
        }
    }
    if !options.import.is_empty() {
        let path = &options.import;
        let bytes = std::fs::read(path).map_err(|error| format!("{path}: {error}"))?;
        let count = node
            .import(&bytes)
            .map_err(|error| format!("{path}: {error}"))?;
        tell(&[format!("{path} has {count} valid blocks")]);
    }
    let head = node.head_header();
    tell(&[format!(
        "starts at block {} {}",
        head.number,
        to_hex(&head.hash)
    )]);

    let bind = |address: &String| {
        TcpListener::bind(address.as_str()).map_err(|error| format!("{address}: {error}"))
    };
    let engine = bind(&options.engine)?;
    let rpc = bind(&options.rpc)?;
    tell(&[format!(
        "the consensus client can connect to {}, and users to {}",
        options.engine, options.rpc
    )]);
    let shared = Arc::new(Shared {
        node: Mutex::new(node),
        users: Mutex::new(()),
        secret,
    });
    let other = Arc::clone(&shared);
    thread::spawn(move || listen(other, engine, true));
    let other = Arc::clone(&shared);
    thread::spawn(move || listen(other, rpc, false));
    work(&shared);
    Ok(())
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let options = match options(&arguments) {
        Some(options) => options,
        None => {
            eprintln!(
                "usage: client --genesis GENESIS.json --data FOLDER [--jwt FILE]\n\
                 \x20             [--engine ADDRESS:PORT] [--rpc ADDRESS:PORT]\n\
                 \x20             [--import CHAIN.rlp]"
            );
            std::process::exit(2);
        }
    };
    if let Err(error) = run(&options) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
