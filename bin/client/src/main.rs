// An execution client. A consensus client beside it hands over the blocks:
//
//     client --genesis GENESIS.json --data FOLDER [--jwt FILE]
//            [--engine ADDRESS:PORT] [--rpc ADDRESS:PORT]
//            [--listen ADDRESS:PORT] [--public ADDRESS] [--peers ENODE,...]
//            [--import CHAIN.rlp] [--sync full|snap] [--history BLOCKS]
//            [--testing on|off] [--combine SIGNATURES] [--flat auto|on|off]
//            [--proof-sidecar PATH --proof-backend metal|cuda]
//
// The last file has encoded blocks one after another, as geth's `export` writes
// them. The client runs them first, and starts with the last one.
//
// With `--listen` or `--peers` it also connects to other execution clients, and
// gets the blocks from them that the consensus client wants and it doesn't have.
// With both, it starts from those peers to find more. If others reach it at another
// address than the one where it listens, `--public` tells them.
//
// With `--sync snap`, a new node gets the state after a recent block from them, and runs
// only the blocks after it. It also gets all blocks before that one, or with `--history`
// only so many of them.
//
// With `--flat on`, the client also keeps the accounts and slots of recent states in a flat
// file, where it finds each with one read. It makes that file when it starts for the first
// time with this, which can take hours for a large state, and does its work meanwhile. With
// `--flat auto` it does so only if the state is large, since a small one is in memory anyway.
//
// With `--testing on`, users can make any block the head, which only a network for tests
// should allow.
//
// With `--combine`, blocks that the client makes get one proof for all their signatures of
// leanSPHINCS, from so many on (EIP-8288). Only a test network whose genesis file has
// `eip8288` allows such blocks. CPU proving is the default. Enabling a sidecar
// sends accepted claims and signatures to its upstream, even before inclusion.

mod announced;
mod discovery;
mod discovery5;
mod door;
mod http;
mod lists;
mod network;
mod revision3;
mod serve;
mod socket;
mod sync;
mod token;

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chain::Config;
use discovery::Discovery;
use door::{Door, Guest, Outbox};
use engine::{Readers, Underway};
use http::Connection;
use json::{Json, to_hex};
use lists::Finder;
use network::{Contact, Network};
use node::{
    Copier, DiskView, Filler, Flat, FlatPlace, Node, Quick, Reply, Round, Save, Status,
    Subscriptions,
};
use p2p::discovery::{Found, Place};
use p2p::lists::ListName;
use p2p::{Key, Random};
use socket::{Look, Socket};
use threads::Bell;
use threads::processors;

/// For how many milliseconds `eth_sendRawTransactionSync` waits if nothing else is wanted,
/// and at most.
const SENDING_TIME: u64 = 20_000;
const MOST_SENDING_TIME: u64 = 60_000;
/// How often to ask the node the same, if it has to stop for the consensus layer.
const MOST_TRIES: usize = 10;
/// For how many seconds a connection may stay silent.
const PATIENCE: u64 = 120;
/// The same for one to the consensus layer's address that hasn't shown the token yet.
const FIRST_PATIENCE: u64 = 10;
/// For how many milliseconds the consensus client waits for a block that is being made. Then
/// it gets one without transactions, as it gives up after a second.
const BUILD_TIME: u64 = 800;
/// After how many seconds there is a new table if that has failed.
const TIDY_AGAIN: u64 = 60;
/// The longest body of a request: of the consensus layer, and of users.
const MOST_BYTES: [usize; 2] = [256_000_000, 4_000_000];
/// How many values of JSON there can be in a request of a user, which is twice as many as the
/// changes to the state that a call can have.
const MOST_VALUES: usize = 200_000;
/// How long the answers to a list of requests can get before there are no more.
const MOST_ANSWERED: usize = 256_000_000;
/// How long blocks wait for requests, in milliseconds.
const MOST_WAIT: u64 = 50;
/// How long the thread that rehearses may sleep although it knows when there is more to do.
const MOST_REST: u64 = 50;
/// How many nodes from before the last start are asked for others.
const MOST_FIRST: usize = 32;
/// How many threads copy the state, and how many seconds after a failure they try again.
const COPY_THREADS: usize = 8;
/// From how many bytes of tries on, `--flat auto` means a flat state. Smaller ones are in
/// memory after a while, where they are as fast.
const LARGE_STATE: u64 = 16 << 30;
/// How many threads read the tries to make a flat state.
const FILL_THREADS: usize = 16;
const COPY_AGAIN: u64 = 3600;

/// Whether there should be a flat state.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wish {
    Off,
    /// If the state is large.
    Auto,
    On,
}

struct Options {
    genesis: String,
    data: String,
    jwt: String,
    engine: String,
    rpc: String,
    import: String,
    /// Where other nodes can connect to this one, or nothing.
    listen: String,
    /// Where others can reach it, if that is somewhere else.
    public: String,
    /// The names of other nodes.
    peers: String,
    /// The names of this machine that users may ask for, besides its addresses.
    hosts: String,
    /// Whether a new node gets a state from others.
    is_snap: bool,
    /// Whether users may make blocks as they like.
    is_for_tests: bool,
    flat: Wish,
    /// How many blocks before that state it gets.
    history: usize,
    combine_from: Option<usize>,
    sidecar: Option<String>,
    backend: Option<u32>,
}

/// What all connections use.
struct Shared {
    node: Mutex<Node>,
    /// How many threads wait for the node, without those that run many blocks.
    waiting: AtomicUsize,
    /// How many requests of the consensus layer wait for the node. What users ask stops for
    /// them.
    urgent: Arc<AtomicUsize>,
    /// How many of them are being answered. Calls that run beside the node stop for them too.
    busy: Arc<AtomicUsize>,
    /// Only one user at a time waits for the node, so that the consensus layer
    /// never waits for more than one of their requests.
    users: Mutex<()>,
    /// Whoever does the part of an answer that needs no node has one of these. There are fewer
    /// than processors, so that some are always free for the blocks.
    writers: Vec<Mutex<()>>,
    /// How many have waited for one.
    waited: AtomicUsize,
    /// Whoever makes an answer that can take hundreds of megabytes. There is only one at a time.
    large: Mutex<()>,
    outbox: Outbox,
    secret: Vec<u8>,
    /// They read what the consensus layer sends, while others have the node.
    readers: Readers,
    quick: Arc<Quick>,
    /// Rings when there may be a block to make, or something to rehearse.
    combiner: std::sync::OnceLock<thread::Thread>,
    bell: Arc<Bell>,
    config: Config,
    /// What users may call this machine.
    names: Vec<String>,
}

impl Shared {
    /// Waits until no other user has a turn.
    fn turn(&self) -> MutexGuard<'_, ()> {
        match self.users.lock() {
            Ok(turn) => turn,
            Err(_) => std::process::exit(1),
        }
    }

    /// Waits for one of these places.
    fn place<'a>(&self, places: &'a [Mutex<()>]) -> Option<MutexGuard<'a, ()>> {
        for place in places {
            if let Ok(place) = place.try_lock() {
                return Some(place);
            }
        }
        let index = self.waited.fetch_add(1, Ordering::Relaxed) % places.len();
        places[index].lock().ok()
    }

    /// Does the rest of an answer. If that had to stop for the consensus layer, this fails with
    /// what to say if nobody asks again.
    fn finish(&self, reply: Reply) -> Result<Json, Json> {
        if let Reply::Ready(answer) = reply {
            return Ok(answer);
        }
        let _place = self.place(&self.writers);
        reply.finish()
    }

    /// Answers a user's request that is no list.
    fn answer(&self, request: &Json, mut subscriptions: Option<&mut Subscriptions>) -> Json {
        if let Some(answer) = self.quick.answer(request) {
            return answer;
        }
        let _alone = match node::is_large(request) {
            true => self.large.lock().ok(),
            false => None,
        };
        // A call has the state from its start on, so it waits for a place before that. Some are
        // left for answers that never take long.
        let place = match node::is_call(request) {
            true => self.place(&self.writers[self.writers.len() / 4..]),
            false => None,
        };
        let mut tries = 1;
        loop {
            // While the consensus layer waits for something, a call would stop at once, and it has no
            // reason to try that again and again.
            let quick = match self.busy.load(Ordering::SeqCst) {
                0 => self.quick.begin(request),
                _ => None,
            };
            let (reply, has_stopped) = match quick {
                Some(reply) => (reply, false),
                None => {
                    let _turn = self.turn();
                    self.wait_for_urgent();
                    let mut node = self.node();
                    let reply = node::begin(&mut node, request, subscriptions.as_deref_mut());
                    (reply, node.has_stopped)
                }
            };
            let answer = match (has_stopped, &place) {
                (true, _) => reply.finish().and_then(Err),
                (false, Some(_)) => reply.finish(),
                (false, None) => self.finish(reply),
            };
            match answer {
                Ok(answer) => return answer,
                Err(answer) if tries == MOST_TRIES => return answer,
                Err(_) => tries += 1,
            }
        }
    }

    /// The node, for the consensus layer.
    fn urgent_node(&self) -> MutexGuard<'_, Node> {
        self.urgent.fetch_add(1, Ordering::SeqCst);
        let node = self.node();
        self.urgent.fetch_sub(1, Ordering::SeqCst);
        node
    }

    /// Waits until the consensus layer has what it wants.
    fn wait_for_urgent(&self) {
        while self.urgent.load(Ordering::SeqCst) > 0 {
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn node(&self) -> MutexGuard<'_, Node> {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let node = self.take();
        self.waiting.fetch_sub(1, Ordering::SeqCst);
        node
    }

    /// The node for a thread that takes it again and again. Such a thread would mostly
    /// get it back before those that wait for it wake up, so it lets them go first.
    fn node_after_others(&self) -> MutexGuard<'_, Node> {
        let start = Instant::now();
        while self.waiting.load(Ordering::SeqCst) > 0 {
            // There may be new ones all the time.
            if start.elapsed().as_millis() as u64 >= MOST_WAIT {
                break;
            }
            thread::sleep(Duration::from_micros(50));
        }
        let node = self.take();
        self.quick.take_back();
        node
    }

    /// The node for a thread that needs the state's files for itself.
    fn node_when_saved(&self) -> MutexGuard<'_, Node> {
        loop {
            let node = self.node_after_others();
            if !node.is_saving() {
                return node;
            }
            drop(node);
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn take(&self) -> MutexGuard<'_, Node> {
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
        // If the disk with the log is full, the node still has to go on.
        let _ = writeln!(std::io::stdout(), "{} {line}", now());
    }
}

/// Answers the requests on a connection until it ends.
fn serve(shared: &Shared, guest: &Guest, is_engine: bool) -> std::io::Result<()> {
    let patience = Some(Duration::from_secs(PATIENCE));
    let stream = &guest.stream;
    // Whoever has no token shouldn't keep the consensus client's places.
    let mut is_trusted = !is_engine;
    stream.set_read_timeout(match is_trusted {
        true => patience,
        false => Some(Duration::from_secs(FIRST_PATIENCE)),
    })?;
    stream.set_write_timeout(patience)?;
    stream.set_nodelay(true)?;
    let mut connection = Connection::new(Arc::clone(stream));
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
            if !is_trusted {
                is_trusted = true;
                stream.set_read_timeout(patience)?;
                // Nobody else can take this place from now on.
                guest.stay();
            }
        }
        if let (Some(host), false) = (&head.host, is_engine) {
            if !http::is_own_name(host, &shared.names) {
                let message = b"this host isn't in --hosts";
                return connection.answer("403 Forbidden", "text/plain", message, false);
            }
        }
        if let (Some(key), false) = (&head.socket, is_engine) {
            // Browsers let every page do this, so nobody has asked the user.
            if head.is_from_page {
                return connection.answer("403 Forbidden", "text/plain", b"", false);
            }
            guest.stay();
            let (stream, buffer) = connection.into_parts();
            return talk(shared, Socket::start(stream, buffer, key)?);
        }
        if head.wants_metrics && !is_engine {
            let turn = shared.turn();
            shared.wait_for_urgent();
            let text = node::metrics(&shared.node());
            drop(turn);
            let kind = "text/plain; version=0.0.4";
            // Nobody reads its body, which isn't the next request.
            let keeps = head.keeps && !head.has_body();
            connection.answer("200 OK", kind, text.as_bytes(), keeps)?;
            if !keeps {
                break;
            }
            guest.wait();
            continue;
        }
        if !head.is_post {
            return connection.answer("405 Method Not Allowed", "text/plain", b"", false);
        }
        // Web pages can't send this type to another site without asking.
        if !head.is_json {
            let status = "415 Unsupported Media Type";
            return connection.answer(status, "text/plain", b"", false);
        }
        let (most, most_values) = match is_engine {
            true => (MOST_BYTES[0], usize::MAX),
            false => (MOST_BYTES[1], MOST_VALUES),
        };
        let body = connection.body(&head, most)?;
        guest.stay();
        let mut news = Vec::new();
        let answer = match json::parse_short(&body, most_values) {
            Ok(request) => {
                let request = Arc::new(request);
                let payload = match is_engine {
                    true => shared.readers.read(&shared.config, &request),
                    false => None,
                };
                respond(shared, &request, is_engine, payload, None, &mut news)
            }
            Err(_) => problem("-32700", "not valid JSON, or too many values"),
        };
        drop(body);
        tell(&news);
        let (text, held) = match is_engine {
            true => (json::write(&answer), None),
            false => {
                let (text, held) = shared.outbox.write(answer);
                (text, Some(held))
            }
        };
        connection.answer("200 OK", "application/json", text.as_bytes(), head.keeps)?;
        drop(held);
        if !head.keeps {
            break;
        }
        if !is_engine {
            guest.wait();
        }
    }
    Ok(())
}

/// Answers the requests that come over a WebSocket, and sends the news that the user has
/// subscribed to, until it ends.
fn talk(shared: &Shared, mut socket: Socket) -> std::io::Result<()> {
    let mut subscriptions = Subscriptions::default();
    loop {
        match socket.look(MOST_BYTES[1])? {
            Look::End => return Ok(()),
            Look::Nothing => (),
            Look::Message(message) => {
                let answer = match json::parse_short(&message, MOST_VALUES) {
                    Ok(request) => {
                        let mut news = Vec::new();
                        let subscriptions = Some(&mut subscriptions);
                        respond(shared, &request, false, None, subscriptions, &mut news)
                    }
                    Err(_) => problem("-32700", "not valid JSON, or too many values"),
                };
                let (text, _held) = shared.outbox.write(answer);
                socket.send(&text)?;
            }
        }
        if subscriptions.is_empty() {
            continue;
        }
        let turn = shared.turn();
        shared.wait_for_urgent();
        let news = subscriptions.news(&mut shared.node());
        drop(turn);
        match news {
            Some(news) => {
                for message in &news {
                    socket.send(&json::write(message))?;
                }
            }
            // It is too slow for what happens.
            None => return Ok(()),
        }
    }
}

/// Answers a request or a list of them. Between two of a list others get their
/// turn. `ahead` is what has been read of a payload.
fn respond(
    shared: &Shared,
    request: &Json,
    is_engine: bool,
    mut payload: Option<Underway>,
    mut subscriptions: Option<&mut Subscriptions>,
    news: &mut Vec<String>,
) -> Json {
    let mut one = |request: &Json| {
        if is_engine {
            wait_for_build(shared, request);
            let payload = payload.take();
            shared.busy.fetch_add(1, Ordering::SeqCst);
            let mut node = shared.urgent_node();
            let reply = node::respond_to_consensus(&mut node, request, payload, news);
            drop(node);
            shared.busy.fetch_sub(1, Ordering::SeqCst);
            return reply.finish().unwrap_or_else(|answer| answer);
        }
        if request.get("method").and_then(Json::text) == Some("eth_sendRawTransactionSync") {
            return send_and_wait(shared, request);
        }
        shared.answer(request, subscriptions.as_deref_mut())
    };
    match request {
        Json::List(requests) if !requests.is_empty() && requests.len() <= node::MOST_IN_BATCH => {
            let mut out = Vec::with_capacity(requests.len());
            let mut size = 0;
            for request in requests {
                if size > MOST_ANSWERED {
                    return problem("-32003", "the answers are too long together");
                }
                // As text they take less memory.
                let text = json::write(&one(request));
                size += text.len();
                out.push(Json::Written(Arc::new(text)));
            }
            Json::List(out)
        }
        _ => one(request),
    }
}

/// If a request is for a block that isn't ready, waits for that a little.
fn wait_for_build(shared: &Shared, request: &Json) {
    let method = request.get("method").and_then(Json::text).unwrap_or("");
    if !method.starts_with("engine_getPayloadV") {
        return;
    }
    let first = request
        .get("params")
        .and_then(|given| given.items().first().cloned());
    let id = match first.as_ref().and_then(Json::bytes) {
        Some(id) => id,
        None => return,
    };
    let start = Instant::now();
    while start.elapsed().as_millis() < BUILD_TIME as u128 && shared.node().is_building(&id) {
        thread::sleep(Duration::from_millis(2));
    }
}

/// Sends a transaction, and waits until it is in a block or the time is over. From EIP-7966.
fn send_and_wait(shared: &Shared, request: &Json) -> Json {
    let id = request.get("id").unwrap_or(&Json::Null);
    let ask = |method: &str, parameters: Vec<Json>| {
        let request = Json::Object(vec![
            (String::from("id"), id.clone()),
            (String::from("method"), Json::Text(String::from(method))),
            (String::from("params"), Json::List(parameters)),
        ]);
        respond(shared, &request, false, None, None, &mut Vec::new())
    };
    let given = request.get("params").map_or(&[][..], Json::items);
    let wanted = match given.get(1) {
        Some(Json::Number(text)) => text.parse().unwrap_or(0),
        _ => 0,
    };
    let patience = Duration::from_millis(match wanted {
        0 => SENDING_TIME,
        _ => std::cmp::min(wanted, MOST_SENDING_TIME),
    });
    let start = Instant::now();
    let sent = ask(
        "eth_sendRawTransaction",
        given.iter().take(1).cloned().collect(),
    );
    let hash = match sent.get("result") {
        Some(hash) => hash.clone(),
        None => return sent,
    };
    while start.elapsed() < patience {
        let answer = ask("eth_getTransactionReceipt", vec![hash.clone()]);
        if answer.get("result") != Some(&Json::Null) {
            return answer;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let mut answer = problem("4", "the transaction waits, but isn't in a block yet");
    if let Json::Object(members) = &mut answer {
        for (name, value) in members.iter_mut() {
            match value {
                Json::Object(error) => error.push((String::from("data"), hash.clone())),
                _ if name == "id" => *value = id.clone(),
                _ => {}
            }
        }
    }
    answer
}

fn problem(code: &str, message: &str) -> Json {
    let error = vec![
        (String::from("code"), Json::Number(String::from(code))),
        (String::from("message"), Json::Text(String::from(message))),
    ];
    Json::Object(vec![
        (String::from("jsonrpc"), Json::Text(String::from("2.0"))),
        (String::from("id"), Json::Null),
        (String::from("error"), Json::Object(error)),
    ])
}

/// Takes connections for ever, each on its own thread.
fn listen(shared: Arc<Shared>, listener: TcpListener, is_engine: bool) {
    let door = Arc::new(Door::new());
    let pause = Duration::from_millis(50);
    loop {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(_) => {
                thread::sleep(pause);
                continue;
            }
        };
        let guest = match door.enter(stream) {
            Some(guest) => guest,
            None => continue,
        };
        let (shared, own_door, own) = (Arc::clone(&shared), Arc::clone(&door), Arc::clone(&guest));
        let started = thread::Builder::new().spawn(move || {
            // A client that leaves in the middle is no problem of the node.
            let _ = serve(&shared, &own, is_engine);
            own_door.leave(&own);
        });
        // The system may have no more threads for a while.
        if started.is_err() {
            door.leave(&guest);
            thread::sleep(pause);
        }
    }
}

/// Makes the blocks that the consensus client wants, and better ones when there are new
/// transactions, until it fetches them. This doesn't hold the node.
fn make_blocks(shared: &Shared) {
    loop {
        thread::sleep(Duration::from_millis(5));
        let heard = shared.bell.count();
        let (builder, next) = {
            let mut node = shared.node_after_others();
            (node.start_build(), node.next_build())
        };
        if let Some(mut builder) = builder {
            match builder.run() {
                Ok(built) => {
                    shared.node().end_build(&builder, built);
                    if let Some(worker) = shared.combiner.get() {
                        worker.unpark();
                    }
                }
                Err(problem) => {
                    shared.node().counts.failed_builds += 1;
                    tell(&[problem]);
                }
            }
        } else if next.is_none() {
            shared.bell.wait(heard);
        }
    }
}

/// Makes one proof for the signatures of the blocks that `make_blocks` makes (EIP-8288),
/// prioritizing a build over queued pool batches. Proving runs outside the node lock.
fn combine(shared: &Shared, mut sidecar: Option<revision3::Client>) {
    let _ = shared.combiner.set(thread::current());
    loop {
        // Wake immediately on a new build. Keep a timeout for pool work.
        thread::park_timeout(Duration::from_millis(20));
        let (job, batch, parent, height, fork) = {
            let mut node = shared.node_after_others();
            let job = node.start_combine();
            let batch = if job.is_none() {
                node.take_staged()
            } else {
                None
            };
            (
                job,
                batch,
                node.head_header().hash,
                node.head_header().slot_number,
                node.fork() as u32,
            )
        };
        if let Some(client) = &mut sidecar {
            client.observe(parent, fork);
        }
        if let Some(job) = job {
            let pickup = job.ordered().elapsed().as_micros();
            let result = match &mut sidecar {
                Some(client) => job.run_with(client),
                None => job.run(),
            };
            match result {
                Ok(combined) => {
                    let len = combined.proof.len();
                    let proof = to_hex(&hashes::keccak256(&combined.proof));
                    let published = shared.node().end_combine(&job, combined);
                    if sidecar.is_some() {
                        tell(&[format!(
                            "BUILD13 proof={proof} pickup_us={pickup} total_us={} receipt={}",
                            job.ordered().elapsed().as_micros(),
                            u8::from(
                                sidecar
                                    .as_ref()
                                    .and_then(node::ProofProvider::receipt)
                                    .is_some()
                            )
                        )]);
                    }
                    tell(&[format!(
                        "{}, proof {len} bytes verified={proof} published={}",
                        job.description(),
                        published
                            .as_ref()
                            .map(|h| to_hex(h))
                            .unwrap_or_else(|| "no".into())
                    )]);
                }
                Err(reason) => {
                    if let Some(client) = &mut sidecar {
                        client.reset();
                    }
                    tell(&[format!("{} keeping inline: {reason}", job.description())]);
                }
            }
        } else if let Some(client) = &mut sidecar {
            client.advance(batch.as_deref(), height);
        }
    }
}

/// Runs what waits in the pool on the newest state, so that the next block finds in memory what
/// its transactions read. This doesn't hold the node.
fn rehearse(shared: &Shared) {
    loop {
        thread::sleep(Duration::from_millis(10));
        let heard = shared.bell.count();
        let (rehearsal, next) = {
            let mut node = shared.node_after_others();
            (node.start_rehearsal(), node.next_rehearsal())
        };
        if let Some(rehearsal) = rehearsal {
            let rehearsed = rehearsal.run();
            shared.node_after_others().end_rehearsal(rehearsed);
        } else if let Some(next) = next {
            // There may be a new head before that.
            thread::sleep(next.min(Duration::from_millis(MOST_REST)));
        } else {
            shared.bell.wait(heard);
        }
    }
}

/// Tidies up after a block, and makes new tables of what is on the disk when it is time. That
/// takes long if there is much, so it doesn't hold the node.
fn tidy(shared: &Shared) {
    loop {
        thread::sleep(Duration::from_secs(1));
        let mut node = shared.node_after_others();
        node.settle();
        let merge = node.start_merge();
        drop(node);
        if let Some(merge) = merge {
            let result = merge.run();
            let ended = shared.node_when_saved().end_merge(merge, result);
            if let Err(problem) = ended {
                tell(&[problem]);
                thread::sleep(Duration::from_secs(TIDY_AGAIN));
            }
        }
    }
}

/// Copies the states that are still needed to new files when it is time, and goes over to
/// those. Otherwise the old files would grow for ever.
fn copy(shared: &Shared) {
    loop {
        thread::sleep(Duration::from_secs(1));
        let copier = match shared.node_after_others().start_copy() {
            Ok(None) => continue,
            Ok(Some(copier)) => copier,
            Err(problem) => {
                tell(&[problem]);
                thread::sleep(Duration::from_secs(COPY_AGAIN));
                continue;
            }
        };
        tell(&[String::from("copies what is still needed of the state")]);
        let result = copy_to(shared, &copier);
        shared.node_after_others().end_copy();
        if let Err(problem) = result {
            copier.remove();
            tell(&[format!("the old files stay: {problem}")]);
            thread::sleep(Duration::from_secs(COPY_AGAIN));
        }
    }
}

fn copy_to(shared: &Shared, copier: &Copier) -> Result<(), String> {
    loop {
        let start = Instant::now();
        let round = shared.node_when_saved().next_round(copier, COPY_THREADS)?;
        match round {
            Round::Copy(views) => {
                thread::scope(|scope| {
                    for view in &views {
                        scope.spawn(move || copier.work(view));
                    }
                });
                let count = copier.end_round()?;
                let seconds = start.elapsed().as_secs();
                tell(&[format!("has copied {count} parts after {seconds} s more")]);
            }
            Round::Finish(newest) => {
                let nodes = shared.node_after_others().start_moving();
                let mut prepared = copier.prepare(nodes)?;
                copier.finish(&newest)?;
                let mut node = shared.node_after_others();
                let start = Instant::now();
                let old = node.use_copy_apart(copier, &mut prepared)?;
                drop(node);
                let milliseconds = start.elapsed().as_millis();
                drop(prepared);
                old.remove();
                tell(&[format!("uses the new files after {milliseconds} ms")]);
                return Ok(());
            }
        }
    }
}

/// Makes a flat state.
fn make_flat(filler: Filler, views: Vec<DiskView>) {
    tell(&[String::from("makes a flat state")]);
    let flat = Arc::clone(filler.flat());
    let start = Instant::now();
    thread::scope(|scope| {
        for view in views {
            let filler = &filler;
            scope.spawn(move || filler.work(view));
        }
    });
    let (count, read) = (filler.count(), start.elapsed().as_secs());
    match filler.finish() {
        Ok(()) => {
            let seconds = start.elapsed().as_secs();
            tell(&[format!(
                "the flat state has {count} values after {read} + {} s",
                seconds - read
            )]);
        }
        Err(problem) => flat.turn_off(&problem),
    }
}

/// Makes a flat state if there should be one and isn't, and writes to it now and then what has
/// changed. Neither holds the node.
fn fill(shared: &Shared) {
    let mut last: Option<Arc<Flat>> = None;
    loop {
        thread::sleep(Duration::from_secs(1));
        let (flat, filler) = {
            let mut node = shared.node_after_others();
            (node.flat(), node.take_filler(FILL_THREADS))
        };
        let is_other = match (&flat, &last) {
            (Some(flat), Some(last)) => !Arc::ptr_eq(flat, last),
            (flat, _) => flat.is_some(),
        };
        last = flat;
        if let Some((filler, views)) = filler {
            make_flat(filler, views);
        } else if let Some(flat) = last.as_ref().filter(|_| is_other) {
            flat.warm();
        } else if let Some(flat) = last.as_ref().filter(|flat| flat.has_much()) {
            let start = Instant::now();
            // If this fails, then it is off.
            if let Ok(true) = flat.apply() {
                let milliseconds = start.elapsed().as_millis();
                tell(&[format!("wrote the flat state in {milliseconds} ms")]);
            }
        }
    }
}

/// Runs blocks whose parents have come after them.
fn work(shared: &Shared) {
    loop {
        let (done, head) = {
            let mut node = shared.node_after_others();
            (node.step(), node.head)
        };
        match done {
            Some((number, hash, status)) => {
                let line = match status {
                    Status::Valid if hash == head => String::from("is valid, and the head"),
                    Status::Valid => String::from("is valid"),
                    Status::Waiting => String::from("waits for those before it"),
                    Status::Invalid { reason, .. } => format!("is invalid: {reason}"),
                    Status::Failed(problem) => problem,
                };
                // Whoever looks into an invalid one needs the whole hash.
                let is_short = line.starts_with("is valid") || line.starts_with("waits");
                let hash = to_hex(if is_short { &hash[..4] } else { &hash });
                tell(&[format!("block {number} {hash} {line}")]);
            }
            None => thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// Ends the client if a thread dies that it can't do without. Without this, the state would never go
/// to the disk again.
fn needed(work: thread::JoinHandle<()>) {
    thread::spawn(move || {
        if work.join().is_err() {
            std::process::exit(1);
        }
    });
}

/// Saves the state now and then. Others can use the node while the disk works.
fn save(shared: &Shared) {
    loop {
        thread::sleep(Duration::from_millis(100));
        let start = Instant::now();
        let (save, problems) = {
            let mut node = shared.node_after_others();
            (node.start_save(), node.take_problems())
        };
        tell(&problems);
        let ended = match save {
            Ok(None) => continue,
            Ok(Some(save)) => save_apart(shared, save),
            Err(problem) => Err(problem),
        };
        let milliseconds = start.elapsed().as_millis();
        tell(&[match ended {
            Ok(()) => format!("saved the state in {milliseconds} ms"),
            Err(problem) => problem,
        }]);
    }
}

/// The parts of a save that need the node are short, and the rest runs without it: writing the
/// state, finding which nodes in memory are still needed, and dropping the others.
fn save_apart(shared: &Shared, save: Save) -> Result<(), String> {
    let saved = save.run();
    let forget = shared.node_after_others().end_save_apart(saved)?;
    if let Some(forget) = forget {
        let reached = forget.run();
        let old = shared.node_after_others().end_forget(reached)?;
        drop(old);
    }
    threads::release_memory();
    Ok(())
}

fn options(arguments: &[String]) -> Option<Options> {
    let mut options = Options {
        genesis: String::new(),
        data: String::new(),
        jwt: String::new(),
        engine: String::from("127.0.0.1:8551"),
        rpc: String::from("127.0.0.1:8545"),
        import: String::new(),
        listen: String::new(),
        public: String::new(),
        peers: String::new(),
        hosts: String::new(),
        is_snap: false,
        is_for_tests: false,
        flat: Wish::Off,
        history: usize::MAX,
        combine_from: None,
        sidecar: None,
        backend: None,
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
            "--listen" => options.listen = value,
            "--public" => options.public = value,
            "--peers" => options.peers = value,
            "--hosts" => options.hosts = value,
            "--sync" => {
                options.is_snap = match value.as_str() {
                    "full" => false,
                    "snap" => true,
                    _ => return None,
                }
            }
            "--testing" => {
                options.is_for_tests = match value.as_str() {
                    "off" => false,
                    "on" => true,
                    _ => return None,
                }
            }
            "--flat" => {
                options.flat = match value.as_str() {
                    "off" => Wish::Off,
                    "on" => Wish::On,
                    "auto" => Wish::Auto,
                    _ => return None,
                }
            }
            "--history" => options.history = value.parse().ok()?,
            "--proof-sidecar" if !value.is_empty() => options.sidecar = Some(value),
            "--proof-backend" => {
                options.backend = Some(match value.as_str() {
                    "metal" => 1,
                    "cuda" => 2,
                    _ => return None,
                })
            }
            "--combine" => options.combine_from = Some(value.parse().ok()?),
            _ => return None,
        }
        i += 2;
    }
    if options.sidecar.is_some() != options.backend.is_some()
        || (options.sidecar.is_some() && options.combine_from.is_none())
    {
        return None;
    }
    if options.genesis.is_empty() || options.data.is_empty() {
        return None;
    }
    // Contracts can ask for the hashes of so many blocks.
    if options.history < 256 {
        return None;
    }
    if options.jwt.is_empty() {
        options.jwt = format!("{}/jwt.hex", options.data);
    }
    Some(options)
}

/// Whether a file is empty, as a power cut leaves one that has only just been written.
fn is_empty(path: &str) -> std::io::Result<bool> {
    let about = std::fs::metadata(path)?;
    Ok(about.is_file() && about.len() == 0)
}

/// The secret in a file. If there is no such file, makes one.
fn secret(path: &str) -> Result<Vec<u8>, String> {
    let fail = |error: std::io::Error| format!("{path}: {error}");
    let mut is_there = std::fs::exists(path).map_err(fail)?;
    if is_there && is_empty(path).map_err(fail)? {
        // The consensus client may just be writing it.
        thread::sleep(Duration::from_secs(1));
        if is_empty(path).map_err(fail)? {
            tell(&[format!("{path} is empty, so there is a new one now")]);
            std::fs::remove_file(path).map_err(fail)?;
            is_there = false;
        }
    }
    if !is_there {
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

/// Where others reach what listens here. The user can name an address, also with another
/// port, such as if a router passes on what comes for this computer.
fn public_address(text: &str, local: &SocketAddr) -> Result<SocketAddr, String> {
    if text.is_empty() {
        return Ok(*local);
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, local.port()));
    }
    text.parse()
        .map_err(|_| format!("{text}: not an address, such as 203.0.113.5 or 203.0.113.5:30303"))
}

fn random<const SIZE: usize>() -> Result<[u8; SIZE], String> {
    let mut bytes = [0; SIZE];
    let path = "/dev/urandom";
    std::fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|error| format!("{path}: {error}"))?;
    Ok(bytes)
}

/// Starts the connections to other nodes.
fn connect(options: &Options, shared: &Arc<Shared>) -> Result<(), String> {
    if options.listen.is_empty() && options.peers.is_empty() {
        return Ok(());
    }
    let mut seeds = [[0u8; 32]; 4];
    let mut source = std::fs::File::open("/dev/urandom").map_err(|error| error.to_string())?;
    for seed in seeds.iter_mut() {
        source.read_exact(seed).map_err(|error| error.to_string())?;
    }
    let path = format!("{}/nodekey.hex", options.data);
    let mut key = [0u8; 32];
    key.copy_from_slice(&secret(&path)?);
    let key = Key::new(key, &mut Random::new(seeds[0])).ok_or(format!("{path}: not a key"))?;

    let mut listener = None;
    let mut own = None;
    if !options.listen.is_empty() {
        let address = &options.listen;
        let bound =
            TcpListener::bind(address.as_str()).map_err(|error| format!("{address}: {error}"))?;
        let local = bound
            .local_addr()
            .map_err(|error| format!("{address}: {error}"))?;
        own = Some(public_address(&options.public, &local)?);
        listener = Some((bound, local));
    }
    let port = own.map_or(0, |own| own.port() as u64);
    let network = Arc::new(Network::new(
        key,
        port,
        &shared.node(),
        seeds[1],
        options.is_snap,
        options.history,
    ));
    shared.node().to_call = Some(Vec::new());
    let (mut first, mut lists) = (Vec::new(), Vec::new());
    for name in options.peers.split(',') {
        if name.trim().is_empty() {
            continue;
        }
        if let Some(list) = ListName::read(name.trim()) {
            lists.push(list);
            continue;
        }
        let (key, address, udp) =
            network::read_name(name).ok_or(format!("{name}: not the name of a node"))?;
        network.add_contact(Contact::new(key, address, true, true));
        let place = Place {
            ip: address.ip(),
            udp,
            tcp: address.port(),
        };
        first.push(Found { key, place });
    }
    // Those from before the last start.
    let path = format!("{}/nodes", options.data);
    for name in std::fs::read_to_string(&path).unwrap_or_default().lines() {
        if let Some((key, address, udp)) = network::read_name(name) {
            network.add_contact(Contact::new(key, address, false, true));
            if first.len() < MOST_FIRST {
                let place = Place {
                    ip: address.ip(),
                    udp,
                    tcp: address.port(),
                };
                first.push(Found { key, place });
            }
        }
    }
    if let (Some(own), Some((_, local))) = (own, &listener) {
        let name = network.enode(&own);
        tell(&[format!("other nodes can connect to {name}")]);
        shared.node().enode = Some(name);
        // Discovery has the same port, but for UDP.
        let socket = UdpSocket::bind(local).map_err(|error| format!("{local}: {error}"))?;
        let place = Place {
            ip: own.ip(),
            udp: own.port(),
            tcp: own.port(),
        };
        let discovery = Discovery::new(Arc::clone(&network), socket, place, first, seeds[2]);
        shared.node().record = Some(discovery.record_name());
        let other = Arc::clone(shared);
        thread::spawn(move || discovery.run(other));
    }
    if let Some((listener, _)) = listener {
        let (network, shared) = (Arc::clone(&network), Arc::clone(shared));
        thread::spawn(move || network.listen(shared, listener));
    }
    if !lists.is_empty() {
        let finder = Finder::new(Arc::clone(&network), lists, seeds[3]);
        thread::spawn(move || finder.run());
    }
    let (manager, other) = (Arc::clone(&network), Arc::clone(shared));
    thread::spawn(move || manager.manage(other, &path));
    let other = Arc::clone(shared);
    thread::spawn(move || network.catch_up(other));
    Ok(())
}

/// Writes a new file that only its owner can read, and waits until it is on the disk.
fn write_private(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    // This is for its name.
    let folder = match path.rsplit_once('/') {
        Some(("", _)) => "/",
        Some((folder, _)) => folder,
        None => ".",
    };
    std::fs::File::open(folder)?.sync_all()
}

/// Makes sure that no other client uses the folder, since each would destroy what the other
/// writes. The computer gives the lock back when this one ends, however it does.
fn lock(folder: &str) -> Result<std::fs::File, String> {
    let path = format!("{folder}/lock");
    let fail = |error: std::io::Error| format!("{path}: {error}");
    std::fs::create_dir_all(folder).map_err(fail)?;
    let file = std::fs::File::create(&path).map_err(fail)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => {
            Err(format!("{folder}: another client uses this folder"))
        }
        Err(std::fs::TryLockError::Error(error)) => Err(fail(error)),
    }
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

    let _lock = lock(&options.data)?;
    if config.has_combined_proofs() {
        // Otherwise the first block with such a proof would take seconds.
        thread::spawn(|| aggregate::prepare(processors()));
    }
    let sidecar = options
        .sidecar
        .as_ref()
        .zip(options.backend)
        .map(|(path, backend)| {
            tell(&[format!(
                "revision 3 GPU policy={backend}, forwarding accepted proof claims to {path}"
            )]);
            revision3::Client::new(path.clone(), first.header.hash, backend)
        });
    let (mut node, order) = Node::open(config, first, &options.data)?;
    if sidecar.is_some() {
        node.enable_staging();
    }
    node.is_for_tests = options.is_for_tests;
    let folder = format!("{}/flat", options.data);
    if options.flat == Wish::Off {
        // After some blocks without it, it would be too old.
        if let Err(problem) = Flat::remove(&folder) {
            tell(&[problem]);
        }
    } else {
        let is_any = options.flat == Wish::On;
        node.use_flat(FlatPlace {
            folder,
            secret: random()?,
            least: if is_any { 0 } else { LARGE_STATE },
        });
    }
    let secret = secret(&options.jwt)?;
    if options.is_snap && node.drop_unrun()? {
        tell(&[String::from(
            "has no blocks yet, since the state wasn't complete",
        )]);
    }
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
        // Until there is one, all that the blocks change would stay in memory for it.
        if let Some((filler, views)) = node.take_filler(FILL_THREADS) {
            make_flat(filler, views);
        }
        let count = node
            .import(&bytes)
            .map_err(|error| format!("{path}: {error}"))?;
        tell(&[format!("{path} has {count} valid blocks")]);
    }
    drop(order);
    threads::release_memory();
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
    let mut names = Vec::new();
    for name in options.hosts.split(',') {
        if !name.trim().is_empty() {
            names.push(name.trim().to_ascii_lowercase());
        }
    }
    node.has_builder = true;
    let shared = Arc::new(Shared {
        waiting: AtomicUsize::new(0),
        urgent: Arc::clone(&node.urgent),
        busy: Arc::clone(&node.busy),
        config: node.config.clone(),
        quick: Arc::clone(node.quick()),
        combiner: std::sync::OnceLock::new(),
        bell: Arc::clone(node.bell()),
        readers: Readers::new(Arc::clone(node.crew()), Arc::clone(node.seen())),
        node: Mutex::new(node),
        users: Mutex::new(()),
        writers: (0..std::cmp::max(threads::processors() / 2, 1))
            .map(|_| Mutex::new(()))
            .collect(),
        waited: AtomicUsize::new(0),
        large: Mutex::new(()),
        outbox: Outbox::default(),
        secret,
        names,
    });
    // First, so that whoever asks gets the name of this node.
    connect(options, &shared)?;
    let other = Arc::clone(&shared);
    needed(thread::spawn(move || listen(other, engine, true)));
    let other = Arc::clone(&shared);
    needed(thread::spawn(move || listen(other, rpc, false)));
    let other = Arc::clone(&shared);
    needed(thread::spawn(move || tidy(&other)));
    shared.node().saves_apart = true;
    let other = Arc::clone(&shared);
    needed(thread::spawn(move || save(&other)));
    let other = Arc::clone(&shared);
    needed(thread::spawn(move || make_blocks(&other)));
    if options.combine_from.is_some() {
        shared.node().combine_from = options.combine_from;
        let other = Arc::clone(&shared);
        needed(thread::spawn(move || combine(&other, sidecar)));
    }
    let other = Arc::clone(&shared);
    thread::spawn(move || rehearse(&other));
    let other = Arc::clone(&shared);
    needed(thread::spawn(move || copy(&other)));
    let other = Arc::clone(&shared);
    needed(thread::spawn(move || fill(&other)));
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
                 \x20             [--hosts NAME,...]\n\
                 \x20             [--listen ADDRESS:PORT] [--public ADDRESS]\n\
                 \x20             [--peers ENODE,...] [--import CHAIN.rlp]\n\
                 \x20             [--sync full|snap] [--history BLOCKS]\n\
                 \x20             [--testing on|off] [--combine SIGNATURES] [--flat auto|on|off] [--proof-sidecar PATH --proof-backend metal|cuda]"
            );
            std::process::exit(2);
        }
    };
    if let Err(error) = run(&options) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
