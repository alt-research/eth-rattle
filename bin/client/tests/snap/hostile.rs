// What a client has to bear from other nodes: some lie, some are slow on purpose, and some
// ask for a lot. None of them may keep it from its blocks, or from its consensus client.

use std::sync::atomic::AtomicBool;

use p2p::discovery::{Found, Place, Signed};
use p2p::{discovery, eth};

use super::*;

const ETH: [(&str, u64); 1] = [("eth", 71)];
const START: u64 = 36;

/// A client that others can call.
fn start_open(name: &str) -> Client {
    Client::start_with(folder(name), GENESIS, &["--listen", &next_address()])
}

fn count_peers(client: &Client) -> u64 {
    number(at(&client.user("net_peerCount", "[]"), &["result"]))
}

/// Has a client make blocks after this one, and returns the last of them.
fn extend(maker: &Client, parent: &str, slots: std::ops::RangeInclusive<u64>) -> Json {
    let mut parent = String::from(parent);
    let mut last = Json::Null;
    for slot in slots {
        last = maker.make(&parent, slot);
        maker.insert(&last);
        parent = hash_of(&last);
    }
    maker.choose(&parent, "null");
    last
}

fn first_of(client: &Client) -> String {
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    String::from(at(&first, &["result", "hash"]).text().unwrap())
}

/// Waits until this holds, but not for longer than so many seconds.
fn holds_within(seconds: u64, holds: &dyn Fn() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(seconds) {
        if holds() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// A client gets a chain from the one that has it, whoever else is there.
#[test]
fn asks_others_than_the_useless_one() {
    let maker = start_open("parity-maker");
    let last = extend(&maker, &first_of(&maker), 1..=100);
    let behind = start_open("parity-behind");
    for round in 0..6 {
        let mut peers = [enode(&maker), enode(&behind)];
        if round % 2 == 1 {
            peers.reverse();
        }
        let options = ["--peers", &peers.join(",")];
        let client = Client::start_with(folder("parity"), GENESIS, &options);
        wait_until("it has two", &|| count_peers(&client) == 2);
        client.insert(&last);
        assert!(holds_within(10, &|| is_at(&client, &last)), "round {round}");
        // A node that is only behind may stay.
        assert_eq!(count_peers(&client), 2);
    }
}

/// How a node behaves that gives the answers of another one.
#[derive(Clone, Copy)]
struct Manner {
    /// The newest block that it says it has.
    newest: u64,
    pause: Duration,
    /// How many of the items it gives, from the kind of the question and how many of this
    /// kind there have been.
    count: fn(u64, usize) -> usize,
}

fn start_liar(server: &Client, manner: Manner) -> String {
    let mut random = Random::new([0xbb; 32]);
    let key = Key::fresh(&mut random);
    let listener = TcpListener::bind(next_address()).unwrap();
    let address = listener.local_addr().unwrap();
    let name = format!("enode://{}@{address}", &to_hex(&key.public)[2..]);
    let server = enode(server);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let _ = lie(&server, stream.unwrap(), &key, &mut random, manner);
        }
    });
    name
}

fn lie(
    server: &str,
    mut stream: TcpStream,
    key: &Key,
    random: &mut Random,
    manner: Manner,
) -> Option<()> {
    let mut message = vec![0; 2];
    stream.read_exact(&mut message).ok()?;
    let size = u16::from_be_bytes([message[0], message[1]]) as usize;
    message.resize(2 + size, 0);
    stream.read_exact(&mut message[2..]).ok()?;
    let (_, answer, session) = p2p::accept(key, &message, random)?;
    stream.write_all(&answer).ok()?;
    let (mut other, status) = Other::call_by_name(server, &ETH, START);
    let mut client = Other {
        stream,
        sender: session.sender,
        receiver: session.receiver,
        start: START,
        next: 1,
    };
    client.send(0, &hello(&ETH, &key.public));
    client.receive()?;
    client.receiver.most = p2p::MOST_MESSAGE;
    client.sender.is_compressed = true;
    client.receiver.is_compressed = true;
    let mut status = eth::Status::decode(&status).unwrap();
    status.newest = manner.newest;
    client.send(16, &status.encode());
    client.stream.set_read_timeout(None).unwrap();
    other.stream.set_read_timeout(None).unwrap();
    let Other {
        mut stream,
        sender,
        mut receiver,
        ..
    } = client;
    let line = Arc::new(std::sync::Mutex::new((sender, stream.try_clone().unwrap())));
    let reply = &|number: u64, payload: &[u8]| {
        let mut line = line.lock().unwrap();
        let frame = line.0.seal(number, payload);
        let _ = line.1.write_all(&frame);
    };
    let mut counts = [0; 2];
    std::thread::scope(|scope| {
        loop {
            let mut start = [0u8; FRAME_START];
            stream.read_exact(&mut start).ok()?;
            let (size, rest) = receiver.open_start(&start)?;
            let mut frame = vec![0; rest];
            stream.read_exact(&mut frame).ok()?;
            let (number, question) = receiver.open_rest(size, &frame)?;
            if number == eth::PING {
                reply(eth::PONG, &[0xc0]);
            }
            if number != eth::GET_HEADERS && number != eth::GET_BODIES {
                continue;
            }
            other.send(number, &question);
            let answer = loop {
                match other.receive()? {
                    (eth::PING, _) => other.send(eth::PONG, &[0xc0]),
                    (found, answer) if found == number + 1 => break answer,
                    _ => (),
                }
            };
            let id = eth::answer_id(&answer).unwrap();
            let items = eth::read_answer(&answer).unwrap();
            let before = &mut counts[(number == eth::GET_BODIES) as usize];
            let count = (manner.count)(number, *before);
            *before += 1;
            // Each question is answered in time, also if there are several.
            scope.spawn(move || {
                std::thread::sleep(manner.pause);
                let some = &items[..count.min(items.len())];
                reply(number + 1, &eth::answer(id, &some.concat()));
            });
        }
    })
}

/// One node claims to be far ahead of the others, and gives so little that nobody could
/// get a chain from it.
#[test]
fn a_liar_does_not_stop_the_sync() {
    let maker = start_open("liar-maker");
    let before = extend(&maker, &first_of(&maker), 1..=60);
    let manner = Manner {
        newest: 1 << 62,
        pause: Duration::from_secs(8),
        count: |_, _| 1,
    };
    let liar = start_liar(&maker, manner);
    // The client calls the liar first.
    let options = ["--peers", &format!("{liar},{}", enode(&maker))];
    let client = Client::start_with(folder("liar"), GENESIS, &options);
    wait_until("they are there", &|| count_peers(&client) == 2);
    // The honest one has said that it is at block 60, and tells others after 32 more.
    let last = extend(&maker, &hash_of(&before), 61..=85);
    client.insert(&last);
    assert!(holds_within(30, &|| is_at(&client, &last)));
}

/// The only other node often gives nothing. What has come meanwhile isn't lost.
#[test]
fn keeps_headers_for_the_next_try() {
    let maker = start_open("kept-maker");
    let last = extend(&maker, &first_of(&maker), 1..=1100);
    let manner = Manner {
        newest: 1100,
        pause: Duration::ZERO,
        count: |kind, before| {
            let is_empty = kind == eth::GET_HEADERS && before % 13 != 12;
            if is_empty { 0 } else { usize::MAX }
        },
    };
    let other = start_liar(&maker, manner);
    let client = Client::start_with(folder("kept"), GENESIS, &["--peers", &other]);
    wait_until("it is there", &|| count_peers(&client) == 1);
    client.insert(&last);
    assert!(holds_within(40, &|| is_at(&client, &last)));
}

/// Whoever calls can't take the places of the nodes that a client calls itself, or that its
/// user wants.
#[test]
fn callers_leave_places_for_others() {
    let client = start_open("places");
    let name = enode(&client);
    let mut callers = Vec::new();
    while let Some((caller, _)) = Other::try_to_call(&name, &ETH, START) {
        callers.push(caller);
        assert!(callers.len() <= 25, "callers get all places");
        // It greets the next one before it knows that this one has a place.
        wait_until("it is there", &|| {
            count_peers(&client) == callers.len() as u64
        });
    }
    assert_eq!(callers.len(), 25);

    // It calls the node that its user names, and takes a call from one that is named.
    let wanted = start_open("places-wanted");
    client.engine("admin_addPeer", &format!("[\"{}\"]", enode(&wanted)));
    assert!(holds_within(10, &|| count_peers(&wanted) == 1));
    let key = Key::fresh(&mut Random::new([0xcc; 32]));
    assert!(Other::try_to_call_as(&key, &name, &ETH, START).is_none());
    let own = format!("enode://{}@{}", &to_hex(&key.public)[2..], next_address());
    client.engine("admin_addPeer", &format!("[\"{own}\"]"));
    std::thread::sleep(Duration::from_secs(1));
    let _named = Other::try_to_call_as(&key, &name, &ETH, START).unwrap();
    wait_until("it isn't there", &|| count_peers(&client) == 27);
}

/// The same when they all come at once, and are greeted before any of them has a place.
#[test]
fn many_callers_at_once_leave_places() {
    let client = start_open("at-once");
    let name = enode(&client);
    let call = || Other::try_to_call(&name, &ETH, START);
    let callers: Vec<_> = std::thread::scope(|scope| {
        let calls: Vec<_> = (0..60).map(|_| scope.spawn(call)).collect();
        let mut most = 0;
        while !calls.iter().all(|call| call.is_finished()) {
            most = most.max(count_peers(&client));
        }
        assert!(most <= 25, "{most} callers have places");
        calls.into_iter().map(|call| call.join().unwrap()).collect()
    });
    wait_until("the places are taken", &|| count_peers(&client) == 25);
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(count_peers(&client), 25);
    drop(callers);
}

/// Only one of the nodes that announce a transaction is asked for it. If it gives something
/// else, it is told that it has broken the rules, and another one is asked.
#[test]
fn asks_for_a_transaction_once() {
    let client = start_open("once");
    client.choose(&first_of(&client), "null");
    let raw = hex(TRANSFERS[0]).unwrap();
    let name = keccak256(&raw);
    // The next message that isn't there only to keep the connection.
    let next = |other: &mut Other| loop {
        match other.receive() {
            Some((eth::PING, _)) => other.send(eth::PONG, &[0xc0]),
            message => break message,
        }
    };
    let asked = |other: &mut Other| {
        let (kind, question) = next(other).unwrap();
        assert_eq!(kind, eth::GET_TRANSACTIONS);
        let (id, names) = eth::read_ask_for(&question, 10).unwrap();
        assert_eq!(names, [name]);
        id
    };

    let mut first = Other::call(&client, &ETH, START);
    let mut second = Other::call(&client, &ETH, START);
    first.send(
        eth::NEW_TRANSACTIONS,
        &eth::announce(&[(3, raw.len(), name)]),
    );
    let id = asked(&mut first);
    second.send(
        eth::NEW_TRANSACTIONS,
        &eth::announce(&[(raw[0], raw.len(), name)]),
    );
    let patience = |other: &Other, time| {
        let time = Some(Duration::from_secs(time));
        other.stream.set_read_timeout(time).unwrap();
    };
    patience(&second, 1);
    assert!(next(&mut second).is_none());
    patience(&second, 20);

    let mut items = Vec::new();
    eth::put_transaction(&mut items, &raw);
    first.send(eth::POOLED_TRANSACTIONS, &eth::answer(id, &items));
    let (kind, reason) = next(&mut first).unwrap();
    assert_eq!((kind, eth::read_reason(&reason)), (eth::DISCONNECT, 2));
    let id = asked(&mut second);
    second.send(eth::POOLED_TRANSACTIONS, &eth::answer(id, &items));
    wait_until("the transaction isn't there", &|| {
        let pool = client.user("txpool_status", "[]");
        at(&pool, &["result", "pending"]).text() == Some("0x1")
    });
    assert_eq!(count_peers(&client), 1);
}

/// A transaction that came too early is asked for again if another node announces it, and
/// one that can never be taken isn't.
#[test]
fn asks_again_for_an_early_transaction() {
    let client = start_open("early");
    client.choose(&first_of(&client), "null");
    let mut random = Random::new([8; 32]);
    let early = trouble::creation(100, 1_000_000, &[], &mut random);
    // Its gas isn't enough for anything.
    let bad = trouble::creation(0, 1, &[], &mut random);
    let names = [keccak256(&early), keccak256(&bad)];
    let announcement = eth::announce(&[(2, early.len(), names[0]), (2, bad.len(), names[1])]);
    let asked = |other: &mut Other| {
        let start = Instant::now();
        loop {
            assert!(start.elapsed().as_secs() < 20, "it doesn't ask");
            match other.receive().unwrap() {
                (eth::PING, _) => other.send(eth::PONG, &[0xc0]),
                (eth::GET_TRANSACTIONS, question) => {
                    break eth::read_ask_for(&question, 10).unwrap();
                }
                _ => (),
            }
        }
    };

    let mut first = Other::call(&client, &ETH, START);
    first.send(eth::NEW_TRANSACTIONS, &announcement);
    let (id, wanted) = asked(&mut first);
    assert_eq!(wanted, names);
    let mut items = Vec::new();
    eth::put_transaction(&mut items, &early);
    eth::put_transaction(&mut items, &bad);
    first.send(eth::POOLED_TRANSACTIONS, &eth::answer(id, &items));
    // Once this has its answer, so has the message before it.
    first.send(eth::PING, &[0xc0]);
    while first.receive().unwrap().0 != eth::PONG {}

    let mut second = Other::call(&client, &ETH, START);
    second.send(eth::NEW_TRANSACTIONS, &announcement);
    assert_eq!(asked(&mut second).1, [names[0]]);
}

/// Some ask for large answers all the time and hardly read them. They get less than they
/// want, and nobody else has to wait for them.
#[test]
fn slow_readers_hold_up_nobody() {
    let maker = start_open("slow-maker");
    let chosen = maker.choose(&first_of(&maker), &many(1, 3000));
    let id = String::from(at(&chosen, &["result", "payloadId"]).text().unwrap());
    let made = maker.engine("engine_getPayloadV6", &format!("[\"{id}\"]"));
    let big = at(&made, &["result"]).clone();
    assert_eq!(status(&maker.insert(&big)), "VALID");
    let last = extend(&maker, &hash_of(&big), 2..=100);

    let options = ["--listen", &next_address(), "--peers", &enode(&maker)];
    let client = Client::start_with(folder("slow"), GENESIS, &options);
    client.insert(&big);
    client.choose(&hash_of(&big), "null");
    wait_until("it has one", &|| count_peers(&client) == 1);
    let is_over = Arc::new(AtomicBool::new(false));
    for _ in 0..3 {
        let Other {
            mut stream,
            mut sender,
            ..
        } = Other::call(&client, &ETH, START);
        let hashes = vec![hash(&hash_of(&big)); 1024];
        let mut reading = stream.try_clone().unwrap();
        std::thread::spawn(move || {
            let mut id = 0;
            loop {
                id += 1;
                let frame = sender.seal(eth::GET_BODIES, &eth::ask_for(id, &hashes));
                if stream.write_all(&frame).is_err() {
                    return;
                }
            }
        });
        let is_over = Arc::clone(&is_over);
        std::thread::spawn(move || {
            let mut some = vec![0; 30_000];
            while !is_over.load(Ordering::SeqCst) && reading.read(&mut some).unwrap_or(0) > 0 {
                std::thread::sleep(Duration::from_secs(1));
            }
        });
    }
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(count_peers(&client), 4);

    client.insert(&last);
    assert!(holds_within(10, &|| is_at(&client, &last)));
    let third = start_open("slow-third");
    client.engine("admin_addPeer", &format!("[\"{}\"]", enode(&third)));
    assert!(holds_within(10, &|| count_peers(&third) == 1));
    // Nobody keeps them for ever either.
    assert!(holds_within(60, &|| count_peers(&client) == 2));
    is_over.store(true, Ordering::SeqCst);
}

/// Whoever calls has only some seconds until it has shown who it is.
#[test]
fn nobody_says_hello_for_ever() {
    let client = start_open("hello");
    let name = enode(&client);
    let (_, address, _) = read_enode(&name).unwrap();
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    // The size of a handshake that would be that long, and then one byte after another.
    stream.write_all(&[1, 200]).unwrap();
    let start = Instant::now();
    loop {
        let is_over = match stream.read(&mut [0; 1]) {
            Ok(_) => true,
            Err(error) => !matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
        };
        if is_over || stream.write_all(&[1]).is_err() {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(15));
    }
    assert!(start.elapsed() > Duration::from_secs(5));
}

/// A transaction with a signature that nobody has made. Half of them have some sender.
fn junk(random: &mut Random) -> Vec<u8> {
    let mut fields = Vec::new();
    put_u64(&mut fields, 1337);
    put_u64(&mut fields, 0);
    put_u64(&mut fields, 1_000_000_000);
    put_u64(&mut fields, 3_000_000_000);
    put_u64(&mut fields, 21_000);
    put_bytes(&mut fields, &[0xaa; 20]);
    put_u64(&mut fields, 0);
    put_bytes(&mut fields, &[]);
    put_list(&mut fields, &[]);
    put_u64(&mut fields, 0);
    let mut r = random.take();
    r[0] = 0x11;
    put_bytes(&mut fields, &r);
    put_u64(&mut fields, 1);
    let mut out = vec![2];
    put_list(&mut out, &fields);
    out
}

fn message(transactions: &[Vec<u8>]) -> Vec<u8> {
    let mut items = Vec::new();
    for raw in transactions {
        eth::put_transaction(&mut items, raw);
    }
    eth::list(&items)
}

/// Waits until a client has read all that was sent to it.
fn wait_for_pong(other: &mut Other) {
    other.send(eth::PING, &[0xc0]);
    loop {
        match other.receive().unwrap() {
            (eth::PONG, _) => return,
            (eth::PING, _) => other.send(eth::PONG, &[0xc0]),
            _ => (),
        }
    }
}

/// How many seconds of a processor's time a client has used.
fn used_time(client: &Client) -> f64 {
    let path = format!("/proc/{}/stat", client.process.id());
    let text = std::fs::read_to_string(path).unwrap();
    let (_, rest) = text.rsplit_once(") ").unwrap();
    let fields: Vec<&str> = rest.split(' ').collect();
    let ticks: u64 = fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap();
    ticks as f64 / 100.0
}

/// How many bytes a client has read, from files too.
fn read_bytes(client: &Client) -> u64 {
    let path = format!("/proc/{}/io", client.process.id());
    let text = std::fs::read_to_string(path).unwrap();
    let line = text.lines().next().unwrap();
    line.strip_prefix("rchar: ").unwrap().parse().unwrap()
}

/// The same transaction many times costs no more than once.
#[cfg(target_os = "linux")]
#[test]
fn repeats_cost_little() {
    let client = start_open("repeats");
    client.choose(&first_of(&client), "null");
    let mut other = Other::call(&client, &ETH, START);
    let one = junk(&mut Random::new([8; 32]));
    let before = used_time(&client);
    other.send(eth::TRANSACTIONS, &message(&vec![one; 60_000]));
    wait_for_pong(&mut other);
    let time = used_time(&client) - before;
    println!("{time} s");
    assert!(time < 0.5, "{time} s");
}

/// While others send transactions that nobody can use, the consensus client gets its
/// answers as before.
#[test]
fn junk_holds_up_nobody() {
    let client = start_open("junk");
    let mut parent = first_of(&client);
    client.choose(&parent, "null");
    let mut median = |slots: std::ops::RangeInclusive<u64>| {
        let mut times = Vec::new();
        for slot in slots {
            let start = Instant::now();
            let made = client.make(&parent, slot);
            client.insert(&made);
            times.push(start.elapsed());
            parent = hash_of(&made);
        }
        times.sort();
        times[times.len() / 2]
    };
    let quiet = median(1..=60);
    let is_over = Arc::new(AtomicBool::new(false));
    let mut threads = Vec::new();
    for i in 0..10 {
        let mut other = Other::call(&client, &ETH, START);
        let is_over = Arc::clone(&is_over);
        threads.push(std::thread::spawn(move || {
            let mut random = Random::new([20 + i; 32]);
            let mut some = Vec::new();
            for _ in 0..2_000 {
                some.push(junk(&mut random));
            }
            let some = message(&some);
            while !is_over.load(Ordering::SeqCst) {
                let frame = other.sender.seal(eth::TRANSACTIONS, &some);
                if other.stream.write_all(&frame).is_err() {
                    return;
                }
            }
        }));
    }
    std::thread::sleep(Duration::from_secs(1));
    let busy = median(61..=120);
    is_over.store(true, Ordering::SeqCst);
    for thread in threads {
        thread.join().unwrap();
    }
    println!("{quiet:?} and {busy:?}");
    assert!(busy < 4 * quiet, "{quiet:?} and {busy:?}");
}

/// The first block of a chain with the rules of today's mainnet.
fn before_amsterdam(name: &str) -> String {
    let text = std::fs::read_to_string(GENESIS).unwrap();
    let text = text
        .replace("\"amsterdamTime\": 0,", "")
        .replace("\"bogotaTime\": 1800000030", "\"unusedTime\": 0");
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-genesis.json"));
    std::fs::write(&path, text).unwrap();
    String::from(path.to_str().unwrap())
}

/// Nothing is read from the disk to say that blocks have no access lists.
#[cfg(target_os = "linux")]
#[test]
fn missing_lists_cost_little() {
    let genesis = before_amsterdam("no-lists");
    let options = ["--listen", &next_address()];
    let client = Client::start_with(folder("no-lists"), &genesis, &options);
    let wanted = many(1, 10_000).replace(
        "\"slotNumber\":\"0x1\",\"targetGasLimit\":\"0x3938700\",",
        "",
    );
    let first = first_of(&client);
    let choice = format!(
        "[{{\"headBlockHash\":\"{first}\",\"safeBlockHash\":\"{NO_BLOCK}\",\
         \"finalizedBlockHash\":\"{NO_BLOCK}\"}},{wanted}]"
    );
    let chosen = client.engine("engine_forkchoiceUpdatedV3", &choice);
    let id = at(&chosen, &["result", "payloadId"]).text().unwrap();
    let made = client.engine("engine_getPayloadV5", &format!("[\"{id}\"]"));
    let made = at(&made, &["result"]);
    let payload = write(at(made, &["executionPayload"]));
    let requests = write(at(made, &["executionRequests"]));
    let inserted = client.engine(
        "engine_newPayloadV4",
        &format!("[{payload},[],\"{}\",{requests}]", beacon_root()),
    );
    assert_eq!(status(at(&inserted, &["result"])), "VALID");

    let mut other = Other::call(&client, &ETH, START);
    let hashes = vec![hash(&hash_of(made)); 1024];
    let before = read_bytes(&client);
    other.send(eth::GET_ACCESS_LISTS, &eth::ask_for(7, &hashes));
    let items = loop {
        match other.receive().unwrap() {
            (eth::ACCESS_LISTS, answer) => break eth::read_answer(&answer).unwrap(),
            (eth::PING, _) => other.send(eth::PONG, &[0xc0]),
            _ => (),
        }
    };
    assert_eq!(items, vec![vec![0x80]; 1024]);
    let bytes = read_bytes(&client) - before;
    println!("{bytes} bytes");
    assert!(bytes < 1_000_000, "{bytes} bytes");
}

/// Finding out who has signed a transaction costs far more than sending junk, so whoever sends
/// a lot of it has to wait.
#[cfg(target_os = "linux")]
#[test]
fn junk_costs_little() {
    let client = start_open("cheap-junk");
    client.choose(&first_of(&client), "null");
    let mut streams = Vec::new();
    for i in 0..4 {
        let mut other = Other::call(&client, &ETH, START);
        streams.push(other.stream.try_clone().unwrap());
        std::thread::spawn(move || {
            let mut random = Random::new([40 + i; 32]);
            // Also one in each message doesn't get past that.
            for count in [1, 1000].into_iter().cycle() {
                let some: Vec<Vec<u8>> = (0..count).map(|_| junk(&mut random)).collect();
                let frame = other.sender.seal(eth::TRANSACTIONS, &message(&some));
                if other.stream.write_all(&frame).is_err() {
                    return;
                }
            }
        });
    }
    std::thread::sleep(Duration::from_secs(1));
    let before = used_time(&client);
    std::thread::sleep(Duration::from_secs(4));
    let time = used_time(&client) - before;
    for stream in streams {
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }
    println!("{time} s");
    assert!(time < 2.0, "{time} s");
}

/// Anyone can call, so a client hangs up when the first message is said to be large, instead
/// of waiting for it.
#[test]
fn no_large_hello() {
    let client = start_open("large-hello");
    let name = enode(&client);
    let (key, address, _) = read_enode(&name).unwrap();
    let mut random = Random::new([0xdd; 32]);
    let own = Key::fresh(&mut random);
    let mut stream = TcpStream::connect(address).unwrap();
    let opening = Opening::new(&own, &key, &mut random).unwrap();
    stream.write_all(&opening.message).unwrap();
    let mut answer = vec![0; 2];
    stream.read_exact(&mut answer).unwrap();
    let size = u16::from_be_bytes([answer[0], answer[1]]) as usize;
    answer.resize(2 + size, 0);
    stream.read_exact(&mut answer[2..]).unwrap();
    let mut session = opening.finish(&own, &answer, &mut random).unwrap();

    let frame = session
        .sender
        .seal(0, &hello(&vec![ETH[0]; 1000], &own.public));
    stream.write_all(&frame[..FRAME_START]).unwrap();
    let start = Instant::now();
    let patience = Some(Duration::from_secs(20));
    stream.set_read_timeout(patience).unwrap();
    let _ = stream.read_to_end(&mut Vec::new());
    assert!(start.elapsed() < Duration::from_secs(5));
}

/// A node that is asked for a state and hangs up each time can do so as often as it likes.
#[test]
fn failing_nodes_do_not_stop_a_sync() {
    let genesis = genesis("failing");
    let server = Client::start_with(
        folder("failing-old"),
        &genesis,
        &["--listen", &next_address()],
    );
    let last = grow(&server, 1..=80, 5);
    let is_over = Arc::new(AtomicBool::new(false));
    let has_state = Arc::clone(&is_over);
    // It has no state until the other one has failed often enough.
    let between = Between::start(
        &server,
        Box::new(move |kind, _, _, answer| {
            if kind != snap::GET_ACCOUNTS || has_state.load(Ordering::SeqCst) {
                return Some(answer);
            }
            let id = eth::answer_id(&answer).unwrap();
            Some(snap::answer_accounts(id, &Vec::new(), &[]))
        }),
    );
    let client = start_new(&folder("failing-new"), &genesis, &[&between.name]);
    wait_until("it is there", &|| count_peers(&client) == 1);
    client.insert(&last);
    client.choose(&hash_of(&last), "null");

    let key = Key::fresh(&mut Random::new([0xee; 32]));
    let name = enode(&client);
    for _ in 0..70 {
        wait_until("the last call lasts", &|| count_peers(&client) == 1);
        let protocols = [("eth", 71), ("snap", 1)];
        let (mut other, _) = Other::try_to_call_as(&key, &name, &protocols, 36).unwrap();
        while other.receive().unwrap().0 != 36 {}
    }
    is_over.store(true, Ordering::SeqCst);
    assert!(holds_within(60, &|| is_at(&client, &last)));
}

/// Some nodes answer at once, but always with a single account. Those that are slower and give
/// a lot are asked too.
#[test]
fn crumbs_do_not_hold_up_a_sync() {
    let genesis = genesis("crumbs");
    let server = Client::start_with(
        folder("crumbs-old"),
        &genesis,
        &["--listen", &next_address()],
    );
    let last = grow(&server, 1..=80, 200);
    let good = Between::start(
        &server,
        Box::new(|_, _, _, answer| {
            std::thread::sleep(Duration::from_millis(100));
            Some(answer)
        }),
    );
    let mut bad = Vec::new();
    for _ in 0..4 {
        let other = Other::call(&server, &[("eth", 71), ("snap", 1)], 36);
        let other = std::sync::Mutex::new(other);
        bad.push(Between::start(
            &server,
            Box::new(move |kind, question, _, answer| {
                if kind != snap::GET_ACCOUNTS {
                    return Some(answer);
                }
                let (id, request) = AccountRequest::decode(question).unwrap();
                let less = AccountRequest { most: 1, ..request };
                let (accounts, proof) = other.lock().unwrap().accounts(&less);
                Some(snap::answer_accounts(id, &accounts, &proof))
            }),
        ));
    }
    let mut names = vec![&good.name[..]];
    for one in &bad {
        names.push(&one.name);
    }
    let client = start_new(&folder("crumbs-new"), &genesis, &names);
    wait_until("they are there", &|| count_peers(&client) == 5);
    client.insert(&last);
    client.choose(&hash_of(&last), "null");
    assert!(holds_within(60, &|| is_at(&client, &last)));
    let mut count = 0;
    for one in &bad {
        count += one.count.load(Ordering::SeqCst);
    }
    println!("{count} questions");
    assert!(count < 2000, "{count} questions");
}

// Discovery.

/// A node that only speaks version 4 of the discovery.
struct Finder {
    key: Key,
    random: Random,
    socket: UdpSocket,
    client: SocketAddr,
}

impl Finder {
    fn new(client: &Client, seed: u8) -> Finder {
        let name = enode(client);
        let (_, address, _) = read_enode(&name).unwrap();
        let mut random = Random::new([seed; 32]);
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let patience = Some(Duration::from_millis(500));
        socket.set_read_timeout(patience).unwrap();
        Finder {
            key: Key::fresh(&mut random),
            random,
            socket,
            client: address.parse().unwrap(),
        }
    }

    fn place(&self) -> Place {
        let address = self.socket.local_addr().unwrap();
        Place {
            ip: address.ip(),
            udp: address.port(),
            tcp: address.port(),
        }
    }

    fn seal(&mut self, packet: &discovery::Packet) -> Vec<u8> {
        let place = self.place();
        let sealed = packet.seal(&self.key, &place, &place, now() + 20, &mut self.random);
        sealed.1
    }

    fn send(&mut self, packet: &discovery::Packet) {
        let bytes = self.seal(packet);
        self.socket.send_to(&bytes, self.client).unwrap();
    }

    fn receive(&self) -> Option<Signed> {
        let mut buffer = [0; 2000];
        let (size, _) = self.socket.recv_from(&mut buffer).ok()?;
        Signed::open(&buffer[..size])
    }

    /// Says that it is there, and returns the client's ping.
    fn meet(&mut self) -> [u8; 32] {
        let place = self.place();
        self.send(&discovery::Packet::Ping {
            number: None,
            tcp: place.tcp,
        });
        loop {
            let signed = self.receive().unwrap();
            if matches!(signed.packet, discovery::Packet::Ping { .. }) {
                return signed.hash;
            }
        }
    }
}

fn pong(ping: [u8; 32]) -> discovery::Packet {
    discovery::Packet::Pong {
        number: None,
        ping,
        seen: None,
    }
}

/// Nobody can show in the name of another address that it is there. Otherwise a client could
/// be made to send a lot to somebody who hasn't asked for it.
#[cfg(target_os = "linux")]
#[test]
fn answers_come_from_where_the_question_went() {
    let client = start_open("elsewhere");
    let mut finder = Finder::new(&client, 0x51);
    let ping = finder.meet();
    // Stands for any address that somebody writes on a packet.
    let elsewhere = UdpSocket::bind("127.0.0.2:0").unwrap();
    let patience = Some(Duration::from_millis(500));
    elsewhere.set_read_timeout(patience).unwrap();
    let bytes = finder.seal(&pong(ping));
    elsewhere.send_to(&bytes, finder.client).unwrap();
    let bytes = finder.seal(&discovery::Packet::AskRecord);
    elsewhere.send_to(&bytes, finder.client).unwrap();
    assert!(elsewhere.recv_from(&mut [0; 2000]).is_err());

    // It counts from the right one.
    finder.send(&pong(ping));
    finder.send(&discovery::Packet::AskRecord);
    let start = Instant::now();
    loop {
        assert!(start.elapsed() < Duration::from_secs(5));
        let signed = finder.receive();
        let packet = signed.map(|signed| signed.packet);
        if let Some(discovery::Packet::Record { record, .. }) = packet {
            assert!(Record::read(&record).is_some());
            break;
        }
    }
}

/// A node that is asked for others can name 16 of them, and not as many as it can send in the
/// time for an answer.
#[test]
fn few_nodes_for_one_question() {
    let client = start_open("named");
    let mut finder = Finder::new(&client, 0x52);
    let ping = finder.meet();
    finder.send(&pong(ping));
    let start = Instant::now();
    loop {
        assert!(start.elapsed() < Duration::from_secs(20), "it doesn't ask");
        match finder.receive().map(|signed| (signed.hash, signed.packet)) {
            Some((_, discovery::Packet::Find(_))) => break,
            Some((hash, discovery::Packet::Ping { .. })) => finder.send(&pong(hash)),
            _ => (),
        }
    }
    // All of these are at the same place, which gets a ping for each.
    let named = Finder::new(&client, 0x53);
    let mut keys = Random::new([0x54; 32]);
    for _ in 0..10 {
        let mut nodes = Vec::new();
        for _ in 0..12 {
            nodes.push(Found {
                key: Key::fresh(&mut keys).public,
                place: named.place(),
            });
        }
        finder.send(&discovery::Packet::Nodes(nodes));
    }
    let (start, mut count) = (Instant::now(), 0);
    while start.elapsed() < Duration::from_secs(5) {
        let packet = named.receive().map(|signed| signed.packet);
        count += matches!(packet, Some(discovery::Packet::Ping { .. })) as usize;
    }
    // Each gets up to three, one after another.
    assert!(count > 0 && count <= 3 * 16, "{count}");
}
