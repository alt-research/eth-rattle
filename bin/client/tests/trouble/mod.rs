// What the client does when something is wrong with its computer, or when others try to keep
// it from making blocks.

use super::*;

mod inspection;

fn first_of(client: &Client) -> String {
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    String::from(at(&first, &["result", "hash"]).text().unwrap())
}

/// Makes a chain with empty blocks from one slot up to another.
fn extend(client: &Client, parent: &str, slots: std::ops::RangeInclusive<u64>) -> Vec<Json> {
    let mut parent = String::from(parent);
    let mut out = Vec::new();
    for slot in slots {
        let made = client.make(&parent, slot);
        assert_eq!(status(&client.insert(&made)), "VALID");
        parent = hash_of(&made);
        out.push(made);
    }
    client.choose(&parent, "null");
    out
}

fn chosen(client: &Client, head: &str) -> String {
    let chosen = client.choose(head, "null");
    String::from(status(at(&chosen, &["result", "payloadStatus"])))
}

fn program() -> String {
    std::env::var("CLIENT").unwrap_or(String::from(env!("CARGO_BIN_EXE_client")))
}

#[test]
fn announces_the_assigned_rpc_ports() {
    let client = Client::start("assigned-ports");
    for address in [&client.engine, &client.rpc] {
        let address = address.parse::<SocketAddr>().unwrap();
        assert!(address.ip().is_loopback());
        assert_ne!(address.port(), 0);
    }
    assert_ne!(client.engine, client.rpc);
    assert_eq!(client.text("eth_chainId", "[]"), "0x539");
    let reply = client.engine("engine_exchangeCapabilities", "[[]]");
    assert!(!at(&reply, &["result"]).items().is_empty());
}

#[test]
fn invalid_genesis_is_not_retried() {
    let invalid = GenesisFile::new("invalid", "{");
    let mut attempts = 0;
    let result = Client::try_start(folder("invalid"), &invalid, |_| {
        attempts += 1;
        assert_eq!(attempts, 1, "retried an invalid genesis");
    });
    let failure = result.err().expect("accepted an invalid genesis");
    assert_eq!(failure.status.code(), Some(1));
    let expected = format!("{}: not valid JSON at byte 1", &*invalid);
    assert!(
        failure.error.lines().any(|line| line == expected),
        "{}",
        failure.error
    );
}

#[test]
fn recognizes_only_a_bind_conflict() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let error = TcpListener::bind(address).unwrap_err();
    assert!(legacy_bind_conflict(&format!("{address}: {error}")));
    assert!(!legacy_bind_conflict(&format!("genesis.json: {error}")));
    assert!(!legacy_bind_conflict(&format!(
        "{address}: not valid JSON at byte 1"
    )));
    assert!(!legacy_bind_conflict(&format!(
        "{address}: {}",
        std::io::Error::from_raw_os_error(2)
    )));
}

/// The first RPC can be sent as soon as the client announces its ports.
#[test]
fn no_ready_message_when_a_peer_port_is_taken() {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    for address in [tcp.local_addr().unwrap(), udp.local_addr().unwrap()] {
        let path = folder("busy-peer-port");
        let mut command = Command::new(program());
        command
            .args(["--genesis", GENESIS, "--data", path.to_str().unwrap()])
            .args(["--engine", "127.0.0.1:0", "--rpc", "127.0.0.1:0"])
            .args(["--listen", &address.to_string()]);
        let result = startup(&mut command, Instant::now() + Duration::from_secs(5));
        let failure = match result {
            Err(failure) => failure,
            Ok((mut process, _, _)) => {
                abort_start(&mut process);
                panic!("announced readiness with {address} in use");
            }
        };
        std::fs::remove_dir_all(path).unwrap();
        assert!(
            failure.address_in_use(std::env::var_os("CLIENT").is_some()),
            "{}",
            failure.error
        );
        assert!(
            failure.error.contains(&address.to_string()),
            "{}",
            failure.error
        );
        assert!(
            !failure.log.contains("other nodes can connect to")
                && !failure.log.contains("the consensus client can connect to"),
            "{}",
            failure.log
        );
    }
}

/// A second client would destroy what the first one writes.
#[test]
fn keeps_others_from_its_folder() {
    let mut client = Client::start("lock");
    let blocks = extend(&client, &first_of(&client), 1..=3);
    let other = Command::new(program())
        .args(["--genesis", GENESIS])
        .args(["--data", client.folder.to_str().unwrap()])
        .args(["--engine", &next_address(), "--rpc", &next_address()])
        .output()
        .unwrap();
    assert_eq!(other.status.code(), Some(1));
    let said = String::from_utf8(other.stderr).unwrap();
    assert!(said.contains("another client uses this folder"), "{said}");
    // After a crash there is nothing in the way. The last block comes from the disk here, so it is
    // there by then.
    client.user("debug_getRawBlock", "[\"0x3\"]");
    client.stop();
    let again = Client::start_in(client.folder.clone(), GENESIS);
    assert_eq!(again.text("eth_blockNumber", "[]"), "0x3");
    assert_eq!(chosen(&again, &hash_of(&blocks[2])), "VALID");
}

/// Whoever stops the client for a moment and lets it go on, as `Ctrl-Z` and `fg` do, shouldn't
/// break off the call that it is reading.
#[test]
fn keeps_its_connections_when_it_was_stopped() {
    let client = Client::start("stopped");
    let signal = |name: &str| {
        let process = client.process.id().to_string();
        let sent = Command::new("kill").args([name, &process]).status();
        assert!(sent.unwrap().success());
        std::thread::sleep(Duration::from_millis(200));
    };
    let mut stream = TcpStream::connect(&client.rpc).unwrap();
    let limit = Some(Duration::from_secs(20));
    stream.set_read_timeout(limit).unwrap();
    let body = request("eth_blockNumber", "[]");
    let head = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n",
        body.len()
    );
    // It waits for the first call, for the rest of one, and for the next one.
    let (first, rest) = body.split_at(body.len() / 2);
    for text in [&[&head[..20]][..], &[&head[20..], first], &[rest]] {
        std::thread::sleep(Duration::from_millis(100));
        signal("-STOP");
        signal("-CONT");
        stream.write_all(text.concat().as_bytes()).unwrap();
    }
    let mut answer = Vec::new();
    let mut some = [0; 1000];
    while !answer.ends_with(b"}") {
        let count = stream.read(&mut some).unwrap();
        assert!(count > 0, "it has hung up");
        answer.extend_from_slice(&some[..count]);
    }
    let answer = String::from_utf8(answer).unwrap();
    assert!(answer.contains("\"result\":\"0x0\""), "{answer}");
}

/// Anybody can make a contract whose code is also a node of a trie. Such code has another
/// name on the disk, and has to be found there.
#[test]
fn finds_code_that_is_also_a_node() {
    let account = RECEIVER.trim_start_matches("0x");
    let text = std::fs::read_to_string(GENESIS).unwrap();
    let start = "\"alloc\": {";
    let more = format!("{start}\"{account}\": {{\"balance\": \"0x0\", \"code\": \"0xc22001\"}},");
    assert_eq!(text.matches(start).count(), 1);
    let genesis = GenesisFile::new("code-node", &text.replace(start, &more));

    let mut made = Vec::new();
    for name in ["code-node", "code-node-other"] {
        let mut first = Client::start_in(folder(name), &genesis);
        first.stop();
        // Now nothing of the first block is in memory.
        let client = Client::start_in(first.folder.clone(), &genesis);
        first.folder = PathBuf::new();
        let code = client.user("eth_getCode", &format!("[\"{RECEIVER}\",\"latest\"]"));
        assert_eq!(write(at(&code, &["result"])), "\"0xc22001\"");
        if made.is_empty() {
            client.text("eth_sendRawTransaction", &format!("[\"{}\"]", TRANSFERS[0]));
            made = extend(&client, &first_of(&client), 1..=1);
        } else {
            assert_eq!(status(&client.insert(&made[0])), "VALID");
            assert_eq!(chosen(&client, &hash_of(&made[0])), "VALID");
        }
        // 0xc2 isn't an instruction, so the call fails.
        let receipts = client.user("eth_getBlockReceipts", "[\"0x1\"]");
        let text = write(at(&receipts, &["result"]));
        assert_eq!(text.matches("\"status\":\"0x0\"").count(), 1, "{text}");
    }
}

/// The disk with the log may be full.
#[cfg(target_os = "linux")]
#[test]
fn goes_on_without_a_log() {
    let folder = folder("no-log");
    let (engine, rpc) = (next_address(), next_address());
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let process = Command::new(program())
        .args(["--genesis", GENESIS, "--data", folder.to_str().unwrap()])
        .args(["--engine", &engine, "--rpc", &rpc])
        .stdout(full)
        .spawn()
        .unwrap();
    wait_until("it doesn't start", &|| TcpStream::connect(&rpc).is_ok());
    let secret = std::fs::read_to_string(folder.join("jwt.hex")).unwrap();
    let client = Client {
        process,
        folder,
        engine,
        rpc,
        secret: hex(&secret).unwrap(),
    };
    extend(&client, &first_of(&client), 1..=3);
    assert_eq!(client.text("eth_blockNumber", "[]"), "0x3");
}

/// A chain that leaves the own one before the state that a restart begins with.
#[test]
fn follows_another_chain_after_a_restart() {
    let client = Client::start("reorg");
    let first = first_of(&client);
    let ours = extend(&client, &first, 1..=330);
    let start = hash_of(&ours[119]);
    let theirs = extend(&client, &start, 122..=200);

    for does_restart in [false, true] {
        let mut other = Client::start("reorg-other");
        for block in &ours {
            assert_eq!(status(&other.insert(block)), "VALID");
        }
        let head = hash_of(&ours[329]);
        assert_eq!(chosen(&other, &head), "VALID");
        // There is a state on disk after some later block than number 120.
        let mut folder = other.folder.clone();
        if does_restart {
            std::thread::sleep(Duration::from_millis(500));
            other.stop();
            folder = std::mem::take(&mut other.folder);
            other = Client::start_in(folder.clone(), GENESIS);
        }
        assert_eq!(chosen(&other, &head), "VALID");
        for block in &theirs {
            other.insert(block);
        }
        let last = hash_of(&theirs[78]);
        wait_until("it doesn't follow the other chain", &|| {
            chosen(&other, &last) == "VALID"
        });
        assert_eq!(other.text("eth_blockNumber", "[]"), "0xc7");
        // And back again.
        assert_eq!(chosen(&other, &head), "VALID");
        drop(other);
        let _ = std::fs::remove_dir_all(folder);
    }
}

/// With every block finalized, the state on disk is the one after the head or a little before
/// that, and older ones are there too.
#[test]
fn starts_at_the_last_block() {
    let mut client = Client::start("finalized");
    let mut parent = first_of(&client);
    for slot in 1..=200 {
        let made = client.make(&parent, slot);
        assert_eq!(status(&client.insert(&made)), "VALID");
        parent = hash_of(&made);
        let choice = format!(
            "[{{\"headBlockHash\":\"{parent}\",\"safeBlockHash\":\"{parent}\",\
             \"finalizedBlockHash\":\"{parent}\"}},null]"
        );
        client.engine("engine_forkchoiceUpdatedV4", &choice);
        if slot >= 64 && slot % 13 == 0 {
            std::thread::sleep(Duration::from_millis(250));
            client.stop();
            client = Client::start_in(std::mem::take(&mut client.folder), GENESIS);
            let block = client.user("eth_getBlockByNumber", "[\"latest\",false]");
            let found = at(&block, &["result", "hash"]).text().unwrap();
            assert_eq!(found, parent, "slot {slot}");
        }
    }
}

/// The last lines of the index didn't get to the disk, and neither did the last of the
/// blocks that it names.
#[test]
fn starts_after_a_power_cut() {
    let mut client = Client::start("power");
    let blocks = extend(&client, &first_of(&client), 1..=400);
    std::thread::sleep(Duration::from_millis(500));
    client.stop();
    let cut = |name: &str, share: u64| {
        let path = client.folder.join(name);
        let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        let size = file.metadata().unwrap().len();
        // Zeros come back for what wasn't written.
        file.set_len(size - size / share).unwrap();
        file.set_len(size).unwrap();
    };
    cut("blocks/all", 12);
    cut("blocks/index", 20);
    let again = Client::start_in(client.folder.clone(), GENESIS);
    let number = u64::from_str_radix(&again.text("eth_blockNumber", "[]")[2..], 16).unwrap();
    assert!(number > 330 && number < 380, "{number}");
    for block in &blocks[number as usize..] {
        assert_eq!(status(&again.insert(block)), "VALID");
    }
    assert_eq!(chosen(&again, &hash_of(&blocks[399])), "VALID");
}

/// The secret and the node's key were empty after a power cut. Others are made then, but not
/// for a file with something wrong in it, which somebody may still want.
#[test]
fn starts_with_empty_keys() {
    let options = ["--listen", "127.0.0.1:0"];
    let mut client = Client::start_with(folder("empty-keys"), GENESIS, &options);
    // The RPC port is bound before the node key is written. Wait for an answer.
    assert_eq!(client.text("eth_blockNumber", "[]"), "0x0");
    client.stop();
    let paths = ["jwt.hex", "nodekey.hex"].map(|name| client.folder.join(name));
    for path in &paths {
        assert_eq!(std::fs::read(path).unwrap().len(), 66);
        std::fs::write(path, "").unwrap();
    }
    let mut again = Client::start_with(client.folder.clone(), GENESIS, &options);
    assert_ne!(again.secret, client.secret);
    extend(&again, &first_of(&again), 1..=1);
    again.stop();
    for path in &paths {
        assert_eq!(std::fs::read(path).unwrap().len(), 66);
    }
    std::fs::write(&paths[0], "0x12").unwrap();
    let ended = Command::new(program())
        .args(["--genesis", GENESIS])
        .args(["--data", client.folder.to_str().unwrap()])
        .args(["--engine", &next_address(), "--rpc", &next_address()])
        .output()
        .unwrap();
    assert!(!ended.status.success());
    assert_eq!(std::fs::read(&paths[0]).unwrap(), b"0x12");
}

/// Signs a transaction of the private key 1 that makes a contract.
pub fn creation(nonce: u64, gas: u64, code: &[u8], random: &mut Random) -> Vec<u8> {
    let mut secret = [0; 32];
    secret[31] = 1;
    let key = Key::new(secret, random).unwrap();
    let mut fields = Vec::new();
    put_u64(&mut fields, 1337);
    put_u64(&mut fields, nonce);
    put_u64(&mut fields, 1_000_000_000);
    put_u64(&mut fields, 3_000_000_000);
    put_u64(&mut fields, gas);
    put_bytes(&mut fields, &[]);
    put_u64(&mut fields, 0);
    put_bytes(&mut fields, code);
    put_list(&mut fields, &[]);
    let mut message = vec![2];
    put_list(&mut message, &fields);
    let made = key.sign(&keccak256(&message), random);
    put_u64(&mut fields, made.odd as u64);
    for part in [made.r, made.s] {
        let start = part.iter().position(|byte| *byte != 0).unwrap();
        put_bytes(&mut fields, &part[start..]);
    }
    let mut out = vec![2];
    put_list(&mut out, &fields);
    out
}

/// The consensus client gets a block in time, however slow the transactions are.
#[test]
fn makes_blocks_in_time() {
    let client = Client::start_in(folder("slow"), GENESIS_1);
    let first = first_of(&client);
    // Calls the pairing on BN254 for two pairs, again and again.
    let code = [
        0x5b, 0x60, 0, 0x60, 0, 0x61, 1, 0x80, 0x60, 0, 0x60, 8, 0x5a, 0xfa, 0x50, 0x60, 0, 0x56,
    ];
    let mut random = Random::new([9; 32]);
    for nonce in 0..6 {
        let raw = creation(nonce, 10_000_000, &code, &mut random);
        client.text("eth_sendRawTransaction", &format!("[\"{}\"]", to_hex(&raw)));
    }
    client.text("eth_sendRawTransaction", &format!("[\"{}\"]", TRANSFERS[0]));
    // At once: the first try may not be over yet.
    let answer = client.choose(&first, &attributes(1));
    let id = at(&answer, &["result", "payloadId"]).text().unwrap();
    let get = |id: &str| client.engine("engine_getPayloadV6", &format!("[\"{id}\"]"));
    let start = Instant::now();
    let made = at(&get(id), &["result"]).clone();
    let time = start.elapsed();
    assert!(time < Duration::from_millis(1000), "{time:?}");
    assert_eq!(status(&client.insert(&made)), "VALID");
    let mut found = write(at(&made, &["executionPayload", "transactions"]));
    assert_eq!(write(&made), write(at(&get(id), &["result"])));

    // A slot later it is.
    let answer = client.choose(&hash_of(&made), &attributes(2));
    let id = at(&answer, &["result", "payloadId"]).text().unwrap();
    std::thread::sleep(Duration::from_secs(4));
    let start = Instant::now();
    let made = at(&get(id), &["result"]).clone();
    let time = start.elapsed();
    assert!(time < Duration::from_millis(200), "{time:?}");
    assert_eq!(status(&client.insert(&made)), "VALID");
    found += &write(at(&made, &["executionPayload", "transactions"]));
    // The other one is in one of them, or in one of the next two if the slow ones
    // were all done in time and filled these.
    let mut last = made;
    for slot in 3..5 {
        if found.contains(TRANSFERS[0]) {
            break;
        }
        let answer = client.choose(&hash_of(&last), &attributes(slot));
        let id = at(&answer, &["result", "payloadId"]).text().unwrap();
        std::thread::sleep(Duration::from_secs(4));
        last = at(&get(id), &["result"]).clone();
        assert_eq!(status(&client.insert(&last)), "VALID");
        found += &write(at(&last, &["executionPayload", "transactions"]));
    }
    assert_eq!(found.matches(TRANSFERS[0]).count(), 1, "{found}");
}

// Include the file names as well as their bytes to catch a migration or cleanup.
// Only read the database files, never the node's identity or authentication files.
fn database_files(dir: &std::path::Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut all = Vec::new();
    for path in [
        dir.to_owned(),
        dir.join("tries"),
        dir.join("blocks"),
        dir.join("blocks.new"),
        dir.join("flat"),
    ] {
        if !path.is_dir() {
            continue;
        }
        for item in std::fs::read_dir(path).unwrap() {
            let entry = item.unwrap().path();
            let name = entry.file_name().unwrap().to_str().unwrap();
            let stored = matches!(
                name,
                "head" | "head.new" | "blocks" | "index" | "all" | "lock"
            ) || name.starts_with("pieces-")
                || name.starts_with("table-")
                || name.starts_with("base-")
                || name.starts_with("log-");
            let bytes = if stored && entry.is_file() {
                std::fs::read(&entry).unwrap()
            } else {
                Vec::new()
            };
            all.push((entry, bytes));
        }
    }
    all.sort();
    all
}

fn inspect(dir: &std::path::Path, genesis: &str, expected: &str, ok: bool) {
    inspect_mode(dir, genesis, expected, ok, false);
}

fn inspect_mode(dir: &std::path::Path, genesis: &str, expected: &str, ok: bool, deep: bool) {
    let before = database_files(dir);
    let mut cmd = Command::new(program());
    cmd.args(["check-db", "--genesis", genesis, "--data"])
        .arg(dir);
    if deep {
        cmd.arg("--deep");
    }
    let out = cmd.output().unwrap();
    let message = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.status.code(),
        Some(if ok { 0 } else { 1 }),
        "expected {expected}, got {message}"
    );
    assert!(
        message.contains(expected),
        "expected {expected}, got {message}"
    );
    assert!(
        before == database_files(dir),
        "check-db changed the database"
    );
}

#[test]
fn check_db_never_runs_recovery() {
    let absent = folder("check-absent");
    inspect(&absent, GENESIS, "lock", false);
    assert!(!absent.exists());

    let mut client = Client::start("check-db");
    client.text("eth_sendRawTransaction", &format!("[\"{}\"]", TRANSFERS[0]));
    extend(&client, &first_of(&client), 1..=1);
    // Reading the block from disk waits for the background writer. Without that, the client
    // could change the files while they are compared.
    client.text("debug_getRawBlock", "[\"0x1\"]");
    inspect(&client.folder, GENESIS, "cannot lock", false);
    inspect_mode(&client.folder, GENESIS, "cannot lock", false, true);
    client.stop();
    let dir = &client.folder;
    std::fs::write(dir.join("tries/table-999"), b"leftover").unwrap();
    // A normal start without --flat could discard this optional index.
    std::fs::create_dir_all(dir.join("flat")).unwrap();
    std::fs::write(dir.join("flat/base-7"), b"leave me alone").unwrap();
    inspect(dir, GENESIS, "2 records (2 packed)", true);
    inspect_mode(dir, GENESIS, "saved block 0, state root", true, true);
    inspect(dir, GENESIS_1, "genesis mismatch", false);
    let index = dir.join("blocks/index");
    let original = std::fs::read(&index).unwrap();
    let mut torn = original.clone();
    torn.extend_from_slice(&[0xf9, 0x12]);
    std::fs::write(&index, torn).unwrap();
    inspect(
        dir,
        GENESIS,
        &format!("index at byte {}", original.len()),
        false,
    );
    std::fs::write(&index, original).unwrap();
    let blocks = dir.join("blocks/all");
    let bytes = std::fs::read(&blocks).unwrap();
    let mut corrupt = bytes.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    std::fs::write(&blocks, corrupt).unwrap();
    inspect(dir, GENESIS, "checksum mismatch", false);
    let mut bad_size = bytes.clone();
    bad_size[0] ^= 1;
    std::fs::write(&blocks, bad_size).unwrap();
    inspect(dir, GENESIS, "packed length mismatch", false);
    let mut long = bytes.clone();
    long.push(1);
    std::fs::write(&blocks, long).unwrap();
    inspect(dir, GENESIS, "unindexed tail", false);
    std::fs::write(&blocks, &bytes[..bytes.len() - 1]).unwrap();
    inspect(dir, GENESIS, "invalid blocks range", false);
}

#[test]
fn check_db_distinguishes_old_and_mixed_records() {
    let mut client = Client::start("check-mixed");
    let header = hex(&client.text("debug_getRawHeader", "[\"0x0\"]")).unwrap();
    let block = hex(&client.text("debug_getRawBlock", "[\"0x0\"]")).unwrap();
    client.stop();
    let dir = &client.folder;
    // Recreate the oldest layout with an unpacked genesis, no hash list and no sum.
    let mut fields = header;
    put_u64(&mut fields, 0);
    put_u64(&mut fields, block.len() as u64);
    put_u64(&mut fields, 0);
    let mut line = Vec::new();
    put_list(&mut line, &fields);
    std::fs::remove_dir_all(dir.join("blocks")).unwrap();
    std::fs::write(dir.join("blocks"), &block).unwrap();
    std::fs::write(dir.join("index"), &line).unwrap();
    inspect(dir, GENESIS, "1 records (0 packed)", true);

    // The legacy index stored complete hashes. A truncated final hash
    // must not disappear when the index is converted to prefixes.
    put_bytes(&mut fields, &[1; 31]);
    let mut damaged = Vec::new();
    put_list(&mut damaged, &fields);
    std::fs::write(dir.join("index"), damaged).unwrap();
    inspect(dir, GENESIS, "WrongLength", false);
    std::fs::write(dir.join("index"), line).unwrap();

    // Even an old record without a checksum has to match its index header.
    let mut other = block.clone();
    let mut parts = rlp::Reader::of_list(&block).unwrap();
    let header = parts.raw().unwrap();
    let end = block.len() - parts.rest().len();
    assert!(!header.is_empty());
    other[end - 1] ^= 1;
    std::fs::write(dir.join("blocks"), other).unwrap();
    inspect(dir, GENESIS, "block header differs from index", false);
    std::fs::write(dir.join("blocks"), block).unwrap();
    std::fs::create_dir(dir.join("blocks.new")).unwrap();
    std::fs::rename(dir.join("index"), dir.join("blocks.new/index")).unwrap();
    inspect(dir, GENESIS, "unfinished directory migration", false);
    // Only a normal start completes the interrupted move and appends a new record.
    let mut again = Client::start_in(dir.clone(), GENESIS);
    again.text("eth_sendRawTransaction", &format!("[\"{}\"]", TRANSFERS[0]));
    extend(&again, &first_of(&again), 1..=1);
    again.text("debug_getRawBlock", "[\"0x1\"]");
    again.stop();
    inspect(dir, GENESIS, "2 records (1 packed)", true);
    inspect(dir, GENESIS, "1 records without checksums", true);
}

/// Keep the block and its first three parts as the client wrote them. Give
/// the fourth part a valid checksum even when its contents are inconsistent.
#[test]
fn check_db_understands_each_form_of_transaction_extras() {
    let mut client = Client::start("check-extras");
    for raw in &TRANSFERS[..2] {
        client.text("eth_sendRawTransaction", &format!("[\"{raw}\"]"));
    }
    extend(&client, &first_of(&client), 1..=1);
    client.text("debug_getRawBlock", "[\"0x1\"]");
    client.stop();
    let dir = &client.folder;
    let all = dir.join("blocks/all");
    let index = dir.join("blocks/index");
    let original = std::fs::read(&all).unwrap();
    let lines = std::fs::read(&index).unwrap();
    let mut reader = rlp::Reader::new(&lines);
    let first = reader.raw().unwrap();
    let mut second = reader.list().unwrap();
    reader.finish().unwrap();
    let header = second.raw().unwrap();
    let offset = second.u64().unwrap();
    let sizes = [
        second.u64().unwrap(),
        second.u64().unwrap(),
        second.u64().unwrap(),
    ];
    let starts = second.bytes().unwrap();
    assert_eq!(starts.len(), 16);
    let at = offset as usize;
    let tail = u32::from_le_bytes(original[at + 12..at + 16].try_into().unwrap()) as usize;
    assert_eq!(tail, 2 * (20 + 32));
    let (prefix, both) = original.split_at(original.len() - tail);
    let (addresses, names) = both.split_at(40);

    let check = |extras: &[u8], prefixes: &[u8], expected: &str, ok: bool| {
        let mut bytes = prefix.to_vec();
        bytes[at + 12..at + 16].copy_from_slice(&(extras.len() as u32).to_le_bytes());
        bytes.extend_from_slice(extras);
        let mut stored = bytes[at..].to_vec();
        stored.rotate_left(16);
        let mut fields = header.to_vec();
        put_u64(&mut fields, offset);
        for n in sizes {
            put_u64(&mut fields, n);
        }
        put_bytes(&mut fields, prefixes);
        put_bytes(&mut fields, &keccak256(&stored)[..8]);
        put_u64(&mut fields, stored.len() as u64);
        let mut updated = first.to_vec();
        put_list(&mut updated, &fields);
        std::fs::write(&all, bytes).unwrap();
        std::fs::write(&index, updated).unwrap();
        inspect(dir, GENESIS, expected, ok);
    };
    for extras in [&[][..], addresses, names, both] {
        check(extras, starts, "2 records (2 packed)", true);
    }
    check(&both[1..], starts, "wrong extras length", false);
    check(&addresses[..20], starts, "wrong extras length", false);
    check(
        names,
        &starts[..8],
        "wrong transaction hash prefix length",
        false,
    );
    let mut wrong = names.to_vec();
    wrong[31] ^= 1;
    check(&wrong, starts, "wrong transaction hash in extras", false);
    let mut other = starts.to_vec();
    other[0] ^= 1;
    check(addresses, &other, "differs from index prefix", false);
}

#[test]
fn check_db_rejects_incomplete_heads_and_reports_snap_progress() {
    let mut client = Client::start("check-head");
    client.stop();
    let dir = &client.folder;
    let path = dir.join("tries/head");
    let raw = std::fs::read(&path).unwrap();
    let mut damaged = raw.clone();
    damaged[4] = 5;
    std::fs::write(&path, damaged).unwrap();
    inspect(dir, GENESIS, "unknown format", false);
    for n in [0, 7, 47, 48, 55, 56, 63, 64, 87, 95] {
        std::fs::write(&path, &raw[..n]).unwrap();
        inspect(
            dir,
            GENESIS,
            if n < 64 {
                "damaged header"
            } else {
                "incomplete block hash"
            },
            false,
        );
    }
    let mut missing = raw.clone();
    missing[64] ^= 1;
    std::fs::write(&path, missing).unwrap();
    inspect(dir, GENESIS, "missing from the index", false);
    let mut progress = raw;
    progress.extend_from_slice(b"some progress");
    std::fs::write(&path, &progress).unwrap();
    inspect(dir, GENESIS, "13 Snap progress bytes", true);
    inspect_mode(dir, GENESIS, "reachability not checked", false, true);
    let report = inspection::run(dir, GENESIS, &["--deep"], 1);
    assert_eq!(at(&report, &["error", "stage"]).text(), Some("state"));
    assert_eq!(at(&report, &["flat", "status"]).text(), Some("not_checked"));
}

#[test]
fn check_db_deep_reads_the_saved_root_and_the_whole_table() {
    let mut client = Client::start("check-deep");
    let genesis = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let root = at(&genesis, &["result", "stateRoot"]).text().unwrap();
    client.stop();
    let dir = &client.folder;
    let deep = |message: &str, ok| inspect_mode(dir, GENESIS, message, ok, true);
    deep(&format!("state root {root} reachable"), true);
    let head = std::fs::read(dir.join("tries/head")).unwrap();
    let word = |i| u64::from_le_bytes(head[i..i + 8].try_into().unwrap());
    let table = dir.join(format!("tries/table-{}", word(16)));
    let mut slots = std::fs::read(&table).unwrap();
    let last = slots.len() - 16;
    assert_eq!(slots[last..], [0; 16]);
    slots[last] = 1;
    std::fs::write(&table, &slots).unwrap();
    inspect(dir, GENESIS, "structure OK", true);
    deep("nonzero data", false);
    slots[last] = 0;
    std::fs::write(&table, &slots).unwrap();

    let path = dir.join(format!("tries/pieces-{}", word(8)));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[16 + 36] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    inspect(dir, GENESIS, "structure OK", true);
    deep("hash mismatch", false);
}

// Put one account, its storage and its code in the pending log. The code is
// itself a trie encoding and therefore has an alternate physical name.
#[test]
fn check_db_deep_distinguishes_stale_hints_from_missing_state() {
    let dir = folder("check-hints");
    std::fs::create_dir_all(&dir).unwrap();
    let genesis = dir.join("genesis.json");
    let mut json = parse(&std::fs::read(GENESIS).unwrap()).unwrap();
    let Json::Object(fields) = &mut json else {
        panic!()
    };
    let alloc = fields.iter_mut().find(|(name, _)| name == "alloc").unwrap();
    alloc.1 = parse(br#"{
      "0x0000000000000000000000000000000000000001": {
        "balance":"0x01", "code":"0xc22001",
        "storage":{"0x0000000000000000000000000000000000000000000000000000000000000000":"0x0000000000000000000000000000000000000000000000000000000000000001"}
      }
    }"#).unwrap();
    std::fs::write(&genesis, write(&json)).unwrap();
    let path = genesis.to_str().unwrap();
    let mut client = Client::start_in(dir.clone(), path);
    client.stop();
    let deep = |message: &str, ok| inspect_mode(&dir, path, message, ok, true);
    deep(
        "1 account leaves, 1 storage leaves, 1 code references",
        true,
    );
    deep("1 nonzero hints, 0 stale hints", true);
    let report = inspection::run(&dir, path, &["--deep"], 0);
    assert_eq!(at(&report, &["flat", "status"]).text(), Some("absent"));

    let head = std::fs::read(dir.join("tries/head")).unwrap();
    let id = u64::from_le_bytes(head[8..16].try_into().unwrap());
    assert_eq!(u64::from_le_bytes(head[48..56].try_into().unwrap()), 16);
    let file = dir.join(format!("tries/pieces-{id}"));
    let original = std::fs::read(&file).unwrap();
    let mut records = Vec::new();
    let mut start = 16;
    while start < original.len() {
        let n = u32::from_le_bytes(original[start..start + 4].try_into().unwrap()) as usize;
        let body = start + 36..start + 36 + n;
        start = body.end.next_multiple_of(16);
        if n != 0 {
            // The client also persists the empty code.
            records.push(body);
        }
    }
    records.sort_by_key(|body| body.len());
    let [code, storage, account] = &records[..] else {
        panic!()
    };
    let hint = account.end - 8..account.end;
    for place in [
        u64::MAX,
        (((code.start - 36) as u64 / 16) << 24) | code.len() as u64,
    ] {
        let mut stale = original.clone();
        stale[hint.clone()].copy_from_slice(&place.to_le_bytes());
        std::fs::write(&file, stale).unwrap();
        deep("1 stale hints (0 without fallback)", true);
    }
    // A stale length can be recovered using the complete indexed copy.
    let place = u64::from_le_bytes(original[hint.clone()].try_into().unwrap());
    for wrong in [
        place - 1,
        place + 1,
        place - storage.len() as u64,
        place | 0xff_ffff,
    ] {
        let mut stale = original.clone();
        stale[hint.clone()].copy_from_slice(&wrong.to_le_bytes());
        std::fs::write(&file, stale).unwrap();
        deep("1 wrong-length hints", true);
        let report = inspection::run(&dir, path, &["--deep"], 0);
        for field in ["stale", "wrong_length", "recovered"] {
            assert_eq!(
                at(&report, &["hints", field]),
                &Json::Number(String::from("1"))
            );
        }
        assert_eq!(
            at(&report, &["hints", "first", "reason"]).text(),
            Some("length")
        );
    }

    let mut zero = original.clone();
    zero[hint].fill(0);
    std::fs::write(&file, zero).unwrap();
    deep("0 nonzero hints, 0 stale hints", true);

    // Replace a piece with unrelated but correctly hashed bytes. Every
    // record is valid in isolation. Only the state walk can spot the loss.
    for (body, why) in [
        (code, "missing code"),
        (storage, "missing storage node"),
        (account, "missing account node"),
    ] {
        let mut missing = original.clone();
        missing[body.clone()].fill(0x55);
        let hash = keccak256(&missing[body.clone()]);
        missing[body.start - 32..body.start].copy_from_slice(&hash);
        std::fs::write(&file, missing).unwrap();
        inspect(&dir, path, "structure OK", true);
        deep(why, false);
    }
}

#[test]
fn check_db_deep_follows_retained_parents_of_a_finalized_block() {
    let mut client = Client::start_with(folder("check-ancestors"), GENESIS, &["--flat", "on"]);
    wait_until("flat genesis not saved", &|| {
        client.folder.join("flat/head").is_file()
    });
    let first = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let genesis_root = hex(at(&first, &["result", "stateRoot"]).text().unwrap()).unwrap();
    client.text("eth_sendRawTransaction", &format!("[\"{}\"]", TRANSFERS[0]));
    let blocks = extend(&client, &first_of(&client), 1..=64);
    let last = blocks.last().unwrap();
    let hash = hash_of(last);
    let saved = hex(&hash).unwrap();
    let root = at(last, &["executionPayload", "stateRoot"]).text().unwrap();
    let choice = format!(
        "[{{\"headBlockHash\":\"{hash}\",\"safeBlockHash\":\"{hash}\",\
         \"finalizedBlockHash\":\"{hash}\"}},null]"
    );
    client.engine("engine_forkchoiceUpdatedV4", &choice);
    let dir = &client.folder;
    let head = dir.join("tries/head");
    wait_until("state not saved", &|| {
        std::fs::read(&head).unwrap().get(64..96) == Some(saved.as_slice())
    });
    client.stop();
    let dir = &client.folder;
    let deep = |message: &str, ok| inspect_mode(dir, GENESIS, message, ok, true);
    deep(
        &format!("saved block 64, state root {root} reachable"),
        true,
    );
    deep("ancestors: 1 reachable, 63 roots absent", true);
    let report = inspection::run(dir, GENESIS, &["--deep"], 0);
    assert_eq!(at(&report, &["flat", "status"]).text(), Some("match"));
    assert_eq!(
        at(&report, &["flat", "base_root"]).bytes().unwrap(),
        genesis_root
    );
    assert_ne!(at(&report, &["flat", "last_log"]), &Json::Null);
    assert_eq!(at(&report, &["structure", "state_root"]).text(), Some(root));

    // The genesis root can be pruned. While it is present, the checker
    // must still follow its children, even those no longer in block 64.
    let head = std::fs::read(&head).unwrap();
    let id = u64::from_le_bytes(head[8..16].try_into().unwrap());
    let file = dir.join(format!("tries/pieces-{id}"));
    let bytes = std::fs::read(&file).unwrap();
    let mut pieces = std::collections::BTreeMap::new();
    let mut start = 16;
    while start < bytes.len() {
        let n = u32::from_le_bytes(bytes[start..start + 4].try_into().unwrap()) as usize;
        let body = start + 36..start + 36 + n;
        pieces.insert(bytes[start + 4..start + 36].to_vec(), body.clone());
        start = body.end.next_multiple_of(16);
    }
    let children = |hash: &[u8]| {
        let node = &bytes[pieces[hash].clone()];
        trie::parts_below(node)
            .unwrap()
            .0
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>()
    };
    let new = children(&hex(root).unwrap());
    let old = children(&genesis_root)
        .into_iter()
        .find(|name| !new.contains(name))
        .unwrap();
    for (name, message, ok) in [
        (old.as_slice(), "retained block 0", false),
        (
            genesis_root.as_slice(),
            "ancestors: 0 reachable, 64 roots absent",
            true,
        ),
    ] {
        let mut other = bytes.clone();
        let body = &pieces[name];
        other[body.clone()].fill(0x55);
        let digest = keccak256(&other[body.clone()]);
        other[body.start - 32..body.start].copy_from_slice(&digest);
        std::fs::write(&file, other).unwrap();
        deep(message, ok);
    }
}
