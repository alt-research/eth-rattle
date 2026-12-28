// What the client does when something is wrong with its computer, or when others try to keep
// it from making blocks.

use super::*;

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
                "head" | "blocks" | "index" | "all" | "lock" | "base-7"
            ) || name.starts_with("pieces-")
                || name.starts_with("table-");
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
    let before = database_files(dir);
    let out = Command::new(program())
        .args(["check-db", "--genesis", genesis, "--data"])
        .arg(dir)
        .output()
        .unwrap();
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
    inspect(&client.folder, GENESIS, "cannot lock", false);
    // Reading the block from disk waits for the background writer.
    client.text("debug_getRawBlock", "[\"0x1\"]");
    client.stop();
    let dir = &client.folder;
    std::fs::write(dir.join("tries/table-999"), b"leftover").unwrap();
    // A normal start without --flat could discard this optional index.
    std::fs::create_dir_all(dir.join("flat")).unwrap();
    std::fs::write(dir.join("flat/base-7"), b"leave me alone").unwrap();
    inspect(dir, GENESIS, "2 records (2 packed)", true);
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
}
