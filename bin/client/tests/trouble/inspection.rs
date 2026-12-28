use super::*;

pub(super) fn run(dir: &std::path::Path, genesis: &str, flags: &[&str], code: i32) -> Json {
    let before = database_files(dir);
    let output = Command::new(program())
        .args(["check-db", "--json", "--genesis", genesis])
        .args(flags)
        .arg("--data")
        .arg(dir)
        .output()
        .unwrap();
    let message = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(code),
        "{message} {:?}",
        output.stderr
    );
    assert!(output.stderr.is_empty());
    assert_eq!(message.lines().count(), 1);
    let report = parse(&output.stdout).unwrap();
    assert_eq!(
        at(&report, &["schema_version"]),
        &Json::Number(String::from("1"))
    );
    assert_eq!(at(&report, &["ok"]), &Json::Bool(code == 0));
    assert!(before == database_files(dir), "check-db changed files");
    report
}

#[test]
fn check_db_json_includes_failures_and_skipped_sections() {
    let dir = folder("json-no-lock");
    for (flags, code, stage) in [
        (&["--deep", "--deep"][..], 2, "arguments"),
        (&["--json"][..], 2, "arguments"),
        (&["--deep"][..], 1, "lock"),
    ] {
        let report = run(&dir, GENESIS, flags, code);
        assert_eq!(at(&report, &["error", "stage"]).text(), Some(stage));
        assert_eq!(at(&report, &["structure"]), &Json::Null);
    }
    let report = run(&dir, "bad \"name\"\n.json", &[], 1);
    assert_eq!(at(&report, &["error", "stage"]).text(), Some("genesis"));
    assert!(!dir.exists());

    let mut client = Client::start("json-partial");
    assert_eq!(
        at(
            &run(&client.folder, GENESIS, &["--deep"], 1),
            &["error", "stage"]
        )
        .text(),
        Some("lock")
    );
    client.stop();
    let dir = &client.folder;
    let flat = dir.join("flat");
    std::fs::create_dir_all(&flat).unwrap();
    std::fs::write(flat.join("base-99"), b"unpublished").unwrap();
    let report = run(dir, GENESIS, &["--deep"], 0);
    assert_eq!(at(&report, &["flat", "status"]).text(), Some("no_head"));
    std::fs::write(flat.join("head"), b"broken").unwrap();
    let basic = run(dir, GENESIS, &[], 0);
    assert_eq!(at(&basic, &["mode"]).text(), Some("basic"));
    assert_eq!(at(&basic, &["flat", "status"]).text(), Some("not_checked"));
    assert_eq!(at(&basic, &["table"]), &Json::Null);
    let report = run(dir, GENESIS, &["--deep"], 1);
    assert_eq!(at(&report, &["error", "stage"]).text(), Some("flat"));
    assert_eq!(at(&report, &["flat", "status"]).text(), Some("error"));
    assert!(at(&report, &["state", "accounts"]) != &Json::Null);
}

#[test]
fn check_db_flat_checks_shared_storage_per_account_and_counts_extra_keys() {
    // Two accounts with exactly the same storage trie. Changing only
    // the second account's flat slot must not escape detection.
    let dir = folder("json-flat");
    std::fs::create_dir_all(&dir).unwrap();
    let genesis = dir.join("genesis.json");
    let mut json = parse(&std::fs::read(GENESIS).unwrap()).unwrap();
    let Json::Object(fields) = &mut json else {
        panic!()
    };
    let alloc = fields.iter_mut().find(|(name, _)| name == "alloc").unwrap();
    let entry = parse(br#"{"balance":"0x01","storage":{
         "0x0000000000000000000000000000000000000000000000000000000000000000":"0x0000000000000000000000000000000000000000000000000000000000000001"}}"#).unwrap();
    let a = to_hex(&[7; 20]);
    let b = to_hex(&[8; 20]);
    alloc.1 = Json::Object(vec![(a.clone(), entry.clone()), (b, entry)]);
    std::fs::write(&genesis, write(&json)).unwrap();
    let path = genesis.to_str().unwrap();
    let mut client = Client::start_with(dir.clone(), path, &["--flat", "on"]);
    let block = client.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let root: [u8; 32] = at(&block, &["result", "stateRoot"])
        .bytes()
        .unwrap()
        .try_into()
        .unwrap();
    let proof = client.user("eth_getProof", &format!("[\"{a}\",[],\"latest\"]"));
    let mut account = vec![16, 1, 1];
    account.extend_from_slice(&at(&proof, &["result", "storageHash"]).bytes().unwrap());
    let folder = dir.join("flat");
    wait_until("flat head not published", &|| folder.join("head").is_file());
    client.stop();

    let check = |status: &str, code| {
        let report = run(&dir, path, &["--deep"], code);
        assert_eq!(
            at(&report, &["flat", "status"]).text(),
            Some(status),
            "{report:?}"
        );
        report
    };
    let report = check("match", 0);
    for key in ["accounts_matched", "slots_matched"] {
        assert_eq!(
            at(&report, &["flat", key]),
            &Json::Number(String::from("2"))
        );
    }
    inspect_mode(&dir, path, "flat: matches saved trie", true, true);

    let number = match at(&report, &["flat", "base"]) {
        Json::Number(n) => n,
        _ => panic!("no base number"),
    };
    for name in [
        String::from("head"),
        format!("base-{number}"),
        format!("base-{number}.filter"),
    ] {
        let file = folder.join(name);
        let original = std::fs::read(&file).unwrap();
        let mut damaged = original.clone();
        damaged[0] ^= 1;
        std::fs::write(&file, damaged).unwrap();
        let report = check("error", 1);
        assert_eq!(at(&report, &["error", "stage"]).text(), Some("flat"));
        std::fs::write(&file, original).unwrap();
    }

    // Rebuild checksum-valid files with one deliberately wrong entry.
    for fault in ["none", "account", "slot", "missing", "extra", "stale"] {
        let base = if fault == "stale" { [1; 32] } else { root };
        let (flat, filling) = node::Flat::start(folder.to_str().unwrap(), &base, [37; 16]).unwrap();
        let slot = keccak256(&[0; 32]);
        for i in [7, 8] {
            let address = keccak256(&[i; 20]);
            let mut value = account.clone();
            if fault == "account" && i == 8 {
                value[2] = 2;
            }
            filling.add(&flat.account(&address), &value).unwrap();
            if fault == "missing" && i == 8 {
                continue;
            }
            let n = if fault == "slot" && i == 8 { 2 } else { 1 };
            filling.add(&flat.slot(&address, &slot), &[n]).unwrap();
        }
        if fault == "extra" {
            filling.add(&flat.account(&[11; 32]), &account).unwrap();
        }
        flat.finish(filling).unwrap();
        drop(flat);
        match fault {
            "none" => {
                check("match", 0);
            }
            "stale" => {
                check("stale", 1);
            }
            _ => {
                let report = check("mismatch", 1);
                let expected = match fault {
                    "extra" => "entry_count",
                    "account" => "account",
                    _ => "slot",
                };
                assert_eq!(
                    at(&report, &["flat", "difference", "kind"]).text(),
                    Some(expected)
                );
                if fault != "extra" {
                    let reason = if fault == "missing" {
                        "missing"
                    } else {
                        "different"
                    };
                    assert_eq!(
                        at(&report, &["flat", "difference", "reason"]).text(),
                        Some(reason)
                    );
                }
            }
        }
    }
}
