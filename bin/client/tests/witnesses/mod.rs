// Exercise Engine only on isolated test clients. The block has never
// been given to either importer when the Engine witness is requested.
use super::*;

fn encoded(witness: &Json) -> Vec<u8> {
    let mut fields = Vec::new();
    let mut headers = Vec::new();
    for header in at(witness, &["headers"]).items() {
        headers.extend_from_slice(&header.bytes().unwrap());
    }
    put_list(&mut fields, &headers);
    for field in ["codes", "state", "keys"] {
        let mut values = Vec::new();
        for entry in at(witness, &[field]).items() {
            let bytes = entry.bytes().unwrap();
            if field == "state" {
                assert!(trie::is_node(&bytes));
            }
            values.push(bytes);
        }
        values.sort();
        let mut items = Vec::new();
        for bytes in values {
            put_bytes(&mut items, &bytes);
        }
        put_list(&mut fields, &items);
    }
    let mut out = Vec::new();
    put_list(&mut out, &fields);
    out
}

fn compare(client: &Client, number: u64, hash: &str, expected: &[u8]) {
    for (method, key) in [
        ("debug_executionWitness", format!("{number:#x}")),
        ("debug_executionWitnessByBlockHash", String::from(hash)),
    ] {
        let answer = client.user(method, &format!("[\"{key}\"]"));
        let witness = at(&answer, &["result"]);
        assert!(encoded(witness) == expected, "{method} at {number}");
    }
}

#[test]
fn first_import_witnesses_agree_across_flat_and_restart() {
    let maker = Client::start("witness-maker");
    let mut off = Client::start("witness-off");
    let on = ["--flat", "on"];
    let mut flat = Client::start_with(folder("witness-on"), GENESIS, &on);
    wait_until("flat state not ready", &|| flat_state(&flat) == 2);
    assert_eq!(flat_state(&off), 0);
    let first = maker.user("eth_getBlockByNumber", "[\"0x0\",false]");
    let mut parent = String::from(at(&first, &["result", "hash"]).text().unwrap());
    let mut saved = Vec::new();
    let mut transfers = 0;
    for slot in 1..=128 {
        if slot == 65 || slot == 96 {
            maker.text(
                "eth_sendRawTransaction",
                &format!("[\"{}\"]", TRANSFERS[transfers]),
            );
            transfers += 1;
        }
        let made = maker.make(&parent, slot);
        let hash = hash_of(&made);
        assert_eq!(status(&maker.insert(&made)), "VALID");
        if slot <= 64 {
            for client in [&off, &flat] {
                assert_eq!(status(&client.insert(&made)), "VALID");
            }
            if slot == 64 {
                let choice = format!(
                    "[{{\"headBlockHash\":\"{hash}\",\"safeBlockHash\":\"{hash}\",\
                    \"finalizedBlockHash\":\"{hash}\"}},null]"
                );
                for client in [&off, &flat] {
                    client.engine("engine_forkchoiceUpdatedV4", &choice);
                    let head = client.folder.join("tries/head");
                    let wanted = hex(&hash).unwrap();
                    wait_until("block 64 not saved", &|| {
                        std::fs::read(&head).unwrap().ends_with(&wanted)
                    });
                }
            }
        } else {
            let payload = at(&made, &["executionPayload"]);
            if slot == 65 || slot == 96 {
                assert_eq!(
                    at(payload, &["transactions"]).items()[0].text(),
                    Some(TRANSFERS[transfers - 1])
                );
            }
            let args = format!(
                "[{},[],\"{}\",{}]",
                write(payload),
                beacon_root(),
                write(at(&made, &["executionRequests"]))
            );
            let mut expected = None;
            for client in [&off, &flat] {
                let unknown = client.user("eth_getBlockByHash", &format!("[\"{hash}\",false]"));
                assert_eq!(at(&unknown, &["result"]), &Json::Null);
                let answer = client.engine("engine_newPayloadWithWitnessV5", &args);
                let found = at(&answer, &["result"]);
                assert_eq!(status(found), "VALID");
                assert_eq!(at(found, &["latestValidHash"]).text(), Some(hash.as_str()));
                let bytes = at(found, &["witness"]).bytes().unwrap();
                assert_eq!(
                    status(at(
                        &client.choose(&hash, "null"),
                        &["result", "payloadStatus"]
                    )),
                    "VALID"
                );
                compare(client, slot, &hash, &bytes);
                assert!(
                    expected.get_or_insert(bytes.clone()) == &bytes,
                    "flat at {slot}"
                );
            }
            saved.push((slot, hash.clone(), expected.unwrap()));
        }
        parent = hash;
    }
    assert_eq!(saved.len(), 64);
    assert_eq!(flat_state(&flat), 2);
    off.restart(&[]);
    flat.restart(&on);
    assert_eq!(flat_state(&off), 0);
    assert_eq!(flat_state(&flat), 2);
    for (slot, hash, bytes) in saved.iter().rev() {
        for client in [&off, &flat] {
            compare(client, *slot, hash, bytes);
        }
    }
}
