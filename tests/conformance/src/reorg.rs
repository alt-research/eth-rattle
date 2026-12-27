// Tests of how a client follows a chain that changes its mind: calls of the
// Engine API one after another, with questions about the chain in between. They
// go to the code of `bin/client` that answers such calls, without HTTP.

use std::collections::BTreeMap;
use std::path::PathBuf;

use chain::{Config, Rules, transaction_hash};
use evm::Hash;
use json::Json;
use node::{Node, respond};

use crate::fixture::{chain_id, config, hash};
use crate::flat::Watched;
use crate::payloads::first_head;
use crate::report::{Report, to_hex};

struct Run {
    node: Node,
    /// The blocks that the test names, as the parameters of `engine_newPayload`
    /// and its version.
    blocks: BTreeMap<String, (Vec<Json>, String)>,
    /// The attributes and the id of the last payload that was asked for.
    attributes: Json,
    payload_id: Json,
}

fn text(text: &str) -> Json {
    Json::Text(text.to_string())
}

fn object(members: Vec<(&str, Json)>) -> Json {
    let mut out = Vec::new();
    for (name, value) in members {
        out.push((name.to_string(), value));
    }
    Json::Object(out)
}

fn member<'a>(value: &'a Json, name: &str) -> Result<&'a Json, String> {
    value.get(name).ok_or(format!("no {name}"))
}

fn word<'a>(value: &'a Json, name: &str) -> Result<&'a str, String> {
    member(value, name)?.text().ok_or(format!("a bad {name}"))
}

fn is_null(value: &Json) -> bool {
    matches!(value, Json::Null) || value.text() == Some("null")
}

/// Whether two texts are the same number or the same bytes after leading zeros.
fn is_same(a: &Json, b: &Json) -> bool {
    let digits = |value: &Json| {
        let text = value.text()?.strip_prefix("0x")?;
        Some(text.trim_start_matches('0').to_ascii_lowercase())
    };
    digits(a).is_some() && digits(a) == digits(b)
}

impl Run {
    fn ask(&mut self, method: &str, parameters: Vec<Json>) -> Json {
        let request = object(vec![
            ("jsonrpc", text("2.0")),
            ("id", Json::Number("1".to_string())),
            ("method", text(method)),
            ("params", Json::List(parameters)),
        ]);
        let answer = respond(&mut self.node, &request, true, &mut Vec::new());
        // The client runs the blocks that waited for this one after its answer.
        while self.node.step().is_some() {}
        // This is what the consensus client gets.
        json::parse(json::write(&answer).as_bytes()).unwrap_or(Json::Null)
    }

    fn result(&mut self, method: &str, parameters: Vec<Json>) -> Result<Json, String> {
        let answer = self.ask(method, parameters);
        match answer.get("result") {
            Some(result) => Ok(result.clone()),
            None => Err(format!("{method} gives {}", json::write(&answer))),
        }
    }

    /// The hash of a block that the test names.
    fn hash_of(&self, name: &str) -> Result<Json, String> {
        let hash: Hash = match name {
            "zero" => [0; 32],
            "genesis" => self.node.first,
            _ => {
                let (parameters, _) = self.blocks.get(name).ok_or(format!("no block {name}"))?;
                hash(parameters.first().ok_or("no payload")?, "blockHash")?
            }
        };
        Ok(text(&format!("0x{}", to_hex(&hash))))
    }

    /// A transaction that the test names by its place in a block.
    fn transaction(&self, step: &Json) -> Result<Json, String> {
        let (parameters, _) = self
            .blocks
            .get(word(step, "block")?)
            .ok_or("no such block")?;
        let transactions = member(parameters.first().ok_or("no payload")?, "transactions")?;
        let index = word(step, "index")?
            .parse::<usize>()
            .map_err(|_| "a bad index")?;
        let found = transactions.items().get(index);
        Ok(found.ok_or("no such transaction")?.clone())
    }

    /// Whether an answer is one of those that the test allows, by what that one
    /// says of it.
    fn fits(&self, wanted: &Json, answer: &Json, has_moved: bool) -> Result<bool, String> {
        if let Some(code) = wanted.get("errorCode") {
            let found = answer.get("error").and_then(|error| error.get("code"));
            return Ok(match (code, found) {
                (Json::Text(code), Some(Json::Number(found))) => code == found,
                _ => false,
            });
        }
        let result = match answer.get("result") {
            Some(result) => result,
            None => return Ok(false),
        };
        let status = result.get("payloadStatus").unwrap_or(result);
        if status.get("status").and_then(Json::text) != Some(word(wanted, "status")?) {
            return Ok(false);
        }
        if let Some(name) = wanted.get("latestValidHash") {
            let found = member(status, "latestValidHash")?;
            let is_right = if is_null(name) {
                is_null(found)
            } else {
                is_same(
                    &self.hash_of(name.text().ok_or("a bad latestValidHash")?)?,
                    found,
                )
            };
            if !is_right {
                return Ok(false);
            }
        }
        if let Some(Json::Bool(moved)) = wanted.get("headMoved") {
            if *moved != has_moved {
                return Ok(false);
            }
        }
        match wanted.get("payloadId") {
            Some(id) => Ok(is_null(id) == is_null(member(result, "payloadId")?)),
            None => Ok(true),
        }
    }

    /// Finds which of the allowed answers this is, and goes on as the test does
    /// after that one.
    fn go_on(&mut self, step: &Json, answer: &Json, has_moved: bool) -> Result<(), String> {
        for wanted in member(step, "expect")?.items() {
            if self.fits(wanted, answer, has_moved)? {
                let next = member(step, "branches")?.get(word(wanted, "id")?);
                return match next {
                    Some(steps) => self.steps(steps.items()),
                    None => Ok(()),
                };
            }
        }
        Err(format!(
            "the answer is {}, but expected {}",
            json::write(answer),
            json::write(member(step, "expect")?)
        ))
    }

    fn forkchoice(&mut self, step: &Json) -> Result<(), String> {
        let choice = object(vec![
            ("headBlockHash", self.hash_of(word(step, "head")?)?),
            ("safeBlockHash", self.hash_of(word(step, "safe")?)?),
            (
                "finalizedBlockHash",
                self.hash_of(word(step, "finalized")?)?,
            ),
        ]);
        let mut parameters = vec![choice];
        if let Some(attributes) = step.get("payloadAttributes") {
            self.attributes = attributes.clone();
            parameters.push(attributes.clone());
        }
        let before = self.node.head;
        let method = format!("engine_forkchoiceUpdatedV{}", word(step, "version")?);
        let answer = self.ask(&method, parameters);
        if let Some(id) = answer
            .get("result")
            .and_then(|result| result.get("payloadId"))
        {
            self.payload_id = id.clone();
        }
        let has_moved = self.node.head != before;
        self.go_on(step, &answer, has_moved)
    }

    /// Takes the payload that was asked for, and gives it the test's name.
    fn take_payload(&mut self, step: &Json) -> Result<(), String> {
        let method = format!("engine_getPayloadV{}", word(step, "version")?);
        let id = self.payload_id.clone();
        let built = self.result(&method, vec![id])?;
        let payload = built.get("executionPayload").unwrap_or(&built).clone();
        let parent = word(step, "parent")?;
        if !is_same(member(&payload, "parentHash")?, &self.hash_of(parent)?) {
            return Err(format!("the new block isn't on {parent}"));
        }
        let transactions = member(&payload, "transactions")?.items().to_vec();
        for (name, is_wanted) in [
            ("transactionsInclude", true),
            ("transactionsExclude", false),
        ] {
            for place in member(step, name)?.items() {
                let raw = self.transaction(place)?;
                let is_in = transactions.iter().any(|found| is_same(found, &raw));
                if is_in != is_wanted {
                    return Err(format!("{name} isn't so for {}", json::write(place)));
                }
            }
        }
        let mut parameters = vec![payload];
        if let Some(root) = self.attributes.get("parentBeaconBlockRoot") {
            parameters.push(Json::List(Vec::new()));
            parameters.push(root.clone());
        }
        if let Some(requests) = built.get("executionRequests") {
            parameters.push(requests.clone());
        }
        // It is of the same fork as its parent.
        let version = match self.blocks.get(parent) {
            Some((_, version)) => version.clone(),
            None => return Err(format!("no version for a block on {parent}")),
        };
        let name = word(step, "bind")?.to_string();
        self.blocks.insert(name, (parameters, version));
        Ok(())
    }

    fn check_block(&mut self, number: &str, wanted: &Json) -> Result<(), String> {
        let found = self.result(
            "eth_getBlockByNumber",
            vec![text(number), Json::Bool(false)],
        )?;
        let is_right = if is_null(wanted) {
            is_null(&found)
        } else {
            let name = wanted.text().ok_or("a bad name of a block")?;
            match found.get("hash") {
                Some(hash) => is_same(hash, &self.hash_of(name)?),
                // Until there is one, a client has nothing to show for it.
                None => name == "zero",
            }
        };
        if !is_right {
            let found = found.get("hash").unwrap_or(&Json::Null);
            let (found, wanted) = (json::write(found), json::write(wanted));
            return Err(format!("block {number} is {found}, but expected {wanted}"));
        }
        Ok(())
    }

    fn check_state(&mut self, step: &Json) -> Result<(), String> {
        let at = match word(step, "at")? {
            "latest" => text("latest"),
            name => object(vec![("blockHash", self.hash_of(name)?)]),
        };
        for (address, fields) in member(step, "accounts")?.members() {
            for (name, wanted) in fields.members() {
                let mut questions = Vec::new();
                let method = match name.as_str() {
                    "balance" => "eth_getBalance",
                    "nonce" => "eth_getTransactionCount",
                    "code" => "eth_getCode",
                    "storage" => "eth_getStorageAt",
                    _ => return Err(format!("an account has a {name}")),
                };
                if name == "storage" {
                    for (slot, wanted) in wanted.members() {
                        questions.push((vec![text(address), text(slot), at.clone()], wanted));
                    }
                } else {
                    questions.push((vec![text(address), at.clone()], wanted));
                }
                for (parameters, wanted) in questions {
                    let found = self.result(method, parameters)?;
                    if !is_same(&found, wanted) {
                        let (found, wanted) = (json::write(&found), json::write(wanted));
                        return Err(format!(
                            "the {name} of {address} is {found}, but expected {wanted}"
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// The block that has a transaction, as its receipt says, and whether the
    /// client knows the transaction at all.
    fn place_of(&mut self, step: &Json) -> Result<(Json, bool), String> {
        let raw = self.transaction(member(step, "tx")?)?;
        let head = self.node.head_header().hash;
        let fork = self.node.block(&head).ok_or("no head")?.fork;
        let hash = transaction_hash(&raw.bytes().ok_or("a bad transaction")?, fork);
        let name = vec![text(&format!("0x{}", to_hex(&hash)))];
        let receipt = self.result("eth_getTransactionReceipt", name.clone())?;
        let found = self.result("eth_getTransactionByHash", name.clone())?;
        if is_null(&receipt) {
            if !is_null(&found) && !is_null(member(&found, "blockHash")?) {
                return Err(String::from("it is in a block, but has no receipt"));
            }
            return Ok((Json::Null, !is_null(&found)));
        }
        let block = member(&receipt, "blockHash")?.clone();
        if !is_same(member(&receipt, "transactionHash")?, &name[0])
            || !is_same(member(&found, "blockHash")?, &block)
        {
            return Err(String::from("the receipt is of something else"));
        }
        Ok((block, true))
    }

    fn check_receipt(&mut self, step: &Json) -> Result<(), String> {
        let (found, _) = self.place_of(step)?;
        let is_right = match step.get("block") {
            Some(name) if !is_null(name) => {
                is_same(&found, &self.hash_of(name.text().ok_or("a bad block")?)?)
            }
            _ => is_null(&found),
        };
        if is_right {
            Ok(())
        } else {
            Err(format!("it is in block {}", json::write(&found)))
        }
    }

    fn check_status(&mut self, step: &Json) -> Result<(), String> {
        let (found, is_known) = self.place_of(step)?;
        let status = match (is_null(&found), is_known) {
            (false, _) => "included",
            (true, true) => "pending",
            (true, false) => "dropped",
        };
        let allowed = member(step, "expect")?.items();
        if !allowed.iter().any(|one| one.text() == Some(status)) {
            return Err(format!("the transaction is {status}"));
        }
        match step.get("includedIn") {
            Some(name) if status == "included" => {
                let wanted = self.hash_of(name.text().ok_or("a bad block")?)?;
                if is_same(&found, &wanted) {
                    Ok(())
                } else {
                    Err(format!("it is in block {}", json::write(&found)))
                }
            }
            _ => Ok(()),
        }
    }

    /// Checks which blocks have logs of a contract.
    fn check_logs(&mut self, step: &Json) -> Result<(), String> {
        let address = member(step, "address")?;
        let filter = object(vec![
            ("address", address.clone()),
            ("fromBlock", member(step, "fromBlock")?.clone()),
            ("toBlock", member(step, "toBlock")?.clone()),
        ]);
        let logs = self.result("eth_getLogs", vec![filter])?;
        let mut found: Vec<Json> = Vec::new();
        for log in logs.items() {
            if !is_same(member(log, "address")?, address) {
                return Err(String::from("a log is of another contract"));
            }
            let block = member(log, "blockHash")?;
            if found.last() != Some(block) {
                found.push(block.clone());
            }
        }
        let mut wanted = Vec::new();
        for name in member(step, "blocks")?.items() {
            wanted.push(self.hash_of(name.text().ok_or("a bad block")?)?);
        }
        let is_right =
            found.len() == wanted.len() && found.iter().zip(&wanted).all(|(a, b)| is_same(a, b));
        if is_right {
            Ok(())
        } else {
            let (found, wanted) = (Json::List(found), Json::List(wanted));
            Err(format!(
                "there are logs in {}, but expected {}",
                json::write(&found),
                json::write(&wanted)
            ))
        }
    }

    fn step(&mut self, step: &Json) -> Result<(), String> {
        match word(step, "type")? {
            "newPayload" => {
                let name = word(step, "block")?;
                let (parameters, version) =
                    self.blocks.get(name).ok_or(format!("no block {name}"))?;
                let method = format!("engine_newPayloadV{version}");
                let parameters = parameters.clone();
                let answer = self.ask(&method, parameters);
                self.go_on(step, &answer, false)
            }
            "forkchoiceUpdated" => self.forkchoice(step),
            "getPayload" => self.take_payload(step),
            "assertHead" => {
                for name in ["latest", "safe", "finalized"] {
                    if let Some(wanted) = step.get(name) {
                        self.check_block(name, wanted)?;
                    }
                }
                Ok(())
            }
            "assertCanonical" => {
                for (number, wanted) in member(step, "blocks")?.members() {
                    self.check_block(number, wanted)?;
                }
                Ok(())
            }
            "assertState" => self.check_state(step),
            "sendRawTransaction" => {
                let raw = self.transaction(member(step, "tx")?)?;
                self.result("eth_sendRawTransaction", vec![raw]).map(|_| ())
            }
            "assertReceipt" => self.check_receipt(step),
            "assertTxStatus" => self.check_status(step),
            "assertLogs" => self.check_logs(step),
            other => Err(format!("a step of type {other}")),
        }
    }

    fn steps(&mut self, steps: &[Json]) -> Result<(), String> {
        for (i, step) in steps.iter().enumerate() {
            self.step(step).map_err(|why| {
                let kind = step.get("type").and_then(Json::text).unwrap_or("");
                format!("step {i} {kind}: {why}")
            })?;
        }
        Ok(())
    }
}

/// Whether the test has other clients on a network.
fn has_peers(steps: &[Json]) -> bool {
    steps
        .iter()
        .any(|step| step.get("type").and_then(Json::text) == Some("servePeer"))
}

fn run_one(test: &Json, mut config: Config, folder: &str) -> Result<(), String> {
    config.chain_id = chain_id(test)?;
    let first = first_head(test, &config)?;
    let (mut node, _) = Node::open(config, first, folder)?;
    let flat = Watched::in_node(&mut node, folder)?;
    let mut blocks = BTreeMap::new();
    for (name, block) in member(test, "blocks")?.members() {
        let payload = member(block, "payload")?;
        let parameters = member(payload, "params")?.items().to_vec();
        let version = word(payload, "newPayloadVersion")?.to_string();
        blocks.insert(name.clone(), (parameters, version));
    }
    let mut run = Run {
        node,
        blocks,
        attributes: Json::Null,
        payload_id: Json::Null,
    };
    run.steps(member(test, "steps")?.items())?;
    flat.end()
}

pub fn run(contents: &Json, bogota: Rules, report: &mut Report) {
    let folder: PathBuf =
        std::env::temp_dir().join(format!("eth-rattle-reorg-{}", std::process::id()));
    let place = folder.display().to_string();
    for (name, test) in contents.members() {
        let (network, steps) = match (test.get("network"), test.get("steps")) {
            (Some(Json::Text(network)), Some(steps)) => (network, steps.items()),
            _ => {
                report.skip("not a test of changes of the chain");
                continue;
            }
        };
        if has_peers(steps) {
            report.skip("it needs a network of clients");
            continue;
        }
        let config = match config(test, network, bogota) {
            Some(config) => config,
            None => {
                report.skip(&format!("network {network}"));
                continue;
            }
        };
        let _ = std::fs::remove_dir_all(&folder);
        report.check(name, run_one(test, config, &place));
    }
    let _ = std::fs::remove_dir_all(&folder);
}
