// The requests that the execution APIs' tests have recorded, each with the answer
// that a client should give. They are about a small chain with all forks, and go
// to the code of `bin/client` that answers users, without HTTP.

use std::path::{Path, PathBuf};

use json::{Json, parse, write};
use node::{Node, respond};

use crate::report::{Report, to_hex};

/// How much of an answer to print.
const SHOWN: usize = 600;

/// All files with requests under a folder, in order.
fn find(folder: &Path, found: &mut Vec<PathBuf>) {
    let mut entries = Vec::new();
    if let Ok(list) = std::fs::read_dir(folder) {
        for entry in list.flatten() {
            entries.push(entry.path());
        }
    }
    entries.sort();
    for entry in entries {
        if entry.is_dir() {
            find(&entry, found);
        } else if entry.extension().is_some_and(|name| name == "io") {
            found.push(entry);
        }
    }
}

fn load(path: &Path) -> Result<Json, String> {
    let text = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    parse(&text).map_err(|error| format!("{}: byte {}", path.display(), error.0))
}

/// A node with the whole chain, as the tests want it.
fn start(folder: &Path, place: &str) -> Result<Node, String> {
    let (config, first) = genesis::read(&load(&folder.join("genesis.json"))?)?;
    let (mut node, _) = Node::open(config, first, place)?;
    let chain = folder.join("chain.rlp");
    // As a node that is started for tests, and that others can call.
    node.is_for_tests = true;
    node.enode = Some(String::from("enode://"));
    let bytes = std::fs::read(&chain).map_err(|error| format!("{}: {error}", chain.display()))?;
    node.import(&bytes)?;
    // The consensus layer names the last block.
    let choice = load(&folder.join("headfcu.json"))?;
    let answer = respond(&mut node, &choice, true, &mut Vec::new());
    match answer.get("result") {
        Some(_) => Ok(node),
        None => Err(format!("the head is refused: {}", write(&answer))),
    }
}

/// Whether two values are the same, in any order of their members. Otherwise this
/// says where they aren't. If only the form counts, so do only the names of
/// members, and whether something is a text, a list and so on.
fn compare(found: &Json, wanted: &Json, only_form: bool, place: &str) -> Result<(), String> {
    let differ = || Err(format!("{place} is {}, not {}", cut(found), cut(wanted)));
    match (found, wanted) {
        (Json::Object(members), Json::Object(others)) => {
            for (name, value) in others {
                match found.get(name) {
                    Some(own) => compare(own, value, only_form, &format!("{place}.{name}"))?,
                    None => return Err(format!("{place} has no {name}, but {}", cut(value))),
                }
            }
            for (name, value) in members {
                if wanted.get(name).is_none() {
                    return Err(format!("{place} also has {name}: {}", cut(value)));
                }
            }
            Ok(())
        }
        (Json::List(items), Json::List(others)) => {
            if only_form {
                if let (Some(item), Some(other)) = (items.first(), others.first()) {
                    return compare(item, other, true, &format!("{place}[0]"));
                }
                return Ok(());
            }
            if items.len() != others.len() {
                return Err(format!(
                    "{place} has {} items, not {}: {}",
                    items.len(),
                    others.len(),
                    cut(found)
                ));
            }
            for (i, (item, other)) in items.iter().zip(others).enumerate() {
                compare(item, other, false, &format!("{place}[{i}]"))?;
            }
            Ok(())
        }
        (Json::Text(_), Json::Text(_)) | (Json::Number(_), Json::Number(_)) if only_form => Ok(()),
        (Json::Bool(_), Json::Bool(_)) if only_form => Ok(()),
        (found, wanted) if write(found) == write(wanted) => Ok(()),
        _ => differ(),
    }
}

fn cut(value: &Json) -> String {
    let mut text = write(value);
    if text.len() > SHOWN {
        text.truncate(SHOWN);
        text.push_str("...");
    }
    text
}

/// Sends the requests of one file. Of an error only the code counts, since each
/// client has its own words.
fn run_one(node: &mut Node, path: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|error| format!("{error}"))?;
    let mut only_form = false;
    let mut answer = Json::Null;
    for line in text.lines() {
        if line.starts_with("// speconly") {
            only_form = true;
        } else if let Some(request) = line.strip_prefix(">> ") {
            let request = parse(request.as_bytes()).map_err(|_| "a bad request")?;
            let own = respond(node, &request, false, &mut Vec::new());
            // This is what users get.
            answer = parse(write(&own).as_bytes()).map_err(|_| "the answer isn't JSON")?;
        } else if let Some(wanted) = line.strip_prefix("<< ") {
            let wanted = parse(wanted.as_bytes()).map_err(|_| "a bad answer")?;
            match (wanted.get("error"), answer.get("error")) {
                (None, None) => compare(
                    answer.get("result").unwrap_or(&Json::Null),
                    wanted.get("result").unwrap_or(&Json::Null),
                    only_form,
                    "it",
                )?,
                (Some(error), Some(own)) => {
                    if own.get("code").map(write) != error.get("code").map(write) {
                        return Err(format!("the error is {}, not {}", cut(own), cut(error)));
                    }
                    let data = own.get("data").unwrap_or(&Json::Null);
                    let wanted = error.get("data").unwrap_or(&Json::Null);
                    compare(data, wanted, only_form, "the error's data")?;
                }
                (None, Some(own)) => {
                    let result = wanted.get("result").unwrap_or(&Json::Null);
                    return Err(format!("it is the error {}, not {}", cut(own), cut(result)));
                }
                (Some(error), None) => {
                    return Err(format!(
                        "it is {}, not the error {}",
                        cut(&answer),
                        cut(error)
                    ));
                }
            }
        }
    }
    Ok(())
}

pub fn run(folder: &Path, report: &mut Report) {
    let place = std::env::temp_dir().join(format!("eth-rattle-rpc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&place);
    report.enter(folder);
    let mut node = match start(folder, &place.display().to_string()) {
        Ok(node) => node,
        Err(problem) => {
            report.fail("the chain", &problem);
            return;
        }
    };
    println!("the head is {}", to_hex(&node.head));
    let mut files = Vec::new();
    find(folder, &mut files);
    for file in &files {
        let name = file.strip_prefix(folder).unwrap_or(file);
        report.enter(name);
        report.check("", run_one(&mut node, file));
    }
    let _ = std::fs::remove_dir_all(&place);
}
