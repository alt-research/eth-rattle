// Check the saved root only. A physical storage subtree can be shared
// by many accounts. Each account still has its own keys in the flat file.
use super::{CheckReport, number};
use crate::show::{data, object, text};
use disk::{Hash, ReadIndex};
use flat::{Inspection, Snapshot};
use json::{Json, to_hex};
use trie::Walk;

fn key(bytes: &[u8]) -> Result<Hash, String> {
    if bytes.len() != 32 {
        return Err(String::from("flat: unexpected trie key length"));
    }
    let mut hash = [0; 32];
    hash.copy_from_slice(bytes);
    Ok(hash)
}

#[derive(Default)]
struct Compared {
    accounts: u64,
    slots: u64,
    difference: Option<Json>,
}

impl Compared {
    fn compare(
        &mut self,
        address: &Hash,
        slot: Option<Hash>,
        expected: &[u8],
        found: Option<Vec<u8>>,
    ) -> Result<(), String> {
        if found.as_deref() == Some(expected) {
            return Ok(());
        }
        let reason = if found.is_some() {
            "different"
        } else {
            "missing"
        };
        self.difference = Some(object(vec![
            (
                "kind",
                text(if slot.is_some() { "slot" } else { "account" }),
            ),
            ("reason", text(reason)),
            ("address_hash", data(address)),
            ("slot_hash", slot.as_ref().map_or(Json::Null, |s| data(s))),
        ]));
        let at = match slot {
            Some(hash) => format!("slot {} of account", to_hex(&hash)),
            None => String::from("account"),
        };
        Err(format!("flat: {reason} {at} {}", to_hex(address)))
    }

    fn walk(&mut self, snapshot: &Snapshot, table: &ReadIndex, root: &Hash) -> Result<(), String> {
        let damaged = |e| format!("flat: reading trie: {e:?}");
        let mut accounts = Walk::below(root, 0);
        while let Some((path, raw, near)) = accounts.next_inspected(table).map_err(damaged)? {
            let address = key(&path)?;
            let (expected, storage) = evm::flat_account(&raw).map_err(damaged)?;
            self.compare(&address, None, &expected, snapshot.account(&address)?)?;
            self.accounts += 1;
            let mut slots = Walk::below(&storage, near);
            while let Some((path, value, _)) = slots.next_inspected(table).map_err(damaged)? {
                let slot = key(&path)?;
                let expected = evm::flat_slot(&value).map_err(damaged)?;
                self.compare(
                    &address,
                    Some(slot),
                    &expected,
                    snapshot.slot(&address, &slot)?,
                )?;
                self.slots += 1;
            }
        }
        // Every trie key was checked. The effective count also catches
        // live entries for deleted accounts or slots absent from the trie.
        let count = self.accounts + self.slots;
        if count != snapshot.entries {
            self.difference = Some(object(vec![
                ("kind", text("entry_count")),
                ("expected", number(count)),
                ("actual", number(snapshot.entries)),
            ]));
            return Err(format!(
                "flat: {} live entries, trie has {count}",
                snapshot.entries
            ));
        }
        Ok(())
    }
}

pub(super) fn check(
    folder: &str,
    table: &ReadIndex,
    root: &Hash,
    report: &mut CheckReport,
) -> Result<String, String> {
    let path = format!("{folder}/flat");
    let snapshot = match flat::inspect(&path, root) {
        Ok(Inspection::Absent) => {
            report.flat = object(vec![("status", text("absent"))]);
            return Ok(String::from("flat: absent (optional)"));
        }
        Ok(Inspection::NoHead) => {
            report.flat = object(vec![("status", text("no_head"))]);
            return Ok(String::from("flat: no published head, values not checked"));
        }
        Ok(Inspection::Stale { base_root, toward }) => {
            report.flat = object(vec![
                ("status", text("stale")),
                ("base_root", data(&base_root)),
                (
                    "toward",
                    toward.as_ref().map_or(Json::Null, |hash| data(hash)),
                ),
            ]);
            return Err(format!(
                "flat: cannot reconstruct saved root {} from base {}",
                to_hex(root),
                to_hex(&base_root)
            ));
        }
        Err(problem) => {
            report.flat = object(vec![("status", text("error"))]);
            return Err(problem);
        }
        Ok(Inspection::Ready(snapshot)) => snapshot,
    };
    let mut compared = Compared::default();
    let result = compared.walk(&snapshot, table, root);
    let status = if compared.difference.is_some() {
        "mismatch"
    } else if result.is_err() {
        "error"
    } else {
        "match"
    };
    report.flat = object(vec![
        ("status", text(status)),
        ("base", number(snapshot.base_number)),
        ("base_root", data(&snapshot.base_root)),
        ("first_log", number(snapshot.first_log)),
        ("last_log", snapshot.last_log.map_or(Json::Null, number)),
        ("entries", number(snapshot.entries)),
        ("accounts_matched", number(compared.accounts)),
        ("slots_matched", number(compared.slots)),
        ("difference", compared.difference.unwrap_or(Json::Null)),
    ]);
    result?;
    Ok(format!(
        "flat: matches saved trie, {} accounts, {} slots",
        compared.accounts, compared.slots
    ))
}
