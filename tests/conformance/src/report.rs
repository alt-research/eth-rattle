// Counts what passed, failed and was skipped.

use std::collections::BTreeMap;
use std::path::Path;

/// How many failures to print.
const SHOWN: usize = 1000;

pub struct Report {
    file: String,
    passed: usize,
    failed: usize,
    skipped: BTreeMap<String, usize>,
}

impl Report {
    pub fn new() -> Report {
        Report {
            file: String::new(),
            passed: 0,
            failed: 0,
            skipped: BTreeMap::new(),
        }
    }

    pub fn enter(&mut self, file: &Path) {
        self.file = file.display().to_string();
    }

    pub fn pass(&mut self) {
        self.passed += 1;
    }

    pub fn fail(&mut self, name: &str, why: &str) {
        self.failed += 1;
        if self.failed <= SHOWN {
            println!("FAIL {} {name}: {why}", self.file);
        }
    }

    pub fn skip(&mut self, why: &str) {
        *self.skipped.entry(why.to_string()).or_insert(0) += 1;
    }

    pub fn check(&mut self, name: &str, result: Result<(), String>) {
        match result {
            Ok(()) => self.pass(),
            Err(why) => self.fail(name, &why),
        }
    }

    /// Prints the totals, and returns whether something ran and nothing failed.
    pub fn finish(&self) -> bool {
        for (why, count) in &self.skipped {
            println!("skipped {count}: {why}");
        }
        println!("{} passed, {} failed", self.passed, self.failed);
        self.failed == 0 && self.passed > 0
    }
}

pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
