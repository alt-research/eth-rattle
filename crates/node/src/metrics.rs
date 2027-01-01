// Numbers about the node, for programs that watch it, in the text format of Prometheus.

use std::fmt::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::answer::VERSION;
use crate::node::Node;

/// The bounds in milliseconds by which the times of the blocks are counted. The consensus layer
/// expects a block within a few seconds.
const BOUNDS: [u64; 9] = [25, 50, 100, 250, 500, 1000, 2000, 4000, 8000];
const PAGE: u64 = 4096;

/// Only the state download, not the blocks that follow it.
#[derive(Clone, Copy, Default)]
pub enum SnapPhase {
    #[default]
    Idle,
    Ranges,
    Healing,
}

/// A sample of the current or last attempt to get a state from other nodes.
#[derive(Clone, Copy, Default)]
pub struct SnapProgress {
    pub accounts: usize,
    pub slots: usize,
    pub healed: usize,
    pub percent: usize,
    pub last: u64,
}

/// What the node has done since it started.
pub struct Counts {
    pub snap: SnapProgress,
    pub snap_phase: SnapPhase,
    /// When it started, in seconds since 1970.
    start: u64,
    pub valid: u64,
    pub invalid: u64,
    /// How often blocks have left the chain for others.
    pub reorgs: u64,
    /// How often it couldn't make a block of its own.
    pub failed_builds: u64,
    /// The gas of the valid blocks, and how long these took to run.
    gas: u64,
    time: Duration,
    /// How many took no longer than each bound and longer than the one before it.
    within: [u64; 9],
}

impl Counts {
    pub fn new() -> Counts {
        Counts {
            snap: SnapProgress::default(),
            snap_phase: SnapPhase::Idle,
            start: match SystemTime::now().duration_since(UNIX_EPOCH) {
                Ok(time) => time.as_secs(),
                Err(_) => 0,
            },
            valid: 0,
            invalid: 0,
            reorgs: 0,
            failed_builds: 0,
            gas: 0,
            time: Duration::ZERO,
            within: [0; 9],
        }
    }

    /// Adds a valid block.
    pub fn add(&mut self, gas: u64, time: Duration) {
        self.valid += 1;
        self.gas += gas;
        self.time += time;
        let time = time.as_millis() as u64;
        for (i, bound) in BOUNDS.iter().enumerate() {
            if time <= *bound {
                self.within[i] += 1;
                break;
            }
        }
    }
}

/// How many bytes of memory this process has, where the system tells.
fn memory() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = text.split(' ').nth(1)?.parse().ok()?;
    Some(pages * PAGE)
}

fn seconds(milliseconds: u64) -> String {
    format!("{}.{:03}", milliseconds / 1000, milliseconds % 1000)
}

/// The times of the blocks, as Prometheus wants a distribution.
fn add_times(out: &mut String, counts: &Counts, sum: &str) {
    let name = "eth_rattle_block_seconds";
    let _ = writeln!(
        out,
        "# HELP {name} How long a valid block took to run\n# TYPE {name} histogram"
    );
    let mut count = 0;
    for (i, bound) in BOUNDS.iter().enumerate() {
        count += counts.within[i];
        let bound = seconds(*bound);
        let _ = writeln!(out, "{name}_bucket{{le=\"{bound}\"}} {count}");
    }
    let all = counts.valid;
    let _ = writeln!(
        out,
        "{name}_bucket{{le=\"+Inf\"}} {all}\n{name}_sum {sum}\n{name}_count {all}"
    );
}

fn add(out: &mut String, name: &str, kind: &str, help: &str, value: &str) {
    let _ = writeln!(
        out,
        "# HELP eth_rattle_{name} {help}\n# TYPE eth_rattle_{name} {kind}\neth_rattle_{name} {value}"
    );
}

pub fn metrics(node: &Node) -> String {
    let mut out = format!(
        "# HELP eth_rattle_build_info Which client this is\n\
         # TYPE eth_rattle_build_info gauge\n\
         eth_rattle_build_info{{version=\"{VERSION}\"}} 1\n"
    );
    let head = node.head_header();
    let finalized = match node.block(&node.finalized) {
        Some(known) => known.header.number,
        None => 0,
    };
    let counts = &node.counts;
    // Nothing, following the chain while it is made, or in use.
    let flat = node.flat();
    let flat_state = flat.as_ref().map_or(0, |flat| 1 + flat.is_ready() as u64);
    let gauges: [(&str, &str, u64); 18] = [
        (
            "snap_phase",
            "0 when idle, 1 while getting account ranges, 2 while healing the state",
            match counts.snap_phase {
                SnapPhase::Idle => 0,
                SnapPhase::Ranges => 1,
                SnapPhase::Healing => 2,
            },
        ),
        (
            "snap_accounts",
            "Accounts received in this snap attempt",
            counts.snap.accounts as u64,
        ),
        (
            "snap_storage_slots",
            "Storage slots received in this snap attempt",
            counts.snap.slots as u64,
        ),
        (
            "snap_trie_nodes",
            "Extra trie nodes and codes received while healing",
            counts.snap.healed as u64,
        ),
        (
            "snap_last_progress_timestamp_seconds",
            "Time of the last useful snap answer in seconds since 1970, or 0 before the first",
            counts.snap.last,
        ),
        ("head_block", "Number of the newest block", head.number),
        (
            "head_time",
            "When the newest block was made, in seconds since 1970",
            head.timestamp,
        ),
        (
            "finalized_block",
            "Number of the newest finalized block",
            finalized,
        ),
        (
            "highest_block",
            "Highest number of a block that it has heard of",
            node.highest,
        ),
        (
            "saved_block",
            "Number of the block whose state is on disk",
            node.saved(),
        ),
        (
            "recent_blocks",
            "Blocks that are in memory with their headers",
            node.recent_blocks() as u64,
        ),
        (
            "peers",
            "Connections to other nodes",
            node.peers.len() as u64,
        ),
        (
            "pool_transactions",
            "Transactions that wait for a block",
            node.pooled() as u64,
        ),
        (
            "start_time",
            "When the client started, in seconds since 1970",
            counts.start,
        ),
        ("disk_bytes", "Size of the files", node.disk_size()),
        (
            "memory_bytes",
            "Memory that the client has, or 0 if the system doesn't tell",
            memory().unwrap_or(0),
        ),
        (
            "flat_state",
            "2 if the flat state is in use, 1 while it is being made, 0 without one",
            flat_state,
        ),
        (
            "flat_changes",
            "Accounts and slots that have changed since the flat state's file was written",
            flat.map_or(0, |flat| flat.changed() as u64),
        ),
    ];
    for (name, help, value) in &gauges {
        add(&mut out, name, "gauge", help, &value.to_string());
    }
    let percent = counts.snap.percent;
    add(
        &mut out,
        "snap_account_progress_ratio",
        "gauge",
        "Fraction of account hash ranges covered, not of the whole sync",
        &format!("{}.{:02}", percent / 100, percent % 100),
    );
    let counters: [(&str, &str, u64); 5] = [
        (
            "valid_blocks_total",
            "Blocks that were run and valid",
            counts.valid,
        ),
        (
            "invalid_blocks_total",
            "Blocks that were run and not valid",
            counts.invalid,
        ),
        (
            "reorgs_total",
            "How often blocks have left the chain for others",
            counts.reorgs,
        ),
        ("gas_total", "Gas of the valid blocks", counts.gas),
        (
            "failed_builds_total",
            "How often a block for a validator could not be made",
            counts.failed_builds,
        ),
    ];
    for (name, help, value) in &counters {
        add(&mut out, name, "counter", help, &value.to_string());
    }
    let time = format!(
        "{}.{:06}",
        counts.time.as_secs(),
        counts.time.subsec_micros()
    );
    add(
        &mut out,
        "run_seconds_total",
        "counter",
        "How long the valid blocks took to run",
        &time,
    );
    add_times(&mut out, counts, &time);
    out
}
