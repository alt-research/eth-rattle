// Numbers about the node, for programs that watch it, in the text format of Prometheus.

use std::fmt::Write;
use std::time::Duration;

use crate::node::Node;

/// What the node has done since it started.
#[derive(Default)]
pub struct Counts {
    pub valid: u64,
    pub invalid: u64,
    /// How often it couldn't make a block of its own.
    pub failed_builds: u64,
    /// The gas of the valid blocks, and how long these took to run.
    pub gas: u64,
    pub time: Duration,
}

fn add(out: &mut String, name: &str, kind: &str, help: &str, value: &str) {
    let _ = writeln!(
        out,
        "# HELP eth_rattle_{name} {help}\n# TYPE eth_rattle_{name} {kind}\neth_rattle_{name} {value}"
    );
}

pub fn metrics(node: &Node) -> String {
    let mut out = String::new();
    let head = node.head_header();
    let finalized = match node.block(&node.finalized) {
        Some(known) => known.header.number,
        None => 0,
    };
    let counts = &node.counts;
    let gauges: [(&str, &str, u64); 7] = [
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
            "peers",
            "Connections to other nodes",
            node.peers.len() as u64,
        ),
        (
            "pool_transactions",
            "Transactions that wait for a block",
            node.pooled() as u64,
        ),
    ];
    for (name, help, value) in &gauges {
        add(&mut out, name, "gauge", help, &value.to_string());
    }
    let counters: [(&str, &str, u64); 4] = [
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
    out
}
