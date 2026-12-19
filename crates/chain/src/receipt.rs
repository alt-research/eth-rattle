// Receipts, and the bloom filters over their logs.

use evm::{Address, FrameReceipt, Hash, Log};
use hashes::keccak256;
use rlp::{put_bytes, put_list, put_u64};

/// What a transaction leaves behind besides its changes to the state.
#[derive(Clone, Debug)]
pub struct Receipt {
    /// The transaction's type.
    pub kind: u8,
    pub success: bool,
    /// The gas used by the block up to the end of the transaction.
    pub cumulative_gas: u64,
    pub logs: Vec<Log>,
    /// Who has paid, and what each frame has done, for type 6.
    pub frames: Option<(Address, Vec<FrameReceipt>)>,
}

fn add_to_bloom(bloom: &mut [u8], item: &[u8]) {
    let hash = keccak256(item);
    let mut i = 0;
    while i < 6 {
        let bit = ((hash[i] as usize) << 8 | hash[i + 1] as usize) % 2048;
        bloom[255 - bit / 8] |= 1 << (bit % 8);
        i += 2;
    }
}

/// Adds the logs to a filter of 256 bytes.
pub fn logs_bloom(bloom: &mut [u8], logs: &[Log]) {
    for log in logs {
        add_to_bloom(bloom, &log.address);
        for topic in &log.topics {
            add_to_bloom(bloom, topic);
        }
    }
}

fn put_logs(out: &mut Vec<u8>, logs: &[Log]) {
    let mut all = Vec::new();
    for log in logs {
        let mut topics = Vec::new();
        for topic in &log.topics {
            put_bytes(&mut topics, topic);
        }
        let mut fields = Vec::new();
        put_bytes(&mut fields, &log.address);
        put_list(&mut fields, &topics);
        put_bytes(&mut fields, &log.data);
        put_list(&mut all, &fields);
    }
    put_list(out, &all);
}

/// The hash of the encoded logs, which test vectors use.
pub fn logs_hash(logs: &[Log]) -> Hash {
    let mut out = Vec::new();
    put_logs(&mut out, logs);
    keccak256(&out)
}

impl Receipt {
    pub fn encode(&self) -> Vec<u8> {
        if let Some((payer, frames)) = &self.frames {
            return self.encode_frames(payer, frames);
        }
        let mut bloom = vec![0u8; 256];
        logs_bloom(&mut bloom, &self.logs);
        let mut fields = Vec::new();
        put_u64(&mut fields, self.success as u64);
        put_u64(&mut fields, self.cumulative_gas);
        put_bytes(&mut fields, &bloom);
        put_logs(&mut fields, &self.logs);
        let mut out = Vec::new();
        if self.kind != 0 {
            out.push(self.kind);
        }
        put_list(&mut out, &fields);
        out
    }

    fn encode_frames(&self, payer: &Address, frames: &[FrameReceipt]) -> Vec<u8> {
        let mut items = Vec::new();
        for frame in frames {
            let mut gas = Vec::new();
            put_u64(&mut gas, frame.gas);
            put_u64(&mut gas, frame.state_gas);
            let mut fields = Vec::new();
            put_u64(&mut fields, frame.status as u64);
            put_list(&mut fields, &gas);
            put_logs(&mut fields, &frame.logs);
            put_list(&mut items, &fields);
        }
        let mut fields = Vec::new();
        put_u64(&mut fields, self.cumulative_gas);
        put_bytes(&mut fields, payer);
        put_list(&mut fields, &items);
        let mut out = vec![self.kind];
        put_list(&mut out, &fields);
        out
    }
}
