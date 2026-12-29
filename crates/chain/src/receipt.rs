// Receipts, and the bloom filters over their logs.

use evm::{Address, FrameReceipt, Hash, Log};
use hashes::keccak256;
use rlp::{Reader, RlpError, put_bytes, put_list, put_u64};

use crate::frames::all_succeeded;

/// What a transaction leaves behind besides its changes to the state.
#[derive(Clone, Debug)]
pub struct Receipt {
    /// The transaction's type.
    pub kind: u8,
    pub success: bool,
    /// The state after the transaction, which receipts had before Byzantium
    /// instead of whether it succeeded.
    pub state_root: Option<Hash>,
    /// The gas used by the block up to the end of the transaction.
    pub cumulative_gas: u64,
    pub logs: Vec<Log>,
    /// Who has paid, and what each frame has done, for type 6.
    pub frames: Option<(Address, Vec<FrameReceipt>)>,
}

/// What doesn't depend on where in a block the transaction is, so that it can be made before
/// its turn.
#[derive(Clone, Debug)]
pub(crate) struct Prepared {
    /// The filter of its logs.
    bloom: Vec<u8>,
    /// Encoded, all that comes after the gas used by the block.
    rest: Vec<u8>,
}

impl Prepared {
    /// Adds the logs to the filter of the block.
    pub fn add_to(&self, bloom: &mut [u8]) {
        for (all, own) in bloom.iter_mut().zip(&self.bloom) {
            *all |= *own;
        }
    }
}

/// Adds one address or topic to a filter of 256 bytes.
pub fn add_to_bloom(bloom: &mut [u8], item: &[u8]) {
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

/// How many bytes a log takes in a receipt at most, but for its list's own header.
fn size_of(log: &Log) -> usize {
    // The address, the header of the topics and that of the data.
    21 + 3 + 33 * log.topics.len() + 9 + log.data.len()
}

fn put_logs(out: &mut Vec<u8>, logs: &[Log]) {
    let mut all = Vec::with_capacity(logs.iter().map(|log| size_of(log) + 9).sum());
    for log in logs {
        let mut topics = Vec::with_capacity(33 * log.topics.len());
        for topic in &log.topics {
            put_bytes(&mut topics, topic);
        }
        let mut fields = Vec::with_capacity(size_of(log));
        put_bytes(&mut fields, &log.address);
        put_list(&mut fields, &topics);
        put_bytes(&mut fields, &log.data);
        put_list(&mut all, &fields);
    }
    put_list(out, &all);
}

fn put_frames(out: &mut Vec<u8>, payer: &Address, frames: &[FrameReceipt]) {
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
    put_bytes(out, payer);
    put_list(out, &items);
}

fn read_logs(reader: &mut Reader) -> Result<Vec<Log>, RlpError> {
    let mut items = reader.list()?;
    let mut logs = Vec::new();
    while !items.is_empty() {
        let mut fields = items.list()?;
        let address = fields.address()?;
        let mut list = fields.list()?;
        let mut topics = Vec::new();
        while !list.is_empty() {
            topics.push(list.hash()?);
        }
        let data = fields.bytes()?.to_vec();
        fields.finish()?;
        logs.push(Log {
            address,
            topics,
            data,
        });
    }
    Ok(logs)
}

/// The hash of the encoded logs, which test vectors use.
pub fn logs_hash(logs: &[Log]) -> Hash {
    let mut out = Vec::new();
    put_logs(&mut out, logs);
    keccak256(&out)
}

impl Receipt {
    /// Reads what `encode` has written.
    pub fn decode(bytes: &[u8]) -> Result<Receipt, RlpError> {
        let is_typed = !bytes.is_empty() && bytes[0] < 0xc0;
        let (kind, rest) = if is_typed {
            (bytes[0], &bytes[1..])
        } else {
            (0, bytes)
        };
        let mut fields = Reader::of_list(rest)?;
        if kind == 6 {
            return Receipt::decode_frames(fields);
        }
        // Until Byzantium, the root of the state came first.
        let first = fields.bytes()?;
        let state_root = <Hash>::try_from(first).ok();
        let success = state_root.is_some() || first == [1];
        let cumulative_gas = fields.u64()?;
        fields.bytes()?;
        let logs = read_logs(&mut fields)?;
        fields.finish()?;
        Ok(Receipt {
            kind,
            success,
            state_root,
            cumulative_gas,
            logs,
            frames: None,
        })
    }

    fn decode_frames(mut fields: Reader) -> Result<Receipt, RlpError> {
        let cumulative_gas = fields.u64()?;
        let payer = fields.address()?;
        let mut items = fields.list()?;
        fields.finish()?;
        let mut frames = Vec::new();
        let mut logs = Vec::new();
        while !items.is_empty() {
            let mut frame = items.list()?;
            let status = frame.u64()? as u8;
            let mut gas = frame.list()?;
            let receipt = FrameReceipt {
                status,
                gas: gas.u64()?,
                state_gas: gas.u64()?,
                logs: read_logs(&mut frame)?,
            };
            gas.finish()?;
            frame.finish()?;
            logs.extend_from_slice(&receipt.logs);
            frames.push(receipt);
        }
        Ok(Receipt {
            kind: 6,
            success: all_succeeded(&frames),
            state_root: None,
            cumulative_gas,
            logs,
            frames: Some((payer, frames)),
        })
    }

    pub(crate) fn prepare(&self) -> Prepared {
        let mut bloom = vec![0u8; 256];
        logs_bloom(&mut bloom, &self.logs);
        let logs = self.logs.iter().map(|log| size_of(log) + 9);
        let mut rest = Vec::with_capacity(259 + 9 + logs.sum::<usize>());
        if let Some((payer, frames)) = &self.frames {
            put_frames(&mut rest, payer, frames);
        } else {
            put_bytes(&mut rest, &bloom);
            put_logs(&mut rest, &self.logs);
        }
        Prepared { bloom, rest }
    }

    pub fn encode(&self) -> Vec<u8> {
        self.encode_with(&self.prepare())
    }

    /// The same with what `prepare` has made.
    pub(crate) fn encode_with(&self, prepared: &Prepared) -> Vec<u8> {
        let mut fields = Vec::with_capacity(prepared.rest.len() + 48);
        if self.frames.is_none() {
            match &self.state_root {
                Some(root) => put_bytes(&mut fields, root),
                None => put_u64(&mut fields, self.success as u64),
            }
        }
        put_u64(&mut fields, self.cumulative_gas);
        fields.extend_from_slice(&prepared.rest);
        let mut out = Vec::with_capacity(fields.len() + 8);
        if self.kind != 0 {
            out.push(self.kind);
        }
        put_list(&mut out, &fields);
        out
    }

    /// The form in which nodes send receipts to each other: a list in any case, and
    /// without the filter for logs, which follows from the rest.
    pub fn encode_for_peers(&self) -> Vec<u8> {
        let mut fields = Vec::new();
        put_u64(&mut fields, self.kind as u64);
        if let Some((payer, frames)) = &self.frames {
            // The same fields after the type.
            put_u64(&mut fields, self.cumulative_gas);
            put_frames(&mut fields, payer, frames);
        } else {
            match &self.state_root {
                Some(root) => put_bytes(&mut fields, root),
                None => put_u64(&mut fields, self.success as u64),
            }
            put_u64(&mut fields, self.cumulative_gas);
            put_logs(&mut fields, &self.logs);
        }
        let mut out = Vec::new();
        put_list(&mut out, &fields);
        out
    }
}
