// Signed transactions, as they are in a block.

use std::sync::{Arc, OnceLock};

use curves::{is_low_s, recover};
use evm::claim_size;
use evm::{Address, ELIDED, Fork, FrameTransaction, Hash, PROOF, Signed, TransactionFrame};
use hashes::{keccak256, shake256};
use rlp::{Reader, put_bytes, put_list, put_u64, put_u256};
use threads::{processors, share_out};
use u256::U256;

use crate::error::TransactionError;

/// An address that a transaction says it will use, with some of its slots.
#[derive(Clone, Debug)]
pub struct Access {
    pub address: Address,
    pub slots: Vec<U256>,
}

/// With fewer authorizations, or fewer for each thread, the threads would cost more than they
/// save.
const FEWEST_SIGNERS: usize = 16;
const SIGNERS_FOR_EACH: usize = 8;

/// An account's agreement to run another one's code, from EIP-7702.
#[derive(Clone, Debug)]
pub struct Authorization {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
    /// Who has signed it, once somebody has found out. Copies share this.
    signer: Arc<OnceLock<Option<Address>>>,
}

impl Authorization {
    pub fn new(
        chain_id: U256,
        address: Address,
        nonce: u64,
        y_parity: u8,
        r: U256,
        s: U256,
    ) -> Authorization {
        Authorization {
            chain_id,
            address,
            nonce,
            y_parity,
            r,
            s,
            signer: Arc::new(OnceLock::new()),
        }
    }

    /// The account that has signed this, if the signature is valid.
    pub fn signer(&self) -> Option<Address> {
        *self.signer.get_or_init(|| self.find_signer())
    }

    /// Whether anybody has to know who has signed it: it is for this chain or for all of them, and
    /// its nonce can still grow.
    pub(crate) fn may_count(&self, chain_id: Option<u64>) -> bool {
        let is_for = |chain_id| self.chain_id == U256::from_u64(chain_id);
        self.nonce != u64::MAX && (self.chain_id.is_zero() || chain_id.is_some_and(is_for))
    }

    /// Whether somebody has looked for the signer.
    pub(crate) fn has_signer(&self) -> bool {
        self.signer.get().is_some()
    }

    /// Takes the signer from a copy, or gives it there, whoever finds it first.
    pub(crate) fn share_with(&mut self, copy: &Authorization) {
        self.signer = Arc::clone(&copy.signer);
    }

    fn find_signer(&self) -> Option<Address> {
        if self.y_parity > 1 {
            return None;
        }
        let mut payload = Vec::new();
        put_u256(&mut payload, &self.chain_id);
        put_bytes(&mut payload, &self.address);
        put_u64(&mut payload, self.nonce);
        let mut message = vec![0x05];
        put_list(&mut message, &payload);
        signer(&keccak256(&message), self.y_parity == 1, &self.r, &self.s)
    }
}

/// Finds out who has signed the authorizations of a transaction that runs by itself. That is most
/// of the work for one with many of them, so several threads share it.
pub(crate) fn find_signers(transaction: &Transaction) {
    let mut wanted = Vec::new();
    for one in &transaction.authorizations {
        if one.may_count(transaction.chain_id) && !one.has_signer() {
            wanted.push(one);
        }
    }
    if wanted.len() >= FEWEST_SIGNERS {
        let threads = std::cmp::min(processors(), wanted.len() / SIGNERS_FOR_EACH);
        share_out(
            wanted.len(),
            threads,
            || (),
            |_, index| wanted[index].signer(),
        );
    }
}

/// Any type of transaction. The fields that its type doesn't have are empty
/// or zero.
#[derive(Clone, Debug)]
pub struct Transaction {
    /// From 0 to 4, or 6.
    pub kind: u8,
    /// A transaction of type 0 may have none.
    pub chain_id: Option<u64>,
    pub nonce: u64,
    /// For types 0 and 1, this and `max_fee` are both the gas price.
    pub max_priority_fee: U256,
    pub max_fee: U256,
    pub gas: u64,
    /// Nothing, for a new contract.
    pub to: Option<Address>,
    pub value: U256,
    pub data: Vec<u8>,
    pub access_list: Vec<Access>,
    pub max_blob_fee: U256,
    pub blob_hashes: Vec<Hash>,
    pub authorizations: Vec<Authorization>,
    /// The account that this comes from. For types 0 to 4 its key has signed.
    pub sender: Address,
    /// For type 6. What the frames have isn't in the fields above.
    pub frames: Option<FrameTransaction>,
}

/// The address of the key whose signature this is. The larger one of the two that
/// a signature could have for `s` isn't valid.
fn signer(hash: &Hash, is_odd: bool, r: &U256, s: &U256) -> Option<Address> {
    if !is_low_s(&s.to_be_bytes()) {
        return None;
    }
    any_signer(hash, is_odd, r, s)
}

/// The same with any `s`, as in Frontier.
fn any_signer(hash: &Hash, is_odd: bool, r: &U256, s: &U256) -> Option<Address> {
    let s = s.to_be_bytes();
    let key = recover(hash, &r.to_be_bytes(), &s, is_odd)?;
    let mut address = [0u8; 20];
    address.copy_from_slice(&keccak256(&key)[12..]);
    Some(address)
}

/// The hash that names a transaction, from its encoding. For type 6 it is the one
/// that its proofs are about, on hegota-devnet-0 together with hashes of them.
pub fn transaction_hash(raw: &[u8], fork: Fork) -> Hash {
    if raw.is_empty() || raw[0] != 6 {
        return keccak256(raw);
    }
    if fork >= Fork::Bogota1 {
        return frame_signing_hash(raw, fork).map_or_else(
            || keccak256(raw),
            |wide| {
                let mut signed = [0; 32];
                signed.copy_from_slice(&wide[..32]);
                signed
            },
        );
    }
    let frames = match Transaction::decode_in_block(raw, fork) {
        Ok(Transaction {
            frames: Some(frames),
            ..
        }) => frames,
        _ => return keccak256(raw),
    };
    let mut signed = [0u8; 32];
    signed.copy_from_slice(&frames.signature_hash[..32]);

    let mut proofs = Vec::new();
    for frame in &frames.frames {
        if frame.mode == PROOF {
            if let Some(size) = claim_size(fork, &frame.data) {
                proofs.extend_from_slice(&keccak256(&frame.data[size..]));
            }
        }
    }
    let mut fields = Vec::new();
    put_bytes(&mut fields, &signed);
    put_bytes(&mut fields, &keccak256(&proofs));
    let mut message = vec![6];
    put_list(&mut message, &fields);
    keccak256(&message)
}

/// The hash by which nodes announce a transaction and ask each other for it. Others
/// can change the proofs of one with frames, and since hegota-devnet-1 the hash that
/// names it stays the same then. This one is of all its bytes.
pub fn payload_hash(raw: &[u8], fork: Fork) -> Hash {
    if is_of_all_bytes(raw, fork) {
        keccak256(raw)
    } else {
        transaction_hash(raw, fork)
    }
}

/// Whether the payload hash of this transaction is just the hash of its bytes.
pub fn is_of_all_bytes(raw: &[u8], fork: Fork) -> bool {
    fork >= Fork::Bogota1 || raw.first() != Some(&6)
}

/// Whether a fork has a type of transactions.
pub fn has_type(fork: Fork, kind: u8) -> bool {
    match kind {
        0 => true,
        1 => fork >= Fork::Berlin,
        2 => fork >= Fork::London,
        3 => fork >= Fork::Cancun,
        4 => fork >= Fork::Prague,
        6 => fork >= Fork::Bogota,
        _ => false,
    }
}

impl Transaction {
    /// Reads a transaction, and finds who has signed it.
    pub fn decode(bytes: &[u8], fork: Fork) -> Result<Transaction, TransactionError> {
        Transaction::decode_any(bytes, fork, None)
    }

    /// Reads a block transaction whose proof may be covered by EIP-8288.
    pub fn decode_in_block(bytes: &[u8], fork: Fork) -> Result<Transaction, TransactionError> {
        if bytes.first() == Some(&6) && fork >= Fork::Bogota8288 {
            return decode_frames(&bytes[1..], fork, FrameForm::Block);
        }
        Transaction::decode(bytes, fork)
    }

    /// The same for one that is known to come from this sender. Nothing checks that here.
    pub fn decode_from(
        bytes: &[u8],
        fork: Fork,
        sender: Address,
    ) -> Result<Transaction, TransactionError> {
        Transaction::decode_any(bytes, fork, Some(sender))
    }

    fn decode_any(
        bytes: &[u8],
        fork: Fork,
        known: Option<Address>,
    ) -> Result<Transaction, TransactionError> {
        if bytes.is_empty() {
            return Err(TransactionError::Type);
        }
        match bytes[0] {
            0xc0..=0xff => decode_legacy(bytes, fork, known),
            kind if !has_type(fork, kind) => Err(TransactionError::Type),
            6 => decode_frames(&bytes[1..], fork, FrameForm::Complete),
            kind => decode_typed(kind, &bytes[1..], known),
        }
    }
}

/// The blob hashes of an encoded transaction of type 3 or 6, read without its other fields.
/// Nothing for other types. A transaction that is wrong elsewhere may still give some.
pub fn blob_hashes(bytes: &[u8]) -> Result<Vec<Hash>, TransactionError> {
    let before = match bytes.first() {
        Some(3) => 10,
        Some(6) => 6,
        _ => return Ok(Vec::new()),
    };
    let mut reader = Reader::of_list(&bytes[1..])?;
    for _ in 0..before {
        reader.raw()?;
    }
    let mut items = reader.list()?;
    let mut hashes = Vec::new();
    while !items.is_empty() {
        hashes.push(items.hash()?);
    }
    Ok(hashes)
}

/// `known` is the sender, if somebody has found it before.
fn decode_legacy(
    bytes: &[u8],
    fork: Fork,
    known: Option<Address>,
) -> Result<Transaction, TransactionError> {
    let mut reader = Reader::of_list(bytes)?;
    let start = reader.rest();
    let nonce = reader.u64()?;
    let gas_price = reader.u256()?;
    let gas = reader.u64()?;
    let to = reader.optional_address()?;
    let value = reader.u256()?;
    let data = reader.bytes()?.to_vec();
    let mut signed = start[..start.len() - reader.rest().len()].to_vec();
    let v = reader.u256()?;
    let r = reader.u256()?;
    let s = reader.u256()?;
    reader.finish()?;

    let v = v.to_u64().ok_or(TransactionError::ChainId)?;
    let (chain_id, is_odd) = if v == 27 || v == 28 {
        (None, v == 28)
    } else if v >= 35 && fork >= Fork::Spurious {
        // EIP-155 puts the chain in the signature.
        let chain_id = (v - 35) / 2;
        put_u64(&mut signed, chain_id);
        put_u64(&mut signed, 0);
        put_u64(&mut signed, 0);
        (Some(chain_id), (v - 35) % 2 == 1)
    } else {
        return Err(TransactionError::Signature);
    };
    let find = || {
        let mut message = Vec::new();
        put_list(&mut message, &signed);
        let hash = keccak256(&message);
        if fork < Fork::Homestead {
            any_signer(&hash, is_odd, &r, &s)
        } else {
            signer(&hash, is_odd, &r, &s)
        }
    };
    let sender = known.or_else(find).ok_or(TransactionError::Signature)?;
    Ok(Transaction {
        kind: 0,
        chain_id,
        nonce,
        max_priority_fee: gas_price,
        max_fee: gas_price,
        gas,
        to,
        value,
        data,
        access_list: Vec::new(),
        max_blob_fee: u256::ZERO,
        blob_hashes: Vec::new(),
        authorizations: Vec::new(),
        sender,
        frames: None,
    })
}

fn decode_typed(
    kind: u8,
    bytes: &[u8],
    known: Option<Address>,
) -> Result<Transaction, TransactionError> {
    let mut reader = Reader::of_list(bytes)?;
    let start = reader.rest();
    let chain_id = reader.u64()?;
    let nonce = reader.u64()?;
    let max_priority_fee = reader.u256()?;
    let max_fee = if kind == 1 {
        max_priority_fee
    } else {
        reader.u256()?
    };
    let gas = reader.u64()?;
    let to = reader.optional_address()?;
    let value = reader.u256()?;
    let data = reader.bytes()?.to_vec();
    let access_list = decode_access_list(reader.list()?)?;
    let mut max_blob_fee = u256::ZERO;
    let mut blob_hashes = Vec::new();
    if kind == 3 {
        max_blob_fee = reader.u256()?;
        let mut items = reader.list()?;
        while !items.is_empty() {
            blob_hashes.push(items.hash()?);
        }
    }
    let mut authorizations = Vec::new();
    if kind == 4 {
        let mut items = reader.list()?;
        while !items.is_empty() {
            authorizations.push(decode_authorization(items.list()?)?);
        }
    }
    let signed = &start[..start.len() - reader.rest().len()];
    let y_parity = reader.u256()?;
    let r = reader.u256()?;
    let s = reader.u256()?;
    reader.finish()?;

    if y_parity > u256::ONE {
        return Err(TransactionError::Signature);
    }
    let find = || {
        let mut message = vec![kind];
        put_list(&mut message, signed);
        signer(&keccak256(&message), !y_parity.is_zero(), &r, &s)
    };
    let sender = known.or_else(find).ok_or(TransactionError::Signature)?;
    Ok(Transaction {
        kind,
        chain_id: Some(chain_id),
        nonce,
        max_priority_fee,
        max_fee,
        gas,
        to,
        value,
        data,
        access_list,
        max_blob_fee,
        blob_hashes,
        authorizations,
        sender,
        frames: None,
    })
}

fn decode_access_list(mut items: Reader) -> Result<Vec<Access>, TransactionError> {
    let mut out = Vec::new();
    while !items.is_empty() {
        let mut item = items.list()?;
        let address = item.address()?;
        let mut keys = item.list()?;
        item.finish()?;
        let mut slots = Vec::new();
        while !keys.is_empty() {
            slots.push(U256::from_be_slice(&keys.hash()?));
        }
        out.push(Access { address, slots });
    }
    Ok(out)
}

fn decode_authorization(mut item: Reader) -> Result<Authorization, TransactionError> {
    let chain_id = item.u256()?;
    let address = item.address()?;
    let nonce = item.u64()?;
    let y_parity = item.u64()?;
    if y_parity > 255 {
        return Err(TransactionError::Encoding(rlp::RlpError::WrongLength));
    }
    let r = item.u256()?;
    let s = item.u256()?;
    item.finish()?;
    Ok(Authorization::new(
        chain_id,
        address,
        nonce,
        y_parity as u8,
        r,
        s,
    ))
}

#[derive(Clone, Copy)]
enum FrameForm {
    Draft,
    Complete,
    Block,
    Projection,
}

/// EIP-8141 signing digest, including for an already stripped signing preimage.
/// This API never returns an executable transaction or authorizes an omitted proof.
pub fn frame_signing_hash(raw: &[u8], fork: Fork) -> Option<[u8; 40]> {
    if fork < Fork::Bogota1 || raw.first() != Some(&6) {
        return None;
    }
    Some(
        decode_frames(&raw[1..], fork, FrameForm::Projection)
            .ok()?
            .frames?
            .signature_hash,
    )
}

pub(crate) fn draft_frames(raw: &[u8]) -> Result<Transaction, TransactionError> {
    if raw.first() != Some(&6) {
        return Err(TransactionError::Type);
    }
    decode_frames(&raw[1..], Fork::Bogota9000, FrameForm::Draft)
}

fn decode_frames(
    bytes: &[u8],
    fork: Fork,
    form: FrameForm,
) -> Result<Transaction, TransactionError> {
    let mut reader = Reader::of_list(bytes)?;
    let chain_id = reader.u64()?;
    if !reader.list()?.is_empty() {
        return Err(TransactionError::Frames("nonce keys"));
    }
    let nonce = reader.u64()?;
    let sender = reader.address()?;
    let mut items = reader.list()?;
    let mut frames = Vec::new();
    while !items.is_empty() {
        frames.push(decode_frame(items.list()?, fork, form)?);
    }
    let mut fees = reader.list()?;
    let max_fee = fees.u256()?;
    let max_priority_fee = fees.u256()?;
    fees.finish()?;
    let mut blob_hashes = Vec::new();
    let mut items = reader.list()?;
    while !items.is_empty() {
        blob_hashes.push(items.hash()?);
    }
    reader.finish()?;

    let mut transaction = FrameTransaction {
        sender,
        nonce,
        max_fee,
        max_priority_fee,
        signature_hash: [0; 40],
        frames,
    };
    for frame in &transaction.frames {
        // Until now, only those without their proofs count as proved.
        if !matches!(form, FrameForm::Projection)
            && frame.is_proved.is_some()
            && !transaction.can_leave_out(fork, frame)
        {
            return Err(TransactionError::Frames("a frame without its proof"));
        }
    }
    transaction.signature_hash = signature_hash(fork, chain_id, &transaction, &blob_hashes);
    Ok(Transaction {
        kind: 6,
        chain_id: Some(chain_id),
        nonce,
        max_priority_fee: u256::ZERO,
        max_fee: u256::ZERO,
        gas: 0,
        to: None,
        value: u256::ZERO,
        data: Vec::new(),
        access_list: Vec::new(),
        max_blob_fee: u256::ZERO,
        blob_hashes,
        authorizations: Vec::new(),
        sender,
        frames: Some(transaction),
    })
}

fn decode_frame(
    mut item: Reader,
    fork: Fork,
    form: FrameForm,
) -> Result<TransactionFrame, TransactionError> {
    let mode = item.u64()?;
    let mut flags = item.u64()?;
    let lacks_proof = matches!(form, FrameForm::Block | FrameForm::Projection)
        && mode == PROOF as u64
        && flags == ELIDED as u64;
    if lacks_proof {
        flags = 0;
    }
    if (mode > PROOF as u64
        && !(matches!(form, FrameForm::Draft) && mode == crate::draft8288::MODE as u64))
        || flags > 7
    {
        return Err(TransactionError::Frames("mode or flags"));
    }
    let to = item.optional_address()?;
    let mut limits = item.list()?;
    let gas = limits.u64()?;
    let state_gas = limits.u64()?;
    limits.finish()?;
    let value = item.u256()?;
    let mut data = item.bytes()?.to_vec();
    item.finish()?;
    let mut left_out = 0;
    if lacks_proof {
        // The claim, and then the size of the proof.
        left_out = match claim_size(fork, &data) {
            Some(size) if data.len() == size + 4 => {
                let bytes = [data[size], data[size + 1], data[size + 2], data[size + 3]];
                data.truncate(size);
                u32::from_be_bytes(bytes) as usize
            }
            _ => return Err(TransactionError::Frames("a frame without its proof")),
        };
    }
    Ok(TransactionFrame {
        mode: mode as u8,
        flags: flags as u8,
        to,
        gas,
        state_gas,
        value,
        data,
        left_out,
        is_proved: lacks_proof.then_some(true),
    })
}

/// Adds a frame's fields up to its data.
fn put_frame_start(out: &mut Vec<u8>, frame: &TransactionFrame, flags: u8) {
    put_u64(out, frame.mode as u64);
    put_u64(out, flags as u64);
    match &frame.to {
        Some(to) => put_bytes(out, to),
        None => put_bytes(out, &[]),
    }
    let mut limits = Vec::new();
    put_u64(&mut limits, frame.gas);
    put_u64(&mut limits, frame.state_gas);
    put_list(out, &limits);
    put_u256(out, &frame.value);
}

/// Adds a frame's fields with only the size of its proof, in the form since
/// hegota-devnet-1. The claim is the first `start` bytes of the data.
fn put_without_proof(out: &mut Vec<u8>, frame: &TransactionFrame, start: usize) {
    put_frame_start(out, frame, frame.flags | ELIDED);
    let mut data = frame.data[..start].to_vec();
    data.extend_from_slice(&((frame.size() - start) as u32).to_be_bytes());
    put_bytes(out, &data);
}

/// How many bytes a frame takes in its transaction, with its proof.
pub fn frame_size(frame: &TransactionFrame) -> usize {
    let mut fields = Vec::new();
    put_frame_start(&mut fields, frame, frame.flags);
    let mut data = frame.data.clone();
    data.resize(frame.size(), 0);
    put_bytes(&mut fields, &data);
    let mut out = Vec::new();
    put_list(&mut out, &fields);
    out.len()
}

/// The hash that the proofs are about. It has only the length of each proof.
fn signature_hash(
    fork: Fork,
    chain_id: u64,
    transaction: &FrameTransaction,
    blob_hashes: &[Hash],
) -> [u8; 40] {
    let mut frames = Vec::new();
    for frame in &transaction.frames {
        let mut fields = Vec::new();
        if frame.mode == PROOF {
            // Without a valid claim, the transaction isn't valid either.
            let start = claim_size(fork, &frame.data).unwrap_or(frame.data.len());
            if fork >= Fork::Bogota1 {
                put_without_proof(&mut fields, frame, start);
            } else {
                put_frame_start(&mut fields, frame, frame.flags);
                let mut parts = Vec::new();
                put_bytes(&mut parts, &frame.data[..start]);
                put_u64(&mut parts, (frame.data.len() - start) as u64);
                put_list(&mut fields, &parts);
            }
        } else {
            put_frame_start(&mut fields, frame, frame.flags);
            put_bytes(&mut fields, &frame.data);
        }
        put_list(&mut frames, &fields);
    }
    let message = encode_frames(chain_id, transaction, &frames, blob_hashes);
    let mut out = [0u8; 40];
    if fork >= Fork::Bogota1 {
        out.copy_from_slice(&shake256(&message, 40));
    } else {
        out[..32].copy_from_slice(&keccak256(&message));
    }
    out
}

/// A whole transaction with these encoded frames.
fn encode_frames(
    chain_id: u64,
    transaction: &FrameTransaction,
    frames: &[u8],
    blob_hashes: &[Hash],
) -> Vec<u8> {
    let mut fields = Vec::new();
    put_u64(&mut fields, chain_id);
    put_list(&mut fields, &[]);
    put_u64(&mut fields, transaction.nonce);
    put_bytes(&mut fields, &transaction.sender);
    put_list(&mut fields, frames);
    let mut fees = Vec::new();
    put_u256(&mut fees, &transaction.max_fee);
    put_u256(&mut fees, &transaction.max_priority_fee);
    put_list(&mut fields, &fees);
    let mut hashes = Vec::new();
    for hash in blob_hashes {
        put_bytes(&mut hashes, hash);
    }
    put_list(&mut fields, &hashes);
    let mut message = vec![6];
    put_list(&mut message, &fields);
    message
}

/// A block's transaction without the proofs of what `is_covered` says that the block has
/// one proof for (EIP-8288). Nothing if it has none of them, or can't be read.
pub fn leave_out(raw: &[u8], fork: Fork, is_covered: impl Fn(&Signed) -> bool) -> Option<Vec<u8>> {
    let transaction = Transaction::decode_in_block(raw, fork).ok()?;
    let inner = transaction.frames.as_ref()?;
    let mut frames = Vec::new();
    let mut has_any = false;
    for frame in &inner.frames {
        let mut fields = Vec::new();
        let covered = match inner.signed_by(fork, frame) {
            Some(signed) => is_covered(&signed),
            None => false,
        };
        match claim_size(fork, &frame.data) {
            Some(start) if covered || frame.left_out > 0 => {
                put_without_proof(&mut fields, frame, start);
                has_any = true;
            }
            _ => {
                put_frame_start(&mut fields, frame, frame.flags);
                put_bytes(&mut fields, &frame.data);
            }
        }
        put_list(&mut frames, &fields);
    }
    if !has_any {
        return None;
    }
    let chain_id = transaction.chain_id?;
    Some(encode_frames(
        chain_id,
        inner,
        &frames,
        &transaction.blob_hashes,
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A transaction on chain 1 with so many authorizations.
    pub(crate) fn with_authorizations(count: u64) -> Transaction {
        Transaction {
            kind: 4,
            chain_id: Some(1),
            nonce: 0,
            max_priority_fee: u256::ZERO,
            max_fee: u256::ZERO,
            gas: 0,
            to: None,
            value: u256::ZERO,
            data: Vec::new(),
            access_list: Vec::new(),
            max_blob_fee: u256::ZERO,
            blob_hashes: Vec::new(),
            authorizations: some(count),
            sender: [0; 20],
            frames: None,
        }
    }

    /// About half of all numbers are the x of a point, so half of these have a signer.
    fn some(count: u64) -> Vec<Authorization> {
        let mut out = Vec::new();
        for i in 0..count {
            let r = U256::from_be_bytes(&keccak256(&[i as u8, (i >> 8) as u8]));
            let chain_id = U256::from_u64([1, 0, 2][i as usize % 3]);
            let nonce = if i % 10 == 9 { u64::MAX } else { i };
            let s = U256::from_u64(i + 1);
            out.push(Authorization::new(
                chain_id,
                [7; 20],
                nonce,
                i as u8 % 2,
                r,
                s,
            ));
        }
        out
    }

    #[test]
    fn threads_find_the_same_signers() {
        for count in [0, 1, 15, 16, 30, 300] {
            let transaction = with_authorizations(count);
            find_signers(&transaction);
            let all = &transaction.authorizations;
            let mut found = 0;
            for (i, one) in all.iter().enumerate() {
                let is_wanted = i % 3 != 2 && i % 10 != 9;
                if count > 20 || one.has_signer() {
                    assert_eq!(one.has_signer(), is_wanted, "{i} of {count}");
                }
                assert_eq!(one.signer(), one.find_signer());
                found += one.signer().is_some() as usize;
            }
            assert!(count < 300 || (found > 100 && found < 200), "{found}");
        }
    }
}
