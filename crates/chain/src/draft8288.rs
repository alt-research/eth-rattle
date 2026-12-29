//! Isolated EIP-8288 mode-5 rules. These are never selected by a P13 fork.
//! The draft does not assign DEPS_HASH or AGGREGATED_VK. There is deliberately
//! no default verifier and no conversion from a declaration to a P13 claim.
use crate::{MOST_PROOF_SIZE, TransactionError, frames::frame_limits, transaction::draft_frames};
use evm::{ATOMIC_BATCH, Block, Fork, Hash, State};
use hashes::keccak256;
use std::collections::BTreeSet;

pub const MODE: u8 = evm::DEP_VERIFY;
const SCHEME: u8 = 0x10;
const TRIPLE: usize = 96;
const MAX_TRIPLES: usize = 256;
const EXECUTION: u64 = 3000;
const PROOF_GAS: u64 = 30000;

/// Scheme 0x10 is the only assigned scheme. Order is message, then key.
pub type Dependency = [u8; 64];

/// Static transaction information, never an approval for execution.
pub struct Declaration {
    pub hash: Hash,
    pub dependencies: Vec<Dependency>,
    pub intrinsic: u64,
    pub floor: u64,
    pub proof_gas: u64,
}

/// Inspect a complete 8141 encoding, including the unmodified frame data in its hash.
pub fn inspect(raw: &[u8]) -> Result<Declaration, TransactionError> {
    let tx = draft_frames(raw)?;
    let inner = tx.frames.as_ref().ok_or(TransactionError::Type)?;
    let mut hash = [0; 32];
    hash.copy_from_slice(&inner.signature_hash[..32]);
    let mut deps = BTreeSet::new();
    let mut proof_gas = 0;
    if inner.frames.len() > 64 {
        return Err(TransactionError::Frames("too many frames"));
    }
    for (index, frame) in inner.frames.iter().enumerate() {
        if frame.mode != MODE {
            continue;
        }
        let count = frame.data.len() / TRIPLE;
        if !(1..=MAX_TRIPLES).contains(&count)
            || count * TRIPLE != frame.data.len()
            || frame.flags != 0
            || frame.to.is_some()
            || !frame.value.is_zero()
            || frame.state_gas != 0
            || frame.gas != EXECUTION * count as u64
            || (index > 0 && inner.frames[index - 1].flags & ATOMIC_BATCH != 0)
        {
            return Err(TransactionError::Frames("invalid dependency frame"));
        }
        for triple in frame.data.as_chunks::<TRIPLE>().0 {
            if triple[..31] != [0; 31] || triple[31] != SCHEME {
                return Err(TransactionError::Frames("invalid dependency scheme"));
            }
            let mut dep = [0; 64];
            dep.copy_from_slice(&triple[32..]);
            if dep[..32] == [0; 32] {
                dep[..32].copy_from_slice(&hash);
            }
            deps.insert(dep);
            proof_gas += PROOF_GAS;
        }
    }
    let limits = frame_limits(Fork::Bogota9000, &tx, Some(proof_gas))?;
    Ok(Declaration {
        hash,
        dependencies: deps.into_iter().collect(),
        intrinsic: limits.intrinsic,
        floor: limits.floor,
        proof_gas,
    })
}

/// A network must pin both parameters together before enabling the draft.
pub trait Parameters {
    fn deps_hash(&self, sorted: &[Dependency]) -> Hash;
    fn verify_aggregate(&self, root: Hash, proof: &[u8]) -> bool;
}

/// Check only the additional block commitments. Ordinary transaction validation
/// and execution remain the caller's responsibility.
pub fn check_commitments(
    params: &dyn Parameters,
    txs: &[impl AsRef<[u8]>],
    deps_hash: Hash,
    proof_hash: Hash,
    proof: &[u8],
) -> bool {
    if proof.len() > MOST_PROOF_SIZE || keccak256(proof) != proof_hash {
        return false;
    }
    let mut deps = BTreeSet::new();
    for raw in txs {
        if raw.as_ref().first() == Some(&6) {
            let Ok(tx) = inspect(raw.as_ref()) else {
                return false;
            };
            deps.extend(tx.dependencies);
        }
    }
    let sorted: Vec<_> = deps.into_iter().collect();
    params.deps_hash(&sorted) == deps_hash
        && if sorted.is_empty() {
            proof.is_empty()
        } else {
            !proof.is_empty() && params.verify_aggregate(deps_hash, proof)
        }
}

/// Run an isolated candidate with parameters supplied by the caller. No
/// genesis file, RPC or protocol-13 proof selects this interpreter. The caller
/// uses a disposable state or reverts the entire candidate on any error.
pub fn execute(
    params: &dyn Parameters,
    state: &mut State,
    block: &Block,
    txs: &[Vec<u8>],
    deps_hash: Hash,
    proof_hash: Hash,
    proof: &[u8],
) -> Result<Vec<crate::Receipt>, TransactionError> {
    if !check_commitments(params, txs, deps_hash, proof_hash, proof) {
        return Err(TransactionError::Frames("unverified dependency statement"));
    }
    let rules = crate::Rules {
        fork: Fork::Bogota9000,
        ..crate::Rules::BOGOTA1
    };
    let mut used = crate::Usage::default();
    let mut receipts = Vec::new();
    for raw in txs {
        if raw.first() != Some(&6) {
            let tx = crate::Transaction::decode(raw, rules.fork)?;
            receipts.push(crate::execute_transaction(
                state, block, &rules, &tx, &mut used,
            )?);
            continue;
        }
        let mut tx = draft_frames(raw)?;
        let proof_gas = inspect(raw)?.proof_gas;
        let limits = frame_limits(rules.fork, &tx, Some(proof_gas))?;
        let inner = tx.frames.as_mut().ok_or(TransactionError::Type)?;
        for frame in &mut inner.frames {
            if frame.mode == MODE {
                frame.is_proved = Some(true);
            }
        }
        let inner = tx.frames.as_ref().ok_or(TransactionError::Type)?;
        let result =
            crate::frames::execute_with_limits(state, block, &rules, &tx, inner, &mut used, limits);
        if result.is_err() {
            state.drop_transaction();
        }
        receipts.push(result?);
    }
    Ok(receipts)
}
