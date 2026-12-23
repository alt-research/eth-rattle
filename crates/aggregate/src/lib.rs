// One proof for many signatures of leanSPHINCS, as EIP-8288 has it for a block. leanVM makes
// and checks it. The proofs are those of its protocol version 13, which its packages 0.26.0
// have too.

use std::thread::{JoinHandle, spawn};

use lean_vm::lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature};
use lean_vm::{AggregateClaims, AggregateProof, OutputClaims};
use lean_vm::{MAX_LOG_INV_RATE, MAX_RECURSIONS, MIN_LOG_INV_RATE};

const PART: usize = 40;
/// How many bytes a signature has.
pub const SIGNATURE: usize = 6772;

/// A message of 40 bytes, and then the key of 40 bytes that has signed it.
pub type Signed = [u8; 2 * PART];

/// Gets everything ready that the first proof or check needs. That takes seconds. Proving
/// uses so many threads from then on, or as many as there are processors for 0.
pub fn prepare(threads: usize) {
    lean_vm::setup(threads);
}

fn claim(signed: &Signed) -> (LeanSphincsPublicKey, [u8; PART]) {
    let (mut message, mut key) = ([0u8; PART], [0u8; PART]);
    message.copy_from_slice(&signed[..PART]);
    key.copy_from_slice(&signed[PART..]);
    (LeanSphincsPublicKey::from_bytes(&key), message)
}

/// leanVM has the keys first, and wants the claims in its own order.
fn claims(all: &[Signed]) -> AggregateClaims {
    let mut lean_sphincs = Vec::with_capacity(all.len());
    for signed in all {
        lean_sphincs.push(claim(signed));
    }
    lean_sphincs.sort();
    AggregateClaims {
        lean_xmss: Vec::new(),
        lean_sphincs,
        da_commitment: None,
    }
}

/// Whether a proof shows that somebody has signed each of these, and nothing else. No two may
/// be the same.
pub fn proves(proof: &[u8], all: &[Signed]) -> bool {
    match AggregateProof::from_bytes(proof) {
        Some(proof) => !all.is_empty() && proof.verify(&claims(all)),
        None => false,
    }
}

/// The check of a proof in a thread of its own.
pub struct Check {
    thread: JoinHandle<bool>,
}

impl Check {
    pub fn start(proof: Vec<u8>, all: Vec<Signed>) -> Check {
        Check {
            thread: spawn(move || proves(&proof, &all)),
        }
    }

    /// Whether the proof holds, or nothing if that couldn't be found out.
    pub fn wait(self) -> Option<bool> {
        self.thread.join().ok()
    }
}

/// What somebody has signed, with a proof of that.
#[derive(Clone, Debug)]
pub struct Combined {
    /// In order, each once.
    pub all: Vec<Signed>,
    pub proof: Vec<u8>,
}

/// Makes one proof for just `wanted`, which has each once and in order. All of that has to be
/// in `older`, whose proofs hold, or in `signatures`. With `is_small`, the proof has about half
/// the size and takes up to twice as long. Returns nothing if there can't be such a proof.
pub fn combine(
    wanted: &[Signed],
    older: &[Combined],
    signatures: &[(Signed, Vec<u8>)],
    is_small: bool,
) -> Option<Combined> {
    if wanted.is_empty() || older.len() > MAX_RECURSIONS {
        return None;
    }
    let mut children = Vec::with_capacity(older.len());
    for combined in older {
        let proof = AggregateProof::from_bytes(&combined.proof)?;
        children.push((claims(&combined.all), proof));
    }
    let mut raw = Vec::with_capacity(signatures.len());
    for (signed, signature) in signatures {
        if signature.len() != SIGNATURE {
            return None;
        }
        let mut bytes = [0u8; SIGNATURE];
        bytes.copy_from_slice(signature);
        let (key, message) = claim(signed);
        raw.push((key, message, LeanSphincsSignature::from_bytes(&bytes)));
    }
    let only = claims(wanted);
    let rate = if is_small {
        MAX_LOG_INV_RATE
    } else {
        MIN_LOG_INV_RATE
    };
    let output = OutputClaims::Only(&only);
    let (_, proof) = lean_vm::aggregate(&children, Vec::new(), raw, None, output, rate).ok()?;
    Some(Combined {
        all: wanted.to_vec(),
        proof: proof.to_bytes(),
    })
}
