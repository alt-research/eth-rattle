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

/// A fork selects the verifier and the dependency type together. Proof bytes
/// never dispatch to another scheme. A dependency includes all data needed to
/// identify the relation and its public input, in consensus order.
pub trait ProofVerifier: Send + 'static {
    type Dependency: Ord + Send + 'static;
    const MAX_BYTES: usize;
    const MAX_DEPENDENCIES: usize;

    /// Verify the whole statement. A commitment or an opening alone is insufficient.
    fn verify_statement(&self, proof: &[u8], dependencies: &[Self::Dependency]) -> bool;
}

/// Verify only canonical non-empty statements. Blocks with no dependencies
/// follow the empty-proof rule in the chain, without invoking any backend.
pub fn verify<V: ProofVerifier>(verifier: &V, proof: &[u8], all: &[V::Dependency]) -> bool {
    !proof.is_empty()
        && proof.len() <= V::MAX_BYTES
        && !all.is_empty()
        && all.len() <= V::MAX_DEPENDENCIES
        && all.windows(2).all(|pair| pair[0] < pair[1])
        && verifier.verify_statement(proof, all)
}

/// leanVM 13 takes the key first internally. Only the adapter reorders the
/// claims. It must never change the order committed to by the block header.
#[derive(Clone, Copy)]
pub struct LeanVm13;

impl ProofVerifier for LeanVm13 {
    type Dependency = Signed;
    const MAX_BYTES: usize = 1 << 20;
    const MAX_DEPENDENCIES: usize = 87_381;

    fn verify_statement(&self, proof: &[u8], all: &[Signed]) -> bool {
        AggregateProof::from_bytes(proof).is_some_and(|p| p.verify(&claims(all)))
    }
}

/// Legacy entry point accepts distinct signed messages in either order.
pub fn proves(proof: &[u8], all: &[Signed]) -> bool {
    if all.len() > LeanVm13::MAX_DEPENDENCIES {
        return false;
    }
    if all.is_sorted() {
        return verify(&LeanVm13, proof, all);
    }
    let mut sorted = all.to_vec();
    sorted.sort_unstable();
    verify(&LeanVm13, proof, &sorted)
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

    pub fn start_with<V: ProofVerifier>(
        verifier: V,
        proof: Vec<u8>,
        all: Vec<V::Dependency>,
    ) -> Check {
        Check {
            thread: spawn(move || verify(&verifier, &proof, &all)),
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
    let rate = if is_small {
        MAX_LOG_INV_RATE
    } else {
        MIN_LOG_INV_RATE
    };
    combine_at_rate(wanted, older, signatures, rate)
}

/// Same statement and wire format as `combine`, with an explicit leanVM log inverse rate.
/// Protocol 13 supports 1 through 4. Larger values trade proving time for fewer bytes.
pub fn combine_at_rate(
    wanted: &[Signed],
    older: &[Combined],
    signatures: &[(Signed, Vec<u8>)],
    rate: usize,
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
    let output = OutputClaims::Only(&only);
    let (_, proof) = lean_vm::aggregate(&children, Vec::new(), raw, None, output, rate).ok()?;
    Some(Combined {
        all: wanted.to_vec(),
        proof: proof.to_bytes(),
    })
}

#[cfg(test)]
mod verifier_tests {
    use super::*;

    // Exercise a different dependency shape without enabling a new chain scheme.
    struct Fixture;
    impl ProofVerifier for Fixture {
        type Dependency = (u8, u8);
        const MAX_BYTES: usize = 4;
        const MAX_DEPENDENCIES: usize = 2;
        fn verify_statement(&self, proof: &[u8], all: &[(u8, u8)]) -> bool {
            assert!(!proof.is_empty() && proof.len() <= 4);
            assert!(!all.is_empty() && all.len() <= 2);
            assert!(all.windows(2).all(|p| p[0] < p[1]));
            all.iter()
                .flat_map(|&(key, input)| [key, input])
                .eq(proof.iter().copied())
        }
    }

    #[test]
    fn complete_statement_is_bound_in_both_paths() {
        let proof = [1, 2, 1, 3];
        let all = [(1, 2), (1, 3)];
        assert!(verify(&Fixture, &proof, &all));
        for other in [
            vec![(1, 2)],
            vec![(1, 2), (2, 3)],
            vec![(1, 2), (1, 4)],
            all.to_vec(),
        ] {
            let result = verify(&Fixture, &proof, &other);
            assert_eq!(result, other == all);
            assert_eq!(
                Check::start_with(Fixture, proof.to_vec(), other).wait(),
                Some(result)
            );
        }
    }

    #[test]
    fn invalid_statements_stop_before_backend() {
        for all in [
            vec![],
            vec![(1, 1), (1, 1)],
            vec![(2, 1), (1, 1)],
            vec![(1, 1), (1, 2), (1, 3)],
        ] {
            assert!(!verify(&Fixture, &[1, 1], &all));
        }
        assert!(!verify(&Fixture, &[], &[(1, 1)]));
        assert!(!verify(&Fixture, &[0; 5], &[(1, 1)]));
    }
}
