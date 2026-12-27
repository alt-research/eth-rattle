// The elliptic curves behind signatures and precompiled contracts.
//
// Nothing here runs in constant time, which is no loss for public data. The
// functions with a secret take a random number too, which splits the secret in
// two parts that differ each time. That is enough for the key that names a node
// to its peers, but don't sign transactions with this code.

mod base;
mod bls12381;
mod bn254;
mod constants;
#[cfg(test)]
mod edges;
mod field;
mod inverse;
mod kzg;
mod mapping;
mod pairing;
mod point;
mod secp256k1;
mod secp256r1;
mod setup;
mod split;

pub use bls12381::Bls12381;
pub use bn254::Bn254;
pub use kzg::{BLOB_SIZE, CELLS, Cell, compute_cells, verify_kzg_proof};
pub use kzg::{verify_blobs, verify_blobs_by_cells, verify_cells};
pub use secp256k1::sign;
pub use secp256k1::{Signature, expand, is_low_s, public_key, recover, shared_point, shorten};
pub use secp256r1::verify as verify_p256;

/// An input that isn't a field element, a point of the curve, or a point of
/// the right subgroup.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct InvalidInput;
