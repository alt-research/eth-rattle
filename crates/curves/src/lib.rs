// The elliptic curves behind signatures and precompiled contracts.
//
// Nothing here runs in constant time. An execution client only handles
// public data, so that is no loss, but don't sign with this code.

mod bls12381;
mod bn254;
mod constants;
mod field;
mod kzg;
mod mapping;
mod pairing;
mod point;
mod secp256k1;
mod secp256r1;
mod setup;

pub use bls12381::Bls12381;
pub use bn254::Bn254;
pub use kzg::{BLOB_SIZE, CELLS, Cell, compute_cells, verify_kzg_proof};
pub use kzg::{verify_blobs, verify_blobs_by_cells, verify_cells};
pub use secp256k1::{is_low_s, recover};
pub use secp256r1::verify as verify_p256;

/// An input that isn't a field element, a point of the curve, or a point of
/// the right subgroup.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct InvalidInput;
