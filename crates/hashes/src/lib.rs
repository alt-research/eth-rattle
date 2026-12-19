// The hash functions that the execution layer uses: Keccak-256 for nearly
// everything, SHAKE256 for what signs a frame transaction, and SHA-256,
// RIPEMD-160 and the compression function of BLAKE2b, which are precompiled
// contracts.

mod blake2;
mod hmac;
mod keccak;
mod ripemd160;
mod sha256;

pub use blake2::blake2b_compress;
pub use hmac::hmac_sha256;
pub use keccak::{Keccak, keccak256, shake256};
pub use ripemd160::ripemd160;
pub use sha256::sha256;
