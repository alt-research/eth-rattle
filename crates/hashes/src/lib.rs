// The hash functions that the execution layer uses: Keccak-256 for nearly
// everything, SHAKE256 for what signs a frame transaction, and SHA-256,
// RIPEMD-160 and the compression function of BLAKE2b, which are precompiled
// contracts. SHA-1 is only for the start of a WebSocket.

mod blake2;
mod hmac;
mod keccak;
mod ripemd160;
mod sha1;
mod sha256;

pub use blake2::blake2b_compress;
pub use hmac::hmac_sha256;
pub use keccak::{
    Keccak, SHORT, keccak256, keccak256_four, keccak256_many, keccak256_short, shake256,
};
pub use ripemd160::ripemd160;
pub use sha1::sha1;
pub use sha256::sha256;
