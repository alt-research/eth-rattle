// How execution clients talk to each other: encrypted connections (RLPx), and the
// messages of `eth` on them. Nothing here opens a connection itself.

mod aes;
pub mod eth;
mod random;
mod rlpx;
mod snappy;

pub use aes::{Aes, Stream};
pub use random::Random;
pub use rlpx::{
    FRAME_START, Key, MOST_HANDSHAKE, MOST_MESSAGE, Opening, PublicKey, Receiver, Sender, Session,
    accept,
};
pub use snappy::{BadBlock, expand, shrink};
