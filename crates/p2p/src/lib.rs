// How execution clients find each other and talk: the packets of their discovery,
// encrypted connections (RLPx), and the messages of `eth` and `snap` on them. Nothing
// here opens a connection itself.

mod aes;
pub mod discovery;
pub mod discovery5;
pub mod eth;
mod gcm;
pub mod lists;
mod random;
mod record;
mod rlpx;
pub mod snap;
mod snappy;

pub use aes::{Aes, Stream};
pub use random::Random;
pub use record::{Record, make_boot_record, make_record, record_name};
pub use rlpx::{
    FRAME_START, Key, MOST_FIRST_MESSAGE, MOST_HANDSHAKE, MOST_MESSAGE, Opening, PublicKey,
    Receiver, Sender, Session, accept,
};
pub use snappy::{BadBlock, expand, shrink};
