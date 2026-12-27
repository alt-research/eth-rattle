// RLPx, the encrypted connections between nodes: the handshake in which both prove
// their keys, as of EIP-8, and the frames after it.

use curves::Signature;
use hashes::{Keccak, hmac_sha256, keccak256, sha256};
use rlp::{Reader, RlpError, put_bytes, put_list, put_u64};

use crate::aes::{Aes, Stream};
use crate::random::Random;
use crate::snappy;

/// The x and y of a node's key, which is also its name.
pub type PublicKey = [u8; 64];

/// The longest message, before and after it is compressed.
pub const MOST_MESSAGE: usize = 16 << 20;
/// The same for one from a node that hasn't shown yet that it has the same chain, as in geth.
pub const MOST_FIRST_MESSAGE: usize = 2048;
/// The longest message of the handshake.
pub const MOST_HANDSHAKE: usize = 2048;
const HANDSHAKE_VERSION: u64 = 4;
/// What the encryption of a message of the handshake adds: a key, the start of the
/// counter, and a code.
const SEAL_SIZE: usize = 65 + 16 + 32;
const MAC_SIZE: usize = 16;

#[derive(Clone)]
pub struct Key {
    secret: [u8; 32],
    pub public: PublicKey,
}

impl Key {
    pub fn new(secret: [u8; 32], random: &mut Random) -> Option<Key> {
        let public = curves::public_key(&secret, &random.take())?;
        Some(Key { secret, public })
    }

    /// A key that is used only once.
    pub fn fresh(random: &mut Random) -> Key {
        loop {
            if let Some(key) = Key::new(random.take(), random) {
                return key;
            }
        }
    }

    /// The secret that both can compute, as a point.
    pub(crate) fn share_point(&self, other: &PublicKey, random: &mut Random) -> Option<PublicKey> {
        curves::shared_point(&self.secret, other, &random.take())
    }

    /// Its x, which is what RLPx uses.
    fn share(&self, other: &PublicKey, random: &mut Random) -> Option<[u8; 32]> {
        let point = self.share_point(other, random)?;
        let mut x = [0u8; 32];
        x.copy_from_slice(&point[..32]);
        Some(x)
    }

    pub fn sign(&self, hash: &[u8; 32], random: &mut Random) -> Signature {
        loop {
            if let Some(made) = curves::sign(hash, &self.secret, &random.take(), &random.take()) {
                return made;
            }
        }
    }
}

fn xor(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = *a;
    let mut i = 0;
    while i < 32 {
        out[i] ^= b[i];
        i += 1;
    }
    out
}

/// Whether two codes are the same, in a time that doesn't say where they differ.
pub(crate) fn is_same(a: &[u8], b: &[u8]) -> bool {
    let mut difference = 0;
    for (a, b) in a.iter().zip(b) {
        difference |= a ^ b;
    }
    a.len() == b.len() && difference == 0
}

fn hash_both(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut both = a.to_vec();
    both.extend_from_slice(b);
    keccak256(&both)
}

// Messages for one key, as in ECIES.

/// The keys for the cipher and for the code.
fn message_keys(shared: &[u8; 32]) -> ([u8; 16], [u8; 32]) {
    let mut input = vec![0, 0, 0, 1];
    input.extend_from_slice(shared);
    let both = sha256(&input);
    let mut cipher = [0u8; 16];
    cipher.copy_from_slice(&both[..16]);
    (cipher, sha256(&both[16..]))
}

/// Encrypts a message of the handshake for `to`, with its size before it.
fn seal(message: &[u8], to: &PublicKey, random: &mut Random) -> Option<Vec<u8>> {
    let size = (message.len() + SEAL_SIZE) as u16;
    let mut out = size.to_be_bytes().to_vec();
    let key = Key::fresh(random);
    let (cipher, code) = message_keys(&key.share(to, random)?);
    let mut start = [0u8; 16];
    start.copy_from_slice(&random.take()[..16]);
    let mut data = message.to_vec();
    Stream::new(&cipher, &start).apply(&mut data);

    let mut signed = start.to_vec();
    signed.extend_from_slice(&data);
    out.push(4);
    out.extend_from_slice(&key.public);
    out.extend_from_slice(&signed);
    signed.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(&hmac_sha256(&code, &signed));
    Some(out)
}

/// Decrypts what `seal` has made.
fn open(message: &[u8], key: &Key, random: &mut Random) -> Option<Vec<u8>> {
    if message.len() < 2 + SEAL_SIZE || message[2] != 4 {
        return None;
    }
    let mut from = [0u8; 64];
    from.copy_from_slice(&message[3..67]);
    let (cipher, code) = message_keys(&key.share(&from, random)?);
    let end = message.len() - 32;
    let mut signed = message[67..end].to_vec();
    signed.extend_from_slice(&message[..2]);
    if !is_same(&hmac_sha256(&code, &signed), &message[end..]) {
        return None;
    }
    let mut start = [0u8; 16];
    start.copy_from_slice(&message[67..83]);
    let mut data = message[83..end].to_vec();
    Stream::new(&cipher, &start).apply(&mut data);
    Some(data)
}

// The handshake.

/// Adds zeros, so that the size of a message says less.
fn pad(message: &mut Vec<u8>, random: &mut Random) {
    let count = 100 + random.take()[0] as usize % 100;
    message.resize(message.len() + count, 0);
}

/// The first message, and what its sender needs for the answer to it.
pub struct Opening {
    pub message: Vec<u8>,
    ephemeral: Key,
    nonce: [u8; 32],
}

fn public_key(fields: &mut Reader) -> Result<PublicKey, RlpError> {
    match fields.bytes()?.try_into() {
        Ok(key) => Ok(key),
        Err(_) => Err(RlpError::WrongLength),
    }
}

impl Opening {
    /// Starts a handshake with the node that has this key.
    pub fn new(key: &Key, peer: &PublicKey, random: &mut Random) -> Option<Opening> {
        let ephemeral = Key::fresh(random);
        let nonce = random.take();
        let shared = key.share(peer, random)?;
        let signature = ephemeral.sign(&xor(&shared, &nonce), random);
        let mut bytes = signature.r.to_vec();
        bytes.extend_from_slice(&signature.s);
        bytes.push(signature.odd as u8);
        let mut fields = Vec::new();
        put_bytes(&mut fields, &bytes);
        put_bytes(&mut fields, &key.public);
        put_bytes(&mut fields, &nonce);
        put_u64(&mut fields, HANDSHAKE_VERSION);
        let mut message = Vec::new();
        put_list(&mut message, &fields);
        pad(&mut message, random);
        Some(Opening {
            message: seal(&message, peer, random)?,
            ephemeral,
            nonce,
        })
    }

    /// Takes the answer, with its size before it.
    pub fn finish(&self, key: &Key, answer: &[u8], random: &mut Random) -> Option<Session> {
        let opened = open(answer, key, random)?;
        let mut fields = Reader::new(&opened).list().ok()?;
        let ephemeral = public_key(&mut fields).ok()?;
        let nonce = fields.hash().ok()?;
        let shared = self.ephemeral.share(&ephemeral, random)?;
        let secrets = Secrets::new(&shared, &nonce, &self.nonce);
        Some(Session {
            sender: secrets.sender(&nonce, &self.message),
            receiver: secrets.receiver(&self.nonce, answer),
        })
    }
}

/// Answers the first message of a handshake, which has its size before it. Returns
/// the other node's key, the answer, and the connection.
pub fn accept(
    key: &Key,
    message: &[u8],
    random: &mut Random,
) -> Option<(PublicKey, Vec<u8>, Session)> {
    let opened = open(message, key, random)?;
    let mut fields = Reader::new(&opened).list().ok()?;
    let signature = fields.bytes().ok()?;
    if signature.len() != 65 || signature[64] > 1 {
        return None;
    }
    let peer = public_key(&mut fields).ok()?;
    let peer_nonce = fields.hash().ok()?;
    let (mut r, mut s) = ([0u8; 32], [0u8; 32]);
    r.copy_from_slice(&signature[..32]);
    s.copy_from_slice(&signature[32..64]);
    let signed = xor(&key.share(&peer, random)?, &peer_nonce);
    let peer_ephemeral = curves::recover(&signed, &r, &s, signature[64] == 1)?;

    let ephemeral = Key::fresh(random);
    let nonce = random.take();
    let mut fields = Vec::new();
    put_bytes(&mut fields, &ephemeral.public);
    put_bytes(&mut fields, &nonce);
    put_u64(&mut fields, HANDSHAKE_VERSION);
    let mut answer = Vec::new();
    put_list(&mut answer, &fields);
    pad(&mut answer, random);
    let answer = seal(&answer, &peer, random)?;

    let shared = ephemeral.share(&peer_ephemeral, random)?;
    let secrets = Secrets::new(&shared, &nonce, &peer_nonce);
    let session = Session {
        sender: secrets.sender(&peer_nonce, &answer),
        receiver: secrets.receiver(&nonce, message),
    };
    Some((peer, answer, session))
}

struct Secrets {
    cipher: [u8; 32],
    code: [u8; 32],
}

impl Secrets {
    /// `nonce` is from the node that was called.
    fn new(shared: &[u8; 32], nonce: &[u8; 32], caller_nonce: &[u8; 32]) -> Secrets {
        let session = hash_both(shared, &hash_both(nonce, caller_nonce));
        let cipher = hash_both(shared, &session);
        Secrets {
            cipher,
            code: hash_both(shared, &cipher),
        }
    }

    fn code(&self, nonce: &[u8; 32], message: &[u8]) -> Code {
        let mut hash = Keccak::new();
        hash.update(&xor(&self.code, nonce));
        hash.update(message);
        Code {
            hash,
            aes: Aes::new(&self.code),
        }
    }

    /// Takes the other's nonce, and the message that this node has sent.
    fn sender(&self, nonce: &[u8; 32], message: &[u8]) -> Sender {
        Sender {
            stream: Stream::new(&self.cipher, &[0; 16]),
            code: self.code(nonce, message),
            is_compressed: false,
        }
    }

    /// Takes this node's nonce, and the message that the other has sent.
    fn receiver(&self, nonce: &[u8; 32], message: &[u8]) -> Receiver {
        Receiver {
            most: MOST_FIRST_MESSAGE,
            stream: Stream::new(&self.cipher, &[0; 16]),
            code: self.code(nonce, message),
            is_compressed: false,
        }
    }
}

// The frames.

/// The code that goes on over all that was sent in one direction.
struct Code {
    hash: Keccak,
    aes: Aes,
}

impl Code {
    fn now(&self) -> [u8; MAC_SIZE] {
        let mut out = [0u8; MAC_SIZE];
        out.copy_from_slice(&self.hash.hash()[..MAC_SIZE]);
        out
    }

    fn add(&mut self, block: &[u8]) -> [u8; MAC_SIZE] {
        let mut mixed = self.aes.encrypt(&self.now());
        let mut i = 0;
        while i < MAC_SIZE {
            mixed[i] ^= block[i];
            i += 1;
        }
        self.hash.update(&mixed);
        self.now()
    }

    fn add_body(&mut self, body: &[u8]) -> [u8; MAC_SIZE] {
        self.hash.update(body);
        let now = self.now();
        self.add(&now)
    }
}

/// A connection after the handshake.
pub struct Session {
    pub sender: Sender,
    pub receiver: Receiver,
}

pub struct Sender {
    stream: Stream,
    code: Code,
    pub is_compressed: bool,
}

/// The size of a message's end that fills its last block.
fn padding(size: usize) -> usize {
    (MAC_SIZE - size % MAC_SIZE) % MAC_SIZE
}

impl Sender {
    /// The frame for a message, which has to be shorter than `MOST_MESSAGE`.
    pub fn seal(&mut self, kind: u64, payload: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        put_u64(&mut body, kind);
        if self.is_compressed {
            body.extend_from_slice(&snappy::shrink(payload));
        } else {
            body.extend_from_slice(payload);
        }
        let size = body.len();
        body.resize(size + padding(size), 0);

        let mut out = (size as u32).to_be_bytes()[1..].to_vec();
        out.extend_from_slice(&[0xc2, 0x80, 0x80]);
        out.resize(16, 0);
        self.stream.apply(&mut out);
        let code = self.code.add(&out);
        out.extend_from_slice(&code);
        self.stream.apply(&mut body);
        let code = self.code.add_body(&body);
        out.extend_from_slice(&body);
        out.extend_from_slice(&code);
        out
    }
}

pub struct Receiver {
    stream: Stream,
    code: Code,
    /// How long a message can be, before and after it is compressed.
    pub most: usize,
    pub is_compressed: bool,
}

/// How many bytes a frame starts with that say how long it is.
pub const FRAME_START: usize = 2 * MAC_SIZE;

impl Receiver {
    /// Takes the start of a frame. Returns how long the message is, and how many
    /// bytes the rest of the frame has.
    pub fn open_start(&mut self, start: &[u8; FRAME_START]) -> Option<(usize, usize)> {
        let code = self.code.add(&start[..16]);
        if !is_same(&code, &start[16..]) {
            return None;
        }
        let mut header = start[..16].to_vec();
        self.stream.apply(&mut header);
        let size = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        // The number of its kind comes on top.
        if size == 0 || size > self.most.saturating_add(16) {
            return None;
        }
        Some((size, size + padding(size) + MAC_SIZE))
    }

    /// Takes the rest of a frame. Returns the kind of the message and its content.
    pub fn open_rest(&mut self, size: usize, rest: &[u8]) -> Option<(u64, Vec<u8>)> {
        let end = rest.len().checked_sub(MAC_SIZE)?;
        if size > end || !is_same(&self.code.add_body(&rest[..end]), &rest[end..]) {
            return None;
        }
        let mut body = rest[..end].to_vec();
        self.stream.apply(&mut body);
        let mut reader = Reader::new(&body[..size]);
        let kind = reader.u64().ok()?;
        let payload = reader.rest();
        let payload = if self.is_compressed {
            snappy::expand(payload, self.most).ok()?
        } else {
            payload.to_vec()
        };
        Some((kind, payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pass(from: &mut Sender, to: &mut Receiver, kind: u64, payload: &[u8]) {
        let frame = from.seal(kind, payload);
        let start: [u8; FRAME_START] = frame[..FRAME_START].try_into().unwrap();
        let (size, rest) = to.open_start(&start).unwrap();
        assert_eq!(rest, frame.len() - FRAME_START);
        let (got, content) = to.open_rest(size, &frame[FRAME_START..]).unwrap();
        assert_eq!((got, content.as_slice()), (kind, payload));
    }

    #[test]
    fn two_nodes_can_talk() {
        let mut random = Random::new([1; 32]);
        let (one, other) = (Key::fresh(&mut random), Key::fresh(&mut random));
        let opening = Opening::new(&one, &other.public, &mut random).unwrap();
        // Only the one that is meant can answer.
        assert!(accept(&one, &opening.message, &mut random).is_none());
        let (name, answer, mut there) = accept(&other, &opening.message, &mut random).unwrap();
        assert_eq!(name, one.public);
        assert!(opening.finish(&other, &answer, &mut random).is_none());
        let mut here = opening.finish(&one, &answer, &mut random).unwrap();
        here.receiver.most = MOST_MESSAGE;
        there.receiver.most = MOST_MESSAGE;
        for is_compressed in [false, true] {
            here.sender.is_compressed = is_compressed;
            there.receiver.is_compressed = is_compressed;
            there.sender.is_compressed = is_compressed;
            here.receiver.is_compressed = is_compressed;
            for size in [0, 1, 14, 15, 16, 17, 1000, 100_000] {
                pass(&mut here.sender, &mut there.receiver, 0x13, &vec![7; size]);
                pass(&mut there.sender, &mut here.receiver, 0, &vec![9; size]);
            }
        }
        let mut frame = here.sender.seal(1, b"abc");
        frame[3] ^= 1;
        let start: [u8; FRAME_START] = frame[..FRAME_START].try_into().unwrap();
        assert!(there.receiver.open_start(&start).is_none());
    }

    /// The parts of a handshake can be anything, also for a node that can encrypt them.
    #[test]
    fn strange_handshakes() {
        let mut random = Random::new([7; 32]);
        let (one, other) = (Key::fresh(&mut random), Key::fresh(&mut random));
        let opening = Opening::new(&one, &other.public, &mut random).unwrap();
        let (_, answer, _) = accept(&other, &opening.message, &mut random).unwrap();
        let first = open(&opening.message, &other, &mut random).unwrap();
        let second = open(&answer, &one, &mut random).unwrap();
        for round in 0..1000 {
            let numbers = random.take();
            for (plain, to) in [(&first, &other), (&second, &one)] {
                let mut changed = plain.clone();
                // Most of it is zeros at the end.
                let at = (numbers[0] as usize * 256 + numbers[1] as usize) % 200;
                match round % 4 {
                    0 => changed.truncate(at),
                    1 => changed[at % 4] = numbers[2],
                    2 => changed[at] = numbers[2],
                    _ => changed = numbers.to_vec(),
                }
                let sealed = seal(&changed, &to.public, &mut random).unwrap();
                assert_eq!(open(&sealed, to, &mut random), Some(changed));
                accept(to, &sealed, &mut random);
                opening.finish(to, &sealed, &mut random);
            }
        }
    }

    /// Anyone can make a key and call, so until they have shown more they can't have this
    /// node keep much.
    #[test]
    fn first_messages_are_short() {
        let mut random = Random::new([2; 32]);
        let (one, other) = (Key::fresh(&mut random), Key::fresh(&mut random));
        for (size, is_compressed, is_right) in [
            (MOST_FIRST_MESSAGE, false, true),
            (MOST_FIRST_MESSAGE, true, true),
            (MOST_FIRST_MESSAGE + 16, false, false),
            // Few bytes can become many.
            (MOST_FIRST_MESSAGE + 1, true, false),
            (MOST_MESSAGE, true, false),
        ] {
            let opening = Opening::new(&one, &other.public, &mut random).unwrap();
            let (_, answer, mut there) = accept(&other, &opening.message, &mut random).unwrap();
            let mut here = opening.finish(&one, &answer, &mut random).unwrap();
            here.sender.is_compressed = is_compressed;
            there.receiver.is_compressed = is_compressed;
            let frame = here.sender.seal(1, &vec![0; size]);
            let start: [u8; FRAME_START] = frame[..FRAME_START].try_into().unwrap();
            let found = there.receiver.open_start(&start);
            let found = found.and_then(|(size, _)| {
                let rest = &frame[FRAME_START..];
                there.receiver.open_rest(size, rest)
            });
            assert_eq!(found.is_some(), is_right, "{size}");
        }
    }
}
