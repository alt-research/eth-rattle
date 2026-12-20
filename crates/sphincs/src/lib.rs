// Checks leanSPHINCS signatures, which stay safe even if quantum computers can
// break elliptic curves. They consist of nothing but Keccak-256 hashes, each
// cut to 18 bytes.
//
// A signature opens some leaves of 16 small trees, which the message chooses.
// Their roots lead to a leaf of the lowest of three layers of trees, whose roots
// sign each other with one-time keys up to the root in the public key.

use hashes::keccak256;

pub const PUBLIC_KEY_SIZE: usize = 2 * HASH;
pub const MESSAGE_SIZE: usize = 36;
pub const SIGNATURE_SIZE: usize = HASH + OPENINGS * OPENING + 3 * ONE_TIME + (5 + 5 + 18) * HASH;

/// The bytes of a hash.
const HASH: usize = 18;

/// The trees whose leaves the message chooses, and their height.
const OPENINGS: usize = 16;
const OPENING_HEIGHT: usize = 10;
/// A leaf and the hashes beside its way to the root.
const OPENING: usize = (1 + OPENING_HEIGHT) * HASH;

/// The layers of trees that sign each other, from the lowest.
const HEIGHTS: [usize; 3] = [5, 5, 18];

/// A one-time signature has a counter and the chains. Each chain is hashed up
/// to 15 times, and the digits that say how often always have the same sum.
const CHAINS: usize = 36;
const CHAIN_END: u32 = 15;
const DIGIT_SUM: u32 = 340;
const COUNTER: usize = 4;
const ONE_TIME: usize = COUNTER + CHAINS * HASH;

/// What comes before the message when it is hashed: a zero, the length of the
/// name, and the name of these parameters.
const CONTEXT: &[u8] = b"\x00\x28leanSPHINCS:n18:h5.5.18:k16a10w16v36T340";

// What a hash is for.
const CHAIN: u8 = 0;
const ONE_TIME_KEY: u8 = 1;
const TREE: u8 = 2;
const OPENING_TREE: u8 = 3;
const OPENING_ROOTS: u8 = 4;
const DIGITS: u8 = 7;

type Hash = [u8; HASH];

/// The place of a hash in the whole structure, so that no two are alike.
#[derive(Clone, Copy)]
struct Place {
    layer: u8,
    tree: u64,
    kind: u8,
    leaf: u32,
    first: u32,
    second: u32,
}

impl Place {
    fn new(layer: usize, tree: u64, kind: u8, leaf: u32) -> Place {
        Place {
            layer: layer as u8,
            tree,
            kind,
            leaf,
            first: 0,
            second: 0,
        }
    }

    fn at(self, first: u32, second: u32) -> Place {
        Place {
            first,
            second,
            ..self
        }
    }
}

/// The most that is hashed at once at a place: the ends of all chains.
const MOST_INPUT: usize = START + CHAINS * HASH;
/// The key and the place.
const START: usize = HASH + 22;

/// Hashes some parts at a place, under the first half of the public key.
fn hash_whole(key: &[u8], place: &Place, parts: &[&[u8]]) -> [u8; 32] {
    // A signature takes hundreds of these, so nothing is put on the heap.
    let mut input = [0u8; MOST_INPUT];
    input[..18].copy_from_slice(key);
    input[18] = place.layer;
    input[19..27].copy_from_slice(&place.tree.to_be_bytes());
    input[27] = place.kind;
    input[28..32].copy_from_slice(&place.leaf.to_be_bytes());
    input[32..36].copy_from_slice(&place.first.to_be_bytes());
    input[36..40].copy_from_slice(&place.second.to_be_bytes());
    let mut size = START;
    for part in parts {
        input[size..size + part.len()].copy_from_slice(part);
        size += part.len();
    }
    keccak256(&input[..size])
}

fn hash(key: &[u8], place: &Place, parts: &[&[u8]]) -> Hash {
    let mut out = [0u8; HASH];
    out.copy_from_slice(&hash_whole(key, place, parts)[..HASH]);
    out
}

/// The root of a tree, from a node at the bottom and the hashes beside its way
/// up. `first` is the number that the tree's first node would have if the
/// trees beside it were counted too.
fn climb(key: &[u8], place: &Place, node: Hash, index: u32, first: u32, path: &[u8]) -> Hash {
    let mut node = node;
    let mut height = 0;
    while (height + 1) * HASH <= path.len() {
        let sibling = &path[height * HASH..(height + 1) * HASH];
        let above = height as u32 + 1;
        let place = place.at(above, (first >> above) + (index >> above));
        node = if (index >> height) & 1 == 0 {
            hash(key, &place, &[&node, sibling])
        } else {
            hash(key, &place, &[sibling, &node])
        };
        height += 1;
    }
    node
}

/// The one-time key that has signed `message`, if the signature can be one.
fn one_time_key(
    key: &[u8],
    layer: usize,
    tree: u64,
    leaf: u32,
    message: &Hash,
    signature: &[u8],
) -> Option<Hash> {
    let place = Place::new(layer, tree, DIGITS, leaf);
    let digits = hash_whole(key, &place, &[message, &signature[..COUNTER]]);
    let mut sum = 0;
    let mut ends = Vec::new();
    let place = Place::new(layer, tree, CHAIN, leaf);
    let mut i = 0;
    while i < CHAINS {
        let byte = digits[i / 2];
        let digit = (if i % 2 == 0 { byte >> 4 } else { byte & 15 }) as u32;
        sum += digit;
        let mut value = [0u8; HASH];
        let start = COUNTER + i * HASH;
        value.copy_from_slice(&signature[start..start + HASH]);
        let mut step = digit;
        while step < CHAIN_END {
            value = hash(key, &place.at(i as u32, step), &[&value]);
            step += 1;
        }
        ends.extend_from_slice(&value);
        i += 1;
    }
    if sum != DIGIT_SUM {
        return None;
    }
    let place = Place::new(layer, tree, ONE_TIME_KEY, leaf);
    Some(hash(key, &place, &[&ends]))
}

/// Whether `signature` is one of `message` by the public key.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != PUBLIC_KEY_SIZE
        || message.len() != MESSAGE_SIZE
        || signature.len() != SIGNATURE_SIZE
    {
        return false;
    }
    let (key, root) = public_key.split_at(HASH);
    let (random, mut rest) = signature.split_at(HASH);

    let mut input = Vec::new();
    input.extend_from_slice(random);
    input.extend_from_slice(public_key);
    input.extend_from_slice(CONTEXT);
    input.extend_from_slice(message);
    let digest = keccak256(&input);
    // The way through the layers has 28 bits, the lowest layer's last.
    let high = (digest[20] as u32 & 0x7f) << 16 | (digest[21] as u32) << 8 | digest[22] as u32;
    let mut index = high << 5 | (digest[23] as u32 & 31);

    let leaf = index & 31;
    let tree = (index >> 5) as u64;
    let place = Place::new(0, tree, OPENING_TREE, leaf);
    let mut roots = Vec::new();
    let mut i = 0;
    while i < OPENINGS {
        let (opening, after) = rest.split_at(OPENING);
        rest = after;
        // Ten bits of the digest for each tree.
        let bit = i * OPENING_HEIGHT;
        let pair = (digest[bit / 8] as u32) << 8 | digest[bit / 8 + 1] as u32;
        let chosen = (pair >> (6 - bit % 8)) & 0x3ff;
        let first = (i as u32) << OPENING_HEIGHT;
        let (secret, path) = opening.split_at(HASH);
        let node = hash(key, &place.at(0, first + chosen), &[secret]);
        roots.extend_from_slice(&climb(key, &place, node, chosen, first, path));
        i += 1;
    }
    let place = Place::new(0, tree, OPENING_ROOTS, leaf);
    let mut signed = hash(key, &place, &[&roots]);

    let mut layer = 0;
    while layer < HEIGHTS.len() {
        let height = HEIGHTS[layer];
        let leaf = index & ((1 << height) - 1);
        index >>= height;
        let tree = index as u64;
        let (one_time, after) = rest.split_at(ONE_TIME);
        let (path, after) = after.split_at(height * HASH);
        rest = after;
        let node = match one_time_key(key, layer, tree, leaf, &signed, one_time) {
            Some(node) => node,
            None => return false,
        };
        let place = Place::new(layer, tree, TREE, 0);
        signed = climb(key, &place, node, leaf, 0, path);
        layer += 1;
    }
    signed == *root
}
