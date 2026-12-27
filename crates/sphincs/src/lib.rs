// Checks leanSPHINCS signatures, which stay safe even if quantum computers can
// break elliptic curves. They consist of nothing but Keccak-256 hashes, of
// which only the first bytes count.
//
// A signature opens some leaves of small trees, which the message chooses. Their
// roots lead to a leaf of the lowest of three layers of trees, whose roots sign
// each other with one-time keys up to the root in the public key.

use hashes::{SHORT, keccak256, keccak256_short};

/// The sizes in one version of the scheme.
pub struct Scheme {
    /// The bytes of a hash.
    hash: usize,
    /// The trees whose leaves the message chooses.
    openings: usize,
    /// The heights of the layers of trees that sign each other, from the lowest.
    heights: [usize; 3],
    /// A one-time signature has a counter and these chains. Each chain is hashed
    /// up to 15 times, and the digits that say how often always have the same
    /// sum.
    chains: usize,
    digit_sum: u32,
    /// What comes before the message when it is hashed: a zero, the length of
    /// the name, and the name of this version.
    context: &'static [u8],
}

/// The version of hegota-devnet-0.
pub const BITS_144: Scheme = Scheme {
    hash: 18,
    openings: 16,
    heights: [5, 5, 18],
    chains: 36,
    digit_sum: 340,
    context: b"\x00\x28leanSPHINCS:n18:h5.5.18:k16a10w16v36T340",
};

/// The version of hegota-devnet-1.
pub const BITS_160: Scheme = Scheme {
    hash: 20,
    openings: 17,
    heights: [5, 5, 20],
    chains: 40,
    digit_sum: 375,
    context: b"\x00\x12leanSPHINCS:160-v1",
};

/// The height of the trees whose leaves the message chooses.
const OPENING_HEIGHT: usize = 10;
const CHAIN_END: u32 = 15;
const COUNTER: usize = 4;
const MOST_BYTES: usize = 20;

// What a hash is for.
const CHAIN: u8 = 0;
const ONE_TIME_KEY: u8 = 1;
const TREE: u8 = 2;
const OPENING_TREE: u8 = 3;
const OPENING_ROOTS: u8 = 4;
const DIGITS: u8 = 7;

/// A hash, with zeros after the bytes that count.
type Hash = [u8; MOST_BYTES];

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

/// The bytes of a place.
const PLACE: usize = 22;
/// The most that is hashed at once at a place: the key, the place, and the ends of all
/// chains.
const MOST_INPUT: usize = MOST_BYTES + PLACE + 40 * MOST_BYTES;

/// Hashes some parts at a place, under the first half of the public key.
fn hash_whole(key: &[u8], place: &Place, parts: &[&[u8]]) -> [u8; 32] {
    // A signature takes hundreds of these, so nothing is put on the heap.
    let mut input = [0u8; MOST_INPUT];
    let size = put_input(&mut input, key, place, parts);
    keccak256(&input[..size])
}

/// Writes what `hash_whole` hashes, and gives its size.
fn put_input(input: &mut [u8], key: &[u8], place: &Place, parts: &[&[u8]]) -> usize {
    let mut size = key.len();
    input[..size].copy_from_slice(key);
    let at = &mut input[size..size + PLACE];
    at[0] = place.layer;
    at[1..9].copy_from_slice(&place.tree.to_be_bytes());
    at[9] = place.kind;
    at[10..14].copy_from_slice(&place.leaf.to_be_bytes());
    at[14..18].copy_from_slice(&place.first.to_be_bytes());
    at[18..22].copy_from_slice(&place.second.to_be_bytes());
    size += PLACE;
    for part in parts {
        input[size..size + part.len()].copy_from_slice(part);
        size += part.len();
    }
    size
}

/// The same, cut to as many bytes as that half has.
fn hash(key: &[u8], place: &Place, parts: &[&[u8]]) -> Hash {
    let mut out = [0u8; MOST_BYTES];
    out[..key.len()].copy_from_slice(&hash_whole(key, place, parts)[..key.len()]);
    out
}

/// Four inputs of hashes under the same key that differ only in the last numbers of their places
/// and in what is hashed there, which is one hash or two. Most of a signature's hashes are such,
/// and those that don't depend on each other are made four at a time.
struct Four {
    inputs: [[u8; SHORT]; 4],
    /// The bytes of a hash, and of the key.
    size: usize,
}

impl Four {
    fn new(key: &[u8], place: &Place) -> Four {
        let mut input = [0u8; SHORT];
        put_input(&mut input, key, place, &[]);
        Four {
            inputs: [input; 4],
            size: key.len(),
        }
    }

    /// Changes the last two numbers of an input's place.
    fn place(&mut self, j: usize, first: u32, second: u32) {
        let end = self.size + PLACE;
        self.inputs[j][end - 8..end - 4].copy_from_slice(&first.to_be_bytes());
        self.inputs[j][end - 4..end].copy_from_slice(&second.to_be_bytes());
    }

    /// Changes the first or the second hash of an input.
    fn put(&mut self, j: usize, which: usize, value: &[u8]) {
        let start = self.size + PLACE + which * self.size;
        self.inputs[j][start..start + self.size].copy_from_slice(value);
    }

    /// The four hashes, of inputs with one hash or two.
    fn hash(&self, count: usize) -> [Hash; 4] {
        let whole = keccak256_short(&self.inputs, self.size + PLACE + count * self.size);
        let mut out = [[0u8; MOST_BYTES]; 4];
        let mut j = 0;
        while j < 4 {
            out[j][..self.size].copy_from_slice(&whole[j][..self.size]);
            j += 1;
        }
        out
    }
}

/// The root of a tree, from a node at the bottom and the hashes beside its way
/// up. `first` is the number that the tree's first node would have if the
/// trees beside it were counted too.
fn climb(key: &[u8], place: &Place, node: Hash, index: u32, first: u32, path: &[u8]) -> Hash {
    let size = key.len();
    let length = size + PLACE + 2 * size;
    let mut input = [0u8; SHORT];
    let mut node = node;
    let mut height = 0;
    while (height + 1) * size <= path.len() {
        let sibling = &path[height * size..(height + 1) * size];
        let above = height as u32 + 1;
        let place = place.at(above, (first >> above) + (index >> above));
        if (index >> height) & 1 == 0 {
            put_input(&mut input, key, &place, &[&node[..size], sibling]);
        } else {
            put_input(&mut input, key, &place, &[sibling, &node[..size]]);
        }
        node[..size].copy_from_slice(&keccak256(&input[..length])[..size]);
        height += 1;
    }
    node
}

/// The same as `climb` for four trees at once, whose ways up are of the same
/// length.
fn climb_four(
    key: &[u8],
    place: &Place,
    nodes: [Hash; 4],
    indexes: [u32; 4],
    firsts: [u32; 4],
    paths: [&[u8]; 4],
) -> [Hash; 4] {
    let size = key.len();
    let mut four = Four::new(key, place);
    let mut nodes = nodes;
    let mut height = 0;
    while (height + 1) * size <= paths[0].len() {
        let above = height as u32 + 1;
        let mut j = 0;
        while j < 4 {
            four.place(j, above, (firsts[j] >> above) + (indexes[j] >> above));
            let side = (indexes[j] >> height) as usize & 1;
            four.put(j, side, &nodes[j][..size]);
            four.put(j, 1 - side, &paths[j][height * size..(height + 1) * size]);
            j += 1;
        }
        nodes = four.hash(2);
        height += 1;
    }
    nodes
}

impl Scheme {
    /// The bytes of a public key.
    pub fn key_size(&self) -> usize {
        2 * self.hash
    }

    /// The bytes of what is signed.
    pub fn message_size(&self) -> usize {
        2 * self.hash
    }

    /// A leaf and the hashes beside its way to the root.
    fn opening_size(&self) -> usize {
        (1 + OPENING_HEIGHT) * self.hash
    }

    fn one_time_size(&self) -> usize {
        COUNTER + self.chains * self.hash
    }

    /// The height of all layers together.
    fn height(&self) -> usize {
        self.heights[0] + self.heights[1] + self.heights[2]
    }

    pub fn signature_size(&self) -> usize {
        self.hash
            + self.openings * self.opening_size()
            + self.heights.len() * self.one_time_size()
            + self.height() * self.hash
    }

    /// The one-time key that has signed `message`, if the signature can be one.
    fn one_time_key(
        &self,
        key: &[u8],
        layer: usize,
        tree: u64,
        leaf: u32,
        message: &Hash,
        signature: &[u8],
    ) -> Option<Hash> {
        let size = self.hash;
        let place = Place::new(layer, tree, DIGITS, leaf);
        let digits = hash_whole(key, &place, &[&message[..size], &signature[..COUNTER]]);
        let mut sum = 0;
        let mut ends = vec![0u8; self.chains * size];
        // The chains that go up the most come first, so that the last ones end at
        // about the same time.
        let mut order = Vec::with_capacity(self.chains);
        let mut digit = 0;
        while digit <= CHAIN_END {
            for i in 0..self.chains {
                let byte = digits[i / 2];
                if (if i % 2 == 0 { byte >> 4 } else { byte & 15 }) as u32 == digit {
                    order.push((i, digit));
                }
            }
            digit += 1;
        }
        // Four chains go up at a time, and each of the four takes the next chain
        // when its own has reached the end. With none left, its last input is
        // hashed again beside the others, for nothing.
        let mut four = Four::new(key, &Place::new(layer, tree, CHAIN, leaf));
        let mut chains = [0usize; 4];
        let mut steps = [CHAIN_END; 4];
        let mut next = 0;
        loop {
            let mut is_busy = false;
            let mut j = 0;
            while j < 4 {
                while steps[j] == CHAIN_END && next < order.len() {
                    let (i, digit) = order[next];
                    next += 1;
                    sum += digit;
                    let start = COUNTER + i * size;
                    let value = &signature[start..start + size];
                    if digit < CHAIN_END {
                        chains[j] = i;
                        steps[j] = digit;
                        four.put(j, 0, value);
                    } else {
                        ends[i * size..(i + 1) * size].copy_from_slice(value);
                    }
                }
                if steps[j] < CHAIN_END {
                    is_busy = true;
                    four.place(j, chains[j] as u32, steps[j]);
                }
                j += 1;
            }
            if !is_busy {
                break;
            }
            let up = four.hash(1);
            j = 0;
            while j < 4 {
                if steps[j] < CHAIN_END {
                    steps[j] += 1;
                    if steps[j] == CHAIN_END {
                        let i = chains[j];
                        ends[i * size..(i + 1) * size].copy_from_slice(&up[j][..size]);
                    } else {
                        four.put(j, 0, &up[j][..size]);
                    }
                }
                j += 1;
            }
        }
        if sum != self.digit_sum {
            return None;
        }
        let place = Place::new(layer, tree, ONE_TIME_KEY, leaf);
        Some(hash(key, &place, &[&ends]))
    }

    /// Whether `signature` is one of `message` by the public key.
    pub fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if public_key.len() != self.key_size()
            || message.len() != self.message_size()
            || signature.len() != self.signature_size()
        {
            return false;
        }
        let size = self.hash;
        let (key, root) = public_key.split_at(size);
        let (random, mut rest) = signature.split_at(size);

        let mut input = Vec::new();
        input.extend_from_slice(random);
        input.extend_from_slice(public_key);
        input.extend_from_slice(self.context);
        input.extend_from_slice(message);
        let digest = keccak256(&input);
        // After the bits that choose the leaves comes the way through the
        // layers, the lowest layer's part last. Each of these numbers starts
        // with a new byte, and has its bits at the end of its bytes.
        let lowest = self.heights[0];
        let upper = self.height() - lowest;
        let mut at = (self.openings * OPENING_HEIGHT).div_ceil(8);
        let end = at + upper.div_ceil(8);
        let mut high = 0u32;
        while at < end {
            high = high << 8 | digest[at] as u32;
            at += 1;
        }
        high &= (1 << upper) - 1;
        let mut index = high << lowest | (digest[end] as u32 & ((1 << lowest) - 1));

        let leaf = index & ((1 << lowest) - 1);
        let tree = (index >> lowest) as u64;
        let place = Place::new(0, tree, OPENING_TREE, leaf);
        let mut roots = Vec::new();
        // Four trees at a time, since their hashes don't depend on each other. If
        // fewer are left, the last one is climbed again in the other places.
        let mut i = 0;
        let mut four = Four::new(key, &place);
        while i < self.openings {
            let mut chosen = [0u32; 4];
            let mut firsts = [0u32; 4];
            let mut paths: [&[u8]; 4] = [&[]; 4];
            let mut j = 0;
            while j < 4 {
                let which = if i + j < self.openings {
                    i + j
                } else {
                    self.openings - 1
                };
                let start = which * self.opening_size();
                let opening = &rest[start..start + self.opening_size()];
                // Ten bits of the digest for each tree.
                let bit = which * OPENING_HEIGHT;
                let pair = (digest[bit / 8] as u32) << 8 | digest[bit / 8 + 1] as u32;
                chosen[j] = (pair >> (6 - bit % 8)) & 0x3ff;
                firsts[j] = (which as u32) << OPENING_HEIGHT;
                four.place(j, 0, firsts[j] + chosen[j]);
                let (secret, path) = opening.split_at(size);
                four.put(j, 0, secret);
                paths[j] = path;
                j += 1;
            }
            let tops = climb_four(key, &place, four.hash(1), chosen, firsts, paths);
            j = 0;
            while j < 4 && i + j < self.openings {
                roots.extend_from_slice(&tops[j][..size]);
                j += 1;
            }
            i += 4;
        }
        rest = &rest[self.openings * self.opening_size()..];
        let place = Place::new(0, tree, OPENING_ROOTS, leaf);
        let mut signed = hash(key, &place, &[&roots]);

        let mut layer = 0;
        while layer < self.heights.len() {
            let height = self.heights[layer];
            let leaf = index & ((1 << height) - 1);
            index >>= height;
            let tree = index as u64;
            let (one_time, after) = rest.split_at(self.one_time_size());
            let (path, after) = after.split_at(height * size);
            rest = after;
            let node = match self.one_time_key(key, layer, tree, leaf, &signed, one_time) {
                Some(node) => node,
                None => return false,
            };
            let place = Place::new(layer, tree, TREE, 0);
            signed = climb(key, &place, node, leaf, 0, path);
            layer += 1;
        }
        signed[..size] == *root
    }
}
