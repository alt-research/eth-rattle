//! Transactions: those of EIP-8141 with their frames, and the older kinds.

use chain::Transaction;
use evm::{Address, Fork};
use hashes::keccak256;
use rlp::{put_bytes, put_list, put_u64, put_u256};
use u256::U256;

use crate::accounts::{
    ASKING, Account, LEANSPHINCS_VERIFIER, NEAR, SECP256K1_VERIFIER, Scene, TRUSTING, address,
    claim, made_up_key, protocol_address,
};
use crate::code::{Start, contract, signed_by};
use crate::dice::Dice;

const DEFAULT: u64 = 0;
const VERIFY: u64 = 1;
const SENDER: u64 = 2;
const PROOF: u64 = 3;
/// The flag of a frame that forms a batch with the next one.
const BATCH: u64 = 4;

const MAX_FEE: u64 = 1 << 60;
const SMALL_FEE: u64 = 0x1234_5678;

/// The contracts that take requests to the consensus layer, with the size of what they
/// want, and what they want to be paid.
const REQUESTS: [(&str, u64, u64); 7] = [
    // EIP-8483: for a validator, for a validator with a signature, and for a builder
    (
        "8874c93c00294137fc7f76089058d1cdf40a8483",
        128,
        500_000_000_000_000,
    ),
    (
        "8874c93c00294137fc7f76089058d1cdf40a8483",
        2394,
        500_000_000_000_000,
    ),
    (
        "b02e5e352e1abbd14ebb6968110cac90270b8483",
        2352,
        500_000_000_000_000,
    ),
    // EIP-7002, EIP-7251, and the two of EIP-8282
    ("00000961ef480eb55e80d19ad83579a64c007002", 56, 1000),
    ("0000bbddc7ce488642fb579f8b00f3a590007251", 96, 1000),
    ("0000bff46984e3725691fa540a8c7589300d8282", 184, 1000),
    ("000064d678505ad48f8ccb093bc65613800e8282", 48, 1000),
];

struct Frame {
    mode: u64,
    flags: u64,
    to: Vec<u8>,
    gas: u64,
    state_gas: u64,
    value: u64,
    data: Vec<u8>,
}

/// What makes transactions for the accounts of a scene.
pub struct Sender<'a> {
    pub scene: &'a Scene,
    pub starts: &'a [Start],
    pub chain_id: u64,
    /// The next nonces, if what was made before gets into the block.
    pub nonces: [u64; NEAR],
    /// The two proofs of EIP-8141's example. They name the message that they are for, so
    /// they hold in any transaction.
    pub examples: &'a [Vec<u8>],
    /// Whether there may be signatures for a frame transaction's own hash.
    pub signs_frames: bool,
}

/// A contract's address, and data and value for a request to it.
fn request(dice: &mut Dice) -> (Address, u64, Vec<u8>) {
    let (to, size, fee) = dice.pick(&REQUESTS);
    let mut data = dice.bytes(size);
    if size == 128 && !dice.one_in(20) {
        data[48..80].fill(0);
    }
    if dice.one_in(15) {
        data.pop();
    }
    let value = if dice.one_in(8) { fee - 1 } else { fee };
    (address(to), value, data)
}

fn proof(to: &Address, gas: u64, data: Vec<u8>) -> Frame {
    Frame {
        mode: PROOF,
        flags: 0,
        to: to.to_vec(),
        gas,
        state_gas: 0,
        value: 0,
        data,
    }
}

fn encode_frames(frames: &[Frame]) -> Vec<u8> {
    let mut out = Vec::new();
    for frame in frames {
        let mut limits = Vec::new();
        put_u64(&mut limits, frame.gas);
        put_u64(&mut limits, frame.state_gas);
        let mut fields = Vec::new();
        put_u64(&mut fields, frame.mode);
        put_u64(&mut fields, frame.flags);
        put_bytes(&mut fields, &frame.to);
        put_list(&mut fields, &limits);
        put_u64(&mut fields, frame.value);
        put_bytes(&mut fields, &frame.data);
        put_list(&mut out, &fields);
    }
    out
}

fn encode(kind: u8, fields: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    put_list(&mut out, fields);
    out
}

fn put_signature(out: &mut Vec<u8>, account: &Account, hash: &[u8; 32]) {
    let signature = account.sign(hash);
    put_u64(out, signature.odd as u64);
    put_u256(out, &U256::from_be_bytes(&signature.r));
    put_u256(out, &U256::from_be_bytes(&signature.s));
}

impl Sender<'_> {
    pub fn transaction(&mut self, dice: &mut Dice) -> Vec<u8> {
        let who = dice.below(NEAR as u64) as usize;
        let is_usual = dice.one_in(if self.starts[who].signs { 2 } else { 20 });
        let mut out = if is_usual {
            self.usual(dice, who)
        } else {
            self.frames(dice, who)
        };
        if dice.one_in(40) {
            // Not the chain's number in front, since the methods that some clients have for
            // tests don't look at it.
            let place = 8 + dice.below(out.len() as u64 - 8) as usize;
            out[place] = dice.any() as u8;
        }
        out
    }

    fn take_nonce(&mut self, dice: &mut Dice, who: usize) -> u64 {
        if dice.one_in(40) {
            return dice.below(4);
        }
        self.nonces[who] += 1;
        self.nonces[who] - 1
    }

    /// A transaction with a list of proofs, then one that approves, and then any.
    fn frames(&mut self, dice: &mut Dice, who: usize) -> Vec<u8> {
        let account = &self.scene.near[who];
        let start = &self.starts[who];
        let mut frames = Vec::new();
        let has_signature = start.signs && self.signs_frames && !dice.one_in(20);
        if has_signature {
            let mut data = claim(&account.name(), &[0; 32]);
            data.extend_from_slice(&[0; 65]);
            frames.push(proof(&SECP256K1_VERIFIER, 30_000, data));
        }
        if let Some(index) = start.made_up {
            if !dice.one_in(10) {
                let size = dice.pick(&[32, 40]);
                let data = claim(&made_up_key(index), &vec![0; size]);
                frames.push(proof(&TRUSTING, 3_000 + dice.below(9_000), data));
            }
        }
        while dice.one_in(3) {
            frames.push(self.any_proof(dice));
        }
        if !dice.one_in(20) {
            let data = if dice.one_in(15) {
                dice.small_bytes(40)
            } else {
                Vec::new()
            };
            frames.push(Frame {
                mode: VERIFY,
                flags: if dice.one_in(20) { dice.below(5) } else { 3 },
                to: if dice.one_in(2) {
                    Vec::new()
                } else {
                    account.address.to_vec()
                },
                gas: 10_000 + dice.below(400_000),
                state_gas: dice.below(900_000),
                value: 0,
                data,
            });
        }
        let more = if dice.one_in(100) {
            60 + dice.below(10)
        } else {
            dice.below(7)
        };
        for _ in 0..more {
            frames.push(self.any_frame(dice, who));
            if dice.one_in(12) {
                frames.extend(self.vouching(dice, who));
            }
        }

        let mut first = Vec::new();
        put_u64(&mut first, self.chain_id);
        put_list(&mut first, &[]);
        put_u64(&mut first, self.take_nonce(dice, who));
        put_bytes(&mut first, &self.scene.near[who].address);
        let mut fees = Vec::new();
        put_u64(&mut fees, if dice.one_in(60) { SMALL_FEE } else { MAX_FEE });
        put_u64(&mut fees, dice.below(1 << 40));
        let whole = |frames: &[Frame]| {
            let mut fields = first.clone();
            put_list(&mut fields, &encode_frames(frames));
            put_list(&mut fields, &fees);
            put_list(&mut fields, &[]);
            encode(6, &fields)
        };
        if has_signature {
            if let Ok(read) = Transaction::decode(&whole(&frames), Fork::Bogota1) {
                let mut hash = [0; 32];
                let all = read.frames.expect("frames").signature_hash;
                hash.copy_from_slice(&all[..32]);
                let signature = self.scene.near[who].sign(&hash);
                let data = &mut frames[0].data;
                data[66] = signature.odd as u8;
                data[67..99].copy_from_slice(&signature.r);
                data[99..].copy_from_slice(&signature.s);
            }
        }
        whole(&frames)
    }

    fn any_proof(&self, dice: &mut Dice) -> Frame {
        let kind = dice.below(8);
        if kind < 2 {
            let mut data = self.examples[kind as usize].clone();
            if dice.one_in(8) {
                let place = dice.below(data.len() as u64) as usize;
                data[place] ^= 1 << dice.below(8);
            }
            let to = [SECP256K1_VERIFIER, LEANSPHINCS_VERIFIER][kind as usize];
            // Sometimes it is a little too low, or only just enough.
            let least = [7_000, 23_300][kind as usize];
            let more = if dice.one_in(10) { 600 } else { 20_000 };
            return proof(&to, least + dice.below(more), data);
        }
        let message = match dice.below(5) {
            0 | 1 => vec![0; 32],
            2 | 3 => vec![0; 40],
            _ => {
                let size = if dice.one_in(10) {
                    31 + dice.below(35)
                } else {
                    32 + dice.below(33)
                };
                vec![dice.below(4) as u8; size as usize]
            }
        };
        let mut data = claim(&made_up_key(dice.below(5)), &message);
        if dice.one_in(60) {
            data[dice.below(2) as usize] = dice.below(80) as u8;
        }
        let size = dice.pick(&[0, 0, 1, 65, 200]);
        data.extend(dice.small_bytes(size));
        let to = if dice.one_in(30) {
            self.scene.some_address(dice)
        } else {
            TRUSTING
        };
        proof(&to, 3_000 + dice.below(9_000), data)
    }

    /// The sender vouches for a signature of its own by the default code, and the next frame
    /// asks about it. The answer only depends on that if the account has another key by then.
    fn vouching(&self, dice: &mut Dice, who: usize) -> [Frame; 2] {
        let signature = signed_by(&self.scene.near[who], dice);
        let mut vouch = vec![2];
        vouch.extend_from_slice(&keccak256(&signature));
        vouch.extend_from_slice(&[0; 31]);
        vouch.push(dice.below(3) as u8);
        [
            (SENDER, Vec::new(), vouch),
            (DEFAULT, ASKING.to_vec(), signature),
        ]
        .map(|(mode, to, data)| Frame {
            mode,
            flags: 0,
            to,
            gas: 100_000,
            state_gas: 200_000,
            value: 0,
            data,
        })
    }

    fn any_frame(&self, dice: &mut Dice, who: usize) -> Frame {
        let mode = if dice.one_in(200) {
            PROOF + dice.below(2)
        } else {
            dice.pick(&[DEFAULT, DEFAULT, VERIFY, SENDER, SENDER, SENDER, SENDER])
        };
        let flags = if dice.one_in(300) {
            dice.below(9)
        } else if mode == VERIFY {
            dice.below(4)
        } else if dice.one_in(4) {
            BATCH
        } else {
            0
        };
        let mut frame = Frame {
            mode,
            flags,
            to: self.scene.some_address(dice).to_vec(),
            gas: if dice.one_in(300) {
                dice.any()
            } else {
                dice.below(500_000)
            },
            state_gas: if dice.one_in(3) {
                0
            } else {
                dice.below(1_200_000)
            },
            value: 0,
            data: Vec::new(),
        };
        if mode == SENDER && dice.one_in(8) {
            let (to, value, data) = request(dice);
            frame.to = to.to_vec();
            (frame.value, frame.data) = (value, data);
            return frame;
        }
        if mode == SENDER && dice.one_in(2) {
            frame.value = dice.below(5);
        }
        if dice.one_in(4) {
            frame.to = dice.pick(&[Vec::new(), self.scene.near[who].address.to_vec()]);
        }
        let size = dice.below(90);
        frame.data = dice.small_bytes(size);
        if mode == SENDER && dice.one_in(4) {
            // Operations of the default code.
            frame.to = Vec::new();
            if dice.one_in(3) {
                frame.data = vec![0];
                frame.data.extend_from_slice(&self.scene.library(dice));
            } else if dice.one_in(2) {
                frame.data = vec![2];
                frame.data.extend(dice.bytes(64));
            } else {
                frame.data = vec![1];
                let verifier = dice.pick(&[TRUSTING, TRUSTING, protocol_address(0xa3)]);
                frame.data.extend_from_slice(&verifier);
                frame.data.extend(made_up_key(dice.below(5)));
            }
            if dice.one_in(20) {
                frame.data.pop();
            }
        }
        frame
    }

    /// One of type 2 or 4.
    fn usual(&mut self, dice: &mut Dice, who: usize) -> Vec<u8> {
        let has_authorizations = dice.one_in(3);
        let mut fields = Vec::new();
        put_u64(&mut fields, self.chain_id);
        put_u64(&mut fields, self.take_nonce(dice, who));
        put_u64(&mut fields, dice.below(1 << 40));
        put_u64(&mut fields, MAX_FEE);
        put_u64(&mut fields, 60_000 + dice.below(3_000_000));
        if dice.one_in(5) {
            let (to, value, data) = request(dice);
            put_bytes(&mut fields, &to);
            put_u64(&mut fields, value);
            put_bytes(&mut fields, &data);
        } else if !has_authorizations && dice.one_in(6) {
            put_bytes(&mut fields, &[]);
            put_u64(&mut fields, dice.below(5));
            put_bytes(&mut fields, &contract(dice, self.scene, who));
        } else {
            put_bytes(&mut fields, &self.scene.some_address(dice));
            put_u64(&mut fields, dice.below(5));
            let size = dice.below(90);
            put_bytes(&mut fields, &dice.small_bytes(size));
        }
        let mut accesses = Vec::new();
        while dice.one_in(4) {
            let mut slots = Vec::new();
            for _ in 0..dice.below(3) {
                let mut slot = [0; 32];
                slot[31] = dice.below(4) as u8;
                put_bytes(&mut slots, &slot);
            }
            let mut access = Vec::new();
            put_bytes(&mut access, &self.scene.some_address(dice));
            put_list(&mut access, &slots);
            put_list(&mut accesses, &access);
        }
        put_list(&mut fields, &accesses);
        if has_authorizations {
            let mut all = Vec::new();
            for _ in 0..1 + dice.below(3) {
                put_list(&mut all, &self.authorization(dice));
            }
            put_list(&mut fields, &all);
        }
        let kind = if has_authorizations { 4 } else { 2 };
        let hash = keccak256(&encode(kind, &fields));
        put_signature(&mut fields, &self.scene.near[who], &hash);
        encode(kind, &fields)
    }

    /// Some account's word that it delegates to another one.
    fn authorization(&mut self, dice: &mut Dice) -> Vec<u8> {
        let who = dice.below(NEAR as u64) as usize;
        let mut fields = Vec::new();
        let chain_id = dice.pick(&[0, self.chain_id, self.chain_id, self.chain_id, 1]);
        put_u64(&mut fields, chain_id);
        put_bytes(&mut fields, &self.scene.library(dice));
        put_u64(&mut fields, self.nonces[who]);
        if chain_id != 1 && self.starts[who].signs {
            self.nonces[who] += 1;
        }
        let hash = keccak256(&encode(5, &fields));
        put_signature(&mut fields, &self.scene.near[who], &hash);
        fields
    }
}
