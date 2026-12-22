//! Accounts, their keys, and what is said about both in proofs.

use curves::{Signature, public_key, sign};
use evm::Address;
use hashes::keccak256;
use u256::U256;

use crate::dice::Dice;

/// How many accounts know each other.
pub const NEAR: usize = 8;
/// The verifier that accepts every proof: a contract that stops at once.
pub const TRUSTING: Address = [0x31; 20];
/// A contract that asks ecRecover about a signature, and stores the answer.
pub const ASKING: Address = [0x32; 20];
/// Where EIP-8141 has its protocol verifiers, and the code of accounts without any.
pub const SECP256K1_VERIFIER: Address = protocol_address(0xa1);
pub const LEANSPHINCS_VERIFIER: Address = protocol_address(0xa3);
pub const DEFAULT_ACCOUNT: Address = protocol_address(0x41);

pub const fn protocol_address(end: u8) -> Address {
    let mut out = [0; 20];
    out[18] = 0x81;
    out[19] = end;
    out
}

pub fn hex(text: &str) -> Vec<u8> {
    let digits = (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16));
    digits
        .collect::<Result<_, _>>()
        .expect("hexadecimal digits")
}

pub fn address(text: &str) -> Address {
    hex(text).try_into().expect("20 bytes")
}

/// What has to be a new secret number for each signature with a key that matters.
const NOT_SECRET: [u8; 32] = [7; 32];

#[derive(Clone)]
pub struct Account {
    key: [u8; 32],
    pub address: Address,
}

impl Account {
    /// The account of a small private key. These keys are for tests only.
    pub fn of_key(key: u64) -> Account {
        let key = U256::from_u64(key).to_be_bytes();
        let hash = keccak256(&public_key(&key, &NOT_SECRET).expect("a right key"));
        let mut address = [0; 20];
        address.copy_from_slice(&hash[12..]);
        Account { key, address }
    }

    pub fn sign(&self, hash: &[u8; 32]) -> Signature {
        sign(hash, &self.key, &NOT_SECRET, &NOT_SECRET).expect("a right key")
    }

    /// The key that the verifier of such signatures knows.
    pub fn name(&self) -> Vec<u8> {
        let mut out = vec![0; 12];
        out.extend_from_slice(&self.address);
        out
    }
}

/// One of the keys that [TRUSTING] accepts, of all sizes that a key can have.
pub fn made_up_key(index: u64) -> Vec<u8> {
    let sizes = [32, 40, 43, 44, 64];
    vec![index as u8 + 1; sizes[(index % 5) as usize]]
}

/// What a frame says that it proves.
pub fn claim(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = vec![key.len() as u8, message.len() as u8];
    out.extend_from_slice(key);
    out.extend_from_slice(message);
    out
}

/// The accounts that know each other, and all that they could name.
pub struct Scene {
    pub near: Vec<Account>,
}

impl Scene {
    pub fn new(index: u64) -> Scene {
        let first = 1000 + index * NEAR as u64;
        Scene {
            near: (0..NEAR as u64)
                .map(|i| Account::of_key(first + i))
                .collect(),
        }
    }

    /// What to delegate to: often one of the same two accounts, so that a delegation also
    /// changes to what it was already.
    pub fn library(&self, dice: &mut Dice) -> Address {
        if dice.one_in(4) {
            return self.some_address(dice);
        }
        let end = if dice.one_in(2) { 2 } else { NEAR as u64 };
        self.near[dice.below(end) as usize].address
    }

    /// Mostly one of the accounts, else a precompile, a protocol verifier or nobody.
    pub fn some_address(&self, dice: &mut Dice) -> Address {
        match dice.below(12) {
            0 => {
                let mut out = [0; 20];
                out[19] = dice.below(0x13) as u8;
                out
            }
            1 => protocol_address(0xa0 + dice.below(8) as u8),
            2 => [0x55 + dice.below(20) as u8; 20],
            3 => dice.pick(&[DEFAULT_ACCOUNT, TRUSTING]),
            _ => dice.pick(&self.near).address,
        }
    }
}
