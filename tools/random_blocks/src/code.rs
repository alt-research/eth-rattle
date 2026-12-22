//! Contracts that do what the newest EIPs are about, in any order and often wrongly.

use evm::delegation_to;
use hashes::keccak256;

use crate::accounts::{
    Account, DEFAULT_ACCOUNT, SECP256K1_VERIFIER, Scene, TRUSTING, claim, hex, made_up_key,
};
use crate::dice::Dice;

const POP: u8 = 0x50;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const GAS: u8 = 0x5a;
const TLOAD: u8 = 0x5c;
const TSTORE: u8 = 0x5d;
const PUSH0: u8 = 0x5f;
const PUSH1: u8 = 0x60;
const LOG0: u8 = 0xa0;
const VOUCH: u8 = 0xa5;
const SETSELFDELEGATE: u8 = 0xa7;
const APPROVE: u8 = 0xaa;
const TXPARAM: u8 = 0xb0;
const FRAMEDATALOAD: u8 = 0xb1;
const FRAMEDATACOPY: u8 = 0xb2;
const FRAMEPARAM: u8 = 0xb3;
const HASCLAIM: u8 = 0xb4;
const CREATE: u8 = 0xf0;
const CALL: u8 = 0xf1;
const CALLCODE: u8 = 0xf2;
const RETURN: u8 = 0xf3;
const DELEGATECALL: u8 = 0xf4;
const CREATE2: u8 = 0xf5;
const STATICCALL: u8 = 0xfa;
const REVERT: u8 = 0xfd;

/// Pushes a constant, with zeros in front if there is nothing else.
fn push(code: &mut Vec<u8>, bytes: &[u8]) {
    code.push(PUSH0 + bytes.len() as u8);
    code.extend_from_slice(bytes);
}

fn push_below(code: &mut Vec<u8>, dice: &mut Dice, end: u64) {
    push(code, &[dice.below(end) as u8]);
}

/// Puts up to 255 bytes at the start of the memory.
fn put(code: &mut Vec<u8>, bytes: &[u8]) {
    for (i, part) in bytes.chunks(32).enumerate() {
        let mut word = [0; 32];
        word[..part.len()].copy_from_slice(part);
        push(code, &word);
        push(code, &[32 * i as u8]);
        code.push(MSTORE);
    }
}

/// Stores what is on the stack in one of the first slots.
fn keep(code: &mut Vec<u8>, dice: &mut Dice) {
    push_below(code, dice, 16);
    code.push(SSTORE);
}

/// What ecRecover takes for a signature by this account.
pub fn signed_by(account: &Account, dice: &mut Dice) -> Vec<u8> {
    let message = [dice.below(2) as u8; 32];
    let signature = account.sign(&message);
    let mut out = message.to_vec();
    out.extend_from_slice(&[0; 31]);
    out.push(27 + signature.odd as u8);
    out.extend_from_slice(&signature.r);
    out.extend_from_slice(&signature.s);
    out
}

/// Vouches for a signature, mostly one by the account that has this code. Often it also asks
/// ecRecover about it at once.
fn vouch(code: &mut Vec<u8>, dice: &mut Dice, scene: &Scene, own: usize) {
    let signer = if dice.one_in(4) {
        dice.pick(&scene.near)
    } else {
        scene.near[own].clone()
    };
    let signature = signed_by(&signer, dice);
    let mut key = keccak256(&signature);
    key[31] ^= dice.one_in(10) as u8;
    let value = if dice.one_in(6) {
        0
    } else {
        1 + dice.below(3) as u8
    };
    push(code, &[value]);
    push(code, &key);
    code.push(VOUCH);
    if dice.one_in(2) {
        recover(code, dice, &signature);
    }
}

/// Asks ecRecover about a signature, and keeps the answer.
fn recover(code: &mut Vec<u8>, dice: &mut Dice, signature: &[u8]) {
    put(code, signature);
    // STATICCALL(GAS, 1, 0, 128, 128, 32)
    for value in [32, 128, 128] {
        push(code, &[value]);
    }
    code.extend_from_slice(&[PUSH0, PUSH1, 1, GAS, STATICCALL, POP]);
    push(code, &[128]);
    code.push(MLOAD);
    keep(code, dice);
}

fn ask_for_claim(code: &mut Vec<u8>, dice: &mut Dice, scene: &Scene) {
    if dice.one_in(6) {
        // Any place in the memory
        push(code, &[64 + dice.below(70) as u8]);
        push_below(code, dice, 90);
        push_below(code, dice, 9);
        code.extend_from_slice(&[HASCLAIM, POP]);
        return;
    }
    let message = match dice.below(4) {
        0 => vec![dice.below(3) as u8; 40],
        1 => vec![0; 40],
        _ => vec![0; 32],
    };
    let (claim, verifier) = if dice.one_in(3) {
        let name = dice.pick(&scene.near).name();
        (claim(&name, &message), SECP256K1_VERIFIER)
    } else {
        (claim(&made_up_key(dice.below(5)), &message), TRUSTING)
    };
    put(code, &claim);
    push(code, &[claim.len() as u8 + dice.one_in(4) as u8]);
    code.push(PUSH0);
    let verifier = if dice.one_in(6) {
        scene.some_address(dice)
    } else {
        verifier
    };
    push(code, &verifier);
    code.push(HASCLAIM);
    keep(code, dice);
}

fn call(code: &mut Vec<u8>, dice: &mut Dice, scene: &Scene) {
    for _ in 0..4 {
        push_below(code, dice, 70);
    }
    let op = dice.pick(&[CALL, CALLCODE, DELEGATECALL, STATICCALL]);
    if op == CALL || op == CALLCODE {
        push_below(code, dice, 3);
    }
    push(code, &scene.some_address(dice));
    code.extend_from_slice(&[GAS, op]);
    if dice.one_in(3) {
        keep(code, dice);
    } else {
        code.push(POP);
    }
}

fn create(code: &mut Vec<u8>, dice: &mut Dice, scene: &Scene) {
    let mut inner = Vec::new();
    if dice.one_in(2) {
        // The new account is a delegation from its start (EIP-7851).
        push(&mut inner, &scene.library(dice));
        inner.push(SETSELFDELEGATE);
    } else {
        push_below(&mut inner, dice, 5);
        inner.extend_from_slice(&[PUSH0, RETURN]);
    }
    put(code, &inner);
    let op = dice.pick(&[CREATE, CREATE2]);
    if op == CREATE2 {
        push_below(code, dice, 3);
    }
    push(code, &[inner.len() as u8]);
    code.push(PUSH0);
    push_below(code, dice, 2);
    code.extend_from_slice(&[op, POP]);
}

/// Keeps what it finds in transient storage, and leaves something else there.
fn transient(code: &mut Vec<u8>, dice: &mut Dice) {
    let slot = dice.below(2) as u8;
    push(code, &[slot]);
    code.push(TLOAD);
    keep(code, dice);
    push_below(code, dice, 5);
    push(code, &[slot]);
    code.push(TSTORE);
}

/// Asks about the transaction's frames. Outside of them this fails.
fn ask_about_frames(code: &mut Vec<u8>, dice: &mut Dice, scene: &Scene) {
    let any = dice.one_in(30);
    // Mostly the frame that runs, whose place is TXPARAM(10)
    let push_place = |code: &mut Vec<u8>, dice: &mut Dice| {
        if dice.one_in(6) {
            push_below(code, dice, 4);
        } else {
            push(code, &[10]);
            code.push(TXPARAM);
        }
    };
    match dice.below(6) {
        0 => {
            let known = dice.pick(&[0, 1, 2, 3, 4, 7, 9, 10, 11]);
            push(code, &[if any { dice.below(20) as u8 } else { known }]);
            code.push(TXPARAM);
        }
        1 => {
            let parameter = dice.below(if any { 14 } else { 12 }) as u8;
            push(code, &[parameter]);
            if matches!(parameter, 5 | 10 | 11) && !any {
                // Only a frame that is over has these.
                push(code, &[0]);
            } else {
                push_place(code, dice);
            }
            code.push(FRAMEPARAM);
        }
        2 => {
            push_place(code, dice);
            push_below(code, dice, 40);
            code.push(FRAMEDATALOAD);
        }
        3 => {
            push_place(code, dice);
            for end in [40, 40, 9] {
                push_below(code, dice, end);
            }
            code.push(FRAMEDATACOPY);
            push_below(code, dice, 9);
            code.push(MLOAD);
        }
        _ => return ask_for_claim(code, dice, scene),
    }
    keep(code, dice);
}

fn usual_part(code: &mut Vec<u8>, dice: &mut Dice, scene: &Scene, own: usize) {
    match dice.below(11) {
        0 => vouch(code, dice, scene, own),
        1 | 10 => {
            let signature = signed_by(&dice.pick(&scene.near), dice);
            recover(code, dice, &signature);
        }
        2 => transient(code, dice),
        3 => {
            push_below(code, dice, 3);
            keep(code, dice);
        }
        4 => {
            push_below(code, dice, 16);
            code.extend_from_slice(&[SLOAD, POP]);
        }
        5..=7 => call(code, dice, scene),
        8 => create(code, dice, scene),
        _ => {
            // BALANCE, EXTCODESIZE, EXTCODEHASH, or rarely SELFDESTRUCT, and a log
            push(code, &scene.some_address(dice));
            code.push(if dice.one_in(8) {
                0xff
            } else {
                dice.pick(&[0x31, 0x3b, 0x3f])
            });
            push_below(code, dice, 64);
            code.extend_from_slice(&[PUSH0, LOG0]);
        }
    }
}

/// A contract of a few parts for one of the accounts, or the code to create one.
pub fn contract(dice: &mut Dice, scene: &Scene, own: usize) -> Vec<u8> {
    let mut code = Vec::new();
    if dice.one_in(4) {
        // Only one thing, which has more chances to work also in a static call, or to be
        // undone by the caller.
        match dice.below(6) {
            0..=2 => {
                push(&mut code, &scene.library(dice));
                code.push(SETSELFDELEGATE);
            }
            3 => transient(&mut code, dice),
            _ => vouch(&mut code, dice, scene, own),
        }
        return code;
    }
    let is_for_frames = dice.one_in(2);
    for _ in 0..1 + dice.below(8) {
        if is_for_frames && dice.one_in(2) {
            ask_about_frames(&mut code, dice, scene);
        } else {
            usual_part(&mut code, dice, scene, own);
        }
    }
    match dice.below(8) {
        0 | 1 => {
            push(&mut code, &scene.library(dice));
            code.push(SETSELFDELEGATE);
        }
        2 if is_for_frames => {
            push_below(&mut code, dice, 4);
            code.extend_from_slice(&[PUSH0, PUSH0, APPROVE]);
        }
        3 | 4 => {
            push_below(&mut code, dice, 64);
            code.extend_from_slice(&[PUSH0, dice.pick(&[RETURN, RETURN, REVERT])]);
        }
        5 => {
            let size = dice.below(6);
            code.extend(dice.bytes(size));
        }
        _ => {}
    }
    code
}

/// What [crate::accounts::ASKING] does.
pub fn asking() -> Vec<u8> {
    // CALLDATACOPY(0, 0, 128), STATICCALL(GAS, 1, 0, 128, 128, 32), SSTORE(0, MLOAD(128))
    let mut code = hex("60805f5f37");
    code.extend(hex("6020608060805f60015afa50"));
    code.extend(hex("6080515f55"));
    code
}

/// Approves everything if it gets no data, and else goes on.
fn approve_or(rest: &[u8]) -> Vec<u8> {
    // JUMPI(9, CALLDATASIZE), APPROVE(0, 0, 3), and the place 9
    let mut code = hex("36600957");
    code.extend(hex("60035f5faa5b"));
    code.extend_from_slice(rest);
    code
}

/// How an account starts.
#[derive(Default)]
pub struct Start {
    pub code: Vec<u8>,
    pub storage: Vec<([u8; 32], [u8; 32])>,
    /// Whether a signature by the account's own key is enough for a transaction.
    pub signs: bool,
    /// Which made-up key it has in its storage, if it has one.
    pub made_up: Option<u64>,
}

/// What one of the accounts has at first.
pub fn start(dice: &mut Dice, scene: &Scene, own: usize) -> Start {
    let mut out = Start::default();
    match dice.below(12) {
        0..=2 => out.signs = true,
        3 => {
            out.code = delegation_to(&scene.library(dice));
            out.signs = true;
        }
        4 => {
            out.code = delegation_to(&DEFAULT_ACCOUNT);
            out.signs = true;
        }
        5 | 6 => {
            // Its own key counts no longer, but another one that it has in its storage.
            out.code = vec![0xef, 1, 1];
            out.code.extend_from_slice(&DEFAULT_ACCOUNT);
            let index = dice.below(5);
            out.made_up = Some(index);
            let key = made_up_key(index);
            let mut record = TRUSTING.to_vec();
            record.push(if dice.one_in(10) {
                dice.below(80) as u8
            } else {
                key.len() as u8
            });
            record.extend_from_slice(&key);
            record.resize(96, 0);
            out.storage = key_slots(&record);
        }
        7 => {
            out.code = vec![0xef, 1, 1];
            out.code.extend_from_slice(&scene.library(dice));
        }
        8 => out.code = contract(dice, scene, own),
        _ => out.code = approve_or(&contract(dice, scene, own)),
    }
    out
}

/// Where the code for accounts without any looks for a key.
fn key_slots(record: &[u8]) -> Vec<([u8; 32], [u8; 32])> {
    let first = hex("4cf110af0614b7abfdf5bfd60516d2af6541bc1d8bea938b4179b8d8c495c500");
    let mut out = Vec::new();
    for (i, part) in record.chunks(32).enumerate() {
        let (mut slot, mut value) = ([0; 32], [0; 32]);
        slot.copy_from_slice(&first);
        slot[31] += i as u8;
        value.copy_from_slice(part);
        if value != [0; 32] {
            out.push((slot, value));
        }
    }
    out
}
