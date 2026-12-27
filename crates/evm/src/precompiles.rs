// The contracts at fixed addresses that run native code.

use curves::{Bls12381, Bn254, recover, verify_kzg_proof, verify_p256};
use hashes::{blake2b_compress, keccak256, ripemd160, sha256};

use crate::env::Fork;
use crate::modexp::modexp;
use crate::{Address, Halt, State, gas};

/// What a pair costs in a sum of a given number of products, in thousandths
/// of a single one. EIP-2537 has these tables.
const G1_DISCOUNTS: [u64; 128] = [
    1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698, 692, 687, 682, 677, 673, 669, 665,
    661, 658, 654, 651, 648, 645, 642, 640, 637, 635, 632, 630, 627, 625, 623, 621, 619, 617, 615,
    613, 611, 609, 608, 606, 604, 603, 601, 599, 598, 596, 595, 593, 592, 591, 589, 588, 586, 585,
    584, 582, 581, 580, 579, 577, 576, 575, 574, 573, 572, 570, 569, 568, 567, 566, 565, 564, 563,
    562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 551, 550, 549, 548, 547, 547, 546, 545,
    544, 543, 542, 541, 540, 540, 539, 538, 537, 536, 536, 535, 534, 533, 532, 532, 531, 530, 529,
    528, 528, 527, 526, 525, 525, 524, 523, 522, 522, 521, 520, 520, 519,
];
const G2_DISCOUNTS: [u64; 128] = [
    1000, 1000, 923, 884, 855, 832, 812, 796, 782, 770, 759, 749, 740, 732, 724, 717, 711, 704,
    699, 693, 688, 683, 679, 674, 670, 666, 663, 659, 655, 652, 649, 646, 643, 640, 637, 634, 632,
    629, 627, 624, 622, 620, 618, 615, 613, 611, 609, 607, 606, 604, 602, 600, 598, 597, 595, 593,
    592, 590, 589, 587, 586, 584, 583, 582, 580, 579, 578, 576, 575, 574, 573, 571, 570, 569, 568,
    567, 566, 565, 563, 562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 552, 551, 550, 549,
    548, 547, 546, 545, 545, 544, 543, 542, 541, 541, 540, 539, 538, 537, 537, 536, 535, 535, 534,
    533, 532, 532, 531, 530, 530, 529, 528, 528, 527, 526, 526, 525, 524, 524,
];

/// The last two bytes of an address with nothing before them.
fn number_of(address: &Address) -> Option<u16> {
    let mut i = 0;
    while i < 18 {
        if address[i] != 0 {
            return None;
        }
        i += 1;
    }
    Some((address[18] as u16) << 8 | address[19] as u16)
}

/// The highest of the precompiled contracts from 1 on, which follow each other.
fn last_precompile(fork: Fork) -> u16 {
    match fork {
        Fork::Frontier | Fork::Homestead | Fork::Tangerine | Fork::Spurious => 0x04,
        Fork::Byzantium | Fork::Constantinople | Fork::Petersburg => 0x08,
        Fork::Istanbul | Fork::Berlin | Fork::London | Fork::Paris | Fork::Shanghai => 0x09,
        Fork::Cancun => 0x0a,
        _ => 0x11,
    }
}

pub fn is_precompile(fork: Fork, address: &Address) -> bool {
    let last = last_precompile(fork);
    match number_of(address) {
        Some(number) => (number >= 1 && number <= last) || (number == 0x100 && fork >= Fork::Osaka),
        None => false,
    }
}

/// Marks the precompiled contracts as accessed.
pub fn warm_precompiles(state: &mut State, fork: Fork) {
    // Frame transactions do this for each frame, so only the addresses that
    // is_precompile accepts are made.
    let last = last_precompile(fork);
    let mut number = 1u16;
    while number <= last {
        let mut address = [0u8; 20];
        address[19] = number as u8;
        state.warm_address(&address);
        number += 1;
    }
    if fork >= Fork::Osaka {
        let mut address = [0u8; 20];
        address[18] = 1;
        state.warm_address(&address);
    }
}

/// `size` bytes of `input` from `start` on, with zeros past its end.
pub fn padded(input: &[u8], start: u64, size: usize) -> Vec<u8> {
    let mut out = vec![0u8; size];
    if start < input.len() as u64 {
        let rest = &input[start as usize..];
        let count = if rest.len() < size { rest.len() } else { size };
        out[..count].copy_from_slice(&rest[..count]);
    }
    out
}

fn pay(gas: u64, cost: u64) -> Result<u64, Halt> {
    gas.checked_sub(cost).ok_or(Halt)
}

/// Runs the contract at `address`, which has to be a precompiled one. Returns
/// the gas that is left and the output.
pub fn run_precompile(
    fork: Fork,
    address: &Address,
    input: &[u8],
    gas: u64,
) -> Result<(u64, Vec<u8>), Halt> {
    let size = input.len() as u64;
    match number_of(address) {
        Some(0x01) => {
            // EIP-8151 takes off what a first look at the account adds.
            let cost = if fork >= Fork::Bogota1 { 2800 } else { 3000 };
            Ok((pay(gas, cost)?, recover_address(input)))
        }
        Some(0x02) => {
            let rest = pay(gas, 60 + 12 * gas::words(size))?;
            Ok((rest, sha256(input).to_vec()))
        }
        Some(0x03) => {
            let rest = pay(gas, 600 + 120 * gas::words(size))?;
            let mut out = vec![0u8; 12];
            out.extend_from_slice(&ripemd160(input));
            Ok((rest, out))
        }
        Some(0x04) => {
            let rest = pay(gas, 15 + 3 * gas::words(size))?;
            Ok((rest, input.to_vec()))
        }
        Some(0x05) => modexp(fork, input, gas),
        Some(0x06) => {
            let cost = if fork < Fork::Istanbul { 500 } else { 150 };
            let rest = pay(gas, cost)?;
            let sum = Bn254::new().add(&padded(input, 0, 128));
            Ok((rest, sum.map_err(|_| Halt)?.to_vec()))
        }
        Some(0x07) => {
            let cost = if fork < Fork::Istanbul { 40000 } else { 6000 };
            let rest = pay(gas, cost)?;
            let product = Bn254::new().mul(&padded(input, 0, 96));
            Ok((rest, product.map_err(|_| Halt)?.to_vec()))
        }
        Some(0x08) => {
            let pairs = size / 192;
            let cost = if fork < Fork::Istanbul {
                100_000 + 80000 * pairs
            } else {
                45000 + 34000 * pairs
            };
            let rest = pay(gas, cost)?;
            if size % 192 != 0 {
                return Err(Halt);
            }
            let result = Bn254::new().pairing(input).map_err(|_| Halt)?;
            Ok((rest, boolean(result)))
        }
        Some(0x09) => blake2f(input, gas),
        Some(0x0a) => point_evaluation(input, gas),
        Some(0x100) => {
            let rest = pay(gas, 6900)?;
            let is_valid = size == 160
                && verify_p256(
                    &input[..32],
                    &input[32..64],
                    &input[64..96],
                    &input[96..128],
                    &input[128..],
                );
            Ok((rest, if is_valid { boolean(true) } else { Vec::new() }))
        }
        Some(number) => bls12381(number, input, gas),
        None => Err(Halt),
    }
}

/// The gas that a check of a proof takes and what it gives if the proof is right. Nothing for
/// other contracts, and for inputs that aren't as long as they have to be. Whoever uses this has to
/// find out whether the contract gives the same.
pub(crate) fn given_if_right(
    fork: Fork,
    address: &Address,
    input: &[u8],
) -> Option<(u64, Vec<u8>)> {
    let size = input.len() as u64;
    let of_pairs = |unit: u64| (size > 0 && size.is_multiple_of(unit)).then_some(size / unit);
    match number_of(address)? {
        0x08 if fork >= Fork::Istanbul => Some((45000 + 34000 * of_pairs(192)?, boolean(true))),
        0x0a if size == 192 => Some((POINT_COST, evaluated())),
        0x0f => Some((37700 + 32600 * of_pairs(384)?, boolean(true))),
        _ => None,
    }
}

/// A 32-byte word that is one or zero.
fn boolean(value: bool) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    out[31] = value as u8;
    out
}

/// The signer's address in a word, or nothing if there is none.
fn recover_address(input: &[u8]) -> Vec<u8> {
    let input = padded(input, 0, 128);
    let mut i = 32;
    while i < 63 {
        if input[i] != 0 {
            return Vec::new();
        }
        i += 1;
    }
    let v = input[63];
    if v != 27 && v != 28 {
        return Vec::new();
    }
    match recover(
        &word(&input, 0),
        &word(&input, 64),
        &word(&input, 96),
        v == 28,
    ) {
        Some(key) => {
            let mut out = keccak256(&key).to_vec();
            out[..12].fill(0);
            out
        }
        None => Vec::new(),
    }
}

fn word(input: &[u8], at: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&input[at..at + 32]);
    out
}

fn little_endian(input: &[u8], at: usize) -> u64 {
    let mut out = 0u64;
    let mut i = 0;
    while i < 8 {
        out |= (input[at + i] as u64) << (8 * i);
        i += 1;
    }
    out
}

fn blake2f(input: &[u8], gas: u64) -> Result<(u64, Vec<u8>), Halt> {
    if input.len() != 213 || input[212] > 1 {
        return Err(Halt);
    }
    let rounds = (input[0] as u32) << 24
        | (input[1] as u32) << 16
        | (input[2] as u32) << 8
        | input[3] as u32;
    let rest = pay(gas, rounds as u64)?;
    let mut h = [0u64; 8];
    let mut m = [0u64; 16];
    let mut i = 0;
    while i < 8 {
        h[i] = little_endian(input, 4 + 8 * i);
        i += 1;
    }
    i = 0;
    while i < 16 {
        m[i] = little_endian(input, 68 + 8 * i);
        i += 1;
    }
    let offset = [little_endian(input, 196), little_endian(input, 204)];
    blake2b_compress(rounds, &mut h, &m, offset, input[212] == 1);
    let mut out = Vec::with_capacity(64);
    for value in h {
        out.extend_from_slice(&value.to_le_bytes());
    }
    Ok((rest, out))
}

const POINT_COST: u64 = 50000;

/// The check of a blob's value at a point, from EIP-4844.
fn point_evaluation(input: &[u8], gas: u64) -> Result<(u64, Vec<u8>), Halt> {
    let rest = pay(gas, POINT_COST)?;
    if input.len() != 192 {
        return Err(Halt);
    }
    let commitment = &input[96..144];
    let mut versioned_hash = sha256(commitment);
    versioned_hash[0] = 1;
    if input[..32] != versioned_hash {
        return Err(Halt);
    }
    match verify_kzg_proof(commitment, &input[32..64], &input[64..96], &input[144..]) {
        Ok(true) => {}
        _ => return Err(Halt),
    }
    Ok((rest, evaluated()))
}

/// What that gives: the number of field elements in a blob, and the field's modulus.
fn evaluated() -> Vec<u8> {
    let mut out = vec![0u8; 32];
    out[30] = 0x10;
    out.extend_from_slice(&[
        0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8,
        0x05, 0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
        0x00, 0x01,
    ]);
    out
}

/// The cost of a sum of `count` products.
fn sum_cost(count: u64, each: u64, discounts: &[u64; 128]) -> u64 {
    let discount = if count <= 128 {
        discounts[count as usize - 1]
    } else {
        discounts[127]
    };
    count * each * discount / 1000
}

/// The contracts of EIP-2537.
fn bls12381(number: u16, input: &[u8], gas: u64) -> Result<(u64, Vec<u8>), Halt> {
    let size = input.len();
    // The size of the input, or of each of its parts.
    let (unit, is_list) = match number {
        0x0b => (256, false),
        0x0c => (160, true),
        0x0d => (512, false),
        0x0e => (288, true),
        0x0f => (384, true),
        0x10 => (64, false),
        0x11 => (128, false),
        _ => return Err(Halt),
    };
    if size == 0 || size % unit != 0 || (!is_list && size != unit) {
        return Err(Halt);
    }
    let count = (size / unit) as u64;
    let cost = match number {
        0x0b => 375,
        0x0c => sum_cost(count, 12000, &G1_DISCOUNTS),
        0x0d => 600,
        0x0e => sum_cost(count, 22500, &G2_DISCOUNTS),
        0x0f => 37700 + 32600 * count,
        0x10 => 5500,
        _ => 23800,
    };
    let rest = pay(gas, cost)?;
    let curves = Bls12381::new();
    let result = match number {
        0x0b => curves.g1_add(input),
        0x0c => curves.g1_msm(input),
        0x0d => curves.g2_add(input),
        0x0e => curves.g2_msm(input),
        0x0f => match curves.pairing(input) {
            Ok(is_one) => Ok(boolean(is_one)),
            Err(error) => Err(error),
        },
        0x10 => curves.map_to_g1(input),
        _ => curves.map_to_g2(input),
    };
    match result {
        Ok(output) => Ok((rest, output)),
        Err(_) => Err(Halt),
    }
}
