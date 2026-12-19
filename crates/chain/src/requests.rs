// Requests to the consensus layer, from EIP-7685.

use evm::{Address, Hash, Log};
use hashes::sha256;
use u256::U256;

use crate::error::Error;

const DEPOSIT_EVENT: Hash = [
    0x64, 0x9b, 0xbc, 0x62, 0xd0, 0xe3, 0x13, 0x42, 0xaf, 0xea, 0x4e, 0x5c, 0xd8, 0x2d, 0x40, 0x49,
    0xe7, 0xe1, 0xee, 0x91, 0x2f, 0xc0, 0x88, 0x9a, 0xa7, 0x90, 0x80, 0x3b, 0xe3, 0x90, 0x38, 0xc5,
];

/// The fields of a deposit's log: where each one is, and its size. The key,
/// the withdrawal credentials, the amount, the signature and the index.
const DEPOSIT_FIELDS: [(usize, usize); 5] = [(160, 48), (256, 32), (320, 8), (384, 96), (512, 8)];
const DEPOSIT_SIZE: usize = 576;

fn is_number(word: &[u8], value: usize) -> bool {
    U256::from_be_slice(word) == U256::from_u64(value as u64)
}

/// Adds the deposits that some logs of `contract` tell of to a request.
pub fn add_deposits(request: &mut Vec<u8>, contract: &Address, logs: &[Log]) -> Result<(), Error> {
    for log in logs {
        if log.address != *contract || log.topics.is_empty() {
            continue;
        }
        if log.topics[0] != DEPOSIT_EVENT {
            continue;
        }
        if log.data.len() != DEPOSIT_SIZE {
            return Err(Error::DepositLog);
        }
        let mut i = 0;
        while i < DEPOSIT_FIELDS.len() {
            let (offset, size) = DEPOSIT_FIELDS[i];
            let start = offset + 32;
            if !is_number(&log.data[32 * i..32 * i + 32], offset)
                || !is_number(&log.data[offset..start], size)
            {
                return Err(Error::DepositLog);
            }
            request.extend_from_slice(&log.data[start..start + size]);
            i += 1;
        }
    }
    Ok(())
}

/// The header's hash of the requests. Each one starts with its type, and
/// those with nothing else don't count.
pub fn requests_hash(requests: &[Vec<u8>]) -> Hash {
    let mut all = Vec::new();
    for request in requests {
        if request.len() > 1 {
            all.extend_from_slice(&sha256(request));
        }
    }
    sha256(&all)
}
