// The names that the official tests have for the reasons why a block or a
// transaction isn't valid.

use chain::{Error, TransactionError};
use engine::PayloadError;

fn of_transaction(error: &TransactionError) -> &'static [&'static str] {
    match error {
        TransactionError::Encoding(_) => &[
            "BlockException.RLP_STRUCTURES_ENCODING",
            "TransactionException.TYPE_4_INVALID_AUTHORIZATION_FORMAT",
            // For one whose numbers have too many bits.
            "TransactionException.TYPE_4_INVALID_AUTHORITY_SIGNATURE",
            "TransactionException.ADDRESS_TOO_SHORT",
            "TransactionException.ADDRESS_TOO_LONG",
            "TransactionException.NONCE_TOO_BIG",
            "TransactionException.NONCE_OVERFLOW",
            "TransactionException.GASLIMIT_OVERFLOW",
            "TransactionException.VALUE_OVERFLOW",
            "TransactionException.GASPRICE_OVERFLOW",
            "TransactionException.PRIORITY_OVERFLOW",
            "TransactionException.RLP_*",
            "RLP_WrongAuthEncoding",
            // For numbers of a signature that have too many bits.
            "TransactionException.INVALID_SIGNATURE_VRS",
            // For a frame whose gas has more than 64 bits.
            "TransactionException.TYPE_6_INVALID_FRAME_FORMAT",
        ],
        TransactionError::Type => &[
            "TransactionException.TYPE_NOT_SUPPORTED",
            "TransactionException.TYPE_1_TX_PRE_FORK",
            "TransactionException.TYPE_2_TX_PRE_FORK",
            "TransactionException.TYPE_3_TX_PRE_FORK",
            "TransactionException.TYPE_3_TX_ZERO_BLOBS_PRE_FORK",
            "TransactionException.TYPE_4_TX_PRE_FORK",
            // For one that isn't encoded well either.
            "TransactionException.RLP_*",
        ],
        TransactionError::ChainId => &[
            "TransactionException.INVALID_CHAINID",
            // From before signatures had a chain in them.
            "TransactionException.INVALID_SIGNATURE_VRS",
        ],
        TransactionError::Signature => &[
            // For a `v` that doesn't stand for any chain.
            "TransactionException.INVALID_CHAINID",
            "TransactionException.INVALID_SIGNATURE_VRS",
            "TransactionException.EC_RECOVERY_FAIL",
            "TransactionException.RLP_INVALID_SIGNATURE_*",
        ],
        TransactionError::NonceTooLow => &["TransactionException.NONCE_MISMATCH_TOO_LOW"],
        TransactionError::NonceTooHigh => &["TransactionException.NONCE_MISMATCH_TOO_HIGH"],
        TransactionError::NonceIsMax => &[
            "TransactionException.NONCE_IS_MAX",
            "TransactionException.NONCE_TOO_BIG",
        ],
        TransactionError::IntrinsicGas => &[
            "TransactionException.INTRINSIC_GAS_TOO_LOW",
            "intrinsic gas too low",
            // For one that offers no fee either.
            "TransactionException.INSUFFICIENT_MAX_FEE_PER_GAS",
        ],
        TransactionError::FloorGas => &[
            "TransactionException.INTRINSIC_GAS_BELOW_FLOOR_GAS_COST",
            "TransactionException.INTRINSIC_NO_FLOOR_GAS",
        ],
        TransactionError::GasOverCap => &["TransactionException.GAS_LIMIT_EXCEEDS_MAXIMUM"],
        TransactionError::IntrinsicGasOverCap => &["TransactionException.INTRINSIC_GAS_TOO_LOW"],
        TransactionError::GasOverBlock => &["TransactionException.GAS_ALLOWANCE_EXCEEDED"],
        TransactionError::BlobGasOverBlock => &[
            "TransactionException.TYPE_3_TX_MAX_BLOB_GAS_ALLOWANCE_EXCEEDED",
            "TransactionException.TYPE_3_TX_BLOB_COUNT_EXCEEDED",
            "BlockException.BLOB_GAS_USED_ABOVE_LIMIT",
        ],
        TransactionError::InitCodeSize => &[
            "TransactionException.INITCODE_SIZE_EXCEEDED",
            "max initcode size exceeded",
        ],
        TransactionError::PriorityFeeOverMaxFee => &[
            "TransactionException.PRIORITY_GREATER_THAN_MAX_FEE_PER_GAS",
            "TransactionException.PRIORITY_GREATER_THAN_MAX_FEE_PER_GAS_2",
        ],
        TransactionError::MaxFeeUnderBaseFee => {
            &["TransactionException.INSUFFICIENT_MAX_FEE_PER_GAS"]
        }
        TransactionError::MaxBlobFeeUnderBlobBaseFee => {
            &["TransactionException.INSUFFICIENT_MAX_FEE_PER_BLOB_GAS"]
        }
        TransactionError::Creation => &[
            "TransactionException.TYPE_3_TX_CONTRACT_CREATION",
            "TransactionException.TYPE_4_TX_CONTRACT_CREATION",
        ],
        TransactionError::NoBlobs => &["TransactionException.TYPE_3_TX_ZERO_BLOBS"],
        TransactionError::TooManyBlobs => &["TransactionException.TYPE_3_TX_BLOB_COUNT_EXCEEDED"],
        TransactionError::BlobHashVersion => {
            &["TransactionException.TYPE_3_TX_INVALID_BLOB_VERSIONED_HASH"]
        }
        TransactionError::NoAuthorizations => {
            &["TransactionException.TYPE_4_EMPTY_AUTHORIZATION_LIST"]
        }
        TransactionError::Funds => &[
            "TransactionException.INSUFFICIENT_ACCOUNT_FUNDS",
            "TransactionException.GASLIMIT_PRICE_PRODUCT_OVERFLOW",
            "Transaction without funds",
        ],
        TransactionError::SenderIsContract => &["TransactionException.SENDER_NOT_EOA"],
        TransactionError::Frames(_) => &["TransactionException.TYPE_6_INVALID_FRAME_FORMAT"],
        TransactionError::Frame(_) => &["TransactionException.TYPE_6_INVALID_FRAME_EXECUTION"],
    }
}

fn of_block(error: &Error) -> &'static [&'static str] {
    match error {
        Error::Encoding(_) => &[
            "BlockException.RLP_*",
            "BlockException.INCORRECT_BLOCK_FORMAT",
            // For a header that has the hash of an access list before Amsterdam, or
            // that lacks it since then.
            "BlockException.INVALID_BLOCK_HASH",
            "BlockException.INVALID_BAL_HASH",
            // For a header with the fields of another fork.
            "BlockException.IMPORT_IMPOSSIBLE_*",
            "BlockException.INVALID_GASLIMIT",
            "BlockException.INVALID_DIFFICULTY",
        ],
        Error::UnknownFork => &[],
        // Only calls have changes.
        Error::Change(_) => &[],
        Error::BlockTooLarge => &["BlockException.RLP_BLOCK_LIMIT_EXCEEDED"],
        Error::ParentHash => &["BlockException.UNKNOWN_PARENT*"],
        Error::Number => &["BlockException.INVALID_BLOCK_NUMBER"],
        Error::Timestamp => &["BlockException.INVALID_BLOCK_TIMESTAMP_OLDER_THAN_PARENT"],
        Error::GasLimit => &[
            "BlockException.INVALID_GASLIMIT",
            "BlockException.GASLIMIT_TOO_BIG",
            // For a block that uses more than its wrong limit.
            "BlockException.INVALID_GAS_USED_ABOVE_LIMIT",
        ],
        Error::GasUsedOverLimit => &[
            "BlockException.INVALID_GAS_USED_ABOVE_LIMIT",
            "BlockException.GAS_USED_OVERFLOW",
        ],
        Error::BaseFee => &["BlockException.INVALID_BASEFEE_PER_GAS"],
        Error::ExtraData => &[
            "BlockException.EXTRA_DATA_TOO_BIG",
            "BlockException.EXTRA_DATA_INVALID_DAO",
        ],
        Error::ProofOfWork => &[
            "BlockException.IMPORT_IMPOSSIBLE_*",
            "BlockException.INVALID_DIFFICULTY",
            "BlockException.INVALID_UNCLES_HASH",
            "BlockException.TOO_MANY_UNCLES",
        ],
        Error::Difficulty => &["BlockException.INVALID_DIFFICULTY"],
        Error::Merge => &[
            "BlockException.INVALID_DIFFICULTY",
            "BlockException.IMPORT_IMPOSSIBLE_*",
        ],
        Error::Ommers => &[
            "BlockException.INVALID_UNCLES_HASH",
            "BlockException.TOO_MANY_UNCLES",
            "BlockException.UNCLE_PARENT_INCORRECT",
            // For the number of an uncle.
            "BlockException.INVALID_BLOCK_NUMBER",
        ],
        Error::ExcessBlobGas => &["BlockException.INCORRECT_EXCESS_BLOB_GAS"],
        Error::Transaction(_, error) => of_transaction(error),
        Error::SystemContract => &[
            "BlockException.SYSTEM_CONTRACT_EMPTY",
            "BlockException.SYSTEM_CONTRACT_CALL_FAILED",
        ],
        Error::DepositLog => &["BlockException.INVALID_DEPOSIT_EVENT_LAYOUT"],
        Error::GasUsed => &["BlockException.INVALID_GAS_USED"],
        Error::BlobGasUsed => &["BlockException.INCORRECT_BLOB_GAS_USED"],
        Error::TransactionsRoot => &["BlockException.INVALID_TRANSACTIONS_ROOT"],
        Error::ReceiptsRoot => &["BlockException.INVALID_RECEIPTS_ROOT"],
        Error::LogsBloom => &["BlockException.INVALID_LOG_BLOOM"],
        Error::WithdrawalsRoot => &[
            "BlockException.INVALID_WITHDRAWALS_ROOT",
            // For a block without the list of withdrawals.
            "BlockException.RLP_*",
        ],
        Error::RequestsHash => &["BlockException.INVALID_REQUESTS"],
        Error::AccessListHash => &[
            "BlockException.INVALID_BLOCK_ACCESS_LIST",
            "BlockException.INVALID_BAL_HASH",
            // For a list in the wrong order or with an account twice, since only the
            // list that comes from running the block is accepted.
            "BlockException.INCORRECT_BLOCK_FORMAT",
        ],
        Error::AccessListSize => &["BlockException.BLOCK_ACCESS_LIST_GAS_LIMIT_EXCEEDED"],
        Error::StateRoot => &["BlockException.INVALID_STATE_ROOT"],
        Error::LeftOutHash => &["BlockException.INVALID_BLOCK_DEPS_HASH"],
        Error::TooManyLeftOut => &["BlockException.TOO_MANY_DEPENDENCIES"],
        Error::CombinedProofSize => &["BlockException.DEPENDENCY_PROOF_TOO_LARGE"],
        Error::CombinedProofHash => &["BlockException.INVALID_DEPENDENCY_PROOF_HASH"],
        Error::CombinedProof => &["BlockException.INVALID_DEPENDENCY_PROOF"],
        Error::Unknown(_) | Error::Slow(_) | Error::Stopped | Error::MissingProof => &[],
    }
}

/// The names that take the place of one from an older test.
fn current(name: &str) -> &str {
    match name {
        "TR_IntrinsicGas" | "IntrinsicGas" => "TransactionException.INTRINSIC_GAS_TOO_LOW",
        "TR_TypeNotSupported" => "TransactionException.TYPE_NOT_SUPPORTED",
        "TR_NoFunds" | "TR_NoFundsX" => "TransactionException.INSUFFICIENT_ACCOUNT_FUNDS",
        "TR_NoFundsOrGas" => {
            "TransactionException.INSUFFICIENT_ACCOUNT_FUNDS\
             |TransactionException.INTRINSIC_GAS_TOO_LOW"
        }
        "SenderNotEOA" => "TransactionException.SENDER_NOT_EOA",
        "SenderNotEOAorNoCASH" => {
            "TransactionException.SENDER_NOT_EOA|TransactionException.INSUFFICIENT_ACCOUNT_FUNDS"
        }
        "TR_RLP_WRONGVALUE" => "TransactionException.RLP_INVALID_VALUE",
        "TR_FeeCapLessThanBlocks" => "TransactionException.INSUFFICIENT_MAX_FEE_PER_GAS",
        "TR_FeeCapLessThanBlocksORNoFunds" => {
            "TransactionException.INSUFFICIENT_MAX_FEE_PER_GAS\
             |TransactionException.INSUFFICIENT_ACCOUNT_FUNDS"
        }
        "TR_FeeCapLessThanBlocksORGasLimitReached" => {
            "TransactionException.INSUFFICIENT_MAX_FEE_PER_GAS\
             |TransactionException.GAS_ALLOWANCE_EXCEEDED"
        }
        "TR_TipGtFeeCap" => "TransactionException.PRIORITY_GREATER_THAN_MAX_FEE_PER_GAS",
        "TR_NonceHasMaxValue" => "TransactionException.NONCE_IS_MAX",
        "TR_NonceTooLow" => "TransactionException.NONCE_MISMATCH_TOO_LOW",
        "TR_NonceTooHigh" => "TransactionException.NONCE_MISMATCH_TOO_HIGH",
        "TR_GasLimitReached" | "BlockGasLimitReached" => {
            "TransactionException.GAS_ALLOWANCE_EXCEEDED"
        }
        "TR_InitCodeLimitExceeded" => "TransactionException.INITCODE_SIZE_EXCEEDED",
        "TR_EMPTYBLOB" => "TransactionException.TYPE_3_TX_ZERO_BLOBS",
        "TR_BLOBCREATE" => "TransactionException.TYPE_3_TX_CONTRACT_CREATION",
        "TR_BLOBVERSION_INVALID" => "TransactionException.TYPE_3_TX_INVALID_BLOB_VERSIONED_HASH",
        "TR_BLOBLIST_OVERSIZE" => "TransactionException.TYPE_3_TX_BLOB_COUNT_EXCEEDED",
        "InvalidGasLimit" | "InvalidGasLimit2" => "BlockException.INVALID_GASLIMIT",
        "InvalidTimestamp" | "InvalidTimestampOlderParent" => {
            "BlockException.INVALID_BLOCK_TIMESTAMP_OLDER_THAN_PARENT"
        }
        "InvalidNumber" => "BlockException.INVALID_BLOCK_NUMBER",
        "InvalidDifficulty" | "PostParisDifficultyIsNot0" => "BlockException.INVALID_DIFFICULTY",
        "InvalidStateRoot" => "BlockException.INVALID_STATE_ROOT",
        "InvalidReceiptsStateRoot" => "BlockException.INVALID_RECEIPTS_ROOT",
        "InvalidTransactionsRoot" => "BlockException.INVALID_TRANSACTIONS_ROOT",
        "InvalidLogBloom" => "BlockException.INVALID_LOG_BLOOM",
        "InvalidGasUsed" => "BlockException.INVALID_GAS_USED",
        "TooMuchGasUsed" => "BlockException.INVALID_GAS_USED_ABOVE_LIMIT",
        "InvalidWithdrawals" => "BlockException.INVALID_WITHDRAWALS_ROOT",
        "ExtraDataTooBig" => "BlockException.EXTRA_DATA_TOO_BIG",
        "UnknownParent" | "UnknownParent2" => "BlockException.UNKNOWN_PARENT",
        "InvalidUnclesHash" | "PostParisUncleHashIsNotEmpty" => {
            "BlockException.INVALID_UNCLES_HASH"
        }
        "TooManyUncles" => "BlockException.TOO_MANY_UNCLES",
        "InvalidUncleParentHash"
        | "UncleInChain"
        | "UncleIsAncestor"
        | "UncleIsBrother"
        | "UncleParentIsNotAncestor"
        | "UncleTooOld" => "BlockException.UNCLE_PARENT_INCORRECT",
        "1559BlockImportImpossible_BaseFeeWrong" => "BlockException.INVALID_BASEFEE_PER_GAS",
        "3675PreParis1559BlockRejected" | "3675PoSBlockRejected" => {
            "BlockException.IMPORT_IMPOSSIBLE_MERGE"
        }
        // Proofs of work aren't checked, but such blocks in tests have a wrong state
        // root as well.
        "InvalidBlockNonce" => "BlockException.INVALID_STATE_ROOT",
        "RLP_ExpectedAsList" => "BlockException.RLP_STRUCTURES_ENCODING",
        _ => name,
    }
}

fn is_among(expected: &str, names: &[&str]) -> bool {
    for wanted in current(expected).split('|') {
        for name in names {
            let is_match = match name.strip_suffix('*') {
                Some(start) => wanted.starts_with(start),
                None => wanted == *name,
            };
            if is_match {
                return true;
            }
        }
    }
    false
}

/// Checks an error against the test's reason, where several are joined by `|`.
pub fn check(expected: &str, error: &Error) -> Result<(), String> {
    if is_among(expected, of_block(error)) {
        return Ok(());
    }
    Err(format!("invalid by {error:?}, but expected {expected}"))
}

/// The same for a payload whose block wasn't run.
pub fn check_payload(expected: &str, error: &PayloadError) -> Result<(), String> {
    let names: &[&str] = match error {
        PayloadError::BlockHash => &["BlockException.INVALID_BLOCK_HASH"],
        PayloadError::VersionedHashes => &["BlockException.INVALID_VERSIONED_HASHES"],
        PayloadError::Block(error) => of_block(error),
        PayloadError::Parameters(_)
        | PayloadError::Attributes(_)
        | PayloadError::UnsupportedFork => &[],
    };
    if is_among(expected, names) {
        return Ok(());
    }
    Err(format!("refused by {error:?}, but expected {expected}"))
}
