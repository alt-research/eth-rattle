// Why a block isn't valid.

use evm::Unknown;
use rlp::RlpError;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// Something isn't encoded as it should be, or has the wrong fields for
    /// its fork.
    Encoding(RlpError),
    UnknownFork,
    BlockTooLarge,
    ParentHash,
    Number,
    Timestamp,
    GasLimit,
    GasUsedOverLimit,
    BaseFee,
    ExtraData,
    /// A difficulty, a nonce or uncles, which have no use since the merge.
    ProofOfWork,
    ExcessBlobGas,
    /// The transaction with this index.
    Transaction(usize, TransactionError),
    /// A contract that the protocol calls is missing or has failed.
    SystemContract,
    DepositLog,
    GasUsed,
    BlobGasUsed,
    TransactionsRoot,
    ReceiptsRoot,
    LogsBloom,
    WithdrawalsRoot,
    RequestsHash,
    StateRoot,
    /// Not about the block: too little is known to run it.
    Unknown(Unknown),
}

impl From<RlpError> for Error {
    fn from(error: RlpError) -> Error {
        Error::Encoding(error)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransactionError {
    Encoding(RlpError),
    /// The fork doesn't have this type.
    Type,
    ChainId,
    Signature,
    NonceTooLow,
    NonceTooHigh,
    NonceIsMax,
    IntrinsicGas,
    /// Less gas than EIP-7623 asks for the data.
    FloorGas,
    /// More gas than EIP-7825 allows.
    GasOverCap,
    /// More gas than the block has left.
    GasOverBlock,
    BlobGasOverBlock,
    InitCodeSize,
    PriorityFeeOverMaxFee,
    MaxFeeUnderBaseFee,
    MaxBlobFeeUnderBlobBaseFee,
    /// A type that can't create a contract tried to.
    Creation,
    NoBlobs,
    TooManyBlobs,
    BlobHashVersion,
    NoAuthorizations,
    Funds,
    /// The sender has code of its own.
    SenderIsContract,
}

impl From<RlpError> for TransactionError {
    fn from(error: RlpError) -> TransactionError {
        TransactionError::Encoding(error)
    }
}
