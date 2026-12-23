// Why a block isn't valid.

use evm::{Address, FrameError, Unknown};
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
    /// Before the merge, another difficulty than the time asks for.
    Difficulty,
    /// Before the merge, uncles that the block can't have.
    Ommers,
    /// The merge comes too early or too late for the work in the chain.
    Merge,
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
    AccessListHash,
    /// More items in the access list than the gas limit allows.
    AccessListSize,
    StateRoot,
    /// The hash of what the signatures say that the block leaves out (EIP-8288).
    LeftOutHash,
    /// More of them than one proof can be about.
    TooManyLeftOut,
    CombinedProofSize,
    CombinedProofHash,
    /// The proof for them doesn't hold, or there is one without them or none with them.
    CombinedProof,
    /// Not about the block: that proof isn't here, or nobody could check it.
    MissingProof,
    /// Not about the block: too little is known to run it.
    Unknown(Unknown),
    /// Not about the block: an account can't be changed before a call.
    Change(ChangeError),
    /// For a new block: the transaction at this place of those to choose from takes too
    /// long.
    Slow(usize),
    /// For a new block: there is something more important to do.
    Stopped,
}

/// Why an account can't be changed as somebody wants for a call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChangeError {
    /// Only a precompiled contract can move.
    NotPrecompile(Address),
    /// A precompiled contract can't move to an account that has changes too.
    AlreadyChanged(Address),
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
    /// Since Amsterdam, that limit is for what the transaction uses before it runs.
    IntrinsicGasOverCap,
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
    /// The sender has code of its own, or has turned off its key.
    SenderIsContract,
    /// The frames break a rule of EIP-8141, which the text names.
    Frames(&'static str),
    /// A frame has failed that must not.
    Frame(FrameError),
}

impl From<RlpError> for TransactionError {
    fn from(error: RlpError) -> TransactionError {
        TransactionError::Encoding(error)
    }
}
