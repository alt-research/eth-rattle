// The Ethereum Virtual Machine, and the state that it works on, for all forks.

mod accesses;
mod brake;
mod calls;
mod copy;
mod draft;
mod early;
mod env;
mod fill;
mod flats;
mod frame;
mod frames;
mod gas;
mod guesses;
mod interpreter;
mod jumps;
mod known;
mod listing;
mod modexp;
mod plan;
mod precompiles;
mod scout;
mod starts;
#[rustfmt::skip]
#[cfg(not(cargo_build))]
mod retention;
#[cfg(cargo_build)]
mod retention {
    include!(concat!(env!("OUT_DIR"), "/retention.rs"));
}
mod state;
mod steps;
mod trace;
mod ways;

pub use accesses::Accesses;
pub use brake::{Brake, Stop};
pub use calls::{ETHER, Evm, Outcome, create_address, delegated_to, delegation_to};
pub use copy::{Copier, Prepared};
pub use draft::{Draft, Drafting};
pub use early::{Made, Making};
pub use env::{Block, Fork, Transaction};
pub use fill::Filler;
pub use flat::Flat;
pub use flats::{flat_account, flat_slot};
pub use frames::{
    APPROVE_EXECUTION, APPROVE_SCOPE, ATOMIC_BATCH, FrameError, FrameReceipt, FrameTransaction,
    PROOF, SENDER, TransactionFrame, VERIFY, claim_size, is_signature_verifier, run_frames,
};
pub use gas::{
    ACCOUNT_WRITE, COLD_ACCOUNT_SINCE_AMSTERDAM, CREATE_ACCESS, Meter, NEW_ACCOUNT_STATE,
    NEW_DELEGATION_STATE, NEW_SLOT_STATE, init_code_cost,
};
pub use guesses::{Changes, Guesses};
pub use known::Known;
pub use plan::Plan;
pub use precompiles::{is_precompile, run_precompile, warm_precompiles};
pub use scout::{Caller, Calls, Errand, Errands, GUESSES, Guess, Quest, SlotName, Slots, named_in};
pub use state::{
    Code, Commit, EMPTY_CODE, EMPTY_CODE_HASH, Encoded, Keeping, Lead, Left, Log, Saved, Saving,
    State, Unknown, Uses, Witness,
};
pub use state::{
    has_code, other_name as alternate_code_name, parts_of, storage_of, view_has_code, write_code,
};
pub use trace::{
    Effects, REVERTED, Step, TRACE_SIZE, Trace, TraceOptions, TracedAccount, TracedAccounts,
    TracedCall, TracedGas, TracedLog, instruction_name, is_known, unknown_name,
};
pub use ways::{Walker, Way, Ways};

pub type Address = [u8; 20];
pub type Hash = [u8; 32];

/// The most bytes that a contract may have.
pub fn max_code_size(fork: Fork) -> usize {
    if fork >= Fork::Amsterdam {
        0x10000
    } else {
        0x6000
    }
}

/// The most bytes that the code which creates a contract may have.
pub fn max_init_code_size(fork: Fork) -> usize {
    2 * max_code_size(fork)
}

/// Execution stops, and all of the frame's gas is gone.
///
/// The reason doesn't matter to anything in the protocol, so it isn't kept.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Halt;
