// The Ethereum Virtual Machine, and the state that it works on, for the forks
// since the merge.

mod calls;
mod env;
mod frame;
mod gas;
mod interpreter;
mod modexp;
mod precompiles;
mod state;

pub use calls::{Evm, Outcome, create_address, delegated_to, delegation_to};
pub use env::{Block, Fork, Transaction};
pub use gas::init_code_cost;
pub use precompiles::{is_precompile, run_precompile};
pub use state::{Code, EMPTY_CODE, EMPTY_CODE_HASH, Log, State, Unknown};

pub type Address = [u8; 20];
pub type Hash = [u8; 32];

/// The most bytes that a contract may have.
pub const MAX_CODE_SIZE: usize = 0x6000;
/// The most bytes that the code which creates a contract may have.
pub const MAX_INIT_CODE_SIZE: usize = 2 * MAX_CODE_SIZE;

/// Execution stops, and all of the frame's gas is gone.
///
/// The reason doesn't matter to anything in the protocol, so it isn't kept.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Halt;
