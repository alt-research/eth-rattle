// A node without its network: the blocks that it knows with their forks, the
// state after the newest of them, what it keeps on disk, and its answers to
// the consensus layer and to users.

mod answer;
mod node;
mod pool;
mod show;
mod store;

pub use answer::respond;
pub use node::{Choice, Node, Status};
