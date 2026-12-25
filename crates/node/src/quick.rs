// The questions that users ask most often and whose answers are always there. They don't wait
// for the node, which can take long for a block.

use std::sync::atomic::{AtomicU64, Ordering};

use json::Json;

use crate::answer::{client_name, wrap};
use crate::show::quantity;

pub struct Quick {
    /// The number of the head.
    number: AtomicU64,
    chain_id: u64,
}

impl Quick {
    pub(crate) fn new(chain_id: u64, number: u64) -> Quick {
        Quick {
            number: AtomicU64::new(number),
            chain_id,
        }
    }

    pub(crate) fn set_number(&self, number: u64) {
        self.number.store(number, Ordering::SeqCst);
    }

    /// The answer to such a question, or nothing for others.
    pub fn answer(&self, request: &Json) -> Option<Json> {
        let answer = match request.get("method")?.text()? {
            "eth_blockNumber" => quantity(self.number.load(Ordering::SeqCst)),
            "eth_chainId" => quantity(self.chain_id),
            "net_version" => Json::Text(format!("{}", self.chain_id)),
            "web3_clientVersion" => Json::Text(client_name()),
            _ => return None,
        };
        let id = request.get("id").cloned().unwrap_or(Json::Null);
        Some(wrap(id, Ok(answer)))
    }
}
