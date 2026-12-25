// The questions that users ask most often: those whose answers are always there, and those about
// the state after the newest block. They don't wait for the node.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use json::Json;

use crate::answer::{Reply, client_name, wrap};
use crate::pages::Plan;
use crate::show::quantity;
use crate::visit::{Lent, ask_lent};

pub struct Quick {
    /// The number of the head.
    number: AtomicU64,
    chain_id: u64,
    /// The state after the head, if somebody has asked for it since the node needed it last.
    lent: Mutex<Option<Arc<Lent>>>,
}

impl Quick {
    pub(crate) fn new(chain_id: u64, number: u64) -> Quick {
        Quick {
            number: AtomicU64::new(number),
            chain_id,
            lent: Mutex::new(None),
        }
    }

    pub(crate) fn set_number(&self, number: u64) {
        self.number.store(number, Ordering::SeqCst);
    }

    /// Leaves the state after the head here.
    pub(crate) fn lend(&self, state: &Arc<Lent>) {
        if let Ok(mut lent) = self.lent.lock() {
            *lent = Some(Arc::clone(state));
        }
    }

    /// Whoever changes the node's state in memory, or its head, has to call this before. What
    /// others have can stay, but changes would have to go around that.
    pub fn take_back(&self) {
        let old = self.lent.lock().map(|mut lent| lent.take());
        drop(old);
    }

    /// The part of an answer that needs the node otherwise, or nothing if it needs it now too.
    pub fn begin(&self, request: &Json) -> Option<Reply> {
        let method = request.get("method")?.text()?;
        let lent = self.lent.lock().ok()?.as_ref().map(Arc::clone)?;
        let parameters = request.get("params").map_or(&[][..], Json::items);
        let asked = ask_lent(&lent, method, parameters)?;
        let id = request.get("id").cloned().unwrap_or(Json::Null);
        Some(match asked {
            Ok(question) => Reply::Planned(id, Plan::Question(Box::new(question))),
            Err(failure) => Reply::Ready(wrap(id, Err(failure))),
        })
    }

    /// The answer to a question that needs no state, or nothing for others.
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
