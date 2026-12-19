// What this node knows of the network's forks, and how far back its answers go.

use json::Json;

use crate::answer::Answer;
use crate::node::Node;
use crate::show::{data, object, quantity};

fn since(number: u64) -> Json {
    object(vec![
        ("disabled", Json::Bool(false)),
        ("oldestBlock", quantity(number)),
    ])
}

/// The oldest blocks that each kind of question can be about.
pub fn capabilities(node: &Node) -> Answer {
    let header = node.head_header();
    let state = node.oldest_state();
    Ok(object(vec![
        (
            "head",
            object(vec![
                ("number", quantity(header.number)),
                ("hash", data(&header.hash)),
            ]),
        ),
        ("state", since(state)),
        ("tx", since(0)),
        ("logs", since(0)),
        ("receipts", since(0)),
        ("blocks", since(0)),
        ("stateproofs", since(state)),
    ]))
}
