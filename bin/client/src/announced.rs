// The transactions that other nodes have announced and this one doesn't have yet. One node
// at a time is asked for each, so that nobody sends what others are sending already.

use std::collections::BTreeMap;
use std::time::Instant;

use p2p::PublicKey;

type Hash = [u8; 32];

/// After how many seconds without an answer another node is asked, as in geth.
const ANSWER_SECONDS: u64 = 5;
/// How many one node can be asked for at a time, as in geth.
const MOST_ASKED: usize = 4096;
/// How many others are remembered for each, in case that the first doesn't give it.
const MOST_OTHERS: usize = 10;
/// For how many seconds nobody is asked for a transaction that wasn't good, and how many
/// of those are remembered.
const REFUSED_SECONDS: u64 = 60;
const MOST_REFUSED: usize = 32_768;

/// A node that has a transaction, and what it says of it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Source {
    pub node: PublicKey,
    pub kind: u8,
    pub size: usize,
}

struct Item {
    asked: Source,
    others: Vec<Source>,
}

struct Question {
    node: PublicKey,
    names: Vec<Hash>,
    since: Instant,
}

/// All by what other nodes call the transactions.
#[derive(Default)]
pub struct Announced {
    items: BTreeMap<Hash, Item>,
    /// By the number of the message.
    questions: BTreeMap<u64, Question>,
    refused: BTreeMap<Hash, Instant>,
}

impl Announced {
    /// How many more a node can be asked for.
    pub fn room(&self, node: &PublicKey) -> usize {
        let mut asked = 0;
        for question in self.questions.values() {
            if question.node == *node {
                asked += question.names.len();
            }
        }
        MOST_ASKED.saturating_sub(asked)
    }

    /// Notes that a node has a transaction. Returns whether it should be asked for it now.
    pub fn announce(&mut self, name: &Hash, source: Source) -> bool {
        if let Some(since) = self.refused.get(name) {
            if since.elapsed().as_secs() < REFUSED_SECONDS {
                return false;
            }
        }
        if let Some(item) = self.items.get_mut(name) {
            let is_known = item.asked.node == source.node
                || item.others.iter().any(|other| other.node == source.node);
            if !is_known && item.others.len() < MOST_OTHERS {
                item.others.push(source);
            }
            return false;
        }
        let item = Item {
            asked: source,
            others: Vec::new(),
        };
        self.items.insert(*name, item);
        true
    }

    /// Notes that a node is being asked for these, in the message with this number.
    pub fn ask(&mut self, number: u64, node: &PublicKey, names: &[Hash]) {
        let question = Question {
            node: *node,
            names: names.to_vec(),
            since: Instant::now(),
        };
        self.questions.insert(number, question);
    }

    /// What a node has said of a transaction that it was asked for.
    pub fn said(&self, name: &Hash, node: &PublicKey) -> Option<Source> {
        let item = self.items.get(name)?;
        (item.asked.node == *node).then_some(item.asked)
    }

    /// Notes that a transaction has come, and whether it is bad and will stay so.
    pub fn done(&mut self, name: &Hash, is_bad: bool) {
        self.items.remove(name);
        if is_bad {
            if self.refused.len() >= MOST_REFUSED {
                self.refused.clear();
            }
            self.refused.insert(*name, Instant::now());
        }
    }

    /// Ends a question that has got its answer. Returns whom to ask for what was missing.
    pub fn answered(&mut self, number: u64, node: &PublicKey) -> Vec<(Hash, Source)> {
        match self.questions.get(&number) {
            Some(question) if question.node == *node => self.end(number),
            _ => Vec::new(),
        }
    }

    /// Ends the questions that nobody will answer any more. Returns whom to ask instead.
    pub fn late(&mut self, is_here: impl Fn(&PublicKey) -> bool) -> Vec<(Hash, Source)> {
        let mut ended = Vec::new();
        for (number, question) in &self.questions {
            let time = question.since.elapsed().as_secs();
            if time >= ANSWER_SECONDS || !is_here(&question.node) {
                ended.push(*number);
            }
        }
        let mut next = Vec::new();
        for number in ended {
            next.append(&mut self.end(number));
        }
        next
    }

    fn end(&mut self, number: u64) -> Vec<(Hash, Source)> {
        let mut next = Vec::new();
        let question = match self.questions.remove(&number) {
            Some(question) => question,
            None => return next,
        };
        for name in question.names {
            let item = match self.items.get_mut(&name) {
                Some(item) if item.asked.node == question.node => item,
                _ => continue,
            };
            if item.others.is_empty() {
                self.items.remove(&name);
            } else {
                item.asked = item.others.remove(0);
                next.push((name, item.asked));
            }
        }
        next
    }

    pub fn disconnected(&mut self, node: &PublicKey) -> Vec<(Hash, Source)> {
        for item in self.items.values_mut() {
            item.others.retain(|source| source.node != *node);
        }
        self.late(|key| key != node)
    }

    /// Forgets everything, for a node that can't use transactions now.
    pub fn clear(&mut self) {
        self.items.clear();
        self.questions.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_does_not_inherit_pending_requests() {
        let mut a = Announced::default();
        let h = [7; 32];
        let p = source(1);
        assert!(a.announce(&h, p));
        a.ask(1, &p.node, &[h]);
        assert!(a.disconnected(&p.node).is_empty());
        assert!(a.announce(&h, p));
        a.ask(2, &p.node, &[h]);
        assert!(!a.announce(&h, source(2)));
        assert_eq!(a.disconnected(&p.node), vec![(h, source(2))]);
    }

    fn source(node: u8) -> Source {
        Source {
            node: [node; 64],
            kind: 2,
            size: 100,
        }
    }

    #[test]
    fn one_node_at_a_time() {
        let mut announced = Announced::default();
        let (a, b) = ([1; 32], [2; 32]);
        assert!(announced.announce(&a, source(1)));
        assert!(announced.announce(&b, source(1)));
        announced.ask(7, &[1; 64], &[a, b]);
        assert_eq!(announced.room(&[1; 64]), MOST_ASKED - 2);
        for node in [2, 3, 2, 1] {
            assert!(!announced.announce(&b, source(node)));
        }
        assert_eq!(announced.said(&a, &[1; 64]), Some(source(1)));
        assert_eq!(announced.said(&a, &[2; 64]), None);
        // Someone else can't answer for it.
        assert!(announced.answered(7, &[2; 64]).is_empty());
        // It gives only one of them.
        announced.done(&a, false);
        assert_eq!(announced.answered(7, &[1; 64]), [(b, source(2))]);
        announced.ask(8, &[2; 64], &[b]);
        assert!(announced.late(|_| true).is_empty());
        // The next one has gone, and then nobody is left.
        assert_eq!(announced.late(|node| *node != [2; 64]), [(b, source(3))]);
        announced.ask(9, &[3; 64], &[b]);
        assert!(announced.answered(9, &[3; 64]).is_empty());
        assert!(announced.items.is_empty() && announced.questions.is_empty());
        assert!(announced.announce(&b, source(1)));
    }

    #[test]
    fn bad_ones_are_not_asked_for_again() {
        let mut announced = Announced::default();
        assert!(announced.announce(&[1; 32], source(1)));
        announced.done(&[1; 32], true);
        assert!(!announced.announce(&[1; 32], source(2)));
        assert!(announced.announce(&[2; 32], source(2)));
    }
}
