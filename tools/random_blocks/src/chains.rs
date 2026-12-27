//! Chains of random blocks on one state, as a node has it: that state is never copied, blocks
//! that aren't valid come in between, it goes back to older blocks, and to the disk at times.

use std::sync::Arc;

use chain::{Error, Extras, Head, Header, Made, execute_block};
use evm::{Accesses, Fork, Hash};
use trie::ordered_root;

use crate::conflicts::{Case, Round};
use crate::dice::Dice;
use crate::ways::Stored;

/// A block that has run, and what a node knows then.
struct Known {
    header: Header,
    hashes: Vec<(u64, Hash)>,
    /// With the one that comes after it, if there is one.
    next: Option<Case>,
}

struct Chain {
    real: Head,
    known: Vec<Known>,
    /// The one whose state went to the disk last. Nothing goes back further.
    saved: usize,
    at: usize,
}

impl Chain {
    fn go_to(&mut self, at: usize) {
        self.real.settle();
        self.real.header = self.known[at].header.clone();
        self.real.hashes = self.known[at].hashes.clone();
        self.real.state.go_to(self.real.header.state_root);
        self.at = at;
    }

    /// Runs a block after the one where the chain is.
    fn run(&mut self, round: &Round, case: &Case, dice: &mut Dice) -> Result<Hash, Error> {
        let rules = &round.network.rules;
        let block = case.encode(rules);
        if dice.one_in(2) {
            self.real.prepare();
        }
        let mut made = Made {
            transactions_root: Some(ordered_root(&case.transactions)),
            ..Made::default()
        };
        let mut extras = Extras::default();
        if rules.fork >= Fork::Amsterdam && !dice.one_in(3) {
            if let (true, Ok(list)) = (dice.one_in(2), Accesses::decode(&case.list)) {
                let list = Arc::new(list);
                self.real.expect(&list);
                made.list = Some(list);
            }
            extras.access_list = &case.list;
            extras.threads = dice.pick(&[2, 8, 16]);
        }
        extras.made = Some(&made);
        self.real.advance(&round.network.config, &block, extras)?;
        Ok(self.real.header.hash)
    }

    fn save(&mut self, dice: &mut Dice) {
        self.real.settle();
        let place = self.saved + dice.below((self.at - self.saved + 1) as u64) as usize;
        let root = self.known[place].header.state_root;
        let state = &mut self.real.state;
        state.save(&root, b"a state").expect("room on the disk");
        self.saved = place;
        let roots: Vec<Hash> = self.known[place..]
            .iter()
            .map(|known| known.header.state_root)
            .collect();
        state.keep(&roots).expect("whole states");
        let root = self.known[self.at].header.state_root;
        self.real.state.go_to(root);
    }
}

/// How many blocks a chain has at most.
const LENGTH: usize = 8;

/// `SEED COUNT [FORK [FIRST]]`
pub fn run(words: &[String]) {
    let number = |i: usize| words[i].parse::<u64>().expect("a number");
    let (seed, count) = (number(0), number(1));
    let start = if words.len() > 3 { number(3) } else { 0 };
    let folder = std::env::temp_dir().join(format!("chains-{}-{seed}", std::process::id()));
    let folder = folder.display().to_string();
    let (mut blocks, mut wrong, mut back, mut saves) = (0, 0, 0, 0);
    for index in start..start + count {
        let mut dice = Dice::new(seed * 1_000_003 + index);
        let wanted = words.get(2).map(String::as_str);
        let Some(mut round) = Round::new(&mut dice, wanted, false) else {
            continue;
        };
        let mut stored = Stored::new(&round.head, &folder, !dice.one_in(3));
        let first = round.head.header.clone();
        let mut chain = Chain {
            real: Head::new(first.clone(), stored.state.take().expect("it is new")),
            known: vec![Known {
                hashes: vec![(first.number, first.hash)],
                header: first,
                next: None,
            }],
            saved: 0,
            at: 0,
        };
        for step in 0..LENGTH {
            let place = format!("{} {seed} {index}, step {step}", round.name);
            let near = round.network.near();
            for _ in 0..dice.below(3) {
                let mut other = round.case.clone();
                let what = other.spoil(round.network.rules.fork, &near, &round.refused, &mut dice);
                let block = other.encode(&round.network.rules);
                let alone = round.head.clone().witness(&round.network.config, &block);
                let found = chain.run(&round, &other, &mut dice);
                assert!(
                    found.is_ok() == alone.is_ok() && !matches!(found, Err(Error::Unknown(_))),
                    "{place}, {what}: {found:?}, alone {:?}",
                    alone.err()
                );
                if found.is_ok() {
                    chain.go_to(chain.at);
                }
                wrong += 1;
            }
            // Back to an older one, and up again.
            if chain.at > chain.saved && dice.one_in(3) {
                let top = chain.at;
                let from = chain.saved + dice.below((top - chain.saved) as u64) as usize;
                chain.go_to(from);
                for at in from..top {
                    let case = chain.known[at].next.clone().expect("it has run");
                    let found = chain.run(&round, &case, &mut dice);
                    assert_eq!(found, Ok(case.header.hash), "{place}: again, {at}");
                    chain.at += 1;
                }
                back += 1;
            }
            let found = chain.run(&round, &round.case, &mut dice);
            assert_eq!(found, Ok(round.case.header.hash), "{place}");
            blocks += 1;
            let at = chain.at;
            chain.known[at].next = Some(round.case.clone());
            chain.known.push(Known {
                header: chain.real.header.clone(),
                hashes: chain.real.hashes.clone(),
                next: None,
            });
            chain.at += 1;
            if dice.one_in(4) {
                chain.save(&mut dice);
                saves += 1;
            }
            let block = round.case.encode(&round.network.rules);
            let head = execute_block(&round.network.config, &round.head, &block);
            match round.next(head.expect("a valid block"), &mut dice) {
                Some(next) => round = next,
                None => break,
            }
        }
        chain.real.settle();
        let is_off = chain.real.state.flat().is_some_and(|flat| flat.is_off());
        assert!(!is_off, "{seed} {index}: the flat state was wrong");
    }
    let _ = std::fs::remove_dir_all(&folder);
    println!("{blocks} blocks, {wrong} others, {back} times back, {saves} times to the disk");
}
