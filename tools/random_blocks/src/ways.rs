//! Runs random blocks in each way that this client has: one transaction after another, with
//! threads that run them ahead, by the access list, with a list that came before the block, on a
//! state from disk, and from a witness. All have to say the same, also about blocks with
//! something wrong and about lists that lie.

use std::collections::BTreeMap;
use std::sync::Arc;

use chain::{Config, Error, Extras, Head, Made, Rules, execute_block};
use evm::{Accesses, Address, Fork, State};
use hashes::keccak256;
use trie::ordered_root;

use crate::conflicts::{Case, Round};
use crate::dice::Dice;

type Verdict = Result<[u8; 32], Error>;

/// What each way says of a block.
fn verdicts(
    config: &Config,
    rules: &Rules,
    head: &Head,
    stored: &mut Option<Stored>,
    case: &Case,
    dice: &mut Dice,
) -> Vec<(String, Verdict)> {
    let block = case.encode(rules);
    let mut out = Vec::new();
    let mut alone = head.clone();
    // Whoever notes all that a block reads runs it alone.
    let witness = alone.witness(config, &block);
    let hash = keccak256(&case.header.encode(rules.fork));
    out.push((String::from("alone"), witness.map(|_| hash)));
    for name in ["memory", "disk"] {
        let mut run = |way: &str, list: Option<(&[u8], usize, bool)>| {
            let mut next = match (name, stored.as_mut()) {
                ("memory", _) => head.clone(),
                (_, Some(stored)) => stored.take(head),
                (_, None) => return,
            };
            // As for a payload, whose transactions come apart from each other.
            let mut made = Made {
                transactions_root: Some(ordered_root(&case.transactions)),
                ..Made::default()
            };
            let mut extras = Extras::default();
            if let Some((bytes, threads, is_early)) = list {
                if let (true, Ok(list)) = (is_early, Accesses::decode(bytes)) {
                    let list = Arc::new(list);
                    next.expect(&list);
                    made.list = Some(list);
                }
                extras.access_list = bytes;
                extras.threads = threads;
            }
            extras.made = Some(&made);
            let result = next.advance(config, &block, extras);
            out.push((format!("{name}, {way}"), result.map(|_| next.header.hash)));
            if let ("disk", Some(stored)) = (name, stored.as_mut()) {
                stored.put_back(next);
            }
        };
        run("ahead", None);
        if rules.fork >= Fork::Amsterdam {
            let threads = dice.pick(&[2, 3, 8, 16]);
            let is_early = dice.one_in(2);
            let way = format!("by its list, with {threads} threads");
            run(&way, Some((&case.list, threads, is_early)));
        }
    }
    out
}

/// What came of blocks with something wrong.
#[derive(Default)]
pub struct Counts {
    all: usize,
    valid: usize,
    reasons: BTreeMap<String, usize>,
}

impl Counts {
    pub fn show(&self) {
        println!("{} spoiled blocks, {} valid", self.all, self.valid);
        for (reason, count) in &self.reasons {
            println!("{count:8} {reason}");
        }
    }
}

/// Compares the ways for a block, and for some others that are nearly the same.
pub struct Same<'a> {
    pub config: &'a Config,
    pub rules: &'a Rules,
    pub head: &'a Head,
    pub stored: &'a mut Option<Stored>,
    pub counts: &'a mut Counts,
}

impl Same<'_> {
    pub fn check(
        &mut self,
        case: &Case,
        near: &[Address],
        refused: &[Vec<u8>],
        dice: &mut Dice,
        place: &str,
    ) {
        let (config, rules, head) = (self.config, self.rules, self.head);
        for (way, verdict) in verdicts(config, rules, head, self.stored, case, dice) {
            assert_eq!(verdict, Ok(case.header.hash), "{place}: {way}");
        }
        for _ in 0..4 {
            let mut other = case.clone();
            let what = other.spoil(rules.fork, near, refused, dice);
            let found = verdicts(config, rules, head, self.stored, &other, dice);
            self.counts.all += 1;
            self.counts.valid += found[0].1.is_ok() as usize;
            for (way, verdict) in &found {
                let is_same = verdict.is_ok() == found[0].1.is_ok();
                let is_known = !matches!(verdict, Err(Error::Unknown(_)));
                assert!(
                    is_same && is_known,
                    "{place}, {what}: {way} gives {verdict:?}, alone {:?}",
                    found[0].1
                );
                if let Err(error) = verdict {
                    let mut text = format!("{error:?}");
                    text.retain(|letter| !letter.is_ascii_digit());
                    *self.counts.reasons.entry(text).or_default() += 1;
                }
            }
        }
    }
}

/// The first block's state on disk.
pub struct Stored {
    pub state: Option<State>,
}

impl Stored {
    pub fn new(head: &Head, folder: &str, has_flat: bool) -> Stored {
        let _ = std::fs::remove_dir_all(folder);
        std::fs::create_dir_all(folder).expect("a folder");
        let mut state = head.state.clone();
        let root = state.root();
        let (disk, _) = disk::Disk::open(&format!("{folder}/tries")).expect("an empty disk");
        state.set_disk(disk);
        state.save(&root, b"some state").expect("room on the disk");
        if has_flat {
            let folder = format!("{folder}/flat");
            state.make_flat(&folder, [5; 16]).expect("a flat state");
        }
        Stored { state: Some(state) }
    }

    /// The same block, of which nothing is in memory.
    fn take(&mut self, head: &Head) -> Head {
        let mut state = self.state.take().expect("it is there");
        state.go_to(head.header.state_root);
        state.keep(&[]).expect("a whole state");
        Head::new(head.header.clone(), state)
    }

    fn put_back(&mut self, mut head: Head) {
        head.settle();
        let state = head.state;
        let is_off = state.flat().is_some_and(|flat| flat.is_off());
        assert!(!is_off, "the flat state was wrong");
        self.state = Some(state);
    }
}

/// Checks a valid block from its witness alone, also without any one part of that. Returns how
/// many of those that were left out weren't missed.
fn check_witness(
    config: &Config,
    head: &Head,
    stored: &mut Option<Stored>,
    block: &[u8],
    dice: &mut Dice,
    place: &str,
) -> usize {
    let witness = head.clone().witness(config, block).expect("a witness");
    if let Some(stored) = stored {
        let mut next = stored.take(head);
        let other = next.witness(config, block).expect("a witness from disk");
        stored.put_back(next);
        assert_eq!(other.nodes, witness.nodes, "{place}: nodes from disk");
        assert_eq!(other.codes, witness.codes, "{place}: codes from disk");
    }
    let run = |nodes: Vec<Vec<u8>>, codes: Vec<Vec<u8>>| {
        let parent = Head::from_witness(vec![head.header.clone()], nodes, codes);
        execute_block(config, &parent.expect("a header"), block).map(|_| ())
    };
    let (nodes, codes) = (&witness.nodes, &witness.codes);
    let mut spare = 0;
    assert_eq!(
        run(nodes.clone(), codes.clone()),
        Ok(()),
        "{place}: witness"
    );
    for left_out in 0..nodes.len() + codes.len() {
        if !dice.one_in(3) {
            continue;
        }
        let (mut nodes, mut codes) = (nodes.clone(), codes.clone());
        if left_out < nodes.len() {
            nodes.remove(left_out);
        } else {
            codes.remove(left_out - nodes.len());
        }
        let found = run(nodes, codes);
        match found {
            Err(Error::Unknown(_)) => (),
            // Nobody needed it.
            Ok(()) => spare += 1,
            Err(error) => {
                panic!("{place}: without part {left_out} of the witness it gives {error:?}")
            }
        }
    }
    spare
}

/// `SEED COUNT [FORK [FIRST]]`
pub fn run(words: &[String]) {
    let number = |i: usize| words[i].parse::<u64>().expect("a number");
    let (seed, count) = (number(0), number(1));
    let folder = std::env::temp_dir().join(format!("ways-{}-{seed}", std::process::id()));
    let folder = folder.display().to_string();
    let (mut blocks, mut all, mut spare) = (0, 0, 0);
    let mut counts = Counts::default();
    let start = if words.len() > 3 { number(3) } else { 0 };
    for round in start..start + count {
        let mut dice = Dice::new(seed * 1_000_003 + round);
        let Some(found) = Round::new(&mut dice, words.get(2).map(String::as_str), false) else {
            continue;
        };
        let Round {
            name,
            network,
            head,
            case,
            refused,
        } = &found;
        let is_on_disk = dice.one_in(4);
        let mut stored = is_on_disk.then(|| Stored::new(head, &folder, dice.one_in(2)));
        blocks += 1;
        all += case.transactions.len();
        let place = format!("{name} {seed} {round}");
        let near = network.near();
        let (config, rules) = (&network.config, &network.rules);
        let mut same = Same {
            config,
            rules,
            head,
            stored: &mut stored,
            counts: &mut counts,
        };
        same.check(case, &near, refused, &mut dice, &place);
        let block = case.encode(rules);
        spare += check_witness(config, head, &mut stored, &block, &mut dice, &place);
    }
    let _ = std::fs::remove_dir_all(&folder);
    println!("{blocks} blocks with {all} transactions, and {spare} parts of witnesses to spare");
    counts.show();
}
