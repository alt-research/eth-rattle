// Random histories of a chain with branches, saves that fail and crashes, against maps that
// have every state as a whole.

use std::collections::{BTreeMap, HashMap};
use std::hash::{DefaultHasher, Hash as _, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use flat::{Answer, Asker, Change, Flat, Hash, Key};

struct Dice(u64);

impl Dice {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % limit
    }
}

const KEYS: u64 = 200;

type Values = BTreeMap<u64, Vec<u8>>;

/// States with the same values have the same root, as in the tries.
fn root_of(values: &Values) -> Hash {
    let mut root = [0; 32];
    for (i, part) in root.chunks_mut(8).enumerate() {
        let mut hasher = DefaultHasher::new();
        (i, values).hash(&mut hasher);
        part.copy_from_slice(&hasher.finish().to_le_bytes());
    }
    root
}

fn key(flat: &Flat, i: u64) -> Key {
    let mut hash = [7; 32];
    hash[..8].copy_from_slice(&i.to_le_bytes());
    if i % 3 == 0 {
        flat.account(&hash)
    } else {
        flat.slot(&[9; 32], &hash)
    }
}

/// The state after a block, and what the flat state gets to know of it.
fn next_state(dice: &mut Dice, flat: &Flat, before: &Values) -> (Values, Vec<Change>) {
    let mut after = before.clone();
    let mut changes = BTreeMap::new();
    for _ in 0..1 + dice.below(12) {
        let i = dice.below(KEYS);
        let value = match dice.below(8) {
            0 | 1 => None,
            // Often the same as in some earlier state, or no change at all.
            2 | 3 => before.get(&i).cloned(),
            4 => Some(vec![i as u8; 200]),
            _ => Some(vec![dice.below(3) as u8; dice.below(40) as usize]),
        };
        match &value {
            Some(value) => after.insert(i, value.clone()),
            None => after.remove(&i),
        };
        changes.insert(key(flat, i), value);
    }
    let changes = changes
        .into_iter()
        .map(|(key, value)| Change { key, value })
        .collect();
    (after, changes)
}

struct Tester {
    dice: Dice,
    folder: String,
    flat: Arc<Flat>,
    asker: Asker,
    /// The states after the saved one, with their parents, and that one.
    states: HashMap<Hash, (Hash, Values)>,
    saved: Hash,
    tip: Hash,
}

fn folder(name: &str) -> String {
    let folder = std::env::temp_dir();
    let number = std::process::id();
    format!("{}/flat-{name}-{number}", folder.display())
}

impl Tester {
    fn new(seed: u64) -> Tester {
        let mut dice = Dice(seed * 1_000_003);
        let folder = folder("random");
        let mut values = Values::new();
        for i in 0..KEYS {
            if dice.below(2) == 0 {
                values.insert(i, vec![i as u8; dice.below(60) as usize]);
            }
        }
        let root = root_of(&values);
        let (flat, filling) = Flat::start(&folder, &root, [3; 16]).unwrap();
        let flat = Arc::new(flat);
        let mut tester = Tester {
            dice,
            folder,
            asker: Asker::new(Arc::clone(&flat)),
            flat,
            states: HashMap::from([(root, (root, values.clone()))]),
            saved: root,
            tip: root,
        };
        // Blocks and saves go on while it is being made, but it can't say anything yet.
        for _ in 0..tester.dice.below(20) {
            tester.block();
            if tester.dice.below(5) == 0 {
                tester.save();
            }
        }
        let tip = tester.tip;
        let any = key(&tester.flat, 1);
        assert_eq!(tester.asker.get(&tip, &any), Answer::Unknown);
        for (i, value) in &values {
            filling.add(&key(&tester.flat, *i), value).unwrap();
        }
        tester.flat.finish(filling).unwrap();
        tester
    }

    /// The states from the tip back to the saved one.
    fn chain(&self) -> Vec<Hash> {
        let mut chain = vec![self.tip];
        let mut at = self.tip;
        while at != self.saved {
            at = self.states[&at].0;
            chain.push(at);
        }
        chain
    }

    fn block(&mut self) {
        let parent = if self.dice.below(5) == 0 {
            let mut roots: Vec<Hash> = self.states.keys().copied().collect();
            roots.sort_unstable();
            roots[self.dice.below(roots.len() as u64) as usize]
        } else {
            self.tip
        };
        // Sometimes the block is only looked at, and the chain stays where it was.
        let is_new_tip = parent == self.tip || self.dice.below(2) == 0;
        if is_new_tip {
            assert!(self.flat.lead(&parent));
        }
        let before = &self.states[&parent].1;
        let (after, changes) = next_state(&mut self.dice, &self.flat, before);
        let root = root_of(&after);
        self.flat.add(&parent, &root, changes);
        // A state that comes again keeps its first parent, so that there are no circles.
        self.states.entry(root).or_insert((parent, after));
        if is_new_tip {
            assert!(self.flat.lead(&root));
            self.tip = root;
        }
    }

    fn check(&mut self, count: u64) {
        let chain = self.chain();
        for _ in 0..count {
            let root = chain[self.dice.below(chain.len() as u64) as usize];
            let i = self.dice.below(KEYS);
            let wanted = match self.states[&root].1.get(&i) {
                Some(value) => Answer::Value(value.clone()),
                None => Answer::Absent,
            };
            let key = key(&self.flat, i);
            assert_eq!(self.asker.get(&root, &key), wanted);
        }
    }

    /// Those that don't come after the saved state are lost.
    fn forget(&mut self) {
        let saved = self.saved;
        let states = &self.states;
        let comes_after = |root: &Hash| {
            let mut at = *root;
            for _ in 0..states.len() + 1 {
                if at == saved {
                    return true;
                }
                match states.get(&at) {
                    Some((parent, _)) => at = *parent,
                    None => return false,
                }
            }
            false
        };
        let kept: Vec<Hash> = states.keys().copied().filter(comes_after).collect();
        self.states.retain(|root, _| kept.contains(root));
    }

    fn save(&mut self) {
        let chain = self.chain();
        let root = chain[self.dice.below(chain.len() as u64) as usize];
        self.flat.save(&root).unwrap();
        // Another thread can begin with this at any time.
        if self.dice.below(3) == 0 {
            self.flat.apply().unwrap();
        }
        match self.dice.below(8) {
            // The tries couldn't be saved.
            0 => {}
            // A crash before they were, or after that.
            1 if self.flat.is_ready() => self.open(),
            2 if self.flat.is_ready() => {
                self.saved = root;
                self.open();
            }
            _ => {
                self.flat.has_saved(&root);
                self.saved = root;
                self.forget();
            }
        }
    }

    /// Starts again with the saved state.
    fn open(&mut self) {
        let flat = Flat::open(&self.folder, &self.saved).unwrap().unwrap();
        self.flat = Arc::new(flat);
        self.asker = Asker::new(Arc::clone(&self.flat));
        self.tip = self.saved;
        let saved = self.saved;
        self.states.retain(|root, _| *root == saved);
    }

    /// Puts all into the base, and sometimes crashes before the rest is done.
    fn apply(&mut self) {
        let mut before = Vec::new();
        for entry in std::fs::read_dir(&self.folder).unwrap() {
            let path = entry.unwrap().path();
            if !path.to_str().unwrap().contains("base-") {
                before.push((path.clone(), std::fs::read(&path).unwrap()));
            }
        }
        self.flat.apply().unwrap();
        if self.dice.below(3) == 0 {
            let is_named = self.dice.below(2) == 0;
            for (path, bytes) in before {
                if !(is_named && path.ends_with("head")) {
                    std::fs::write(path, bytes).unwrap();
                }
            }
            self.open();
        }
    }
}

#[test]
fn random_histories() {
    for seed in 1..200 {
        let mut tester = Tester::new(seed);
        tester.check(200);
        for _ in 0..200 {
            match tester.dice.below(20) {
                0 | 1 => tester.save(),
                2 => tester.apply(),
                3 if tester.dice.below(3) == 0 => tester.open(),
                _ => tester.block(),
            }
            tester.check(20);
        }
        assert!(!tester.flat.is_off());
    }
    std::fs::remove_dir_all(folder("random")).unwrap();
}

/// A state that isn't the saved one of any record can't be opened, and neither can anything
/// after `turn_off`.
#[test]
fn opens_only_what_it_knows() {
    let folder = folder("opens");
    let mut dice = Dice(77);
    let first = Values::from([(1, vec![1])]);
    let root = root_of(&first);
    let (flat, filling) = Flat::start(&folder, &root, [3; 16]).unwrap();
    assert!(Flat::open(&folder, &root).unwrap().is_none());
    filling.add(&key(&flat, 1), &[1]).unwrap();
    flat.finish(filling).unwrap();
    let (second, changes) = next_state(&mut dice, &flat, &first);
    let next = root_of(&second);
    flat.add(&root, &next, changes);
    drop(flat);
    assert!(Flat::open(&folder, &next).unwrap().is_none());
    let flat = Flat::open(&folder, &root).unwrap().unwrap();
    assert!(flat.save(&[1; 32]).is_err() && flat.is_off());
    assert!(Flat::open(&folder, &root).unwrap().is_none());
    std::fs::remove_dir_all(folder).unwrap();
}

/// Readers on other threads never get a value of another state, whatever happens meanwhile.
#[test]
fn readers_meanwhile() {
    let folder = folder("readers");
    let mut dice = Dice(4_711);
    let mut states = vec![Values::new()];
    for i in 0..KEYS {
        states[0].insert(i, vec![i as u8; 30]);
    }
    let first = root_of(&states[0]);
    let (flat, filling) = Flat::start(&folder, &first, [5; 16]).unwrap();
    for (i, value) in &states[0] {
        filling.add(&key(&flat, *i), value).unwrap();
    }
    flat.finish(filling).unwrap();
    // A long chain, from each state of which a branch of a few goes off.
    let mut blocks = Vec::new();
    let mut at = 0;
    for _ in 0..1_500 {
        let (after, changes) = next_state(&mut dice, &flat, &states[at]);
        blocks.push((at, changes));
        states.push(after.clone());
        let main = states.len() - 1;
        let mut branch = at;
        for _ in 0..3 {
            let (after, changes) = next_state(&mut dice, &flat, &states[branch]);
            blocks.push((branch, changes));
            states.push(after);
            branch = states.len() - 1;
        }
        at = main;
    }
    let roots: Vec<Hash> = states.iter().map(root_of).collect();
    let flat = Arc::new(flat);
    let is_over = AtomicBool::new(false);
    let newest = AtomicUsize::new(1);
    let known = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for seed in 0..6 {
            let mut reader = Asker::new(Arc::clone(&flat));
            let (states, roots) = (&states, &roots);
            let (is_over, newest, known) = (&is_over, &newest, &known);
            scope.spawn(move || {
                let mut dice = Dice(seed + 1);
                while !is_over.load(Ordering::Relaxed) {
                    let last = newest.load(Ordering::Relaxed);
                    // The newest often leave the chain, and the oldest are from before the
                    // saved one.
                    let range = if dice.below(3) == 0 { 120 } else { 4 };
                    let index = last - dice.below(std::cmp::min(last, range) as u64) as usize;
                    // As while a block runs, many reads are for the same state.
                    for _ in 0..30 {
                        let i = dice.below(KEYS);
                        let key = key(reader.flat(), i);
                        match reader.get(&roots[index], &key) {
                            Answer::Unknown => {}
                            Answer::Value(value) => {
                                assert_eq!(Some(&value), states[index].get(&i));
                                known.fetch_add(1, Ordering::Relaxed);
                            }
                            Answer::Absent => assert_eq!(None, states[index].get(&i)),
                        }
                    }
                }
            });
        }
        let flat = &flat;
        let applying = scope.spawn({
            let is_over = &is_over;
            move || {
                while !is_over.load(Ordering::Relaxed) {
                    flat.apply().unwrap();
                }
            }
        });
        for (i, (parent, changes)) in blocks.iter().enumerate() {
            assert!(flat.lead(&roots[*parent]));
            flat.add(&roots[*parent], &roots[i + 1], changes.clone());
            newest.store(i + 1, Ordering::Relaxed);
            // So that the readers get to ask something in between.
            std::thread::sleep(std::time::Duration::from_micros(300));
            // The main chain has every fourth state.
            if i % 4 == 0 && i % 40 == 0 && i >= 80 {
                let saved = roots[i + 1 - 80];
                flat.save(&saved).unwrap();
                flat.has_saved(&saved);
            }
        }
        is_over.store(true, Ordering::Relaxed);
        applying.join().unwrap();
    });
    let known = known.load(Ordering::Relaxed);
    assert!(known > 100_000, "{known}");
    assert!(!flat.is_off());
    std::fs::remove_dir_all(folder).unwrap();
}

/// Three states after one another, each with another value for the same key.
fn three(name: &str) -> (Arc<Flat>, String, [Hash; 4]) {
    let folder = folder(name);
    let roots = [[0; 32], [1; 32], [2; 32], [3; 32]];
    let (flat, filling) = Flat::start(&folder, &roots[0], [5; 16]).unwrap();
    filling.add(&key(&flat, 1), &[0]).unwrap();
    flat.finish(filling).unwrap();
    (Arc::new(flat), folder, roots)
}

fn one_change(flat: &Flat, value: u8) -> Vec<Change> {
    vec![Change {
        key: key(flat, 1),
        value: Some(vec![value]),
    }]
}

/// Whoever still reads a state from before the saved one gets to know that it has gone.
#[test]
fn old_states_are_gone() {
    let (flat, folder, roots) = three("old");
    flat.add(&roots[0], &roots[1], one_change(&flat, 1));
    flat.add(&roots[1], &roots[2], one_change(&flat, 2));
    let mut reader = Asker::new(Arc::clone(&flat));
    let one = key(&flat, 1);
    assert_eq!(reader.get(&roots[1], &one), Answer::Value(vec![1]));
    flat.save(&roots[2]).unwrap();
    flat.has_saved(&roots[2]);
    flat.add(&roots[2], &roots[3], one_change(&flat, 3));
    assert_eq!(reader.get(&roots[1], &one), Answer::Unknown);
    assert_eq!(reader.get(&roots[2], &one), Answer::Value(vec![2]));
    assert_eq!(reader.get(&roots[3], &one), Answer::Value(vec![3]));
    std::fs::remove_dir_all(folder).unwrap();
}

/// Two branches take turns without a pause.
#[test]
fn branches_take_turns() {
    let (flat, folder, roots) = three("turns");
    flat.add(&roots[0], &roots[1], one_change(&flat, 1));
    flat.add(&roots[0], &roots[2], one_change(&flat, 2));
    let is_over = AtomicBool::new(false);
    std::thread::scope(|scope| {
        for i in 0..6 {
            let mut reader = Asker::new(Arc::clone(&flat));
            let (is_over, roots) = (&is_over, &roots);
            scope.spawn(move || {
                let one = key(reader.flat(), 1);
                let value = 1 + i % 2;
                while !is_over.load(Ordering::Relaxed) {
                    let answer = reader.get(&roots[value as usize], &one);
                    if answer != Answer::Unknown {
                        assert_eq!(answer, Answer::Value(vec![value]));
                    }
                }
            });
        }
        for i in 0..1_000_000 {
            assert!(flat.lead(&roots[1 + i % 2]));
        }
        is_over.store(true, Ordering::Relaxed);
    });
    std::fs::remove_dir_all(folder).unwrap();
}

/// The names of the large files in a folder.
fn large_files(folder: &str) -> Vec<String> {
    let names = std::fs::read_dir(folder).unwrap();
    let names = names.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    names.filter(|name| !name.starts_with("log-")).collect()
}

/// Whoever can't finish may have no room on the disk, and then others need it.
#[test]
fn leaves_nothing_if_it_is_not_made() {
    let folder = folder("not-made");
    let (flat, filling) = Flat::start(&folder, &[1; 32], [3; 16]).unwrap();
    filling.add(&key(&flat, 1), &[1; 40]).unwrap();
    assert!(filling.add(&key(&flat, 2), &[1; 300]).is_err());
    assert_eq!(large_files(&folder).len(), 1);
    drop(filling);
    assert!(large_files(&folder).is_empty());

    let (flat, filling) = Flat::start(&folder, &[1; 32], [3; 16]).unwrap();
    filling.add(&key(&flat, 1), &[1; 40]).unwrap();
    // The same key twice.
    filling.add(&key(&flat, 1), &[1; 40]).unwrap();
    assert!(flat.finish(filling).is_err());
    assert!(large_files(&folder).is_empty());

    let (flat, filling) = Flat::start(&folder, &[1; 32], [3; 16]).unwrap();
    filling.add(&key(&flat, 1), &[1; 40]).unwrap();
    flat.turn_off();
    assert!(flat.finish(filling).is_err());
    assert!(large_files(&folder).is_empty());
    std::fs::remove_dir_all(&folder).unwrap();
}
