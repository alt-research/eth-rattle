// States on disk, next to the same ones in memory.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use disk::Disk;
use evm::{
    Accesses, Address, Copier, EMPTY_CODE, Filler, Flat, Fork, Hash, Making, Plan, State, Ways,
    has_code, storage_of,
};
use hashes::keccak256;
use threads::Crew;
use trie::{EMPTY_ROOT, Nodes, parts_below, with_places};
use u256::U256;

struct Random(u64);

impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit
    }
}

fn address(number: u64) -> Address {
    let mut out = [7; 20];
    out[12..].copy_from_slice(&number.to_be_bytes());
    out
}

/// Changes some accounts, as a block does.
fn change(state: &mut State, random: &mut Random) -> Hash {
    for _ in 0..12 {
        let address = address(random.below(300));
        match random.below(6) {
            0 => {
                let code = vec![random.below(50) as u8; 1 + random.below(40) as usize];
                state.set_code(&address, code);
            }
            1 => {
                // An account with nothing goes away.
                state.set_balance(&address, u256::ZERO);
                state.set_nonce(&address, 0);
                state.set_code(&address, Vec::new());
                state.clear_storage(&address);
            }
            2 => state.set_balance(&address, U256::from_u64(random.below(1 << 40))),
            _ => {
                state.set_nonce(&address, 1 + random.below(1000));
                let value = U256::from_u64(random.below(3) * random.below(1 << 50));
                state.set_slot(&address, U256::from_u64(random.below(40)), value);
            }
        }
    }
    state.finish_transaction(Fork::Osaka);
    state.commit().unwrap()
}

/// Everything that can be read is the same.
fn compare(one: &mut State, other: &mut State) {
    for number in 0..300 {
        let address = address(number);
        assert_eq!(one.balance(&address), other.balance(&address));
        assert_eq!(one.nonce(&address), other.nonce(&address));
        let (place, code) = (one.code_of(&address), other.code_of(&address));
        assert_eq!(one.code(place).bytes, other.code(code).bytes);
        for slot in 0..40 {
            let slot = U256::from_u64(slot);
            assert_eq!(one.slot(&address, &slot), other.slot(&address, &slot));
        }
    }
    assert_eq!(one.problem(), None);
    assert_eq!(other.problem(), None);
}

/// Goes through a state on disk, and checks that each node is where the one above it says.
/// Returns for how many nodes that isn't known.
fn check_places(state: &mut State, root: &Hash) -> usize {
    let view = state.views(1).pop().unwrap();
    let mut unknown = 0;
    // The root itself has nothing above it.
    let mut left = vec![(*root, None, true)];
    while let Some((hash, near, is_account)) = left.pop() {
        let place = view.find_near(&hash, near.unwrap_or(0)).unwrap().unwrap();
        match near {
            Some(0) => unknown += 1,
            Some(near) => assert_eq!(place.near(), near),
            None => (),
        }
        let (hashes, values) = parts_below(&view.read(&place).unwrap()).unwrap();
        for (hash, near) in hashes {
            left.push((hash, Some(near), is_account));
        }
        for (value, near) in values {
            if is_account && storage_of(&value).unwrap() != EMPTY_ROOT {
                left.push((storage_of(&value).unwrap(), Some(near), false));
            }
        }
    }
    unknown
}

/// How many nodes of a state there are with others below them, and how many of those come right
/// after the last of these.
fn count_near(state: &mut State, root: &Hash) -> (usize, usize) {
    let view = state.views(1).pop().unwrap();
    // Where a piece starts and ends, in steps of 16 bytes. Its size and its hash come first.
    let start = |near: u64| near >> 24;
    let end = |near: u64| start(near) + (36 + (near & 0xff_ffff)).div_ceil(16);
    let (mut all, mut near_ones) = (0, 0);
    let mut left = vec![(*root, true)];
    while let Some((hash, is_account)) = left.pop() {
        let place = view.find(&hash).unwrap().unwrap();
        let (hashes, values) = parts_below(&view.read(&place).unwrap()).unwrap();
        let mut last = 0;
        for (hash, near) in hashes {
            last = last.max(end(near));
            left.push((hash, is_account));
        }
        for (value, near) in values {
            if is_account && storage_of(&value).unwrap() != EMPTY_ROOT {
                last = last.max(end(near));
                left.push((storage_of(&value).unwrap(), false));
            }
        }
        if last > 0 {
            all += 1;
            near_ones += usize::from(start(place.near()) == last);
        }
    }
    (all, near_ones)
}

/// Copies a state to new files, with some threads.
fn copy(state: &mut State, copier: &Copier, root: &Hash) {
    copier.add(root);
    let views = state.views(3);
    std::thread::scope(|scope| {
        for view in &views {
            scope.spawn(move || copier.work(view));
        }
    });
    assert!(copier.end_round().unwrap() > 0);
}

#[test]
fn disk_and_memory_agree() {
    let place = std::env::temp_dir().join(format!("eth-rattle-states-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&place);
    let folder = place.to_str().unwrap();
    let (mut memory, mut on_disk) = (State::new(), State::new());
    let (disk, label) = Disk::open(folder).unwrap();
    assert_eq!(label, None);
    on_disk.set_disk(disk);

    let mut roots = vec![EMPTY_ROOT];
    let mut random = Random(0x1234_5678_9abc_def1);
    for round in 1..=600u64 {
        // Sometimes a block comes after an older one.
        let parent = roots.len() - 1 - random.below(4).min(roots.len() as u64 - 1) as usize;
        memory.go_to(roots[parent]);
        on_disk.go_to(roots[parent]);
        let seed = random.below(u64::MAX) | 1;
        let root = change(&mut memory, &mut Random(seed));
        assert_eq!(change(&mut on_disk, &mut Random(seed)), root);
        roots.push(root);

        let recent = roots[roots.len().saturating_sub(20)..].to_vec();
        if round % 16 == 0 {
            let saved = recent[recent.len() / 2];
            on_disk.save(&saved, &saved).unwrap();
            // Until the first copy, it knows where everything is.
            let unknown = check_places(&mut on_disk, &saved);
            assert!(unknown == 0 || round > 200, "{unknown}");
            on_disk.keep(&recent).unwrap();
            for root in [saved, recent[0], recent[recent.len() - 1]] {
                memory.go_to(root);
                on_disk.go_to(root);
                compare(&mut memory, &mut on_disk);
            }
        }
        if round % 100 == 0 {
            // Starts again with only what is on disk.
            drop(std::mem::take(&mut on_disk));
            let (disk, label) = Disk::open(folder).unwrap();
            let mut saved = [0; 32];
            saved.copy_from_slice(&label.unwrap());
            on_disk = State::at_root(saved, Nodes::on(disk), Vec::new());
            if round % 200 == 0 {
                let copier = on_disk.start_copy().unwrap();
                copy(&mut on_disk, &copier, &saved);
                copier.finish(&saved).unwrap();
                on_disk.use_copy(&copier).unwrap().remove();
            }
            memory.go_to(saved);
            compare(&mut memory, &mut on_disk);
            roots = vec![saved];
        }
    }
    std::fs::remove_dir_all(&place).unwrap();
}

/// Query through the normal EVM interface with empty account caches. Keep a
/// second slot populated so that deleting the first still tests a real read.
#[test]
fn flat_and_trie_reads_across_branches() {
    let dir = std::env::temp_dir().join(format!("evm-flat-reads-{}", std::process::id()));
    let folder = dir.to_str().unwrap();
    let mut state = State::new();
    let a = address(1);
    let b = address(2);
    let key = U256::from_u64(42);
    let other = U256::from_u64(43);
    let change = |state: &mut State, value: u64| {
        state.set_nonce(&a, 1);
        state.set_nonce(&b, value);
        state.set_slot(&a, key, U256::from_u64(value));
        state.set_slot(&a, other, U256::from_u64(9));
        state.finish_transaction(Fork::Osaka);
        let root = state.commit().unwrap();
        state.publish();
        root
    };
    let read = |state: &mut State, root, value| {
        state.go_to(root);
        assert_eq!(state.exists(&b), value != 0);
        assert_eq!(state.nonce(&b), value);
        assert_eq!(state.slot(&a, &key), U256::from_u64(value));
        assert_eq!(state.slot(&a, &other), U256::from_u64(9));
        assert_eq!(state.problem(), None);
    };
    let base = change(&mut state, 1);
    let flat = state.make_flat(folder, [5; 16]).unwrap();
    let deleted = change(&mut state, 0);
    let latest = change(&mut state, 3);
    state.go_to(base);
    let branch = change(&mut state, 7);
    for (root, value) in [(base, 1), (deleted, 0), (latest, 3), (branch, 7)] {
        state.set_flat(None);
        read(&mut state, root, value);
        state.set_flat(Some(Arc::clone(&flat)));
        read(&mut state, root, value);
    }

    // The side branch is unknown until selected. Checked mode counts
    // misses separately from matching tombstones and mismatches.
    flat.check();
    read(&mut state, branch, 7);
    assert!(flat.counts()[2] > 0);
    assert!(flat.lead(&branch));
    let misses = flat.counts()[2];
    read(&mut state, branch, 7);
    assert!(flat.lead(&latest));
    read(&mut state, deleted, 0);
    read(&mut state, latest, 3);
    let [right, wrong, unknown] = flat.counts();
    assert!(right >= 12);
    assert_eq!((wrong, unknown), (0, misses));

    flat.save(&deleted).unwrap();
    flat.has_saved(&deleted);
    state.set_flat(None);
    drop(flat);
    let flat = Arc::new(Flat::open(folder, &deleted).unwrap().unwrap());
    state.set_flat(Some(Arc::clone(&flat)));
    read(&mut state, deleted, 0);
    flat.check();
    read(&mut state, deleted, 0);
    assert_eq!(flat.counts(), [4, 0, 0]);
    drop(state);
    drop(flat);
    std::fs::remove_dir_all(dir).unwrap();
}

/// A flat state beside the tries, which has to say the same.
struct Flats {
    folder: String,
    filler: Option<Filler>,
    /// How many answers were right.
    right: usize,
    /// How often it went on after a start.
    opened: usize,
}

impl Flats {
    fn new(folder: &str) -> Flats {
        Flats {
            folder: format!("{folder}-flat"),
            filler: None,
            right: 0,
            opened: 0,
        }
    }

    /// Goes on with the one in the folder after a start, or begins to make another.
    fn open(&mut self, state: &mut State, random: &mut Random) {
        self.count(state);
        self.filler = None;
        state.set_flat(None);
        let root = state.root();
        if random.below(3) > 0 {
            if let Some(flat) = Flat::open(&self.folder, &root).unwrap() {
                flat.check();
                state.set_flat(Some(Arc::new(flat)));
                self.opened += 1;
                return;
            }
        }
        let filler = Filler::new(&self.folder, &root, [random.below(200) as u8; 16]).unwrap();
        filler.flat().check();
        state.set_flat(Some(Arc::clone(filler.flat())));
        let views = state.views(3);
        std::thread::scope(|scope| {
            for view in views {
                let filler = &filler;
                scope.spawn(move || filler.work(view));
            }
        });
        // It ends later, after some blocks.
        self.filler = Some(filler);
    }

    /// Does what a client does from time to time.
    fn step(&mut self, state: &State, random: &mut Random) {
        if random.below(20) == 0 {
            if let Some(filler) = self.filler.take() {
                filler.finish().unwrap();
            }
        }
        if random.below(12) == 0 {
            state.flat().unwrap().apply().unwrap();
        }
    }

    fn count(&mut self, state: &State) {
        if let Some(flat) = state.flat() {
            let [right, wrong, _] = flat.counts();
            assert_eq!(wrong, 0);
            self.right += right;
        }
    }

    fn end(mut self, state: &State) {
        self.count(state);
        assert!(state.flat().is_some());
        assert!(self.right > 1_000_000 && self.opened > 2);
        std::fs::remove_dir_all(&self.folder).unwrap();
    }
}

/// States, each with the place of the one before it.
type States = Vec<(Hash, usize)>;

fn comes_after(states: &States, mut at: usize, first: usize) -> bool {
    while at > first {
        at = states[at].1;
    }
    at == first
}

/// Those that come after the one at a place, which is the first one then. Also returns
/// where another one is after that.
fn after(states: &States, first: usize, other: usize) -> (States, usize) {
    let mut places = BTreeMap::from([(first, 0)]);
    let mut out = vec![(states[first].0, 0)];
    for (i, (root, parent)) in states.iter().enumerate().skip(first + 1) {
        if let Some(parent) = places.get(parent).copied() {
            places.insert(i, out.len());
            out.push((*root, parent));
        }
    }
    (out, places[&other])
}

/// Adds the same block to both, after one of the last. Nobody goes back behind a state that was
/// saved.
fn add_block(states: &mut States, last_saved: usize, both: [&mut State; 2], random: &mut Random) {
    let mut parent = states.len() - 1;
    let other = parent.saturating_sub(random.below(3) as usize);
    if comes_after(states, other, last_saved) {
        parent = other;
    }
    let seed = random.below(u64::MAX) | 1;
    let roots = both.map(|state| {
        state.go_to(states[parent].0);
        state.lead_flat();
        let root = change(state, &mut Random(seed));
        state.publish();
        state.trim_new_codes();
        root
    });
    assert_eq!(roots[0], roots[1]);
    states.push((roots[0], parent));
}

/// Blocks go on while the states after some of them are copied to new files. Then all that
/// come after the first of these are still here.
#[test]
fn copies_while_there_are_new_states() {
    copies(false);
}

/// The same with a flat state.
#[test]
fn copies_with_a_flat_state() {
    copies(true);
}

fn copies(has_flat: bool) {
    let name = format!("eth-rattle-copies-{has_flat}-{}", std::process::id());
    let place = std::env::temp_dir().join(name);
    let _ = std::fs::remove_dir_all(&place);
    let folder = place.to_str().unwrap();
    let (mut memory, mut on_disk) = (State::new(), State::new());
    on_disk.set_disk(Disk::open(folder).unwrap().0);
    // Most codes have to come back from the disk again and again.
    on_disk.limit_codes(5000);
    let mut random = Random(0x9876_5432_1fed_cba1);
    let mut states = vec![(EMPTY_ROOT, 0)];
    let mut last_saved = 0;
    let mut copier = None;
    let mut sizes = Vec::new();
    let mut flats = has_flat.then(|| Flats::new(folder));
    let mut dice = Random(0x7777_1234_5678_9abd);
    if let Some(flats) = &mut flats {
        on_disk.save(&EMPTY_ROOT, &EMPTY_ROOT).unwrap();
        flats.open(&mut on_disk, &mut dice);
    }
    for round in 1..=1280u64 {
        let both = [&mut memory, &mut on_disk];
        add_block(&mut states, last_saved, both, &mut random);
        if let Some(flats) = &mut flats {
            flats.step(&on_disk, &mut dice);
        }
        if round % 16 != 0 {
            continue;
        }

        let newest = states.len() - 1;
        let mut saved = newest;
        for _ in 0..6 {
            saved = states[saved].1;
        }
        let root = states[saved].0;
        on_disk.save(&root, &root).unwrap();
        (states, last_saved) = after(&states, last_saved, saved);
        let roots: Vec<Hash> = states.iter().map(|(root, _)| *root).collect();
        on_disk.keep(&roots).unwrap();

        if round % 64 == 16 {
            copier = Some(on_disk.start_copy().unwrap());
        }
        if let Some(copier) = &copier {
            copy(&mut on_disk, copier, &root);
        }
        if round % 64 == 0 {
            let before = on_disk.nodes().disk().unwrap().len();
            let copier = copier.take().unwrap();
            // More blocks come while somebody looks at the nodes, and while the disk works.
            let nodes = on_disk.nodes().start_moving();
            for _ in 0..random.below(4) {
                let both = [&mut memory, &mut on_disk];
                add_block(&mut states, last_saved, both, &mut random);
            }
            let mut prepared = copier.prepare(nodes).unwrap();
            for _ in 0..random.below(4) {
                let both = [&mut memory, &mut on_disk];
                add_block(&mut states, last_saved, both, &mut random);
            }
            if round % 192 == 0 {
                // Some of the nodes that somebody has looked at go away.
                let roots: Vec<Hash> = states.iter().map(|(root, _)| *root).collect();
                on_disk.keep(&roots).unwrap();
            }
            copier.finish(&root).unwrap();
            if round % 128 == 0 {
                // Somebody has just read what the new files may lack.
                for number in 0..300 {
                    on_disk.code_of(&address(number));
                }
            }
            let old = on_disk.use_copy_apart(&copier, &mut prepared).unwrap();
            old.remove();
            drop(prepared);
            let disk = on_disk.nodes().disk().unwrap();
            assert!(disk.len() < before);
            sizes.push(disk.len());
            // Only what another thread was still copying isn't known.
            let unknown = check_places(&mut on_disk, &root) as u64;
            assert!(
                unknown < sizes[sizes.len() - 1] / 10,
                "{unknown}, {sizes:?}"
            );
            assert_eq!(std::fs::read_dir(&place).unwrap().count(), 3);
        }
        for at in [0, last_saved, states.len() / 2, states.len() - 1] {
            memory.go_to(states[at].0);
            on_disk.go_to(states[at].0);
            on_disk.lead_flat();
            let flat = on_disk.flat().filter(|flat| flat.is_ready());
            let before = flat.as_ref().map(|flat| flat.counts()[2]);
            compare(&mut memory, &mut on_disk);
            // It knows those since the last save.
            if at == last_saved || at == states.len() - 1 {
                assert_eq!(flat.map(|flat| flat.counts()[2]), before);
            }
        }
        // All code goes to the disk with the first state after it.
        for number in 0..300 {
            let place = on_disk.code_of(&address(number));
            let hash = on_disk.code(place).hash;
            let disk = on_disk.nodes().disk().unwrap();
            let is_there = place == EMPTY_CODE || has_code(disk, &hash).unwrap();
            // After a copy, that of newer states is in memory until the next save.
            assert!(is_there || (round % 64 == 0 && on_disk.held_code(&hash).is_some()));
        }
        if round % 128 == 0 {
            if let Some(flats) = &mut flats {
                flats.count(&on_disk);
            }
            drop(std::mem::take(&mut on_disk));
            let (disk, label) = Disk::open(folder).unwrap();
            assert_eq!(label.unwrap(), root);
            on_disk = State::at_root(root, Nodes::on(disk), Vec::new());
            if let Some(flats) = &mut flats {
                flats.open(&mut on_disk, &mut dice);
            }
            memory.go_to(root);
            compare(&mut memory, &mut on_disk);
            (states, last_saved) = (vec![(root, 0)], 0);
        }
    }
    if let Some(flats) = flats {
        flats.end(&on_disk);
    }
    // It doesn't grow for ever.
    assert!(sizes[19] < 2 * sizes[3], "{sizes:?}");
    std::fs::remove_dir_all(&place).unwrap();
}

/// One read from the disk gets most nodes together with some of those below them.
#[test]
fn copies_nodes_next_to_those_below() {
    let place = std::env::temp_dir().join(format!("eth-rattle-near-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&place);
    let mut state = State::new();
    state.set_disk(Disk::open(place.to_str().unwrap()).unwrap().0);
    let mut random = Random(0x1717_2222_3333_4445);
    let mut root = EMPTY_ROOT;
    for _ in 0..200 {
        root = change(&mut state, &mut random);
        state.save(&root, b"one").unwrap();
    }
    let copier = state.start_copy().unwrap();
    copy(&mut state, &copier, &root);
    copier.finish(b"two").unwrap();
    state.use_copy(&copier).unwrap().remove();
    assert_eq!(check_places(&mut state, &root), 0);
    let (all, near_ones) = count_near(&mut state, &root);
    // Equal nodes of two tries are only there once.
    assert!(
        all > 200 && near_ones > all * 9 / 10,
        "{near_ones} of {all}"
    );
    std::fs::remove_dir_all(&place).unwrap();
}

/// How many accounts with storage there are, and how many of those come right after it.
fn count_beside_storage(state: &mut State, root: &Hash) -> (usize, usize) {
    let view = state.views(1).pop().unwrap();
    let (mut all, mut beside) = (0, 0);
    let mut left = vec![*root];
    while let Some(hash) = left.pop() {
        let place = view.find(&hash).unwrap().unwrap();
        let (hashes, values) = parts_below(&view.read(&place).unwrap()).unwrap();
        left.extend(hashes.iter().map(|(hash, _)| *hash));
        for (value, near) in values {
            let storage = storage_of(&value).unwrap();
            if storage != EMPTY_ROOT {
                all += 1;
                let end = (near >> 24) + (36 + (near & 0xff_ffff)).div_ceil(16);
                beside += usize::from(near != 0 && end == place.near() >> 24);
                // Whatever is there, it's the right one.
                let found = view.find_near(&storage, near).unwrap().unwrap();
                assert!(near == 0 || found.near() == near);
            }
        }
    }
    (all, beside)
}

/// Many accounts have the same few slots. A copy has these for each of them, and once what is
/// larger. The next copy keeps it that way.
#[test]
fn copies_small_storage_for_each_account() {
    let place = std::env::temp_dir().join(format!("eth-rattle-same-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&place);
    let mut state = State::new();
    state.set_disk(Disk::open(place.to_str().unwrap()).unwrap().0);
    for number in 0..400u16 {
        let mut address = [7; 20];
        address[..2].copy_from_slice(&number.to_be_bytes());
        state.set_nonce(&address, 1);
        // 100 accounts have one slot, 100 two, 100 three, and 100 have 64.
        let slots = [1, 2, 3, 64][number as usize % 4];
        for slot in 0..slots {
            state.set_slot(&address, U256::from_u64(slot), U256::from_u64(slots));
        }
    }
    state.finish_transaction(Fork::Osaka);
    let root = state.commit().unwrap();
    state.save(&root, b"one").unwrap();
    assert_eq!(count_beside_storage(&mut state, &root).0, 400);
    let mut sizes = Vec::new();
    for label in [b"two", b"six"] {
        let copier = state.start_copy().unwrap();
        copy(&mut state, &copier, &root);
        copier.finish(label).unwrap();
        state.use_copy(&copier).unwrap().remove();
        let (all, beside) = count_beside_storage(&mut state, &root);
        assert_eq!(all, 400);
        assert!((300..310).contains(&beside), "{beside}");
        let pieces = std::fs::read_dir(&place).unwrap().map(|file| file.unwrap());
        let pieces = pieces.filter(|file| file.file_name().to_str().unwrap().contains("pieces"));
        sizes.push(
            pieces
                .map(|file| file.metadata().unwrap().len())
                .sum::<u64>(),
        );
    }
    // The storage with 64 slots takes about 6 kB, so 100 of them would be 600 kB.
    assert!(sizes.iter().all(|size| *size < 250_000), "{sizes:?}");
    state.go_to(root);
    assert_eq!(change(&mut state, &mut Random(1)).len(), 32);
    assert_eq!(state.problem(), None);
    std::fs::remove_dir_all(&place).unwrap();
}

/// A copy that fails leaves everything as it was.
#[test]
fn copies_that_fail() {
    let place = std::env::temp_dir().join(format!("eth-rattle-failed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&place);
    let mut state = State::new();
    state.set_disk(Disk::open(place.to_str().unwrap()).unwrap().0);
    let mut random = Random(0x1111_2222_3333_4445);
    let first = change(&mut state, &mut random);
    state.save(&first, b"one").unwrap();
    let second = change(&mut state, &mut random);
    let copier = state.start_copy().unwrap();
    // This one isn't on disk.
    copier.add(&second);
    copier.work(&state.views(1)[0]);
    assert!(copier.end_round().is_err());
    copier.remove();
    assert!(copier.finish(b"two").is_err());
    assert!(state.use_copy(&copier).is_err());
    assert_eq!(std::fs::read_dir(&place).unwrap().count(), 3);
    state.save(&second, b"two").unwrap();
    let copier = state.start_copy().unwrap();
    copy(&mut state, &copier, &second);
    copier.finish(b"three").unwrap();
    state.use_copy(&copier).unwrap().remove();
    state.go_to(second);
    assert_eq!(change(&mut state, &mut Random(1)).len(), 32);
    assert_eq!(state.problem(), None);
    std::fs::remove_dir_all(&place).unwrap();
}

/// Anyone can make a contract whose code is a node of a trie. The disk must not take the
/// code for that node, with all that is below it.
#[test]
fn code_that_is_also_a_node() {
    let place = std::env::temp_dir().join(format!("eth-rattle-twins-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&place);
    let folder = place.to_str().unwrap();
    let slots = |state: &mut State| {
        state.set_nonce(&address(1), 1);
        for slot in 1..40 {
            state.set_slot(
                &address(1),
                U256::from_u64(slot),
                U256::from_u64(slot << 40),
            );
        }
        state.finish_transaction(Fork::Osaka);
        state.commit().unwrap()
    };
    // Somebody works out the root of some storage first.
    let mut other = State::new();
    slots(&mut other);
    let (root, _) = other.prove_account(&address(1)).unwrap();
    let twin = other.prove_slot(&root, &u256::ZERO).unwrap()[0].clone();

    let mut state = State::new();
    state.set_disk(Disk::open(folder).unwrap().0);
    state.set_code(&address(2), twin.clone());
    // Code can also look like a node on disk, with places after it.
    let count = parts_below(&twin).unwrap().0.len();
    let placed = with_places(&twin, &vec![1 << 24 | 40; count]);
    assert_eq!(placed.len(), twin.len() + 8 * count);
    state.set_code(&address(3), placed.clone());
    state.finish_transaction(Fork::Osaka);
    let first = state.commit().unwrap();
    state.save(&first, b"one").unwrap();
    let second = slots(&mut state);
    state.save(&second, b"two").unwrap();
    for round in 0..2 {
        drop(std::mem::take(&mut state));
        let (disk, _) = Disk::open(folder).unwrap();
        state = State::at_root(second, Nodes::on(disk), Vec::new());
        for slot in 1..40 {
            let found = state.slot(&address(1), &U256::from_u64(slot));
            assert_eq!(found, U256::from_u64(slot << 40));
        }
        let code = state.code_of(&address(2));
        assert_eq!(state.code(code).bytes, twin);
        assert_eq!(state.find_code(&keccak256(&twin)), Some(twin.clone()));
        let code = state.code_of(&address(3));
        assert_eq!(state.code(code).bytes, placed);
        assert_eq!(state.find_code(&keccak256(&placed)), Some(placed.clone()));
        assert_eq!(state.problem(), None);
        if round == 0 {
            let copier = state.start_copy().unwrap();
            copy(&mut state, &copier, &second);
            copier.finish(b"three").unwrap();
            state.use_copy(&copier).unwrap().remove();
        }
    }
    std::fs::remove_dir_all(&place).unwrap();
}

/// What somebody has read ahead is the same as on the disk, and only for the state that they
/// have read. A witness needs the nodes nevertheless.
#[test]
fn reads_ahead() {
    let place = std::env::temp_dir().join(format!("state-ahead-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&place);
    let (key, value) = (U256::from_u64(5), U256::from_u64(77));
    let mut state = State::new();
    state.set_disk(Disk::open(place.to_str().unwrap()).unwrap().0);
    for number in 1..100 {
        let slots = BTreeMap::from([(key, value)]);
        state.insert_account([number; 20], 1, U256::from_u64(1000), vec![number], slots);
    }
    let root = state.commit().unwrap();
    state.save(&root, b"1").unwrap();

    // The values aren't those on the disk, so it shows where they are from.
    let mut list = Accesses::default();
    for number in [7, 8] {
        let touched = list.accounts.entry([number; 20]).or_default();
        touched.slots.insert(key, Vec::new());
    }
    let mut other = State::new();
    let slots = BTreeMap::from([(key, U256::from_u64(78))]);
    other.insert_account([7; 20], 1, U256::from_u64(2000), vec![7], slots);
    other.commit().unwrap();
    let plan = Arc::new(Plan::new(&list, &mut state));
    let mut reader = other.lead(&plan).unwrap().follow();
    reader.read_ahead(0).unwrap();
    state.use_ahead(&plan);
    assert_eq!(state.balance(&[7; 20]), U256::from_u64(2000));
    assert_eq!(state.slot(&[7; 20], &key), U256::from_u64(78));
    // Nobody has read this one, although the list has it.
    assert_eq!(state.balance(&[8; 20]), U256::from_u64(1000));
    assert_eq!(state.slot(&[8; 20], &key), value);

    state.go_to(root);
    state.start_trial();
    state.start_witness();
    assert_eq!(state.balance(&[7; 20]), U256::from_u64(1000));
    assert_eq!(state.slot(&[7; 20], &key), value);
    assert!(state.take_witness().unwrap().nodes.len() > 2);
    state.end_trial(root);

    // The state after another block.
    assert_eq!(state.balance(&[7; 20]), U256::from_u64(2000));
    state.go_to(root);
    state.set_balance(&[9; 20], U256::from_u64(5));
    state.commit().unwrap();
    assert_eq!(state.balance(&[7; 20]), U256::from_u64(1000));
    assert_eq!(state.slot(&[7; 20], &key), value);
    let _ = std::fs::remove_dir_all(&place);
}

/// Whatever a block changes, the ways to it are known before the block ends.
#[test]
fn knows_the_ways_to_all_changes() {
    let place = std::env::temp_dir().join(format!("state-ways-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&place);
    let (mut before, mut state) = (State::new(), State::new());
    state.set_disk(Disk::open(place.to_str().unwrap()).unwrap().0);
    let mut random = Random(0x1357_9bdf_0246_8ace);
    let (mut accounts, mut slots) = (0, 0);
    for round in 0..200 {
        let ways = Arc::new(Ways::new());
        state.ways = Some(Arc::clone(&ways));
        let mut own = state.share().unwrap();
        // Some of what a block does, other threads have done before.
        own.ways = state.ways.clone();
        let walkers = [own.walker(), own.walker()];
        let seed = random.below(u64::MAX) | 1;
        let root = std::thread::scope(|scope| {
            for walker in walkers {
                let ways = &ways;
                scope.spawn(move || walker.work(ways));
            }
            let root = change(&mut own, &mut Random(seed));
            if round % 2 == 0 {
                state.end_walks();
                assert!(ways.is_quiet());
            }
            ways.end(true);
            root
        });
        assert_eq!(ways.next(), None);
        state.end_ways();

        // All again, with nobody who takes them.
        let ways = Arc::new(Ways::new());
        state.ways = Some(Arc::clone(&ways));
        assert_eq!(change(&mut state, &mut Random(seed)), root);
        ways.end(true);
        let mut all = BTreeSet::new();
        while let Some(way) = ways.next() {
            assert!(all.insert(way));
        }
        state.end_ways();
        for number in 0..300 {
            let address = address(number);
            let [old, new] = [&mut before, &mut state].map(|state| {
                let root = state.prove_account(&address).unwrap().0;
                let code = state.code_of(&address);
                let code = state.code(code).hash;
                (root, state.nonce(&address), state.balance(&address), code)
            });
            if old != new {
                assert!(all.contains(&(address, None)));
                accounts += 1;
            }
            for slot in 0..40 {
                let slot = U256::from_u64(slot);
                let values = [&mut before, &mut state].map(|state| state.slot(&address, &slot));
                if values[0] != values[1] && old.0 != EMPTY_ROOT && new.0 != EMPTY_ROOT {
                    assert!(all.contains(&(address, Some(slot))));
                    slots += 1;
                }
            }
        }
        assert_eq!(change(&mut before, &mut Random(seed)), root);
        if round % 10 == 0 {
            state.save(&root, b"1").unwrap();
        }
    }
    assert!(accounts > 1000 && slots > 200, "{accounts} {slots}");

    // Whoever needs the root goes them alone if no other thread has begun.
    let ways = Arc::new(Ways::new());
    state.ways = Some(Arc::clone(&ways));
    change(&mut state, &mut random);
    assert!(!ways.is_quiet());
    state.end_walks();
    assert!(ways.is_quiet() && ways.next().is_none());

    // Nobody goes them if the block was invalid.
    let ways = Arc::new(Ways::new());
    state.ways = Some(Arc::clone(&ways));
    change(&mut state, &mut random);
    ways.end(false);
    assert_eq!(ways.next(), None);
    std::fs::remove_dir_all(&place).unwrap();
}

/// The state made from a block's list is the one that the block leaves.
#[test]
fn makes_the_state_early() {
    let place = std::env::temp_dir().join(format!("state-early-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&place);
    let number = U256::from_u64;
    let mut state = State::new();
    state.set_disk(Disk::open(place.to_str().unwrap()).unwrap().0);
    for name in 1..100 {
        let slots = BTreeMap::from([(number(5), number(77)), (number(6), number(78))]);
        state.insert_account([name; 20], 1, number(1000), vec![name], slots);
    }
    let before = state.commit().unwrap();
    state.save(&before, b"1").unwrap();

    // One account gets less, one other slots, one is new with code, and one is only read.
    let mut list = Accesses::default();
    list.accounts.entry([1; 20]).or_default().balances = vec![(1, number(900)), (2, number(800))];
    let touched = list.accounts.entry([2; 20]).or_default();
    touched.slots.insert(number(5), vec![(1, number(0))]);
    touched.slots.insert(number(6), Vec::new());
    touched.slots.insert(number(7), vec![(2, number(79))]);
    let touched = list.accounts.entry([200; 20]).or_default();
    touched.nonces = vec![(2, 1)];
    touched.codes = vec![(2, vec![1, 2, 3])];
    touched.slots.insert(number(1), vec![(2, number(3))]);
    list.accounts.entry([3; 20]).or_default();
    // Nobody has read anything for it yet.
    let plan = Arc::new(Plan::new(&list, &mut state));
    let list = Arc::new(list);
    let make = |state: &State| {
        let lead = Arc::new(state.lead(&plan).unwrap());
        let making = Arc::new(Making::new(&list, &plan, &lead));
        let made = Crew::new().share_out(Arc::clone(&making), making.pieces(), 4);
        making.end();
        (making, made)
    };
    let (making, made) = make(&state);
    assert_eq!(state.root(), before);

    let change = |state: &mut State| {
        state.set_balance(&[1; 20], number(800));
        state.set_slot(&[2; 20], number(5), number(0));
        state.set_slot(&[2; 20], number(7), number(79));
        state.set_nonce(&[200; 20], 1);
        state.set_code(&[200; 20], vec![1, 2, 3]);
        state.set_slot(&[200; 20], number(1), number(3));
        state.finish_transaction(Fork::Amsterdam);
    };
    change(&mut state);
    let after = state.commit().unwrap();
    assert_eq!(state.join(&making, made).unwrap(), after);
    // Without that, the list alone is enough.
    state.go_to(before);
    assert_eq!(state.commit_list(&list, &plan, None).unwrap(), after);

    // Another state takes it, and then has all of it, also on the disk.
    drop(state);
    let disk = Disk::open(place.to_str().unwrap()).unwrap().0;
    let mut state = State::at_root(before, Nodes::on(disk), Vec::new());
    let (making, made) = make(&state);
    let root = state.join(&making, made);
    assert_eq!(state.commit_list(&list, &plan, root).unwrap(), after);
    let commit = state.last_commit().unwrap();
    assert_eq!((commit.before, commit.after), (before, after));
    assert_eq!(commit.accounts, vec![[1; 20], [2; 20], [3; 20], [200; 20]]);
    state.save(&after, b"2").unwrap();
    drop(state);
    let disk = Disk::open(place.to_str().unwrap()).unwrap().0;
    let mut state = State::at_root(after, Nodes::on(disk), Vec::new());
    assert_eq!(state.balance(&[1; 20]), number(800));
    assert_eq!(state.slot(&[2; 20], &number(5)), number(0));
    assert_eq!(state.slot(&[2; 20], &number(6)), number(78));
    assert_eq!(state.slot(&[2; 20], &number(7)), number(79));
    assert_eq!(state.slot(&[200; 20], &number(1)), number(3));
    let code = state.code_of(&[200; 20]);
    assert_eq!(state.code(code).bytes, vec![1, 2, 3]);
    assert_eq!(state.balance(&[3; 20]), number(1000));
    let _ = std::fs::remove_dir_all(&place);
}

/// Many threads make the same state from a list as one thread does, whatever changes: a little
/// or most of large storage, all of small storage, and accounts that come and go.
#[test]
fn makes_states_early() {
    let number = U256::from_u64;
    let mut seed = 0x1357_9bdf_0246_8aceu64;
    let mut next = |most: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % most
    };
    let crew = Crew::new();
    let mut early = 0;
    for run in 0..40 {
        let mut state = State::new();
        let accounts = [1, 3, 30, 120][run % 4];
        for name in 0..accounts {
            let mut slots = BTreeMap::new();
            for key in 0..[0, 2, 20, 700][next(4) as usize] {
                slots.insert(number(key), number(key + 100));
            }
            state.insert_account([name; 20], 1, number(1000), vec![name], slots);
        }
        let before = state.commit().unwrap();
        let mut list = Accesses::default();
        for name in 0..=accounts {
            let touched = list.accounts.entry([name; 20]).or_default();
            if next(3) > 0 {
                touched.balances = vec![(1, number(next(3))), (4, number(next(3)))];
            }
            if name == accounts || next(9) == 0 {
                touched.nonces = vec![(2, 2 + next(3))];
                touched.codes = vec![(2, vec![1, 2, name])];
            }
            for _ in 0..[0, 1, 5, 40, 300][next(5) as usize] {
                let changes = match next(3) {
                    0 => Vec::new(),
                    1 => vec![(1, number(0))],
                    _ => vec![(1, number(next(9))), (3, number(next(9)))],
                };
                touched.slots.insert(number(next(1000)), changes);
            }
        }
        let list = Arc::new(list);
        let plan = Arc::new(Plan::new(&list, &mut state));
        let after = state.commit_list(&list, &plan, None).unwrap();
        state.go_to(before);
        for threads in [1, 2, 9] {
            let lead = Arc::new(state.lead(&plan).unwrap());
            let making = Arc::new(Making::new(&list, &plan, &lead));
            let made = crew.share_out(Arc::clone(&making), making.pieces(), threads);
            making.end();
            drop(lead);
            // It may give up if only one part of a trie is left.
            if let Some(root) = state.join(&making, made) {
                assert_eq!(root, after);
                early += 1;
            }
        }
        // Nobody needs the rest of this one.
        let lead = Arc::new(state.lead(&plan).unwrap());
        let making = Arc::new(Making::new(&list, &plan, &lead));
        let begun = crew.begin(Arc::clone(&making), making.pieces(), 5);
        making.stop();
        begun.end();
        assert!(making.pieces() > 16 || accounts == 0);
    }
    assert!(early > 100, "{early}");
}

/// Several threads commit the same as one, also to a flat state, if a block changes hundreds of
/// accounts, some of which go or lose their storage.
#[test]
fn commits_with_others() {
    let place = std::env::temp_dir().join(format!("state-crew-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&place);
    let number = U256::from_u64;
    let mut seed = 0x0246_8ace_1357_9bdfu64;
    let mut next = |most: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % most
    };
    let mut alone = State::new();
    let mut helped = State::new();
    let [disk, flat] = ["disk", "flat"].map(|name| place.join(name));
    helped.set_disk(Disk::open(disk.to_str().unwrap()).unwrap().0);
    helped.save(&alone.root(), b"1").unwrap();
    helped.make_flat(flat.to_str().unwrap(), [7; 16]).unwrap();
    let crew = Arc::new(Crew::new());
    helped.set_crew(&crew);
    for round in 0..24u64 {
        let accounts = [250, 23, 24, 25, 100, 1][round as usize % 6];
        for _ in 0..accounts {
            let address = address(next(250));
            let (what, balance) = (next(12), number(1 + next(1000)));
            let first = next(300);
            let slots: Vec<(U256, U256)> = (0..[0, 1, 9, 60][next(4) as usize])
                .map(|key| (number(first + key), number(next(5))))
                .collect();
            for state in [&mut alone, &mut helped] {
                state.set_balance(&address, balance);
                if what == 0 {
                    state.clear_storage(&address);
                }
                for (key, value) in &slots {
                    state.set_slot(&address, *key, *value);
                }
                if what == 1 {
                    state.clear_storage(&address);
                }
            }
        }
        for state in [&mut alone, &mut helped] {
            state.finish_transaction(Fork::Prague);
        }
        let root = alone.commit().unwrap();
        assert_eq!(helped.commit(), Ok(root), "round {round}");
        if round % 3 == 0 {
            helped.save(&root, b"2").unwrap();
        }
        for index in 0..250 {
            let address = address(index);
            assert_eq!(helped.balance(&address), alone.balance(&address));
            for key in (0..360).step_by(7) {
                let key = number(key + index % 7);
                assert_eq!(helped.slot(&address, &key), alone.slot(&address, &key));
            }
        }
    }
    drop(helped);
    let _ = std::fs::remove_dir_all(&place);
}

/// Threads that go by a plan find what is on the disk, whether somebody has read it for them
/// or not, and what they read is there for the others.
#[test]
fn reads_for_all_threads() {
    let place = std::env::temp_dir().join(format!("state-plan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&place);
    let number = U256::from_u64;
    let mut state = State::new();
    state.set_disk(Disk::open(place.to_str().unwrap()).unwrap().0);
    for name in 1..100 {
        let mut slots = BTreeMap::new();
        for key in 0..40 {
            slots.insert(number(key), number(key + 100));
        }
        state.insert_account([name; 20], 1, number(1000), vec![name, name], slots);
    }
    // This one has nothing but ether and a slot, so it can go away without a word.
    let slots = BTreeMap::from([(number(1), number(1))]);
    state.insert_account([100; 20], 0, number(0), Vec::new(), slots);
    let root = state.commit().unwrap();
    state.save(&root, b"1").unwrap();
    drop(state);

    let mut list = Accesses::default();
    let touched = list.accounts.entry([1; 20]).or_default();
    for key in 0..40 {
        touched.slots.insert(number(key), Vec::new());
    }
    touched.slots.insert(number(50), Vec::new());
    touched.slots.insert(number(3), vec![(2, number(7))]);
    touched.balances = vec![(2, number(5))];
    list.accounts.entry([2; 20]).or_default();
    list.accounts.entry([200; 20]).or_default();

    for reads_first in [false, true] {
        let disk = Disk::open(place.to_str().unwrap()).unwrap().0;
        let mut state = State::at_root(root, Nodes::on(disk), Vec::new());
        let plan = Arc::new(Plan::new(&list, &mut state));
        let pieces = plan.pieces();
        assert_eq!(pieces, 5);
        if reads_first {
            // The last piece first, which lacks its account then.
            let mut reader = state.lead(&plan).unwrap().follow();
            for piece in (0..pieces).rev() {
                reader.read_ahead(piece).unwrap();
            }
        }
        for part in [1, 3] {
            let mut own = state.lead(&plan).unwrap().follow();
            own.start_part(part);
            let is_later = part == 3;
            assert_eq!(
                own.balance(&[1; 20]),
                number(if is_later { 5 } else { 1000 })
            );
            assert_eq!(
                own.slot(&[1; 20], &number(3)),
                number(if is_later { 7 } else { 103 })
            );
            assert_eq!(own.slot(&[1; 20], &number(39)), number(139));
            assert_eq!(own.slot(&[1; 20], &number(50)), number(0));
            let code = own.code_of(&[1; 20]);
            assert_eq!(own.code(code).bytes, vec![1, 1]);
            assert!(!own.exists(&[200; 20]));
            assert!(!own.is_off_plan());
            assert!(own.problem().is_none());
            // The list doesn't have this slot, nor this account.
            assert_eq!(own.slot(&[2; 20], &number(4)), number(104));
            assert!(own.is_off_plan());
            own.start_part(part);
            assert_eq!(own.balance(&[3; 20]), number(1000));
            assert!(own.is_off_plan());
        }
        assert!(!plan.is_unusual());
        let mut codes = Vec::new();
        for code in plan.take_loaded() {
            codes.push(code.bytes.clone());
        }
        codes.sort();
        let both = vec![vec![1, 1], vec![2, 2]];
        assert_eq!(codes, if reads_first { both } else { vec![vec![1, 1]] });

        // The state has read nothing itself, but finds what the others have.
        state.use_ahead(&plan);
        assert_eq!(state.balance(&[1; 20]), number(1000));
        assert_eq!(state.slot(&[1; 20], &number(3)), number(103));

        list.accounts.entry([100; 20]).or_default();
        let plan = Arc::new(Plan::new(&list, &mut state));
        let mut own = state.lead(&plan).unwrap().follow();
        own.start_part(1);
        assert!(!plan.is_unusual());
        own.balance(&[100; 20]);
        assert!(plan.is_unusual());
        list.accounts.remove(&[100; 20]);
    }
    let _ = std::fs::remove_dir_all(&place);
}

/// The new files contain neither contract. One is referenced by a
/// branch in memory at prepare time and one by a later branch. A
/// reader of the old files outlives unlink and a second open.
#[test]
fn a_reader_survives_copy_and_reopen() {
    let dir = std::env::temp_dir().join(format!("copy-readers-{}", std::process::id()));
    let folder = dir.to_str().unwrap();
    let mut state = State::new();
    state.set_disk(Disk::open(folder).unwrap().0);
    state.limit_codes(0);
    let codes = [vec![0x60, 0x11, 0x00], vec![0x60, 0x22, 0x00]];
    let hashes = codes.each_ref().map(|bytes| keccak256(bytes));
    let mut previous = Vec::new();
    for (i, code) in codes.iter().enumerate() {
        state.go_to(EMPTY_ROOT);
        state.set_code(&address(i as u64), code.clone());
        state.finish_transaction(Fork::Osaka);
        let root = state.commit().unwrap();
        state.save(&root, b"before").unwrap();
        previous.push(root);
        assert!(state.held_code(&hashes[i]).is_none());
    }
    state.go_to(EMPTY_ROOT);
    state.set_nonce(&address(9), 1);
    state.finish_transaction(Fork::Osaka);
    let base = state.commit().unwrap();
    state.save(&base, b"base").unwrap();
    let reader = state.views(1).pop().unwrap();
    let copier = state.start_copy().unwrap();
    copy(&mut state, &copier, &base);
    let change = |state: &mut State, i: usize| {
        state.go_to(previous[i]);
        state.set_nonce(&address(i as u64), 2);
        state.finish_transaction(Fork::Osaka);
        state.commit().unwrap()
    };
    let first = change(&mut state, 0);
    let mut prepared = copier.prepare(state.nodes().start_moving()).unwrap();
    let second = change(&mut state, 1);
    for hash in &hashes {
        assert!(state.held_code(hash).is_none());
    }
    copier.finish(b"copied").unwrap();
    state
        .use_copy_apart(&copier, &mut prepared)
        .unwrap()
        .remove();
    let current = state.views(1).pop().unwrap();
    for hash in &hashes {
        assert!(current.get(hash).unwrap().is_none());
    }
    drop(state.start_save(&second).unwrap());
    assert!(state.end_save(Err(String::from("interrupted"))).is_err());
    for (i, root) in [first, second].into_iter().enumerate() {
        state.go_to(root);
        state.trim_new_codes();
        assert_eq!(state.held_code(&hashes[i]).unwrap().bytes, codes[i]);
        let index = state.code_of(&address(i as u64));
        assert_eq!(state.code(index).bytes, codes[i]);
    }
    state.save(&second, b"after").unwrap();
    drop(state);
    let (disk, label) = Disk::open(folder).unwrap();
    assert_eq!(label.unwrap(), b"after");
    let mut reopened = State::at_root(second, Nodes::on(disk), Vec::new());
    for (i, hash) in hashes.iter().enumerate() {
        assert_eq!(reader.get(hash).unwrap().unwrap(), codes[i]);
        assert_eq!(reopened.find_code(hash).unwrap(), codes[i]);
    }
    let index = reopened.code_of(&address(1));
    assert_eq!(reopened.code(index).bytes, codes[1]);
    assert_eq!(reopened.problem(), None);
    std::fs::remove_dir_all(&dir).unwrap();
}
