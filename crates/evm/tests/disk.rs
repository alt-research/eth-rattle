// States on disk, next to the same ones in memory.

use disk::Disk;
use evm::{Address, Fork, Hash, State};
use trie::{EMPTY_ROOT, Nodes};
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
                on_disk.compact(&saved, &saved).unwrap();
            }
            memory.go_to(saved);
            compare(&mut memory, &mut on_disk);
            roots = vec![saved];
        }
    }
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
        assert_eq!(state.problem(), None);
        if round == 0 {
            state.compact(&second, b"three").unwrap();
        }
    }
    std::fs::remove_dir_all(&place).unwrap();
}
