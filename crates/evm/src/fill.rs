// Makes a flat state from the tries of a saved state, with any number of threads. For a large
// state this takes hours, and others go on meanwhile.

use std::cell::Cell;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use disk::View;
use flat::{Filling, Flat};
use rlp::Reader;
use threads::AtEnd;
use trie::{EMPTY_ROOT, Nodes, TrieError, Walk};

use crate::Hash;
use crate::flats::{encode_account, encode_slot};
use crate::state::decode_account;

/// After how many values a thread looks whether others have nothing to do.
const AT_ONCE: usize = 1024;

/// Some entries of a trie: accounts, or the slots of the account with this hash.
struct Task {
    account: Option<Hash>,
    walk: Walk,
}

struct Tasks {
    left: Vec<Task>,
    /// How many threads have some.
    busy: usize,
    problem: Option<String>,
    /// How many values there were so far.
    count: u64,
}

enum Next {
    Task(Task),
    /// Others may have some later.
    Later,
    Nothing,
}

pub struct Filler {
    flat: Arc<Flat>,
    filling: Filling,
    tasks: Mutex<Tasks>,
}

fn lock(tasks: &Mutex<Tasks>) -> MutexGuard<'_, Tasks> {
    match tasks.lock() {
        Ok(guard) => guard,
        // Another thread has died.
        Err(_) => std::process::exit(1),
    }
}

fn damaged(error: TrieError) -> String {
    format!("the state is damaged: {error:?}")
}

fn to_hash(key: &[u8]) -> Hash {
    let mut hash = [0; 32];
    hash.copy_from_slice(key);
    hash
}

impl Filler {
    /// Begins with the state that has this root. The flat state can follow the blocks after it
    /// from now on. The secret has to be random.
    pub fn new(folder: &str, root: &Hash, secret: [u8; 16]) -> Result<Filler, String> {
        let (flat, filling) = Flat::start(folder, root, secret)?;
        let mut left = Vec::new();
        if *root != EMPTY_ROOT {
            left.push(Task {
                account: None,
                walk: Walk::new(root, &[0; 32]),
            });
        }
        Ok(Filler {
            flat: Arc::new(flat),
            filling,
            tasks: Mutex::new(Tasks {
                left,
                busy: 0,
                problem: None,
                count: 0,
            }),
        })
    }

    pub fn flat(&self) -> &Arc<Flat> {
        &self.flat
    }

    /// How many values there were so far.
    pub fn count(&self) -> u64 {
        lock(&self.tasks).count
    }

    /// What each of several threads does, until there is nothing left. Each has its own view of
    /// the disk with the state. `finish` says whether it has worked.
    pub fn work(&self, view: View) {
        self.work_on(&Nodes::seen(view));
    }

    /// The same with nodes that may be in memory.
    pub fn work_on(&self, nodes: &Nodes) {
        let has_ended = Cell::new(false);
        // Otherwise the others would wait for what this one has.
        let _over = AtEnd(|| {
            if !has_ended.get() {
                lock(&self.tasks).problem = Some(String::from("a thread has died"));
            }
        });
        if let Err(problem) = self.try_work(nodes) {
            lock(&self.tasks).problem = Some(problem);
        }
        has_ended.set(true);
    }

    fn try_work(&self, nodes: &Nodes) -> Result<(), String> {
        let mut is_busy = false;
        loop {
            match self.next(&mut is_busy) {
                Next::Task(task) => {
                    if !self.run(task, nodes)? {
                        return Ok(());
                    }
                }
                Next::Later => thread::sleep(Duration::from_millis(1)),
                Next::Nothing => return Ok(()),
            }
        }
    }

    /// A task from the others, when a thread has none left.
    fn next(&self, is_busy: &mut bool) -> Next {
        let mut tasks = lock(&self.tasks);
        if *is_busy {
            tasks.busy -= 1;
            *is_busy = false;
        }
        if tasks.problem.is_some() || self.flat.is_off() {
            return Next::Nothing;
        }
        match tasks.left.pop() {
            Some(task) => {
                tasks.busy += 1;
                *is_busy = true;
                Next::Task(task)
            }
            None if tasks.busy > 0 => Next::Later,
            None => Next::Nothing,
        }
    }

    /// Does a task, except for what others take of it. Returns false if all have to stop.
    fn run(&self, task: Task, nodes: &Nodes) -> Result<bool, String> {
        let mut own = vec![task];
        let mut count = 0;
        while let Some(task) = own.last_mut() {
            let account = task.account;
            let Some((key, value, near)) = task.walk.next_near(nodes).map_err(damaged)? else {
                own.pop();
                continue;
            };
            let hash = to_hash(&key);
            if let Some(account) = account {
                let value = Reader::new(&value).u256();
                let value = value.map_err(|error| damaged(error.into()))?;
                if let Some(value) = encode_slot(&value) {
                    self.filling.add(&self.flat.slot(&account, &hash), &value)?;
                }
            } else {
                let account = decode_account(&value).map_err(damaged)?;
                let value = encode_account(&account);
                self.filling.add(&self.flat.account(&hash), &value)?;
                if account.storage_root != EMPTY_ROOT {
                    own.push(Task {
                        account: Some(hash),
                        walk: Walk::below(&account.storage_root, near),
                    });
                }
            }
            count += 1;
            if count == AT_ONCE {
                if !self.share(&mut own, count) {
                    return Ok(false);
                }
                count = 0;
            }
        }
        lock(&self.tasks).count += count as u64;
        Ok(true)
    }

    /// Gives a part of what a thread has to the others, if they have nothing. Returns false if
    /// all have to stop.
    fn share(&self, own: &mut Vec<Task>, count: usize) -> bool {
        let mut tasks = lock(&self.tasks);
        tasks.count += count as u64;
        if tasks.left.is_empty() {
            if own.len() > 1 {
                // The accounts, which have the most after them.
                tasks.left.push(own.remove(0));
            } else if let Some(task) = own.last_mut() {
                if let Some(walk) = task.walk.split() {
                    tasks.left.push(Task {
                        account: task.account,
                        walk,
                    });
                }
            }
        }
        tasks.problem.is_none() && !self.flat.is_off()
    }

    /// Ends this after all threads have ended. From then on the flat state has answers.
    pub fn finish(self) -> Result<(), String> {
        let mut tasks = lock(&self.tasks);
        if let Some(problem) = tasks.problem.take() {
            return Err(problem);
        }
        if tasks.busy > 0 || !tasks.left.is_empty() {
            return Err(String::from("nobody has read all of the state"));
        }
        drop(tasks);
        if self.flat.is_off() {
            return Err(String::from("the flat state is off"));
        }
        self.flat.finish(self.filling)
    }
}
