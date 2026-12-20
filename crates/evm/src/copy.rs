// Copies states to new files, while others go on with the old ones.
//
// Nothing goes away on a disk, so in time most of what is there is only part of states
// that nobody needs any more. To get rid of it, several threads go through the states
// that are still needed, and copy all that they have. Newer states have come meanwhile,
// but little of them is missing, so the next rounds take less and less time.

use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use disk::{Disk, View};
use trie::{EMPTY_ROOT, TrieError, is_node, parts_below};

use crate::state::{EMPTY_CODE_HASH, other_name, parts_of};
use crate::{Hash, State};

/// How many pieces a thread collects before it writes them.
const AT_ONCE: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    /// A node of the trie with all accounts.
    Accounts,
    /// A node of some account's storage.
    Storage,
    Code,
}

#[derive(Default)]
struct Tasks {
    /// What has to be copied, with all that is below it.
    left: Vec<(Part, Hash)>,
    /// How many threads have some of it.
    busy: usize,
    problem: Option<String>,
}

#[derive(Default)]
struct Done {
    /// A bit for the number of each place, whether the node there has been copied.
    places: Vec<u64>,
    codes: BTreeSet<Hash>,
}

enum Next {
    Task(Part, Hash),
    /// Others may have some later.
    Later,
    Nothing,
}

/// New files, and what has been copied to them.
pub struct Copier {
    to: Mutex<Option<Disk>>,
    tasks: Mutex<Tasks>,
    done: Mutex<Done>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        // Another thread has died.
        Err(_) => std::process::exit(1),
    }
}

fn damaged(error: TrieError) -> String {
    format!("the state is damaged: {error:?}")
}

impl Copier {
    pub fn new(to: Disk) -> Copier {
        Copier {
            to: Mutex::new(Some(to)),
            tasks: Mutex::new(Tasks::default()),
            done: Mutex::new(Done::default()),
        }
    }

    /// Adds the state with this root to what has to be copied.
    pub fn add(&self, root: &Hash) {
        if *root != EMPTY_ROOT {
            lock(&self.tasks).left.push((Part::Accounts, *root));
        }
    }

    /// What each of several threads does, until there is nothing left to copy. Each has
    /// its own view of the old files. `end_round` says whether it has worked.
    pub fn work(&self, view: &View) {
        if let Err(problem) = self.try_work(view) {
            lock(&self.tasks).problem = Some(problem);
        }
    }

    fn try_work(&self, view: &View) -> Result<(), String> {
        let mut is_busy = false;
        let mut own = Vec::new();
        let mut found = Vec::new();
        loop {
            let (part, hash) = match own.pop() {
                Some(task) => task,
                None => {
                    self.write(&mut found)?;
                    match self.next(&mut is_busy) {
                        Next::Task(part, hash) => (part, hash),
                        Next::Later => {
                            thread::sleep(Duration::from_millis(1));
                            continue;
                        }
                        Next::Nothing => return Ok(()),
                    }
                }
            };
            if part == Part::Code {
                self.copy_code(view, &hash, &mut found)?;
            } else {
                self.copy_node(view, part, &hash, &mut own, &mut found)?;
            }
            if found.len() >= AT_ONCE {
                self.write(&mut found)?;
                if !self.share(&mut own) {
                    return Ok(());
                }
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
        if tasks.problem.is_some() {
            return Next::Nothing;
        }
        match tasks.left.pop() {
            Some((part, hash)) => {
                tasks.busy += 1;
                *is_busy = true;
                Next::Task(part, hash)
            }
            None if tasks.busy > 0 => Next::Later,
            None => Next::Nothing,
        }
    }

    /// Gives half of what a thread has to the others, if they have none. Returns false if
    /// it should stop.
    fn share(&self, own: &mut Vec<(Part, Hash)>) -> bool {
        let mut tasks = lock(&self.tasks);
        if tasks.left.is_empty() && own.len() > 1 {
            // The first ones are nearest to the root, and so have the most below them.
            let rest = own.split_off(own.len() / 2);
            tasks.left = std::mem::replace(own, rest);
        }
        tasks.problem.is_none()
    }

    fn copy_node(
        &self,
        view: &View,
        part: Part,
        hash: &Hash,
        own: &mut Vec<(Part, Hash)>,
        found: &mut Vec<(Hash, Vec<u8>)>,
    ) -> Result<(), String> {
        let place = match view.find(hash)? {
            Some(place) => place,
            None => return Err(damaged(TrieError::Missing(*hash))),
        };
        if !self.is_new(place.number(), view.numbers()) {
            return Ok(());
        }
        let raw = view.read(&place)?;
        let (hashes, values) = parts_below(&raw).map_err(damaged)?;
        found.push((*hash, raw));
        for hash in hashes.iter().rev() {
            own.push((part, *hash));
        }
        if part == Part::Storage {
            return Ok(());
        }
        for account in &values {
            let (root, code) = parts_of(account).map_err(damaged)?;
            if root != EMPTY_ROOT {
                own.push((Part::Storage, root));
            }
            if code != EMPTY_CODE_HASH {
                own.push((Part::Code, code));
            }
        }
        Ok(())
    }

    fn copy_code(
        &self,
        view: &View,
        hash: &Hash,
        found: &mut Vec<(Hash, Vec<u8>)>,
    ) -> Result<(), String> {
        if !lock(&self.done).codes.insert(*hash) {
            return Ok(());
        }
        for name in [*hash, other_name(hash)] {
            if let Some(place) = view.find(&name)? {
                let bytes = view.read(&place)?;
                let name = if is_node(&bytes) {
                    other_name(hash)
                } else {
                    *hash
                };
                found.push((name, bytes));
                return Ok(());
            }
        }
        Err(damaged(TrieError::Missing(*hash)))
    }

    /// Notes that the node at a place gets copied, and returns whether it wasn't yet.
    fn is_new(&self, number: u64, numbers: u64) -> bool {
        let mut done = lock(&self.done);
        let size = (numbers / 64) as usize + 1;
        if done.places.len() < size {
            done.places.resize(size, 0);
        }
        let word = &mut done.places[(number / 64) as usize];
        let bit = 1 << (number % 64);
        let is_new = *word & bit == 0;
        *word |= bit;
        is_new
    }

    fn write(&self, found: &mut Vec<(Hash, Vec<u8>)>) -> Result<(), String> {
        if found.is_empty() {
            return Ok(());
        }
        match lock(&self.to).as_mut() {
            Some(disk) => {
                for (hash, bytes) in found.iter() {
                    disk.add(hash, bytes)?;
                }
            }
            None => return Err(String::from("the copy is gone")),
        }
        found.clear();
        Ok(())
    }

    /// Writes all that the threads have copied. Nobody may do `work` meanwhile. Returns how
    /// many pieces there are now.
    pub fn end_round(&self) -> Result<u64, String> {
        if let Some(problem) = lock(&self.tasks).problem.take() {
            return Err(problem);
        }
        match lock(&self.to).as_mut() {
            Some(disk) => {
                disk.prepare()?;
                Ok(disk.len())
            }
            None => Err(String::from("the copy is gone")),
        }
    }

    /// Removes the new files, if they aren't in use.
    pub fn remove(&self) {
        if let Some(disk) = lock(&self.to).take() {
            disk.remove();
        }
    }
}

impl State {
    /// New files for a copy of some of the states on disk.
    pub fn start_copy(&mut self) -> Result<Copier, String> {
        match self.nodes().disk() {
            Some(disk) => Ok(Copier::new(disk.start_copy()?)),
            None => Err(String::from("there is no disk for the state")),
        }
    }

    /// Views of the disk for some threads that copy.
    pub fn views(&mut self, count: usize) -> Result<Vec<View>, String> {
        let mut views = Vec::with_capacity(count);
        if let Some(disk) = self.nodes().disk() {
            while views.len() < count {
                views.push(disk.view()?);
            }
        }
        Ok(views)
    }

    /// Goes over to a copy, which has to have the newest state on disk, and those before it
    /// that somebody may still ask for. Returns the old files, for somebody to remove. If
    /// this fails, the old ones stay in use.
    pub fn use_copy(&mut self, copier: &Copier, label: &[u8]) -> Result<Disk, String> {
        // The code of newer states may be on disk already.
        let view = self.views(1)?;
        let mut codes = Vec::new();
        for value in self.nodes().values().map_err(damaged)? {
            match parts_of(&value) {
                Ok((_, code)) if code != EMPTY_CODE_HASH => codes.push(code),
                _ => (),
            }
        }
        let mut found = Vec::new();
        for hash in &codes {
            for view in &view {
                // What isn't there is in memory, and goes to the new files later.
                if view.find(hash)?.is_some() || view.find(&other_name(hash))?.is_some() {
                    copier.copy_code(view, hash, &mut found)?;
                }
            }
        }
        copier.write(&mut found)?;
        let copy = match lock(&copier.to).take() {
            Some(copy) => copy,
            None => return Err(String::from("the copy is gone")),
        };
        self.replace_disk(copy, label)
    }
}
