// Copies states to new files, while others go on with the old ones.
//
// Nothing goes away on a disk, so in time most of what is there is only part of states
// that nobody needs any more. To get rid of it, several threads go through the states
// that are still needed, and copy all that they have. Newer states have come meanwhile,
// but little of them is missing, so the next rounds take less and less time.
//
// A node goes to the new files after all nodes below it, since it says where they are.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use disk::{Disk, View};
use threads::AtEnd;
use trie::{EMPTY_ROOT, Moved, Moving, TrieError, is_node, parts_below};
use trie::{with_places, without_places};

use crate::state::{Code, EMPTY_CODE_HASH, other_name, parts_of};
use crate::{Hash, State};

/// How many pieces a thread collects before it writes them, with those that only waited for them.
/// They are near each other in the tries, so whoever goes through these later finds much of what
/// they need in one place.
const AT_ONCE: usize = 1 << 13;
/// How many levels of the accounts one thread copies before the others start.
const TOP_LEVELS: usize = 3;
/// How many nodes may be right below the first one of an account's storage that is copied again,
/// since another account has the same. With more of them, there is probably a lot below these.
const MOST_AGAIN: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    /// A node of the trie with all accounts.
    Accounts,
    /// A node of some account's storage.
    Storage,
    Code,
}

/// A node that waits for those below it, each of which has it until it is done.
struct Above {
    hash: Hash,
    raw: Vec<u8>,
    /// Where those below it are in the new files, or zero if nobody can say.
    places: Mutex<Vec<u64>>,
    spot: Option<Spot>,
    is_again: bool,
}

/// Which one a node is of those below another.
struct Spot {
    above: Arc<Above>,
    index: usize,
}

struct Task {
    part: Part,
    /// How many nodes of the same trie are above it, if it is one of some account's storage.
    depth: usize,
    hash: Hash,
    /// Where it was once in the old files, or zero.
    near: u64,
    spot: Option<Spot>,
}

/// What can go to the new files.
struct Found {
    hash: Hash,
    bytes: Vec<u8>,
    spot: Option<Spot>,
    /// Whether the new files have it already, or will have it from another thread.
    is_again: bool,
}

#[derive(Default)]
struct Tasks {
    /// What has to be copied, with all that is below it.
    left: Vec<Task>,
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
    Task(Task),
    /// Others may have some later.
    Later,
    Nothing,
}

/// What `State::use_copy_apart` needs to know of the nodes in memory. After that, this has old
/// ones, and it takes a while to let go of them.
pub struct Prepared {
    nodes: Moved,
    /// The code that accounts in them have and the copy hasn't.
    codes: BTreeSet<Hash>,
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

/// Tells the node above where one is. If that was the last one, it can go to the new files too.
fn finish(spot: Spot, place: u64, found: &mut Vec<Found>) {
    lock(&spot.above.places)[spot.index] = place;
    // The last one to let go of it gets it.
    if let Some(above) = Arc::into_inner(spot.above) {
        let places = match above.places.into_inner() {
            Ok(places) => places,
            Err(_) => std::process::exit(1),
        };
        found.push(Found {
            hash: above.hash,
            bytes: with_places(&above.raw, &places),
            spot: above.spot,
            is_again: above.is_again,
        });
    }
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
            lock(&self.tasks).left.push(Task {
                part: Part::Accounts,
                depth: 0,
                hash: *root,
                near: 0,
                spot: None,
            });
        }
    }

    /// What each of several threads does, until there is nothing left to copy. Each has
    /// its own view of the old files. `end_round` says whether it has worked.
    pub fn work(&self, view: &View) {
        let has_ended = Cell::new(false);
        // Otherwise the others would wait for what this one has.
        let _over = AtEnd(|| {
            if !has_ended.get() {
                lock(&self.tasks).problem = Some(String::from("a thread has died"));
            }
        });
        if let Err(problem) = self.try_work(view) {
            lock(&self.tasks).problem = Some(problem);
        }
        has_ended.set(true);
    }

    fn try_work(&self, view: &View) -> Result<(), String> {
        // What earlier rounds have copied.
        let copied = match lock(&self.to).as_ref() {
            Some(disk) => disk.view(),
            None => return Err(String::from("the copy is gone")),
        };
        let mut is_busy = false;
        let mut own = Vec::new();
        let mut found = Vec::new();
        loop {
            let task = match own.pop() {
                Some(task) => task,
                None => {
                    self.write(&mut found)?;
                    match self.next(&mut is_busy) {
                        Next::Task(task) => task,
                        Next::Later => {
                            thread::sleep(Duration::from_millis(1));
                            continue;
                        }
                        Next::Nothing => return Ok(()),
                    }
                }
            };
            if task.part == Part::Code {
                self.copy_code(view, &task.hash, &mut found)?;
            } else if task.part == Part::Accounts && task.spot.is_none() {
                self.copy_top(view, &copied, task, &mut own, &mut found)?;
            } else {
                self.copy_node(view, &copied, task, &mut own, &mut found)?;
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
            Some(task) => {
                tasks.busy += 1;
                *is_busy = true;
                Next::Task(task)
            }
            None if tasks.busy > 0 => Next::Later,
            None => Next::Nothing,
        }
    }

    /// Gives half of what a thread has to the others, if they have none. Returns false if
    /// it should stop.
    fn share(&self, own: &mut Vec<Task>) -> bool {
        let mut tasks = lock(&self.tasks);
        if tasks.left.is_empty() && own.len() > 1 {
            // The first ones are nearest to the root, and so have the most below them.
            let rest = own.split_off(own.len() / 2);
            tasks.left = std::mem::replace(own, rest);
        }
        tasks.problem.is_none()
    }

    /// Copies the first levels of a state, and leaves the rest to all threads. A sync gets the
    /// accounts by the first digits of their hashes, all of these at the same time, and saves what
    /// has come. So this goes by the other digits first, and then by that one. Otherwise, only a
    /// little of each region of the files would be of use at any time.
    fn copy_top(
        &self,
        view: &View,
        copied: &View,
        root: Task,
        own: &mut Vec<Task>,
        found: &mut Vec<Found>,
    ) -> Result<(), String> {
        let mut level = vec![(Vec::new(), root)];
        for _ in 0..TOP_LEVELS {
            let mut next = Vec::new();
            for (path, task) in level {
                let mut below = Vec::new();
                self.copy_node(view, copied, task, &mut below, found)?;
                // The first one comes last there.
                for (index, task) in below.into_iter().rev().enumerate() {
                    if task.part == Part::Accounts {
                        let mut path: Vec<usize> = path.clone();
                        path.push(index);
                        next.push((path, task));
                    } else {
                        own.push(task);
                    }
                }
            }
            level = next;
        }
        for (path, _) in &mut level {
            path.rotate_left(1);
        }
        // Threads take the last one first.
        level.sort_by(|(a, _), (b, _)| b.cmp(a));
        let mut tasks = lock(&self.tasks);
        for (_, task) in level {
            tasks.left.push(task);
        }
        Ok(())
    }

    fn copy_node(
        &self,
        view: &View,
        copied: &View,
        task: Task,
        own: &mut Vec<Task>,
        found: &mut Vec<Found>,
    ) -> Result<(), String> {
        let Task {
            part,
            depth,
            hash,
            near,
            spot,
        } = task;
        let place = match view.find_near(&hash, near)? {
            Some(place) => place,
            None => return Err(damaged(TrieError::Missing(hash))),
        };
        // Millions of accounts have the same few slots as another one. If each has its own nodes,
        // whoever goes through all accounts finds these next to it.
        let is_again = !self.is_new(place.number(), view.numbers());
        let most_below = match (part, depth) {
            _ if !is_again => usize::MAX,
            (Part::Storage, 0) => MOST_AGAIN,
            (Part::Storage, 1) => 0,
            _ => return self.finish_copied(spot, &hash, copied, found),
        };
        let raw = view.read(&place)?;
        let (hashes, values) = parts_below(&raw).map_err(damaged)?;
        if hashes.len() > most_below {
            return self.finish_copied(spot, &hash, copied, found);
        }
        let mut below = Vec::with_capacity(hashes.len());
        for (hash, near) in hashes {
            below.push((part, depth + 1, hash, near));
        }
        if part == Part::Accounts {
            for (account, near) in &values {
                let (root, code) = parts_of(account).map_err(damaged)?;
                if root != EMPTY_ROOT {
                    below.push((Part::Storage, 0, root, *near));
                }
                if code != EMPTY_CODE_HASH {
                    own.push(Task {
                        part: Part::Code,
                        depth: 0,
                        hash: code,
                        near: 0,
                        spot: None,
                    });
                }
            }
        }
        if below.is_empty() {
            found.push(Found {
                hash,
                bytes: raw,
                spot,
                is_again,
            });
            return Ok(());
        }
        let above = Arc::new(Above {
            hash,
            raw,
            places: Mutex::new(vec![0; below.len()]),
            spot,
            is_again,
        });
        for (index, (part, depth, hash, near)) in below.into_iter().enumerate().rev() {
            own.push(Task {
                part,
                depth,
                hash,
                near,
                spot: Some(Spot {
                    above: Arc::clone(&above),
                    index,
                }),
            });
        }
        Ok(())
    }

    /// Tells the node above where one is that the new files have already, or will have from
    /// another thread.
    fn finish_copied(
        &self,
        spot: Option<Spot>,
        hash: &Hash,
        copied: &View,
        found: &mut Vec<Found>,
    ) -> Result<(), String> {
        if let Some(spot) = spot {
            finish(spot, self.recall(hash, copied)?, found);
        }
        Ok(())
    }

    fn copy_code(&self, view: &View, hash: &Hash, found: &mut Vec<Found>) -> Result<(), String> {
        if !lock(&self.done).codes.insert(*hash) {
            return Ok(());
        }
        for name in [*hash, other_name(hash)] {
            if let Some(place) = view.find(&name)? {
                let bytes = without_places(&name, view.read(&place)?);
                let name = if is_node(&bytes) {
                    other_name(hash)
                } else {
                    *hash
                };
                found.push(Found {
                    hash: name,
                    bytes,
                    spot: None,
                    is_again: false,
                });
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

    /// Writes what is there. A node comes right after the last of those below it, so one read
    /// from the disk often gets it and some of them.
    fn write(&self, found: &mut Vec<Found>) -> Result<(), String> {
        if found.is_empty() {
            return Ok(());
        }
        let mut to = lock(&self.to);
        let Some(disk) = to.as_mut() else {
            return Err(String::from("the copy is gone"));
        };
        let mut next = Vec::new();
        for one in std::mem::take(found) {
            next.push(one);
            while let Some(one) = next.pop() {
                let place = if one.is_again {
                    disk.add_again(&one.hash, &one.bytes)?
                } else {
                    disk.add(&one.hash, &one.bytes)?
                };
                if let Some(spot) = one.spot {
                    finish(spot, place, &mut next);
                }
            }
        }
        Ok(())
    }

    /// Where a node is in the new files that somebody else copies or has copied. Nobody can
    /// say that yet if it isn't done.
    fn recall(&self, hash: &Hash, copied: &View) -> Result<u64, String> {
        let place = match lock(&self.to).as_ref() {
            Some(disk) => disk.recall(hash),
            None => return Err(String::from("the copy is gone")),
        };
        if place != 0 {
            return Ok(place);
        }
        Ok(copied.find(hash)?.map_or(0, |place| place.near()))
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

    /// Ends the copy, which has to have the newest state on disk, and those before it that
    /// somebody may still ask for. A restart takes the new files from now on, so nobody may
    /// save anything to the old ones until `use_copy`. This waits for the disk, and others can
    /// use the state meanwhile.
    pub fn finish(&self, label: &[u8]) -> Result<(), String> {
        match lock(&self.to).as_mut() {
            Some(disk) => disk.finish(label),
            None => Err(String::from("the copy is gone")),
        }
    }

    /// Looks at the nodes in memory after the last round. There can be many of them, so others
    /// can use the state meanwhile.
    pub fn prepare(&self, nodes: Moving) -> Result<Prepared, String> {
        let nodes = nodes.run().map_err(damaged)?;
        let codes = self.uncopied(nodes.values());
        Ok(Prepared { nodes, codes })
    }

    /// The code of these accounts that hasn't been copied. Other values have none.
    fn uncopied(&self, values: &[Vec<u8>]) -> BTreeSet<Hash> {
        let done = lock(&self.done);
        let mut codes = BTreeSet::new();
        for value in values {
            match parts_of(value) {
                Ok((_, code)) if code != EMPTY_CODE_HASH && !done.codes.contains(&code) => {
                    codes.insert(code);
                }
                _ => (),
            }
        }
        codes
    }

    /// Removes the new files, if they aren't in use and a restart wouldn't need them.
    pub fn remove(&self) {
        if let Some(disk) = lock(&self.to).take() {
            if disk.is_copy() {
                disk.remove();
            }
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

    /// Views of the disk for some threads that go through most of it.
    pub fn views(&mut self, count: usize) -> Vec<View> {
        let mut views = Vec::with_capacity(count);
        if let Some(disk) = self.nodes().disk() {
            let wide = disk.view().wide();
            while views.len() < count {
                views.push(wide.view());
            }
        }
        views
    }

    /// Goes over to a copy after its `finish`. Returns the old files, for somebody to remove. If
    /// this fails, the old ones stay in use.
    pub fn use_copy(&mut self, copier: &Copier) -> Result<Disk, String> {
        let mut prepared = copier.prepare(self.nodes().start_moving())?;
        self.use_copy_apart(copier, &mut prepared)
    }

    /// The same after somebody has given `start_moving` of the nodes to `Copier::prepare`.
    pub fn use_copy_apart(
        &mut self,
        copier: &Copier,
        prepared: &mut Prepared,
    ) -> Result<Disk, String> {
        // The code of newer states may be in the old files alone. It comes to memory, and goes
        // to the new ones with the next save.
        let nodes = &mut prepared.nodes;
        let mut codes = copier.uncopied(&self.nodes().values_since(nodes).map_err(damaged)?);
        codes.append(&mut prepared.codes);
        // Those that have come since the last commit don't stay.
        self.go_to(self.root());
        let mut found = Vec::new();
        for hash in &codes {
            if self.held_code(hash).is_none() {
                // If it isn't there either, whoever needs it hears of that, as before.
                if let Some(bytes) = self.find_code(hash) {
                    found.push(Arc::new(Code::new(bytes, *hash)));
                }
            }
        }
        self.keep_codes(found);
        let copy = match lock(&copier.to).take() {
            Some(copy) => copy,
            None => return Err(String::from("the copy is gone")),
        };
        self.replace_disk(copy, nodes)
    }
}
