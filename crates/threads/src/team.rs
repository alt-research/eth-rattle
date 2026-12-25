// Threads that wait for the next work, so that it doesn't have to start them. Starting one takes
// long while others run, since they all change the same table of memory, and a new one also
// has none of the memory that the old one had set up.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, Thread};

/// How many threads one thread wakes. Waking all of a team would hold up whoever has work
/// for longer than some of that work takes.
const WAKES: usize = 4;

/// Work in pieces that can be done in any order, each once.
pub trait Work: Send + Sync + 'static {
    /// What a thread keeps for all of its pieces.
    type Own;
    type Done: Send + 'static;
    fn start(&self) -> Self::Own;
    fn piece(&self, own: &mut Self::Own, index: usize) -> Self::Done;
}

/// One work, as the threads that help share it.
struct Job<W: Work> {
    work: Arc<W>,
    pieces: usize,
    /// How many of the team's threads help.
    helpers: usize,
    next: AtomicUsize,
    found: Mutex<Found<W::Done>>,
    has_changed: Condvar,
}

/// What has come of a piece.
enum Piece<T> {
    Missing,
    Done(T),
    /// Its thread has died while it did it.
    Lost,
    /// Whoever wants the results has it.
    Taken,
}

struct Found<T> {
    places: Vec<Piece<T>>,
    /// The piece that somebody waits for.
    wanted: Option<usize>,
    /// How many threads have something of the work.
    inside: usize,
    /// Whether it is over, so that no other thread may start on it.
    is_over: bool,
}

impl<T> Found<T> {
    fn new(pieces: usize) -> Found<T> {
        let mut places = Vec::with_capacity(pieces);
        for _ in 0..pieces {
            places.push(Piece::Missing);
        }
        Found {
            places,
            wanted: None,
            inside: 0,
            is_over: false,
        }
    }
}

impl<W: Work> Job<W> {
    fn add(&self, index: usize, done: Option<W::Done>) {
        if let Ok(mut found) = self.found.lock() {
            found.places[index] = match done {
                Some(done) => Piece::Done(done),
                None => Piece::Lost,
            };
            if found.wanted == Some(index) {
                self.has_changed.notify_all();
            }
        }
    }

    /// Whether a thread may still start on it.
    fn enter(&self) -> bool {
        match self.found.lock() {
            Ok(mut found) => {
                if found.is_over || self.next.load(Ordering::Relaxed) >= self.pieces {
                    return false;
                }
                found.inside += 1;
                true
            }
            Err(_) => false,
        }
    }

    fn leave(&self) {
        if let Ok(mut found) = self.found.lock() {
            found.inside -= 1;
            if found.inside == 0 {
                self.has_changed.notify_all();
            }
        }
    }

    /// Lets no other thread start on it or take another piece, and waits until none has
    /// anything of the work anymore.
    fn end(&self) {
        self.next.fetch_max(self.pieces, Ordering::Relaxed);
        let Ok(mut found) = self.found.lock() else {
            return;
        };
        found.is_over = true;
        while found.inside > 0 {
            found = match self.has_changed.wait(found) {
                Ok(found) => found,
                Err(_) => return,
            };
        }
        // Nobody has asked for what is left.
        let left = std::mem::take(&mut found.places);
        drop(found);
        drop(left);
    }

    /// Waits for a piece that a thread has taken. Returns nothing if that has died.
    fn wait_for(&self, index: usize) -> Option<W::Done> {
        let mut found = self.found.lock().ok()?;
        loop {
            match std::mem::replace(&mut found.places[index], Piece::Taken) {
                Piece::Done(done) => return Some(done),
                Piece::Missing => found.places[index] = Piece::Missing,
                Piece::Lost | Piece::Taken => return None,
            }
            found.wanted = Some(index);
            found = self.has_changed.wait(found).ok()?;
        }
    }

    fn has(&self, index: usize) -> bool {
        match self.found.lock() {
            Ok(found) => !matches!(found.places[index], Piece::Missing),
            Err(_) => true,
        }
    }

    /// Does the next piece that nobody has taken. Says whether there was one.
    fn do_next(&self, own: &mut Option<W::Own>) -> bool {
        let index = self.next.fetch_add(1, Ordering::Relaxed);
        if index >= self.pieces {
            return false;
        }
        let mut taken = Taken {
            job: self,
            index: Some(index),
        };
        let own = own.get_or_insert_with(|| self.work.start());
        let done = self.work.piece(own, index);
        taken.index = None;
        self.add(index, Some(done));
        true
    }
}

/// Says that a piece is lost if the thread dies before it is done.
struct Taken<'a, W: Work> {
    job: &'a Job<W>,
    index: Option<usize>,
}

impl<W: Work> Drop for Taken<'_, W> {
    fn drop(&mut self) {
        if let Some(index) = self.index {
            self.job.add(index, None);
        }
    }
}

/// Says that a thread has left the work, also if it dies.
struct Inside<'a, W: Work> {
    job: &'a Job<W>,
}

impl<W: Work> Drop for Inside<'_, W> {
    fn drop(&mut self) {
        self.job.leave();
    }
}

/// Does pieces until there are none left.
fn help<W: Work>(job: &Job<W>) {
    if !job.enter() {
        return;
    }
    let inside = Inside { job };
    let mut own = None;
    while job.do_next(&mut own) {}
    // Nobody waits for this thread any more once it has nothing of the work.
    drop(own);
    drop(inside);
}

struct Newest<W: Work> {
    job: Option<Arc<Job<W>>>,
    /// How many jobs there have been.
    count: u64,
    /// Whether the team's threads should end.
    is_closing: bool,
}

struct Shared<W: Work> {
    newest: Mutex<Newest<W>>,
    /// The thread in each place, which waits for jobs, unless it has died.
    threads: Mutex<Vec<Option<Thread>>>,
}

impl<W: Work> Shared<W> {
    /// Wakes the threads in some of the first `count` places.
    fn wake(&self, first: usize, count: usize) {
        let mut some = Vec::with_capacity(WAKES);
        if let Ok(threads) = self.threads.lock() {
            let end = std::cmp::min(std::cmp::min(first + WAKES, count), threads.len());
            for at in first..end {
                some.push(threads[at].clone());
            }
        }
        for thread in some.iter().flatten() {
            thread.unpark();
        }
    }
}

/// Gives back a thread's place when it ends.
struct Place<W: Work> {
    shared: Arc<Shared<W>>,
    at: usize,
}

impl<W: Work> Drop for Place<W> {
    fn drop(&mut self) {
        if let Ok(mut threads) = self.shared.threads.lock() {
            threads[self.at] = None;
        }
    }
}

fn serve<W: Work>(place: Place<W>) {
    let mut seen = 0;
    loop {
        let (is_new, job) = match place.shared.newest.lock() {
            Ok(newest) if newest.is_closing => return,
            Ok(newest) if newest.count == seen => (false, None),
            Ok(newest) => {
                seen = newest.count;
                (true, newest.job.clone())
            }
            Err(_) => return,
        };
        if !is_new {
            // If a job has come since, this returns at once.
            thread::park();
            continue;
        }
        if let Some(job) = job {
            if place.at < job.helpers {
                place.shared.wake(WAKES * (place.at + 1), job.helpers);
                help(&job);
            }
        }
    }
}

/// Work that the team has begun, for `Team::finish`.
pub struct Begun<W: Work> {
    job: Arc<Job<W>>,
    /// Its count, if the team's threads have it.
    mine: Option<u64>,
}

/// Threads that wait for work between pieces of work. They end with the team.
pub struct Team<W: Work> {
    shared: Arc<Shared<W>>,
}

impl<W: Work> Drop for Team<W> {
    fn drop(&mut self) {
        if let Ok(mut newest) = self.shared.newest.lock() {
            newest.is_closing = true;
        }
        if let Ok(threads) = self.shared.threads.lock() {
            for thread in threads.iter().flatten() {
                thread.unpark();
            }
        }
    }
}

impl<W: Work> Default for Team<W> {
    fn default() -> Team<W> {
        Team::new()
    }
}

impl<W: Work> Team<W> {
    pub fn new() -> Team<W> {
        Team {
            shared: Arc::new(Shared {
                newest: Mutex::new(Newest {
                    job: None,
                    count: 0,
                    is_closing: false,
                }),
                threads: Mutex::new(Vec::new()),
            }),
        }
    }

    /// Starts threads for the first `count` places that have none.
    fn fill(&self, count: usize) {
        let mut threads = match self.shared.threads.lock() {
            Ok(threads) => threads,
            Err(_) => return,
        };
        while threads.len() < count {
            threads.push(None);
        }
        for at in 0..count {
            if threads[at].is_some() {
                continue;
            }
            let place = Place {
                shared: Arc::clone(&self.shared),
                at,
            };
            if let Ok(new) = thread::Builder::new().spawn(move || serve(place)) {
                threads[at] = Some(new.thread().clone());
            }
        }
    }

    /// Does all pieces of `work`, each once, and returns the results in order. This thread does
    /// them too, with up to `threads - 1` of the team. When it returns, the team's threads have
    /// nothing of the work but `work` itself, and they let go of that when the next comes.
    /// Others may share out work at the same time, but then they help each other less.
    pub fn share_out(&self, work: Arc<W>, pieces: usize, threads: usize) -> Vec<W::Done> {
        let helpers = std::cmp::min(threads, pieces).saturating_sub(1);
        let begun = self.post(work, pieces, helpers);
        self.finish(begun)
    }

    /// Lets up to `threads` of the team begin `work`, while this thread does something else.
    /// `finish` gives the results. Work that nobody finishes is no harm: the team does what is
    /// left of it, and lets go of it when the next comes.
    pub fn begin(&self, work: Arc<W>, pieces: usize, threads: usize) -> Begun<W> {
        self.post(work, pieces, std::cmp::min(threads, pieces))
    }

    fn post(&self, work: Arc<W>, pieces: usize, helpers: usize) -> Begun<W> {
        self.fill(helpers);
        let job = Arc::new(Job {
            work,
            pieces,
            helpers,
            next: AtomicUsize::new(0),
            found: Mutex::new(Found::new(pieces)),
            has_changed: Condvar::new(),
        });
        let mut mine = None;
        if helpers > 0 {
            if let Ok(mut newest) = self.shared.newest.lock() {
                newest.job = Some(Arc::clone(&job));
                newest.count += 1;
                mine = Some(newest.count);
            }
            self.shared.wake(0, helpers);
        }
        Begun { job, mine }
    }

    /// Gives the results of work that `begin` has begun to `take`, in order and each as soon as
    /// it is there, until it says that it wants no more. If `helps` is set, this thread does
    /// pieces too while the next one isn't there. Else it does only those that nobody has taken
    /// when their turn comes, so that no thread has to be there. `end` has to come after this.
    pub fn each(
        &self,
        begun: &Begun<W>,
        helps: bool,
        mut take: impl FnMut(usize, W::Done) -> bool,
    ) {
        let job = &begun.job;
        let mut own = None;
        for index in 0..job.pieces {
            while !job.has(index) {
                let is_free = job.next.load(Ordering::Relaxed) <= index;
                if !(helps || is_free) || !job.do_next(&mut own) {
                    break;
                }
            }
            let done = match job.wait_for(index) {
                Some(done) => done,
                // The thread that had it has died.
                None => {
                    let own = own.get_or_insert_with(|| job.work.start());
                    job.work.piece(own, index)
                }
            };
            if !take(index, done) {
                return;
            }
        }
    }

    /// Waits until the team's threads have nothing of the work anymore, but `work` itself. They
    /// take no other piece of it.
    pub fn end(&self, begun: Begun<W>) {
        let Begun { job, mine } = begun;
        job.end();
        if let Ok(mut newest) = self.shared.newest.lock() {
            if mine == Some(newest.count) {
                newest.job = None;
            }
        }
    }

    /// Does what is left of the work that `begin` has begun, and returns the results in order,
    /// as `share_out` does.
    pub fn finish(&self, begun: Begun<W>) -> Vec<W::Done> {
        let mut out = Vec::with_capacity(begun.job.pieces);
        self.each(&begun, true, |_, done| {
            out.push(done);
            true
        });
        self.end(begun);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Times {
        calls: AtomicUsize,
        starts: AtomicUsize,
        /// How many threads have what `start` gave.
        kept: Arc<AtomicUsize>,
    }

    struct Kept(Arc<AtomicUsize>);

    impl Drop for Kept {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }

    impl Work for Times {
        type Own = Kept;
        type Done = usize;
        fn start(&self) -> Kept {
            self.starts.fetch_add(1, Ordering::Relaxed);
            self.kept.fetch_add(1, Ordering::Relaxed);
            Kept(Arc::clone(&self.kept))
        }
        fn piece(&self, _: &mut Kept, index: usize) -> usize {
            self.calls.fetch_add(1, Ordering::Relaxed);
            3 * index
        }
    }

    /// Whoever takes the results one by one gets them in order, and may stop. No piece is done
    /// twice, and after the end no thread has anything of the work.
    #[test]
    fn gives_each_result_in_order() {
        let team = Team::new();
        for pieces in [0, 1, 2, 7, 100] {
            for threads in [0, 1, 2, 40] {
                for helps in [false, true] {
                    for most in [0, 3, 100] {
                        let work = Arc::new(Times {
                            calls: AtomicUsize::new(0),
                            starts: AtomicUsize::new(0),
                            kept: Arc::new(AtomicUsize::new(0)),
                        });
                        let begun = team.begin(Arc::clone(&work), pieces, threads);
                        let mut found = Vec::new();
                        team.each(&begun, helps, |index, done| {
                            assert_eq!((index, 3 * index), (found.len(), done));
                            found.push(done);
                            found.len() <= most
                        });
                        team.end(begun);
                        assert_eq!(found.len(), pieces.min(most + 1));
                        let calls = work.calls.load(Ordering::Relaxed);
                        assert!((found.len()..=pieces).contains(&calls));
                        assert_eq!(work.kept.load(Ordering::Relaxed), 0);
                    }
                }
            }
        }
    }

    #[test]
    fn does_each_piece_once_and_again() {
        let team = Team::new();
        for round in 0..3 {
            for pieces in [0, 1, 2, 7, 100] {
                for threads in [0, 1, 2, 5, 40] {
                    let work = Arc::new(Times {
                        calls: AtomicUsize::new(0),
                        starts: AtomicUsize::new(0),
                        kept: Arc::new(AtomicUsize::new(0)),
                    });
                    let found = team.share_out(Arc::clone(&work), pieces, threads);
                    let wanted: Vec<usize> = (0..pieces).map(|index| 3 * index).collect();
                    assert_eq!(found, wanted, "round {round}");
                    assert_eq!(work.calls.load(Ordering::Relaxed), pieces);
                    assert!(work.starts.load(Ordering::Relaxed) <= std::cmp::max(threads, 1));
                    assert_eq!(work.kept.load(Ordering::Relaxed), 0, "kept after the work");
                }
            }
        }
    }

    struct Fails;

    impl Work for Fails {
        type Own = ();
        type Done = usize;
        fn start(&self) {}
        fn piece(&self, _: &mut (), index: usize) -> usize {
            // Only the team's threads fail.
            if index % 3 == 1 && thread::current().name().is_none() {
                panic!("a piece that fails");
            }
            index
        }
    }

    /// Its threads end with it.
    #[test]
    fn ends_its_threads() {
        let team = Team::new();
        let kept = Arc::new(AtomicUsize::new(0));
        let work = Arc::new(Times {
            calls: AtomicUsize::new(0),
            starts: AtomicUsize::new(0),
            kept: Arc::clone(&kept),
        });
        team.share_out(Arc::clone(&work), 100, 8);
        let shared = Arc::downgrade(&team.shared);
        drop(team);
        for _ in 0..1000 {
            if shared.upgrade().is_none() {
                return;
            }
            thread::sleep(std::time::Duration::from_millis(1));
        }
        panic!("the team's threads are still there");
    }

    /// Work that the team begins is done when it is finished, also if this thread has done
    /// something else meanwhile, or if nobody finishes the work before it.
    #[test]
    fn finishes_what_it_has_begun() {
        let team = Team::new();
        for pieces in [0, 1, 9, 100] {
            for threads in [0, 1, 4, 40] {
                let left = Arc::new(Times {
                    calls: AtomicUsize::new(0),
                    starts: AtomicUsize::new(0),
                    kept: Arc::new(AtomicUsize::new(0)),
                });
                drop(team.begin(Arc::clone(&left), pieces, threads));
                let work = Arc::new(Times {
                    calls: AtomicUsize::new(0),
                    starts: AtomicUsize::new(0),
                    kept: Arc::new(AtomicUsize::new(0)),
                });
                let begun = team.begin(Arc::clone(&work), pieces, threads);
                thread::sleep(std::time::Duration::from_millis(1));
                let found = team.finish(begun);
                let wanted: Vec<usize> = (0..pieces).map(|index| 3 * index).collect();
                assert_eq!(found, wanted);
                assert_eq!(work.calls.load(Ordering::Relaxed), pieces);
                assert!(left.calls.load(Ordering::Relaxed) <= pieces);
            }
        }
    }

    /// The pieces of a thread that dies are done by the one that gave the work, and new threads
    /// take the place of those that have died.
    #[test]
    fn does_pieces_of_threads_that_die() {
        let team = Team::new();
        for _ in 0..3 {
            let found = team.share_out(Arc::new(Fails), 50, 8);
            assert_eq!(found, (0..50).collect::<Vec<usize>>());
        }
    }
}
