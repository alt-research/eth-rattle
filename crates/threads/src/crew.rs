// Threads that wait for the next work, so that it doesn't have to start them. Starting one takes
// long while others run, since they all change the same table of memory, and a new one also
// has none of the memory that the old one had set up.
//
// Different kinds of work share the same threads, so that those that have just done one can go on
// with the next. A thread that finds nothing to do sleeps at once. We have tried to keep some
// awake for a while, but they slow down the threads that share a core with them.

use std::fmt;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use crate::processors;

/// How many threads one thread wakes. Waking all that a work wants would hold up whoever has it
/// for longer than some of that work takes.
const WAKES: usize = 3;
/// How long somebody stays awake who waits for a piece that a thread does.
const PATIENCE: Duration = Duration::from_micros(200);
/// How often to look for a change before the next look at the clock.
const LOOKS: usize = 16;
/// Threads that wait for a disk leave their processors to others, so there may be so many more
/// than processors.
const MORE_THREADS: usize = 128;

/// Work in pieces that can be done in any order, each once.
pub trait Work: Send + Sync + 'static {
    /// What a thread keeps for all of its pieces.
    type Own;
    type Done: Send + 'static;
    fn start(&self) -> Self::Own;
    fn piece(&self, own: &mut Self::Own, index: usize) -> Self::Done;
}

/// Looks again and again whether something is so, for so long. Returns whether it is.
fn watch(time: Duration, is_so: impl Fn() -> bool) -> bool {
    let mut start = None;
    loop {
        for _ in 0..LOOKS {
            if is_so() {
                return true;
            }
            std::hint::spin_loop();
        }
        if start.get_or_insert_with(Instant::now).elapsed() >= time {
            return false;
        }
    }
}

/// One work, as the threads that help share it.
struct Job<W: Work> {
    work: Arc<W>,
    pieces: usize,
    next: AtomicUsize,
    /// Whether something has come of each piece.
    is_there: Vec<AtomicBool>,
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
    fn new(work: Arc<W>, pieces: usize) -> Job<W> {
        let mut is_there = Vec::with_capacity(pieces);
        for _ in 0..pieces {
            is_there.push(AtomicBool::new(false));
        }
        Job {
            work,
            pieces,
            next: AtomicUsize::new(0),
            is_there,
            found: Mutex::new(Found::new(pieces)),
            has_changed: Condvar::new(),
        }
    }

    fn add(&self, index: usize, done: Option<W::Done>) {
        if let Ok(mut found) = self.found.lock() {
            found.places[index] = match done {
                Some(done) => Piece::Done(done),
                None => Piece::Lost,
            };
            self.is_there[index].store(true, Ordering::Release);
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
        let start = Instant::now();
        while found.inside > 0 {
            if start.elapsed() < PATIENCE {
                drop(found);
                for _ in 0..LOOKS {
                    std::hint::spin_loop();
                }
                found = match self.found.lock() {
                    Ok(found) => found,
                    Err(_) => return,
                };
                continue;
            }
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
        watch(PATIENCE, || self.has(index));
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
        self.is_there[index].load(Ordering::Acquire)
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

/// Something that only has to be freed.
struct Rest<T>(Mutex<Option<T>>);

impl<T: Send + 'static> Work for Rest<T> {
    type Own = ();
    type Done = ();

    fn start(&self) {}

    fn piece(&self, _: &mut (), _: usize) {
        let rest = self.0.lock().ok().and_then(|mut rest| rest.take());
        drop(rest);
    }
}

/// A job, whatever its kind.
trait Task: Send + Sync {
    /// Does pieces until there are none left.
    fn help(&self);
    /// Whether there are pieces that nobody has taken.
    fn is_open(&self) -> bool;
}

impl<W: Work> Task for Job<W> {
    fn help(&self) {
        if !self.enter() {
            return;
        }
        let inside = Inside { job: self };
        let mut own = None;
        while self.do_next(&mut own) {}
        // Nobody waits for this thread any more once it has nothing of the work.
        drop(own);
        drop(inside);
    }

    fn is_open(&self) -> bool {
        self.next.load(Ordering::Relaxed) < self.pieces
    }
}

/// A job that threads may come to.
struct Posted {
    task: Arc<dyn Task>,
    /// Which one it is.
    count: u64,
    /// How many more threads it wants.
    wants: usize,
}

struct Line {
    /// The oldest first, since later ones often need what comes of it.
    jobs: Vec<Posted>,
    /// How many jobs there have been.
    count: u64,
    /// The thread in each place, unless it has died.
    threads: Vec<Option<Thread>>,
    /// The places of the threads that sleep.
    asleep: Vec<usize>,
    /// Whether the crew's threads should end.
    is_closing: bool,
}

struct Shared {
    line: Mutex<Line>,
}

impl Line {
    /// Takes away the jobs with nothing left to do. Whoever has the line lets go of them after
    /// that.
    fn clean(&mut self) -> Vec<Posted> {
        let mut over = Vec::new();
        let mut at = 0;
        while at < self.jobs.len() {
            if self.jobs[at].task.is_open() {
                at += 1;
            } else {
                over.push(self.jobs.remove(at));
            }
        }
        over
    }

    /// The first job that wants another thread.
    fn take(&mut self) -> Option<Arc<dyn Task>> {
        for job in &mut self.jobs {
            if job.wants > 0 {
                job.wants -= 1;
                return Some(Arc::clone(&job.task));
            }
        }
        None
    }

    fn wanted(&self) -> usize {
        let mut wanted = 0;
        for job in &self.jobs {
            wanted += job.wants;
        }
        wanted
    }

    /// Some of the threads that sleep, if the jobs want any. Whoever has them wakes them after it
    /// has let go of the line, and they wake more.
    fn sleepers(&mut self) -> Vec<Thread> {
        let count = self.wanted();
        let mut some = Vec::with_capacity(WAKES);
        while some.len() < std::cmp::min(count, WAKES) {
            let Some(at) = self.asleep.pop() else {
                break;
            };
            if let Some(thread) = &self.threads[at] {
                some.push(thread.clone());
            }
        }
        some
    }
}

/// Gives back a thread's place when it ends.
struct Place {
    shared: Arc<Shared>,
    at: usize,
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Ok(mut line) = self.shared.line.lock() {
            line.threads[self.at] = None;
            line.asleep.retain(|at| *at != self.at);
        }
    }
}

fn serve(place: Place) {
    loop {
        let (over, task, others) = {
            let Ok(mut line) = place.shared.line.lock() else {
                return;
            };
            if line.is_closing {
                return;
            }
            line.asleep.retain(|at| *at != place.at);
            let over = line.clean();
            let task = line.take();
            let others = line.sleepers();
            if task.is_none() {
                // Whoever posts a job from now on wakes this thread, also if that is before it
                // sleeps.
                line.asleep.push(place.at);
            }
            (over, task, others)
        };
        drop(over);
        for thread in others {
            thread.unpark();
        }
        match task {
            Some(task) => task.help(),
            None => thread::park(),
        }
    }
}

/// Work that a crew has begun. `finish` or `end` comes at its end. Work that nobody finishes is
/// no harm: the crew does what is left of it.
pub struct Begun<W: Work> {
    job: Arc<Job<W>>,
    shared: Arc<Shared>,
    /// Which job it is, if the crew has it.
    count: Option<u64>,
}

/// Threads that wait for work between pieces of work. They end with the crew.
pub struct Crew {
    shared: Arc<Shared>,
    most_threads: usize,
}

impl fmt::Debug for Crew {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Crew")
    }
}

impl Drop for Crew {
    fn drop(&mut self) {
        if let Ok(mut line) = self.shared.line.lock() {
            line.is_closing = true;
            for thread in line.threads.iter().flatten() {
                thread.unpark();
            }
        }
    }
}

impl Default for Crew {
    fn default() -> Crew {
        Crew::new()
    }
}

impl Crew {
    pub fn new() -> Crew {
        Crew {
            shared: Arc::new(Shared {
                line: Mutex::new(Line {
                    jobs: Vec::new(),
                    count: 0,
                    threads: Vec::new(),
                    asleep: Vec::new(),
                    is_closing: false,
                }),
            }),
            most_threads: processors() + MORE_THREADS,
        }
    }

    /// Starts more threads if fewer than `count` sleep.
    fn fill(&self, line: &mut Line, count: usize) {
        let mut free = line.asleep.len();
        let mut at = 0;
        while free < count && at < self.most_threads {
            if at == line.threads.len() {
                line.threads.push(None);
            }
            if line.threads[at].is_none() {
                let shared = Arc::clone(&self.shared);
                // Only the new thread makes its place, since that wants the line when it goes.
                match thread::Builder::new().spawn(move || serve(Place { shared, at })) {
                    Ok(new) => line.threads[at] = Some(new.thread().clone()),
                    Err(_) => return,
                }
                free += 1;
            }
            at += 1;
        }
    }

    /// Does all pieces of `work`, each once, and returns the results in order. This thread does
    /// them too, with up to `threads - 1` of the crew. When it returns, the crew's threads have
    /// nothing of the work. Others may share out work at the same time.
    pub fn share_out<W: Work>(&self, work: Arc<W>, pieces: usize, threads: usize) -> Vec<W::Done> {
        let helpers = std::cmp::min(threads, pieces).saturating_sub(1);
        self.begin(work, pieces, helpers).finish()
    }

    /// Lets up to `threads` of the crew begin `work`, while this thread does something else.
    pub fn begin<W: Work>(&self, work: Arc<W>, pieces: usize, threads: usize) -> Begun<W> {
        let helpers = std::cmp::min(threads, pieces);
        let job = Arc::new(Job::new(work, pieces));
        let shared = Arc::clone(&self.shared);
        let mut count = None;
        if helpers > 0 {
            let task: Arc<dyn Task> = Arc::clone(&job) as Arc<dyn Task>;
            let (mut over, mut others) = (Vec::new(), Vec::new());
            if let Ok(mut line) = shared.line.lock() {
                over = line.clean();
                line.count += 1;
                let new = line.count;
                line.jobs.push(Posted {
                    task,
                    count: new,
                    wants: helpers,
                });
                count = Some(new);
                let wanted = line.wanted();
                self.fill(&mut line, wanted);
                others = line.sleepers();
            }
            drop(over);
            for thread in others {
                thread.unpark();
            }
        }
        Begun { job, shared, count }
    }

    /// Lets one of the crew free something, which this thread then doesn't have to wait for.
    pub fn leave<T: Send + 'static>(&self, rest: T) {
        self.begin(Arc::new(Rest(Mutex::new(Some(rest)))), 1, 1);
    }
}

impl<W: Work> Begun<W> {
    /// Gives the results of some pieces to `take`, in order and each as soon as it is there,
    /// until it says that it wants no more. If `helps` is set, this thread does pieces too while
    /// the next one isn't there. Else it does only those that nobody has taken when their turn
    /// comes, so that no thread has to be there. Each result can be taken once.
    pub fn each(
        &self,
        pieces: Range<usize>,
        helps: bool,
        mut take: impl FnMut(usize, W::Done) -> bool,
    ) {
        let job = &self.job;
        let mut own = None;
        for index in pieces {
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

    /// Waits until the crew's threads have nothing of the work anymore. They take no other piece
    /// of it.
    pub fn end(self) {
        drop(self.stop());
    }

    /// The same, but one of the crew frees the memory that the work has. That can take longer than
    /// the wait.
    pub fn end_and_leave(self, crew: &Crew) {
        crew.leave(self.stop());
    }

    /// Ends it, and returns all that still has the work.
    fn stop(self) -> (Arc<Job<W>>, Option<Posted>) {
        self.job.end();
        let mut mine = None;
        if let (Some(count), Ok(mut line)) = (self.count, self.shared.line.lock()) {
            let at = line.jobs.iter().position(|job| job.count == count);
            mine = at.map(|at| line.jobs.remove(at));
        }
        (self.job, mine)
    }

    /// Does what is left of the work, and returns the results in order.
    pub fn finish(self) -> Vec<W::Done> {
        let mut out = Vec::with_capacity(self.job.pieces);
        self.each(0..self.job.pieces, true, |_, done| {
            out.push(done);
            true
        });
        self.end();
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
        let crew = Crew::new();
        for pieces in [0, 1, 2, 7, 100] {
            for threads in [0, 1, 2, 40] {
                for helps in [false, true] {
                    for most in [0, 3, 100] {
                        let work = Arc::new(Times {
                            calls: AtomicUsize::new(0),
                            starts: AtomicUsize::new(0),
                            kept: Arc::new(AtomicUsize::new(0)),
                        });
                        let begun = crew.begin(Arc::clone(&work), pieces, threads);
                        let mut found = Vec::new();
                        begun.each(0..pieces, helps, |index, done| {
                            assert_eq!((index, 3 * index), (found.len(), done));
                            found.push(done);
                            found.len() <= most
                        });
                        begun.end();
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
        let crew = Crew::new();
        for round in 0..3 {
            for pieces in [0, 1, 2, 7, 100] {
                for threads in [0, 1, 2, 5, 40] {
                    let work = Arc::new(Times {
                        calls: AtomicUsize::new(0),
                        starts: AtomicUsize::new(0),
                        kept: Arc::new(AtomicUsize::new(0)),
                    });
                    let found = crew.share_out(Arc::clone(&work), pieces, threads);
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
            // Only the crew's threads fail.
            if index % 3 == 1 && thread::current().name().is_none() {
                panic!("a piece that fails");
            }
            index
        }
    }

    /// Its threads end with it.
    #[test]
    fn ends_its_threads() {
        let crew = Crew::new();
        let kept = Arc::new(AtomicUsize::new(0));
        let work = Arc::new(Times {
            calls: AtomicUsize::new(0),
            starts: AtomicUsize::new(0),
            kept: Arc::clone(&kept),
        });
        crew.share_out(Arc::clone(&work), 100, 8);
        let shared = Arc::downgrade(&crew.shared);
        drop(crew);
        for _ in 0..1000 {
            if shared.upgrade().is_none() {
                return;
            }
            thread::sleep(std::time::Duration::from_millis(1));
        }
        panic!("the crew's threads are still there");
    }

    /// Work that the crew begins is done when it is finished, also if this thread has done
    /// something else meanwhile, or if nobody finishes the work before it.
    #[test]
    fn finishes_what_it_has_begun() {
        let crew = Crew::new();
        for pieces in [0, 1, 9, 100] {
            for threads in [0, 1, 4, 40] {
                let left = Arc::new(Times {
                    calls: AtomicUsize::new(0),
                    starts: AtomicUsize::new(0),
                    kept: Arc::new(AtomicUsize::new(0)),
                });
                drop(crew.begin(Arc::clone(&left), pieces, threads));
                let work = Arc::new(Times {
                    calls: AtomicUsize::new(0),
                    starts: AtomicUsize::new(0),
                    kept: Arc::new(AtomicUsize::new(0)),
                });
                let begun = crew.begin(Arc::clone(&work), pieces, threads);
                thread::sleep(std::time::Duration::from_millis(1));
                let found = begun.finish();
                let wanted: Vec<usize> = (0..pieces).map(|index| 3 * index).collect();
                assert_eq!(found, wanted);
                assert_eq!(work.calls.load(Ordering::Relaxed), pieces);
                assert!(left.calls.load(Ordering::Relaxed) <= pieces);
            }
        }
    }

    /// Work that ends leaves nothing behind, whoever frees what it has.
    #[test]
    fn frees_what_it_leaves() {
        let crew = Crew::new();
        for threads in [0, 1, 4] {
            let work = Arc::new(Times {
                calls: AtomicUsize::new(0),
                starts: AtomicUsize::new(0),
                kept: Arc::new(AtomicUsize::new(0)),
            });
            let (left, kept) = (Arc::downgrade(&work), Arc::clone(&work.kept));
            crew.begin(work, 100, threads).end_and_leave(&crew);
            assert_eq!(kept.load(Ordering::Relaxed), 0, "kept after the end");
            let is_free = (0..1000).any(|_| {
                thread::sleep(std::time::Duration::from_millis(1));
                left.upgrade().is_none()
            });
            assert!(is_free, "the work is still there");
        }
    }

    /// The pieces of a thread that dies are done by the one that gave the work, and new threads
    /// take the place of those that have died.
    #[test]
    fn does_pieces_of_threads_that_die() {
        let crew = Crew::new();
        for _ in 0..3 {
            let found = crew.share_out(Arc::new(Fails), 50, 8);
            assert_eq!(found, (0..50).collect::<Vec<usize>>());
        }
    }
}
