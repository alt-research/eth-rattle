// Sharing out work to several threads.

mod bell;
mod crew;
mod sleepers;

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;

pub use bell::Bell;
pub use crew::{Begun, Crew, Work};
pub use sleepers::Sleepers;

/// How many bytes one thread reads at once, and how many threads read a file.
const READ_SIZE: usize = 1 << 20;
const READERS: usize = 32;

/// How many threads can really run at the same time. This asks the system only once, since the
/// answer takes it as long as a small transaction: it reads several files.
pub fn processors() -> usize {
    static COUNT: OnceLock<usize> = OnceLock::new();
    *COUNT.get_or_init(|| match thread::available_parallelism() {
        Ok(count) => count.get(),
        Err(_) => 1,
    })
}

/// Gives memory back to the system that nobody uses. Rattle's allocator keeps large blocks and some of
/// what ended threads had, in case that somebody wants as much again. After a start or a save, nobody
/// does soon.
pub fn release_memory() {
    #[cfg(feature = "release_kept")]
    std::alloc::release_kept();
}

/// Does all pieces of some work, each once, and returns the results in order. The threads
/// take the pieces one after another. `start` gets what a thread needs for all of its own.
pub fn share_out<S, T: Send>(
    pieces: usize,
    threads: usize,
    start: impl Fn() -> S + Sync,
    work: impl Fn(&mut S, usize) -> T + Sync,
) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let run = || {
        let mut done = Vec::new();
        let mut own = start();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            if index >= pieces {
                return done;
            }
            done.push((index, work(&mut own, index)));
        }
    };
    let mut places: Vec<Option<T>> = Vec::with_capacity(pieces);
    for _ in 0..pieces {
        places.push(None);
    }
    thread::scope(|scope| {
        let mut others = Vec::with_capacity(threads);
        for _ in 1..std::cmp::min(threads, pieces) {
            others.push(scope.spawn(run));
        }
        for (index, result) in run() {
            places[index] = Some(result);
        }
        for other in others {
            // What a thread that has died had done is done again below.
            for (index, result) in other.join().unwrap_or_default() {
                places[index] = Some(result);
            }
        }
    });
    let mut own = None;
    let mut out = Vec::with_capacity(pieces);
    for (index, place) in places.into_iter().enumerate() {
        out.push(match place {
            Some(result) => result,
            None => work(own.get_or_insert_with(&start), index),
        });
    }
    out
}

/// Does something at the end of a scope, even if the thread dies before that. Others may wait
/// for it.
pub struct AtEnd<F: FnMut()>(pub F);

impl<F: FnMut()> Drop for AtEnd<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

/// Does some work while another thread does `other`. Nothing comes from that one if it dies.
pub fn beside<A: Send, B>(
    other: impl FnOnce() -> A + Send,
    work: impl FnOnce() -> B,
) -> (Option<A>, B) {
    thread::scope(|scope| {
        let other = scope.spawn(other);
        let done = work();
        (other.join().ok(), done)
    })
}

/// Reads a part of a file with several threads, since a disk behind a network does much more in
/// the same time then.
pub fn read_part(file: &File, from: u64, size: usize) -> std::io::Result<Vec<u8>> {
    // All goes to one large piece of memory, which goes back to the system as a whole.
    let mut out = vec![0; size];
    let pieces: Vec<Mutex<&mut [u8]>> = out.chunks_mut(READ_SIZE).map(Mutex::new).collect();
    let read = |_: &mut (), index: usize| -> std::io::Result<()> {
        match pieces[index].lock() {
            Ok(mut piece) => file.read_exact_at(&mut piece, from + (index * READ_SIZE) as u64),
            Err(_) => Err(std::io::Error::other("a thread has died while it read")),
        }
    };
    for result in share_out(pieces.len(), READERS, || (), read) {
        result?;
    }
    drop(pieces);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_parts_of_files() {
        let path = std::env::temp_dir().join(format!("eth-rattle-part-{}", std::process::id()));
        let all: Vec<u8> = (0..5 * READ_SIZE / 2).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &all).unwrap();
        let file = File::open(&path).unwrap();
        for (from, size) in [
            (0, 0),
            (7, 1),
            (3, READ_SIZE),
            (0, all.len()),
            (9, all.len() - 9),
        ] {
            let part = read_part(&file, from as u64, size).unwrap();
            assert!(part == all[from..from + size], "{from}, {size}");
        }
        assert!(read_part(&file, 1, all.len()).is_err());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn does_both() {
        let numbers = [1, 2, 3];
        let mut own = 0;
        let (other, done) = beside(
            || numbers.len(),
            || {
                own += 1;
                own
            },
        );
        assert_eq!((other, done), (Some(3), 1));
    }

    #[test]
    fn does_each_piece_once() {
        for pieces in [0, 1, 2, 7, 100] {
            for threads in [0, 1, 2, 5, 200] {
                let calls = AtomicUsize::new(0);
                let found = share_out(
                    pieces,
                    threads,
                    || 3,
                    |own, index| {
                        calls.fetch_add(1, Ordering::Relaxed);
                        *own * index
                    },
                );
                let mut wanted = Vec::new();
                for index in 0..pieces {
                    wanted.push(3 * index);
                }
                assert_eq!(found, wanted);
                assert_eq!(calls.load(Ordering::Relaxed), pieces);
            }
        }
    }
}
