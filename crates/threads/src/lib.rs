// Sharing out work to several threads.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

/// How many threads can really run at the same time.
pub fn processors() -> usize {
    match thread::available_parallelism() {
        Ok(count) => count.get(),
        Err(_) => 1,
    }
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

#[cfg(test)]
mod tests {
    use super::*;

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
