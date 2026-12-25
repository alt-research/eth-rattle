// A way to tell threads that there may be something to do, so that they don't have to look all
// the time.

use std::sync::{Condvar, Mutex};

#[derive(Default)]
pub struct Bell {
    /// How often somebody has rung.
    count: Mutex<u64>,
    has_rung: Condvar,
}

impl Bell {
    pub fn ring(&self) {
        if let Ok(mut count) = self.count.lock() {
            *count = count.wrapping_add(1);
        }
        self.has_rung.notify_all();
    }

    /// How often somebody has rung so far. Who looks for work after this and finds none can then
    /// `wait` without missing any.
    pub fn count(&self) -> u64 {
        self.count.lock().map_or(0, |count| *count)
    }

    /// Waits until somebody has rung since the count was `heard`.
    pub fn wait(&self, heard: u64) {
        let Ok(mut count) = self.count.lock() else {
            return;
        };
        while *count == heard {
            count = match self.has_rung.wait(count) {
                Ok(count) => count,
                Err(_) => return,
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Bell;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    /// Somebody who looks before each wait finds all work, however the threads take turns.
    #[test]
    fn nobody_misses_it() {
        let (bell, work, done) = (Bell::default(), AtomicU64::new(0), AtomicU64::new(0));
        thread::scope(|scope| {
            scope.spawn(|| {
                while done.load(Ordering::SeqCst) < 10_000 {
                    let heard = bell.count();
                    let found = work.load(Ordering::SeqCst);
                    if found == done.load(Ordering::SeqCst) {
                        bell.wait(heard);
                    } else {
                        done.store(found, Ordering::SeqCst);
                    }
                }
            });
            for i in 1..=10_000 {
                work.store(i, Ordering::SeqCst);
                bell.ring();
                // Now and then the other one has to be done before there is more.
                while i % 100 == 0 && done.load(Ordering::SeqCst) < i {
                    thread::yield_now();
                }
            }
        });
        assert_eq!(done.load(Ordering::SeqCst), 10_000);
    }
}
