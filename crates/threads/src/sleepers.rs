// Which of the threads that wait for work to wake, and when.
//
// Waking a thread holds up whoever does that for longer than much of the work takes, above all
// on a virtual machine whose processors are idle. So there is never more than one on its way,
// and one that has come wakes the next if it leaves some work.

/// Those that wait for some work. This belongs under the lock of that work.
#[derive(Debug, Default)]
pub struct Sleepers {
    count: usize,
    /// Whether somebody has woken one that hasn't come yet.
    is_waking: bool,
}

impl Sleepers {
    /// Whether whoever has added work, or leaves some, has to wake one. It does that best after it
    /// has let go of the lock.
    pub fn needs_waking(&mut self) -> bool {
        let needs_it = self.count > 0 && !self.is_waking;
        self.is_waking |= needs_it;
        needs_it
    }

    /// A thread calls this before it waits, and `has_come` after it.
    pub fn sleeps(&mut self) {
        self.count += 1;
    }

    pub fn has_come(&mut self) {
        self.count -= 1;
        self.is_waking = false;
    }
}

#[cfg(test)]
mod tests {
    use super::Sleepers;
    use std::sync::{Condvar, Mutex};
    use std::thread;

    const PIECES: usize = 20_000;

    #[derive(Default)]
    struct Queue {
        left: usize,
        done: usize,
        most: usize,
        awake: usize,
        is_over: bool,
        sleepers: Sleepers,
    }

    #[test]
    fn one_at_a_time() {
        let mut sleepers = Sleepers::default();
        assert!(!sleepers.needs_waking());
        sleepers.sleeps();
        sleepers.sleeps();
        assert!(sleepers.needs_waking());
        assert!(!sleepers.needs_waking());
        sleepers.has_come();
        assert!(sleepers.needs_waking());
        sleepers.has_come();
        assert!(!sleepers.needs_waking());
    }

    /// All work gets done, whether it comes in pieces or at once, and nobody who could help
    /// sleeps while there is much of it.
    #[test]
    fn nothing_is_left() {
        let (queue, has_more) = (Mutex::new(Queue::default()), Condvar::new());
        let work = || {
            let mut own = queue.lock().unwrap();
            own.awake += 1;
            loop {
                if own.left > 0 {
                    own.left -= 1;
                    own.most = own.most.max(own.awake);
                    let wakes = own.left > 0 && own.sleepers.needs_waking();
                    drop(own);
                    if wakes {
                        has_more.notify_one();
                    }
                    thread::yield_now();
                    own = queue.lock().unwrap();
                    own.done += 1;
                } else if own.is_over {
                    return;
                } else {
                    own.awake -= 1;
                    own.sleepers.sleeps();
                    own = has_more.wait(own).unwrap();
                    own.sleepers.has_come();
                    own.awake += 1;
                }
            }
        };
        let add = |count: usize| {
            let mut own = queue.lock().unwrap();
            own.left += count;
            let wakes = own.sleepers.needs_waking();
            drop(own);
            if wakes {
                has_more.notify_one();
            }
        };
        let wait_for = |count: usize| {
            while queue.lock().unwrap().done < count {
                thread::yield_now();
            }
        };
        thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(work);
            }
            for i in 1..=100 {
                add(1);
                wait_for(i);
            }
            add(PIECES);
            wait_for(100 + PIECES);
            queue.lock().unwrap().is_over = true;
            has_more.notify_all();
        });
        assert_eq!(queue.lock().unwrap().most, 4);
    }
}
