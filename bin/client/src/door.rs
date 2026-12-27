// Who may be connected at an address, and how much memory the answers to users take until they
// have been sent. Neither lets a few clients take all there is for the others.

use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use json::{Json, write};

use crate::problem;

/// At one address. Those of users don't take any from the consensus layer.
const MOST_CONNECTIONS: usize = 128;
/// Longer answers have to share some memory, up to so much for all of them. Nobody knows how
/// fast somebody reads.
const LONG: usize = 1 << 22;
const MOST_HELD: usize = 1 << 30;
/// Instead of a time, for a connection that may stay.
const BUSY: u64 = u64::MAX;

/// A connection.
pub struct Guest {
    pub stream: Arc<TcpStream>,
    start: Instant,
    /// Since when this waits for a request, in milliseconds after `start`, or `BUSY`.
    since: AtomicU64,
}

impl Guest {
    /// From now on, this has to go if others need the place.
    pub fn wait(&self) {
        let time = self.start.elapsed().as_millis() as u64;
        self.since.store(time, Ordering::Relaxed);
    }

    /// From now on, this can stay.
    pub fn stay(&self) {
        self.since.store(BUSY, Ordering::Relaxed);
    }
}

/// The connections at an address.
pub struct Door {
    guests: Mutex<Vec<Arc<Guest>>>,
    start: Instant,
}

impl Door {
    pub fn new() -> Door {
        Door {
            guests: Mutex::new(Vec::new()),
            start: Instant::now(),
        }
    }

    /// Lets one more in. If there are too many, the one leaves that has been waiting for the
    /// longest time. If all of them are busy, there is no place.
    pub fn enter(&self, stream: TcpStream) -> Option<Arc<Guest>> {
        let guest = Arc::new(Guest {
            stream: Arc::new(stream),
            start: self.start,
            since: AtomicU64::new(BUSY),
        });
        guest.wait();
        let mut guests = self.guests.lock().unwrap_or_else(PoisonError::into_inner);
        if guests.len() >= MOST_CONNECTIONS {
            let (mut place, mut oldest) = (None, BUSY);
            for (i, other) in guests.iter().enumerate() {
                let since = other.since.load(Ordering::Relaxed);
                if since < oldest {
                    (place, oldest) = (Some(i), since);
                }
            }
            // Its thread reads the end of the stream now, and ends too.
            let _ = guests.swap_remove(place?).stream.shutdown(Shutdown::Both);
        }
        guests.push(Arc::clone(&guest));
        Some(guest)
    }

    /// Makes room, if that hasn't happened yet.
    pub fn leave(&self, guest: &Arc<Guest>) {
        let mut guests = self.guests.lock().unwrap_or_else(PoisonError::into_inner);
        guests.retain(|other| !Arc::ptr_eq(other, guest));
    }
}

/// The memory for the answers that users haven't got yet.
#[derive(Default)]
pub struct Outbox {
    held: AtomicUsize,
}

/// Some of that, until this is dropped.
pub struct Held<'a> {
    of: &'a Outbox,
    size: usize,
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.of.held.fetch_sub(self.size, Ordering::Relaxed);
    }
}

impl Outbox {
    /// Writes an answer. If too many long ones are on their way, only that comes back.
    pub fn write(&self, answer: Json) -> (String, Held<'_>) {
        let mut text = write(&answer);
        drop(answer);
        let mut held = Held { of: self, size: 0 };
        if text.len() > LONG {
            held.size = text.len();
            let others = self.held.fetch_add(held.size, Ordering::Relaxed);
            if others + held.size > MOST_HELD {
                text = write(&problem("-32003", "too many long answers are on their way"));
            }
        }
        (text, held)
    }
}

#[cfg(test)]
mod tests {
    use super::{BUSY, Door, LONG, MOST_CONNECTIONS, MOST_HELD, Outbox};
    use json::Json;
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    #[test]
    fn the_one_that_waits_longest_makes_room() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let connect = || {
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            (client, listener.accept().unwrap().0)
        };
        let door = Door::new();
        let mut all = Vec::new();
        for i in 0..MOST_CONNECTIONS {
            let (client, stream) = connect();
            let guest = door.enter(stream).unwrap();
            guest.since.store(1000 + i as u64, Ordering::Relaxed);
            all.push((client, guest));
        }
        // The first is busy, so that the second has to go.
        all[0].1.stay();
        let (_client, stream) = connect();
        let new = door.enter(stream).unwrap();
        assert_eq!(all[1].0.read(&mut [0; 1]).unwrap(), 0);
        assert_eq!(door.guests.lock().unwrap().len(), MOST_CONNECTIONS);

        // If all are busy, nobody has to.
        for guest in door.guests.lock().unwrap().iter() {
            guest.stay();
        }
        assert!(door.enter(connect().1).is_none());
        door.leave(&new);
        door.leave(&new);
        door.leave(&all[1].1);
        assert_eq!(door.guests.lock().unwrap().len(), MOST_CONNECTIONS - 1);
        let last = door.enter(connect().1).unwrap();
        assert_ne!(last.since.load(Ordering::Relaxed), BUSY);
    }

    #[test]
    fn long_answers_share_some_memory() {
        let outbox = Outbox::default();
        let written = Json::Written(Arc::new(" ".repeat(MOST_HELD / 4)));
        let mut all = Vec::new();
        for _ in 0..4 {
            let (text, held) = outbox.write(written.clone());
            assert_eq!(text.len(), MOST_HELD / 4);
            all.push(held);
        }
        let long = Json::Written(Arc::new(" ".repeat(LONG + 1)));
        let (text, held) = outbox.write(long.clone());
        assert!(text.contains("too many long answers"), "{text}");
        drop(held);
        // Short ones always find room.
        assert_eq!(outbox.write(Json::Bool(true)).0, "true");
        all.pop();
        assert_eq!(outbox.write(long).0.len(), LONG + 1);
        drop(all);
        assert_eq!(outbox.held.load(Ordering::Relaxed), 0);
    }
}
