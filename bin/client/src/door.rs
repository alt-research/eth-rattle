// Who may be connected at an address, and how much memory the answers to users take until they
// have been sent. Neither lets a few clients take all there is for the others.

use std::io::ErrorKind;
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use json::{Json, write};

use crate::problem;

/// At one address. Those of users don't take any from the consensus layer.
const MOST_CONNECTIONS: usize = 128;
/// So many of them can be WebSockets. Those that wait for news may stay for ever, so the other
/// places are for requests.
const MOST_SOCKETS: usize = 96;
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
    is_socket: AtomicBool,
}

impl Guest {
    /// From now on, this has to go if others need the place.
    pub fn wait(&self) {
        let time = self.start.elapsed().as_millis() as u64;
        self.since.store(time, Ordering::Relaxed);
    }

    /// Whether the other side has hung up, so that nobody reads an answer.
    pub fn has_left(&self) -> bool {
        // Only the thread that asks uses the stream now.
        if self.stream.set_nonblocking(true).is_err() {
            return true;
        }
        let has_left = match self.stream.peek(&mut [0]) {
            Ok(count) => count == 0,
            Err(error) => error.kind() != ErrorKind::WouldBlock,
        };
        self.stream.set_nonblocking(false).is_err() || has_left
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
            is_socket: AtomicBool::new(false),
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

    /// Lets a connection become a WebSocket, unless there are too many.
    pub fn is_socket_welcome(&self, guest: &Guest) -> bool {
        // Nobody else counts them meanwhile.
        let guests = self.guests.lock().unwrap_or_else(PoisonError::into_inner);
        let is_socket = |other: &&Arc<Guest>| other.is_socket.load(Ordering::Relaxed);
        let is_welcome = guests.iter().filter(is_socket).count() < MOST_SOCKETS;
        guest.is_socket.store(is_welcome, Ordering::Relaxed);
        is_welcome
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

pub fn too_many() -> Json {
    problem("-32003", "too many long answers are on their way")
}

/// Some of that, until this is dropped.
pub struct Held<'a> {
    of: &'a Outbox,
    size: usize,
}

impl Held<'_> {
    /// Notes that an answer has got longer. Says whether there is room for that. Short ones
    /// always have it.
    pub fn grow(&mut self, size: usize) -> bool {
        if size <= LONG || size <= self.size {
            return true;
        }
        let more = size - self.size;
        self.size = size;
        self.of.held.fetch_add(more, Ordering::Relaxed) + more <= MOST_HELD
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.of.held.fetch_sub(self.size, Ordering::Relaxed);
    }
}

impl Outbox {
    /// Nothing so far, for an answer that others add to.
    pub fn hold(&self) -> Held<'_> {
        Held { of: self, size: 0 }
    }

    /// Writes an answer. If too many long ones are on their way, only that comes back.
    pub fn write(&self, answer: Json) -> (String, Held<'_>) {
        let mut text = write(&answer);
        drop(answer);
        let mut held = self.hold();
        if !held.grow(text.len()) {
            text = write(&too_many());
        }
        (text, held)
    }
}

#[cfg(test)]
mod tests {
    use super::{BUSY, Door, LONG, MOST_CONNECTIONS, MOST_HELD, MOST_SOCKETS, Outbox};
    use json::Json;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Instant;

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
    fn notices_who_has_left() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let guest = Door::new().enter(listener.accept().unwrap().0).unwrap();
        assert!(!guest.has_left());
        // The next request is there already.
        client.write_all(b"ab").unwrap();
        let mut bytes = [0; 2];
        (&*guest.stream).read_exact(&mut bytes[..1]).unwrap();
        assert!(!guest.has_left());
        (&*guest.stream).read_exact(&mut bytes[1..]).unwrap();
        assert_eq!(&bytes, b"ab");
        assert!(!guest.has_left());
        drop(client);
        let start = Instant::now();
        while !guest.has_left() {
            assert!(start.elapsed().as_secs() < 10);
        }
    }

    #[test]
    fn sockets_leave_places_for_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let door = Door::new();
        let mut all = Vec::new();
        for i in 0..MOST_CONNECTIONS {
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let guest = door.enter(listener.accept().unwrap().0).unwrap();
            assert_eq!(door.is_socket_welcome(&guest), i < MOST_SOCKETS);
            all.push((client, guest));
        }
        // One leaves, and another can take its place.
        door.leave(&all[0].1);
        assert!(door.is_socket_welcome(&all[MOST_SOCKETS].1));
        assert!(!door.is_socket_welcome(&all[MOST_SOCKETS + 1].1));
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
        let mut growing = outbox.hold();
        assert!(growing.grow(LONG / 2) && growing.grow(LONG));
        assert!(!growing.grow(LONG + 1));
        drop(growing);
        all.pop();
        assert_eq!(outbox.write(long).0.len(), LONG + 1);
        drop(all);
        assert_eq!(outbox.held.load(Ordering::Relaxed), 0);
    }
}
