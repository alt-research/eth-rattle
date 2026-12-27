// Finds nodes in lists that somebody keeps in the domain name system (EIP-1459).

use std::io::{Error, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use p2p::Random;
use p2p::lists::{Answer, Entry, ListName, MOST_ANSWER, Root, ask, read_answer};

use crate::discovery::is_plausible;
use crate::network::Network;
use crate::tell;

/// For how many seconds to wait for an answer, how many milliseconds are between two
/// questions, and after how many seconds to go through the lists again.
const WAIT: u64 = 3;
const PAUSE: u64 = 20;
const AGAIN: u64 = 1800;
/// How often to ask the same.
const TRIES: usize = 3;
/// How many texts are read of one list, and how many other lists it can lead to.
const MOST_TEXTS: usize = 2000;
const MOST_LISTS: usize = 8;
/// How many names of texts wait to be read. A text can have thousands.
const MOST_NAMES: usize = 10_000;

/// Who answers questions about names, as the system says.
fn servers() -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() == Some("nameserver") {
            if let Some(Ok(ip)) = words.next().map(|word| word.parse::<IpAddr>()) {
                out.push(SocketAddr::new(ip, 53));
            }
        }
    }
    if out.is_empty() {
        out.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53));
    }
    out
}

/// Asks in one packet.
fn ask_quickly(server: &SocketAddr, question: &[u8]) -> Result<Answer, Error> {
    let own = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(own)?;
    socket.connect(server)?;
    socket.set_read_timeout(Some(Duration::from_secs(WAIT)))?;
    socket.send(question)?;
    let start = Instant::now();
    let mut buffer = [0; MOST_ANSWER];
    while start.elapsed().as_secs() < WAIT {
        let size = socket.recv(&mut buffer)?;
        if let Some(answer) = read_answer(question, &buffer[..size]) {
            return Ok(answer);
        }
    }
    Err(Error::from(ErrorKind::TimedOut))
}

/// Asks over a connection, for a long answer.
fn ask_slowly(server: &SocketAddr, question: &[u8]) -> Result<Answer, Error> {
    let wait = Duration::from_secs(WAIT);
    let mut stream = TcpStream::connect_timeout(server, wait)?;
    stream.set_read_timeout(Some(wait))?;
    stream.set_write_timeout(Some(wait))?;
    let mut message = (question.len() as u16).to_be_bytes().to_vec();
    message.extend_from_slice(question);
    stream.write_all(&message)?;
    let mut size = [0; 2];
    stream.read_exact(&mut size)?;
    let mut answer = vec![0; u16::from_be_bytes(size) as usize];
    stream.read_exact(&mut answer)?;
    match read_answer(question, &answer) {
        Some(Answer::TooLong) | None => Err(Error::from(ErrorKind::InvalidData)),
        Some(answer) => Ok(answer),
    }
}

pub struct Finder {
    network: Arc<Network>,
    lists: Vec<ListName>,
    servers: Vec<SocketAddr>,
    random: Random,
}

impl Finder {
    pub fn new(network: Arc<Network>, lists: Vec<ListName>, seed: [u8; 32]) -> Finder {
        Finder {
            network,
            lists,
            servers: servers(),
            random: Random::new(seed),
        }
    }

    fn below(&mut self, limit: usize) -> usize {
        let bytes = self.random.take();
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize % limit
    }

    /// The text with a name.
    fn text(&mut self, name: &str) -> Option<String> {
        for i in 0..TRIES {
            let question = ask(self.below(1 << 16) as u16, name)?;
            let server = self.servers[i % self.servers.len()];
            let answer = match ask_quickly(&server, &question) {
                Ok(Answer::TooLong) => ask_slowly(&server, &question),
                answer => answer,
            };
            match answer {
                Ok(Answer::Text(text)) => return Some(text),
                Ok(_) => return None,
                Err(_) => (),
            }
        }
        None
    }

    /// Goes through the lists now and then.
    pub fn run(mut self) {
        loop {
            let mut lists = self.lists.clone();
            let mut i = 0;
            while i < lists.len() {
                let list = lists[i].clone();
                match self.read(&list, &mut lists) {
                    Some(count) => tell(&[format!("{count} nodes are in {}", list.domain)]),
                    None => tell(&[format!("there is no list of nodes at {}", list.domain)]),
                }
                i += 1;
            }
            thread::sleep(Duration::from_secs(AGAIN));
        }
    }

    /// Reads one list. Returns how many nodes it has.
    fn read(&mut self, list: &ListName, lists: &mut Vec<ListName>) -> Option<usize> {
        let first = self.text(&list.domain)?;
        let root = Root::read(&first, &list.key)?;
        let mut names = vec![root.nodes, root.lists];
        let (mut count, mut texts) = (0, 0);
        while !names.is_empty() && texts < MOST_TEXTS {
            // Others shouldn't all call the same nodes first.
            let place = self.below(names.len());
            let name = names.swap_remove(place);
            let text = self.text(&format!("{name}.{}", list.domain));
            texts += 1;
            match text.and_then(|text| Entry::read(&text, &name)) {
                Some(Entry::Branch(more)) => {
                    names.extend(more);
                    names.truncate(MOST_NAMES);
                }
                Some(Entry::List(other)) => {
                    let is_known = lists.iter().any(|known| known.domain == other.domain);
                    if !is_known && lists.len() < MOST_LISTS {
                        lists.push(other);
                    }
                }
                Some(Entry::Node(record)) => {
                    count += 1;
                    // A list can be for a private network.
                    if let Some(ip) = record.ip.filter(|ip| is_plausible(ip, ip)) {
                        self.network.add_record(&record, &ip);
                    }
                }
                None => (),
            }
            thread::sleep(Duration::from_millis(PAUSE));
        }
        Some(count)
    }
}
