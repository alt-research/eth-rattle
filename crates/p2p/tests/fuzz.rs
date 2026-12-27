// Changed and random bytes for everything that reads what other nodes send. Nothing may panic
// or take more memory than its limits allow. `FUZZ_ROUNDS` makes the runs longer.

use std::net::IpAddr;

use hashes::keccak256;
use p2p::discovery::{Found, Packet, Place, Signed};
use p2p::discovery5::{self, Kind, Message};
use p2p::eth::{self, Body, HeaderRequest, Hello, Start, Status};
use p2p::lists::{self, Entry, ListName, Root};
use p2p::snap::{self, AccountRequest, NodeRequest, SlotRequest};
use p2p::{FRAME_START, Key, Opening, Random, Record, accept};
use rlp::{put_bytes, put_list};

fn rounds(least: usize) -> usize {
    let times = std::env::var("FUZZ_ROUNDS").map_or(1, |text| text.parse().unwrap());
    least * times
}

/// Numbers that look random, and are the same each time. `FUZZ_SEED` gives others.
struct Changes {
    state: u64,
}

impl Changes {
    fn new(seed: u64) -> Changes {
        let more = std::env::var("FUZZ_SEED").map_or(0, |text| text.parse().unwrap());
        Changes {
            state: (seed + 1000 * more).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
        }
    }

    fn below(&mut self, limit: usize) -> usize {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        (self.state >> 16) as usize % limit.max(1)
    }

    fn byte(&mut self) -> u8 {
        // Those at the edges of what RLP and most sizes mean.
        const EDGES: [u8; 16] = [
            0, 1, 0x1f, 0x20, 0x21, 0x40, 0x7f, 0x80, 0x81, 0xb7, 0xb8, 0xbf, 0xc0, 0xf7, 0xf8,
            0xff,
        ];
        match self.below(2) {
            0 => EDGES[self.below(16)],
            _ => self.below(256) as u8,
        }
    }

    fn bytes(&mut self, most: usize) -> Vec<u8> {
        let size = self.below(most + 1);
        (0..size).map(|_| self.byte()).collect()
    }

    /// The same bytes with some changes, or some of its bytes at other places.
    fn change(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        for _ in 0..self.below(4) + 1 {
            let at = self.below(out.len());
            match self.below(8) {
                0 => out.truncate(at),
                1 => {
                    let new = self.byte();
                    out.insert(at, new);
                }
                2 if !out.is_empty() => {
                    out.remove(at);
                }
                3 if !out.is_empty() => out[at] ^= 1 << self.below(8),
                4 if !out.is_empty() => {
                    let end = (at + self.below(40)).min(out.len());
                    let part = out[at..end].to_vec();
                    let to = self.below(out.len());
                    out.splice(to..to, part);
                }
                5 if !out.is_empty() => {
                    // A size with many bytes.
                    let start = [0xb8u8, 0xf8][self.below(2)];
                    let count = self.below(8);
                    out[at] = start + count as u8;
                    for byte in out.iter_mut().skip(at + 1).take(count + 1) {
                        *byte = self.byte();
                    }
                }
                6 => out = self.bytes(64),
                _ if !out.is_empty() => out[at] = self.byte(),
                _ => (),
            }
        }
        out
    }
}

fn place() -> Place {
    Place {
        ip: IpAddr::from([127, 0, 0, 1]),
        udp: 30303,
        tcp: 30304,
    }
}

/// The messages of connections.
#[test]
fn messages() {
    let mut random = Random::new([1; 32]);
    let key = Key::fresh(&mut random);
    let fork = eth::fork_ids(&[1; 32], &[5, 10])[1];
    let status = Status {
        version: 70,
        network: 1,
        first: [1; 32],
        fork,
        oldest: 3,
        newest: 1000,
        newest_hash: [2; 32],
    };
    let headers = |start| {
        let request = HeaderRequest {
            start,
            count: 100,
            skip: 3,
            is_back: true,
        };
        request.encode(9)
    };
    let mut transactions = Vec::new();
    eth::put_transaction(&mut transactions, &[2, 0xc3, 1, 2, 3]);
    eth::put_transaction(&mut transactions, &[0xc3, 1, 2, 3]);
    let body = Body {
        transactions: vec![vec![2, 0xc1, 1], vec![0xc1, 5]],
        withdrawals: Some(vec![vec![0xc1, 7]]),
    };
    let entries = vec![([1; 32], vec![0xc1, 7]), ([2; 32], vec![1; 40])];
    let accounts = AccountRequest {
        root: [1; 32],
        start: [2; 32],
        end: [3; 32],
        most: 1000,
    };
    let slots = SlotRequest {
        root: [1; 32],
        accounts: vec![[5; 32], [6; 32]],
        start: [2; 32],
        end: [3; 32],
        most: 1000,
    };
    let nodes = NodeRequest {
        root: [1; 32],
        groups: vec![vec![vec![0]], vec![vec![7; 32], vec![0x11, 2], vec![0x20]]],
        most: 1000,
    };
    let seeds = [
        Hello::encode("node", &[1, 2], 30303, &key.public),
        status.encode(),
        eth::reason(4),
        eth::range(1, 2, &[3; 32]),
        headers(Start::Number(1000)),
        headers(Start::Hash([4; 32])),
        eth::ask_for(5, &[[1; 32], [2; 32]]),
        eth::answer(5, &transactions),
        eth::answer(5, &eth::list(&body.encode())),
        eth::answer_receipts(5, 70, true, &eth::list(&[1, 2, 3])),
        eth::list(&transactions),
        eth::announce(&[(2, 100, [1; 32]), (3, 200_000, [2; 32])]),
        body.encode(),
        accounts.encode(1),
        slots.encode(2),
        nodes.encode(3),
        snap::ask_by_hash(4, &[[1; 32], [2; 32]], 5000),
        snap::answer_strings(5, &[vec![1; 60], vec![2; 3]]),
        snap::answer_accounts(6, &entries, &[vec![1; 60]]),
        snap::answer_slots(7, &[entries.clone(), entries.clone()], &[vec![1; 60]]),
    ];
    let mut changes = Changes::new(1);
    let mut good = 0;
    for round in 0..rounds(200_000) {
        let bytes = changes.change(&seeds[round % seeds.len()]);
        if let Ok(hello) = Hello::decode(&bytes) {
            if let Some(agreed) = hello.agreed(&[1, 2]) {
                for number in [0, 0x10, 0x20, 0x21, 0x22, 0x2f, 0x40, u64::MAX] {
                    if let Some(kind) = agreed.kind_of(number) {
                        assert_eq!(agreed.number_of(kind), Some(number));
                    }
                }
            }
            good += 1;
        }
        eth::read_reason(&bytes);
        good += Status::decode(&bytes).is_ok() as usize;
        good += eth::read_range(&bytes).is_ok() as usize;
        if let Ok((id, request)) = HeaderRequest::decode(&bytes) {
            let (again, _) = HeaderRequest::decode(&request.encode(id)).unwrap();
            assert_eq!(again, id);
        }
        if let Ok((_, hashes)) = eth::read_ask_for(&bytes, 1024) {
            assert!(hashes.len() <= 1024);
        }
        for version in [69, 70, 71] {
            let _ = eth::read_ask_for_receipts(&bytes, version, 1024);
        }
        good += eth::answer_id(&bytes).is_ok() as usize;
        good += eth::read_answer(&bytes).is_ok() as usize;
        for is_answer in [false, true] {
            good += eth::transactions(&bytes, is_answer).is_ok() as usize;
        }
        good += eth::read_announcement(&bytes).is_ok() as usize;
        good += Body::decode(&bytes).is_ok() as usize;
        good += AccountRequest::decode(&bytes).is_ok() as usize;
        good += SlotRequest::decode(&bytes, 1024).is_ok() as usize;
        if let Ok((_, request)) = NodeRequest::decode(&bytes, 1024) {
            for group in &request.groups {
                assert!(!group.is_empty());
            }
        }
        good += snap::read_by_hash(&bytes, 1024).is_ok() as usize;
        good += snap::read_answer_strings(&bytes).is_ok() as usize;
        good += snap::read_accounts(&bytes).is_ok() as usize;
        good += snap::read_slots(&bytes).is_ok() as usize;
    }
    // Otherwise the changes are too large to find anything.
    assert!(good > rounds(20_000), "{good}");
}

/// Compressed messages, which must not become longer than allowed.
#[test]
fn compressed() {
    let mut changes = Changes::new(2);
    let mut seeds = vec![p2p::shrink(&[]), p2p::shrink(&vec![7; 100_000])];
    for size in [10, 100, 5000] {
        let text: Vec<u8> = (0..size).map(|at| (at * at / 7) as u8).collect();
        seeds.push(p2p::shrink(&text));
        assert!(p2p::expand(&p2p::shrink(&text), size) == Ok(text));
    }
    for round in 0..rounds(100_000) {
        let bytes = changes.change(&seeds[round % seeds.len()]);
        for most in [0, 100, 200_000] {
            if let Ok(out) = p2p::expand(&bytes, most) {
                assert!(out.len() <= most && out.capacity() <= 2 * most);
            }
        }
    }
}

/// Frames of a node that has shaken hands, and then sends what it likes.
#[test]
fn frames() {
    let mut random = Random::new([3; 32]);
    let mut changes = Changes::new(3);
    let (one, other) = (Key::fresh(&mut random), Key::fresh(&mut random));
    let seed = p2p::shrink(&eth::ask_for(1, &[[1; 32]; 20]));
    for round in 0..rounds(200) {
        let opening = Opening::new(&one, &other.public, &mut random).unwrap();
        let (_, answer, there) = accept(&other, &opening.message, &mut random).unwrap();
        let here = opening.finish(&one, &answer, &mut random).unwrap();
        let (mut sender, mut receiver) = (here.sender, there.receiver);
        receiver.is_compressed = round % 4 > 0;
        for part in 0..20 {
            let content = changes.change(&seed);
            let mut frame = sender.seal(changes.below(1 << 20) as u64, &content);
            if part == 19 {
                frame = changes.change(&frame);
            }
            let Some(start) = frame.get(..FRAME_START) else {
                break;
            };
            let start: [u8; FRAME_START] = start.try_into().unwrap();
            let Some((size, rest)) = receiver.open_start(&start) else {
                break;
            };
            let mut body = frame[FRAME_START..].to_vec();
            body.resize(rest, 0);
            let _ = receiver.open_rest(size, &body);
        }
        // Whatever the handshake is, it is refused or gives a connection.
        for _ in 0..5 {
            let wrong = changes.change(&opening.message);
            let _ = accept(&other, &wrong, &mut random);
            let wrong = changes.change(&answer);
            let _ = opening.finish(&one, &wrong, &mut random);
        }
    }
}

/// Packets of the older discovery, with the right hash and signature.
#[test]
fn packets() {
    let mut random = Random::new([4; 32]);
    let mut changes = Changes::new(4);
    let key = Key::fresh(&mut random);
    let found = Found {
        key: key.public,
        place: place(),
    };
    let fork = eth::fork_ids(&[1; 32], &[])[0];
    let record = p2p::make_record(&key, &place(), &fork, 7, &mut random);
    let six = IpAddr::from([1, 2, 3, 4, 5, 6, 7, 8]);
    let packets = [
        Packet::Ping {
            tcp: 30303,
            number: Some(5),
        },
        Packet::Pong {
            ping: [1; 32],
            seen: Some((six, 1)),
            number: None,
        },
        Packet::Find(key.public),
        Packet::Nodes(vec![found; 12]),
        Packet::AskRecord,
        Packet::Record {
            request: [2; 32],
            record,
        },
    ];
    let mut good = 0;
    for round in 0..rounds(3_000) {
        let packet = &packets[round % packets.len()];
        let (_, bytes) = packet.seal(&key, &place(), &place(), 1 << 40, &mut random);
        assert_eq!(Signed::open(&bytes).unwrap().key, key.public);
        let data = changes.change(&bytes[97..]);
        let made = key.sign(&keccak256(&data), &mut random);
        let mut rest = [made.r, made.s].concat();
        rest.push(made.odd as u8);
        rest.extend_from_slice(&data);
        let whole = [&keccak256(&rest)[..], &rest].concat();
        if let Some(signed) = Signed::open(&whole) {
            assert_eq!(signed.key, key.public);
            good += 1;
        }
        let _ = Signed::open(&changes.change(&bytes));
    }
    assert!(good > rounds(300), "{good}");
}

/// Packets of the newer discovery, and the messages in them. The head is only masked, so a
/// changed bit is one there too.
#[test]
fn packets5() {
    let mut random = Random::new([5; 32]);
    let mut changes = Changes::new(5);
    let (one, other) = (Key::fresh(&mut random), Key::fresh(&mut random));
    let (from, to) = (keccak256(&one.public), keccak256(&other.public));
    let fork = eth::fork_ids(&[1; 32], &[])[0];
    let record = p2p::make_record(&one, &place(), &fork, 7, &mut random);
    let messages = [
        Message::Ping(5),
        Message::Pong {
            number: 6,
            seen: (place().ip, 30303),
        },
        Message::Find(vec![0, 255, 256]),
        Message::Nodes {
            total: 2,
            records: vec![record.clone(); 3],
        },
        Message::Talk,
        Message::TalkAnswer,
    ];
    let mut logins = 0;
    for round in 0..rounds(3_000) {
        let message = messages[round % messages.len()].encode(&[1; 8]);
        for _ in 0..10 {
            let _ = Message::decode(&changes.change(&message));
        }
        let (packet, head) = discovery5::challenge(&from, &[1; 12], 3, &mut random);
        let made = discovery5::log_in(
            &one,
            &other.public,
            &head,
            &record,
            &[2; 12],
            &message,
            &mut random,
        );
        let (login, _) = made.unwrap();
        let opening = discovery5::opening(&from, &to, &[3; 12], &mut random);
        for bytes in [&packet, &login, &opening] {
            let mut changed = bytes.clone();
            match changes.below(3) {
                0 => changed = changes.change(bytes),
                _ => {
                    // Anywhere, or only in the parts that say how long the others are.
                    let end = [changed.len(), 16 + 23 + 34][changes.below(2)];
                    let at = changes.below(end.min(changed.len()));
                    changed[at] ^= 1 << changes.below(8);
                }
            }
            for own in [&from, &to] {
                let Some(packet) = discovery5::Packet::open(&changed, own) else {
                    continue;
                };
                if let Kind::Login(login) = &packet.kind {
                    logins += 1;
                    let _ = login.record();
                    let session = login.check(&other, &one.public, &head, &mut random);
                    if let Some(session) = session {
                        packet.read(&session);
                    }
                }
            }
        }
    }
    assert!(logins > rounds(1_000), "{logins}");
}

/// Records that their nodes have really signed, and their text.
#[test]
fn records() {
    let mut random = Random::new([6; 32]);
    let mut changes = Changes::new(6);
    let key = Key::fresh(&mut random);
    let fork = eth::fork_ids(&[1; 32], &[9])[0];
    let mut six = place();
    six.ip = IpAddr::from([1, 2, 3, 4, 5, 6, 7, 8]);
    let mut good = 0;
    for round in 0..rounds(3_000) {
        let at = [place(), six][round % 2];
        let whole = p2p::make_record(&key, &at, &fork, 7, &mut random);
        let text = p2p::record_name(&whole);
        assert_eq!(Record::read_name(&text).unwrap().bytes, whole);
        // The signature takes 66 bytes after the start of the list, which has two.
        let content = changes.change(&whole[2 + 66..]);
        let mut signed = Vec::new();
        put_list(&mut signed, &content);
        let made = key.sign(&keccak256(&signed), &mut random);
        let mut fields = Vec::new();
        put_bytes(&mut fields, &[made.r, made.s].concat());
        fields.extend_from_slice(&content);
        let mut bytes = Vec::new();
        put_list(&mut bytes, &fields);
        if let Some(record) = Record::read(&bytes) {
            assert_eq!(record.key, key.public);
            record.place();
            good += 1;
        }
        let changed = changes.change(text.as_bytes());
        let _ = Record::read_name(&String::from_utf8_lossy(&changed));
    }
    assert!(good > rounds(50), "{good}");
}

/// Lists of nodes, and the packets that bring them.
#[test]
fn names() {
    let mut random = Random::new([7; 32]);
    let mut changes = Changes::new(7);
    let key = Key::fresh(&mut random);
    let list =
        "enrtree://AM5FCQLWIZX2QFPNJAP7VUERCCRNGRHWZG3YYHIUV7BVDQ5FDPRT2@morenodes.example.org";
    let texts = [
        "enrtree-root:v1 e=JWXYDBPXYWG6FX3GMDIBFA6CJ4 l=C7HRFPF3BLGF3YR4DY5KX3SMBE seq=1 \
         sig=o908WmNp7LibOfPsr4btQwatZJ5URBr2ZAuxvK4UWHlsB9sUOTJQaGAlLPVAhM__XJesCHxLISo94z5Z2a463gA",
        "enrtree-branch:2XS2367YHAXJFGLZHVAWLQD4ZY,H4FHT4B454P6UXFD7JCYQ5PWDY",
        list,
        &p2p::record_name(&[1, 2, 3, 4]),
    ];
    let question = lists::ask(7, "a.example.org").unwrap();
    // The question with an answer to it: a pointer to the name, the kind, a time, and the text.
    let mut answer = question[..question.len() - 11].to_vec();
    answer[2] = 0x81;
    answer[7] = 1;
    answer[11] = 0;
    answer.extend_from_slice(&[
        0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 9, 0, 7, 3, 97, 98, 99, 2, 100, 101,
    ]);
    assert!(lists::read_answer(&question, &answer).is_some());
    for round in 0..rounds(50_000) {
        let _ = lists::read_answer(&question, &changes.change(&answer));
        let changed = changes.change(texts[round % 4].as_bytes());
        let text = String::from_utf8_lossy(&changed);
        let _ = Root::read(&text, &key.public);
        let _ = ListName::read(&text);
        if let Some(entry) = Entry::read(&text, &name_of(text.as_bytes())) {
            assert!(!matches!(entry, Entry::Node(_)));
        }
        let _ = lists::ask(1, &text);
    }
}

/// How a list names a text: 16 bytes of its hash, in digits of five bits.
fn name_of(text: &[u8]) -> String {
    let hash = keccak256(text);
    let mut out = String::new();
    let (mut value, mut count) = (0u32, 0);
    for byte in &hash[..15] {
        value = (value << 8 | *byte as u32) & 0xfff;
        count += 8;
        while count >= 5 {
            count -= 5;
            let digit = (value >> count) as u8 & 31;
            out.push(if digit < 26 {
                b'A' + digit
            } else {
                b'2' + digit - 26
            } as char);
        }
    }
    out
}
