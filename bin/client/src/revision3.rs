//! leanVM protocol 13, revision 3 recursive sessions over a private Unix socket.
//! The sidecar handles mTLS. Only full proof bytes cross into block construction.
mod reuse;
use aggregate::{SIGNATURE, Signed};
use node::{Combiner, ProofProvider};
use std::collections::BTreeSet;
use std::io::{self, Error, Read, Result, Write};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

const LEAF: usize = 256;
const TICKETS: usize = 32;
const LIMITS: [u32; 9] = [40, 40, 6772, 16, 256, 32, 8192, (2 << 20) - 32, 48 << 20];
// services/profiles/client.py hello(): guest and SHA256 of the canonical
// leanvm/format/v1 descriptor (protocol 13, rate 2).
const GUEST: &str = "80ac70ec3ba10d1e2d316ed259ab9ad4493fb94745826e9177b8c9764330f251";
const FORMAT: &str = "80aa8345afbcd4d3cbcd3a0a00729eb3e28cc704cda788349470908e31eae82a";
type Claim = (Signed, Vec<u8>);

fn hello(region: [u8; 32], backend: u32) -> Vec<u8> {
    let mut b = b"OPN3\0\0\0\x03\0\0\0\x0d".to_vec();
    b.extend(json::hex(GUEST).expect("guest pin"));
    b.extend(json::hex(FORMAT).expect("format pin"));
    b.extend(region);
    b.extend(1u64.to_be_bytes());
    b.extend(backend.to_be_bytes());
    b.extend(b"REC3");
    b
}

fn token(request: &[u8], ack: &[u8]) -> Result<[u8; 16]> {
    if ack.len() != 216
        || &ack[..4] != b"ACK3"
        || ack[4..120] != request[4..120]
        || ack[136..172]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|v| u32::from_be_bytes(*v))
            .ne(LIMITS)
        || &ack[188..] != b"CHK3VFY3AGG3PRE3SEL3\0\0\0\x01REC3"
    {
        return Err(Error::other("unconfirmed revision 3 route or limits"));
    }
    Ok(ack[120..136].try_into().unwrap())
}

fn word(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}
fn left(end: Instant) -> Result<Duration> {
    let d = end.saturating_duration_since(Instant::now());
    if d.is_zero() {
        Err(Error::from(io::ErrorKind::TimedOut))
    } else {
        Ok(d)
    }
}

// Recompute the remaining time after each partial read or write. A trickle
// of bytes must never renew the deadline.
fn exchange(mut s: &UnixStream, request: &[u8], cap: usize, end: Instant) -> Result<Vec<u8>> {
    let size = (request.len() as u32).to_be_bytes();
    for mut bytes in [&size[..], request] {
        while !bytes.is_empty() {
            s.set_write_timeout(Some(left(end)?))?;
            let n = s.write(bytes)?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            bytes = &bytes[n..];
        }
    }
    let mut read = |mut bytes: &mut [u8]| -> Result<()> {
        while !bytes.is_empty() {
            s.set_read_timeout(Some(left(end)?))?;
            let n = s.read(bytes)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            bytes = &mut bytes[n..];
        }
        Ok(())
    };
    let mut header = [0; 4];
    read(&mut header)?;
    let n = word(&header) as usize;
    if n > cap {
        return Err(Error::other("oversized revision 3 response"));
    }
    let mut reply = vec![0; n];
    read(&mut reply)?;
    left(end)?;
    Ok(reply)
}

struct Ticket {
    id: [u8; 16],
    claims: Vec<Signed>,
}
struct Session {
    socket: UnixStream,
    token: [u8; 16],
    seq: u32,
    tickets: Vec<Ticket>,
    staged: BTreeSet<Signed>,
}
fn selection(tickets: &[Ticket], wanted: &[Claim]) -> Result<Vec<u8>> {
    let mut b = vec![0; 8]; // empty inline tail, then a length-prefixed list of IDs
    let mut mask = Vec::new();
    let mut index = 0;
    let mut remaining: BTreeSet<_> = wanted.iter().map(|x| x.0).collect();
    for t in tickets {
        if !t.claims.iter().any(|s| remaining.contains(s)) {
            continue;
        }
        b.extend(t.id);
        for claim in &t.claims {
            if index % 8 == 0 {
                mask.push(0u8);
            }
            if remaining.remove(claim) {
                mask[index / 8] |= 1 << (index % 8);
            }
            index += 1;
        }
    }
    if index == 0 || !remaining.is_empty() {
        return Err(Error::other("incomplete ticket selection"));
    }
    let size = (b.len() - 8) as u32;
    b[4..8].copy_from_slice(&size.to_be_bytes());
    b.extend(mask);
    Ok(b)
}

impl Session {
    fn call(
        &mut self,
        op: &[u8; 4],
        body: &[u8],
        cap: usize,
        end: Instant,
    ) -> Result<(u32, Vec<u8>)> {
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| Error::other("sequence exhausted"))?;
        let mut request = op.to_vec();
        request.extend(self.token);
        request.extend(self.seq.to_be_bytes());
        let ms = left(end)?.as_millis().clamp(1, 240000) as u32;
        request.extend(ms.to_be_bytes());
        request.extend(body);
        let mut r = exchange(&self.socket, &request, 32 + cap, end)?;
        if r.len() < 32 || &r[..4] != b"RES3" || r[4..24] != request[4..24] {
            return Err(Error::other("invalid revision 3 session or sequence"));
        }
        let code = word(&r[24..]);
        if code != 0 {
            return Err(Error::other(format!("service rejection {code}")));
        }
        Ok((word(&r[28..]), r.split_off(32)))
    }
    fn prepare(&mut self, batch: &[&Claim], source: &str, end: Instant) -> Result<()> {
        let mut records = Vec::with_capacity(batch.len() * (80 + SIGNATURE));
        for (claim, sig) in batch {
            if sig.len() != SIGNATURE {
                return Err(Error::other("unsupported signature length"));
            }
            records.extend(&claim[40..]);
            records.extend(&claim[..40]);
            records.extend(sig);
        }
        let start = Instant::now();
        let (trees, reply) = self.call(b"PRE3", &records, 16, end)?;
        if trees == 0 || reply.len() != 16 || self.tickets.iter().any(|t| t.id == reply[..]) {
            return Err(Error::other("missing GPU work or invalid ticket"));
        }
        let claims: Vec<_> = batch.iter().map(|x| x.0).collect();
        self.staged.extend(&claims);
        self.tickets.push(Ticket {
            id: reply.try_into().unwrap(),
            claims,
        });
        super::tell(&[format!(
            "PRE3 source={source} claims={} trees={trees} ms={} tickets={}",
            batch.len(),
            start.elapsed().as_millis(),
            self.tickets.len()
        )]);
        Ok(())
    }
    fn select(&mut self, claims: &[Claim], cached: usize, end: Instant) -> Result<Vec<u8>> {
        let b = selection(&self.tickets, claims)?;
        let start = Instant::now();
        let (trees, mut r) = self.call(b"SEL3", &b, 24 + chain::MOST_PROOF_SIZE, end)?;
        if r.len() <= 24 {
            return Err(Error::other("short SEL3 result"));
        }
        let merges = word(&r[12..]);
        let hit = word(&r[16..]);
        if !((hit == 0 && trees > 0) || (hit == 1 && trees == 0 && merges == 0)) {
            return Err(Error::other("inconsistent SEL3 cache or GPU counters"));
        }
        super::tell(&[format!(
            "SEL3 claims={} staged={cached} hit={hit} trees={trees} merges={merges} background_trees={} covered={} ms={}",
            claims.len(),
            word(&r[4..]),
            word(&r[20..]),
            start.elapsed().as_millis()
        )]);
        Ok(r.split_off(24))
    }
}

pub struct Client {
    receipt: Option<std::sync::Arc<node::ProofReceipt>>,
    window: reuse::Window,
    path: String,
    hello: Vec<u8>,
    session: Option<Session>,
    retry: Instant,
    pool_retry: bool,
    connecting: Option<Receiver<Result<UnixStream>>>,
}
impl Client {
    pub fn new(path: String, region: [u8; 32], backend: u32) -> Self {
        Self {
            receipt: None,
            window: reuse::Window::default(),
            path,
            hello: hello(region, backend),
            session: None,
            retry: Instant::now(),
            pool_retry: false,
            connecting: None,
        }
    }
    pub fn reset(&mut self) {
        self.pool_retry = false;
        self.session = None;
        self.retry = Instant::now() + Duration::from_millis(500);
    }
    fn open(&mut self, end: Instant) -> Result<Session> {
        // UnixStream::connect can block on a full accept queue. Bound the
        // number of outstanding connector threads to one per provider.
        if self.connecting.is_none() {
            let path = self.path.clone();
            let (tx, rx) = mpsc::channel();
            std::thread::Builder::new().spawn(move || {
                let _ = tx.send(UnixStream::connect(path));
            })?;
            self.connecting = Some(rx);
        }
        let result = self.connecting.as_ref().unwrap().recv_timeout(left(end)?);
        if matches!(result, Err(mpsc::RecvTimeoutError::Timeout)) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.connecting = None;
        let socket = result.map_err(Error::other)??;
        let ack = exchange(&socket, &self.hello, 216, end)?;
        Ok(Session {
            token: token(&self.hello, &ack)?,
            socket,
            seq: 0,
            tickets: Vec::new(),
            staged: BTreeSet::new(),
        })
    }
    fn upload(
        &mut self,
        claims: &[Claim],
        source: &str,
        end: Instant,
    ) -> Result<(&mut Session, usize)> {
        if Instant::now() < self.retry {
            return Err(Error::other("reconnect backoff"));
        }
        if claims.len() > TICKETS * LEAF {
            return Err(Error::other("session capacity"));
        }
        let mut fresh: Vec<_> = claims
            .iter()
            .filter(|c| {
                !self
                    .session
                    .as_ref()
                    .is_some_and(|s| s.staged.contains(&c.0))
            })
            .collect();
        if self
            .session
            .as_ref()
            .is_none_or(|s| s.tickets.len() + fresh.len().div_ceil(LEAF) > TICKETS)
        {
            self.session = None;
            fresh = claims.iter().collect();
            self.session = Some(self.open(end)?);
        }
        let session = self.session.as_mut().unwrap();
        for batch in fresh.chunks(LEAF) {
            session.prepare(batch, source, end)?;
        }
        Ok((session, claims.len() - fresh.len()))
    }
}
impl ProofProvider for Client {
    fn receipt(&self) -> Option<&node::ProofReceipt> {
        self.receipt.as_deref()
    }
    fn prove(&mut self, job: &Combiner) -> std::result::Result<Vec<u8>, String> {
        let end = job.deadline();
        left(end).map_err(|e| e.to_string())?;
        self.begin_order(job.parent());
        match self.reuse(job) {
            Ok(Some(proof)) => return Ok(proof),
            Ok(None) => {}
            Err(e) => {
                // No partially read response may survive into the next call.
                self.session = None;
                super::tell(&[format!("REUSE13 retry with signatures: {e}")]);
            }
        }
        self.prove_fresh(job.claims(), end)
            .map_err(|e| format!("revision 3: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn pair() -> (Session, UnixStream) {
        let (socket, peer) = UnixStream::pair().unwrap();
        (
            Session {
                socket,
                token: [8; 16],
                seq: 0,
                tickets: vec![],
                staged: BTreeSet::new(),
            },
            peer,
        )
    }
    fn frame(input: &mut UnixStream) -> Vec<u8> {
        let mut header = [0; 4];
        input.read_exact(&mut header).unwrap();
        let mut b = vec![0; word(&header) as usize];
        input.read_exact(&mut b).unwrap();
        b
    }
    fn send(s: &mut UnixStream, b: &[u8]) {
        s.write_all(&(b.len() as u32).to_be_bytes()).unwrap();
        s.write_all(b).unwrap();
    }
    fn ack(request: &[u8]) -> Vec<u8> {
        let mut b = b"ACK3".to_vec();
        b.extend(&request[4..120]);
        b.extend([8; 16]);
        for n in LIMITS {
            b.extend(n.to_be_bytes());
        }
        b.extend([9; 16]);
        b.extend(b"CHK3VFY3AGG3PRE3SEL3\0\0\0\x01REC3");
        b
    }
    fn reply(request: &[u8], trees: u32) -> Vec<u8> {
        let mut b = b"RES3".to_vec();
        b.extend(&request[4..24]);
        b.extend([0; 4]);
        b.extend(trees.to_be_bytes());
        b
    }
    #[test]
    fn sidecar_requires_an_explicit_route_and_builder() {
        let parse = |extra: &str| {
            let args = format!("client --genesis g --data d {extra}");
            super::super::options(
                &args
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect::<Vec<_>>(),
            )
        };
        assert!(parse("").unwrap().sidecar.is_none());
        assert!(parse("--combine 3").unwrap().sidecar.is_none());
        assert!(parse("--proof-sidecar s --proof-backend metal").is_none());
        assert!(parse("--combine 3 --proof-backend metal").is_none());
        assert!(parse("--combine 3 --proof-sidecar s").is_none());
        assert!(parse("--combine 3 --proof-sidecar s --proof-backend cpu").is_none());
        assert_eq!(
            parse("--combine 3 --proof-sidecar s --proof-backend cuda")
                .unwrap()
                .backend,
            Some(2)
        );
    }

    #[test]
    fn route_pins_and_limits() {
        let h = hello([3; 32], 1);
        assert_eq!(h.len(), 124);
        assert_eq!(&h[76..108], &[3; 32]);
        assert_eq!(token(&h, &ack(&h)).unwrap(), [8; 16]);
        for i in [0, 7, 11, 12, 44, 76, 115, 119, 136, 171, 188, 215] {
            let mut bad = ack(&h);
            bad[i] ^= 1;
            assert!(token(&h, &bad).is_err());
        }
        assert!(token(&hello([3; 32], 2), &ack(&h)).is_err());
    }

    #[test]
    fn bitmap_indexes_all_occurrences_of_only_touched_tickets() {
        let ticket = |id, range: std::ops::Range<u8>| Ticket {
            id: [id; 16],
            claims: range.map(|v| [v; 80]).collect(),
        };
        let tickets = [ticket(1, 0..9), ticket(2, 11..20), ticket(3, 8..11)];
        let claim = |n| ([n; 80], vec![]);
        let b = selection(&tickets, &[claim(1), claim(8), claim(10)]).unwrap();
        assert_eq!(&b[..8], &[0, 0, 0, 0, 0, 0, 0, 32]);
        assert_eq!(&b[8..24], &[1; 16]);
        assert_eq!(&b[24..40], &[3; 16]);
        assert_eq!(&b[40..], &[2, 9]);
        assert!(selection(&tickets, &[claim(22)]).is_err());
        assert!(selection(&tickets, &[]).is_err());
    }

    #[test]
    fn upload_once_then_add_missing_before_selection() {
        let (session, mut peer) = pair();
        let worker = thread::spawn(move || {
            for i in 1u8..=2 {
                let req = frame(&mut peer);
                assert_eq!(&req[..4], b"PRE3");
                assert_eq!(word(&req[20..]), i as u32);
                assert_eq!(req.len(), 28 + 80 + SIGNATURE);
                assert_eq!(&req[28..68], &[i + 2; 40]); // key first
                assert_eq!(&req[68..108], &[i; 40]);
                let mut b = reply(&req, 4);
                b.extend([i; 16]);
                send(&mut peer, &b);
            }
            let req = frame(&mut peer);
            assert_eq!(&req[..4], b"SEL3");
            assert_eq!(word(&req[20..]), 3);
            assert_eq!(req[68], 3);
            let mut b = reply(&req, 4);
            b.extend([0; 24]);
            b.push(7);
            send(&mut peer, &b);
            peer // keep the session open for the duration of the exchange
        });
        let mut c = Client::new(String::new(), [0; 32], 1);
        c.session = Some(session);
        let make = |i: u8| {
            let mut s = [i; 80];
            s[40..].fill(i + 2);
            (s, vec![0; SIGNATURE])
        };
        let all = [make(1), make(2)];
        let end = Instant::now() + Duration::from_secs(2);
        c.upload(&all[..1], "pool", end).unwrap();
        c.upload(&all[..1], "pool", end).unwrap();
        let (session, n) = c.upload(&all, "builder", end).unwrap();
        assert_eq!(n, 1);
        assert_eq!(session.select(&all, n, end).unwrap(), [7]);
        worker.join().unwrap();
    }

    #[test]
    fn reject_bad_scope_sequence_status_and_missing_gpu_work() {
        for offset in [0, 4, 23, 27, 31] {
            let (mut session, mut peer) = pair();
            let worker = thread::spawn(move || {
                let req = frame(&mut peer);
                let mut b = reply(&req, 1);
                b[offset] ^= 1;
                b.extend([1; 16]);
                send(&mut peer, &b);
                peer
            });
            assert!(
                session
                    .prepare(
                        &[&([0; 80], vec![0; SIGNATURE])],
                        "pool",
                        Instant::now() + Duration::from_secs(2)
                    )
                    .is_err()
            );
            assert!(session.tickets.is_empty() && session.staged.is_empty());
            worker.join().unwrap();
        }
    }
    #[test]
    fn bad_cache_metadata_and_reference_replies_are_rejected() {
        for (trees, merges, hit) in [(0, 0u32, 0u32), (4, 0, 1), (0, 1, 1), (0, 0, 2)] {
            let (mut session, mut peer) = pair();
            session.tickets.push(Ticket {
                id: [1; 16],
                claims: vec![[0; 80]],
            });
            let worker = thread::spawn(move || {
                let req = frame(&mut peer);
                let mut b = reply(&req, trees);
                b.extend([0; 12]);
                b.extend(merges.to_be_bytes());
                b.extend(hit.to_be_bytes());
                b.extend([0; 36]);
                send(&mut peer, &b);
                peer
            });
            assert!(
                session
                    .select(
                        &[([0; 80], vec![])],
                        1,
                        Instant::now() + Duration::from_secs(2)
                    )
                    .is_err()
            );
            worker.join().unwrap();
        }
    }
    #[test]
    fn oversized_frame_and_stalled_peer_are_bounded() {
        let (s, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(&u32::MAX.to_be_bytes()).unwrap();
        assert!(
            exchange(&s, b"test", 216, Instant::now() + Duration::from_secs(1))
                .unwrap_err()
                .to_string()
                .contains("oversized")
        );
        let start = Instant::now();
        assert!(exchange(&s, b"test", 216, start + Duration::from_millis(40)).is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(exchange(&s, b"test", 216, start).is_err());
    }

    /// Explicit opt-in. Use public test signatures and a private test socket.
    #[test]
    #[ignore = "requires a running revision 3 sidecar and P13 records"]
    fn live_partial_selection_and_additions() {
        let env = |name| std::env::var(name).unwrap();
        let region = json::hex(&env("RATTLE_TEST_REGION"))
            .unwrap()
            .try_into()
            .unwrap();
        let backend = match env("RATTLE_TEST_BACKEND").as_str() {
            "metal" => 1,
            "cuda" => 2,
            _ => panic!("expected metal or cuda"),
        };
        let mut client = Client::new(env("RATTLE_TEST_SOCKET"), region, backend);
        let records = std::fs::read(env("RATTLE_TEST_RECORDS")).unwrap();
        assert_eq!(records.len() % (80 + SIGNATURE), 0);
        let mut claims: Vec<Claim> = records
            .chunks_exact(80 + SIGNATURE)
            .map(|record| {
                let mut s = [0; 80];
                s[..40].copy_from_slice(&record[40..80]);
                s[40..].copy_from_slice(&record[..40]);
                (s, record[80..].to_vec())
            })
            .collect();
        claims.sort_by_key(|x| x.0);
        claims.dedup_by_key(|x| x.0);
        assert!(claims.len() >= 72);
        aggregate::prepare(2);
        let end = Instant::now() + Duration::from_secs(40);
        client.upload(&claims[..64], "pool", end).unwrap();
        for (start, stop, expected) in [(0, 64, 64), (4, 60, 56), (8, 72, 56)] {
            let selected = &claims[start..stop];
            let (session, n) = client.upload(selected, "builder", end).unwrap();
            assert_eq!(n, expected);
            let proof = session.select(selected, n, end).unwrap();
            let all: Vec<_> = selected.iter().map(|x| x.0).collect();
            assert!(aggregate::verify(&chain::BLOCK_VERIFIER, &proof, &all));
            assert!(!aggregate::verify(
                &chain::BLOCK_VERIFIER,
                &proof,
                &all[1..]
            ));
            println!(
                "EL verified {start}..{stop}, {} proof bytes, omitted claim rejected",
                proof.len()
            );
        }
        client.check_recursive_inputs(&claims, end);
    }
}
