// As much of HTTP/1.1 as a server for JSON-RPC needs.

use std::io::{Error, ErrorKind, Read, Result, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How much of an answer goes out together with its head.
const WITH_HEAD: usize = 1 << 14;
const MOST_HEAD: usize = 64 * 1024;
const CHUNK: usize = 64 * 1024;
/// Whoever reads slower than so many bytes in a second, after the first seconds, gets no more
/// of a long answer. Its memory is for others.
const SLOWEST: usize = 50_000;
const FIRST_SECONDS: u64 = 60;

/// What the head of a request says.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Head {
    pub is_post: bool,
    /// Whether it asks for the numbers about the node.
    pub wants_metrics: bool,
    /// The name of this server, as the client knows it.
    pub host: Option<String>,
    pub is_json: bool,
    pub token: Option<String>,
    /// Whether the connection stays open for more.
    pub keeps: bool,
    /// The key with which a client asks for a WebSocket.
    pub socket: Option<String>,
    /// Whether that is for the only version of the protocol that there is.
    pub is_known_socket: bool,
    /// Whether a web page has made the browser send this.
    pub is_from_page: bool,
    size: Option<usize>,
    is_chunked: bool,
    /// Whether the client waits for a sign before it sends the body.
    waits: bool,
}

pub struct Connection {
    stream: Arc<TcpStream>,
    /// What has been read. Only what comes after `at` hasn't been used yet.
    buffer: Vec<u8>,
    at: usize,
    /// Where the next bytes go first.
    chunk: Vec<u8>,
}

fn bad(message: &str) -> Error {
    Error::new(ErrorKind::InvalidData, message)
}

/// Where this comes first in some bytes.
fn find(bytes: &[u8], wanted: &[u8]) -> Option<usize> {
    bytes.windows(wanted.len()).position(|some| some == wanted)
}

/// Whether a header can have this name. Others would let two readers see two different heads,
/// such as one with a space before the colon, or a line that goes on with the last one.
fn is_name(name: &str) -> bool {
    let is_part = |byte: u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
    !name.is_empty() && name.bytes().all(is_part)
}

/// A number with nothing but digits.
fn read_size(text: &str) -> Option<usize> {
    match text.bytes().all(|byte| byte.is_ascii_digit()) {
        true => text.parse().ok(),
        false => None,
    }
}

/// Reads a head with the empty line at its end.
pub fn parse_head(bytes: &[u8]) -> Option<Head> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.split("\r\n");
    let first = lines.next()?;
    if !first.ends_with(" HTTP/1.1") && !first.ends_with(" HTTP/1.0") {
        return None;
    }
    let mut head = Head {
        is_post: first.starts_with("POST "),
        wants_metrics: first.starts_with("GET /metrics "),
        host: None,
        is_json: false,
        token: None,
        keeps: first.ends_with("1.1"),
        socket: None,
        is_known_socket: false,
        is_from_page: false,
        size: None,
        is_chunked: false,
        waits: false,
    };
    let (mut key, mut is_upgrade) = (None, false);
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        // The ends of lines have been taken away, so these stand alone.
        if !is_name(name) || value.contains(['\r', '\n', '\0']) {
            return None;
        }
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                let size = read_size(value)?;
                if head.size.is_some() && head.size != Some(size) {
                    return None;
                }
                head.size = Some(size);
            }
            "transfer-encoding" => {
                if !value.eq_ignore_ascii_case("chunked") {
                    return None;
                }
                head.is_chunked = true;
            }
            "content-type" => {
                let kind = value.to_ascii_lowercase();
                head.is_json = kind.starts_with("application/json");
            }
            "connection" => {
                if value.eq_ignore_ascii_case("close") {
                    head.keeps = false;
                } else if value.eq_ignore_ascii_case("keep-alive") {
                    head.keeps = true;
                }
            }
            "host" => {
                if head.host.is_some() {
                    return None;
                }
                head.host = Some(value.to_ascii_lowercase());
            }
            "origin" => head.is_from_page = true,
            "upgrade" => is_upgrade = value.eq_ignore_ascii_case("websocket"),
            "sec-websocket-key" => key = Some(String::from(value)),
            "sec-websocket-version" => head.is_known_socket = value == "13",
            "expect" => head.waits = value.eq_ignore_ascii_case("100-continue"),
            "authorization" => {
                if let Some((kind, token)) = value.split_once(' ') {
                    if kind.eq_ignore_ascii_case("bearer") {
                        head.token = Some(String::from(token.trim()));
                    }
                }
            }
            _ => (),
        }
    }
    if is_upgrade && first.starts_with("GET ") {
        head.socket = key;
    }
    // With both, two readers could see two different ends. The old version has no chunks.
    if head.is_chunked && (head.size.is_some() || first.ends_with("1.0")) {
        return None;
    }
    Some(head)
}

/// Reads the line before a chunk.
fn read_chunk_size(line: &[u8]) -> Result<usize> {
    let mut size = 0usize;
    let mut digits = 0;
    for byte in line {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            b';' => break,
            _ => return Err(bad("the size of a chunk isn't valid")),
        };
        digits += 1;
        if digits > 8 {
            return Err(bad("a chunk is too long"));
        }
        size = size * 16 + digit as usize;
    }
    match digits {
        0 => Err(bad("a chunk has no size")),
        _ => Ok(size),
    }
}

/// Whether a request for `host` may have an answer: one for an address, for `localhost`, or
/// for one of these names. A web page can give a name of its own the address of this machine,
/// and would then pass as a page from here. It can't hide that name.
pub fn is_own_name(host: &str, names: &[String]) -> bool {
    if host.starts_with('[') {
        return true;
    }
    let name = match host.rsplit_once(':') {
        Some((name, _)) => name,
        None => host,
    };
    name == "localhost" || name.parse::<Ipv4Addr>().is_ok() || names.iter().any(|one| one == name)
}

impl Head {
    pub fn has_body(&self) -> bool {
        self.is_chunked || self.size.unwrap_or(0) > 0
    }
}

/// Sends all of some bytes, but not for ever if the other side takes them slowly.
pub fn send(mut stream: &TcpStream, bytes: &[u8]) -> Result<()> {
    let start = Instant::now();
    let mut sent = 0;
    while sent < bytes.len() {
        let most = Duration::from_secs(FIRST_SECONDS + (sent / SLOWEST) as u64);
        if sent > 0 && start.elapsed() > most {
            return Err(Error::new(
                ErrorKind::TimedOut,
                "the answer goes too slowly",
            ));
        }
        match stream.write(&bytes[sent..]) {
            Ok(0) => return Err(Error::new(ErrorKind::WriteZero, "the connection has ended")),
            Ok(count) => sent += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => (),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Reads some bytes. A process that is stopped and goes on is no reason to hang up.
fn read_some(mut stream: &TcpStream, out: &mut [u8]) -> Result<usize> {
    loop {
        match stream.read(out) {
            Err(error) if error.kind() == ErrorKind::Interrupted => (),
            other => return other,
        }
    }
}

impl Connection {
    pub fn new(stream: Arc<TcpStream>) -> Connection {
        Connection {
            stream,
            buffer: Vec::new(),
            at: 0,
            chunk: Vec::new(),
        }
    }

    /// The stream, and what has been read of it and not used yet.
    pub fn into_parts(mut self) -> (Arc<TcpStream>, Vec<u8>) {
        self.buffer.drain(..self.at);
        (self.stream, self.buffer)
    }

    /// Reads some more. Returns whether there was more.
    fn fill(&mut self) -> Result<bool> {
        // Only here does the rest move, so that many short lines don't move it again and again.
        self.buffer.drain(..self.at);
        self.at = 0;
        self.chunk.resize(CHUNK, 0);
        let count = read_some(&self.stream, &mut self.chunk)?;
        self.buffer.extend_from_slice(&self.chunk[..count]);
        Ok(count > 0)
    }

    /// Reads until `end` has come, and returns where it is after `at`, or nothing if the other
    /// side has left before that.
    fn until(&mut self, end: &[u8]) -> Result<Option<usize>> {
        let mut searched = 0;
        loop {
            let rest = &self.buffer[self.at..];
            if let Some(place) = find(&rest[searched..], end) {
                return Ok(Some(searched + place));
            }
            if rest.len() > MOST_HEAD {
                return Err(bad("the head or a line is too long"));
            }
            // Its first bytes may be there.
            searched = (rest.len() + 1).saturating_sub(end.len());
            if !self.fill()? {
                return Ok(None);
            }
        }
    }

    /// The head of the next request, or nothing if the client has left.
    pub fn head(&mut self) -> Result<Option<Head>> {
        let size = match self.until(b"\r\n\r\n")? {
            Some(place) => place + 4,
            None => return Ok(None),
        };
        let head = parse_head(&self.buffer[self.at..self.at + size]);
        self.at += size;
        match head {
            Some(head) => Ok(Some(head)),
            None => Err(bad("the head isn't valid")),
        }
    }

    /// The body after a head, if it has at most so many bytes.
    pub fn body(&mut self, head: &Head, most: usize) -> Result<Vec<u8>> {
        if head.waits {
            send(&self.stream, b"HTTP/1.1 100 Continue\r\n\r\n")?;
        }
        if head.is_chunked {
            return self.chunks(most);
        }
        let size = head.size.unwrap_or(0);
        if size > most {
            return Err(bad("the body is too long"));
        }
        let mut out = Vec::new();
        self.copy(size, &mut out)?;
        Ok(out)
    }

    /// Adds the next bytes to `out`, so many of them.
    fn copy(&mut self, size: usize, out: &mut Vec<u8>) -> Result<()> {
        let end = out.len() + size;
        let here = std::cmp::min(size, self.buffer.len() - self.at);
        out.extend_from_slice(&self.buffer[self.at..self.at + here]);
        self.at += here;
        let start = out.len();
        let mut filled = start;
        while filled < end {
            if filled == out.len() {
                // The memory grows only as the bytes come.
                let more = std::cmp::max(2 * (filled - start), CHUNK);
                out.resize(std::cmp::min(end, filled + more), 0);
            }
            let count = read_some(&self.stream, &mut out[filled..])?;
            if count == 0 {
                return Err(bad("the body is cut short"));
            }
            filled += count;
        }
        Ok(())
    }

    /// The next line without its end.
    fn line(&mut self) -> Result<&[u8]> {
        let size = match self.until(b"\r\n")? {
            Some(size) => size,
            None => return Err(bad("a line is cut short")),
        };
        let start = self.at;
        self.at += size + 2;
        Ok(&self.buffer[start..start + size])
    }

    /// A body in chunks, each with its size before it.
    fn chunks(&mut self, most: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let size = read_chunk_size(self.line()?)?;
            if size > most || out.len() + size > most {
                return Err(bad("the body is too long"));
            }
            if size == 0 {
                // Some more headers may follow.
                let mut sum = 0;
                loop {
                    let more = self.line()?.len();
                    sum += more;
                    if more == 0 {
                        return Ok(out);
                    }
                    if sum > MOST_HEAD {
                        return Err(bad("there are too many headers after the body"));
                    }
                }
            }
            self.copy(size, &mut out)?;
            if !self.line()?.is_empty() {
                return Err(bad("a chunk is longer than its size"));
            }
        }
    }

    /// Answers a request. `status` is such as `200 OK`.
    /// Says which version of WebSocket there is, to somebody who has asked for another one.
    pub fn answer_other_version(&mut self) -> Result<()> {
        let head = "HTTP/1.1 426 Upgrade Required\r\nupgrade: websocket\r\n\
                    sec-websocket-version: 13\r\ncontent-length: 0\r\n\
                    connection: upgrade, close\r\n\r\n";
        send(&self.stream, head.as_bytes())
    }

    pub fn answer(&mut self, status: &str, kind: &str, body: &[u8], keeps: bool) -> Result<()> {
        let connection = if keeps { "keep-alive" } else { "close" };
        let head = format!(
            "HTTP/1.1 {status}\r\ncontent-type: {kind}\r\ncontent-length: {}\r\n\
             connection: {connection}\r\n\r\n",
            body.len()
        );
        // The start goes with the head, so that a short answer is one packet.
        let (start, rest) = body.split_at(std::cmp::min(body.len(), WITH_HEAD));
        let mut first = head.into_bytes();
        first.extend_from_slice(start);
        send(&self.stream, &first)?;
        send(&self.stream, rest)
    }
}

#[cfg(test)]
mod tests {
    use super::{is_own_name, parse_head, read_chunk_size};

    #[test]
    fn heads() {
        let text = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n\
            content-length: 12\r\nAuthorization: Bearer a.b.c\r\n\r\n";
        let head = parse_head(text).unwrap();
        assert!(head.is_post && head.is_json && head.keeps && !head.waits);
        assert_eq!(head.size, Some(12));
        assert_eq!(head.token.unwrap(), "a.b.c");

        let old = parse_head(b"GET / HTTP/1.0\r\n\r\n").unwrap();
        assert!(!old.is_post && !old.is_json && !old.keeps);
        let closed = b"POST / HTTP/1.1\r\nConnection: close\r\nExpect: 100-continue\r\n\r\n";
        let closed = parse_head(closed).unwrap();
        assert!(!closed.keeps && closed.waits);
    }

    #[test]
    fn names_of_this_server() {
        let names = [String::from("node.example")];
        for host in [
            "127.0.0.1:8545",
            "10.0.0.1",
            "localhost:1",
            "localhost",
            "[::1]:8545",
        ] {
            assert!(is_own_name(host, &[]), "{host}");
        }
        assert!(is_own_name("node.example:8545", &names));
        for host in [
            "node.example:8545",
            "evil.example",
            "127.0.0.1.evil.example",
            "",
        ] {
            assert!(!is_own_name(host, &[]), "{host}");
        }
    }

    #[test]
    fn wrong_heads() {
        for text in [
            "hello\r\n\r\n",
            "POST / HTTP/2\r\n\r\n",
            "POST / HTTP/1.1\r\nno colon\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
            "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
            // Other programs understand these in more than one way.
            "POST / HTTP/1.1\r\nContent-Length : 1\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: 1, 1\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length:\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a\r\n Content-Length: 1\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a\nContent-Length: 1\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a\rContent-Length: 1\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            "POST / HTTP/1.1\r\n: a\r\n\r\n",
        ] {
            assert_eq!(parse_head(text.as_bytes()), None, "{text}");
        }
    }
    #[test]
    fn sizes_of_chunks() {
        assert_eq!(read_chunk_size(b"1aF;name=value").unwrap(), 0x1af);
        assert_eq!(read_chunk_size(b"0").unwrap(), 0);
        for text in ["", ";a", " 1", "1 ", "-1", "0x1", "123456789", "g"] {
            assert!(read_chunk_size(text.as_bytes()).is_err(), "{text}");
        }
    }
}
