// As much of HTTP/1.1 as a server for JSON-RPC needs.

use std::io::{Error, ErrorKind, Read, Result, Write};
use std::net::{Ipv4Addr, TcpStream};

/// How much of an answer goes out together with its head.
const WITH_HEAD: usize = 1 << 14;
const MOST_HEAD: usize = 64 * 1024;
const CHUNK: usize = 64 * 1024;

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
    /// Whether a web page has made the browser send this.
    pub is_from_page: bool,
    size: Option<usize>,
    is_chunked: bool,
    /// Whether the client waits for a sign before it sends the body.
    waits: bool,
}

pub struct Connection {
    stream: TcpStream,
    /// What has been read and not used yet.
    buffer: Vec<u8>,
    /// Where the next bytes go first.
    chunk: Vec<u8>,
}

fn bad(message: &str) -> Error {
    Error::new(ErrorKind::InvalidData, message)
}

/// Where a line ends, from `start` on.
fn line_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut at = start;
    while at + 1 < bytes.len() {
        if bytes[at] == b'\r' && bytes[at + 1] == b'\n' {
            return Some(at);
        }
        at += 1;
    }
    None
}

/// Where the body starts, if the whole head is there.
fn head_end(bytes: &[u8]) -> Option<usize> {
    let mut start = 0;
    while let Some(end) = line_end(bytes, start) {
        if end == start {
            return Some(end + 2);
        }
        start = end + 2;
    }
    None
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
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                let size: usize = value.parse().ok()?;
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
            "host" => head.host = Some(value.to_ascii_lowercase()),
            "origin" => head.is_from_page = true,
            "upgrade" => is_upgrade = value.eq_ignore_ascii_case("websocket"),
            "sec-websocket-key" => key = Some(String::from(value)),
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
    // With both, two readers could see two different ends.
    if head.is_chunked && head.size.is_some() {
        return None;
    }
    Some(head)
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

impl Connection {
    pub fn new(stream: TcpStream) -> Connection {
        Connection {
            stream,
            buffer: Vec::new(),
            chunk: Vec::new(),
        }
    }

    /// The stream, and what has been read of it and not used yet.
    pub fn into_parts(self) -> (TcpStream, Vec<u8>) {
        (self.stream, self.buffer)
    }

    /// Reads some more. Returns whether there was more.
    fn fill(&mut self) -> Result<bool> {
        self.chunk.resize(CHUNK, 0);
        let count = self.stream.read(&mut self.chunk)?;
        self.buffer.extend_from_slice(&self.chunk[..count]);
        Ok(count > 0)
    }

    /// Takes so many bytes from the start of the buffer.
    fn take(&mut self, count: usize) -> Vec<u8> {
        let rest = self.buffer.split_off(count);
        std::mem::replace(&mut self.buffer, rest)
    }

    /// The head of the next request, or nothing if the client has left.
    pub fn head(&mut self) -> Result<Option<Head>> {
        loop {
            if let Some(end) = head_end(&self.buffer) {
                let bytes = self.take(end);
                return match parse_head(&bytes) {
                    Some(head) => Ok(Some(head)),
                    None => Err(bad("the head isn't valid")),
                };
            }
            if self.buffer.len() > MOST_HEAD {
                return Err(bad("the head is too long"));
            }
            if !self.fill()? {
                return Ok(None);
            }
        }
    }

    /// The body after a head, if it has at most so many bytes.
    pub fn body(&mut self, head: &Head, most: usize) -> Result<Vec<u8>> {
        if head.waits {
            self.stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        }
        if head.is_chunked {
            return self.chunks(most);
        }
        let size = head.size.unwrap_or(0);
        if size > most {
            return Err(bad("the body is too long"));
        }
        self.exactly(size)
    }

    fn exactly(&mut self, size: usize) -> Result<Vec<u8>> {
        if self.buffer.len() >= size {
            return Ok(self.take(size));
        }
        let mut out = std::mem::take(&mut self.buffer);
        let mut filled = out.len();
        while filled < size {
            if filled == out.len() {
                // The memory grows only as the bytes come.
                out.resize(std::cmp::min(size, 2 * filled + CHUNK), 0);
            }
            let count = self.stream.read(&mut out[filled..])?;
            if count == 0 {
                return Err(bad("the body is cut short"));
            }
            filled += count;
        }
        Ok(out)
    }

    fn line(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some(end) = line_end(&self.buffer, 0) {
                let mut line = self.take(end + 2);
                line.truncate(end);
                return Ok(line);
            }
            if self.buffer.len() > MOST_HEAD || !self.fill()? {
                return Err(bad("a line is too long or cut short"));
            }
        }
    }

    /// A body in chunks, each with its size before it.
    fn chunks(&mut self, most: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let line = self.line()?;
            let mut size = 0usize;
            let mut digits = 0;
            for byte in &line {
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
            if digits == 0 || size > most || out.len() + size > most {
                return Err(bad("the size of a chunk isn't valid"));
            }
            if size == 0 {
                // Some more headers may follow.
                while !self.line()?.is_empty() {}
                return Ok(out);
            }
            out.extend_from_slice(&self.exactly(size)?);
            if !self.line()?.is_empty() {
                return Err(bad("a chunk is longer than its size"));
            }
        }
    }

    /// Answers a request. `status` is such as `200 OK`.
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
        self.stream.write_all(&first)?;
        self.stream.write_all(rest)?;
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::{head_end, is_own_name, parse_head};

    #[test]
    fn heads() {
        let text = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n\
            content-length: 12\r\nAuthorization: Bearer a.b.c\r\n\r\nbody";
        let end = head_end(text).unwrap();
        assert_eq!(&text[end..], b"body");
        let head = parse_head(&text[..end]).unwrap();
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
        assert_eq!(head_end(b"POST / HTTP/1.1\r\nHost: a\r\n"), None);
        for text in [
            "hello\r\n\r\n",
            "POST / HTTP/2\r\n\r\n",
            "POST / HTTP/1.1\r\nno colon\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
        ] {
            assert_eq!(parse_head(text.as_bytes()), None, "{text}");
        }
    }
}
