// As much of WebSocket (RFC 6455) as users need to subscribe to news. Both sides send
// whole messages of JSON.

use std::io::{Error, ErrorKind, Read, Result};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hashes::sha1;

use crate::http;

/// How many milliseconds one look for new bytes takes. So often the connection can
/// look for other things too.
const TURN: u64 = 100;
/// After so many silent seconds the other side is asked whether it is still there.
const QUIET: u64 = 30;
/// And after so many it is gone.
const PATIENCE: u64 = 120;
const CHUNK: usize = 64 * 1024;

// The kinds of frames.
const MORE: u8 = 0;
const TEXT: u8 = 1;
const BYTES: u8 = 2;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;

#[derive(PartialEq, Eq, Debug)]
struct Frame {
    kind: u8,
    is_last: bool,
    data: Vec<u8>,
}

pub struct Socket {
    stream: Arc<TcpStream>,
    /// What has been read. Only what comes after `at` hasn't been used yet.
    buffer: Vec<u8>,
    at: usize,
    /// The frames of a message that isn't complete, if there is one.
    message: Option<Vec<u8>>,
    /// When something last came, and when the other side was last asked.
    heard: Instant,
    asked: Instant,
}

/// What one look has found.
#[derive(PartialEq, Eq, Debug)]
pub enum Look {
    Message(Vec<u8>),
    Nothing,
    /// The connection has ended.
    End,
}

fn bad(message: &str) -> Error {
    Error::new(ErrorKind::InvalidData, message)
}

/// What the server answers to a key, which shows that it knows this protocol.
pub fn answer_to(key: &str) -> String {
    let text = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    to_base64(&sha1(text.as_bytes()))
}

fn to_base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for part in bytes.chunks(3) {
        let mut bits = 0u32;
        let mut i = 0;
        while i < 3 {
            let byte = if i < part.len() { part[i] } else { 0 };
            bits = bits << 8 | byte as u32;
            i += 1;
        }
        i = 0;
        while i < 4 {
            if i <= part.len() {
                out.push(DIGITS[(bits >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
            i += 1;
        }
    }
    out
}

/// Reads the frame at the start of some bytes, if all of it is there, and how many
/// bytes it takes. It may have at most `most` bytes of data.
fn read_frame(bytes: &[u8], most: usize) -> Result<Option<(Frame, usize)>> {
    if bytes.len() < 2 {
        return Ok(None);
    }
    let kind = bytes[0] & 0x0f;
    let is_last = bytes[0] & 0x80 != 0;
    if bytes[0] & 0x70 != 0 || bytes[1] & 0x80 == 0 {
        return Err(bad("the frame has an unknown form or no mask"));
    }
    let short = (bytes[1] & 0x7f) as usize;
    // Those about the connection itself are short and whole.
    if kind >= CLOSE && (!is_last || short > 125) {
        return Err(bad("the frame is too long for its kind"));
    }
    let mut at = 2;
    let mut size = short as u64;
    if short >= 126 {
        let count = if short == 126 { 2 } else { 8 };
        if bytes.len() < at + count {
            return Ok(None);
        }
        size = 0;
        for byte in &bytes[at..at + count] {
            size = size << 8 | *byte as u64;
        }
        at += count;
    }
    if size > most as u64 {
        return Err(bad("the message is too long"));
    }
    let size = size as usize;
    if bytes.len() < at + 4 + size {
        return Ok(None);
    }
    let mask = &bytes[at..at + 4];
    let mut data = bytes[at + 4..at + 4 + size].to_vec();
    let mut i = 0;
    while i < size {
        data[i] ^= mask[i % 4];
        i += 1;
    }
    let frame = Frame {
        kind,
        is_last,
        data,
    };
    Ok(Some((frame, at + 4 + size)))
}

/// A frame as the server sends it, with a whole message.
fn frame(kind: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x80 | kind];
    if data.len() < 126 {
        out.push(data.len() as u8);
    } else if data.len() <= 0xffff {
        out.push(126);
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(data.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(data);
    out
}

impl Socket {
    /// Goes on with a connection over which a client has asked for a WebSocket with
    /// this key. `buffer` has what came after that.
    pub fn start(stream: Arc<TcpStream>, buffer: Vec<u8>, key: &str) -> Result<Socket> {
        let head = format!(
            "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\
             sec-websocket-accept: {}\r\n\r\n",
            answer_to(key)
        );
        http::send(&stream, head.as_bytes())?;
        stream.set_read_timeout(Some(Duration::from_millis(TURN)))?;
        let now = Instant::now();
        Ok(Socket {
            stream,
            buffer,
            at: 0,
            message: None,
            heard: now,
            asked: now,
        })
    }

    pub fn send(&mut self, text: &str) -> Result<()> {
        http::send(&self.stream, &frame(TEXT, text.as_bytes()))
    }

    /// Looks for a message with at most so many bytes, for a short time.
    pub fn look(&mut self, most: usize) -> Result<Look> {
        while let Some((frame, size)) = read_frame(&self.buffer[self.at..], most)? {
            self.at += size;
            if let Some(found) = self.take(frame, most)? {
                return Ok(found);
            }
        }
        // Only here does the rest move, so that many short frames don't move it again and again.
        self.buffer.drain(..self.at);
        self.at = 0;
        let mut chunk = vec![0; CHUNK];
        match (&*self.stream).read(&mut chunk) {
            Ok(0) => return Ok(Look::End),
            Ok(count) => {
                self.buffer.extend_from_slice(&chunk[..count]);
                self.heard = Instant::now();
            }
            Err(error)
                if error.kind() == ErrorKind::WouldBlock || error.kind() == ErrorKind::TimedOut =>
            {
                if self.heard.elapsed().as_secs() >= PATIENCE {
                    return Err(bad("the other side is silent"));
                }
                if self.heard.elapsed().as_secs() >= QUIET
                    && self.asked.elapsed().as_secs() >= QUIET
                {
                    self.asked = Instant::now();
                    http::send(&self.stream, &frame(PING, &[]))?;
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => (),
            Err(error) => return Err(error),
        }
        Ok(Look::Nothing)
    }

    /// Uses a frame. Returns what it ends, if it does.
    fn take(&mut self, next: Frame, most: usize) -> Result<Option<Look>> {
        match next.kind {
            PING => http::send(&self.stream, &frame(PONG, &next.data))?,
            PONG => (),
            CLOSE => {
                // The reason goes back, which is its first two bytes.
                let size = if next.data.len() < 2 { 0 } else { 2 };
                http::send(&self.stream, &frame(CLOSE, &next.data[..size]))?;
                return Ok(Some(Look::End));
            }
            MORE | TEXT | BYTES => {
                let mut message = match (self.message.take(), next.kind) {
                    (Some(message), MORE) => message,
                    (None, TEXT | BYTES) => Vec::new(),
                    _ => return Err(bad("the frames of a message are mixed up")),
                };
                if message.len() + next.data.len() > most {
                    return Err(bad("the message is too long"));
                }
                message.extend_from_slice(&next.data);
                if next.is_last {
                    return Ok(Some(Look::Message(message)));
                }
                self.message = Some(message);
            }
            _ => return Err(bad("the frame is of an unknown kind")),
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::{Frame, TEXT, answer_to, frame, read_frame, to_base64};

    /// Both from RFC 6455.
    #[test]
    fn known_examples() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        assert_eq!(answer_to(key), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        let bytes = [
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
        ];
        let hello = Frame {
            kind: TEXT,
            is_last: true,
            data: b"Hello".to_vec(),
        };
        assert_eq!(read_frame(&bytes, 5).unwrap(), Some((hello, 11)));
        for size in 0..11 {
            assert_eq!(read_frame(&bytes[..size], 5).unwrap(), None);
        }
        assert!(read_frame(&bytes, 4).is_err());
        assert_eq!(
            frame(TEXT, b"Hello"),
            [0x81, 5, 0x48, 0x65, 0x6c, 0x6c, 0x6f]
        );
        assert_eq!(frame(TEXT, &[0; 256])[..4], [0x81, 126, 1, 0]);
        assert_eq!(
            frame(TEXT, &[0; 65536])[..10],
            [0x81, 127, 0, 0, 0, 0, 0, 1, 0, 0]
        );
    }

    #[test]
    fn wrong_frames() {
        // No mask, an unknown form, and a ping that is split or too long.
        for bytes in [[0x81, 0x05], [0xc1, 0x85], [0x09, 0x80], [0x89, 0xfe]] {
            assert!(read_frame(&bytes, 100).is_err(), "{bytes:?}");
        }
    }

    /// From RFC 4648.
    #[test]
    fn base64() {
        for (text, code) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(to_base64(text.as_bytes()), code);
        }
    }
}
