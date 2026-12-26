// load PORT USERS SECONDS FILE: how many answers a second a JSON-RPC server on this computer gives
// to so many users at once.
//
// Each line of FILE is the body of a request. Each user has one connection, and asks again as soon
// as there is an answer. This prints how many answers came in a second, the middle and the 99th of
// 100 times in microseconds, how many megabytes came in a second, and how many answers were errors.
// Those don't count as answers.
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn find(bytes: &[u8], what: &[u8]) -> Option<usize> {
    bytes.windows(what.len()).position(|w| w == what)
}

fn connect(port: &str) -> TcpStream {
    let stream = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    stream.set_nodelay(true).unwrap();
    stream
}

/// Reads one answer, and returns the size of its body, whether it is an error, and whether the
/// server ends the connection after it. Without an answer, the server has ended it before.
fn answer(
    stream: &mut TcpStream,
    buffer: &mut Vec<u8>,
    chunk: &mut [u8],
) -> Option<(usize, bool, bool)> {
    buffer.clear();
    let (start, size, chunked, is_bad, ends) = loop {
        let n = stream.read(chunk).unwrap_or(0);
        if n == 0 && buffer.is_empty() {
            return None;
        }
        assert!(n > 0, "closed");
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(end) = find(buffer, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..end]).to_ascii_lowercase();
            let ends = head.contains("connection: close") || head.starts_with("http/1.0");
            let size = head
                .split("\r\n")
                .find_map(|l| l.strip_prefix("content-length:"))
                .map(|v| v.trim().parse::<usize>().unwrap());
            break (
                end + 4,
                size,
                head.contains("transfer-encoding: chunked"),
                !head[8..].starts_with(" 200"),
                ends,
            );
        }
    };
    if let Some(size) = size {
        while buffer.len() < start + size {
            let n = stream.read(chunk).unwrap();
            assert!(n > 0, "closed");
            buffer.extend_from_slice(&chunk[..n]);
        }
    } else if chunked {
        while !buffer.ends_with(b"0\r\n\r\n") {
            let n = stream.read(chunk).unwrap();
            assert!(n > 0, "closed");
            buffer.extend_from_slice(&chunk[..n]);
        }
    } else {
        assert!(ends, "no end");
        while let Ok(n) = stream.read(chunk) {
            if n == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..n]);
        }
    }
    let body = &buffer[start..];
    let (head, tail) = (
        &body[..body.len().min(80)],
        &body[body.len().saturating_sub(200)..],
    );
    Some((
        body.len(),
        is_bad
            || find(head, b"\"error\"").is_some()
            || (body.len() < 2000 && find(tail, b"\"error\"").is_some()),
        ends,
    ))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (port, users, seconds) = (
        args[1].clone(),
        args[2].parse::<usize>().unwrap(),
        args[3].parse::<f64>().unwrap(),
    );
    let text = std::fs::read_to_string(&args[4]).unwrap();
    let requests: Arc<Vec<Vec<u8>>> = Arc::new(text.lines().filter(|l| !l.is_empty()).map(|body| {
        format!("POST / HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }).collect());
    let (go, stop) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let threads: Vec<_> = (0..users)
        .map(|k| {
            let (port, requests, go, stop) =
                (port.clone(), requests.clone(), go.clone(), stop.clone());
            std::thread::spawn(move || {
                let mut stream = connect(&port);
                let (mut buffer, mut chunk) = (Vec::new(), vec![0; 1 << 18]);
                let (mut times, mut bytes, mut errors, mut again) = (Vec::new(), 0, 0, 0);
                let mut at = k * requests.len() / users;
                while !go.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_micros(100));
                }
                while !stop.load(Ordering::Relaxed) {
                    let begin = Instant::now();
                    let sent = stream.write_all(&requests[at % requests.len()]);
                    let found = match sent {
                        Ok(()) => answer(&mut stream, &mut buffer, &mut chunk),
                        Err(_) => None,
                    };
                    // Some servers end a connection after some time. The new one counts for the time too.
                    let Some((size, is_error, ends)) = found else {
                        stream = connect(&port);
                        again += 1;
                        continue;
                    };
                    if ends {
                        stream = connect(&port);
                        again += 1;
                    }
                    times.push(begin.elapsed().as_nanos() as u32);
                    bytes += size;
                    errors += is_error as usize;
                    at += 1;
                }
                (times, bytes, errors, again)
            })
        })
        .collect();
    std::thread::sleep(Duration::from_millis(100));
    let begin = Instant::now();
    go.store(true, Ordering::Relaxed);
    std::thread::sleep(Duration::from_secs_f64(seconds));
    stop.store(true, Ordering::Relaxed);
    let (mut all, mut bytes, mut errors, mut again) = (Vec::new(), 0, 0, 0);
    for t in threads {
        let (t, b, e, a) = t.join().unwrap();
        all.extend(t);
        bytes += b;
        errors += e;
        again += a;
    }
    let took = begin.elapsed().as_secs_f64();
    all.sort_unstable();
    let at = |p: f64| all[((all.len() - 1) as f64 * p) as usize] as f64 / 1000.0;
    if again > 0 {
        eprintln!("{again} new connections");
    }
    // Only answers without an error count.
    println!(
        "{:.0} {:.1} {:.1} {:.0} {errors}",
        (all.len() - errors) as f64 / took,
        at(0.5),
        at(0.99),
        bytes as f64 / took / 1e6
    );
}
