// Starting another build of the client, including ones that report readiness
// before binding the peer ports.
use super::*;
use std::ffi::OsString;
use std::io::{BufRead, BufReader};
use std::os::unix::process::CommandExt;
use std::process::{Child, ExitStatus, Stdio};
use std::sync::mpsc;

pub(super) fn program() -> OsString {
    std::env::var_os("CLIENT").unwrap_or_else(|| env!("CARGO_BIN_EXE_client").into())
}

// Keep the guard from spawn through reading the JWT and the last RPC. A wrapper
// may wait for its child instead of replacing itself with the client.
pub(super) struct Process(Option<Child>);

impl Process {
    pub(super) fn spawn(command: &mut Command) -> Self {
        Self(Some(command.process_group(0).spawn().unwrap()))
    }

    pub(super) fn id(&self) -> u32 {
        self.0.as_ref().unwrap().id()
    }

    pub(super) fn stop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = Command::new("kill")
                .args(["-KILL", "--", &format!("-{}", child.id())])
                .stderr(Stdio::null())
                .status();
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.stop();
    }
}

pub(super) struct Failure {
    pub(super) status: ExitStatus,
    pub(super) log: String,
    pub(super) error: String,
    pub(super) announced: bool,
    conflict: Option<SocketAddr>,
}

impl Failure {
    // A port-zero listener can get a concrete UDP conflict after TCP binds.
    // Only the bundled client uses this path and it must also emit the marker.
    pub(super) fn peer_conflict(&self, address: SocketAddr) -> bool {
        self.conflict_at(address)
            || (address.port() == 0
                && self.status.code() == Some(1)
                && self
                    .conflict
                    .is_some_and(|actual| actual.ip() == address.ip()))
    }

    pub(super) fn conflict_at(&self, address: SocketAddr) -> bool {
        self.status.code() == Some(1) && self.conflict == Some(address)
    }
}

// The last diagnostic of an older client is "<socket address>: <system error>".
// Use the OS code so this also works with translated diagnostics.
fn bind_conflict(line: &str) -> Option<SocketAddr> {
    let (address, error) = line.split_once(": ")?;
    let (_, number) = error.rsplit_once(" (os error ")?;
    let code = number.strip_suffix(')')?.parse().ok()?;
    if std::io::Error::from_raw_os_error(code).kind() != std::io::ErrorKind::AddrInUse {
        return None;
    }
    address.parse().ok()
}

#[derive(Default)]
struct Output {
    text: String,
    conflict: Option<SocketAddr>,
    announced: bool,
}

enum Report {
    Ready(String, String),
    Stdout(Output),
    Stderr(Output),
}

// Keep draining both pipes during the probe and after startup. Only the copy
// for panic messages is truncated. Parse diagnostics even after that limit.
fn read_startup(input: impl Read + Send + 'static, errors: bool, sender: mpsc::Sender<Report>) {
    std::thread::spawn(move || {
        let mut output = Output::default();
        let mut sent = false;
        for line in BufReader::new(input).lines().map_while(Result::ok) {
            if errors {
                eprintln!("{line}");
                if !line.is_empty() {
                    output.conflict = bind_conflict(&line);
                }
            } else if let Some((_, message)) = line.split_once(' ') {
                if let Some(address) = message.strip_prefix("address already in use: ") {
                    output.conflict = address.parse().ok();
                }
                if !sent
                    && let Some(addresses) =
                        message.strip_prefix("the consensus client can connect to ")
                    && let Some((engine, rpc)) = addresses.split_once(", and users to ")
                {
                    sent = true;
                    let _ = sender.send(Report::Ready(engine.into(), rpc.into()));
                }
                output.announced |= message.starts_with("other nodes can connect to")
                    || message.starts_with("the consensus client can connect to");
            }
            if output.text.len() + line.len() >= 64 * 1024 {
                output.text.clear();
            }
            if line.len() < 64 * 1024 {
                output.text.push_str(&line);
                output.text.push('\n');
            }
        }
        let _ = sender.send(if errors {
            Report::Stderr(output)
        } else {
            Report::Stdout(output)
        });
    });
}

// A TCP connect can succeed before the client has finished binding UDP.
// Wait for a reply to a read-only request before sending any test traffic.
fn probe(address: &str, end: Instant) -> std::io::Result<bool> {
    let left = || end.saturating_duration_since(Instant::now());
    let mut stream = TcpStream::connect_timeout(&address.parse().unwrap(), left())?;
    stream.set_write_timeout(Some(left()))?;
    let body = request("eth_chainId", "[]");
    write!(
        stream,
        "POST / HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )?;
    let mut answer = Vec::new();
    let mut buf = [0; 1024];
    while answer.len() < 8192 {
        stream.set_read_timeout(Some(left()))?;
        let count = stream.read(&mut buf)?;
        if count == 0 {
            break;
        }
        answer.extend_from_slice(&buf[..count]);
    }
    let text = String::from_utf8_lossy(&answer);
    Ok(text.starts_with("HTTP/1.1 200 ")
        && text
            .split_once("\r\n\r\n")
            .and_then(|(_, body)| parse(body.as_bytes()).ok())
            .is_some_and(|reply| reply.get("result").is_some()))
}

// The negative test inspects the raw announcement, even with CLIENT set.
// Ordinary external starts also verify the two explicit RPC addresses.
pub(super) fn launch(
    command: &mut Command,
    mut end: Instant,
    expected: Option<(&str, &str)>,
    external: bool,
) -> Result<(Process, String, String), Failure> {
    let has_peer_port = command.get_args().any(|arg| arg == "--listen");
    let mut process = Process::spawn(command.stdout(Stdio::piped()).stderr(Stdio::piped()));
    let child = process.0.as_mut().unwrap();
    let (sender, receiver) = mpsc::channel();
    read_startup(child.stdout.take().unwrap(), false, sender.clone());
    read_startup(child.stderr.take().unwrap(), true, sender);
    let mut log = Output::default();
    let mut error = Output::default();
    let mut probe_failed = false;
    while Instant::now() < end {
        let left = end.saturating_duration_since(Instant::now());
        match receiver.recv_timeout(left) {
            Ok(Report::Stdout(output)) => log = output,
            Ok(Report::Stderr(output)) => error = output,
            Ok(Report::Ready(engine, rpc)) => {
                if let Some((wanted, users)) = expected {
                    assert!(
                        engine == wanted && rpc == users,
                        "expected {wanted} and {users}, client announced {engine} and {rpc}"
                    );
                    if probe_failed {
                        continue;
                    }
                    if has_peer_port && !matches!(probe(&rpc, end), Ok(true)) {
                        // A reset alone is never a reason to retry. Drain the
                        // diagnostics and require a confirmed bind failure.
                        probe_failed = true;
                        end = end.min(Instant::now() + Duration::from_secs(5));
                        continue;
                    }
                }
                return Ok((process, engine, rpc));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => break,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if let Some(status) = child.try_wait().unwrap() {
                    let conflict = error.conflict.filter(|address| match log.conflict {
                        Some(reported) => reported == *address,
                        None => external,
                    });
                    return Err(Failure {
                        status,
                        log: log.text,
                        error: error.text,
                        announced: log.announced,
                        conflict,
                    });
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
    panic!(
        "timed out waiting for client readiness\n{}{}",
        log.text, error.text
    );
}

#[test]
fn recognizes_only_a_bind_conflict() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let error = TcpListener::bind(address).unwrap_err();
    assert_eq!(bind_conflict(&format!("{address}: {error}")), Some(address));
    assert_eq!(bind_conflict(&format!("genesis.json: {error}")), None);
    assert_eq!(
        bind_conflict(&format!("{address}: not valid JSON at byte 1")),
        None
    );
    assert_eq!(
        bind_conflict(&format!(
            "{address}: {}",
            std::io::Error::from_raw_os_error(2)
        )),
        None
    );
}

#[test]
fn a_bind_error_must_match_the_failed_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = listener.local_addr().unwrap();
    let other = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let error = TcpListener::bind(taken).unwrap_err();
    let fail = |out: &str, err: &str| {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "echo \"$1\"; echo \"$2\" >&2; exit 1",
            "test",
            out,
            err,
        ]);
        launch(
            &mut command,
            Instant::now() + Duration::from_secs(5),
            None,
            true,
        )
        .err()
        .unwrap()
    };
    let marker = format!("0 address already in use: {taken}");
    let diagnostic = format!("{taken}: {error}");
    let failure = fail(&marker, &diagnostic);
    assert!(failure.conflict_at(taken));
    assert!(!failure.conflict_at(other));
    assert!(!fail(&marker, &format!("{other}: {error}")).conflict_at(other));
    assert!(!fail(&marker, &format!("{taken}: permission denied")).conflict_at(taken));
    assert!(!fail("", &format!("{diagnostic}\nbad genesis")).conflict_at(taken));
}

#[test]
fn a_legacy_announcement_can_precede_a_late_udp_conflict() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let busy = socket.local_addr().unwrap();
    let error = UdpSocket::bind(busy).unwrap_err();
    // The old client announces RPC before it binds UDP. No RPC server answers.
    let mut command = Command::new("sh");
    command.args([
        "-c",
        r#"
        echo '0 the consensus client can connect to 127.0.0.1:1, and users to 127.0.0.1:0'
        printf '%70000s\n' x >&2
        echo "$1" >&2
        exit 1"#,
        "test",
        &format!("{busy}: {error}"),
        "--listen",
        &busy.to_string(),
    ]);
    let failure = launch(
        &mut command,
        Instant::now() + Duration::from_secs(5),
        Some(("127.0.0.1:1", "127.0.0.1:0")),
        true,
    )
    .err()
    .unwrap();
    assert!(failure.announced && failure.conflict_at(busy));
}

#[test]
fn dropping_a_wrapper_closes_its_childs_pipe() {
    let mut command = Command::new("sh");
    command
        .args(["-c", "sleep 20 & echo ready; wait"])
        .stdout(Stdio::piped());
    let mut process = Process::spawn(&mut command);
    let mut pipe = BufReader::new(process.0.as_mut().unwrap().stdout.take().unwrap());
    let mut line = String::new();
    pipe.read_line(&mut line).unwrap();
    assert_eq!(line, "ready\n");
    drop(process);
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(pipe.read_line(&mut line).unwrap());
    });
    assert_eq!(receiver.recv_timeout(Duration::from_secs(3)).unwrap(), 0);
}

#[test]
fn keeps_non_utf8_client_paths() {
    use std::os::unix::ffi::OsStringExt;
    let path = OsString::from_vec(b"/tmp/client-\xff".to_vec());
    // Run with a private environment, without changing CLIENT for other tests.
    if std::env::var_os("CLIENT").as_ref() == Some(&path) {
        assert_eq!(program(), path);
        return;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "startup::keeps_non_utf8_client_paths"])
        .env("CLIENT", path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}
