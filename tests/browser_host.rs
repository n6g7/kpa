//! `kpa-browser-host`, the program, started the way a browser starts it: with
//! the browser's arguments, talking over its stdin and stdout, and finding the
//! browser socket under `$XDG_RUNTIME_DIR`.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::Value;

const HOST: &str = env!("CARGO_BIN_EXE_kpa-browser-host");

/// A host process, with the runtime directory it was given.
struct Host {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
}

impl Host {
    /// Starts the host with `args`, and `runtime_dir` as `$XDG_RUNTIME_DIR`
    /// (unset when `None`).
    fn start(args: &[&str], runtime_dir: Option<&Path>) -> Host {
        let mut command = Command::new(HOST);
        command
            .args(args)
            .env_remove("XDG_RUNTIME_DIR")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if let Some(dir) = runtime_dir {
            command.env("XDG_RUNTIME_DIR", dir);
        }
        let mut child = command.spawn().expect("spawn the host");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("stdout");
        Host {
            child,
            stdin,
            stdout,
        }
    }

    fn send(&mut self, body: &[u8]) {
        self.send_raw(&(body.len() as u32).to_ne_bytes());
        self.send_raw(body);
    }

    fn send_raw(&mut self, bytes: &[u8]) {
        let stdin = self.stdin.as_mut().expect("stdin is open");
        stdin.write_all(bytes).expect("write");
        stdin.flush().expect("flush");
    }

    fn receive(&mut self) -> Vec<u8> {
        let mut header = [0u8; 4];
        self.stdout.read_exact(&mut header).expect("a frame");
        let mut body = vec![0u8; u32::from_ne_bytes(header) as usize];
        self.stdout.read_exact(&mut body).expect("a frame's body");
        body
    }

    /// Closes the host's stdin and waits for it to exit; whether it succeeded.
    fn close_and_wait(mut self) -> bool {
        self.stdin = None;
        let mut rest = Vec::new();
        self.stdout.read_to_end(&mut rest).expect("read to the end");
        assert!(rest.is_empty(), "nothing more than the frames was written");
        self.child.wait().expect("wait").success()
    }
}

/// A runtime directory holding a browser socket that answers each connection
/// with the request line it read, wrapped as `{"echo": <line>}`.
fn runtime_dir_with_echo_daemon() -> (tempfile::TempDir, std::thread::JoinHandle<()>) {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(dir.path().join("kpa")).expect("mkdir");
    let listener = UnixListener::bind(dir.path().join("kpa").join("browser")).expect("bind");
    let daemon = std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("accept");
            let mut line = Vec::new();
            let mut byte = [0u8; 1];
            while stream.read(&mut byte).expect("read") == 1 && byte[0] != b'\n' {
                line.push(byte[0]);
            }
            if line == b"stop" {
                return;
            }
            let _ = writeln!(stream, "{{\"echo\":{}}}", String::from_utf8_lossy(&line));
        }
    });
    (dir, daemon)
}

fn stop_daemon(dir: &Path, daemon: std::thread::JoinHandle<()>) {
    let mut stream =
        std::os::unix::net::UnixStream::connect(dir.join("kpa").join("browser")).expect("connect");
    stream.write_all(b"stop\n").expect("write");
    daemon.join().expect("daemon thread");
}

#[test]
fn the_browsers_arguments_are_accepted_and_ignored() {
    let chromium: &[&str] = &["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"];
    let firefox: &[&str] = &[
        "/usr/lib/mozilla/native-messaging-hosts/kpa.json",
        "kpa@example.test",
    ];
    let none: &[&str] = &[];
    let hostile: &[&str] = &["--help", "--socket", "/nonexistent", "-x"];

    let (dir, daemon) = runtime_dir_with_echo_daemon();
    for args in [chromium, firefox, none, hostile] {
        let mut host = Host::start(args, Some(dir.path()));
        host.send(br#"{"v":1}"#);
        assert_eq!(host.receive(), br#"{"echo":{"v":1}}"#, "{args:?}");
        assert!(host.close_and_wait(), "{args:?}");
    }
    stop_daemon(dir.path(), daemon);
}

#[test]
fn it_relays_several_frames_and_exits_when_stdin_closes() {
    let (dir, daemon) = runtime_dir_with_echo_daemon();
    let mut host = Host::start(&[], Some(dir.path()));

    for n in 0..3 {
        let request = format!(r#"{{"n":{n}}}"#);
        host.send(request.as_bytes());
        assert_eq!(
            host.receive(),
            format!(r#"{{"echo":{request}}}"#).as_bytes()
        );
    }

    assert!(host.close_and_wait());
    stop_daemon(dir.path(), daemon);
}

#[test]
fn it_exits_when_stdin_closes_inside_a_frame() {
    let (dir, daemon) = runtime_dir_with_echo_daemon();
    let mut host = Host::start(&[], Some(dir.path()));
    host.send_raw(&100u32.to_ne_bytes());
    host.send_raw(b"{\"v\":");

    assert!(host.close_and_wait());
    stop_daemon(dir.path(), daemon);
}

#[test]
fn with_no_runtime_directory_it_answers_daemon_unreachable() {
    let mut host = Host::start(&[], None);
    host.send(br#"{"v":1}"#);

    let answer: Value = serde_json::from_slice(&host.receive()).expect("JSON");

    assert_eq!(answer["error"], "daemon_unreachable");
    assert!(host.close_and_wait());
}

/// A process of the user can open another's `/proc/<pid>/mem` only while the
/// other is dumpable (`docs/design.md` § Secrets). A process this test starts
/// is the control: if it can't be opened either, nothing is shown.
#[test]
fn the_host_forbids_core_dumps() {
    let mut control = Command::new("cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn cat");
    let control_mem = std::fs::File::open(format!("/proc/{}/mem", control.id()));
    let _ = control.kill();
    let _ = control.wait();
    if control_mem.is_err() {
        eprintln!("skipped: this process can't open a dumpable child's /proc/<pid>/mem");
        return;
    }

    let mut host = Host::start(&[], None);
    // An answer means the host has started, and so has hardened itself.
    host.send(br#"{"v":1}"#);
    host.receive();

    let mem = std::fs::File::open(format!("/proc/{}/mem", host.child.id()));
    let denied = mem.is_err();
    assert!(host.close_and_wait());
    assert!(denied, "the host's memory could be opened");
}
