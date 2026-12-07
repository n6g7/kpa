//! The native messaging host's relay (`docs/browser.md` § 7.2): what
//! `kpa-browser-host` runs between the browser's stdin and stdout and the
//! browser socket.
//!
//! A native messaging frame is a 32-bit length in the machine's byte order and
//! that many bytes of UTF-8 JSON. The relay reads none of the JSON: each frame
//! goes as one line on a connection of its own, and the line kpa answers goes
//! back as one frame. The host answers itself only where kpa can't: a frame
//! too long for the socket, no daemon to ask (a socket another user answers
//! on is none), and an answer too long for the browser.
//!
//! While it waits for kpa's answer, the host watches its stdin. A browser that
//! closes it has ended the request: the host closes its connection to the
//! socket, which is how kpa learns of it, and stops.

use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::Errno;
use zeroize::Zeroize;

use super::proto::{Error, Response};
use crate::authn::{self, PeerRefused};
use crate::log;
use crate::transport::MAX_REQUEST_LEN;

/// The most a browser takes in one frame from a host: 1 MiB.
const MAX_ANSWER_LEN: usize = 1024 * 1024;

/// Relays every frame read from `input` to the browser socket at `socket`,
/// and writes the answers to `output`, until `input` ends, in the middle of a
/// frame or not, or hangs up while kpa is being waited on: the connection is
/// closed and that frame goes unanswered. `socket` is `None` where there is no
/// place to look for it: every frame is then answered `daemon_unreachable`.
///
/// Frames are answered in the order they arrive, one at a time. Fails only
/// when `input` or `output` does.
pub fn run(
    mut input: impl Read + AsFd,
    mut output: impl Write,
    socket: Option<&Path>,
) -> io::Result<()> {
    let mut answer = Answer::new();
    let daemon_uid = authn::process_uid();
    loop {
        let result = match read_frame(&mut input)? {
            Frame::Closed => return Ok(()),
            Frame::TooLong => Err(Error::MalformedRequest),
            Frame::Request(request) => {
                match relay(socket, daemon_uid, &request, &input, &mut answer) {
                    Ok(()) => Ok(()),
                    Err(Unanswered::Failed(error)) => Err(error),
                    Err(Unanswered::InputHungUp) => return Ok(()),
                }
            }
        };
        let sent = match result {
            Ok(()) => write_frame(&mut output, answer.line()),
            Err(error) => write_error(&mut output, error),
        };
        answer.wipe();
        sent?;
    }
}

/// What the browser sent next.
enum Frame {
    /// A frame's bytes, within [`MAX_REQUEST_LEN`].
    Request(Vec<u8>),
    /// A frame over [`MAX_REQUEST_LEN`], read and dropped so that the frames
    /// after it are still read at their boundaries.
    TooLong,
    /// The browser closed its end, at a frame's boundary or inside one.
    Closed,
}

fn read_frame(input: &mut impl Read) -> io::Result<Frame> {
    let mut header = [0u8; 4];
    if !fill(input, &mut header)? {
        return Ok(Frame::Closed);
    }
    let len = u32::from_ne_bytes(header) as usize;
    if len > MAX_REQUEST_LEN {
        let skipped = io::copy(&mut input.by_ref().take(len as u64), &mut io::sink())?;
        return Ok(if skipped == len as u64 {
            Frame::TooLong
        } else {
            Frame::Closed
        });
    }
    let mut request = vec![0u8; len];
    Ok(if fill(input, &mut request)? {
        Frame::Request(request)
    } else {
        Frame::Closed
    })
}

/// Fills `buf` from `input`; `false` if `input` ended first.
fn fill(input: &mut impl Read, buf: &mut [u8]) -> io::Result<bool> {
    match input.read_exact(buf) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(err) => Err(err),
    }
}

/// Why [`relay`] brought back no answer line.
#[derive(Debug, PartialEq, Eq)]
enum Unanswered {
    /// kpa couldn't be asked, or didn't answer: what the host answers instead.
    Failed(Error),
    /// The browser closed `input` while the host waited for kpa. It takes no
    /// answer, and the connection is closed so that kpa knows.
    InputHungUp,
}

impl From<Error> for Unanswered {
    fn from(error: Error) -> Unanswered {
        Unanswered::Failed(error)
    }
}

/// Sends `request` as one line on a new connection to `socket` and reads
/// kpa's answer line into `answer`, once the connection's peer is
/// `daemon_uid`: a listener of another uid, or one whose uid can't be read,
/// is sent nothing. Anything that goes wrong with the connection, from not
/// finding the socket to a peer that isn't the daemon's or a daemon that
/// closes it without answering, is [`Error::DaemonUnreachable`]. While kpa
/// takes its time, `input` is watched: if it hangs up, the connection is
/// dropped.
fn relay(
    socket: Option<&Path>,
    daemon_uid: u32,
    request: &[u8],
    input: &impl AsFd,
    answer: &mut Answer,
) -> Result<(), Unanswered> {
    let socket = socket.ok_or(Error::DaemonUnreachable)?;
    let mut stream = UnixStream::connect(socket).map_err(|_| Error::DaemonUnreachable)?;
    authn::check_peer_uid(&stream, daemon_uid).map_err(|refused| {
        match refused {
            PeerRefused::OtherUid(uid) => log::warn(format_args!(
                "not sending to {}: it belongs to uid {uid}, not us",
                socket.display()
            )),
            PeerRefused::Unknown(err) => log::warn(format_args!(
                "not sending to {}: its owner can't be read: {err}",
                socket.display()
            )),
        }
        Error::DaemonUnreachable
    })?;
    stream
        .write_all(request)
        .and_then(|()| stream.write_all(b"\n"))
        .map_err(|_| Error::DaemonUnreachable)?;
    wait_for_answer(&stream, input)?;
    Ok(answer.read_line(&mut stream)?)
}

/// Waits until kpa has begun to answer on `stream` (or has closed it), which
/// can take as long as the user takes to answer a prompt, or until the
/// browser has hung up `input`. What is waiting on `input` stays there to be
/// read: only a hang-up ends the wait, so frames the browser has sent ahead
/// are not consumed.
fn wait_for_answer(stream: &UnixStream, input: &impl AsFd) -> Result<(), Unanswered> {
    loop {
        let mut fds = [
            PollFd::new(stream, PollFlags::IN),
            PollFd::new(input, PollFlags::empty()),
        ];
        match poll(&mut fds, None) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            // A poll that fails leaves nothing to watch with: the answer is
            // waited for by reading, as it would be on any socket, and a
            // browser that closes stdin in the meantime is not noticed until
            // then.
            Err(err) => {
                log::warn(format_args!(
                    "could not watch stdin while waiting for kpa: {err}"
                ));
                return Ok(());
            }
        }
        if fds[1]
            .revents()
            .intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL)
        {
            return Err(Unanswered::InputHungUp);
        }
        if !fds[0].revents().is_empty() {
            return Ok(());
        }
    }
}

/// The buffer an answer is read into, wiped by [`Answer::wipe`] after each
/// frame and when it is dropped. It never grows: a buffer that grows
/// while an answer is read into it frees an unwiped copy at each
/// reallocation.
struct Answer {
    buf: Vec<u8>,
    /// How much of `buf` has been written to.
    filled: usize,
    /// Where the answer's line ends, once read.
    line_len: usize,
}

impl Answer {
    /// Room for the longest answer a browser takes and its newline.
    fn new() -> Answer {
        Answer {
            buf: vec![0; MAX_ANSWER_LEN + 1],
            filled: 0,
            line_len: 0,
        }
    }

    /// Reads one line from `from`: [`Error::TooLarge`] if it is over
    /// [`MAX_ANSWER_LEN`], and [`Error::DaemonUnreachable`] if `from` fails or
    /// ends before the line does.
    fn read_line(&mut self, from: &mut impl Read) -> Result<(), Error> {
        loop {
            if self.filled == self.buf.len() {
                return Err(Error::TooLarge);
            }
            let read = match from.read(&mut self.buf[self.filled..]) {
                Ok(0) => return Err(Error::DaemonUnreachable),
                Ok(read) => read,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(Error::DaemonUnreachable),
            };
            let new = self.filled..self.filled + read;
            self.filled += read;
            if let Some(newline) = self.buf[new.clone()].iter().position(|&b| b == b'\n') {
                self.line_len = new.start + newline;
                return Ok(());
            }
        }
    }

    /// The line read, newline excluded.
    fn line(&self) -> &[u8] {
        &self.buf[..self.line_len]
    }

    /// Zeroizes everything read so far.
    fn wipe(&mut self) {
        self.buf[..self.filled].zeroize();
        self.filled = 0;
        self.line_len = 0;
    }
}

impl Drop for Answer {
    fn drop(&mut self) {
        self.wipe();
    }
}

fn write_error(output: &mut impl Write, error: Error) -> io::Result<()> {
    let answer = serde_json::to_vec(&Response::Error(error)).map_err(io::Error::other)?;
    write_frame(output, &answer)
}

/// Writes `body` as one frame. `body` is at most [`MAX_ANSWER_LEN`] long.
fn write_frame(output: &mut impl Write, body: &[u8]) -> io::Result<()> {
    output.write_all(&(body.len() as u32).to_ne_bytes())?;
    output.write_all(body)?;
    output.flush()
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use serde_json::Value;

    use super::*;

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut bytes = (body.len() as u32).to_ne_bytes().to_vec();
        bytes.extend_from_slice(body);
        bytes
    }

    /// The frames in what the host wrote.
    fn frames(mut output: &[u8]) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        while !output.is_empty() {
            let (header, rest) = output.split_at(4);
            let len = u32::from_ne_bytes(header.try_into().unwrap()) as usize;
            let (body, rest) = rest.split_at(len);
            frames.push(body.to_vec());
            output = rest;
        }
        frames
    }

    fn error_code(body: &[u8]) -> String {
        let value: Value = serde_json::from_slice(body).expect("JSON");
        assert_eq!(value["v"], 3);
        assert_eq!(value["ok"], false);
        value["error"].as_str().expect("an error code").to_string()
    }

    /// A browser socket in a scratch directory.
    struct Daemon {
        listener: UnixListener,
        path: std::path::PathBuf,
        _dir: tempfile::TempDir,
    }

    impl Daemon {
        fn bind() -> Daemon {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("browser");
            let listener = UnixListener::bind(&path).expect("bind");
            Daemon {
                listener,
                path,
                _dir: dir,
            }
        }

        /// Answers one connection per element of `answers`, in order, with
        /// that element as the answer line's bytes (newline added), and
        /// returns the request lines it read.
        fn answering(&self, answers: Vec<Vec<u8>>) -> JoinHandle<Vec<Vec<u8>>> {
            let listener = self.listener.try_clone().expect("clone");
            thread::spawn(move || {
                answers
                    .into_iter()
                    .map(|mut answer| {
                        let (mut stream, _) = listener.accept().expect("accept");
                        let mut line = Vec::new();
                        let mut byte = [0u8; 1];
                        while stream.read(&mut byte).expect("read") == 1 && byte[0] != b'\n' {
                            line.push(byte[0]);
                        }
                        answer.push(b'\n');
                        let _ = stream.write_all(&answer);
                        line
                    })
                    .collect()
            })
        }

        /// Whether a connection is waiting to be accepted.
        fn has_connection(&self) -> bool {
            self.listener.set_nonblocking(true).expect("nonblocking");
            self.listener.accept().is_ok()
        }
    }

    /// What the host writes to its stdout, as a test reads it while the host
    /// runs.
    #[derive(Clone, Default)]
    struct Written(Arc<Mutex<Vec<u8>>>);

    impl Written {
        fn bytes(&self) -> Vec<u8> {
            self.0.lock().expect("written").clone()
        }
    }

    impl Write for Written {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("written").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// How many frames `bytes` holds whole, a cut one at its end not counted.
    fn whole_frames(mut bytes: &[u8]) -> usize {
        let mut count = 0;
        while let Some((header, rest)) = bytes.split_first_chunk::<4>() {
            let len = u32::from_ne_bytes(*header) as usize;
            if rest.len() < len {
                break;
            }
            bytes = &rest[len..];
            count += 1;
        }
        count
    }

    /// Runs the host on a stdin that is a pipe, written with `input`, and
    /// returns the frames it wrote. The browser keeps its end open until the
    /// host has answered every frame that came whole, as a browser does while
    /// it waits, and then closes it.
    fn relayed(input: Vec<u8>, socket: Option<&Path>) -> Vec<Vec<u8>> {
        let (stdin, mut browser) = io::pipe().expect("a pipe");
        let output = Written::default();
        let socket = socket.map(Path::to_path_buf);
        let host = thread::spawn({
            let output = output.clone();
            move || run(stdin, output, socket.as_deref())
        });
        // The host reads as this writes, so a frame over the pipe's buffer
        // goes through.
        browser.write_all(&input).expect("send the frames");
        let expected = whole_frames(&input);
        let deadline = Instant::now() + Duration::from_secs(30);
        while whole_frames(&output.bytes()) < expected {
            assert!(
                Instant::now() < deadline,
                "the host did not answer every frame"
            );
            thread::sleep(Duration::from_millis(2));
        }
        drop(browser);
        host.join().expect("the host's thread").expect("run");
        frames(&output.bytes())
    }

    #[test]
    fn a_frame_goes_as_one_line_and_the_answer_comes_back_as_one_frame() {
        let daemon = Daemon::bind();
        let served = daemon.answering(vec![
            br#"{"v":3,"ok":true,"logins":[],"locked":[]}"#.to_vec(),
        ]);
        let request = br#"{"v":3,"op":"logins","origin":"https://example.com"}"#;

        let answers = relayed(frame(request), Some(&daemon.path));

        assert_eq!(served.join().unwrap(), vec![request.to_vec()]);
        assert_eq!(
            answers,
            vec![br#"{"v":3,"ok":true,"logins":[],"locked":[]}"#.to_vec()]
        );
    }

    #[test]
    fn each_frame_gets_a_connection_of_its_own() {
        let daemon = Daemon::bind();
        let served = daemon.answering(vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]);
        let mut input = frame(b"a");
        input.extend(frame(b"b"));
        input.extend(frame(b"c"));

        let answers = relayed(input, Some(&daemon.path));

        assert_eq!(
            served.join().unwrap(),
            vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]
        );
        assert_eq!(
            answers,
            vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]
        );
    }

    #[test]
    fn a_frame_over_the_sockets_cap_is_refused_without_a_connection() {
        let daemon = Daemon::bind();
        let mut input = frame(&vec![b'x'; MAX_REQUEST_LEN + 1]);
        input.extend(frame(b"after"));
        let served = daemon.answering(vec![b"fine".to_vec()]);

        let answers = relayed(input, Some(&daemon.path));

        assert_eq!(answers.len(), 2);
        assert_eq!(error_code(&answers[0]), "malformed_request");
        assert_eq!(answers[1], b"fine");
        assert_eq!(served.join().unwrap(), vec![b"after".to_vec()]);
    }

    #[test]
    fn an_oversized_frame_alone_opens_no_connection() {
        let daemon = Daemon::bind();

        let answers = relayed(frame(&vec![b'x'; MAX_REQUEST_LEN + 1]), Some(&daemon.path));

        assert_eq!(answers.len(), 1);
        assert_eq!(error_code(&answers[0]), "malformed_request");
        assert!(!daemon.has_connection());
    }

    #[test]
    fn a_frame_of_exactly_the_cap_is_relayed() {
        let daemon = Daemon::bind();
        let served = daemon.answering(vec![b"ok".to_vec()]);
        let request = vec![b'x'; MAX_REQUEST_LEN];

        let answers = relayed(frame(&request), Some(&daemon.path));

        assert_eq!(answers, vec![b"ok".to_vec()]);
        assert_eq!(served.join().unwrap(), vec![request]);
    }

    #[test]
    fn with_no_daemon_the_host_answers_daemon_unreachable_itself() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("browser");
        let mut input = frame(b"{}");
        input.extend(frame(b"{}"));

        for socket in [Some(missing.as_path()), None] {
            let answers = relayed(input.clone(), socket);

            assert_eq!(answers.len(), 2);
            for answer in answers {
                assert_eq!(error_code(&answer), "daemon_unreachable");
            }
        }
    }

    /// A socket-pair peer has this process's uid, so a listener of another uid
    /// is simulated the way `check_peer_uid`'s own tests do: by giving `relay`
    /// a different uid to expect.
    #[test]
    fn a_listener_of_another_uid_is_sent_nothing_and_the_host_answers_daemon_unreachable() {
        let daemon = Daemon::bind();
        let served = daemon.answering(vec![
            br#"{"v":3,"ok":true,"logins":[],"locked":[]}"#.to_vec(),
        ]);
        let other = authn::process_uid().wrapping_add(1);
        let (stdin, _browser) = io::pipe().expect("a pipe");
        let mut answer = Answer::new();

        let result = relay(
            Some(&daemon.path),
            other,
            br#"{"v":3,"op":"logins","origin":"https://example.com"}"#,
            &stdin,
            &mut answer,
        );

        assert_eq!(result, Err(Unanswered::Failed(Error::DaemonUnreachable)));
        assert_eq!(served.join().unwrap(), vec![Vec::<u8>::new()]);
    }

    #[test]
    fn a_daemon_that_closes_without_answering_is_unreachable() {
        let daemon = Daemon::bind();
        let listener = daemon.listener.try_clone().unwrap();
        let closing = thread::spawn(move || drop(listener.accept().expect("accept")));

        let answers = relayed(frame(b"{}"), Some(&daemon.path));

        closing.join().unwrap();
        assert_eq!(error_code(&answers[0]), "daemon_unreachable");
    }

    #[test]
    fn an_answer_over_a_mebibyte_becomes_too_large() {
        let daemon = Daemon::bind();
        let served = daemon.answering(vec![vec![b'a'; MAX_ANSWER_LEN + 1]]);

        let answers = relayed(frame(b"{}"), Some(&daemon.path));

        let _ = served.join();
        assert_eq!(answers.len(), 1);
        assert_eq!(error_code(&answers[0]), "too_large");
    }

    #[test]
    fn an_answer_of_exactly_a_mebibyte_goes_back() {
        let daemon = Daemon::bind();
        let served = daemon.answering(vec![vec![b'a'; MAX_ANSWER_LEN]]);

        let answers = relayed(frame(b"{}"), Some(&daemon.path));

        served.join().unwrap();
        assert_eq!(answers, vec![vec![b'a'; MAX_ANSWER_LEN]]);
    }

    #[test]
    fn the_host_keeps_going_after_an_answer_it_could_not_relay() {
        let daemon = Daemon::bind();
        let served = daemon.answering(vec![vec![b'a'; MAX_ANSWER_LEN + 1], b"next".to_vec()]);
        let mut input = frame(b"{}");
        input.extend(frame(b"{}"));

        let answers = relayed(input, Some(&daemon.path));

        let _ = served.join();
        assert_eq!(error_code(&answers[0]), "too_large");
        assert_eq!(answers[1], b"next");
    }

    /// The browser ends a request by closing the host's stdin, and kpa learns
    /// of it from the host's connection closing. The host writes no answer.
    #[test]
    fn stdin_closing_while_the_host_waits_for_kpa_closes_its_connection() {
        let daemon = Daemon::bind();
        let (stdin, mut browser) = io::pipe().expect("a pipe");
        let output = Written::default();
        let host = thread::spawn({
            let (output, socket) = (output.clone(), daemon.path.clone());
            move || run(stdin, output, Some(&socket))
        });
        browser.write_all(&frame(b"{}")).expect("send the frame");
        let (mut connection, _) = daemon.listener.accept().expect("accept");
        connection
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("a read timeout");
        let mut line = [0u8; 3];
        connection.read_exact(&mut line).expect("the request line");
        assert_eq!(&line, b"{}\n");

        let closed = Instant::now();
        drop(browser);

        let mut rest = Vec::new();
        connection
            .read_to_end(&mut rest)
            .expect("the host closes its connection");
        let waited = closed.elapsed();
        host.join().expect("the host's thread").expect("run");
        assert!(rest.is_empty());
        assert!(output.bytes().is_empty(), "the host answered the browser");
        assert!(waited < Duration::from_secs(2), "closed after {waited:?}");
    }

    /// A browser that has closed stdin has given its frame up, so a frame whose
    /// stdin was closed with it is not answered, though kpa would answer it
    /// at once: the hang-up is seen before the answer, which makes this
    /// the same however fast kpa is. A browser keeps stdin open until it has
    /// its answer, and a tool that drives the host by hand has to too.
    #[test]
    fn a_frame_whose_stdin_was_closed_with_it_is_not_answered_even_by_a_quick_kpa() {
        let daemon = Daemon::bind();
        let served = daemon.answering(vec![br#"{"v":3,"ok":true}"#.to_vec()]);
        let (stdin, mut browser) = io::pipe().expect("a pipe");
        browser.write_all(&frame(b"{}")).expect("send the frame");
        drop(browser);
        let output = Written::default();

        run(stdin, output.clone(), Some(&daemon.path)).expect("run");

        assert_eq!(served.join().unwrap(), vec![b"{}".to_vec()]);
        assert!(
            output.bytes().is_empty(),
            "the host answered a browser that left"
        );
    }

    /// Frames the browser sent ahead are waiting, not hung up on: the host
    /// doesn't read them while it waits, and answers them in turn.
    #[test]
    fn frames_sent_ahead_are_still_there_when_the_host_has_waited() {
        let daemon = Daemon::bind();
        let listener = daemon.listener.try_clone().expect("clone");
        let slow = thread::spawn(move || {
            let mut seen = Vec::new();
            for answer in [b"one", b"two"] {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut line = Vec::new();
                let mut byte = [0u8; 1];
                while stream.read(&mut byte).expect("read") == 1 && byte[0] != b'\n' {
                    line.push(byte[0]);
                }
                thread::sleep(Duration::from_millis(200));
                let _ = writeln!(stream, "{}", String::from_utf8_lossy(answer));
                seen.push(line);
            }
            seen
        });
        let mut input = frame(b"a");
        input.extend(frame(b"b"));

        let answers = relayed(input, Some(&daemon.path));

        assert_eq!(answers, vec![b"one".to_vec(), b"two".to_vec()]);
        assert_eq!(slow.join().unwrap(), vec![b"a".to_vec(), b"b".to_vec()]);
    }

    #[test]
    fn it_stops_when_stdin_closes_between_frames() {
        assert!(relayed(Vec::new(), None).is_empty());
    }

    #[test]
    fn it_stops_when_stdin_closes_inside_a_frame() {
        let daemon = Daemon::bind();
        let whole = frame(b"{\"v\":1}");
        // Cut after each byte of the header, and of the body.
        for cut in 1..whole.len() {
            let answers = relayed(whole[..cut].to_vec(), Some(&daemon.path));
            assert!(answers.is_empty(), "cut at {cut}");
        }
        assert!(!daemon.has_connection());
    }

    #[test]
    fn it_stops_when_stdin_closes_inside_an_oversized_frame() {
        let mut input = ((MAX_REQUEST_LEN + 10) as u32).to_ne_bytes().to_vec();
        input.extend(vec![b'x'; 100]);

        assert!(relayed(input, None).is_empty());
    }

    #[test]
    fn a_frame_may_be_empty() {
        let daemon = Daemon::bind();
        let served = daemon.answering(vec![b"{}".to_vec()]);

        let answers = relayed(frame(b""), Some(&daemon.path));

        assert_eq!(served.join().unwrap(), vec![Vec::<u8>::new()]);
        assert_eq!(answers, vec![b"{}".to_vec()]);
    }

    #[test]
    fn the_daemon_unreachable_answer_is_in_the_protocols_shape() {
        let answers = relayed(frame(b"{}"), None);

        let value: Value = serde_json::from_slice(&answers[0]).unwrap();
        assert_eq!(value["v"], 3);
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"], "daemon_unreachable");
        assert_eq!(value.as_object().unwrap().len(), 4);
        assert!(value["detail"].is_string());
    }

    #[test]
    fn what_an_answer_was_read_into_is_wiped() {
        let mut answer = Answer::new();
        answer
            .read_line(&mut &b"{\"password\":\"hunter2\"}\nrest"[..])
            .expect("a line");
        assert_eq!(answer.line(), b"{\"password\":\"hunter2\"}");
        assert!(answer.buf.iter().any(|&byte| byte != 0));

        answer.wipe();

        assert!(answer.buf.iter().all(|&byte| byte == 0));
    }

    #[test]
    fn what_a_too_large_answer_was_read_into_is_wiped() {
        let mut answer = Answer::new();
        let oversized = vec![b'a'; MAX_ANSWER_LEN + 1];
        assert_eq!(answer.read_line(&mut &oversized[..]), Err(Error::TooLarge));

        answer.wipe();

        assert!(answer.buf.iter().all(|&byte| byte == 0));
    }
}
