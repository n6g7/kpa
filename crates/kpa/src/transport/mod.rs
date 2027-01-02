//! A Unix socket that serves one line of JSON and gives one answer per
//! connection, to the daemon's own user only. The control socket and the
//! browser socket are served by it: a front end writes a [`Handler`], and the
//! transport owns the connection.
//!
//! The limits below (request size, I/O deadlines, concurrent connections)
//! exist because one crashed daemon loses every unlocked database at once:
//! nothing a client sends, and nothing the system refuses, should be able to
//! take it down (`docs/threat-model.md` G-11). A peer whose uid is not the
//! daemon's is dropped unanswered, whatever the socket's mode; a request
//! over the size cap, or with more than one file descriptor attached, is
//! refused through [`Handler::malformed`] without reaching
//! [`Handler::answer`]. A response is written into a zeroizing buffer of
//! exactly its size.
//!
//! The transport knows nothing of what a request means. A file descriptor
//! that came with one is the front end's to judge, so it is handed on with the
//! connection it came on. Whether the requester has closed the connection
//! while a handler works is the handler's to ask ([`Departure`]): a handler
//! that doesn't ask is never told, and its request is answered whether or not
//! its requester stays.

mod deadline;
mod departure;
mod request;
mod response;

use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

pub use self::departure::Departure;
pub use self::request::MAX_REQUEST_LEN;
use self::request::{RequestLine, read_request};
use self::response::write_response;
use crate::authn::Requester;
use crate::authz;
use kpa_core::log;

/// How a front end answers the requests its socket receives.
pub trait Handler: Send + Sync + 'static {
    /// What the front end answers with, written as one line of JSON.
    type Response: Serialize;

    /// The answer to the request on `line`, newline excluded, from
    /// `requester`. The line is any bytes: not even UTF-8 is checked. Whoever
    /// answers logs what it wants of the answer before returning it, so the
    /// event is in the log by the time the client has seen the answer.
    ///
    /// `departure` tells whether the requester leaves before the answer is
    /// ready. Nothing ends the handler when it does: a handler that has
    /// something to end, such as a prompt, asks for its token.
    fn answer(
        &self,
        line: &[u8],
        requester: &Requester,
        descriptor: Option<PassedDescriptor<'_>>,
        departure: &Departure<'_>,
    ) -> Self::Response;

    /// The answer to a request that was refused before it was read as one:
    /// longer than [`MAX_REQUEST_LEN`] without a newline, or with more than
    /// one file descriptor attached.
    fn malformed(&self) -> Self::Response;
}

/// The one file descriptor that came with a request, and the connection it
/// came on.
pub struct PassedDescriptor<'a> {
    pub descriptor: OwnedFd,
    pub connection: &'a UnixStream,
}

/// How long a client gets, in all, to send its request, and again to take
/// its response. Each is one deadline taken before the first read or write,
/// not a timeout that restarts with every byte that moves. An `unlock` can
/// take much longer end to end — the user is typing — but that time is
/// spent between the read and the write, not inside either.
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Connections handled at once; past this, new ones are refused by
/// closing them. Each holds a thread and a descriptor, and one whose handler
/// asks to be told when its requester leaves holds a second thread and three
/// more descriptors. A flood should degrade into refusals rather than into the
/// host refusing a thread spawn.
const MAX_CONNECTIONS: usize = 64;

/// Holds one of the `MAX_CONNECTIONS` slots; releases it when dropped,
/// including when the thread it was moved into never gets to run.
struct ConnectionSlot(Arc<AtomicUsize>);

impl ConnectionSlot {
    fn acquire(active: &Arc<AtomicUsize>) -> Option<ConnectionSlot> {
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(ConnectionSlot(Arc::clone(active)))
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Accept connections forever, handling each on its own thread.
///
/// Nothing here can end the loop or the process: an `accept` error (out of
/// file descriptors, say) pauses briefly instead of spinning; a connection
/// over `MAX_CONNECTIONS`, or one the host won't spawn a thread for, is
/// dropped — the client sees it closed — and the loop carries on.
pub fn serve<H: Handler>(handler: Arc<H>, listener: UnixListener) {
    let active = Arc::new(AtomicUsize::new(0));
    let owner = crate::authn::process_uid();
    for conn in listener.incoming() {
        let stream = match conn {
            Ok(stream) => stream,
            Err(_) => {
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        let Some(slot) = ConnectionSlot::acquire(&active) else {
            continue;
        };
        let handler = Arc::clone(&handler);
        // On failure the closure — stream and slot with it — is dropped,
        // which closes the connection and releases the slot.
        let _ = thread::Builder::new().spawn(move || {
            let _slot = slot;
            handle_connection(handler.as_ref(), stream, owner, IO_TIMEOUT);
        });
    }
}

/// One connection: read exactly one request line, respond with exactly one
/// response line, done (`docs/protocol.md` § Connections — one-shot connections
/// by design, not a limitation).
///
/// A request that doesn't fit — longer than `MAX_REQUEST_LEN` without a
/// newline — gets [`Handler::malformed`], and so does one that comes with
/// more than one file descriptor. A socket error, or a client that hasn't sent
/// its whole line within `io_timeout`, just drops the connection; there's no
/// one left to tell. The response has `io_timeout` too, from when it is
/// ready.
///
/// A peer whose uid isn't `owner` (or whose credentials can't be read) is
/// dropped without a reply and without being read from. The socket's mode
/// already keeps other users out; this check covers a mode that ever
/// came out wrong.
fn handle_connection<H: Handler>(
    handler: &H,
    stream: UnixStream,
    owner: u32,
    io_timeout: Duration,
) {
    let requester = match Requester::of(&stream) {
        Ok(requester) if authz::may_connect(&requester, owner) => requester,
        Ok(requester) => {
            log::warn(format_args!(
                "rejected connection from uid {}",
                requester.uid
            ));
            return;
        }
        Err(err) => {
            log::warn(format_args!(
                "rejected connection: peer credentials unavailable: {err}"
            ));
            return;
        }
    };

    let response = {
        let mut buf = vec![0u8; MAX_REQUEST_LEN];
        match read_request(&stream, &mut buf, Instant::now() + io_timeout) {
            Ok(RequestLine::Closed) | Err(_) => return,
            Ok(RequestLine::TooLong | RequestLine::TooManyFds) => handler.malformed(),
            Ok(RequestLine::Line { len, fd }) => {
                let descriptor = fd.map(|descriptor| PassedDescriptor {
                    descriptor,
                    connection: &stream,
                });
                handler.answer(
                    &buf[..len],
                    &requester,
                    descriptor,
                    &Departure::new(&stream),
                )
            }
        }
    };

    write_response(&stream, &response, Instant::now() + io_timeout);
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::fd::AsFd;

    use serde_json::{Value, json};

    use super::*;
    use crate::socket;

    /// Answers with what it was handed: the line as text, whether a
    /// descriptor came with it, and `padding` bytes of filler.
    struct Echo {
        padding: usize,
    }

    impl Handler for Echo {
        type Response = Value;

        fn answer(
            &self,
            line: &[u8],
            _: &Requester,
            descriptor: Option<PassedDescriptor<'_>>,
            _: &Departure<'_>,
        ) -> Value {
            json!({
                "line": String::from_utf8_lossy(line),
                "descriptor": descriptor.is_some(),
                "padding": "x".repeat(self.padding),
            })
        }

        fn malformed(&self) -> Value {
            json!({"malformed": true})
        }
    }

    /// Waits until its requester has left, and tells the test whether it was
    /// told so within ten seconds.
    struct WaitsForLeaving(std::sync::mpsc::Sender<bool>);

    impl Handler for WaitsForLeaving {
        type Response = Value;

        fn answer(
            &self,
            _: &[u8],
            _: &Requester,
            _: Option<PassedDescriptor<'_>>,
            departure: &Departure<'_>,
        ) -> Value {
            let left = match departure.token().watch().expect("watch") {
                None => true,
                Some(watch) => {
                    deadline::readable_by(&watch, Instant::now() + Duration::from_secs(10)).is_ok()
                }
            };
            let _ = self.0.send(left);
            json!({})
        }

        fn malformed(&self) -> Value {
            json!({})
        }
    }

    const SHORT: Duration = Duration::from_millis(400);

    /// How far past a deadline a connection may be held before the thread
    /// serving it is taken to have missed it.
    const MARGIN: Duration = Duration::from_millis(500);

    /// Send `request` bytes to `handle_connection` over a socket pair and
    /// return whatever it replies.
    fn exchange(request: &[u8]) -> String {
        // The handler may stop reading early (at the size cap) and reply; a
        // write error from that is expected, not a failure.
        exchange_with(|mut ours| {
            let _ = ours.write_all(request);
        })
    }

    /// Like `exchange`, with `send` putting whatever it likes on the
    /// requester's end of the connection.
    fn exchange_with(send: impl FnOnce(&UnixStream)) -> String {
        let owner = crate::authn::process_uid();
        let (ours, theirs) = UnixStream::pair().expect("socket pair");
        thread::scope(|scope| {
            scope.spawn(|| handle_connection(&Echo { padding: 0 }, theirs, owner, IO_TIMEOUT));
            send(&ours);
            let _ = ours.shutdown(std::net::Shutdown::Write);
            let mut reply = String::new();
            let _ = (&ours).read_to_string(&mut reply);
            reply
        })
    }

    fn reply_value(reply: &str) -> Value {
        serde_json::from_str(reply).unwrap_or_else(|err| panic!("{reply:?}: {err}"))
    }

    #[test]
    fn a_request_is_answered_with_one_line() {
        let reply = exchange(b"hello\n");
        assert!(reply.ends_with('\n'), "{reply:?}");
        let value = reply_value(&reply);
        assert_eq!(value["line"], "hello");
        assert_eq!(value["descriptor"], false);
    }

    /// A client that sends one byte every half `io_timeout` never finishes
    /// its request inside the deadline, and is dropped at the deadline, not
    /// held as long as it keeps sending.
    #[test]
    fn a_client_trickling_its_request_is_dropped_at_the_deadline() {
        let owner = crate::authn::process_uid();
        let (ours, theirs) = UnixStream::pair().expect("socket pair");
        let started = Instant::now();

        let (held, reply) = thread::scope(|scope| {
            let handler = scope.spawn(|| {
                handle_connection(&Echo { padding: 0 }, theirs, owner, SHORT);
                started.elapsed()
            });
            for byte in b"{\"v\":1,\"op\":\"status\"}\n" {
                if (&ours).write_all(&[*byte]).is_err() {
                    break;
                }
                thread::sleep(SHORT / 2);
            }
            let held = handler.join().expect("the handler");
            let mut reply = String::new();
            let _ = (&ours).read_to_string(&mut reply);
            (held, reply)
        });

        assert!(
            held < SHORT + MARGIN,
            "the connection was held for {held:?}"
        );
        assert!(
            reply.is_empty(),
            "a request that never arrived got {reply:?}"
        );
    }

    /// A response far bigger than a socket's buffers, so that the write
    /// cannot finish before the reader has taken most of it.
    const PADDING: usize = 4 * 1024 * 1024;

    /// A client that reads its response a little at a time, never stalling
    /// for a whole `io_timeout`, can't hold the connection past the deadline
    /// either, however big the response is. The deadline runs from when the
    /// response starts to be written, which is when its first bytes reach
    /// the client.
    #[test]
    fn a_client_trickling_its_response_is_dropped_at_the_deadline() {
        let owner = crate::authn::process_uid();
        let (ours, theirs) = UnixStream::pair().expect("socket pair");
        (&ours).write_all(b"hello\n").expect("send");
        ours.set_read_timeout(Some(Duration::from_secs(30)))
            .expect("a read timeout");

        let (held, read) = thread::scope(|scope| {
            let handler = scope.spawn(|| {
                handle_connection(&Echo { padding: PADDING }, theirs, owner, SHORT);
                Instant::now()
            });
            let mut chunk = [0u8; 128 * 1024];
            let mut read = (&ours).read(&mut chunk).expect("the response begins");
            let began = Instant::now();
            // A little every half deadline, for long enough that a handler
            // that doesn't stop is seen not to.
            while began.elapsed() < SHORT + MARGIN * 4 {
                thread::sleep(SHORT / 2);
                match (&ours).read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => read += n,
                }
            }
            let ended = handler.join().expect("the handler");
            (ended.saturating_duration_since(began), read)
        });

        assert!(
            held < SHORT + MARGIN,
            "the connection was held for {held:?}"
        );
        assert!(read < PADDING, "{read} bytes were read before the cut");
    }

    #[test]
    fn an_unterminated_oversized_request_is_refused_not_buffered() {
        let reply = exchange(&vec![b'a'; 1 << 20]);
        assert_eq!(reply_value(&reply), json!({"malformed": true}));
    }

    #[test]
    fn a_line_is_handed_over_as_bytes_whatever_they_are() {
        let reply = exchange(b"\xff\xfe\n");
        assert_eq!(reply_value(&reply)["line"], "\u{fffd}\u{fffd}");
    }

    #[test]
    fn a_descriptor_that_came_with_the_request_is_handed_over() {
        let (spare, _other) = UnixStream::pair().expect("a descriptor to send");

        let reply = exchange_with(|ours| {
            socket::send_with_fd(ours, b"hello\n", Some(spare.as_fd())).expect("send");
        });

        assert_eq!(reply_value(&reply)["descriptor"], true);
    }

    #[test]
    fn a_request_with_more_than_one_descriptor_is_refused() {
        let (first, _first) = UnixStream::pair().expect("descriptors to send");
        let (second, _second) = UnixStream::pair().expect("descriptors to send");

        // In one message, and in two.
        let together = exchange_with(|ours| {
            socket::send_with_fds(ours, b"hello\n", &[first.as_fd(), second.as_fd()]);
        });
        let apart = exchange_with(|ours| {
            socket::send_with_fd(ours, b"he", Some(first.as_fd())).expect("send");
            socket::send_with_fd(ours, b"llo\n", Some(second.as_fd())).expect("send");
        });

        for reply in [together, apart] {
            assert_eq!(reply_value(&reply), json!({"malformed": true}));
        }
    }

    #[test]
    fn a_peer_of_another_uid_is_dropped_without_a_reply() {
        let (mut ours, theirs) = UnixStream::pair().expect("socket pair");
        ours.write_all(b"hello\n").expect("write");
        // Any uid other than ours stands in for a peer we must refuse.
        let other = crate::authn::process_uid().wrapping_add(1);

        thread::scope(|scope| {
            scope.spawn(|| handle_connection(&Echo { padding: 0 }, theirs, other, IO_TIMEOUT));
        });
        // The server closes with the request still unread, so the kernel may
        // reset the connection instead of ending it. Either way, no reply.
        let mut reply = Vec::new();
        let _ = ours.read_to_end(&mut reply);
        assert!(reply.is_empty(), "a refused peer got {reply:?}");
    }

    #[test]
    fn a_peer_of_our_uid_is_answered() {
        let (mut ours, theirs) = UnixStream::pair().expect("socket pair");
        ours.write_all(b"hello\n").expect("write");
        let owner = crate::authn::process_uid();

        thread::scope(|scope| {
            scope.spawn(|| handle_connection(&Echo { padding: 0 }, theirs, owner, IO_TIMEOUT));
        });
        let mut reply = String::new();
        ours.read_to_string(&mut reply).expect("read");
        assert!(reply.starts_with('{'), "expected a reply, got {reply:?}");
    }

    /// A handler that is working on a request is told when its requester
    /// closes the connection, and not before.
    #[test]
    fn a_handler_is_told_when_its_requester_closes_the_connection() {
        let (tell, told) = std::sync::mpsc::channel();
        let owner = crate::authn::process_uid();
        let (mut ours, theirs) = UnixStream::pair().expect("socket pair");
        ours.write_all(b"hello\n").expect("write");

        thread::scope(|scope| {
            scope.spawn(|| handle_connection(&WaitsForLeaving(tell), theirs, owner, IO_TIMEOUT));
            assert!(
                told.recv_timeout(Duration::from_millis(300)).is_err(),
                "told before the requester left"
            );

            drop(ours);

            assert_eq!(told.recv_timeout(Duration::from_secs(10)), Ok(true));
        });
    }
}
