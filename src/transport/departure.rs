//! Telling a handler that its requester has left.
//!
//! A connection carries one request, so once a handler has it the requester
//! sends nothing more and waits for the answer. A requester that has closed
//! the connection, or its end for writing, will not take the answer, and a
//! handler that is waiting on the user for it has nothing left to wait for.
//!
//! Only end of file or a hang-up counts, not a byte: a requester that sends
//! more is not leaving, and one that closes behind bytes nobody has read has
//! left all the same. On a connection that carries one request the bytes
//! are dropped ([`Departure::new`]); on one that carries many they are left
//! where they are, for the next frame to be read from ([`Departure::keeping_unread`]).
//! (The terminal prompt of a `control` request counts any readable byte,
//! since that connection carries nothing after its request.)

use std::cell::OnceCell;
use std::io;
use std::net::Shutdown;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::thread::{self, JoinHandle};

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::Errno;
use rustix::net::{RecvFlags, recv};

use crate::cancel::{CancelSource, CancelToken};
use crate::log;

#[cfg(target_os = "linux")]
#[path = "departure/linux.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "departure/macos.rs"]
mod imp;

use imp::HangUp;

/// What ended a wait of [`HangUp`].
#[derive(Debug, PartialEq, Eq)]
enum Wake {
    /// The requester closed the connection or its end for writing.
    HungUp,
    /// The stop signal arrived.
    Stopped,
}

/// Whether the requester of the request being answered has left. A handler
/// that works long enough for that to matter asks for [`Departure::token`].
pub struct Departure<'a> {
    connection: &'a UnixStream,
    /// Whether bytes the requester sends are left unread.
    peek: bool,
    watch: OnceCell<Watch>,
}

impl<'a> Departure<'a> {
    /// The departure of the requester on `connection`. Public so that tests
    /// outside this module, a front end's and `tests/`, can build one over a
    /// connection of their own.
    pub fn new(connection: &'a UnixStream) -> Departure<'a> {
        Departure {
            connection,
            peek: false,
            watch: OnceCell::new(),
        }
    }

    /// As [`Departure::new`], for a connection that carries several requests:
    /// what the requester sends after the one being answered, the start of
    /// its next, is not read, and doesn't make it a requester that has left.
    /// A requester that closes the connection, or its end for writing, is
    /// seen with such bytes unread too, and the watcher sleeps while they
    /// wait.
    pub fn keeping_unread(connection: &'a UnixStream) -> Departure<'a> {
        Departure {
            peek: true,
            ..Departure::new(connection)
        }
    }

    /// A token that is cancelled once the requester has closed the
    /// connection, or its end for writing, and once the handler has answered,
    /// when nothing waits on it any more.
    ///
    /// The connection is watched from the first call on, by a thread that
    /// ends with this `Departure`, so a handler that never asks costs
    /// nothing. Bytes the requester sends after its request are read and
    /// dropped, or left unread for a [`Departure::keeping_unread`] one. A requester
    /// that can't be watched, for want of a descriptor or a thread, is taken
    /// to have left: the token is cancelled, so what waits on it doesn't run.
    pub fn token(&self) -> CancelToken {
        self.watch
            .get_or_init(|| Watch::start(self.connection, self.peek))
            .left
            .clone()
    }
}

/// The watcher of one connection, and the token it cancels.
struct Watch {
    left: CancelToken,
    /// Absent where the connection could not be watched.
    watcher: Option<Watcher>,
}

struct Watcher {
    /// What the watcher also waits on: shut down to end it.
    stop: UnixStream,
    thread: JoinHandle<()>,
}

impl Watch {
    fn start(connection: &UnixStream, peek: bool) -> Watch {
        let gone = CancelSource::new();
        let left = gone.token();
        // `gone` is dropped, which cancels `left`, wherever this fails.
        let watcher = Watcher::spawn(connection, gone, peek)
            .inspect_err(|err| {
                log::warn(format_args!("could not watch a requester leave: {err}"));
            })
            .ok();
        Watch { left, watcher }
    }
}

impl Drop for Watch {
    /// Ends the watcher before the connection is let go of, so that nothing
    /// holds it open past the request.
    fn drop(&mut self) {
        if let Some(Watcher { stop, thread }) = self.watcher.take() {
            let _ = stop.shutdown(Shutdown::Both);
            let _ = thread.join();
        }
    }
}

impl Watcher {
    fn spawn(connection: &UnixStream, gone: CancelSource, peek: bool) -> io::Result<Watcher> {
        let connection = connection.try_clone()?;
        let (stop, stopped) = UnixStream::pair()?;
        let thread = thread::Builder::new()
            .name("requester watch".to_string())
            .spawn(move || watch(&connection, &stopped, gone, peek))?;
        Ok(Watcher { stop, thread })
    }
}

/// Waits until the requester has left or `stopped` reaches end of file, and
/// ends by dropping `gone`, which cancels its token.
fn watch(connection: &UnixStream, stopped: &UnixStream, gone: CancelSource, peek: bool) {
    if peek {
        watch_without_reading(connection, stopped);
    } else {
        watch_reading(connection, stopped);
    }
    drop(gone);
}

/// The watch of a connection that carries several requests: the OS says when
/// the requester has closed the connection or its end for writing, whatever
/// is waiting unread, and nothing is read.
fn watch_without_reading(connection: &UnixStream, stopped: &UnixStream) {
    let hang_up = match HangUp::new(connection.as_fd(), stopped.as_fd()) {
        Ok(hang_up) => hang_up,
        Err(err) => return log_unwatched(&err),
    };
    // A requester that has left, or a stop, ends the watch; so does a failure.
    if let Err(err) = hang_up.wait() {
        log_unwatched(&err);
    }
}

fn log_unwatched(err: &io::Error) {
    log::warn(format_args!(
        "could not keep watching a requester, which is taken to have left: {err}"
    ));
}

/// The watch of a connection that carries one request: what the requester
/// sends after it is read and dropped.
fn watch_reading(connection: &UnixStream, stopped: &UnixStream) {
    loop {
        let mut fds = [
            PollFd::new(connection, PollFlags::IN),
            PollFd::new(stopped, PollFlags::IN),
        ];
        match poll(&mut fds, None) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(err) => return log_unwatched(&err.into()),
        }
        if !fds[1].revents().is_empty() {
            return;
        }
        let ready = fds[0].revents();
        if ready.intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL) {
            return;
        }
        if ready.contains(PollFlags::IN) && requester_is_gone(connection) {
            return;
        }
    }
}

/// Whether the requester is gone: it has closed its end for writing, or the
/// connection failed. Reads a little of what it sent, if anything, and drops
/// it: a connection carries one request, and what follows is not read as
/// another. A reset is the requester closing with something unread, a
/// departure like any other; a failure of any other kind is logged.
fn requester_is_gone(connection: &UnixStream) -> bool {
    let mut dropped = [0u8; 512];
    match recv(connection, &mut dropped, RecvFlags::DONTWAIT) {
        Ok((0, _)) | Err(Errno::CONNRESET) => true,
        Ok(_) | Err(Errno::AGAIN | Errno::INTR) => false,
        Err(err) => {
            log::warn(format_args!(
                "could not read from a requester, which is taken to have left: {err}"
            ));
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::transport::deadline::readable_by;

    /// Whether `token` is cancelled within a generous wait. The wait only
    /// bounds a test that fails: a token that is cancelled is seen at once.
    fn cancelled_soon(token: &CancelToken) -> bool {
        let Some(watch) = token.watch().expect("watch") else {
            return true;
        };
        readable_by(&watch, Instant::now() + Duration::from_secs(10)).is_ok()
    }

    /// Whether `token` is still not cancelled after the watcher has had time
    /// to act on anything it was sent.
    fn stays_uncancelled(token: &CancelToken) -> bool {
        let Some(watch) = token.watch().expect("watch") else {
            return false;
        };
        readable_by(&watch, Instant::now() + Duration::from_millis(300)).is_err()
    }

    #[test]
    fn a_requester_that_closes_the_connection_has_left() {
        let (requester, connection) = UnixStream::pair().expect("socket pair");
        let departure = Departure::new(&connection);
        let token = departure.token();
        assert!(stays_uncancelled(&token));

        drop(requester);

        assert!(cancelled_soon(&token));
    }

    #[test]
    fn a_requester_that_closes_its_end_for_writing_has_left() {
        let (requester, connection) = UnixStream::pair().expect("socket pair");
        let departure = Departure::new(&connection);
        let token = departure.token();

        requester.shutdown(Shutdown::Write).expect("shutdown");

        assert!(cancelled_soon(&token));
    }

    #[test]
    fn a_requester_that_has_left_already_has_left_when_first_asked() {
        let (requester, connection) = UnixStream::pair().expect("socket pair");
        drop(requester);

        let token = Departure::new(&connection).token();

        assert!(cancelled_soon(&token));
    }

    /// What a requester sends after its request is not a departure, and
    /// doesn't keep the watcher from seeing one.
    #[test]
    fn a_requester_that_sends_more_has_not_left_until_it_closes() {
        let (mut requester, connection) = UnixStream::pair().expect("socket pair");
        let departure = Departure::new(&connection);
        let token = departure.token();

        requester.write_all(&[7u8; 4096]).expect("send");
        assert!(stays_uncancelled(&token));
        drop(requester);

        assert!(cancelled_soon(&token));
    }

    /// A requester that waits for its answer, with its end open for reading,
    /// can still be answered.
    #[test]
    fn a_requester_that_is_still_there_is_not_cancelled_and_can_be_answered() {
        let (requester, connection) = UnixStream::pair().expect("socket pair");
        let departure = Departure::new(&connection);
        let token = departure.token();

        assert!(stays_uncancelled(&token));
        (&connection).write_all(b"answer").expect("answer");
        drop(departure);
        drop(connection);

        let mut answer = String::new();
        std::io::Read::read_to_string(&mut &requester, &mut answer).expect("read");
        assert_eq!(answer, "answer");
    }

    /// What a requester sends after its request is not read, and is not a
    /// departure.
    #[test]
    fn a_keeping_unread_watch_leaves_what_the_requester_sent_unread() {
        let (mut requester, connection) = UnixStream::pair().expect("socket pair");
        let departure = Departure::keeping_unread(&connection);
        let token = departure.token();

        requester.write_all(&[7u8; 3]).expect("send");
        assert!(stays_uncancelled(&token));
        let mut next = [0u8; 3];
        std::io::Read::read_exact(&mut &connection, &mut next).expect("still there");
        assert_eq!(next, [7u8; 3]);

        assert!(stays_uncancelled(&token));
    }

    #[test]
    fn a_keeping_unread_watch_sees_a_requester_close_with_nothing_waiting() {
        let (requester, connection) = UnixStream::pair().expect("socket pair");
        let departure = Departure::keeping_unread(&connection);
        let token = departure.token();
        assert!(stays_uncancelled(&token));

        drop(requester);

        assert!(cancelled_soon(&token));
    }

    /// The bytes of a next request wait unread, and the requester closes.
    #[test]
    fn a_keeping_unread_watch_sees_a_requester_close_behind_unread_bytes() {
        let (mut requester, connection) = UnixStream::pair().expect("socket pair");
        let departure = Departure::keeping_unread(&connection);
        let token = departure.token();
        requester.write_all(&[7u8; 3]).expect("send");
        assert!(stays_uncancelled(&token));

        drop(requester);

        assert!(cancelled_soon(&token));
    }

    #[test]
    fn a_keeping_unread_watch_sees_a_requester_close_its_end_for_writing_behind_unread_bytes() {
        let (mut requester, connection) = UnixStream::pair().expect("socket pair");
        let departure = Departure::keeping_unread(&connection);
        let token = departure.token();
        requester.write_all(&[7u8; 3]).expect("send");
        assert!(stays_uncancelled(&token));

        requester.shutdown(Shutdown::Write).expect("shutdown");

        assert!(cancelled_soon(&token));
        let mut next = [0u8; 3];
        std::io::Read::read_exact(&mut &connection, &mut next).expect("still unread");
        assert_eq!(next, [7u8; 3]);
    }

    /// Bytes that arrive in pieces, before and after the watcher first looks,
    /// are no departure, and the watcher is asleep, not looping, meanwhile.
    #[test]
    fn a_keeping_unread_watch_with_bytes_waiting_sleeps_until_the_requester_leaves() {
        let (mut requester, connection) = UnixStream::pair().expect("socket pair");
        let (stop, stopped) = UnixStream::pair().expect("socket pair");
        requester.write_all(&[7u8; 3]).expect("send");
        let waiter = thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                let hang_up = HangUp::new(connection.as_fd(), stopped.as_fd()).expect("watch");
                let started = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
                let wake = hang_up.wait().expect("wait");
                let ended = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
                (
                    wake,
                    (ended.tv_sec - started.tv_sec) as f64
                        + (ended.tv_nsec - started.tv_nsec) as f64 / 1e9,
                )
            });
            for _ in 0..5 {
                thread::sleep(Duration::from_millis(100));
                requester.write_all(&[8u8]).expect("send");
                assert!(!waiter.is_finished(), "bytes are not a departure");
            }
            requester.shutdown(Shutdown::Write).expect("shutdown");
            waiter.join().expect("watcher")
        });
        drop(stop);
        assert_eq!(waiter.0, Wake::HungUp);
        assert!(
            waiter.1 < 0.05,
            "the watcher used {}s of CPU in 0.5 s",
            waiter.1
        );
    }

    /// A close that lands before, during or after the watcher's first wait is
    /// seen all the same.
    #[test]
    fn a_hang_up_is_seen_whenever_it_lands_against_the_first_wait() {
        for round in 0..500 {
            let (requester, connection) = UnixStream::pair().expect("socket pair");
            let (_stop, stopped) = UnixStream::pair().expect("socket pair");
            let wake = thread::scope(|scope| {
                let watcher = scope.spawn(|| {
                    HangUp::new(connection.as_fd(), stopped.as_fd())
                        .expect("watch")
                        .wait()
                        .expect("wait")
                });
                if round % 2 == 0 {
                    thread::yield_now();
                }
                drop(requester);
                watcher.join().expect("watcher")
            });
            assert_eq!(wake, Wake::HungUp, "round {round}");
        }
    }

    #[test]
    fn every_token_asked_for_is_the_one_token() {
        let (_requester, connection) = UnixStream::pair().expect("socket pair");
        let departure = Departure::new(&connection);

        assert_eq!(departure.token(), departure.token());
    }

    #[test]
    fn a_handler_that_never_asks_watches_nothing() {
        let (_requester, connection) = UnixStream::pair().expect("socket pair");
        let departure = Departure::new(&connection);

        assert!(departure.watch.get().is_none());
        departure.token();
        assert!(departure.watch.get().is_some());
    }

    /// The watcher holds a copy of the connection, which must not outlive
    /// the request: the requester sees the connection close with the
    /// departure, not later.
    #[test]
    fn the_connection_is_closed_once_the_departure_is_dropped() {
        let (requester, connection) = UnixStream::pair().expect("socket pair");
        let departure = Departure::new(&connection);
        let token = departure.token();

        drop(departure);
        drop(connection);

        let mut rest = Vec::new();
        std::io::Read::read_to_end(&mut &requester, &mut rest).expect("end of file");
        assert!(rest.is_empty());
        assert!(
            token.is_cancelled(),
            "the answered request's token is cancelled"
        );
    }
}
