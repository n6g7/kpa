//! macOS: `kqueue`, since `poll` has no event for a close that leaves bytes
//! unread: asked for nothing it reports no hang-up, and asked for `POLLIN` it
//! reports the bytes, again at every wait. The read filter on the connection,
//! edge-triggered (`EV_CLEAR`), reports the bytes once, without `EV_EOF`,
//! which is ignored, and marks the requester's close and its
//! `shutdown(SHUT_WR)` with `EV_EOF`, reading nothing. The same `kqueue`
//! waits for the stop signal.

use std::cell::Cell;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};

use rustix::buffer::spare_capacity;
use rustix::event::kqueue::{Event, EventFilter, EventFlags, kevent, kqueue};
use rustix::io::Errno;

use super::Wake;

pub(super) struct HangUp<'a> {
    queue: OwnedFd,
    /// The registration, made by the first wait that gets through, in the
    /// call that waits: made apart from it, a close that lands in between is
    /// not reported.
    changes: [Event; 2],
    registered: Cell<bool>,
    connection: BorrowedFd<'a>,
    stopped: BorrowedFd<'a>,
}

impl<'a> HangUp<'a> {
    pub(super) fn new(connection: BorrowedFd<'a>, stopped: BorrowedFd<'a>) -> io::Result<Self> {
        let queue = kqueue()?;
        let changes = [
            Event::new(
                EventFilter::Read(connection.as_raw_fd()),
                EventFlags::ADD | EventFlags::CLEAR,
                std::ptr::null_mut(),
            ),
            Event::new(
                EventFilter::Read(stopped.as_raw_fd()),
                EventFlags::ADD,
                std::ptr::null_mut(),
            ),
        ];
        Ok(HangUp {
            queue,
            changes,
            registered: Cell::new(false),
            connection,
            stopped,
        })
    }

    pub(super) fn wait(&self) -> io::Result<Wake> {
        let mut events: Vec<Event> = Vec::with_capacity(2);
        loop {
            events.clear();
            let changes = if self.registered.get() {
                &[]
            } else {
                &self.changes[..]
            };
            // SAFETY: both descriptors are borrowed for as long as `queue`.
            match unsafe { kevent(&self.queue, changes, spare_capacity(&mut events), None) } {
                Ok(_) => self.registered.set(true),
                Err(Errno::INTR) => continue,
                Err(err) => return Err(err.into()),
            }
            let mut hung_up = false;
            for event in &events {
                let EventFilter::Read(fd) = event.filter() else {
                    continue;
                };
                if event.flags().contains(EventFlags::ERROR) {
                    return Err(io::Error::other("the kqueue reported an error"));
                }
                if fd == self.stopped.as_raw_fd() {
                    return Ok(Wake::Stopped);
                }
                hung_up |=
                    fd == self.connection.as_raw_fd() && event.flags().contains(EventFlags::EOF);
            }
            if hung_up {
                return Ok(Wake::HungUp);
            }
        }
    }
}
