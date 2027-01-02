//! macOS: `kqueue`, since `poll` with no events asked doesn't report a closed
//! pipe there. The read filter on the input, edge-triggered (`EV_CLEAR`),
//! marks the writer's close with `EV_EOF` and reads nothing: data the browser
//! sent ahead stays unread, and reports once, without `EV_EOF`, which is
//! ignored. The same `kqueue` waits for the socket to be readable.

use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::net::UnixStream;

use rustix::buffer::spare_capacity;
use rustix::event::kqueue::{Event, EventFilter, EventFlags, kevent, kqueue};
use rustix::io::Errno;

use super::InputHungUp;
use kpa_core::log;

pub(super) fn wait(stream: &UnixStream, input: BorrowedFd<'_>) -> Result<(), InputHungUp> {
    let (stream_fd, input_fd) = (stream.as_raw_fd(), input.as_raw_fd());
    let queue = match kqueue() {
        Ok(queue) => queue,
        Err(err) => {
            log::warn(format_args!(
                "could not watch stdin while waiting for kpa: {err}"
            ));
            return Ok(());
        }
    };
    let changes = [
        Event::new(
            EventFilter::Read(stream_fd),
            EventFlags::ADD,
            std::ptr::null_mut(),
        ),
        Event::new(
            EventFilter::Read(input_fd),
            EventFlags::ADD | EventFlags::CLEAR,
            std::ptr::null_mut(),
        ),
    ];
    let mut changes = &changes[..];
    let mut events: Vec<Event> = Vec::with_capacity(2);
    loop {
        events.clear();
        // SAFETY: both descriptors are borrowed from the caller, so they are
        // open for as long as `queue`, which this call ends.
        match unsafe { kevent(&queue, changes, spare_capacity(&mut events), None) } {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(err) => {
                log::warn(format_args!(
                    "could not watch stdin while waiting for kpa: {err}"
                ));
                return Ok(());
            }
        }
        // Registered by the first call that got through.
        changes = &[];
        // A hang-up wins over an answer that is there too, so the outcome
        // doesn't depend on which came first.
        let mut answering = false;
        for event in &events {
            let EventFilter::Read(fd) = event.filter() else {
                continue;
            };
            if event.flags().contains(EventFlags::ERROR) {
                log::warn(format_args!("could not watch stdin while waiting for kpa"));
                return Ok(());
            }
            if fd == input_fd && event.flags().contains(EventFlags::EOF) {
                return Err(InputHungUp);
            }
            answering |= fd == stream_fd;
        }
        if answering {
            return Ok(());
        }
    }
}
