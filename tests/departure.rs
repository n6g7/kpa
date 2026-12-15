//! A requester that can't be watched for leaving: kpa takes it to have left,
//! so what waits on its departure token, a prompt, isn't raised for it.
//!
//! Its own test binary, with one test, because it lowers the process's limit
//! on open files and fills the descriptor table, which every thread of a
//! binary shares.

mod common;

use std::fs::File;
use std::os::unix::net::UnixStream;

use common::capture_stderr;
use kpa::transport::Departure;
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

/// The process's descriptor table, full: every descriptor it can have is
/// open, until this is dropped.
struct FullTable {
    held: Vec<File>,
    was: Rlimit,
}

impl FullTable {
    fn fill() -> FullTable {
        let was = getrlimit(Resource::Nofile);
        // The highest open descriptor, found by asking about each one.
        let highest = (0..was.current.unwrap_or(1024).min(65536))
            .filter(|&fd| {
                // SAFETY: only asked about, never used.
                let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd as i32) };
                rustix::io::fcntl_getfd(fd).is_ok()
            })
            .max()
            .expect("some descriptor is open");
        // Room for a few more than are open, so that filling the table is
        // quick wherever the limit was set.
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(highest + 32),
                maximum: was.maximum,
            },
        )
        .expect("lower the limit");
        let mut held = Vec::new();
        while let Ok(file) = File::open("/dev/null") {
            held.push(file);
        }
        FullTable { held, was }
    }
}

impl Drop for FullTable {
    fn drop(&mut self) {
        self.held.clear();
        setrlimit(Resource::Nofile, self.was).expect("put the limit back");
    }
}

#[test]
fn a_requester_that_cannot_be_watched_is_taken_to_have_left() {
    let (requester, connection) = UnixStream::pair().expect("socket pair");
    let departure = Departure::new(&connection);
    let mut token = None;

    let log = capture_stderr(|| {
        let _full = FullTable::fill();
        token = Some(departure.token());
    });

    // The requester is still there: nothing but the failure to watch it
    // cancelled the token.
    let token = token.expect("a token");
    assert!(token.is_cancelled());
    assert!(
        log.contains(" WARN  could not watch a requester leave"),
        "{log}"
    );

    // With descriptors to spare again, a requester is watched, and a token
    // that stays uncancelled is what a watched requester that stays has.
    let (other, other_connection) = UnixStream::pair().expect("socket pair");
    let other_departure = Departure::new(&other_connection);
    assert!(!other_departure.token().is_cancelled());
    drop((requester, other));
}
