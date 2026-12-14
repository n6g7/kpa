//! macOS: no `MSG_CMSG_CLOEXEC`, so `FD_CLOEXEC` is set on a descriptor
//! right after it arrives. Between the receive and the flag it would be
//! inherited by a program started meanwhile, so both happen under the
//! `spawn_gate` that the daemon's start of a prompt program takes too.

use std::io;
use std::os::unix::net::UnixStream;

use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};
use rustix::net::RecvFlags;

use super::{Arrived, receive};
use crate::spawn_gate::spawn_gate;

/// Reads what has arrived on `stream` into `buf`, every descriptor that came
/// with it close-on-exec once this returns. The caller waited for the data,
/// so the receive doesn't block with the gate held.
pub(super) fn recv(stream: &UnixStream, buf: &mut [u8]) -> io::Result<Arrived> {
    let _gate = spawn_gate();
    let arrived = receive(stream, buf, RecvFlags::empty())?;
    for fd in &arrived.fds {
        fcntl_setfd(fd, fcntl_getfd(fd)? | FdFlags::CLOEXEC)?;
    }
    Ok(arrived)
}
