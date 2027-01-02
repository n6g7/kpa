//! Linux: receiving with `MSG_CMSG_CLOEXEC`, which makes the kernel set
//! close-on-exec on a descriptor as it installs it.

use std::io;
use std::os::unix::net::UnixStream;

use rustix::net::RecvFlags;

use super::{Arrived, receive};

/// Reads what has arrived on `stream` into `buf`, every descriptor that came
/// with it close-on-exec from the moment it exists.
pub(super) fn recv(stream: &UnixStream, buf: &mut [u8]) -> io::Result<Arrived> {
    receive(stream, buf, RecvFlags::CMSG_CLOEXEC)
}
