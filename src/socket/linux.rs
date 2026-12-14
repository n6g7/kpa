//! Linux: receiving with `MSG_CMSG_CLOEXEC`, which makes the kernel set
//! close-on-exec on a descriptor as it installs it.

use std::io::{self, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, recvmsg};

/// What one receive brought, before it is judged.
pub(super) struct Arrived {
    /// The bytes read, none at end of file.
    pub bytes: usize,
    /// Every descriptor that fit in the control buffer, close-on-exec.
    pub fds: Vec<OwnedFd>,
    /// The control message didn't fit: a descriptor was closed unseen.
    pub truncated: bool,
}

/// Reads what has arrived on `stream` into `buf`, with room for a second
/// descriptor beside the one a request may carry.
pub(super) fn recv(stream: &UnixStream, buf: &mut [u8]) -> io::Result<Arrived> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let received = recvmsg(
        stream,
        &mut [IoSliceMut::new(buf)],
        &mut ancillary,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let mut fds = Vec::new();
    for message in ancillary.drain() {
        if let RecvAncillaryMessage::ScmRights(received) = message {
            fds.extend(received);
        }
    }
    Ok(Arrived {
        bytes: received.bytes,
        fds,
        truncated: received.flags.contains(ReturnFlags::CTRUNC),
    })
}
