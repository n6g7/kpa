//! A request's bytes with at most one file descriptor attached: what a
//! client's terminal travels on. Sending is plain `SCM_RIGHTS`; what
//! receiving does to the descriptor it gets is the OS's (`linux.rs`), so a
//! descriptor that arrives is close-on-exec whichever OS it came on.

use std::io::{self, IoSlice, Write};
use std::mem::MaybeUninit;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;

/// Sends `bytes` on `stream`, with `fd` attached to them if there is one,
/// so the receiver gets the descriptor together with the first of the bytes.
pub fn send_with_fd(
    mut stream: &UnixStream,
    bytes: &[u8],
    fd: Option<BorrowedFd<'_>>,
) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    let fds;
    if let Some(fd) = fd {
        fds = [fd];
        ancillary.push(SendAncillaryMessage::ScmRights(&fds));
    }
    let sent = sendmsg(
        stream,
        &[IoSlice::new(bytes)],
        &mut ancillary,
        SendFlags::empty(),
    )?;
    stream.write_all(&bytes[sent..])
}

/// What one [`recv_with_fd`] brought.
#[derive(Debug)]
pub enum Received {
    /// `len` bytes (none at end of file), and the descriptor that came with
    /// them if one did.
    Data { len: usize, fd: Option<OwnedFd> },
    /// More than one descriptor came with the bytes. None was kept.
    TooManyFds,
}

/// Reads what has arrived on `stream` into `buf`, taking at most one
/// descriptor that came with it. The descriptor is close-on-exec, so a
/// program the daemon starts later doesn't inherit it.
pub fn recv_with_fd(stream: &UnixStream, buf: &mut [u8]) -> io::Result<Received> {
    let mut arrived = imp::recv(stream, buf)?;
    // The control buffer is padded past one descriptor, so a second one can
    // fit in it: count them. A client sending more than the padding holds
    // gets the rest closed by the kernel, which only the truncation flag shows.
    if arrived.fds.len() > 1 || arrived.truncated {
        return Ok(Received::TooManyFds);
    }
    Ok(Received::Data {
        len: arrived.bytes,
        fd: arrived.fds.pop(),
    })
}

/// Sends `bytes` with every one of `fds` attached, which [`send_with_fd`]
/// never does: for tests of what the receiving end refuses.
#[cfg(test)]
pub(crate) fn send_with_fds(stream: &UnixStream, bytes: &[u8], fds: &[BorrowedFd<'_>]) {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    ancillary.push(SendAncillaryMessage::ScmRights(fds));
    sendmsg(
        stream,
        &[IoSlice::new(bytes)],
        &mut ancillary,
        SendFlags::empty(),
    )
    .expect("send");
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use rustix::io::{FdFlags, fcntl_getfd};

    use super::*;

    /// What `recv_with_fd` finds when `send` has put something on a socket
    /// pair.
    fn received(send: impl FnOnce(UnixStream)) -> Received {
        let (ours, theirs) = UnixStream::pair().expect("socket pair");
        send(ours);
        let mut buf = [0u8; 64];
        recv_with_fd(&theirs, &mut buf).expect("recv")
    }

    #[test]
    fn a_descriptor_arrives_with_the_bytes_it_was_sent_with() {
        let (spare, _other) = UnixStream::pair().expect("a descriptor to send");
        let Received::Data { len, fd } = received(|stream| {
            send_with_fd(&stream, b"hello\n", Some(spare.as_fd())).expect("send");
        }) else {
            panic!("expected data");
        };
        assert_eq!(len, 6);
        let fd = fd.expect("the descriptor");
        // Close-on-exec: a program the daemon starts later doesn't inherit it.
        assert!(fcntl_getfd(&fd).expect("flags").contains(FdFlags::CLOEXEC));
    }

    #[test]
    fn bytes_without_a_descriptor_arrive_without_one() {
        let Received::Data { len, fd } = received(|stream| {
            send_with_fd(&stream, b"hello\n", None).expect("send");
        }) else {
            panic!("expected data");
        };
        assert_eq!(len, 6);
        assert!(fd.is_none());
    }

    #[test]
    fn end_of_file_is_no_bytes() {
        let Received::Data { len, fd } = received(drop) else {
            panic!("expected data");
        };
        assert_eq!(len, 0);
        assert!(fd.is_none());
    }

    /// The receive buffer has room for two descriptors, so a second one is
    /// refused by counting, and any beyond that by the truncation the
    /// kernel reports.
    #[test]
    fn more_than_one_descriptor_is_refused() {
        let (a, _a) = UnixStream::pair().expect("descriptors to send");
        let (b, _b) = UnixStream::pair().expect("descriptors to send");
        let (c, _c) = UnixStream::pair().expect("descriptors to send");
        let (d, _d) = UnixStream::pair().expect("descriptors to send");

        for fds in [
            vec![a.as_fd(), b.as_fd()],
            vec![a.as_fd(), b.as_fd(), c.as_fd(), d.as_fd()],
        ] {
            let outcome = received(|stream| send_with_fds(&stream, b"hello\n", &fds));
            assert!(
                matches!(outcome, Received::TooManyFds),
                "{} descriptors: {outcome:?}",
                fds.len()
            );
        }
    }
}
