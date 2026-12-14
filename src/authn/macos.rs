//! macOS: the peer's uid from `getpeereid`. Reading where a peer runs (its
//! audit session) and what it is called (its executable) is not built yet, so
//! this file reports every peer as outside the desktop and none with a
//! command name.

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use super::Origin;

/// The uid of the process on the other end of `stream`, from `getpeereid`:
/// the effective uid it had when it connected. Fails if the OS can't say,
/// and the caller must treat that as a refusal, not as a match.
pub(super) fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: `uid` and `gid` are live locals, and the descriptor is
    // borrowed from `stream`, so it is open.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

/// The origin of the peer: outside the desktop, for every peer, until the
/// audit session is read.
pub(super) fn peer_origin(_stream: &UnixStream) -> Origin {
    Origin::outside()
}

/// The peer's command name: none, until the executable is read.
pub(super) fn peer_command(_stream: &UnixStream) -> Option<String> {
    None
}

/// The origins tests give a requester: one on the desktop, which this file
/// reads no peer as yet, and one outside it, which it reads every peer as.
impl Origin {
    /// A peer on the desktop.
    #[doc(hidden)]
    pub fn desktop() -> Origin {
        Origin::from_text("desktop")
    }

    /// A peer outside the desktop.
    #[doc(hidden)]
    pub fn outside() -> Origin {
        Origin::from_text("outside")
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Requester, process_uid};
    use super::*;

    #[test]
    fn the_peer_of_a_socket_pair_is_this_user() {
        let (ours, _theirs) = UnixStream::pair().expect("socket pair");
        assert_eq!(peer_uid(&ours).expect("peer uid"), process_uid());
    }

    #[test]
    fn every_requester_is_outside_the_desktop_and_has_no_command_name() {
        let (ours, _theirs) = UnixStream::pair().expect("socket pair");

        let requester = Requester::of(&ours).expect("peer credentials");

        assert_eq!(requester.origin, Origin::outside());
        assert_eq!(requester.command, None);
    }
}
