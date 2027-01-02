//! macOS: the peer's uid from `getpeereid`, and its audit session and
//! command name from its audit token (`LOCAL_PEERTOKEN`), read when it
//! connects. The origin is the audit session's id as decimal text, the form
//! the display session's id has too, which `authz` compares.

mod audit_token;

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use self::audit_token::AuditToken;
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

/// The origin of the peer: its audit session's id. Unknown where the token
/// can't be read or the peer is in no session.
pub(super) fn peer_origin(stream: &UnixStream) -> Origin {
    AuditToken::of_peer(stream)
        .inspect_err(|err| {
            kpa_core::log::debug(format_args!("could not read the peer's audit token: {err}"));
        })
        .ok()
        .and_then(|token| token.session())
        .map_or_else(Origin::unknown, |session| {
            Origin::from_text(session.to_string())
        })
}

/// The peer's command name: the last component of its executable's path,
/// which names it to the user for display and decides nothing. `None` where
/// it can't be read.
pub(super) fn peer_command(stream: &UnixStream) -> Option<String> {
    AuditToken::of_peer(stream).ok()?.command()
}

/// The origins tests give a requester: one on the desktop of whichever
/// display session `authz::on_desktop` is asked about, and one outside it.
/// Neither is an audit session's id, so no peer is read as either.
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
    fn the_requester_of_a_socket_pair_is_in_this_process_audit_session_and_has_its_name() {
        let (ours, _theirs) = UnixStream::pair().expect("socket pair");

        let requester = Requester::of(&ours).expect("peer credentials");

        let own = AuditToken::of_peer(&ours)
            .expect("token")
            .session()
            .expect("session");
        assert_eq!(requester.origin, Origin::from_text(own.to_string()));
        let exe = std::env::current_exe().expect("own path");
        assert_eq!(
            requester.command.as_deref(),
            exe.file_name().and_then(|name| name.to_str())
        );
    }

    #[test]
    fn a_peer_whose_token_cannot_be_read_is_outside_the_desktop_with_no_name() {
        let file = std::fs::File::open("/dev/null").expect("open");
        let not_a_socket = UnixStream::from(std::os::fd::OwnedFd::from(file));

        assert_eq!(peer_origin(&not_a_socket), Origin::unknown());
        assert_eq!(peer_command(&not_a_socket), None);
    }
}
