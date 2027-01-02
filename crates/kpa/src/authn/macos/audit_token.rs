//! The audit token of the process on the other end of a socket, from
//! `LOCAL_PEERTOKEN`: the kernel's record of who connected, with the pid
//! and the audit session the process was in. macOS gives each login a
//! session of its own that every process started in it inherits and none
//! can leave without root.

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

/// An `audit_token_t`: eight 32-bit words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AuditToken([u32; 8]);

impl AuditToken {
    /// Where the pid and the audit session id sit in the token
    /// (`audit_token_to_pid`, `audit_token_to_asid`).
    const PID: usize = 5;
    const SESSION: usize = 6;

    /// The token of the peer of `stream`, as it was when it connected.
    pub(super) fn of_peer(stream: &UnixStream) -> io::Result<AuditToken> {
        let mut words = [0u32; 8];
        let mut len = size_of_val(&words) as libc::socklen_t;
        // SAFETY: `words` and `len` are live locals of the size passed in
        // `len`, and the kernel writes at most that many bytes.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERTOKEN,
                words.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        if len as usize != size_of_val(&words) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "LOCAL_PEERTOKEN returned a short token",
            ));
        }
        Ok(AuditToken(words))
    }

    #[cfg(test)]
    pub(super) fn from_words(words: [u32; 8]) -> AuditToken {
        AuditToken(words)
    }

    /// The peer's pid.
    pub(super) fn pid(&self) -> i32 {
        self.0[Self::PID] as i32
    }

    /// The id of the peer's audit session, or none for a process outside
    /// any session (the unset ids are 0 and -1).
    pub(super) fn session(&self) -> Option<i32> {
        Some(self.0[Self::SESSION] as i32).filter(|&session| session > 0)
    }

    /// The last component of the peer's executable path, which names the
    /// requester to the user who may approve what it asked for. It is read
    /// by pid after the connection, so a peer that exited and whose pid was
    /// reused is named wrongly: the name is for display and decides
    /// nothing. `None` where the path can't be read.
    pub(super) fn command(&self) -> Option<String> {
        let mut path = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: the buffer is live and `proc_pidpath` writes at most the
        // length passed.
        let written =
            unsafe { libc::proc_pidpath(self.pid(), path.as_mut_ptr().cast(), path.len() as u32) };
        let written = usize::try_from(written).ok().filter(|&n| n > 0)?;
        path.truncate(written);
        command_name(std::str::from_utf8(&path).ok()?)
    }
}

/// The last component of an executable `path`, if it has one.
fn command_name(path: &str) -> Option<String> {
    Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_string)
        .filter(|name| !name.is_empty())
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use super::*;

    #[test]
    fn the_token_holds_the_pid_and_the_audit_session() {
        let token = AuditToken::from_words([501, 501, 20, 501, 20, 4242, 100020, 7]);
        assert_eq!(token.pid(), 4242);
        assert_eq!(token.session(), Some(100020));
    }

    #[test]
    fn a_process_outside_every_session_has_none() {
        for unset in [0, u32::MAX] {
            let token = AuditToken::from_words([0, 0, 0, 0, 0, 1, unset, 0]);
            assert_eq!(token.session(), None, "{unset}");
        }
    }

    #[test]
    fn the_command_is_the_last_component_of_the_path() {
        assert_eq!(command_name("/usr/bin/ssh").as_deref(), Some("ssh"));
        assert_eq!(command_name("kpa").as_deref(), Some("kpa"));
        assert_eq!(command_name("/"), None);
        assert_eq!(command_name(""), None);
    }

    #[test]
    fn the_peer_of_a_connection_is_this_process() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("s");
        let listener = UnixListener::bind(&path).expect("bind");
        let _client = UnixStream::connect(&path).expect("connect");
        let (accepted, _) = listener.accept().expect("accept");

        let token = AuditToken::of_peer(&accepted).expect("peer token");

        assert_eq!(token.pid(), std::process::id() as i32);
        assert!(token.session().is_some());
        let own = std::env::current_exe().expect("own path");
        assert_eq!(
            token.command().as_deref(),
            own.file_name().and_then(|n| n.to_str())
        );
    }

    #[test]
    fn a_descriptor_that_is_not_a_socket_has_no_token() {
        let file = std::fs::File::open("/dev/null").expect("open");
        let not_a_socket = UnixStream::from(std::os::fd::OwnedFd::from(file));
        assert!(AuditToken::of_peer(&not_a_socket).is_err());
    }
}
