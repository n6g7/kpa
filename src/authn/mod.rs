//! Who is on the other end of a connection: plain facts about the caller,
//! read from its socket and the OS (`docs/headless.md` § 3). What those
//! facts allow is not decided here: that is [`authz`](crate::authz), asked
//! when a request is answered.
//!
//! A [`Requester`] names the peer by its uid, its [`Origin`] and its command
//! name. How the OS says each of them is in `linux.rs`: the peer's pid comes
//! from the socket, as a pidfd (`SO_PEERPIDFD`) where the kernel has it and
//! as a bare pid (`SO_PEERCRED`) otherwise, and its cgroup, read from
//! `/proc/<pid>/cgroup` when it connects, says whether it runs under the
//! user's service manager or the display session's scope. Which session is
//! the display session is not the peer's to say, so a [`Requester`] only
//! keeps the [`Origin`].
//!
//! A peer can also pass a terminal along with its request, for the daemon to
//! ask on when it can't ask on screen ([`Terminal`](crate::prompt::Terminal)).

use std::collections::HashMap;
use std::io;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use crate::prompt::{PromptOn, Terminal};

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;

/// The origin that every connection to a listening socket is taken to
/// have, in place of its peer's own, keyed by the socket's path. Empty
/// outside tests: [`Requester::of`] makes one lookup per connection.
static ASSUMED_ORIGINS: LazyLock<Mutex<HashMap<PathBuf, Origin>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Takes every connection to the listening socket at `socket_path` to come
/// from a peer at `origin`, for tests that run the daemon in-process and
/// drive it with the real CLI. Test-only: nothing in the daemon calls it, and
/// no CLI flag, environment variable, config key or request field reaches
/// it. Keyed by socket, so tests running in parallel, each with a socket of
/// its own, don't affect one another.
#[doc(hidden)]
pub fn assume_origin(socket_path: &Path, origin: Origin) {
    ASSUMED_ORIGINS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(socket_path.to_path_buf(), origin);
}

/// The origin `assume_origin` set for the socket `stream` was accepted on,
/// if it did.
fn assumed_origin(stream: &UnixStream) -> Option<Origin> {
    let address = stream.local_addr().ok()?;
    let path = address.as_pathname()?;
    ASSUMED_ORIGINS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(path)
        .cloned()
}

/// The uid this process acts as (its effective uid): the one every
/// same-user check compares against and the one kpa looks the user up by.
pub fn process_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Why [`check_peer_uid`] won't take a peer for the user it expected.
#[derive(Debug)]
pub enum PeerRefused {
    /// The peer is another user's, with this uid.
    OtherUid(u32),
    /// The OS can't say whose the peer is.
    Unknown(io::Error),
}

/// Refuses a `stream` whose peer is not the user `expected`: what a client
/// asks of the socket it connected to before it sends anything, mirroring
/// the check the serving side makes of each client. A peer whose uid can't
/// be read is refused like a mismatch, since a socket that can't say whose
/// it is is not one to trust with a request. `expected` is a parameter, not
/// [`process_uid`], so a test can give a mismatched one without needing a
/// second real uid.
pub fn check_peer_uid(stream: &UnixStream, expected: u32) -> Result<(), PeerRefused> {
    match imp::peer_uid(stream) {
        Ok(uid) if uid == expected => Ok(()),
        Ok(uid) => Err(PeerRefused::OtherUid(uid)),
        Err(err) => Err(PeerRefused::Unknown(err)),
    }
}

/// Where a peer runs, as the OS says it when the peer connects: the cgroup's
/// text on Linux. Opaque: nothing but [`authz::on_desktop`] judges it, and
/// no other module looks inside. It is `unknown` where the OS couldn't say,
/// which counts as outside the desktop.
///
/// [`authz::on_desktop`]: crate::authz::on_desktop
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin(Option<String>);

impl Origin {
    /// An origin the OS couldn't say.
    pub fn unknown() -> Origin {
        Origin(None)
    }

    /// The origin the OS describes as `text`. For the OS's own file of
    /// `authn` and for the tests of `authz`'s: no one else makes one from
    /// text.
    #[doc(hidden)]
    pub fn from_text(text: impl Into<String>) -> Origin {
        Origin(Some(text.into()))
    }

    /// The OS's text for the origin, if it said one. Read by `authz` alone.
    #[doc(hidden)]
    pub fn as_text(&self) -> Option<&str> {
        self.0.as_deref()
    }
}

/// Who is on the other end of a connection: plain facts about the caller,
/// read once when the connection is accepted ([`Requester::of`]) and handed
/// to everything that answers its requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requester {
    /// The caller's uid.
    pub uid: u32,
    /// Where the caller ran when it connected.
    pub origin: Origin,
    /// The caller's command name, for naming it to the user who may approve
    /// what it asked for (`docs/ssh-agent.md` § 6.8). `None` where it can't
    /// be read.
    pub command: Option<String>,
    /// A terminal the peer passed with its request. The daemon asks on it
    /// when the request prefers the terminal (`preferred`), and when it has
    /// to ask the user something and can't ask on screen.
    pub terminal: Option<Terminal>,
    /// Where the request asked to be asked, if it named a place
    /// (`Request::preferred_prompt`).
    pub preferred: Option<PromptOn>,
}

impl Requester {
    /// The peer on `stream`: its uid from the socket, and its origin and
    /// command name where they can be read.
    pub fn of(stream: &UnixStream) -> io::Result<Requester> {
        let uid = imp::peer_uid(stream)?;
        let origin = assumed_origin(stream).unwrap_or_else(|| imp::peer_origin(stream));
        Ok(Requester {
            uid,
            origin,
            command: imp::peer_command(stream),
            terminal: None,
            preferred: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::OwnedFd;

    use super::*;

    #[test]
    fn a_peer_of_another_uid_is_refused() {
        let (_ours, theirs) = UnixStream::pair().expect("socket pair");
        let other = process_uid().wrapping_add(1);

        let refused = check_peer_uid(&theirs, other).expect_err("a uid mismatch is refused");

        assert!(
            matches!(refused, PeerRefused::OtherUid(uid) if uid == process_uid()),
            "{refused:?}"
        );
    }

    #[test]
    fn a_peer_of_the_expected_uid_is_accepted() {
        let (_ours, theirs) = UnixStream::pair().expect("socket pair");

        check_peer_uid(&theirs, process_uid()).expect("our own uid is accepted");
    }

    #[test]
    fn a_peer_whose_uid_cannot_be_read_is_refused() {
        // The credential of a descriptor that is not a socket can't be read.
        let not_a_socket = UnixStream::from(OwnedFd::from(File::open("/dev/null").expect("open")));

        let refused = check_peer_uid(&not_a_socket, process_uid())
            .expect_err("an unreadable credential is refused");

        assert!(matches!(refused, PeerRefused::Unknown(_)), "{refused:?}");
    }

    #[test]
    fn the_requester_of_a_socket_pair_is_this_process() {
        let (ours, _theirs) = UnixStream::pair().expect("socket pair");

        let requester = Requester::of(&ours).expect("peer credentials");

        assert_eq!(requester.uid, process_uid());
        assert_ne!(requester.origin, Origin::unknown());
    }

    #[test]
    fn a_connection_to_a_socket_with_an_assumed_origin_has_that_origin() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (assumed, untouched) = (dir.path().join("assumed"), dir.path().join("untouched"));
        let accepted = |path: &Path| {
            let listener = std::os::unix::net::UnixListener::bind(path).expect("bind");
            let _client = UnixStream::connect(path).expect("connect");
            listener.accept().expect("accept").0
        };
        // An origin no OS reads from a peer, so that it can't be a real one.
        let forced_origin = Origin::from_text("assumed by this test");
        assume_origin(&assumed, forced_origin.clone());

        let forced = Requester::of(&accepted(&assumed)).expect("peer credentials");
        let own = Requester::of(&accepted(&untouched)).expect("peer credentials");

        assert_eq!(forced.origin, forced_origin);
        assert_ne!(own.origin, forced_origin);
        assert_eq!(forced.uid, own.uid);
        assert_eq!(forced.command, own.command);
    }
}
