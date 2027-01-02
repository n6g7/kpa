//! Classifying a real client on macOS: the `kpa` binary connects to a
//! listener here, and the test reads the peer's audit token the way the
//! daemon does. A child starts in its parent's audit session, so the client
//! is on the desktop of a display session with the test's own session id, and
//! outside the desktop of any other.

#![cfg(target_os = "macos")]

use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Command, Stdio};

use kpa::authn::Requester;
use kpa::authz;
use kpa::display_session::DisplaySession;

#[test]
fn a_local_client_is_in_its_parents_audit_session_and_named_by_its_executable() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("sock");
    let listener = UnixListener::bind(&socket).unwrap();

    // The client sends its request and waits for an answer that never
    // comes, so it is still alive while its token is read.
    let mut client = Command::new(env!("CARGO_BIN_EXE_kpa"))
        .arg("--socket")
        .arg(&socket)
        .arg("status")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let (stream, _) = listener.accept().unwrap();

    let requester = Requester::of(&stream).expect("the peer's identity");
    let (ours, _theirs) = UnixStream::pair().unwrap();
    let own = Requester::of(&ours).expect("our own identity");
    assert_eq!(
        requester.origin, own.origin,
        "the client shares our session"
    );
    assert_eq!(requester.command.as_deref(), Some("kpa"));

    let session = own.origin.as_text().expect("an audit session").to_string();
    let same = DisplaySession::new(session.as_str(), false, true);
    let other = DisplaySession::new(format!("{session}0"), false, true);
    assert!(authz::on_desktop(&requester, &same));
    assert!(!authz::on_desktop(&requester, &other));
    assert!(!authz::on_desktop(&requester, &DisplaySession::None));

    drop(stream);
    let _ = client.kill();
    let _ = client.wait();
}
