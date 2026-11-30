//! The browser socket, through a real socket: the in-process daemon of
//! `common`, with the browser's socket added the way `start_ssh_agent` adds
//! the agent's.

mod common;

use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use common::{BrowserSocket, InProcessDaemon, LoginEntry, ask_line, start_browser};
use kpa::display_session::DisplaySession;
use serde_json::{Value, json};

const SEED: &str = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP";

/// Databases written to a temp dir: `personal` and `work` serve logins, and
/// `private` opts out. Each holds one entry for `github.com`.
struct Setup {
    daemon: InProcessDaemon,
    socket: BrowserSocket,
    personal: PathBuf,
    _dir: tempfile::TempDir,
}

fn setup_on_desktop(on_desktop: bool) -> Setup {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = |name: &str| dir.path().join(format!("{name}.kdbx"));
    common::write_login_db(
        &path("personal"),
        &[
            LoginEntry {
                title: "GitHub",
                fields: &[
                    ("URL", "https://github.com"),
                    ("UserName", "alice"),
                    ("Password", "hunter2"),
                    ("otp", SEED),
                ],
            },
            LoginEntry {
                title: "Elsewhere",
                fields: &[("URL", "https://example.org"), ("Password", "x")],
            },
        ],
    );
    common::write_login_db(
        &path("work"),
        &[LoginEntry {
            title: "Work GitHub",
            fields: &[("URL", "github.com"), ("Password", "y")],
        }],
    );
    common::write_login_db(
        &path("private"),
        &[LoginEntry {
            title: "Private GitHub",
            fields: &[("URL", "github.com"), ("Password", "z")],
        }],
    );
    let config = |name: &str, extra: &str| {
        format!(
            "[[database]]\nname = {name:?}\npath = {:?}\n{extra}\n",
            path(name).display().to_string()
        )
    };
    let config = kpa::config::Config::parse(&format!(
        "{}{}{}",
        config("personal", ""),
        config("work", ""),
        config("private", "serve_logins = false"),
    ))
    .expect("valid config");
    let daemon = InProcessDaemon::with_requester_on(config, on_desktop);
    daemon.unlock("personal");
    daemon.unlock("private");
    let socket = start_browser(&daemon);
    Setup {
        daemon,
        socket,
        personal: path("personal"),
        _dir: dir,
    }
}

fn setup() -> Setup {
    setup_on_desktop(true)
}

fn logins(socket: &Path, origin: &str) -> Value {
    ask_line(
        socket,
        &json!({"v": 1, "op": "logins", "origin": origin}).to_string(),
    )
}

#[test]
fn logins_lists_the_matches_of_unlocked_databases_and_the_locked_ones() {
    let setup = setup();

    let answer = logins(&setup.socket.path, "https://github.com");

    let uuid = answer["logins"][0]["uuid"].clone();
    assert!(uuid.is_string(), "{answer}");
    assert_eq!(
        answer,
        json!({
            "v": 1,
            "ok": true,
            "logins": [{
                "db": "personal",
                "uuid": uuid,
                "title": "GitHub",
                "username": "alice",
                "has": ["username", "password", "totp"],
            }],
            "locked": ["work"],
        })
    );
}

#[test]
fn logins_for_a_site_with_no_login_lists_only_the_locked_databases() {
    let setup = setup();

    let answer = logins(&setup.socket.path, "https://nothing.example");

    assert_eq!(
        answer,
        json!({"v": 1, "ok": true, "logins": [], "locked": ["work"]})
    );
}

#[test]
fn a_database_that_opts_out_is_in_neither_logins_nor_locked() {
    let setup = setup();
    // Locked, and still no `Unlock private` line.
    setup.daemon.databases.lock("private").expect("a database");

    let answer = logins(&setup.socket.path, "https://github.com");

    assert_eq!(answer["locked"], json!(["work"]));
    let titles: Vec<&str> = answer["logins"]
        .as_array()
        .expect("logins")
        .iter()
        .map(|login| login["title"].as_str().expect("title"))
        .collect();
    assert_eq!(titles, ["GitHub"]);
}

#[test]
fn a_database_whose_file_changed_is_listed_under_locked() {
    let setup = setup();
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&setup.personal)
        .expect("the database file");
    file.write_all(b"changed").expect("write");

    let answer = logins(&setup.socket.path, "https://github.com");

    assert_eq!(
        answer,
        json!({"v": 1, "ok": true, "logins": [], "locked": ["personal", "work"]})
    );
}

#[test]
fn off_the_desktop_the_answer_is_no_display_and_nothing_is_listed() {
    let setup = setup_on_desktop(false);

    let answer = logins(&setup.socket.path, "https://github.com");

    assert_eq!(answer["v"], 1);
    assert_eq!(answer["ok"], false);
    assert_eq!(answer["error"], "no_display");
    assert!(answer.get("logins").is_none() && answer.get("locked").is_none());
}

#[test]
fn on_a_locked_or_missing_display_session_the_answer_is_no_display() {
    let setup = setup();
    for display_session in [
        DisplaySession::Locked {
            id: "test".to_string(),
            active: true,
        },
        DisplaySession::Unlocked {
            id: "test".to_string(),
            active: false,
        },
        DisplaySession::None,
    ] {
        setup.daemon.set_display(display_session.clone());

        let answer = logins(&setup.socket.path, "https://github.com");

        assert_eq!(answer["error"], "no_display", "{display_session:?}");
        assert!(answer.get("logins").is_none() && answer.get("locked").is_none());
    }
    // Once the screen is unlocked again the same request is answered.
    setup.daemon.set_display(DisplaySession::Unlocked {
        id: "test".to_string(),
        active: true,
    });
    assert_eq!(logins(&setup.socket.path, "https://github.com")["ok"], true);
}

#[test]
fn another_version_is_answered_with_the_one_kpa_speaks() {
    let setup = setup();

    let answer = ask_line(
        &setup.socket.path,
        r#"{"v":2,"op":"logins","origin":"https://github.com"}"#,
    );

    assert_eq!(answer["v"], 1);
    assert_eq!(answer["ok"], false);
    assert_eq!(answer["error"], "version_mismatch");
}

#[test]
fn an_origin_that_is_not_http_or_https_is_malformed() {
    let setup = setup();
    for origin in [
        "file:///etc/passwd",
        "chrome://extensions",
        "ftp://github.com",
        "github.com",
        "",
    ] {
        let answer = logins(&setup.socket.path, origin);
        assert_eq!(answer["error"], "malformed_request", "{origin:?}: {answer}");
        assert_eq!(answer["v"], 1);
    }
}

#[test]
fn a_request_that_is_not_one_is_malformed() {
    let setup = setup();
    for line in ["", "not json", "[]", r#"{"v":1}"#, r#"{"v":1,"op":"nope"}"#] {
        let answer = ask_line(&setup.socket.path, line);
        assert_eq!(answer["error"], "malformed_request", "{line:?}: {answer}");
    }
}

#[test]
fn an_oversized_request_is_refused() {
    let setup = setup();
    let mut stream = UnixStream::connect(&setup.socket.path).expect("connect");

    // More than the 64 KiB a request may be, with no newline in it. The
    // daemon answers once it has read its limit, and closes; what is left of
    // the write may fail.
    let _ = stream.write_all(&vec![b'a'; 1 << 20]);
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);

    let answer: Value = serde_json::from_str(answer.trim()).expect("an answer");
    assert_eq!(answer["error"], "malformed_request");
}

#[test]
fn a_request_with_a_file_descriptor_is_malformed() {
    let setup = setup();
    let (spare, _other) = UnixStream::pair().expect("a descriptor to send");
    let stream = UnixStream::connect(&setup.socket.path).expect("connect");
    let request = json!({"v": 1, "op": "logins", "origin": "https://github.com"}).to_string();

    kpa::socket::send_with_fd(
        &stream,
        format!("{request}\n").as_bytes(),
        Some(spare.as_fd()),
    )
    .expect("send");
    let mut answer = String::new();
    (&stream).read_to_string(&mut answer).expect("read");

    let answer: Value = serde_json::from_str(answer.trim()).expect("an answer");
    assert_eq!(answer["error"], "malformed_request");
}
