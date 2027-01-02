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
use kpa_core::lock_cause::LockCause;
use serde_json::{Value, json};

const SEED: &str = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP";

/// Databases written to a temp dir: `personal` and `work` serve logins, and
/// `private` opts out. Each holds one entry for `github.com`.
struct Setup {
    daemon: InProcessDaemon,
    socket: BrowserSocket,
    personal: PathBuf,
    /// Where the password prompt's program writes what it was asked
    /// (`message`, `data`) before it answers.
    dir: tempfile::TempDir,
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
    // Answers with the fixtures' password, after writing down what it was
    // asked and its process id, saying it is up and waiting for as long as
    // `wait` exists.
    let prompt = format!(
        "printf %s \"$KPA_PROMPT_MESSAGE\" > {dir}/message; \
         printf %s \"$KPA_PROMPT_DATA\" > {dir}/data; \
         printf %s $$ > {dir}/pid; : > {dir}/up; \
         while [ -e {dir}/wait ]; do sleep 0.05; done; \
         printf %s {password}",
        dir = dir.path().display(),
        password = common::PASSWORD,
    );
    let config = kpa::config::Config::parse(&format!(
        "password_prompt = [\"/bin/sh\", \"-c\", {prompt:?}]\n{}{}{}",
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
        dir,
    }
}

fn setup() -> Setup {
    setup_on_desktop(true)
}

fn logins(socket: &Path, origin: &str) -> Value {
    ask_line(
        socket,
        &json!({"v": 3, "op": "logins", "origin": origin}).to_string(),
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
            "v": 3,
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
        json!({"v": 3, "ok": true, "logins": [], "locked": ["work"]})
    );
}

#[test]
fn a_database_that_opts_out_is_in_neither_logins_nor_locked() {
    let setup = setup();
    // Locked, and still no `Unlock private` line.
    setup
        .daemon
        .databases
        .lock("private", LockCause::UserRequest)
        .expect("a database");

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
        json!({"v": 3, "ok": true, "logins": [], "locked": ["personal", "work"]})
    );
}

#[test]
fn off_the_desktop_the_answer_is_no_display_and_nothing_is_listed() {
    let setup = setup_on_desktop(false);

    let answer = logins(&setup.socket.path, "https://github.com");

    assert_eq!(answer["v"], 3);
    assert_eq!(answer["ok"], false);
    assert_eq!(answer["error"], "no_display");
    assert!(answer.get("logins").is_none() && answer.get("locked").is_none());
}

#[test]
fn on_a_locked_or_missing_display_session_the_answer_is_no_display() {
    let setup = setup();
    for display_session in [
        DisplaySession::Locked {
            id: "test".into(),
            active: true,
        },
        DisplaySession::Unlocked {
            id: "test".into(),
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
        id: "test".into(),
        active: true,
    });
    assert_eq!(logins(&setup.socket.path, "https://github.com")["ok"], true);
}

#[test]
fn another_version_is_answered_with_the_one_kpa_speaks() {
    let setup = setup();

    for version in [1, 2, 4] {
        let answer = ask_line(
            &setup.socket.path,
            &format!(r#"{{"v":{version},"op":"logins","origin":"https://github.com"}}"#),
        );

        assert_eq!(answer["v"], 3);
        assert_eq!(answer["ok"], false);
        assert_eq!(answer["error"], "version_mismatch", "{version}");
    }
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
        assert_eq!(answer["v"], 3);
    }
}

#[test]
fn a_request_that_is_not_one_is_malformed() {
    let setup = setup();
    for line in ["", "not json", "[]", r#"{"v":3}"#, r#"{"v":3,"op":"nope"}"#] {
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
    let request = json!({"v": 3, "op": "logins", "origin": "https://github.com"}).to_string();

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

/// The uuid `logins` lists for the entry titled `title` of `https://github.com`.
fn uuid_of(socket: &Path, title: &str) -> Value {
    let answer = logins(socket, "https://github.com");
    answer["logins"]
        .as_array()
        .expect("logins")
        .iter()
        .find(|login| login["title"] == title)
        .unwrap_or_else(|| panic!("no login titled {title:?} in {answer}"))["uuid"]
        .clone()
}

fn fill(socket: &Path, origin: &str, db: &str, uuid: &Value, fields: &[&str]) -> Value {
    ask_line(
        socket,
        &json!({
            "v": 3, "op": "fill", "origin": origin, "db": db, "uuid": uuid, "fields": fields,
        })
        .to_string(),
    )
}

#[test]
fn a_fill_answers_with_the_fields_asked_for_and_the_current_code() {
    let setup = setup();
    let uuid = uuid_of(&setup.socket.path, "GitHub");

    let answer = fill(
        &setup.socket.path,
        "https://github.com",
        "personal",
        &uuid,
        &["username", "password", "totp"],
    );

    let code = answer["values"]["totp"]
        .as_str()
        .expect("a code")
        .to_string();
    assert!(
        code.len() >= 6 && code.chars().all(|c| c.is_ascii_digit()),
        "{answer}"
    );
    assert_eq!(
        answer,
        json!({
            "v": 3,
            "ok": true,
            "values": {"username": "alice", "password": "hunter2", "totp": code},
        })
    );

    let only_password = fill(
        &setup.socket.path,
        "https://login.github.com",
        "personal",
        &uuid,
        &["password"],
    );
    assert_eq!(
        only_password,
        json!({"v": 3, "ok": true, "values": {"password": "hunter2"}})
    );
}

/// The uuid of `personal`'s entry for `example.org`, which has no username.
fn uuid_of_other(socket: &Path) -> Value {
    let answer = logins(socket, "https://example.org");
    answer["logins"][0]["uuid"].clone()
}

#[test]
fn a_fill_that_cannot_be_answered_says_why() {
    let setup = setup();
    let socket = &setup.socket.path;
    let uuid = uuid_of(socket, "GitHub");
    let other = uuid_of_other(socket);
    let github = "https://github.com";

    // The code, and the database it is about.
    let failure = |answer: Value| {
        assert_eq!(answer["ok"], false, "{answer}");
        assert!(answer.get("values").is_none(), "{answer}");
        (
            answer["error"].as_str().expect("a code").to_string(),
            answer["db"].as_str().expect("a database").to_string(),
        )
    };
    let says = |code: &str, db: &str| (code.to_string(), db.to_string());

    // An entry that exists, for a page it doesn't belong to.
    assert_eq!(
        failure(fill(
            socket,
            "https://github.org",
            "personal",
            &uuid,
            &["password"]
        )),
        says("not_found", "personal")
    );
    assert_eq!(
        failure(fill(
            socket,
            "http://github.com",
            "personal",
            &uuid,
            &["password"]
        )),
        says("not_found", "personal")
    );
    // A field it lacks.
    assert_eq!(
        failure(fill(
            socket,
            "https://example.org",
            "personal",
            &other,
            &["password", "username"]
        )),
        says("field_empty", "personal")
    );
    // Databases that are unknown, opted out of, or locked.
    assert_eq!(
        failure(fill(socket, github, "nope", &uuid, &["password"])),
        says("unknown_db", "nope")
    );
    assert_eq!(
        failure(fill(socket, github, "private", &uuid, &["password"])),
        says("unknown_db", "private")
    );
    assert_eq!(
        failure(fill(socket, github, "work", &uuid, &["password"])),
        says("locked", "work")
    );
    // A field that is not one a fill takes, and none at all.
    for fields in [&["notes"][..], &[][..]] {
        let answer = fill(socket, github, "personal", &uuid, fields);
        assert_eq!(answer["error"], "malformed_request", "{fields:?}");
    }
}

#[test]
fn a_fill_of_a_database_whose_file_changed_is_stale() {
    let setup = setup();
    let uuid = uuid_of(&setup.socket.path, "GitHub");
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&setup.personal)
        .expect("the database file");
    file.write_all(b"changed").expect("write");

    let answer = fill(
        &setup.socket.path,
        "https://github.com",
        "personal",
        &uuid,
        &["password"],
    );

    assert_eq!(answer["error"], "stale");
    assert_eq!(answer["db"], "personal");
}

#[test]
fn off_the_desktop_a_fill_is_no_display_and_says_nothing_of_the_database() {
    let setup = setup_on_desktop(false);

    let answer = fill(
        &setup.socket.path,
        "https://github.com",
        "personal",
        &json!("00000000-0000-0000-0000-000000000000"),
        &["password"],
    );

    assert_eq!(answer["error"], "no_display");
    assert!(answer.get("values").is_none() && answer.get("db").is_none());
}

/// The gate is read once, when the request arrives (as `copy`'s is): a
/// request that passed it is answered whole, even if the screen locks while
/// it waits for the database; the next request is refused.
#[test]
fn a_screen_that_locks_during_a_fill_refuses_the_next_one() {
    let setup = setup();
    let socket = setup.socket.path.clone();
    let uuid = uuid_of(&socket, "GitHub");
    // Holding the database up keeps the fill inside the daemon.
    let held = setup.daemon.databases.open("personal").expect("unlocked");

    let waiting = {
        let (socket, uuid) = (socket.clone(), uuid.clone());
        std::thread::spawn(move || {
            fill(
                &socket,
                "https://github.com",
                "personal",
                &uuid,
                &["password"],
            )
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(300));
    setup.daemon.set_display(DisplaySession::Locked {
        id: "test".into(),
        active: true,
    });
    drop(held);

    let answered = waiting.join().expect("the fill");
    assert_eq!(answered["values"]["password"], "hunter2", "{answered}");
    let next = fill(
        &socket,
        "https://github.com",
        "personal",
        &uuid,
        &["password"],
    );
    assert_eq!(next["error"], "no_display");
}

#[test]
fn a_fill_resets_the_idle_timer_and_logins_does_not() {
    let setup = setup();
    let socket = &setup.socket.path;
    let uuid = uuid_of(socket, "GitHub");
    let at = kpa_core::clock::Moment::now() + std::time::Duration::from_secs(10);
    let idle_left = || {
        setup
            .daemon
            .databases
            .open("personal")
            .expect("unlocked")
            .idle_left(at)
    };
    let start = idle_left();
    std::thread::sleep(std::time::Duration::from_millis(20));

    logins(socket, "https://github.com");
    let after_logins = idle_left();
    std::thread::sleep(std::time::Duration::from_millis(20));
    fill(
        socket,
        "https://github.com",
        "personal",
        &uuid,
        &["password"],
    );
    let after_fill = idle_left();

    assert_eq!(after_logins, start);
    assert!(
        after_fill > after_logins,
        "{after_logins:?} then {after_fill:?}"
    );
}

fn unlock(socket: &Path, origin: &str, db: &str) -> Value {
    ask_line(
        socket,
        &json!({"v": 3, "op": "unlock", "origin": origin, "db": db}).to_string(),
    )
}

#[test]
fn an_unlock_asks_on_screen_for_the_page_and_the_database_then_lists_its_logins() {
    let setup = setup();
    let socket = &setup.socket.path;
    assert_eq!(
        logins(socket, "https://github.com")["locked"],
        json!(["work"])
    );

    let answer = unlock(socket, "https://github.com/login", "work");

    assert_eq!(answer, json!({"v": 3, "ok": true}));
    let message = std::fs::read_to_string(setup.dir.path().join("message")).expect("message");
    assert_eq!(
        message,
        "Unlock database work to find a login for github.com?"
    );
    let data = std::fs::read_to_string(setup.dir.path().join("data")).expect("data");
    let data: Value = serde_json::from_str(&data).expect("JSON data");
    assert_eq!(
        data,
        json!({"v": 1, "database": "work", "site": "github.com"})
    );
    let listed = logins(socket, "https://github.com");
    assert_eq!(listed["locked"], json!([]));
    let titles: Vec<&str> = listed["logins"]
        .as_array()
        .expect("logins")
        .iter()
        .map(|login| login["title"].as_str().expect("title"))
        .collect();
    assert_eq!(titles, ["GitHub", "Work GitHub"]);
}

#[test]
fn an_unlock_that_cannot_happen_says_why() {
    let setup = setup();
    let socket = &setup.socket.path;
    let says = |answer: Value| {
        (
            answer["error"].as_str().expect("an error").to_string(),
            answer["db"].as_str().map(str::to_string),
        )
    };

    assert_eq!(
        says(unlock(socket, "https://github.com", "nope")),
        ("unknown_db".to_string(), Some("nope".to_string()))
    );
    assert_eq!(
        says(unlock(socket, "https://github.com", "private")),
        ("unknown_db".to_string(), Some("private".to_string()))
    );
    let answer = unlock(socket, "ftp://github.com", "work");
    assert_eq!(answer["error"], "malformed_request");
    // Nothing was asked.
    assert!(!setup.dir.path().join("message").exists());
}

#[test]
fn off_the_desktop_or_with_the_screen_locked_an_unlock_asks_nothing() {
    let off_the_desktop = setup_on_desktop(false);
    let answer = unlock(&off_the_desktop.socket.path, "https://github.com", "work");
    assert_eq!(answer["error"], "no_display");
    assert!(!off_the_desktop.dir.path().join("message").exists());

    let locked = setup();
    locked.daemon.set_display(DisplaySession::Locked {
        id: "test".into(),
        active: true,
    });
    let answer = unlock(&locked.socket.path, "https://github.com", "work");
    assert_eq!(answer["error"], "no_display");
    assert!(!locked.dir.path().join("message").exists());
    // The refusal gave the claim back: the database can still be unlocked.
    locked.daemon.set_display(DisplaySession::Unlocked {
        id: "test".into(),
        active: true,
    });
    let answer = unlock(&locked.socket.path, "https://github.com", "work");
    assert_eq!(answer["ok"], true, "{answer}");
}

/// An unlock outlives the popup that asked, so a requester that closes its
/// connection while the prompt is up doesn't end it: the prompt stays, and
/// what the user answers unlocks the database.
#[test]
fn an_unlock_goes_on_when_its_requester_leaves() {
    use std::time::{Duration, Instant};

    let setup = setup();
    let file = |name: &str| setup.dir.path().join(name);
    std::fs::write(file("wait"), "").expect("hold the prompt");
    let mut requester = UnixStream::connect(&setup.socket.path).expect("connect");
    let request = json!({"v": 3, "op": "unlock", "origin": "https://github.com", "db": "work"});
    requester
        .write_all(format!("{request}\n").as_bytes())
        .expect("send");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !file("up").exists() {
        assert!(Instant::now() < deadline, "the prompt was never shown");
        std::thread::sleep(Duration::from_millis(10));
    }
    let pid = std::fs::read_to_string(file("pid")).expect("the program's pid");
    let pid = rustix::process::Pid::from_raw(pid.parse().expect("a pid")).expect("a pid");

    drop(requester);

    // Long enough that a daemon that ended the prompt on this would have.
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        rustix::process::test_kill_process(pid).is_ok(),
        "the prompt was ended"
    );
    assert!(setup.daemon.databases.open("work").is_err());
    std::fs::remove_file(file("wait")).expect("release the prompt");
    while setup.daemon.databases.open("work").is_err() {
        assert!(Instant::now() < deadline, "the database was never unlocked");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn search(socket: &Path, origin: &str, query: &str) -> Value {
    ask_line(
        socket,
        &json!({"v": 3, "op": "search", "origin": origin, "query": query}).to_string(),
    )
}

#[test]
fn a_search_finds_logins_of_the_unlocked_databases_that_serve_logins() {
    let setup = setup();

    let answer = search(&setup.socket.path, "https://github.com", "github");

    let uuid = answer["results"][0]["uuid"].clone();
    assert!(uuid.is_string(), "{answer}");
    // `work` is locked and `private` opts out: neither is searched, and
    // neither is listed.
    assert_eq!(
        answer,
        json!({
            "v": 3,
            "ok": true,
            "results": [{
                "db": "personal",
                "uuid": uuid,
                "title": "GitHub",
                "username": "alice",
                "has": ["username", "password", "totp"],
                "host": "github.com",
                "matches_origin": true,
            }],
        })
    );
}

#[test]
fn a_search_says_which_results_are_not_for_the_page_and_a_blank_query_finds_nothing() {
    let setup = setup();
    let socket = &setup.socket.path;

    let answer = search(socket, "https://github.com", "ELSEWHERE");

    assert_eq!(answer["results"][0]["title"], "Elsewhere");
    assert_eq!(answer["results"][0]["host"], "example.org");
    assert_eq!(answer["results"][0]["matches_origin"], false);
    for query in ["", "   "] {
        let blank = search(socket, "https://github.com", query);
        assert_eq!(
            blank,
            json!({"v": 3, "ok": true, "results": []}),
            "{query:?}"
        );
    }
    // Nothing is a result because of what its owner marked protected or
    // because it is in a database that opts out.
    assert_eq!(
        search(socket, "https://github.com", "private")["results"],
        json!([])
    );
}

#[test]
fn a_search_that_is_not_one_is_malformed_and_one_off_the_desktop_is_no_display() {
    let setup = setup();
    let origin = "https://github.com";
    let too_long = "a".repeat(257);

    for query in [json!(too_long), json!(7), json!(null)] {
        let answer = ask_line(
            &setup.socket.path,
            &json!({"v": 3, "op": "search", "origin": origin, "query": query}).to_string(),
        );
        assert_eq!(answer["error"], "malformed_request", "{answer}");
    }

    let off = setup_on_desktop(false);
    let answer = search(&off.socket.path, origin, "github");
    assert_eq!(answer["error"], "no_display");
    assert!(answer.get("results").is_none(), "{answer}");
}

/// What a search found is filled although its URL isn't the page's, and only
/// when the request says a search found it.
#[test]
fn a_fill_of_a_search_result_skips_the_url_rule_and_nothing_else() {
    let setup = setup();
    let socket = &setup.socket.path;
    let answer = search(socket, "https://github.com", "elsewhere");
    let uuid = answer["results"][0]["uuid"].clone();
    let fill_with = |extra: Value| {
        let mut request = json!({
            "v": 3, "op": "fill", "origin": "https://github.com", "db": "personal",
            "uuid": uuid, "fields": ["password"],
        });
        request
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        ask_line(socket, &request.to_string())
    };

    assert_eq!(fill_with(json!({}))["error"], "not_found");
    assert_eq!(
        fill_with(json!({"from_search": false}))["error"],
        "not_found"
    );
    assert_eq!(
        fill_with(json!({"from_search": true})),
        json!({"v": 3, "ok": true, "values": {"password": "x"}})
    );
    // A database that opts out, an unknown one and a locked one stay refused.
    for (db, error) in [
        ("private", "unknown_db"),
        ("nope", "unknown_db"),
        ("work", "locked"),
    ] {
        let refused = fill_with(json!({"from_search": true, "db": db}));
        assert_eq!(refused["error"], error, "{db}");
    }
    // The gate still stands.
    let off = setup_on_desktop(false);
    let refused = ask_line(
        &off.socket.path,
        &json!({
            "v": 3, "op": "fill", "origin": "https://github.com", "db": "personal",
            "uuid": uuid, "fields": ["password"], "from_search": true,
        })
        .to_string(),
    );
    assert_eq!(refused["error"], "no_display");
    assert!(refused.get("values").is_none(), "{refused}");
}

/// The `passkey_sign_in` op, through the real socket and a real prompt
/// program, a shell script that writes down what it was asked and prints what
/// the test says it answers.
mod passkeys {
    use std::time::{Duration, Instant};

    use kpa::config::{Confirm, PasskeySettings};
    use kpa::display_session::DisplaySession;
    use kpa_core::lock_cause::LockCause;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    use super::{ask_line, common};
    use common::passkeys::{Algorithm, Answer, Passkey, Setup};

    const CLIENT_DATA: &str = r#"{"type":"webauthn.get","challenge":"AQID","origin":"https://github.com","crossOrigin":false}"#;

    fn passkey<'a>(account: &'a str, site: &'a str, id: &'a str) -> Passkey<'a> {
        Passkey {
            account,
            site,
            id,
            algorithm: Algorithm::Es256,
            flags: None,
        }
    }

    /// `personal` holds an ES256 passkey for `github.com` and one each of
    /// EdDSA and RS256 for other sites, `work` another for `github.com`, and
    /// `private`, which doesn't serve passkeys, one for `private.example`.
    fn setup() -> Setup {
        Setup::start(
            &[
                Passkey {
                    flags: Some(("1", "1")),
                    ..passkey("alice", "github.com", "id-alice")
                },
                Passkey {
                    algorithm: Algorithm::EdDsa,
                    flags: Some(("true", "false")),
                    ..passkey("alice-ci", "git.example.org", "id-ci")
                },
                Passkey {
                    algorithm: Algorithm::Rs256,
                    ..passkey("carol", "mail.example.net", "id-carol")
                },
                passkey("local", "localhost", "id-local"),
            ],
            &[passkey("a.martin", "gist.github.com", "id-martin")],
            &[passkey("secret", "private.example", "id-private")],
        )
    }

    fn https(site: &str) -> String {
        format!("https://{site}")
    }

    /// An answered sign-in, checked as a site would check it.
    fn assert_signed(
        answer: &Value,
        algorithm: Algorithm,
        site: &str,
        id: &str,
        user_handle: &str,
        flags: u8,
    ) -> Answer {
        let signed = Answer::of(answer);
        assert_eq!(signed.credential_id, id.as_bytes(), "{answer}");
        assert_eq!(signed.user_handle, user_handle.as_bytes());
        assert_eq!(signed.authenticator_data.len(), 37);
        assert_eq!(signed.authenticator_data[..32], Sha256::digest(site)[..]);
        assert_eq!(signed.authenticator_data[32], flags);
        assert_eq!(signed.authenticator_data[33..], [0, 0, 0, 0]);
        assert!(signed.verifies(algorithm), "{algorithm:?}: {answer}");
        signed
    }

    /// One passkey of each algorithm, each approved on screen: the answer has
    /// the five parts, the client data kpa wrote, and a signature that
    /// verifies with the key's public half.
    #[test]
    fn a_sign_in_is_approved_on_screen_and_signed_for_each_algorithm() {
        let setup = setup();
        setup.answer("Allow");

        for (site, algorithm, id, user_handle, flags) in [
            (
                "github.com",
                Algorithm::Es256,
                "id-alice",
                "user-handle-alice",
                0x1d,
            ),
            (
                "git.example.org",
                Algorithm::EdDsa,
                "id-ci",
                "user-handle-alice-ci",
                0x0d,
            ),
            // No flags in the entry: backup-eligible and backed up.
            (
                "mail.example.net",
                Algorithm::Rs256,
                "id-carol",
                "user-handle-carol",
                0x1d,
            ),
        ] {
            setup.forget();

            let answer = setup.sign_in(&https(site), site, &[]);

            let signed = assert_signed(&answer, algorithm, site, id, user_handle, flags);
            assert_eq!(answer["v"], 3);
            assert!(setup.asked());
            let (message, lines, data) = setup.question();
            assert!(
                message.starts_with(&format!("Approve sign-in to {site} as \"")),
                "{message}"
            );
            assert_eq!(lines, ["Allow", "Use another authenticator", "Deny"]);
            assert_eq!(data["v"], 1);
            assert_eq!(data["site"], site);
            assert_eq!(data["accounts"].as_array().map(Vec::len), Some(1));
            assert_eq!(
                String::from_utf8(signed.client_data).expect("UTF-8"),
                format!(
                    r#"{{"type":"webauthn.get","challenge":"AQID","origin":"https://{site}","crossOrigin":false}}"#
                )
            );
        }
    }

    #[test]
    fn the_answer_has_exactly_the_five_parts_in_base64url_without_padding() {
        let setup = setup();
        setup.answer("Allow");

        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

        let fields: Vec<&str> = answer
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        let mut sorted = fields.clone();
        sorted.sort_unstable();
        assert_eq!(
            sorted,
            [
                "authenticator_data",
                "client_data",
                "credential_id",
                "ok",
                "signature",
                "user_handle",
                "v"
            ]
        );
        for field in &fields[..] {
            if let Some(text) = answer[*field].as_str() {
                assert!(!text.contains(['=', '+', '/']), "{field}: {text}");
            }
        }
        let signed = Answer::of(&answer);
        assert_eq!(
            String::from_utf8(signed.client_data).expect("UTF-8"),
            CLIENT_DATA
        );
    }

    /// The approval's question says who asks and for which account, and the
    /// program gets the pieces in its data.
    #[test]
    fn the_approval_names_the_site_and_the_account() {
        let setup = setup();
        setup.answer("Allow");

        setup.sign_in(&https("github.com"), "github.com", &[]);

        let (message, lines, data) = setup.question();
        assert_eq!(message, r#"Approve sign-in to github.com as "alice"?"#);
        assert_eq!(lines, ["Allow", "Use another authenticator", "Deny"]);
        assert_eq!(
            data,
            json!({
                "v": 1,
                "database": "personal",
                "site": "github.com",
                "accounts": [{"name": "alice", "database": "personal"}],
            })
        );
    }

    /// A page on a subdomain signs in for the site's id, and the client data
    /// names the page's own origin.
    #[test]
    fn a_page_on_a_subdomain_and_a_port_signs_in_for_its_parent_site() {
        let setup = setup();
        setup.answer("Allow");

        let answer = setup.sign_in("https://login.github.com:8443/a?b#c", "github.com", &[]);

        let signed = assert_signed(
            &answer,
            Algorithm::Es256,
            "github.com",
            "id-alice",
            "user-handle-alice",
            0x1d,
        );
        assert_eq!(
            String::from_utf8(signed.client_data).expect("UTF-8"),
            r#"{"type":"webauthn.get","challenge":"AQID","origin":"https://login.github.com:8443","crossOrigin":false}"#
        );
    }

    /// `localhost` is secure over `http`, and a passkey for it is served.
    #[test]
    fn localhost_is_served_over_http() {
        let setup = setup();
        setup.answer("Allow");

        let answer = setup.sign_in("http://localhost:3000", "localhost", &[]);

        let signed = Answer::of(&answer);
        assert_eq!(signed.credential_id, b"id-local");
        assert_eq!(
            String::from_utf8(signed.client_data).expect("UTF-8"),
            r#"{"type":"webauthn.get","challenge":"AQID","origin":"http://localhost:3000","crossOrigin":false}"#
        );
    }

    /// A request kpa doesn't serve is `site_mismatch`, and nothing is asked.
    #[test]
    fn a_request_kpa_does_not_serve_is_a_site_mismatch_with_no_prompt() {
        let setup = setup();
        setup.answer("Allow");
        for (origin, top_origin, site) in [
            ("http://github.com", "http://github.com", "github.com"),
            ("https://github.com", "https://example.org", "github.com"),
            (
                "https://github.com:8443",
                "https://github.com",
                "github.com",
            ),
            (
                "https://evilgithub.com",
                "https://evilgithub.com",
                "github.com",
            ),
            (
                "https://github.com.evil.example",
                "https://github.com.evil.example",
                "github.com",
            ),
            (
                "https://github.com",
                "https://github.com",
                "gist.github.com",
            ),
            ("https://github.com", "https://github.com", "GitHub.com"),
            ("https://github.com", "https://github.com", ""),
            ("https://127.0.0.1", "https://127.0.0.1", "127.0.0.1"),
            (
                "http://localhost.example",
                "http://localhost.example",
                "localhost.example",
            ),
        ] {
            let answer = setup.sign_in_framed(origin, top_origin, site, &[]);

            assert_eq!(
                answer["ok"], false,
                "{origin} {top_origin} {site}: {answer}"
            );
            assert_eq!(
                answer["error"], "site_mismatch",
                "{origin} {top_origin} {site}"
            );
            assert!(
                answer.get("db").is_none() && answer.get("detail").is_none(),
                "{answer}"
            );
        }
        assert!(!setup.asked());
    }

    /// With nothing to sign in with, the answer is `not_found` and the browser
    /// handles it: a site no database holds a passkey for, an allow list that
    /// names none of them, and a database that doesn't serve passkeys.
    #[test]
    fn with_no_passkey_the_answer_is_not_found_and_nothing_is_asked() {
        let setup = setup();
        setup.answer("Allow");

        for (site, allow) in [
            ("example.com", &[][..]),
            ("github.com", &[&b"someone-elses"[..]][..]),
            ("private.example", &[][..]),
        ] {
            let answer = setup.sign_in(&https(site), site, allow);
            assert_eq!(answer["error"], "not_found", "{site}: {answer}");
            assert!(answer.get("db").is_none(), "{answer}");
        }
        assert!(!setup.asked());
    }

    /// Several accounts of one site, in two databases: the user picks one by
    /// its line, and that one signs.
    #[test]
    fn with_several_accounts_the_user_picks_a_line_and_that_one_signs() {
        let setup = Setup::start(
            &[
                passkey("alice", "github.com", "id-alice"),
                passkey("alice-ci", "github.com", "id-ci"),
            ],
            &[passkey("a.martin", "github.com", "id-martin")],
            &[],
        );

        for (line, id) in [
            ("alice [personal]", "id-alice"),
            ("alice-ci [personal]", "id-ci"),
            ("a.martin [work]", "id-martin"),
        ] {
            setup.answer(line);

            let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

            assert_eq!(
                Answer::of(&answer).credential_id,
                id.as_bytes(),
                "{line}: {answer}"
            );
            let (message, lines, data) = setup.question();
            assert_eq!(message, "Sign in to github.com with which account?");
            assert_eq!(
                lines,
                [
                    "alice [personal]",
                    "alice-ci [personal]",
                    "a.martin [work]",
                    "Use another authenticator",
                    "Deny"
                ]
            );
            assert_eq!(
                data["accounts"],
                json!([
                    {"name": "alice", "database": "personal"},
                    {"name": "alice-ci", "database": "personal"},
                    {"name": "a.martin", "database": "work"},
                ])
            );
            assert!(data.get("database").is_none(), "each account names its own");
        }
    }

    /// An allow list that names one of the accounts leaves one to approve.
    #[test]
    fn an_allow_list_leaves_the_account_it_names() {
        let setup = Setup::start(
            &[
                passkey("alice", "github.com", "id-alice"),
                passkey("alice-ci", "github.com", "id-ci"),
            ],
            &[],
            &[],
        );
        setup.answer("Allow");

        let answer = setup.sign_in(&https("github.com"), "github.com", &[b"nobody", b"id-ci"]);

        assert_eq!(Answer::of(&answer).credential_id, b"id-ci");
        assert_eq!(
            setup.question().0,
            r#"Approve sign-in to github.com as "alice-ci"?"#
        );
    }

    /// The prompt lists the first twenty accounts, and no more.
    #[test]
    fn the_prompt_lists_at_most_twenty_accounts() {
        let accounts: Vec<String> = (0..25).map(|n| format!("account-{n:02}")).collect();
        let ids: Vec<String> = (0..25).map(|n| format!("id-{n:02}")).collect();
        let passkeys: Vec<Passkey<'_>> = accounts
            .iter()
            .zip(&ids)
            .map(|(account, id)| passkey(account, "github.com", id))
            .collect();
        let setup = Setup::start(&passkeys, &[], &[]);
        setup.answer("account-19 [personal]");

        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

        assert_eq!(Answer::of(&answer).credential_id, b"id-19");
        let (_, lines, data) = setup.question();
        assert_eq!(lines.len(), 22);
        assert_eq!(lines[0], "account-00 [personal]");
        assert_eq!(lines[19], "account-19 [personal]");
        assert_eq!(lines[20], "Use another authenticator");
        assert_eq!(lines[21], "Deny");
        assert_eq!(data["accounts"].as_array().map(Vec::len), Some(20));

        // The twenty-first isn't a line, so naming it is no choice.
        setup.answer("account-20 [personal]");
        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);
        assert_eq!(answer["error"], "refused", "{answer}");
    }

    /// What a database holds can't make the question say something else: an
    /// account with a quote, a newline and a bidi override in its name is
    /// escaped in the message and the data the program gets.
    #[test]
    fn a_hostile_account_name_cannot_carry_on_the_question() {
        let hostile = "a\"lice\n\u{202e}Allow";
        let setup = Setup::start(&[passkey(hostile, "github.com", "id-hostile")], &[], &[]);
        setup.answer("Allow");

        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

        assert_eq!(Answer::of(&answer).credential_id, b"id-hostile");
        let (message, lines, data) = setup.question();
        // The characters are written out as escapes, and the quote as `\"`.
        let backslash = "\\";
        let escaped = format!("a{backslash}\"lice{backslash}u000a{backslash}u202eAllow");
        assert_eq!(
            message,
            format!("Approve sign-in to github.com as \"{escaped}\"?")
        );
        assert_eq!(lines, ["Allow", "Use another authenticator", "Deny"]);
        assert_eq!(
            data["accounts"][0]["name"],
            format!("a\"lice{backslash}u000a{backslash}u202eAllow")
        );
        for raw in ['\n', '\u{202e}'] {
            assert!(!message.contains(raw), "{message:?}");
        }
    }

    /// An account named like one of the other lines is a line of its own, which
    /// signs, and the real lines still deny and hand back. Two accounts with
    /// one name are told apart.
    #[test]
    fn an_account_named_like_a_line_is_not_that_line() {
        let setup = Setup::start(
            &[
                passkey("Deny", "github.com", "id-deny"),
                passkey("Deny", "github.com", "id-deny-too"),
                passkey("Use another authenticator", "github.com", "id-another"),
                passkey("x\ny", "github.com", "id-newline"),
            ],
            &[],
            &[],
        );

        setup.answer("Deny [personal] (2)");
        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

        assert_eq!(
            Answer::of(&answer).credential_id,
            b"id-deny-too",
            "{answer}"
        );
        let (_, lines, _) = setup.question();
        assert_eq!(
            lines,
            [
                "Deny [personal]",
                "Deny [personal] (2)",
                "Use another authenticator [personal]",
                "x\\u000ay [personal]",
                "Use another authenticator",
                "Deny"
            ]
        );
        for (answer_text, error) in [
            ("Deny", "refused"),
            ("Use another authenticator", "another_authenticator"),
        ] {
            setup.answer(answer_text);
            let answer = setup.sign_in(&https("github.com"), "github.com", &[]);
            assert_eq!(answer["error"], error, "{answer_text}: {answer}");
        }
    }

    /// Anything but an approval is `refused`, `another_authenticator` for the
    /// line that says so, and none of them signs.
    #[test]
    fn a_prompt_that_does_not_approve_is_refused_or_handed_back() {
        let setup = setup();
        for (answer_text, error) in [
            ("Deny", "refused"),
            ("Use another authenticator", "another_authenticator"),
            // A line kpa didn't offer, however much it looks like one.
            ("mallory", "refused"),
            ("allow", "refused"),
            ("Allow Allow", "refused"),
            ("Allow\nAllow", "refused"),
            ("", "refused"),
        ] {
            setup.answer(answer_text);

            let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

            assert_eq!(answer["ok"], false, "{answer_text:?}: {answer}");
            assert_eq!(answer["error"], error, "{answer_text:?}");
            assert!(answer.get("signature").is_none(), "{answer}");
        }
    }

    /// A prompt program that fails, that can't be run, or that never
    /// answers in time, is a refusal too, and the request is answered.
    #[test]
    fn a_program_that_fails_cannot_run_or_times_out_is_a_refusal() {
        let github = [passkey("alice", "github.com", "id-alice")];
        // Exits with a failure after the choice was put to it.
        let failing = Setup::configured(
            &github,
            &[],
            &[],
            "confirm_prompt = [\"/bin/sh\", \"-c\", \"cat >/dev/null; exit 1\"]",
            true,
        );
        let missing = Setup::configured(
            &github,
            &[],
            &[],
            "confirm_prompt = [\"/nonexistent/approve\"]",
            true,
        );
        for setup in [&failing, &missing] {
            let answer = setup.sign_in(&https("github.com"), "github.com", &[]);
            assert_eq!(answer["error"], "refused", "{answer}");
        }

        let slow = Setup::configured(
            &github,
            &[],
            &[],
            "confirm_prompt_timeout = \"300ms\"",
            true,
        );
        slow.hold();
        slow.answer("Allow");
        let started = Instant::now();

        let answer = slow.sign_in(&https("github.com"), "github.com", &[]);

        assert_eq!(answer["error"], "refused", "{answer}");
        assert!(slow.asked());
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// A requester that leaves while the prompt is up, as a page that ends
    /// its request does, ends it: the program is killed, nothing is signed,
    /// and the daemon goes on to the next request.
    #[test]
    fn a_requester_that_leaves_while_the_prompt_is_up_ends_it() {
        let setup = setup();
        let at = kpa_core::clock::Moment::now() + Duration::from_secs(60);
        let idle_left = || {
            setup
                .daemon
                .databases
                .open("personal")
                .unwrap_or_else(|_| panic!("personal is unlocked"))
                .idle_left(at)
        };
        let before = idle_left();
        std::thread::sleep(Duration::from_millis(5));
        setup.hold();
        setup.answer("Allow");
        let requester = setup.start_sign_in(&https("github.com"), "github.com");
        setup.wait_until_asked();

        let left = Instant::now();
        drop(requester);
        setup.wait_until_prompt_program_gone();

        assert!(
            left.elapsed() < Duration::from_secs(5),
            "{:?}",
            left.elapsed()
        );
        assert_eq!(idle_left(), before);
        // The queue is free for the next prompt, which is asked afresh.
        setup.forget();
        setup.release();
        let next = setup.sign_in(&https("github.com"), "github.com", &[]);
        assert_eq!(next["ok"], true, "{next}");
        assert!(setup.asked());
    }

    /// A requester that stays, answering nothing for longer than any
    /// departure takes to be seen, is still asked and answered.
    #[test]
    fn a_requester_that_waits_for_the_user_is_answered() {
        let setup = setup();
        setup.hold();
        setup.answer("Allow");

        let answer = std::thread::scope(|scope| {
            let asking = scope.spawn(|| setup.sign_in(&https("github.com"), "github.com", &[]));
            setup.wait_until_asked();
            std::thread::sleep(Duration::from_millis(500));
            setup.release();
            asking.join().expect("the request thread")
        });

        assert_eq!(answer["ok"], true, "{answer}");
    }

    /// A lock while the prompt is up ends it: the program is killed, the
    /// request is `refused`, and nothing was signed.
    #[test]
    fn a_lock_while_the_prompt_is_up_ends_it() {
        let setup = setup();
        setup.hold();
        setup.answer("Allow");

        let answer = std::thread::scope(|scope| {
            let asking = scope.spawn(|| setup.sign_in(&https("github.com"), "github.com", &[]));
            setup.wait_until_asked();
            setup
                .daemon
                .databases
                .lock("personal", LockCause::UserRequest)
                .expect("a configured database");
            asking.join().expect("the request thread")
        });

        assert_eq!(answer["error"], "refused", "{answer}");
        assert!(answer.get("signature").is_none());
    }

    /// The display session locking while the prompt is up, as the lock
    /// trigger does it (the session is written, then every database is
    /// locked), ends it, and the next request is turned away at the gate.
    #[test]
    fn the_screen_locking_while_the_prompt_is_up_ends_it() {
        let setup = setup();
        setup.hold();
        setup.answer("Allow");

        let answer = std::thread::scope(|scope| {
            let asking = scope.spawn(|| setup.sign_in(&https("github.com"), "github.com", &[]));
            setup.wait_until_asked();
            setup.daemon.set_display(DisplaySession::Locked {
                id: "test".into(),
                active: true,
            });
            setup.daemon.databases.lock_all(LockCause::UserRequest);
            asking.join().expect("the request thread")
        });

        assert_eq!(answer["error"], "refused", "{answer}");
        setup.forget();
        let next = setup.sign_in(&https("github.com"), "github.com", &[]);
        assert_eq!(next["error"], "no_display", "{next}");
        assert!(!setup.asked());
    }

    /// A locked database signs nothing until it is unlocked: its unlock is
    /// asked for, and when the user declines, nothing is approved or signed.
    /// Once it is unlocked the request is answered.
    #[test]
    fn a_locked_database_signs_nothing_until_it_is_unlocked() {
        let setup = setup();
        setup.answer("Allow");
        setup.lock("personal");
        setup.unlock_dismiss();

        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);
        assert_eq!(answer["error"], "another_authenticator", "{answer}");
        assert!(setup.unlock_asked());
        assert!(!setup.asked());

        setup.daemon.unlock("personal");
        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);
        assert_eq!(answer["ok"], true, "{answer}");
    }

    /// The gate comes first: a requester off the desktop, and a display
    /// session that is locked, inactive or absent, is `no_display` and asks
    /// nothing, whatever the request.
    #[test]
    fn off_the_desktop_or_with_no_active_unlocked_display_session_nothing_is_asked() {
        let off_the_desktop = Setup::configured(
            &[passkey("alice", "github.com", "id-alice")],
            &[],
            &[],
            "",
            false,
        );
        off_the_desktop.answer("Allow");
        for (site, origin) in [
            ("github.com", "https://github.com"),
            ("example.com", "https://example.com"),
            ("github.com", "http://github.com"),
        ] {
            let answer = off_the_desktop.sign_in(origin, site, &[]);
            assert_eq!(answer["error"], "no_display", "{origin}: {answer}");
        }
        assert!(!off_the_desktop.asked());

        let setup = setup();
        setup.answer("Allow");
        for session in [
            DisplaySession::Locked {
                id: "test".into(),
                active: true,
            },
            DisplaySession::Unlocked {
                id: "test".into(),
                active: false,
            },
            DisplaySession::None,
        ] {
            setup.daemon.set_display(session.clone());

            let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

            assert_eq!(answer["error"], "no_display", "{session:?}: {answer}");
        }
        assert!(!setup.asked());
    }

    /// Only a sign-in that was approved and signed resets the idle timer.
    #[test]
    fn only_a_signed_sign_in_resets_the_idle_timer() {
        let setup = setup();
        let at = kpa_core::clock::Moment::now() + Duration::from_secs(60);
        let idle_left = || {
            setup
                .daemon
                .databases
                .open("personal")
                .unwrap_or_else(|_| panic!("personal is unlocked"))
                .idle_left(at)
        };
        let before = idle_left();
        std::thread::sleep(Duration::from_millis(5));

        for answer_text in ["Deny", "Use another authenticator", "mallory"] {
            setup.answer(answer_text);
            setup.sign_in(&https("github.com"), "github.com", &[]);
        }
        setup.sign_in(&https("example.com"), "example.com", &[]);
        setup.sign_in("http://github.com", "github.com", &[]);
        assert_eq!(idle_left(), before);

        setup.answer("Allow");
        let signed = setup.sign_in(&https("github.com"), "github.com", &[]);
        assert_eq!(signed["ok"], true, "{signed}");
        assert!(idle_left() > before);
    }

    /// A request that isn't one is told so before anything is read.
    #[test]
    fn a_sign_in_that_is_malformed_or_of_another_version_is_told_so() {
        let setup = setup();
        let line = |extra: Value| {
            let mut request = json!({
                "v": 3,
                "op": "passkey_sign_in",
                "origin": "https://github.com",
                "top_origin": "https://github.com",
                "site": "github.com",
                "allow": [],
                "challenge": "AQID",
            });
            for (key, value) in extra.as_object().expect("an object") {
                request[key] = value.clone();
            }
            request.to_string()
        };
        for extra in [
            json!({"challenge": "AQI="}),
            json!({"challenge": "+/+/"}),
            json!({"allow": ["AQI="]}),
            json!({"allow": "AQID"}),
            json!({"origin": "file:///etc/passwd"}),
            json!({"top_origin": "chrome-extension://abc"}),
            json!({"site": null}),
            json!({"waiting": "true"}),
            json!({"waiting": null}),
            json!({"waiting": 1}),
        ] {
            let answer = ask_line(&setup.socket.path, &line(extra.clone()));
            assert_eq!(answer["error"], "malformed_request", "{extra}: {answer}");
        }
        for version in [2, 4] {
            let answer = ask_line(&setup.socket.path, &line(json!({"v": version})));
            assert_eq!(answer["error"], "version_mismatch", "{version}: {answer}");
            assert_eq!(answer["v"], 3);
        }
        // A field this build doesn't know is ignored, as in every request.
        setup.answer("Deny");
        let answer = ask_line(&setup.socket.path, &line(json!({"pending": true})));
        assert_eq!(answer["error"], "refused", "{answer}");
    }

    /// A request with `waiting: false` is the request that has none: a button's.
    #[test]
    fn a_sign_in_that_says_it_does_not_wait_is_one_that_says_nothing() {
        let setup = setup();
        let line = |extra: Value| {
            let mut request = json!({
                "v": 3,
                "op": "passkey_sign_in",
                "origin": "https://github.com",
                "top_origin": "https://github.com",
                "site": "github.com",
                "allow": [],
                "challenge": "AQID",
            });
            for (key, value) in extra.as_object().expect("an object") {
                request[key] = value.clone();
            }
            request.to_string()
        };
        for extra in [json!({}), json!({"waiting": false})] {
            setup.answer("Allow");
            let answer = ask_line(&setup.socket.path, &line(extra.clone()));
            assert_eq!(answer["ok"], true, "{extra}: {answer}");
            assert_eq!(
                setup.question().1,
                ["Allow", "Use another authenticator", "Deny"],
                "{extra}"
            );
        }
    }

    // Databases that are locked when the request comes, which kpa offers to
    // unlock for the sign-in. `Setup::start` unlocks each database once, which
    // is what leaves the cache of hashes that a locked database is offered by.

    /// `sha256(text)` as 64 lowercase hex digits.
    fn hash(text: &str) -> String {
        Sha256::digest(text)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// A locked database is offered, unlocked on screen with the password the
    /// unlock program prints, and then its one passkey is approved and signs,
    /// as an unlocked database's does. The password prompt says which database
    /// and which site.
    #[test]
    fn a_locked_database_is_unlocked_on_demand_and_its_passkey_signs() {
        let setup = Setup::start(&[passkey("alice", "github.com", "id-alice")], &[], &[]);
        setup.lock("personal");
        setup.answer("Allow");

        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

        assert_signed(
            &answer,
            Algorithm::Es256,
            "github.com",
            "id-alice",
            "user-handle-alice",
            0x1d,
        );
        let (message, data) = setup.unlock_question();
        assert_eq!(
            message,
            "Unlock database personal to sign in to github.com?"
        );
        assert_eq!(
            data,
            json!({"v": 1, "database": "personal", "site": "github.com"})
        );
        assert_eq!(
            setup.question().0,
            r#"Approve sign-in to github.com as "alice"?"#
        );
        assert!(setup.daemon.databases.open("personal").is_ok());
    }

    /// What kpa keeps of a database's passkeys while it is locked is two
    /// hashes for each, in a file only the user reads, and nothing a person
    /// could read: not the site, the account, the entry's title or the
    /// credential id. The file is written by the unlock and a lock leaves it.
    #[test]
    fn the_unlock_leaves_two_hashes_for_each_passkey_in_a_private_file() {
        use std::os::unix::fs::PermissionsExt as _;

        let setup = Setup::start(
            &[
                passkey("alice", "github.com", "id-alice"),
                passkey("alice-ci", "git.example.org", "id-ci"),
            ],
            &[],
            &[passkey("secret", "private.example", "id-private")],
        );

        let file = setup.cache_file("personal");
        let expected = format!(
            "{} {}\n{} {}\n",
            hash("github.com"),
            hash("id-alice"),
            hash("git.example.org"),
            hash("id-ci")
        );
        assert_eq!(std::fs::read_to_string(&file).expect("the cache"), expected);
        let mode = std::fs::metadata(&file).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let bytes = std::fs::read(&file).expect("the cache");
        for named in [
            "github.com",
            "git.example.org",
            "alice",
            "Entry of",
            "id-alice",
            "id-ci",
            "user-handle",
            "BEGIN",
        ] {
            assert!(
                !bytes.windows(named.len()).any(|w| w == named.as_bytes()),
                "{named}"
            );
        }
        // `work` serves passkeys and holds none: an empty file, which says so.
        assert_eq!(std::fs::read(setup.cache_file("work")).expect("work"), b"");
        // `private` doesn't serve them, so nothing is kept of it.
        assert!(!setup.cache_file("private").exists());

        setup.lock("personal");
        assert_eq!(std::fs::read_to_string(&file).expect("kept"), expected);
    }

    /// A locked database beside an unlocked one is a line of the same prompt:
    /// the account of the unlocked one signs, and nothing is unlocked.
    #[test]
    fn a_locked_database_beside_an_unlocked_one_is_a_line_of_the_account_prompt() {
        let setup = Setup::start(
            &[passkey("alice", "github.com", "id-alice")],
            &[passkey("a.martin", "github.com", "id-martin")],
            &[],
        );
        setup.lock("work");
        setup.answer("alice [personal]");

        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

        assert_eq!(Answer::of(&answer).credential_id, b"id-alice");
        let (message, lines, data) = setup.question();
        assert_eq!(message, "Sign in to github.com with which account?");
        assert_eq!(
            lines,
            [
                "alice [personal]",
                "Unlock work",
                "Use another authenticator",
                "Deny"
            ]
        );
        assert_eq!(
            data,
            json!({
                "v": 1,
                "site": "github.com",
                "accounts": [{"name": "alice", "database": "personal"}],
                "unlock": ["work"],
            })
        );
        assert!(!setup.unlock_asked());
        assert!(setup.daemon.databases.open("work").is_err());
    }

    /// Picking the line that unlocks goes on with that database's passkeys
    /// alone: the account of the unlocked database that was listed is dropped.
    #[test]
    fn picking_the_unlock_line_unlocks_and_goes_on_with_that_database_alone() {
        let setup = Setup::start(
            &[passkey("alice", "github.com", "id-alice")],
            &[passkey("a.martin", "github.com", "id-martin")],
            &[],
        );
        setup.lock("work");
        setup.answers(&["Unlock work", "Allow"]);

        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

        assert_eq!(Answer::of(&answer).credential_id, b"id-martin");
        assert_eq!(
            setup.unlock_question().0,
            "Unlock database work to sign in to github.com?"
        );
        let (message, lines, data) = setup.question();
        assert_eq!(message, r#"Approve sign-in to github.com as "a.martin"?"#);
        assert_eq!(lines, ["Allow", "Use another authenticator", "Deny"]);
        assert_eq!(
            data["accounts"],
            json!([{"name": "a.martin", "database": "work"}])
        );
        // The approval after the unlock names the database that holds it.
        assert_eq!(data["database"], "work");
        assert!(setup.daemon.databases.open("work").is_ok());
    }

    /// With every database locked each is a line, and only the one picked is
    /// unlocked.
    #[test]
    fn with_every_database_locked_each_is_a_line_and_the_one_picked_is_unlocked() {
        let setup = Setup::start(
            &[passkey("alice", "github.com", "id-alice")],
            &[passkey("a.martin", "github.com", "id-martin")],
            &[],
        );
        setup.lock("personal");
        setup.lock("work");
        setup.answer("Deny");

        let denied = setup.sign_in(&https("github.com"), "github.com", &[]);

        assert_eq!(denied["error"], "refused", "{denied}");
        let (message, lines, data) = setup.question();
        assert_eq!(message, "Sign in to github.com with which account?");
        assert_eq!(
            lines,
            [
                "Unlock personal",
                "Unlock work",
                "Use another authenticator",
                "Deny"
            ]
        );
        assert_eq!(
            data,
            json!({"v": 1, "site": "github.com", "accounts": [], "unlock": ["personal", "work"]})
        );

        setup.answers(&["Unlock work", "Allow"]);
        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

        assert_eq!(Answer::of(&answer).credential_id, b"id-martin");
        assert!(setup.daemon.databases.open("personal").is_err());
        assert!(setup.daemon.databases.open("work").is_ok());
    }

    /// `personal` and `work` hold a passkey for `github.com` each, and `private`
    /// something else; all are locked, so the sign-in's choice is of unlocks
    /// alone and holds the one place on screen for a prompt until released.
    fn locked_choice() -> Setup {
        let setup = Setup::start(
            &[passkey("alice", "github.com", "id-alice")],
            &[passkey("a.martin", "github.com", "id-martin")],
            &[passkey("secret", "private.example", "id-private")],
        );
        setup.lock("personal");
        setup.lock("work");
        setup.lock("private");
        setup.hold();
        setup
    }

    /// The display session locking, then every database, as auto-lock
    /// does it.
    fn lock_the_screen(setup: &Setup) {
        setup.daemon.set_display(DisplaySession::Locked {
            id: "test".into(),
            active: true,
        });
        setup.daemon.databases.lock_all(LockCause::ScreenLock);
    }

    /// A choice that offers locked databases only, with no passkey to sign
    /// with, ends with a lock of any of them: the program is killed, as an
    /// approval's is.
    #[test]
    fn a_screen_lock_ends_a_choice_of_locked_databases() {
        let setup = locked_choice();
        let _page = setup.start_sign_in(&https("github.com"), "github.com");
        setup.wait_until_asked();

        lock_the_screen(&setup);

        setup.wait_until_prompt_program_gone();
    }

    /// A choice waiting its turn behind another prompt is not raised once the
    /// screen has locked.
    #[test]
    fn a_choice_waiting_its_turn_is_not_raised_behind_a_screen_lock() {
        let setup = locked_choice();
        setup.unlock_hold();
        std::thread::scope(|scope| {
            // `kpa unlock` holds the one place on screen for a prompt.
            let unlocking = scope.spawn(|| setup.daemon.run(&["unlock", "private"]));
            setup.wait_until_unlock_asked();
            let _page = setup.start_sign_in(&https("github.com"), "github.com");
            std::thread::sleep(Duration::from_millis(500));

            lock_the_screen(&setup);
            setup.wait_until_unlock_program_gone();
            std::thread::sleep(Duration::from_secs(2));

            assert!(
                !setup.asked(),
                "raised while the screen is locked: {:?}",
                setup.question()
            );
            setup.unlock_release();
            let _ = unlocking.join();
        });
    }

    /// A database never unlocked has no cache, and nothing is known of it: no
    /// unlock is offered, and the browser handles the request.
    #[test]
    fn a_database_with_no_cache_is_not_offered() {
        let setup = Setup::locked(
            &[passkey("alice", "github.com", "id-alice")],
            &[],
            &[],
            "",
            true,
        );
        setup.answer("Allow");

        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

        assert_eq!(answer["error"], "not_found", "{answer}");
        assert!(!setup.asked());
        assert!(!setup.unlock_asked());
    }

    /// A passkey the database no longer holds is still in the cache, so the unlock
    /// is offered; the user types a password for nothing, the request is
    /// refused, and the unlock has rewritten the cache so it doesn't happen
    /// again.
    #[test]
    fn a_cache_that_lists_a_passkey_the_database_no_longer_holds_is_refused_once() {
        let setup = Setup::start(&[passkey("alice", "github.com", "id-alice")], &[], &[]);
        setup.lock("personal");
        setup.rewrite("personal", &[]);
        setup.answer("Allow");

        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

        assert_eq!(answer["error"], "refused", "{answer}");
        assert!(setup.unlock_asked());
        assert!(!setup.asked());
        assert_eq!(
            std::fs::read(setup.cache_file("personal")).expect("the cache"),
            b""
        );
        let again = setup.sign_in(&https("github.com"), "github.com", &[]);
        assert_eq!(again["error"], "not_found", "{again}");
    }

    /// A passkey added since the last unlock isn't in the cache, so its
    /// database isn't offered until the next unlock.
    #[test]
    fn a_passkey_added_since_the_last_unlock_is_not_offered() {
        let setup = Setup::start(&[passkey("alice", "github.com", "id-alice")], &[], &[]);
        setup.lock("personal");
        setup.rewrite(
            "personal",
            &[
                passkey("alice", "github.com", "id-alice"),
                passkey("new", "example.org", "id-new"),
            ],
        );

        let answer = setup.sign_in(&https("example.org"), "example.org", &[]);

        assert_eq!(answer["error"], "not_found", "{answer}");
        assert!(!setup.unlock_asked());
    }

    /// An unlock that `kpa unlock` is doing, with its prompt up, is not offered:
    /// the request is `not_found`, and the other's prompt is not disturbed.
    #[test]
    fn a_database_whose_unlock_is_under_way_is_not_offered() {
        let setup = Setup::start(&[passkey("alice", "github.com", "id-alice")], &[], &[]);
        setup.lock("personal");
        setup.unlock_hold();
        setup.answer("Allow");

        std::thread::scope(|scope| {
            let unlocking = scope.spawn(|| setup.daemon.run(&["unlock", "personal"]));
            setup.wait_until_unlock_asked();

            let answer = setup.sign_in(&https("github.com"), "github.com", &[]);
            assert_eq!(answer["error"], "not_found", "{answer}");
            assert!(!setup.asked());

            setup.unlock_release();
            let unlocked = unlocking.join().expect("the unlock");
            assert_eq!(unlocked["ok"], true, "{unlocked}");
        });
    }

    /// The first prompt of a request for a locked database alone is a password
    /// prompt, with no line that hands the request back, so dismissing it does.
    /// Anything else that ends it is a refusal, and no output at all is not a
    /// dismissal but an answer of no password, which a database that has one
    /// refuses: it is how a keyfile-only database is reached.
    #[test]
    fn dismissing_the_lone_password_prompt_hands_the_request_back() {
        let setup = Setup::start(&[passkey("alice", "github.com", "id-alice")], &[], &[]);
        setup.lock("personal");
        setup.answer("Allow");

        setup.unlock_dismiss();
        let dismissed = setup.sign_in(&https("github.com"), "github.com", &[]);
        assert_eq!(dismissed["error"], "another_authenticator", "{dismissed}");
        assert!(!setup.asked());
        assert!(setup.daemon.databases.open("personal").is_err());

        setup.unlock_accept();
        for (output, why) in [("", "no output"), ("not the password", "a wrong password")] {
            setup.unlock_answer(output);
            let refused = setup.sign_in(&https("github.com"), "github.com", &[]);
            assert_eq!(refused["error"], "refused", "{why}: {refused}");
            assert!(setup.daemon.databases.open("personal").is_err());
        }
        assert!(!setup.asked());
    }

    /// An unlock the user chose from the account prompt, which has a line that
    /// hands the request back, is refused when its prompt is dismissed.
    #[test]
    fn dismissing_an_unlock_picked_from_the_account_prompt_is_a_refusal() {
        let setup = Setup::start(
            &[passkey("alice", "github.com", "id-alice")],
            &[passkey("a.martin", "github.com", "id-martin")],
            &[],
        );
        setup.lock("work");
        setup.answer("Unlock work");
        setup.unlock_dismiss();

        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

        assert_eq!(answer["error"], "refused", "{answer}");
        assert!(setup.daemon.databases.open("work").is_err());
    }

    /// A requester that leaves while the password prompt is up leaves it up:
    /// what the user types goes to it. The password unlocks the database, and
    /// no approval is asked for the requester that left.
    #[test]
    fn a_requester_that_leaves_while_the_password_prompt_is_up_leaves_it_up() {
        let setup = Setup::start(&[passkey("alice", "github.com", "id-alice")], &[], &[]);
        setup.lock("personal");
        setup.unlock_hold();
        setup.answer("Allow");
        let requester = setup.start_sign_in(&https("github.com"), "github.com");
        setup.wait_until_unlock_asked();

        drop(requester);
        // Long enough for the daemon to have seen the requester go.
        std::thread::sleep(Duration::from_secs(1));
        assert!(setup.unlock_program_runs(), "the prompt is still up");
        assert!(setup.daemon.databases.open("personal").is_err());

        setup.unlock_release();
        let deadline = Instant::now() + Duration::from_secs(30);
        while setup.daemon.databases.open("personal").is_err() {
            assert!(Instant::now() < deadline, "the password never unlocked");
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(200));
        assert!(!setup.asked(), "no approval for a requester that left");
        // The queue is free for the next request, which is asked afresh.
        let next = setup.sign_in(&https("github.com"), "github.com", &[]);
        assert_eq!(next["ok"], true, "{next}");
    }

    /// A lock of a database the account prompt lists, while it is up, ends it,
    /// and no unlock is raised for the locked database it also offers.
    #[test]
    fn a_lock_while_the_account_prompt_with_an_unlock_line_is_up_ends_it() {
        let setup = Setup::start(
            &[passkey("alice", "github.com", "id-alice")],
            &[passkey("a.martin", "github.com", "id-martin")],
            &[],
        );
        setup.lock("work");
        setup.hold();
        setup.answer("Unlock work");

        let answer = std::thread::scope(|scope| {
            let asking = scope.spawn(|| setup.sign_in(&https("github.com"), "github.com", &[]));
            setup.wait_until_asked();
            setup.lock("personal");
            asking.join().expect("the request thread")
        });

        assert_eq!(answer["error"], "refused", "{answer}");
        assert!(!setup.unlock_asked());
    }

    /// The gate comes first for a locked database as for an unlocked one: a
    /// requester off the desktop is `no_display`, and nothing is asked.
    #[test]
    fn off_the_desktop_a_locked_database_is_not_unlocked() {
        let setup = Setup::configured(
            &[passkey("alice", "github.com", "id-alice")],
            &[],
            &[],
            "",
            false,
        );
        setup.lock("personal");

        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

        assert_eq!(answer["error"], "no_display", "{answer}");
        assert!(!setup.unlock_asked());
    }

    /// A password prompt nobody answers in time is killed, and the sign-in is
    /// refused: only a dismissal of the lone prompt hands the request back.
    #[test]
    fn a_password_prompt_nobody_answers_in_time_is_refused() {
        let setup = Setup::locked_with(
            "password_prompt_timeout = \"300ms\"\n",
            &[passkey("alice", "github.com", "id-alice")],
            &[],
            &[],
            "",
            true,
        );
        setup.unlock_all();
        setup.lock("personal");
        setup.unlock_hold();
        setup.answer("Allow");
        let started = Instant::now();

        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

        assert_eq!(answer["error"], "refused", "{answer}");
        assert!(setup.unlock_asked());
        assert!(started.elapsed() < Duration::from_secs(10));
        setup.wait_until_unlock_program_gone();
        assert!(setup.daemon.databases.open("personal").is_err());
        assert!(!setup.asked());
    }

    /// A password prompt that is waiting its turn behind another prompt is
    /// never shown once its requester has left: when the first prompt ends,
    /// the unlock program is not asked again, and the database stays locked.
    #[test]
    fn a_password_prompt_waiting_its_turn_is_never_shown_once_its_requester_leaves() {
        let setup = Setup::start(
            &[passkey("alice", "github.com", "id-alice")],
            &[passkey("a.martin", "example.org", "id-martin")],
            &[],
        );
        setup.lock("personal");
        setup.lock("work");
        setup.unlock_hold();
        setup.answer("Allow");

        std::thread::scope(|scope| {
            // `kpa unlock` holds the one place on screen for a prompt.
            let unlocking = scope.spawn(|| setup.daemon.run(&["unlock", "work"]));
            setup.wait_until_unlock_asked();
            assert_eq!(setup.unlock_question().0, "Unlock work");

            let requester = setup.start_sign_in(&https("github.com"), "github.com");
            std::thread::sleep(Duration::from_millis(500));
            drop(requester);
            std::thread::sleep(Duration::from_millis(500));
            setup.unlock_release();

            let unlocked = unlocking.join().expect("the unlock");
            assert_eq!(unlocked["ok"], true, "{unlocked}");
        });
        // Had the sign-in's prompt run, it would have said what it was for.
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(setup.unlock_question().0, "Unlock work");
        assert!(setup.daemon.databases.open("personal").is_err());
        assert!(setup.daemon.databases.open("work").is_ok());
        assert!(!setup.asked());
    }

    // `confirm`: whether a sign-in with one passkey asks (`docs/browser.md` § 8).

    /// A daemon with `passkeys` in `personal` and the site's `confirms` as
    /// `[[database.passkey]]` overrides, every database unlocked.
    fn confirming(passkeys: &[Passkey<'_>], confirms: &[(&str, &str, Confirm)]) -> Setup {
        let setup = Setup::locked_confirming(passkeys, &[], &[], confirms);
        setup.unlock_all();
        setup
    }

    /// A site whose `confirm` is `"never"` is signed in with no prompt, with
    /// the same five parts and a signature that verifies for each algorithm.
    #[test]
    fn a_site_that_never_asks_is_signed_in_with_no_prompt_for_each_algorithm() {
        let setup = confirming(
            &[
                passkey("alice", "github.com", "id-alice"),
                Passkey {
                    algorithm: Algorithm::EdDsa,
                    ..passkey("alice-ci", "git.example.org", "id-ci")
                },
                Passkey {
                    algorithm: Algorithm::Rs256,
                    ..passkey("carol", "mail.example.net", "id-carol")
                },
            ],
            &[
                ("personal", "github.com", Confirm::Never),
                ("personal", "git.example.org", Confirm::Never),
                ("personal", "mail.example.net", Confirm::Never),
            ],
        );

        for (site, algorithm, id, user_handle) in [
            (
                "github.com",
                Algorithm::Es256,
                "id-alice",
                "user-handle-alice",
            ),
            (
                "git.example.org",
                Algorithm::EdDsa,
                "id-ci",
                "user-handle-alice-ci",
            ),
            (
                "mail.example.net",
                Algorithm::Rs256,
                "id-carol",
                "user-handle-carol",
            ),
        ] {
            let answer = setup.sign_in(&https(site), site, &[]);

            assert_signed(&answer, algorithm, site, id, user_handle, 0x1d);
            assert_eq!(answer["v"], 3);
        }
        assert!(!setup.asked());
    }

    /// `"always"`, which is also what a site with no override gets, asks for
    /// every sign-in.
    #[test]
    fn a_site_that_always_asks_asks_every_time() {
        for confirms in [
            vec![],
            vec![("personal", "github.com", Confirm::Always)],
            vec![("personal", "other.example", Confirm::Never)],
        ] {
            let setup = confirming(&[passkey("alice", "github.com", "id-alice")], &confirms);
            setup.answer("Allow");

            for _ in 0..2 {
                setup.forget();
                let answer = setup.sign_in(&https("github.com"), "github.com", &[]);
                assert_eq!(answer["ok"], true, "{answer}");
                assert!(setup.asked());
            }
        }
    }

    /// `"once"` asks for the first sign-in and then signs in with no prompt,
    /// until the database locks. A sign-in that was not approved keeps nothing.
    #[test]
    fn a_site_that_asks_once_asks_until_it_is_approved_and_then_signs_with_no_prompt() {
        let setup = confirming(
            &[
                passkey("alice", "github.com", "id-alice"),
                passkey("carol", "example.org", "id-carol"),
            ],
            &[("personal", "github.com", Confirm::Once)],
        );
        let sign_in = |site: &str| setup.sign_in(&https(site), site, &[]);

        for refused in ["Deny", "Use another authenticator"] {
            setup.answer(refused);
            setup.forget();
            let answer = sign_in("github.com");
            assert_ne!(answer["ok"], true, "{answer}");
            assert!(setup.asked());
        }

        setup.answer("Allow");
        setup.forget();
        let first = sign_in("github.com");
        assert_signed(
            &first,
            Algorithm::Es256,
            "github.com",
            "id-alice",
            "user-handle-alice",
            0x1d,
        );
        assert!(setup.asked());

        setup.forget();
        for _ in 0..2 {
            let again = sign_in("github.com");
            assert_signed(
                &again,
                Algorithm::Es256,
                "github.com",
                "id-alice",
                "user-handle-alice",
                0x1d,
            );
        }
        assert!(!setup.asked());

        // Another site, with no override, is not affected.
        let other = sign_in("example.org");
        assert_eq!(other["ok"], true, "{other}");
        assert!(setup.asked());
    }

    /// An approval is for one passkey, and a pick from the account prompt is
    /// one.
    #[test]
    fn an_account_picked_under_once_is_kept_and_the_site_s_other_account_still_asks() {
        let setup = confirming(
            &[
                passkey("alice", "github.com", "id-alice"),
                passkey("alice-ci", "github.com", "id-ci"),
            ],
            &[("personal", "github.com", Confirm::Once)],
        );
        setup.answer("alice [personal]");
        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);
        assert_eq!(Answer::of(&answer).credential_id, b"id-alice");
        assert_eq!(
            setup.question().0,
            "Sign in to github.com with which account?"
        );

        setup.forget();
        let alone = setup.sign_in(&https("github.com"), "github.com", &[b"id-alice"]);
        assert_eq!(Answer::of(&alone).credential_id, b"id-alice");
        assert!(!setup.asked());

        setup.answer("Allow");
        let other = setup.sign_in(&https("github.com"), "github.com", &[b"id-ci"]);
        assert_eq!(Answer::of(&other).credential_id, b"id-ci");
        assert!(setup.asked());
    }

    /// The approval ends with the lock of its database: after an unlock the
    /// sign-in asks again, and another database's lock leaves it.
    #[test]
    fn an_approval_under_once_ends_with_the_lock_of_its_database() {
        let setup = confirming(
            &[passkey("alice", "github.com", "id-alice")],
            &[("personal", "github.com", Confirm::Once)],
        );
        setup.answer("Allow");
        let sign_in = || setup.sign_in(&https("github.com"), "github.com", &[]);
        assert_eq!(sign_in()["ok"], true);

        setup.forget();
        setup.lock("work");
        assert_eq!(sign_in()["ok"], true);
        assert!(!setup.asked());

        setup.lock("personal");
        setup.daemon.unlock("personal");
        assert_eq!(sign_in()["ok"], true);
        assert!(setup.asked());

        setup.forget();
        assert_eq!(sign_in()["ok"], true);
        assert!(!setup.asked());
    }

    /// Two accounts are a choice, and a choice is asked whatever each passkey's
    /// `confirm`; an allow list that leaves one leaves a passkey that is alone.
    #[test]
    fn two_accounts_are_asked_even_where_the_site_never_asks() {
        let setup = confirming(
            &[
                passkey("alice", "github.com", "id-alice"),
                passkey("alice-ci", "github.com", "id-ci"),
            ],
            &[("personal", "github.com", Confirm::Never)],
        );
        setup.answer("alice-ci [personal]");

        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

        assert_eq!(Answer::of(&answer).credential_id, b"id-ci");
        assert_eq!(
            setup.question().0,
            "Sign in to github.com with which account?"
        );

        setup.forget();
        let alone = setup.sign_in(&https("github.com"), "github.com", &[b"id-ci"]);
        assert_eq!(Answer::of(&alone).credential_id, b"id-ci");
        assert!(!setup.asked());
    }

    /// A passkey that never asks, beside a locked database that holds another
    /// for the site, is a choice with an unlock line.
    #[test]
    fn a_locked_database_beside_a_site_that_never_asks_is_a_line_of_the_prompt() {
        let setup = Setup::locked_confirming(
            &[passkey("alice", "github.com", "id-alice")],
            &[passkey("a.martin", "github.com", "id-martin")],
            &[],
            &[("personal", "github.com", Confirm::Never)],
        );
        setup.unlock_all();
        setup.lock("work");
        setup.answer("alice [personal]");

        let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

        assert_eq!(Answer::of(&answer).credential_id, b"id-alice");
        let (_, lines, _) = setup.question();
        assert_eq!(
            lines,
            [
                "alice [personal]",
                "Unlock work",
                "Use another authenticator",
                "Deny"
            ]
        );
    }

    /// After an unlock on demand `confirm` applies as for an unlocked database:
    /// `"never"` is signed with as soon as the password is typed, with the
    /// password prompt the only one, and `"once"` and `"always"` ask next.
    #[test]
    fn after_an_unlock_on_demand_confirm_applies_as_for_an_unlocked_database() {
        for (confirm, asks) in [
            (Confirm::Never, false),
            (Confirm::Once, true),
            (Confirm::Always, true),
        ] {
            let setup = confirming(
                &[passkey("alice", "github.com", "id-alice")],
                &[("personal", "github.com", confirm)],
            );
            setup.lock("personal");
            setup.answer("Allow");

            let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

            assert_eq!(Answer::of(&answer).credential_id, b"id-alice", "{confirm}");
            assert!(setup.unlock_asked(), "{confirm}");
            assert_eq!(setup.asked(), asks, "{confirm}");
        }
    }

    /// The gate is read first, for a site that never asks as for any other: with
    /// the screen locked, the session inactive or none, nothing is signed.
    #[test]
    fn a_site_that_never_asks_is_not_signed_in_without_an_active_unlocked_display_session() {
        let setup = confirming(
            &[passkey("alice", "github.com", "id-alice")],
            &[("personal", "github.com", Confirm::Never)],
        );
        for session in [
            DisplaySession::Locked {
                id: "test".into(),
                active: true,
            },
            DisplaySession::Unlocked {
                id: "test".into(),
                active: false,
            },
            DisplaySession::None,
        ] {
            setup.daemon.set_display(session.clone());

            let answer = setup.sign_in(&https("github.com"), "github.com", &[]);

            assert_eq!(answer["error"], "no_display", "{session:?}: {answer}");
        }
        assert!(!setup.asked());
    }

    /// A sign-in that asks nothing doesn't reset the idle timer, and one that
    /// does ask does.
    #[test]
    fn only_a_sign_in_that_asked_resets_the_idle_timer() {
        let at = kpa_core::clock::Moment::now() + Duration::from_secs(60);
        let idle_left = |setup: &Setup| {
            setup
                .daemon
                .databases
                .open("personal")
                .unwrap_or_else(|_| panic!("personal is unlocked"))
                .idle_left(at)
        };

        let never = confirming(
            &[passkey("alice", "github.com", "id-alice")],
            &[("personal", "github.com", Confirm::Never)],
        );
        let before = idle_left(&never);
        std::thread::sleep(Duration::from_millis(5));
        let signed = never.sign_in(&https("github.com"), "github.com", &[]);
        assert_eq!(signed["ok"], true, "{signed}");
        assert_eq!(idle_left(&never), before);

        let once = confirming(
            &[passkey("alice", "github.com", "id-alice")],
            &[("personal", "github.com", Confirm::Once)],
        );
        once.answer("Allow");
        let before = idle_left(&once);
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(
            once.sign_in(&https("github.com"), "github.com", &[])["ok"],
            true
        );
        let asked = idle_left(&once);
        assert!(asked > before);
        std::thread::sleep(Duration::from_millis(5));
        once.forget();
        assert_eq!(
            once.sign_in(&https("github.com"), "github.com", &[])["ok"],
            true
        );
        assert!(!once.asked());
        assert_eq!(idle_left(&once), asked);
    }

    // `autofill`: a page that waits for a passkey (`docs/browser.md` § 6.5, § 8).

    /// What a site's override says when it sets `autofill` and `confirm`.
    fn autofill(confirm: Confirm) -> PasskeySettings {
        PasskeySettings {
            confirm,
            autofill: true,
        }
    }

    /// A daemon with `personal` and `work` holding the passkeys, the settings of
    /// each `(database, site, settings)` as `[[database.passkey]]` overrides,
    /// and every database unlocked.
    fn overriding(
        personal: &[Passkey<'_>],
        work: &[Passkey<'_>],
        overrides: &[(&str, &str, PasskeySettings)],
    ) -> Setup {
        let setup = Setup::locked_overriding(personal, work, &[], overrides);
        setup.unlock_all();
        setup
    }

    /// A page that waits is answered for a site with `autofill`, as a button's
    /// request is: the approval, with an assertion that verifies for each
    /// algorithm, and with no line that hands the request back.
    #[test]
    fn a_page_that_waits_is_approved_for_a_site_with_autofill_for_each_algorithm() {
        let setup = overriding(
            &[
                passkey("alice", "github.com", "id-alice"),
                Passkey {
                    algorithm: Algorithm::EdDsa,
                    ..passkey("alice-ci", "git.example.org", "id-ci")
                },
                Passkey {
                    algorithm: Algorithm::Rs256,
                    ..passkey("carol", "mail.example.net", "id-carol")
                },
            ],
            &[],
            &[
                ("personal", "github.com", autofill(Confirm::Always)),
                ("personal", "git.example.org", autofill(Confirm::Always)),
                ("personal", "mail.example.net", autofill(Confirm::Always)),
            ],
        );
        setup.answer("Allow");

        for (site, algorithm, id, user_handle) in [
            (
                "github.com",
                Algorithm::Es256,
                "id-alice",
                "user-handle-alice",
            ),
            (
                "git.example.org",
                Algorithm::EdDsa,
                "id-ci",
                "user-handle-alice-ci",
            ),
            (
                "mail.example.net",
                Algorithm::Rs256,
                "id-carol",
                "user-handle-carol",
            ),
        ] {
            setup.forget();
            let answer = setup.sign_in_waiting(&https(site), site, &[]);

            assert_signed(&answer, algorithm, site, id, user_handle, 0x1d);
            assert_eq!(answer["v"], 3);
            let (message, lines, data) = setup.question();
            assert!(message.starts_with(&format!("Approve sign-in to {site} as ")));
            assert_eq!(lines, ["Allow", "Deny"], "{site}");
            assert_eq!(data["site"], site);
            assert_eq!(data["database"], "personal");
        }

        // The same site asked the button's way has the other line.
        setup.forget();
        setup.sign_in(&https("github.com"), "github.com", &[]);
        assert_eq!(
            setup.question().1,
            ["Allow", "Use another authenticator", "Deny"]
        );
    }

    /// Without `autofill` for its site nothing answers a page that waits: no
    /// override, an override with a `confirm` alone (whatever it says), one with
    /// `autofill = false`, and one for another site. Nothing is asked or
    /// unlocked, with the database unlocked or not, and the button's request is
    /// answered as ever.
    #[test]
    fn a_page_that_waits_is_not_answered_for_a_site_without_autofill() {
        for overrides in [
            vec![],
            vec![("personal", "github.com", Confirm::Never)],
            vec![("personal", "github.com", Confirm::Always)],
            vec![("personal", "example.org", Confirm::Never)],
        ] {
            let setup = Setup::locked_confirming(
                &[passkey("alice", "github.com", "id-alice")],
                &[],
                &[],
                &overrides,
            );
            setup.unlock_all();
            setup.answer("Allow");

            let answer = setup.sign_in_waiting(&https("github.com"), "github.com", &[]);
            assert_eq!(answer["error"], "not_found", "{overrides:?}: {answer}");
            setup.lock("personal");
            let answer = setup.sign_in_waiting(&https("github.com"), "github.com", &[]);
            assert_eq!(answer["error"], "not_found", "{overrides:?}: {answer}");

            assert!(!setup.asked(), "{overrides:?}");
            assert!(!setup.unlock_asked(), "{overrides:?}");
            assert!(setup.daemon.databases.open("personal").is_err());
            let button = setup.sign_in(&https("github.com"), "github.com", &[]);
            assert_eq!(button["ok"], true, "{overrides:?}: {button}");
        }

        let off = overriding(
            &[passkey("alice", "github.com", "id-alice")],
            &[],
            &[(
                "personal",
                "github.com",
                PasskeySettings {
                    confirm: Confirm::Never,
                    autofill: false,
                },
            )],
        );
        let answer = off.sign_in_waiting(&https("github.com"), "github.com", &[]);
        assert_eq!(answer["error"], "not_found", "{answer}");
        assert!(!off.asked());
    }

    /// Of two databases with a passkey for the site, the one whose override sets
    /// `autofill` answers a page that waits, alone, and a button's request has
    /// both. A locked one is offered for unlock only if its override sets it.
    #[test]
    fn a_page_that_waits_is_answered_by_the_databases_that_set_autofill() {
        let setup = overriding(
            &[passkey("alice", "github.com", "id-alice")],
            &[passkey("a.martin", "github.com", "id-martin")],
            &[("personal", "github.com", autofill(Confirm::Always))],
        );
        setup.answer("Allow");

        let answer = setup.sign_in_waiting(&https("github.com"), "github.com", &[]);

        assert_eq!(Answer::of(&answer).credential_id, b"id-alice");
        let (message, lines, data) = setup.question();
        assert_eq!(message, r#"Approve sign-in to github.com as "alice"?"#);
        assert_eq!(lines, ["Allow", "Deny"]);
        assert_eq!(
            data["accounts"],
            json!([{"name": "alice", "database": "personal"}])
        );

        setup.answer("a.martin [work]");
        let button = setup.sign_in(&https("github.com"), "github.com", &[]);
        assert_eq!(Answer::of(&button).credential_id, b"id-martin");
        assert_eq!(
            setup.question().1,
            [
                "alice [personal]",
                "a.martin [work]",
                "Use another authenticator",
                "Deny"
            ]
        );

        // The mirror: only `work` sets it, with two accounts in `personal` that
        // are not offered.
        let setup = overriding(
            &[
                passkey("alice", "github.com", "id-alice"),
                passkey("alice-ci", "github.com", "id-ci"),
            ],
            &[
                passkey("a.martin", "github.com", "id-martin"),
                passkey("b.martin", "github.com", "id-martin-b"),
            ],
            &[("work", "github.com", autofill(Confirm::Always))],
        );
        setup.answer("b.martin [work]");
        let answer = setup.sign_in_waiting(&https("github.com"), "github.com", &[]);
        assert_eq!(Answer::of(&answer).credential_id, b"id-martin-b");
        assert_eq!(
            setup.question().1,
            ["a.martin [work]", "b.martin [work]", "Deny"]
        );
    }

    /// `"always"` asks every time, `"once"` asks the first and signs the rest
    /// with no prompt until the database locks, and `"never"` signs with no
    /// prompt and is no activity.
    #[test]
    fn a_page_that_waits_is_approved_as_confirm_says() {
        let at = kpa_core::clock::Moment::now() + Duration::from_secs(60);
        for (confirm, asked) in [
            (Confirm::Always, [true, true]),
            (Confirm::Once, [true, false]),
            (Confirm::Never, [false, false]),
        ] {
            let setup = overriding(
                &[passkey("alice", "github.com", "id-alice")],
                &[],
                &[("personal", "github.com", autofill(confirm))],
            );
            setup.answer("Allow");
            let idle_left = || {
                setup
                    .daemon
                    .databases
                    .open("personal")
                    .unwrap_or_else(|_| panic!("personal is unlocked"))
                    .idle_left(at)
            };
            let before = idle_left();
            std::thread::sleep(Duration::from_millis(5));

            for asked in asked {
                setup.forget();
                let answer = setup.sign_in_waiting(&https("github.com"), "github.com", &[]);
                assert_eq!(answer["ok"], true, "{confirm}: {answer}");
                assert_eq!(setup.asked(), asked, "{confirm}");
            }

            assert_eq!(idle_left() > before, confirm != Confirm::Never, "{confirm}");
            if confirm == Confirm::Once {
                setup.lock("personal");
                setup.daemon.unlock("personal");
                setup.forget();
                setup.sign_in_waiting(&https("github.com"), "github.com", &[]);
                assert!(setup.asked(), "asks again after a lock");
            }
        }
    }

    /// One approval rule, however the page asks: one given to a button's
    /// request is the page that waits's, and the other way about.
    #[test]
    fn an_approval_under_once_is_one_for_a_page_that_waits_and_a_button() {
        for waiting_first in [false, true] {
            let setup = overriding(
                &[passkey("alice", "github.com", "id-alice")],
                &[],
                &[("personal", "github.com", autofill(Confirm::Once))],
            );
            setup.answer("Allow");
            let ask = |waiting: bool| {
                if waiting {
                    setup.sign_in_waiting(&https("github.com"), "github.com", &[])
                } else {
                    setup.sign_in(&https("github.com"), "github.com", &[])
                }
            };

            assert_eq!(ask(waiting_first)["ok"], true);
            assert!(setup.asked());
            setup.forget();
            assert_eq!(ask(!waiting_first)["ok"], true);
            assert!(!setup.asked(), "{waiting_first}");
        }
    }

    /// A `Deny` is `refused` and signs nothing, the same for each line the
    /// page's prompt might be read as, and the daemon keeps nothing of it: the
    /// next waiting request asks again.
    #[test]
    fn a_deny_of_a_page_that_waits_is_a_refusal_and_the_next_one_asks_again() {
        let setup = overriding(
            &[passkey("alice", "github.com", "id-alice")],
            &[],
            &[("personal", "github.com", autofill(Confirm::Once))],
        );
        for line in ["Deny", "Use another authenticator", "mallory"] {
            setup.answer(line);
            setup.forget();

            let answer = setup.sign_in_waiting(&https("github.com"), "github.com", &[]);

            assert_eq!(answer["error"], "refused", "{line}: {answer}");
            assert!(answer.get("signature").is_none(), "{answer}");
            assert!(setup.asked(), "{line}");
        }
        setup.answer("Allow");
        setup.forget();
        let answer = setup.sign_in_waiting(&https("github.com"), "github.com", &[]);
        assert_eq!(answer["ok"], true, "{answer}");
        assert!(setup.asked());
    }

    /// A locked database whose override sets `autofill` is unlocked for a page
    /// that waits, on the password prompt, and then approved as `confirm` says,
    /// with no line that hands the request back. A dismissed lone password
    /// prompt hands the request back, as a button's does.
    #[test]
    fn a_locked_database_that_autofills_is_unlocked_for_a_page_that_waits() {
        for (confirm, asks) in [
            (Confirm::Always, true),
            (Confirm::Once, true),
            (Confirm::Never, false),
        ] {
            let setup = overriding(
                &[passkey("alice", "github.com", "id-alice")],
                &[],
                &[("personal", "github.com", autofill(confirm))],
            );
            setup.lock("personal");
            setup.answer("Allow");

            let answer = setup.sign_in_waiting(&https("github.com"), "github.com", &[]);

            assert_eq!(Answer::of(&answer).credential_id, b"id-alice", "{confirm}");
            assert_eq!(
                setup.unlock_question().0,
                "Unlock database personal to sign in to github.com?"
            );
            assert_eq!(setup.asked(), asks, "{confirm}");
            if asks {
                assert_eq!(setup.question().1, ["Allow", "Deny"], "{confirm}");
            }
        }

        let setup = overriding(
            &[passkey("alice", "github.com", "id-alice")],
            &[],
            &[("personal", "github.com", autofill(Confirm::Always))],
        );
        setup.lock("personal");
        setup.unlock_dismiss();
        let answer = setup.sign_in_waiting(&https("github.com"), "github.com", &[]);
        assert_eq!(answer["error"], "another_authenticator", "{answer}");
        assert!(setup.daemon.databases.open("personal").is_err());
        assert!(!setup.asked());
    }

    /// A database whose `autofill_passkeys` is on answers a page that waits for
    /// every site of its own with no override, with the prompt `confirm` says,
    /// and a site whose override says `autofill = false` is turned off. Another
    /// database that sets neither isn't asked.
    #[test]
    fn a_database_that_autofills_by_default_answers_a_page_that_waits_for_a_site_with_no_override()
    {
        let setup = Setup::locked_autofilling(
            &[
                passkey("alice", "github.com", "id-alice"),
                passkey("bob", "off.example", "id-bob"),
            ],
            &[passkey("a.martin", "github.com", "id-martin")],
            &[],
            &["personal"],
            &[(
                "personal",
                "off.example",
                PasskeySettings {
                    confirm: Confirm::Always,
                    autofill: false,
                },
            )],
        );
        setup.unlock_all();
        setup.answer("Allow");

        let answer = setup.sign_in_waiting(&https("github.com"), "github.com", &[]);

        assert_eq!(Answer::of(&answer).credential_id, b"id-alice");
        let (message, lines, data) = setup.question();
        assert_eq!(message, r#"Approve sign-in to github.com as "alice"?"#);
        assert_eq!(lines, ["Allow", "Deny"]);
        assert_eq!(
            data["accounts"],
            json!([{"name": "alice", "database": "personal"}])
        );

        setup.forget();
        let off = setup.sign_in_waiting(&https("off.example"), "off.example", &[]);
        assert_eq!(off["error"], "not_found", "{off}");
        assert!(!setup.asked());
    }

    /// An account in an unlocked database that doesn't set `autofill` is no
    /// choice for a page that waits: a site whose `confirm` is `"never"` is
    /// signed in with no prompt, where the site's button has two accounts to
    /// choose between.
    #[test]
    fn an_unlocked_database_without_autofill_is_no_choice_for_a_page_that_waits() {
        let setup = overriding(
            &[passkey("alice", "github.com", "id-alice")],
            &[passkey("a.martin", "github.com", "id-martin")],
            &[("personal", "github.com", autofill(Confirm::Never))],
        );

        let answer = setup.sign_in_waiting(&https("github.com"), "github.com", &[]);

        assert_eq!(Answer::of(&answer).credential_id, b"id-alice");
        assert!(!setup.asked());

        setup.answer("a.martin [work]");
        let button = setup.sign_in(&https("github.com"), "github.com", &[]);
        assert_eq!(Answer::of(&button).credential_id, b"id-martin");
        assert_eq!(
            setup.question().1,
            [
                "alice [personal]",
                "a.martin [work]",
                "Use another authenticator",
                "Deny"
            ]
        );
    }

    /// A locked database beside an unlocked passkey, both with `autofill`, is a
    /// choice with an unlock line and no hand-back line, and the unlock goes on
    /// with that database alone. One whose override doesn't set `autofill` is
    /// not on offer, and nothing is unlocked for it.
    #[test]
    fn a_locked_database_beside_a_passkey_is_an_unlock_line_for_a_page_that_waits() {
        let setup = overriding(
            &[passkey("alice", "github.com", "id-alice")],
            &[passkey("a.martin", "github.com", "id-martin")],
            &[
                ("personal", "github.com", autofill(Confirm::Always)),
                ("work", "github.com", autofill(Confirm::Always)),
            ],
        );
        setup.lock("work");
        setup.answers(&["Unlock work", "Allow"]);

        let answer = setup.sign_in_waiting(&https("github.com"), "github.com", &[]);

        assert_eq!(Answer::of(&answer).credential_id, b"id-martin");
        assert_eq!(setup.question().1, ["Allow", "Deny"]);
        assert!(setup.daemon.databases.open("work").is_ok());

        let setup = overriding(
            &[passkey("alice", "github.com", "id-alice")],
            &[passkey("a.martin", "github.com", "id-martin")],
            &[("personal", "github.com", autofill(Confirm::Never))],
        );
        setup.lock("work");

        let answer = setup.sign_in_waiting(&https("github.com"), "github.com", &[]);

        assert_eq!(Answer::of(&answer).credential_id, b"id-alice");
        assert!(!setup.asked());
        assert!(!setup.unlock_asked());
        assert!(setup.daemon.databases.open("work").is_err());

        let setup = overriding(
            &[passkey("alice", "github.com", "id-alice")],
            &[passkey("a.martin", "github.com", "id-martin")],
            &[("personal", "github.com", PasskeySettings::default())],
        );
        setup.lock("work");
        setup.lock("personal");
        let answer = setup.sign_in_waiting(&https("github.com"), "github.com", &[]);
        assert_eq!(answer["error"], "not_found", "{answer}");
        assert!(!setup.unlock_asked());
    }

    /// The gate is read first for a page that waits as for any request: off the
    /// desktop, or with the screen locked, nothing is read or signed.
    #[test]
    fn a_page_that_waits_is_not_answered_without_an_active_unlocked_display_session() {
        let setup = overriding(
            &[passkey("alice", "github.com", "id-alice")],
            &[],
            &[("personal", "github.com", autofill(Confirm::Never))],
        );
        for session in [
            DisplaySession::Locked {
                id: "test".into(),
                active: true,
            },
            DisplaySession::None,
        ] {
            setup.daemon.set_display(session.clone());

            let answer = setup.sign_in_waiting(&https("github.com"), "github.com", &[]);

            assert_eq!(answer["error"], "no_display", "{session:?}: {answer}");
        }
        assert!(!setup.asked());
    }

    /// A requester that leaves while the approval of a page that waits is up
    /// ends it, as it ends a button's: the program is killed and nothing is
    /// signed.
    #[test]
    fn a_requester_that_leaves_while_the_approval_of_a_page_that_waits_is_up_ends_it() {
        let setup = overriding(
            &[passkey("alice", "github.com", "id-alice")],
            &[],
            &[("personal", "github.com", autofill(Confirm::Always))],
        );
        setup.hold();
        setup.answer("Allow");
        let requester = setup.start_waiting_sign_in(&https("github.com"), "github.com");
        setup.wait_until_asked();

        let left = Instant::now();
        drop(requester);
        setup.wait_until_prompt_program_gone();

        assert!(
            left.elapsed() < Duration::from_secs(5),
            "{:?}",
            left.elapsed()
        );
        setup.forget();
        setup.release();
        let next = setup.sign_in_waiting(&https("github.com"), "github.com", &[]);
        assert_eq!(next["ok"], true, "{next}");
        assert!(setup.asked());
    }
}
