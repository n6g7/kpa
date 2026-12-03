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
    /// Where the unlock prompt's program writes what it was asked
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
    // asked.
    let prompt = format!(
        "printf %s \"$KPA_PROMPT_MESSAGE\" > {dir}/message; \
         printf %s \"$KPA_PROMPT_DATA\" > {dir}/data; \
         printf %s {password}",
        dir = dir.path().display(),
        password = common::PASSWORD,
    );
    let config = kpa::config::Config::parse(&format!(
        "prompt = [\"/bin/sh\", \"-c\", {prompt:?}]\n{}{}{}",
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
        &json!({"v": 2, "op": "logins", "origin": origin}).to_string(),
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
            "v": 2,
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
        json!({"v": 2, "ok": true, "logins": [], "locked": ["work"]})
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
        json!({"v": 2, "ok": true, "logins": [], "locked": ["personal", "work"]})
    );
}

#[test]
fn off_the_desktop_the_answer_is_no_display_and_nothing_is_listed() {
    let setup = setup_on_desktop(false);

    let answer = logins(&setup.socket.path, "https://github.com");

    assert_eq!(answer["v"], 2);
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
        r#"{"v":1,"op":"logins","origin":"https://github.com"}"#,
    );

    assert_eq!(answer["v"], 2);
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
        assert_eq!(answer["v"], 2);
    }
}

#[test]
fn a_request_that_is_not_one_is_malformed() {
    let setup = setup();
    for line in ["", "not json", "[]", r#"{"v":2}"#, r#"{"v":2,"op":"nope"}"#] {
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
    let request = json!({"v": 2, "op": "logins", "origin": "https://github.com"}).to_string();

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
            "v": 2, "op": "fill", "origin": origin, "db": db, "uuid": uuid, "fields": fields,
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
            "v": 2,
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
        json!({"v": 2, "ok": true, "values": {"password": "hunter2"}})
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
        id: "test".to_string(),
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
    let at = kpa::clock::Moment::now() + std::time::Duration::from_secs(10);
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
        &json!({"v": 2, "op": "unlock", "origin": origin, "db": db}).to_string(),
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

    assert_eq!(answer, json!({"v": 2, "ok": true}));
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
        id: "test".to_string(),
        active: true,
    });
    let answer = unlock(&locked.socket.path, "https://github.com", "work");
    assert_eq!(answer["error"], "no_display");
    assert!(!locked.dir.path().join("message").exists());
    // The refusal gave the claim back: the database can still be unlocked.
    locked.daemon.set_display(DisplaySession::Unlocked {
        id: "test".to_string(),
        active: true,
    });
    let answer = unlock(&locked.socket.path, "https://github.com", "work");
    assert_eq!(answer["ok"], true, "{answer}");
}

fn search(socket: &Path, origin: &str, query: &str) -> Value {
    ask_line(
        socket,
        &json!({"v": 2, "op": "search", "origin": origin, "query": query}).to_string(),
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
            "v": 2,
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
            json!({"v": 2, "ok": true, "results": []}),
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
            &json!({"v": 2, "op": "search", "origin": origin, "query": query}).to_string(),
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
            "v": 2, "op": "fill", "origin": "https://github.com", "db": "personal",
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
        json!({"v": 2, "ok": true, "values": {"password": "x"}})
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
            "v": 2, "op": "fill", "origin": "https://github.com", "db": "personal",
            "uuid": uuid, "fields": ["password"], "from_search": true,
        })
        .to_string(),
    );
    assert_eq!(refused["error"], "no_display");
    assert!(refused.get("values").is_none(), "{refused}");
}
