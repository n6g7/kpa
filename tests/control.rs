//! Integration tests for kpa's own socket: they run the daemon against a
//! temp socket and config, then drives it through the actual `kpa` client
//! subcommands — not a hand-rolled socket client — so this exercises the
//! real protocol round-trip an operator would see. The raw-socket tests are
//! the exception: they send requests no client subcommand builds on its
//! own, such as a wrong `v` or a terminal passed with the request.
//!
//! Tests that unlock through the screen prompt run the daemon in-process
//! (`common::InProcessDaemon`), where every connection counts as coming
//! from the desktop: a test runner is rarely in the display session, and
//! a spawned `kpa serve` classifies its `unlock` as from outside the
//! desktop, so asks for the password on the terminal. The rest spawn the
//! real binary — including the `terminal_unlock` module at the bottom,
//! which drives `kpa unlock` and the daemon's prompt on its terminal
//! (`docs/headless.md` § 4) through a real pty, and relies on exactly that
//! classification to exercise the terminal prompt against a spawned
//! daemon.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::{InProcessDaemon, config_toml};
use serde_json::Value;

/// Waits until `socket` accepts a connection. Binding creates the socket
/// file before `listen`, so the file existing is not enough: a connect in
/// between is refused.
fn wait_until_listening(socket: &Path, timeout_message: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while UnixStream::connect(socket).is_err() {
        assert!(Instant::now() < deadline, "{timeout_message}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct Daemon {
    child: Child,
    socket: PathBuf,
    /// Holds the socket and the config, and is the daemon's runtime directory.
    dir: tempfile::TempDir,
}

impl Daemon {
    /// Starts `kpa serve` with a config for `common::password_db()` under
    /// the name `"personal"`, whose configured prompt just echoes
    /// `password`. Waits for the socket to appear before returning.
    fn start(password: &str) -> Daemon {
        Daemon::spawn(&format!("printf %s '{password}'"), Stdio::null())
    }

    fn spawn(prompt_script: &str, log: Stdio) -> Daemon {
        let config = config_toml(prompt_script, &common::password_db().display().to_string());
        Daemon::spawn_config(&config, log)
    }

    /// Starts `kpa serve` on `config`, its stderr going to `log`.
    fn spawn_config(config: &str, log: Stdio) -> Daemon {
        Daemon::spawn_config_with_env(config, log, &[])
    }

    /// Like `spawn_config`, with `env` added to `kpa serve`'s environment.
    fn spawn_config_with_env(config: &str, log: Stdio, env: &[(&str, &Path)]) -> Daemon {
        let dir = tempfile::tempdir().expect("failed to create tempdir");
        let socket = dir.path().join("sock");
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, config).expect("failed to write config");

        let mut command = Command::new(env!("CARGO_BIN_EXE_kpa"));
        // The browser socket lives under the runtime directory: this
        // daemon gets one of its own, never the user's.
        common::set_home(&mut command, dir.path());
        let child = command
            .arg("serve")
            .arg("--socket")
            .arg(&socket)
            .arg("--config")
            .arg(&config_path)
            .envs(env.iter().copied())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .expect("failed to spawn kpa serve");

        wait_until_listening(&socket, "kpa serve did not create its socket in time");

        Daemon { child, socket, dir }
    }

    fn run(&self, args: &[&str]) -> Value {
        common::run_cli(&self.socket, args)
    }

    /// Where the browser socket is, under the daemon's runtime directory.
    fn browser_socket(&self) -> PathBuf {
        kpa::frontends::browser::socket_path(&common::runtime_dir(self.dir.path()))
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// An in-process daemon (`common::InProcessDaemon`) for
/// `common::password_db()` under the name `"personal"`, whose prompt runs
/// `prompt_script`.
fn in_process_with_prompt(prompt_script: &str) -> InProcessDaemon {
    InProcessDaemon::start(&config_toml(
        prompt_script,
        &common::password_db().display().to_string(),
    ))
}

/// An in-process daemon whose prompt just echoes `password`.
fn in_process(password: &str) -> InProcessDaemon {
    in_process_with_prompt(&format!("printf %s '{password}'"))
}

/// Like `in_process`, but the prompt takes a second to answer — long
/// enough to land another request while an unlock is still in flight.
fn in_process_slow(password: &str) -> InProcessDaemon {
    in_process_with_prompt(&format!("sleep 1; printf %s '{password}'"))
}

/// Without `--json`, `status` prints a line per database, with no colour
/// when stdout is not a terminal.
#[test]
fn status_prints_text_without_colour_off_a_terminal() {
    let daemon = in_process(common::PASSWORD);
    let status = || {
        let output = Command::new(env!("CARGO_BIN_EXE_kpa"))
            .arg("--socket")
            .arg(&daemon.socket)
            .arg("status")
            .output()
            .expect("failed to spawn kpa client");
        assert!(output.status.success());
        String::from_utf8(output.stdout).expect("client stdout is not valid UTF-8")
    };

    assert_eq!(status(), "personal  ○ locked\n");

    daemon.unlock("personal");
    assert_eq!(status(), "personal  ● unlocked  1 entry\n");
}

#[test]
fn full_lifecycle() {
    let daemon = in_process(common::PASSWORD);

    // Starts locked.
    let status = daemon.run(&["status"]);
    assert_eq!(status["ok"], true);
    assert_eq!(status["databases"].as_array().map(Vec::len), Some(1));
    assert_eq!(status["databases"][0]["locked"], true);
    assert!(status["databases"][0].get("entries").is_none());

    // list on a locked db, named explicitly, is an error.
    let listed = daemon.run(&["list", "personal"]);
    assert_eq!(listed["ok"], false);
    assert_eq!(listed["error"], "locked");

    // list with no db named is not an error — just nothing yet, since
    // nothing is unlocked.
    let listed_all = daemon.run(&["list"]);
    assert_eq!(listed_all["ok"], true);
    assert_eq!(listed_all["entries"], serde_json::json!([]));

    // An unconfigured database name is its own error, distinct from Locked.
    let unknown = daemon.run(&["list", "does-not-exist"]);
    assert_eq!(unknown["ok"], false);
    assert_eq!(unknown["error"], "unknown_db");

    // Unlock.
    let unlocked = daemon.run(&["unlock", "personal"]);
    assert_eq!(unlocked["ok"], true, "unlock failed: {unlocked}");
    assert_eq!(unlocked["db"], "personal");

    // Unlocking again while already unlocked is a no-op success, not a
    // second prompt.
    let unlocked_again = daemon.run(&["unlock", "personal"]);
    assert_eq!(unlocked_again["ok"], true);

    let status = daemon.run(&["status"]);
    assert_eq!(status["databases"][0]["locked"], false);
    assert_eq!(status["databases"][0]["entries"], 1);

    // list now returns the fixture's one entry.
    let listed = daemon.run(&["list"]);
    let entries = &listed["entries"];
    assert_eq!(entries.as_array().map(Vec::len), Some(1));
    assert_eq!(entries[0]["db"], "personal");
    assert_eq!(entries[0]["title"], "Example");
    assert_eq!(entries[0]["username"], "alice");
    assert_eq!(entries[0]["group"], "Web");

    // Naming the db explicitly gives the same one entry.
    let listed_named = daemon.run(&["list", "personal"]);
    assert_eq!(listed_named["entries"].as_array().map(Vec::len), Some(1));

    // Lock, then confirm list on it errors again.
    let locked = daemon.run(&["lock", "personal"]);
    assert_eq!(locked["ok"], true);
    let listed = daemon.run(&["list", "personal"]);
    assert_eq!(listed["ok"], false);
    assert_eq!(listed["error"], "locked");
}

/// `list` output is what the terminal receives. Entry text full of
/// characters a terminal acts on must reach stdout with none of them raw,
/// and the line must still decode to the text the database holds.
#[test]
fn list_output_has_no_raw_terminal_controls_from_entry_content() {
    let config = config_toml(
        &format!("printf %s {}", common::PASSWORD),
        &common::hostile_db().display().to_string(),
    );
    let daemon = InProcessDaemon::start(&config);
    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);

    let output = Command::new(env!("CARGO_BIN_EXE_kpa"))
        .arg("--socket")
        .arg(&daemon.socket)
        .arg("list")
        .output()
        .expect("failed to spawn kpa client");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("client stdout is not valid UTF-8");

    let body = text
        .strip_suffix('\n')
        .expect("one line, newline-terminated");
    let raw_control = |c: char| {
        matches!(
            c,
            '\u{0}'..='\u{1f}'
                | '\u{7f}'..='\u{9f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
    };
    assert!(
        !body.chars().any(raw_control),
        "raw terminal control reached stdout: {text:?}"
    );

    let value: Value = serde_json::from_str(&text).expect("list output is valid JSON");
    let entry = &value["entries"][0];
    assert_eq!(
        entry["title"],
        "A\u{9d}0;PWNED\u{9c}B\u{7f}C\u{202e}DCBA\u{202c}\u{2067}E\u{2069}\u{200b}\u{2028}\u{2029}\u{85}"
    );
    assert_eq!(entry["username"], "alice\u{202e}");
    assert_eq!(entry["group"], "Web\u{9b}0m");
}

#[test]
fn wrong_password_is_reported_and_leaves_the_database_locked() {
    let daemon = in_process("not-the-real-password");

    let unlocked = daemon.run(&["unlock", "personal"]);
    assert_eq!(unlocked["ok"], false);
    assert_eq!(unlocked["error"], "wrong_credentials");

    let status = daemon.run(&["status"]);
    assert_eq!(
        status["databases"][0]["locked"], true,
        "a failed unlock must not leave it unlocked"
    );
}

#[test]
fn lock_all_locks_every_database() {
    let daemon = in_process(common::PASSWORD);
    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);

    let locked = daemon.run(&["lock"]); // no db named = lock all
    assert_eq!(locked["ok"], true);

    let status = daemon.run(&["status"]);
    assert_eq!(status["databases"][0]["locked"], true);
}

/// The one test that talks to the socket directly rather than through a
/// `kpa` client subcommand — there's no legitimate way to make the real
/// client send a mismatched `v`.
#[test]
fn version_mismatch_is_rejected() {
    let daemon = Daemon::start(common::PASSWORD);

    // 1 is the version before the master password left the protocol: a
    // client that old, even one that sends a password, is told so. So is one
    // of version 2, whose field names (`password`, `custom:x`) name other
    // fields now.
    for (claimed, request) in [
        (99, r#"{"v":99,"op":"status"}"#),
        (
            1,
            r#"{"v":1,"op":"unlock","db":"personal","password":"aHVudGVyMg=="}"#,
        ),
        (
            2,
            r#"{"v":2,"op":"copy","db":"personal","uuid":"00000000-0000-0000-0000-000000000000","field":"password"}"#,
        ),
    ] {
        let mut stream =
            UnixStream::connect(&daemon.socket).expect("failed to connect to daemon socket");
        writeln!(stream, "{request}").expect("failed to write request");

        let mut line = String::new();
        BufReader::new(stream)
            .read_line(&mut line)
            .expect("failed to read response");

        let response: Value = serde_json::from_str(line.trim()).expect("failed to decode response");
        assert_eq!(response["ok"], false);
        assert_eq!(response["error"], "version_mismatch");
        // The response always carries the daemon's own version, not the
        // client's claimed one — that's the whole point (docs/protocol.md § Version).
        assert_eq!(response["v"], kpa::frontends::control::proto::VERSION);
        // A version mismatch is "a clear error naming both versions".
        let detail = response["detail"]
            .as_str()
            .expect("version mismatch should explain itself");
        assert!(
            detail.contains(&format!("v{}", kpa::frontends::control::proto::VERSION)),
            "should name the daemon's version: {detail}"
        );
        assert!(
            detail.contains(&format!("v{claimed}")),
            "should name the client's claimed version: {detail}"
        );
    }
    // Nothing was unlocked by the v1 request's password.
    assert_eq!(daemon.run(&["status"])["databases"][0]["locked"], true);
}

/// Malformed JSON must get a clean error, never take the daemon down —
/// the socket is the untrusted-input boundary the `decode_request` fuzz
/// target exercises harder, but even a single malformed line must not be
/// special.
#[test]
fn malformed_request_is_rejected_without_crashing_the_daemon() {
    let daemon = Daemon::start(common::PASSWORD);

    let mut stream =
        UnixStream::connect(&daemon.socket).expect("failed to connect to daemon socket");
    writeln!(stream, "not json at all").expect("failed to write request");

    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .expect("failed to read response");

    let response: Value = serde_json::from_str(line.trim()).expect("failed to decode response");
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"], "malformed_request");

    // The daemon is still alive and serving normally.
    assert_eq!(daemon.run(&["status"])["ok"], true);
}

/// A daemon whose prompt always fails, so any `unlock` that prompts on
/// screen comes back `prompt_cancelled`: getting anything else proves it
/// didn't.
fn failing_prompt_daemon() -> Daemon {
    Daemon::spawn("exit 1", Stdio::null())
}

/// A `lock` issued while an `unlock` is still prompting wins: the unlock
/// finishes, discards what it opened, and reports `locked`
/// (`docs/threat-model.md` G-5): an unlock that re-opened the database
/// after the lock was acknowledged would undo it.
#[test]
fn a_lock_during_an_unlock_is_not_undone() {
    let daemon = in_process_slow(common::PASSWORD);

    std::thread::scope(|scope| {
        let unlocking = scope.spawn(|| daemon.run(&["unlock", "personal"]));
        std::thread::sleep(Duration::from_millis(300));

        assert_eq!(daemon.run(&["lock", "personal"])["ok"], true);

        let unlocked = unlocking.join().expect("unlock thread panicked");
        assert_eq!(
            unlocked["ok"], false,
            "the unlock should report the lock: {unlocked}"
        );
        assert_eq!(unlocked["error"], "locked");
    });

    let status = daemon.run(&["status"]);
    assert_eq!(status["databases"][0]["locked"], true);
}

/// A lock doesn't wait for the prompt to be answered: it ends the prompt,
/// and the unlock reports the lock at once.
#[test]
fn a_lock_ends_the_prompt_in_flight() {
    let daemon = in_process_with_prompt(&format!("sleep 30; printf %s '{}'", common::PASSWORD));

    std::thread::scope(|scope| {
        let unlocking = scope.spawn(|| daemon.run(&["unlock", "personal"]));
        std::thread::sleep(Duration::from_millis(300));

        assert_eq!(daemon.run(&["lock"])["ok"], true);
        let locked_at = Instant::now();

        let unlocked = unlocking.join().expect("unlock thread panicked");
        assert_eq!(unlocked["error"], "locked", "{unlocked}");
        assert!(
            locked_at.elapsed() < Duration::from_secs(5),
            "the unlock waited for the prompt"
        );
    });

    assert_eq!(daemon.run(&["status"])["databases"][0]["locked"], true);
}

/// A prompt nobody answers ends after `password_prompt_timeout`, and the unlock
/// fails as if it had been dismissed.
#[test]
fn an_unanswered_prompt_times_out() {
    let config = format!(
        "password_prompt_timeout = \"1s\"\n{}",
        config_toml(
            &format!("sleep 30; printf %s '{}'", common::PASSWORD),
            &common::password_db().display().to_string(),
        )
    );
    let daemon = InProcessDaemon::start(&config);

    let started = Instant::now();
    let unlocked = daemon.run(&["unlock", "personal"]);
    assert_eq!(unlocked["error"], "prompt_cancelled", "{unlocked}");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "took {:?}",
        started.elapsed()
    );
    assert_eq!(daemon.run(&["status"])["databases"][0]["locked"], true);
}

/// A second `unlock` while the first is prompting is refused rather than
/// opening a second prompt; the first still succeeds.
#[test]
fn a_second_unlock_does_not_open_a_second_prompt() {
    let daemon = in_process_slow(common::PASSWORD);

    std::thread::scope(|scope| {
        let first = scope.spawn(|| daemon.run(&["unlock", "personal"]));
        std::thread::sleep(Duration::from_millis(300));

        let second = daemon.run(&["unlock", "personal"]);
        assert_eq!(second["error"], "unlock_in_progress");

        assert_eq!(first.join().expect("unlock thread panicked")["ok"], true);
    });

    assert_eq!(
        daemon.run(&["unlock", "personal"])["ok"],
        true,
        "unlocked, so this is a no-op"
    );
}

/// Two databases unlocking at once never show their prompts together: the
/// shared queue (`docs/ssh-agent.md` § 6.7) serializes them even though
/// they're different databases with no epoch or mutex relationship to each
/// other otherwise.
#[test]
fn two_concurrent_unlocks_of_different_databases_show_one_prompt_at_a_time() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("marker");
    let overlap = dir.path().join("overlap");
    // Fails, and records an overlap, if another run already holds `marker`.
    let script = format!(
        "if [ -e '{marker}' ]; then touch '{overlap}'; exit 1; fi; \
         touch '{marker}'; sleep 0.3; rm -f '{marker}'; printf %s '{password}'",
        marker = marker.display(),
        overlap = overlap.display(),
        password = common::PASSWORD,
    );
    let db = common::password_db().display().to_string();
    let config = format!(
        "password_prompt = [\"/bin/sh\", \"-c\", \"{script}\"]\n\n\
         [[database]]\nname = \"a\"\npath = \"{db}\"\n\n\
         [[database]]\nname = \"b\"\npath = \"{db}\"\n"
    );
    let daemon = InProcessDaemon::start(&config);

    std::thread::scope(|scope| {
        let a = scope.spawn(|| daemon.run(&["unlock", "a"]));
        std::thread::sleep(Duration::from_millis(50));
        let b = scope.spawn(|| daemon.run(&["unlock", "b"]));

        let a = a.join().expect("unlock a thread panicked");
        let b = b.join().expect("unlock b thread panicked");
        assert_eq!(a["ok"], true, "{a}");
        assert_eq!(b["ok"], true, "{b}");
    });

    assert!(!overlap.exists(), "both prompts were on screen at once");
}

/// A lock on a database whose unlock is still queued behind another
/// database's prompt ends it at once, without waiting for its turn
/// (`docs/ssh-agent.md` § 6.6, "a queued prompt that never got the screen
/// still respects the lock").
#[test]
fn a_lock_while_a_prompt_is_queued_cancels_it() {
    let db = common::password_db().display().to_string();
    let config = format!(
        "{}\n\
         [[database]]\nname = \"b\"\npath = \"{db}\"\n",
        config_toml(&format!("sleep 1; printf %s '{}'", common::PASSWORD), &db,)
    );
    let daemon = InProcessDaemon::start(&config);

    std::thread::scope(|scope| {
        // Takes the queue's one slot for a second — long enough that `b`'s
        // unlock below is still waiting its turn when it gets locked.
        let a = scope.spawn(|| daemon.run(&["unlock", "personal"]));
        std::thread::sleep(Duration::from_millis(200));
        let b = scope.spawn(|| daemon.run(&["unlock", "b"]));
        std::thread::sleep(Duration::from_millis(200));

        let locked_at = Instant::now();
        assert_eq!(daemon.run(&["lock", "b"])["ok"], true);

        let unlocked_b = b.join().expect("unlock b thread panicked");
        assert_eq!(unlocked_b["error"], "locked", "{unlocked_b}");
        assert!(
            locked_at.elapsed() < Duration::from_millis(700),
            "the queued unlock waited for its turn instead of being cancelled: {:?}",
            locked_at.elapsed()
        );

        assert_eq!(a.join().expect("unlock a thread panicked")["ok"], true);
    });
}

/// Nobody reading the daemon's log must not kill it or cost a client
/// its reply. Both requests
/// log a line: a failed unlock a warning, a lock an info.
#[test]
fn a_closed_log_does_not_take_the_daemon_down() {
    let mut daemon = Daemon::spawn(&format!("printf %s '{}'", common::PASSWORD), Stdio::piped());
    drop(daemon.child.stderr.take());

    assert_eq!(daemon.run(&["unlock", "nope"])["error"], "unknown_db");
    assert_eq!(daemon.run(&["lock"])["ok"], true);
    assert!(
        daemon.child.try_wait().expect("try_wait").is_none(),
        "the daemon exited"
    );
}

/// A `~/` database path resolves against `$HOME`, and the database there
/// unlocks. In-process, so `home` is handed to `Config::expand_home`, the
/// step `Config::load` runs with the daemon's own `$HOME`.
#[test]
fn a_tilde_path_resolves_against_home() {
    let home = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(home.path().join("database")).expect("mkdir");
    std::fs::copy(
        common::password_db(),
        home.path().join("database/personal.kdbx"),
    )
    .expect("copy fixture");

    let config = config_toml(
        &format!("printf %s '{}'", common::PASSWORD),
        "~/database/personal.kdbx",
    );
    let config = kpa::config::Config::parse(&config)
        .expect("valid config")
        .expand_home(Some(home.path()), std::path::Path::new("config.toml"))
        .expect("expands");
    let daemon = InProcessDaemon::with_config(config);

    let unlocked = daemon.run(&["unlock", "personal"]);
    assert_eq!(unlocked["ok"], true, "{unlocked}");
}

/// The SSH agent's socket at `socket`, serving `password_db()`'s keys (it
/// has none) when `serve_ssh_keys`, or not at all.
fn ssh_agent_config(socket: &Path, serve_ssh_keys: bool) -> String {
    format!(
        "password_prompt = [\"/bin/sh\", \"-c\", \"exit 1\"]\n\n\
         [ssh_agent]\n\
         socket = \"{socket}\"\n\
         confirm_prompt = [\"/bin/sh\", \"-c\", \"exit 1\"]\n\n\
         [[database]]\n\
         name = \"personal\"\n\
         path = \"{path}\"\n\
         serve_ssh_keys = {serve_ssh_keys}\n",
        socket = socket.display(),
        path = common::password_db().display(),
    )
}

/// `kpa serve` binds the SSH agent's socket once a database serves SSH
/// keys, and the agent answers on it: `ssh-add -l` connects and hears
/// there are no identities (exit 1; 2 would mean it couldn't connect).
#[test]
fn kpa_serve_runs_the_ssh_agent_when_a_database_serves_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let agent_socket = dir.path().join("ssh-agent");
    let cache = dir.path().join("cache");
    let _daemon = Daemon::spawn_config_with_env(
        &ssh_agent_config(&agent_socket, true),
        Stdio::null(),
        &[("XDG_CACHE_HOME", &cache)],
    );

    wait_until_listening(
        &agent_socket,
        "kpa serve did not create the ssh agent socket in time",
    );
    let listed = Command::new("ssh-add")
        .arg("-l")
        .env("SSH_AUTH_SOCK", &agent_socket)
        .output()
        .expect("failed to spawn ssh-add");
    assert_eq!(listed.status.code(), Some(1), "{listed:?}");
}

/// Without a database that serves SSH keys, there is no agent socket.
#[test]
fn kpa_serve_has_no_ssh_agent_when_no_database_serves_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let agent_socket = dir.path().join("ssh-agent");
    let cache = dir.path().join("cache");
    let daemon = Daemon::spawn_config_with_env(
        &ssh_agent_config(&agent_socket, false),
        Stdio::null(),
        &[("XDG_CACHE_HOME", &cache)],
    );

    // The JSON socket answering means startup is over.
    assert_eq!(daemon.run(&["status"])["ok"], true);
    assert!(!agent_socket.exists());
}

/// `kpa serve` binds the browser socket, in the runtime directory, and it
/// answers: a daemon outside any display session says `no_display`. Where
/// the daemon has one (a macOS login session, with the screen unlocked), the
/// request is let in: no login matches and the database is reported locked.
#[test]
fn kpa_serve_binds_the_browser_socket() {
    let daemon = Daemon::start(common::PASSWORD);

    let socket = daemon.browser_socket();
    wait_until_listening(
        &socket,
        "kpa serve did not create the browser socket in time",
    );
    let answer = common::ask_line(
        &socket,
        r#"{"v":3,"op":"logins","origin":"https://example.com"}"#,
    );
    match common::serve_display() {
        common::ServeDisplay::Unlocked => {
            assert_eq!(answer["ok"], true, "{answer}");
            assert_eq!(answer["logins"], serde_json::json!([]), "{answer}");
            assert_eq!(
                answer["locked"],
                serde_json::json!(["personal"]),
                "{answer}"
            );
        }
        common::ServeDisplay::None | common::ServeDisplay::Locked => {
            assert_eq!(answer["error"], "no_display", "{answer}");
        }
    }
}

/// When every database sets `serve_logins = false` there is no browser
/// socket.
#[test]
fn kpa_serve_has_no_browser_socket_when_every_database_opts_out() {
    let config = format!(
        "{}serve_logins = false\n",
        config_toml("exit 1", &common::password_db().display().to_string())
    );
    let daemon = Daemon::spawn_config(&config, Stdio::null());

    // The JSON socket answering means startup is over.
    assert_eq!(daemon.run(&["status"])["ok"], true);
    assert!(!daemon.browser_socket().exists());
}

/// A database that serves passkeys and no logins is enough for the browser
/// socket: it is bound, and answers.
#[test]
fn kpa_serve_binds_the_browser_socket_for_a_database_that_serves_only_passkeys() {
    let config = format!(
        "{}serve_logins = false\nserve_passkeys = true\n\n[passkeys]\nconfirm_prompt = [\"exit\"]\n",
        config_toml("exit 1", &common::password_db().display().to_string())
    );
    // With no system bus to watch the display session on, a Linux daemon has
    // none, wherever the test runs: the gate turns the request away.
    let no_bus = std::path::PathBuf::from("unix:path=/nonexistent/system_bus_socket");
    let daemon = Daemon::spawn_config_with_env(
        &config,
        Stdio::null(),
        &[("DBUS_SYSTEM_BUS_ADDRESS", no_bus.as_path())],
    );

    let socket = daemon.browser_socket();
    wait_until_listening(
        &socket,
        "kpa serve did not create the browser socket in time",
    );
    let answer = common::ask_line(
        &socket,
        r#"{"v":3,"op":"passkey_sign_in","origin":"https://example.com","top_origin":"https://example.com","site":"example.com","allow":[],"challenge":"AQID"}"#,
    );
    assert_eq!(answer["v"], 3, "{answer}");
    // Where the daemon has a display session with the screen unlocked (a
    // macOS login session) the request is let in and finds no passkey. With
    // none, or with the screen locked, the gate turns it away.
    let expected = match common::serve_display() {
        common::ServeDisplay::Unlocked => "not_found",
        common::ServeDisplay::None | common::ServeDisplay::Locked => "no_display",
    };
    assert_eq!(answer["error"], expected, "{answer}");
}

/// A database that serves passkeys needs the approval program: without one
/// `kpa serve` refuses to start, naming the setting.
#[test]
fn kpa_serve_refuses_to_start_without_an_approval_program_for_passkeys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            "{}serve_passkeys = true\n",
            config_toml("exit 1", &common::password_db().display().to_string())
        ),
    )
    .expect("config");

    let mut command = Command::new(env!("CARGO_BIN_EXE_kpa"));
    common::set_home(&mut command, dir.path());
    let output = command
        .arg("serve")
        .arg("--socket")
        .arg(dir.path().join("sock"))
        .arg("--config")
        .arg(&config_path)
        .output()
        .expect("failed to run kpa serve");

    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("passkeys.confirm_prompt"), "{stderr}");
}

/// A browser socket that can't be bound stops `kpa serve`, as the agent's
/// does: here another process listens on the path.
#[test]
fn kpa_serve_stops_when_the_browser_socket_cannot_be_bound() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = kpa::frontends::browser::socket_path(&common::runtime_dir(dir.path()));
    let socket_dir = socket.parent().expect("a parent");
    std::fs::create_dir(socket_dir).expect("socket dir");
    std::fs::set_permissions(
        socket_dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("mode");
    let _other = UnixListener::bind(&socket).expect("another listener");
    let config_path = dir.path().join("config.toml");
    std::fs::write(
        &config_path,
        config_toml("exit 1", &common::password_db().display().to_string()),
    )
    .expect("config");

    let mut command = Command::new(env!("CARGO_BIN_EXE_kpa"));
    common::set_home(&mut command, dir.path());
    let output = command
        .arg("serve")
        .arg("--socket")
        .arg(dir.path().join("sock"))
        .arg("--config")
        .arg(&config_path)
        .output()
        .expect("failed to run kpa serve");

    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("browser socket"), "{stderr}");
}

/// A daemon whose idle timeout is `idle`, with the fixture unlockable.
fn idle_daemon(idle: &str) -> InProcessDaemon {
    let config = format!(
        "idle_timeout = \"{idle}\"\n{}",
        config_toml(
            &format!("printf %s '{}'", common::PASSWORD),
            &common::password_db().display().to_string(),
        )
    );
    InProcessDaemon::start(&config)
}

fn is_locked(daemon: &InProcessDaemon) -> bool {
    daemon.run(&["status"])["databases"][0]["locked"] == true
}

/// `status` polled faster than the timeout must not keep the database
/// unlocked: the idle lock still fires.
#[test]
fn status_polling_does_not_keep_a_database_unlocked() {
    let daemon = idle_daemon("300ms");
    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);

    let deadline = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < deadline {
        daemon.run(&["status"]);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(is_locked(&daemon), "idle lock never fired");
}

/// `list` is activity: polled faster than the timeout, the database stays
/// unlocked for as long as the polling lasts, then locks once it stops.
#[test]
fn list_polling_keeps_a_database_unlocked_until_it_stops() {
    let daemon = idle_daemon("1s");
    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);

    let deadline = Instant::now() + Duration::from_millis(2500);
    while Instant::now() < deadline {
        assert_eq!(daemon.run(&["list"])["ok"], true, "locked too early");
        std::thread::sleep(Duration::from_millis(100));
    }

    let give_up = Instant::now() + Duration::from_secs(5);
    while !is_locked(&daemon) {
        assert!(Instant::now() < give_up, "idle lock never fired");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A successful unlock starts the timer. The daemon's clock starts at
/// launch, so without that reset a 1.5 s timeout would lock at about 1.5 s,
/// well before the check at about 2 s.
#[test]
fn a_successful_unlock_resets_the_timer() {
    let daemon = idle_daemon("1500ms");
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);

    std::thread::sleep(Duration::from_secs(1));
    assert!(!is_locked(&daemon), "unlock did not reset the idle timer");
}

/// A temp copy of the fixture, which each freshness test changes.
fn fixture_copy(dir: &tempfile::TempDir) -> PathBuf {
    let copy = dir.path().join("database.kdbx");
    std::fs::copy(common::password_db(), &copy).expect("copy fixture");
    copy
}

/// A daemon serving a temp copy of the fixture, already unlocked.
fn unlocked_copy(dir: &tempfile::TempDir) -> (InProcessDaemon, PathBuf) {
    let copy = fixture_copy(dir);
    (unlocked(&copy), copy)
}

/// A daemon serving the database at `copy`, already unlocked.
fn unlocked(copy: &Path) -> InProcessDaemon {
    let config = config_toml(
        &format!("printf %s '{}'", common::PASSWORD),
        &copy.display().to_string(),
    );
    let daemon = InProcessDaemon::start(&config);
    let unlocked = daemon.run(&["unlock", "personal"]);
    assert_eq!(unlocked["ok"], true, "{unlocked}");
    daemon
}

/// After a change, `list` answers `stale` and drops the database, so
/// `status` reports it locked and a second `list` says `locked`.
fn assert_stale(daemon: &InProcessDaemon, change: &str) {
    let listed = daemon.run(&["list", "personal"]);
    assert_eq!(listed["ok"], false, "{change}: list still served: {listed}");
    assert_eq!(listed["error"], "stale", "{change}: {listed}");
    assert_eq!(listed["db"], "personal");

    let status = daemon.run(&["status"]);
    assert_eq!(status["databases"][0]["locked"], true, "{change}: {status}");

    let relisted = daemon.run(&["list", "personal"]);
    assert_eq!(relisted["error"], "locked", "{change}: {relisted}");
}

#[test]
fn an_unchanged_database_keeps_serving() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (daemon, _copy) = unlocked_copy(&dir);

    let listed = daemon.run(&["list", "personal"]);
    assert_eq!(listed["ok"], true, "{listed}");
    assert_eq!(listed["entries"].as_array().map(Vec::len), Some(1));
}

#[test]
fn a_changed_size_makes_the_database_stale() {
    use std::io::Write;
    let dir = tempfile::tempdir().expect("tempdir");
    let (daemon, copy) = unlocked_copy(&dir);

    std::fs::OpenOptions::new()
        .append(true)
        .open(&copy)
        .and_then(|mut file| file.write_all(b"x"))
        .expect("append to copy");
    assert_stale(&daemon, "size");
}

#[test]
fn a_changed_mtime_makes_the_database_stale() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (daemon, copy) = unlocked_copy(&dir);

    let later = std::fs::metadata(&copy).unwrap().modified().unwrap() + Duration::from_secs(3600);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&copy)
        .and_then(|file| file.set_modified(later))
        .expect("set mtime");
    assert_stale(&daemon, "mtime");
}

/// Same size and inode, content changed, and the mtime put back to its
/// unlock-time value. Only ctime is left to show the change.
#[test]
fn a_restored_mtime_makes_the_database_stale_through_ctime() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (daemon, copy) = unlocked_copy(&dir);
    let original_mtime = std::fs::metadata(&copy).unwrap().modified().unwrap();

    // Ticks of the kernel's coarse clock, so ctime moves on each step.
    std::thread::sleep(Duration::from_millis(20));
    let mut bytes = std::fs::read(&copy).unwrap();
    *bytes.last_mut().unwrap() ^= 0xff;
    std::fs::write(&copy, &bytes).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    std::fs::OpenOptions::new()
        .write(true)
        .open(&copy)
        .and_then(|file| file.set_modified(original_mtime))
        .expect("restore mtime");

    assert_stale(&daemon, "ctime");
}

/// A store through a shared writable mapping to a page that is already
/// dirty moves no timestamp: the kernel stamps the file when the page is
/// first made writable, not on later stores. Only the bytes show the
/// change, so the guard compares a digest of them as well.
#[test]
fn a_store_through_a_dirty_shared_mapping_makes_the_database_stale() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let copy = fixture_copy(&dir);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&copy)
        .expect("open copy");
    let len = file.metadata().unwrap().len() as usize;
    // SAFETY: a fresh shared mapping of `len` bytes of a file that stays
    // open and the size it is; it is unmapped before the test ends and
    // nothing else in the process touches it.
    let map = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(map, libc::MAP_FAILED, "mmap of the copy");
    let byte = unsafe { (map as *mut u8).add(200) };
    let stamp = |file: &std::fs::File| {
        let meta = file.metadata().unwrap();
        (
            meta.size(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        )
    };

    // SAFETY (both stores): `byte` is inside the mapping.
    // The first store dirties the page and stamps the file, before the unlock reads it.
    unsafe { byte.write_volatile(byte.read_volatile()) };
    let daemon = unlocked(&copy);
    let stamped = stamp(&file);

    // The second finds the page dirty and stamps nothing.
    unsafe { byte.write_volatile(byte.read_volatile() ^ 0x55) };
    assert_eq!(stamp(&file), stamped, "the store moved a timestamp");
    assert_eq!(
        std::fs::read(&copy).unwrap()[200] ^ 0x55,
        std::fs::read(common::password_db()).unwrap()[200],
        "the file holds the stored byte"
    );

    assert_stale(&daemon, "a store to a dirty mapped page");
    // SAFETY: the mapping made above, no longer used.
    unsafe { libc::munmap(map, len) };
}

/// The file is replaced by a copy with the same size and content and the
/// original mtime, so only the inode number reveals it. The old inode is
/// held open so the new file cannot reuse its number.
#[test]
fn a_replaced_inode_makes_the_database_stale() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (daemon, copy) = unlocked_copy(&dir);
    let original_mtime = std::fs::metadata(&copy).unwrap().modified().unwrap();
    let _old_inode_held_open = std::fs::File::open(&copy).unwrap();

    let replacement = dir.path().join("database.kdbx.new");
    std::fs::copy(&copy, &replacement).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&replacement)
        .and_then(|file| file.set_modified(original_mtime))
        .expect("restore mtime");
    std::fs::rename(&replacement, &copy).unwrap();

    assert_stale(&daemon, "inode");
}

/// `info` is the default: no debug lines unless asked for. Every
/// connection would log one (`connection from …`).
#[test]
fn debug_lines_are_off_by_default() {
    use std::io::Read;

    let mut daemon = Daemon::spawn(&format!("printf %s '{}'", common::PASSWORD), Stdio::piped());
    assert_eq!(daemon.run(&["lock"])["ok"], true);
    let mut stderr = daemon.child.stderr.take().expect("piped stderr");
    daemon.child.kill().expect("kill");
    daemon.child.wait().expect("wait");
    let mut log = String::new();
    stderr.read_to_string(&mut log).expect("read log");

    assert!(log.contains(" INFO  locked every database"), "{log}");
    assert!(!log.contains("DEBUG"), "{log}");
}

/// `status`'s response carries the daemon's own build version, which is
/// what `kpa version` reads to compare against the CLI's.
#[test]
fn status_reports_the_daemon_version() {
    let daemon = Daemon::start(common::PASSWORD);
    let status = daemon.run(&["status"]);
    assert_eq!(status["version"], kpa::VERSION);
}

/// `status` says whether a `copy` from the requester that asks would land:
/// not from outside the desktop, nor while the desk's screen is locked.
#[test]
fn status_reports_whether_a_copy_would_land() {
    use kpa::display_session::DisplaySession;

    let config = || {
        kpa::config::Config::parse(&config_toml(
            "printf %s unused",
            &common::password_db().display().to_string(),
        ))
        .expect("valid config")
    };

    let desktop = InProcessDaemon::with_requester_on(config(), true);
    assert_eq!(desktop.run(&["status"])["can_copy"], true);
    desktop.set_display(DisplaySession::Locked {
        id: "test".into(),
        active: true,
    });
    assert_eq!(desktop.run(&["status"])["can_copy"], false);

    let outside = InProcessDaemon::with_requester_on(config(), false);
    assert_eq!(outside.run(&["status"])["can_copy"], false);
}

/// The daemon opens its log with a block that names its own version and
/// what it serves, so an operator reading `journalctl` (or this test, reading
/// piped stderr) doesn't have to separately ask it.
#[test]
fn serve_prints_what_it_serves_on_startup() {
    use std::io::Read;

    let mut daemon = Daemon::spawn(&format!("printf %s '{}'", common::PASSWORD), Stdio::piped());
    // Make sure the daemon is actually up and has had a chance to log
    // before reading its stderr.
    assert_eq!(daemon.run(&["status"])["ok"], true);
    let mut stderr = daemon.child.stderr.take().expect("piped stderr");
    daemon.child.kill().expect("kill");
    daemon.child.wait().expect("wait");
    let mut log = String::new();
    stderr.read_to_string(&mut log).expect("read log");

    let control = daemon.socket.display();
    let browser = daemon.browser_socket();
    for row in [
        format!("Version: kpa {}", kpa::VERSION),
        format!("Control socket: {control}"),
        "SSH agent socket: off: no database sets serve_ssh_keys".to_string(),
        format!("Browser socket: {}", browser.display()),
        "Databases: personal".to_string(),
        "Log level: info".to_string(),
    ] {
        assert!(log.contains(&row), "{row:?} is not in\n{log}");
    }
    // What opens the log is an ordinary `info` line, and the rows follow it.
    let mut lines = log.lines();
    assert!(
        lines
            .next()
            .is_some_and(|line| line.ends_with(" INFO  kpa starting up")),
        "{log}"
    );
    let version = format!("Version: kpa {}", kpa::VERSION);
    assert!(
        lines
            .next()
            .is_some_and(|line| line.contains(" INFO  ") && line.ends_with(&version)),
        "{log}"
    );
}

/// A socket that isn't served says why in the same block.
#[test]
fn the_startup_block_says_why_a_socket_is_off() {
    use std::io::Read;

    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("sock");
    let config_path = dir.path().join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            "{}serve_logins = false\n",
            config_toml("exit 1", &common::password_db().display().to_string())
        ),
    )
    .expect("config");
    let spawn = |runtime_dir: Option<&Path>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kpa"));
        command
            .arg("serve")
            .arg("--socket")
            .arg(&socket)
            .arg("--config")
            .arg(&config_path)
            .stderr(Stdio::piped());
        match runtime_dir {
            Some(dir) => common::set_home(&mut command, dir),
            None => common::unset_home(&mut command),
        };
        command.spawn().expect("failed to spawn kpa serve")
    };
    let log_of = |mut child: Child| {
        wait_until_listening(&socket, "kpa serve did not start");
        assert_eq!(common::run_cli(&socket, &["status"])["ok"], true);
        let mut stderr = child.stderr.take().expect("piped stderr");
        child.kill().expect("kill");
        child.wait().expect("wait");
        let mut log = String::new();
        stderr.read_to_string(&mut log).expect("read log");
        let _ = std::fs::remove_file(&socket);
        log
    };

    let opted_out = log_of(spawn(Some(dir.path())));
    assert!(
        opted_out.contains(
            "Browser socket: off: every database sets serve_logins = false and none sets serve_passkeys = true"
        ),
        "{opted_out}"
    );

    // Serving logins again, but with nowhere to put the socket.
    std::fs::write(
        &config_path,
        config_toml("exit 1", &common::password_db().display().to_string()),
    )
    .expect("config");
    let no_runtime_dir = log_of(spawn(None));
    assert!(
        no_runtime_dir
            .contains("Browser socket: off: XDG_RUNTIME_DIR is not set to an absolute path"),
        "{no_runtime_dir}"
    );
}

/// `kpa version` against a real, running daemon: the CLI's own version,
/// labelled `client:`, then the daemon's (which matches, since both come
/// from the same build), labelled `server:`.
#[test]
fn version_reports_the_running_daemons_version() {
    let daemon = Daemon::start(common::PASSWORD);

    let output = Command::new(env!("CARGO_BIN_EXE_kpa"))
        .arg("--socket")
        .arg(&daemon.socket)
        .arg("version")
        .output()
        .expect("failed to spawn kpa client");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("stdout is not valid UTF-8");

    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some(format!("client: {}", kpa::VERSION)).as_deref()
    );
    assert_eq!(
        lines.next(),
        Some(format!("server: {}", kpa::VERSION)).as_deref()
    );
}

/// `kpa version` with no daemon reachable: still prints the CLI's own
/// version, says so plainly about the server, and exits `0` — there is
/// nothing wrong with the CLI itself just because nothing is listening.
#[test]
fn version_reports_an_unreachable_daemon() {
    let dir = tempfile::tempdir().expect("failed to create tempdir");
    let socket = dir.path().join("sock"); // never bound by anything

    let output = Command::new(env!("CARGO_BIN_EXE_kpa"))
        .arg("--socket")
        .arg(&socket)
        .arg("version")
        .output()
        .expect("failed to spawn kpa client");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("stdout is not valid UTF-8");

    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some(format!("client: {}", kpa::VERSION)).as_deref()
    );
    let server_line = lines.next().expect("a second line about the server");
    assert!(server_line.starts_with("server: not running"), "{text}");
}

/// `kpa version` against an older daemon that predates the `version` field
/// on `status` — a hand-rolled listener standing in for it, since the real
/// `kpa serve` always reports its own version now. Reachable, but with
/// nothing to name, is its own outcome, distinct from unreachable.
#[test]
fn version_reports_an_older_daemon_that_does_not_report_a_version() {
    let dir = tempfile::tempdir().expect("failed to create tempdir");
    let socket = dir.path().join("sock");
    let listener = UnixListener::bind(&socket).expect("failed to bind fake socket");

    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut line = String::new();
        reader.read_line(&mut line).expect("read request");
        let mut stream = stream;
        // The pre-`version` wire shape of a successful `status` response.
        writeln!(stream, r#"{{"v":1,"ok":true,"databases":[]}}"#).expect("write response");
    });

    let output = Command::new(env!("CARGO_BIN_EXE_kpa"))
        .arg("--socket")
        .arg(&socket)
        .arg("version")
        .output()
        .expect("failed to spawn kpa client");
    server.join().expect("fake daemon thread panicked");

    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("stdout is not valid UTF-8");

    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some(format!("client: {}", kpa::VERSION)).as_deref()
    );
    assert_eq!(
        lines.next(),
        Some("server: unknown (daemon predates version reporting)")
    );
}

/// Starts a daemon against `common::fields_db()` (custom fields and a
/// colliding custom field — `tests/fixture.sh`).
fn fields_daemon() -> InProcessDaemon {
    let config = config_toml(
        &format!("printf %s {}", common::PASSWORD),
        &common::fields_db().display().to_string(),
    );
    InProcessDaemon::start(&config)
}

/// Looks up one entry's uuid by title via `list`.
fn uuid_of(daemon: &InProcessDaemon, title: &str) -> String {
    let listed = daemon.run(&["list", "personal"]);
    listed["entries"]
        .as_array()
        .expect("entries array")
        .iter()
        .find(|e| e["title"] == title)
        .unwrap_or_else(|| panic!("no entry titled {title:?} in {listed}"))["uuid"]
        .as_str()
        .expect("uuid is a string")
        .to_string()
}

/// A field name that doesn't resolve to anything on the entry — not one of
/// the names `list` gives for it — fails `field_empty`, the same as an empty
/// or absent field, rather than being rejected before dispatch.
#[test]
fn copy_of_an_unrecognized_field_name_is_field_empty() {
    let daemon = fields_daemon();
    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    let uuid = uuid_of(&daemon, "Example");

    let copied = daemon.run(&["copy", "personal", &uuid, "no-such-field"]);
    assert_eq!(copied["ok"], false);
    assert_eq!(copied["error"], "field_empty");
}

/// The entry's title is never offered: `Title` is no name `list` gives, and
/// `copy` answers `field_empty` for it, however it is spelled.
#[test]
fn copy_of_the_title_is_field_empty() {
    let daemon = fields_daemon();
    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    let uuid = uuid_of(&daemon, "Example");

    for field in ["Title", "title", "custom:Title"] {
        let copied = daemon.run(&["copy", "personal", &uuid, field]);
        assert_eq!(copied["ok"], false, "{field}: {copied}");
        assert_eq!(copied["error"], "field_empty", "{field}: {copied}");
    }
}

/// `totp`, a custom field and a standard field all resolve to a real value
/// and reach the clipboard handoff — never `field_empty`. Drives whatever
/// clipboard this machine actually has (same as `tests/clipboard.rs`'s
/// own `#[ignore]`d tests), so it stays opt-in rather than running by
/// default:
///
/// ```sh
/// nix develop -c cargo test --test control -- --ignored copy_of_a_resolvable_field
/// ```
#[test]
#[ignore = "drives the live clipboard; run with --ignored when changing field resolution"]
fn copy_of_a_resolvable_field_reaches_the_clipboard_handoff() {
    let daemon = fields_daemon();
    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    let uuid = uuid_of(&daemon, "Example");

    for field in ["totp", "api-key", "PASSWORD", "Password"] {
        let copied = daemon.run(&["copy", "personal", &uuid, field]);
        assert_ne!(
            copied["error"], "field_empty",
            "{field}: should have resolved to a value, got {copied}"
        );
    }
}

/// `list`'s `fields` array: the standard fields present and non-empty in the
/// documented order, then `totp` when there is a seed, then the other keys
/// sorted, each under its exact spelling; never the title or the seed.
#[test]
fn list_reports_copyable_field_names() {
    let daemon = fields_daemon();
    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);

    let listed = daemon.run(&["list", "personal"]);
    let entries = listed["entries"].as_array().expect("entries array");

    let example = entries
        .iter()
        .find(|e| e["title"] == "Example")
        .expect("Example entry");
    assert_eq!(
        example["fields"],
        serde_json::json!(["UserName", "Password", "URL", "totp", "PASSWORD", "api-key"])
    );

    let no_otp = entries
        .iter()
        .find(|e| e["title"] == "NoOtp")
        .expect("NoOtp entry");
    assert_eq!(
        no_otp["fields"],
        serde_json::json!(["UserName", "Password"])
    );
}

/// `totp` on an entry with no `otp` field, or one that doesn't parse, is
/// `field_empty` — never a parse error that could echo the bad value.
#[test]
fn copy_of_totp_without_a_valid_otp_field_is_field_empty() {
    let daemon = fields_daemon();
    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);

    for title in ["NoOtp", "BadOtp"] {
        let uuid = uuid_of(&daemon, title);
        let copied = daemon.run(&["copy", "personal", &uuid, "totp"]);
        assert_eq!(copied["ok"], false, "{title}: {copied}");
        assert_eq!(copied["error"], "field_empty", "{title}: {copied}");
    }
}

/// Passkeys in `common::passkeys_db()`, which `personal` and `work` both
/// configure, and a third database, `archive`, that stays locked.
mod passkeys {
    use std::process::{Command, Output};

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};

    use super::{InProcessDaemon, common};

    fn daemon() -> InProcessDaemon {
        daemon_with("")
    }

    /// The daemon of [`daemon`], with `overrides` as `[[database.passkey]]`
    /// tables under `personal`.
    fn daemon_with(overrides: &str) -> InProcessDaemon {
        let passkeys = common::passkeys_db().display().to_string();
        let other = common::password_db().display().to_string();
        InProcessDaemon::start(&format!(
            "password_prompt = [\"/bin/sh\", \"-c\", \"printf {password}\"]\n\n\
             [[database]]\nname = \"personal\"\npath = \"{passkeys}\"\nserve_passkeys = true\n\n\
             {overrides}\n\
             [[database]]\nname = \"work\"\npath = \"{passkeys}\"\n\n\
             [[database]]\nname = \"archive\"\npath = \"{other}\"\n",
            password = common::PASSWORD,
        ))
    }

    fn unlocked(names: &[&str]) -> InProcessDaemon {
        let daemon = daemon();
        for name in names {
            assert_eq!(daemon.run(&["unlock", name])["ok"], true);
        }
        daemon
    }

    fn kpa(daemon: &InProcessDaemon, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_kpa"))
            .arg("--socket")
            .arg(&daemon.socket)
            .args(args)
            .output()
            .expect("failed to spawn kpa")
    }

    fn stdout(output: &Output) -> String {
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout.clone()).expect("output is UTF-8")
    }

    /// What `passkeys` reports for `db`'s entries, by title: the site (null
    /// when absent), the account and the algorithm.
    fn found_by_title(response: &Value, db: &str) -> Vec<(String, Option<String>, String, String)> {
        let mut found: Vec<_> = response["passkeys"]
            .as_array()
            .expect("a passkeys array")
            .iter()
            .filter(|passkey| passkey["db"] == db)
            .map(|passkey| {
                (
                    passkey["title"].as_str().expect("a title").to_string(),
                    passkey
                        .get("site")
                        .map(|site| site.as_str().expect("text").to_string()),
                    passkey["account"].as_str().expect("an account").to_string(),
                    passkey["algorithm"]
                        .as_str()
                        .expect("an algorithm")
                        .to_string(),
                )
            })
            .collect();
        found.sort();
        found
    }

    /// Every passkey the database serves, with its site, account and the
    /// algorithm of its key, each as the client wrote it; the entries it can't
    /// serve with why; and nothing of what isn't current or isn't a passkey.
    #[test]
    fn passkeys_lists_what_the_database_holds() {
        let daemon = unlocked(&["personal"]);

        let response = daemon.run(&["passkeys"]);

        assert_eq!(response["ok"], true, "{response}");
        let entry = |title: &str, site: Option<&str>, account: &str, algorithm: &str| {
            (
                title.to_string(),
                site.map(str::to_string),
                account.to_string(),
                algorithm.to_string(),
            )
        };
        assert_eq!(
            found_by_title(&response, "personal"),
            [
                entry("Git host", Some("git.example.org"), "alice-ci", "EdDSA"),
                entry("GitHub", Some("github.com"), "alice", "ES256"),
                // The site id is protected: left out, and the passkey is
                // still there.
                entry("Hidden site", None, "dave", "ES256"),
                entry("Mail", Some("mail.example.net"), "carol", "RS256"),
            ]
        );

        let mut skipped: Vec<(&str, &str)> = response["skipped"]
            .as_array()
            .expect("a skipped array")
            .iter()
            .map(|entry| {
                assert_eq!(entry["db"], "personal");
                (
                    entry["title"].as_str().expect("a title"),
                    entry["reason"].as_str().expect("a reason"),
                )
            })
            .collect();
        skipped.sort();
        assert_eq!(
            skipped,
            [
                ("Old forum", "an algorithm kpa doesn't sign with"),
                ("Router", "a site id that is an IP address"),
                ("Tiny", "an RSA key of 1024 bits, under 2048"),
            ]
        );
        assert_eq!(response["locked"], json!(["work", "archive"]));

        // `Historical` and `Recycled` are in no list, and the entries are
        // named by uuid, which `list` shows.
        let wire = response.to_string();
        for invisible in ["Historical", "Recycled", "Plain login", "history.example"] {
            assert!(!wire.contains(invisible), "{invisible} in {wire}");
        }
        let listed = daemon.run(&["list", "personal"]);
        let uuid_of = |title: &str| {
            listed["entries"]
                .as_array()
                .expect("entries")
                .iter()
                .find(|entry| entry["title"] == title)
                .unwrap_or_else(|| panic!("no {title} in {listed}"))["uuid"]
                .clone()
        };
        let github = response["passkeys"]
            .as_array()
            .expect("passkeys")
            .iter()
            .find(|passkey| passkey["title"] == "GitHub")
            .expect("GitHub");
        assert_eq!(github["entry"], uuid_of("GitHub"));
    }

    /// No credential id, user handle or key reaches the caller of `passkeys`,
    /// in the JSON or in the text view.
    #[test]
    fn passkeys_never_return_a_credential_id_a_user_handle_or_a_key() {
        let daemon = unlocked(&["personal"]);
        let json = daemon.run(&["passkeys"]).to_string();
        let text = stdout(&kpa(&daemon, &["passkeys", "--full"]));

        for shown in [json.as_str(), text.as_str()] {
            for secret in [
                "credential-id",
                "user-handle",
                "KPEX_PASSKEY",
                "KPXC_PASSKEY",
                "PRIVATE KEY",
                "MIG",
            ] {
                assert!(!shown.contains(secret), "{secret} in {shown}");
            }
            for id in ["credential-id-github", "user-handle-github"] {
                let encoded = URL_SAFE_NO_PAD.encode(id);
                assert!(!shown.contains(&encoded), "{id} in {shown}");
            }
        }
    }

    /// A database that doesn't set `serve_passkeys` is read all the same, and
    /// named: what turning it on would serve. One that serves its passkeys isn't.
    #[test]
    fn a_database_that_does_not_serve_its_passkeys_is_named() {
        let daemon = unlocked(&["personal", "work"]);

        let all = daemon.run(&["passkeys"]);
        assert_eq!(found_by_title(&all, "work").len(), 4, "{all}");
        assert_eq!(all["not_served"], json!(["work"]), "{all}");

        let named = daemon.run(&["passkeys", "--database", "personal"]);
        assert!(named.get("not_served").is_none(), "{named}");
        let work = daemon.run(&["passkeys", "--database", "work"]);
        assert_eq!(work["not_served"], json!(["work"]), "{work}");

        let text = stdout(&kpa(&daemon, &["passkeys"]));
        assert!(
            text.contains("\nNot served, without serve_passkeys: work\n"),
            "{text}"
        );
        let served = stdout(&kpa(&daemon, &["passkeys", "--database", "personal"]));
        assert!(!served.contains("Not served"), "{served}");
    }

    #[test]
    fn a_named_database_is_read_alone_and_locked_or_unknown_ones_fail() {
        let daemon = unlocked(&["personal", "work"]);

        let all = daemon.run(&["passkeys"]);
        assert_eq!(found_by_title(&all, "personal").len(), 4);
        assert_eq!(found_by_title(&all, "work").len(), 4);
        assert_eq!(all["locked"], json!(["archive"]));

        let one = daemon.run(&["passkeys", "--database", "work"]);
        assert_eq!(one["ok"], true, "{one}");
        assert_eq!(found_by_title(&one, "personal"), []);
        assert_eq!(found_by_title(&one, "work").len(), 4);
        assert!(one.get("locked").is_none(), "{one}");

        let locked = daemon.run(&["passkeys", "--database", "archive"]);
        assert_eq!(locked["error"], "locked", "{locked}");
        assert_eq!(locked["db"], "archive");
        let unknown = daemon.run(&["passkeys", "--database", "nope"]);
        assert_eq!(unknown["error"], "unknown_db", "{unknown}");
    }

    /// Without `--full` the table is the site, the account and the database,
    /// and what has none says so; `--full` adds the title and the algorithm.
    #[test]
    fn the_text_view_has_the_site_account_and_database() {
        let daemon = unlocked(&["personal"]);

        let brief = stdout(&kpa(&daemon, &["passkeys"]));
        // The rows come in the database's order, which this test doesn't fix.
        let mut rows: Vec<Vec<&str>> = brief
            .lines()
            .take_while(|line| !line.is_empty())
            .map(|line| line.split_whitespace().collect())
            .collect();
        assert_eq!(rows.remove(0), ["SITE", "ACCOUNT", "DATABASE"]);
        rows.sort();
        assert_eq!(
            rows,
            [
                ["(protected)", "dave", "personal"],
                ["git.example.org", "alice-ci", "personal"],
                ["github.com", "alice", "personal"],
                ["mail.example.net", "carol", "personal"],
            ]
        );
        assert!(brief.contains("Skipped:"), "{brief}");
        assert!(
            brief.contains("an algorithm kpa doesn't sign with"),
            "{brief}"
        );
        assert!(
            brief.contains("Locked, not scanned: work, archive (`kpa unlock <database>` first)"),
            "{brief}"
        );
        assert!(
            !brief.contains("ALGORITHM")
                && !brief.contains("CONFIRM")
                && !brief.contains("AUTOFILL"),
            "{brief}"
        );

        let full = stdout(&kpa(&daemon, &["passkeys", "--full"]));
        let header = full.lines().next().expect("a header");
        assert_eq!(
            header.split_whitespace().collect::<Vec<_>>(),
            [
                "SITE",
                "ACCOUNT",
                "DATABASE",
                "TITLE",
                "ALGORITHM",
                "CONFIRM",
                "AUTOFILL"
            ]
        );
        let github = full
            .lines()
            .find(|line| line.starts_with("github.com"))
            .expect("the GitHub row");
        assert_eq!(
            github.split_whitespace().collect::<Vec<_>>(),
            [
                "github.com",
                "alice",
                "personal",
                "GitHub",
                "ES256",
                "always",
                "false"
            ]
        );
    }

    /// A passkey says how a sign-in with it is approved and whether a page that
    /// waits is answered, as its site's override in its own database says, and
    /// `"always"` without autofill where none does: in another database that
    /// holds the same passkey, too.
    #[test]
    fn a_passkey_says_how_its_site_is_set() {
        let daemon = daemon_with(
            "[[database.passkey]]\nrelying_party = \"github.com\"\nconfirm = \"once\"\n\
             autofill = true\n\n\
             [[database.passkey]]\nrelying_party = \"git.example.org\"\nconfirm = \"never\"\n\n",
        );
        for name in ["personal", "work"] {
            assert_eq!(daemon.run(&["unlock", name])["ok"], true);
        }

        let response = daemon.run(&["passkeys"]);

        let setting_of = |db: &str, site: &str, setting: &str| {
            response["passkeys"]
                .as_array()
                .expect("passkeys")
                .iter()
                .find(|passkey| passkey["db"] == db && passkey["site"] == site)
                .unwrap_or_else(|| panic!("no {site} in {db}: {response}"))[setting]
                .clone()
        };
        let confirm_of = |db: &str, site: &str| setting_of(db, site, "confirm");
        let autofill_of = |db: &str, site: &str| setting_of(db, site, "autofill");
        assert_eq!(confirm_of("personal", "github.com"), "once");
        assert_eq!(confirm_of("personal", "git.example.org"), "never");
        assert_eq!(confirm_of("personal", "mail.example.net"), "always");
        // `work` doesn't serve passkeys, and can't have an override.
        assert_eq!(confirm_of("work", "github.com"), "always");
        assert_eq!(confirm_of("work", "git.example.org"), "always");
        assert_eq!(autofill_of("personal", "github.com"), true);
        assert_eq!(autofill_of("personal", "git.example.org"), false);
        assert_eq!(autofill_of("personal", "mail.example.net"), false);
        assert_eq!(autofill_of("work", "github.com"), false);
        for passkey in response["passkeys"].as_array().expect("passkeys") {
            assert!(passkey.get("confirm").is_some(), "{passkey}");
            assert!(passkey.get("autofill").is_some(), "{passkey}");
        }

        let full = stdout(&kpa(&daemon, &["passkeys", "--full"]));
        let row = |site: &str, db: &str| {
            full.lines()
                .map(|line| line.split_whitespace().collect::<Vec<_>>())
                .find(|cells| cells.first() == Some(&site) && cells.get(2) == Some(&db))
                .unwrap_or_else(|| panic!("no {site} in {db}: {full}"))
        };
        assert!(row("github.com", "personal").ends_with(&["once", "true"]));
        assert!(row("git.example.org", "personal").ends_with(&["never", "false"]));
        assert!(row("github.com", "work").ends_with(&["always", "false"]));
    }

    /// `--toml` prints the blocks to paste under a database, with the `confirm`
    /// and `autofill` in force: pasted, they are a config that gives them back.
    /// A passkey whose site is protected is counted and not named, and `--toml`
    /// is not for `--json`.
    #[test]
    fn toml_prints_the_blocks_to_paste_into_the_config() {
        let daemon = daemon_with(
            "[[database.passkey]]\nrelying_party = \"github.com\"\nconfirm = \"once\"\n\
             autofill = true\n\n",
        );
        for name in ["personal", "work"] {
            assert_eq!(daemon.run(&["unlock", name])["ok"], true);
        }

        let text = stdout(&kpa(&daemon, &["passkeys", "--toml"]));

        let personal = text
            .split("# Paste under [[database]] ")
            .find(|group| group.starts_with("personal:\n"))
            .unwrap_or_else(|| panic!("no group for personal: {text}"));
        assert!(
            personal.contains("# 1 passkey whose site id is marked protected is not listed"),
            "{text}"
        );
        assert!(
            text.contains(
                "# Paste under [[database]] work, which must set serve_passkeys = true:\n"
            ),
            "{text}"
        );
        let pasted = format!(
            "[passkeys]\nconfirm_prompt = [\"x\"]\n\n\
             [[database]]\nname = \"personal\"\npath = \"/p.kdbx\"\nserve_passkeys = true\n\n\
             {}",
            personal.lines().skip(1).collect::<Vec<_>>().join("\n")
        );
        let config = kpa::config::Config::parse(&pasted).expect("the blocks parse");
        let personal = &config.databases[0];
        assert_eq!(personal.passkeys.len(), 3, "{pasted}");
        use kpa::config::Confirm;
        use kpa::config::PasskeySettings;
        let in_force = |confirm, autofill| PasskeySettings { confirm, autofill };
        assert_eq!(
            personal.passkey_settings("github.com"),
            in_force(Confirm::Once, true)
        );
        assert_eq!(
            personal.passkey_settings("git.example.org"),
            in_force(Confirm::Always, false)
        );
        assert_eq!(
            personal.passkey_settings("mail.example.net"),
            in_force(Confirm::Always, false)
        );

        let refused = kpa(&daemon, &["passkeys", "--toml", "--json"]);
        assert!(!refused.status.success());
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains("--toml"),
            "{}",
            String::from_utf8_lossy(&refused.stderr)
        );
    }

    /// A locked database that serves passkeys says how many it held at its
    /// last unlock, which the unlock left in the daemon's cache directory: in
    /// the daemon's line and in the sentence that names the databases not read.
    /// One that doesn't serve passkeys, or was never unlocked, has no count.
    #[test]
    fn a_locked_database_says_how_many_passkeys_it_held_at_its_last_unlock() {
        let daemon = unlocked(&["personal", "work"]);
        assert_eq!(daemon.run(&["lock", "personal"])["ok"], true);

        let all = daemon.run(&["passkeys"]);
        assert_eq!(all["locked"], json!(["personal", "archive"]));
        assert_eq!(all["at_last_unlock"], json!({"personal": 4}), "{all}");

        let text = stdout(&kpa(&daemon, &["passkeys"]));
        assert!(
            text.contains(
                "Locked, not scanned: personal (4 passkeys at its last unlock), archive \
                 (`kpa unlock <database>` first)"
            ),
            "{text}"
        );
        // Once it is unlocked it is scanned, and has no count.
        assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
        let again = daemon.run(&["passkeys"]);
        assert!(again.get("at_last_unlock").is_none(), "{again}");
        // What the unlock kept is two hashes for each passkey, and nothing of
        // what the database holds.
        let cache = daemon
            .paths
            .cache_dir
            .as_ref()
            .expect("the daemon's cache directory")
            .join("kpa/passkeys/personal");
        let kept = std::fs::read_to_string(cache).expect("what the unlock kept");
        assert_eq!(kept.lines().count(), 4);
        for line in kept.lines() {
            let words: Vec<&str> = line.split(' ').collect();
            assert_eq!(words.len(), 2, "{line}");
            assert!(words.iter().all(|word| word.len() == 64), "{line}");
        }
    }

    /// A failure is a sentence on stderr and a failed exit, and `--json`
    /// prints the daemon's line.
    #[test]
    fn a_failed_passkeys_is_an_error_and_json_prints_the_line() {
        let daemon = unlocked(&["personal"]);

        let failed = kpa(&daemon, &["passkeys", "--database", "archive"]);
        assert!(!failed.status.success());
        assert!(failed.stdout.is_empty());

        let json = kpa(&daemon, &["--json", "passkeys", "--database", "archive"]);
        assert!(!json.status.success());
        let line: Value =
            serde_json::from_slice(&json.stdout).expect("the daemon's line on stdout");
        assert_eq!(line["error"], "locked");
    }

    /// The private key is `list`'s and `copy`'s no more: `list` leaves it out
    /// of an entry's fields, `copy` answers `field_empty` for it, and the
    /// login the passkey sits on keeps its own fields. It is so whether the
    /// user marked the attribute protected, as a client does, or not.
    #[test]
    fn list_and_copy_leave_the_private_key_out() {
        let daemon = unlocked(&["personal"]);
        let listed = daemon.run(&["list", "personal"]);
        assert!(!listed.to_string().contains("PRIVATE_KEY"), "{listed}");
        let entry = |title: &str| {
            listed["entries"]
                .as_array()
                .expect("entries")
                .iter()
                .find(|entry| entry["title"] == title)
                .unwrap_or_else(|| panic!("no entry titled {title}"))
        };
        let fields_of = |title: &str| -> Vec<&str> {
            entry(title)["fields"]
                .as_array()
                .expect("fields")
                .iter()
                .map(|field| field.as_str().expect("a name"))
                .collect()
        };

        // The entry of a login that is also a passkey keeps its own fields,
        // and its key is protected.
        let fields = fields_of("GitHub");
        assert!(fields.contains(&"Password"), "{fields:?}");
        assert!(fields.contains(&"totp"), "{fields:?}");
        assert!(fields.contains(&"KPEX_PASSKEY_USERNAME"), "{fields:?}");
        // The key of the other is not protected.
        assert!(fields_of("Mail").contains(&"KPXC_PASSKEY_USERNAME"));

        for title in ["GitHub", "Mail"] {
            assert!(
                !fields_of(title).contains(&"KPEX_PASSKEY_PRIVATE_KEY_PEM"),
                "{title}: {:?}",
                fields_of(title)
            );
            let uuid = entry(title)["uuid"].as_str().expect("a uuid");
            let copied = daemon.run(&["copy", "personal", uuid, "KPEX_PASSKEY_PRIVATE_KEY_PEM"]);
            assert_eq!(copied["ok"], false, "{title}: {copied}");
            assert_eq!(copied["error"], "field_empty", "{title}: {copied}");
            assert!(!copied.to_string().contains("PRIVATE KEY"), "{copied}");
        }
    }
}

/// `list`'s `icon` and the `icons` op (`docs/protocol.md` § Icons), against
/// `common::icons_db()`.
mod icons {
    use serde_json::{Value, json};

    use super::{InProcessDaemon, common, config_toml};

    fn daemon() -> InProcessDaemon {
        let config = config_toml(
            &format!("printf %s {}", common::PASSWORD),
            &common::icons_db().display().to_string(),
        );
        InProcessDaemon::start(&config)
    }

    fn entries(listed: &Value) -> &Vec<Value> {
        listed["entries"].as_array().expect("entries")
    }

    /// The `icon` of the entry titled `title`, `Null` when it has none.
    fn icon_of(listed: &Value, title: &str) -> Value {
        entries(listed)
            .iter()
            .find(|e| e["title"] == title)
            .unwrap_or_else(|| panic!("no entry {title:?} in {listed}"))["icon"]
            .clone()
    }

    #[test]
    fn list_names_standard_and_custom_icons_and_no_others() {
        let daemon = daemon();
        daemon.unlock("personal");

        let listed = daemon.run(&["list", "personal"]);

        assert_eq!(icon_of(&listed, "Plain"), Value::Null);
        assert_eq!(icon_of(&listed, "Default key"), Value::Null);
        assert_eq!(icon_of(&listed, "Standard"), json!({"standard": 5}));
        // A custom icon the database lacks falls back to the entry's number.
        assert_eq!(icon_of(&listed, "Dangling"), json!({"standard": 7}));
        for refused in ["Svg", "Wide", "Heavy"] {
            assert_eq!(icon_of(&listed, refused), Value::Null, "{refused}");
        }
        let custom = icon_of(&listed, "Custom");
        assert_eq!(custom, icon_of(&listed, "Shared"));
        assert!(custom["custom"].is_string(), "{custom}");
        // A protected URL, or a protected title (which `list` leaves out),
        // keeps the icon out.
        assert_eq!(icon_of(&listed, "Hidden url"), Value::Null);
        for entry in entries(&listed).iter().filter(|e| e["title"].is_null()) {
            assert!(entry["icon"].is_null(), "{entry}");
        }
        let named = entries(&listed).iter().filter(|e| !e["icon"].is_null());
        assert_eq!(named.count(), 4, "{listed}");
    }

    #[test]
    fn icons_serves_the_named_custom_icon_once() {
        let daemon = daemon();
        daemon.unlock("personal");
        let listed = daemon.run(&["list", "personal"]);
        let id = icon_of(&listed, "Custom")["custom"].clone();

        for args in [&["icons"][..], &["icons", "personal"][..]] {
            let answer = daemon.run(args);

            assert_eq!(answer["ok"], true, "{answer}");
            assert_eq!(answer["v"], 3);
            let icons = answer["icons"].as_array().expect("icons");
            assert_eq!(icons.len(), 1, "{answer}");
            assert_eq!(icons[0]["db"], "personal");
            assert_eq!(icons[0]["id"], id);
            assert_eq!(icons[0]["mime"], "image/png");
            let data = icons[0]["data"].as_str().expect("data");
            assert!(data.starts_with("iVBORw0KGgo"), "{data}");
        }
    }

    #[test]
    fn icons_fails_on_a_locked_or_unknown_database() {
        let daemon = daemon();

        let locked = daemon.run(&["icons", "personal"]);
        assert_eq!(locked["ok"], false);
        assert_eq!(locked["error"], "locked");
        assert_eq!(locked["db"], "personal");

        let unknown = daemon.run(&["icons", "nope"]);
        assert_eq!(unknown["error"], "unknown_db");

        // With no name, a locked database is skipped.
        let all = daemon.run(&["icons"]);
        assert_eq!(all["ok"], true);
        assert_eq!(all["icons"], json!([]));
    }
}

/// A client that passes a terminal with its `unlock` (`docs/headless.md`
/// § 4): the daemon asks on it where it can't ask on screen. The test is the
/// client, over the socket directly, and the user at the pty.
mod terminal_passed_with_the_request {
    use std::io::{BufRead, BufReader};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;
    use std::path::Path;

    use kpa::config::Config;
    use serde_json::Value;

    use super::{InProcessDaemon, common};
    use crate::common::{PTY_TIMEOUT, Pty, config_toml};

    /// Sends an `unlock` of `personal` with `pty`'s terminal attached, and
    /// reads the reply on another thread while `during` plays the user.
    fn unlock_passing(socket: &Path, pty: &Pty, during: impl FnOnce()) -> Value {
        let mut stream = UnixStream::connect(socket).expect("connect");
        kpa::socket::send_with_fd(
            &stream,
            b"{\"v\":3,\"op\":\"unlock\",\"db\":\"personal\"}\n",
            Some(pty.open_slave().as_fd()),
        )
        .expect("send the request");
        std::thread::scope(|scope| {
            let reply = scope.spawn(|| {
                let mut line = String::new();
                BufReader::new(&mut stream)
                    .read_line(&mut line)
                    .expect("read the reply");
                serde_json::from_str(line.trim()).expect("a JSON reply")
            });
            during();
            reply.join().expect("reply thread")
        })
    }

    fn daemon(on_desktop: bool, prompt_script: &str) -> InProcessDaemon {
        let config = config_toml(prompt_script, &common::password_db().display().to_string());
        InProcessDaemon::with_requester_on(
            Config::parse(&config).expect("valid config"),
            on_desktop,
        )
    }

    #[test]
    fn an_unlock_from_outside_the_desktop_is_asked_on_the_terminal_and_the_password_unlocks() {
        // The configured prompt would fail: it must never run.
        let daemon = daemon(false, "exit 1");
        let pty = Pty::open();

        let reply = unlock_passing(&daemon.socket, &pty, || {
            let screen = pty.read_until("Unlock personal: ", PTY_TIMEOUT);
            assert!(!pty.echoing(), "echo is off while the daemon reads");
            pty.type_text(&format!("{}\n", common::PASSWORD));
            assert!(!screen.contains(common::PASSWORD));
        });

        assert_eq!(reply["ok"], true, "{reply}");
        assert_eq!(reply["db"], "personal");
        assert!(pty.echoing(), "echo is back");
        assert_eq!(daemon.run(&["status"])["databases"][0]["locked"], false);
    }

    #[test]
    fn a_wrong_password_typed_there_is_wrong_credentials() {
        let daemon = daemon(false, "exit 1");
        let pty = Pty::open();

        let reply = unlock_passing(&daemon.socket, &pty, || {
            pty.read_until("Unlock personal: ", PTY_TIMEOUT);
            pty.type_text("not-the-real-password\n");
        });

        assert_eq!(reply["error"], "wrong_credentials", "{reply}");
        assert!(pty.echoing());
    }

    /// Where the daemon can ask on screen it does, and never touches the
    /// terminal.
    #[test]
    fn the_terminal_is_ignored_on_the_desktop() {
        let daemon = daemon(true, &format!("printf %s {}", common::PASSWORD));
        let pty = Pty::open();

        let reply = unlock_passing(&daemon.socket, &pty, || {});

        assert_eq!(reply["ok"], true, "{reply}");
        assert!(pty.echoing());
        assert!(!pty.shows_anything(), "the daemon wrote to the terminal");
    }
}

/// `kpa unlock` passes its controlling terminal to the daemon, which asks
/// for the master password on it where it can't ask on screen
/// (`docs/headless.md` § 4). Driven through a real pty, so the password
/// really does go in with echo off, and the typing and the interrupts are the
/// user's.
mod terminal_unlock {
    use std::os::unix::process::CommandExt as _;
    use std::process::{Child, Command, Output, Stdio};
    use std::time::{Duration, Instant};

    use super::{failing_prompt_daemon, in_process_with_prompt};
    use crate::common::{self, PTY_TIMEOUT, Pty};

    /// Spawns `kpa --socket <socket> --json unlock [args]` attached to
    /// `pty` as its controlling terminal, stdin/stdout/stderr included, so
    /// `/dev/tty` inside it resolves to `pty`'s slave. `--json`, since these
    /// tests read the daemon's response line.
    fn spawn_unlock(socket: &std::path::Path, args: &[&str], pty: &Pty) -> Child {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kpa"));
        cmd.arg("--socket")
            .arg(socket)
            .arg("--json")
            .arg("unlock")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        pty.attach(&mut cmd);
        cmd.spawn().expect("failed to spawn kpa unlock")
    }

    /// Runs `kpa --json unlock [args]` with no controlling terminal at all
    /// (a cron job, say): `setsid` detaches the child from whatever
    /// controlling terminal the test binary itself might have.
    fn unlock_without_a_terminal(socket: &std::path::Path, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kpa"));
        cmd.arg("--socket")
            .arg(socket)
            .arg("--json")
            .arg("unlock")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        // SAFETY: `setsid` alone is async-signal-safe. It puts the child
        // in a new session with no controlling terminal, which is exactly
        // the condition under test.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd.output().expect("failed to run kpa unlock")
    }

    /// The JSON line a `kpa unlock` printed.
    fn printed(output: &Output) -> serde_json::Value {
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim())
            .expect("printed line should be the daemon's JSON response")
    }

    /// `--tty` asks on the terminal even on the desktop: the configured
    /// prompt would fail, and never has to run for this to succeed.
    #[test]
    fn unlock_tty_is_asked_on_the_terminal_with_echo_off() {
        let daemon = in_process_with_prompt("exit 1");
        let pty = Pty::open();
        let mut child = spawn_unlock(&daemon.socket, &["--tty", "personal"], &pty);

        pty.read_until("Unlock personal: ", PTY_TIMEOUT);
        assert!(
            !pty.echoing(),
            "echo should be off while reading the password"
        );

        pty.type_text(&format!("{}\n", common::PASSWORD));

        let output = pty.read_until(r#""ok":true"#, PTY_TIMEOUT);
        assert!(output.contains(r#""db":"personal""#), "{output}");
        assert!(
            !output.contains(common::PASSWORD),
            "the password must never be echoed back: {output}"
        );
        assert!(
            child
                .wait()
                .expect("failed to wait for kpa unlock")
                .success(),
            "kpa unlock --tty should exit 0 on success"
        );
        assert!(pty.echoing(), "echo is back");
    }

    /// The headless flow end to end: a request from a spawned daemon's
    /// point of view comes from outside the desktop
    /// (`docs/headless.md` § 3), so it is asked on the terminal without
    /// `--tty`, and the failing prompt never runs.
    #[test]
    fn a_plain_unlock_from_outside_the_desktop_is_asked_on_the_terminal() {
        let daemon = failing_prompt_daemon();
        let pty = Pty::open();
        let mut child = spawn_unlock(&daemon.socket, &["personal"], &pty);

        // With no display session or a locked screen nothing can be asked on
        // screen, and the terminal is asked.
        if common::serve_display() == common::ServeDisplay::Unlocked {
            // The CLI is on this daemon's desktop (the screen unlocked), so
            // the failing prompt is asked on screen and the terminal is left
            // alone.
            let output = pty.read_until(r#""error""#, PTY_TIMEOUT);
            assert!(!output.contains("Unlock personal"), "{output}");
            assert!(output.contains("prompt_cancelled"), "{output}");
            assert!(!child.wait().expect("wait for kpa unlock").success());
            return;
        }
        pty.read_until("Unlock personal: ", PTY_TIMEOUT);
        assert!(!pty.echoing());

        pty.type_text(&format!("{}\n", common::PASSWORD));

        let output = pty.read_until(r#""ok":true"#, PTY_TIMEOUT);
        assert!(output.contains(r#""db":"personal""#), "{output}");
        assert!(
            child
                .wait()
                .expect("failed to wait for kpa unlock")
                .success()
        );
    }

    /// On the desktop the daemon asks on screen, and the terminal the CLI
    /// passed is left alone.
    #[test]
    fn a_plain_unlock_on_the_desktop_is_asked_on_screen() {
        let daemon = in_process_with_prompt(&format!("printf %s {}", common::PASSWORD));
        let pty = Pty::open();
        let mut child = spawn_unlock(&daemon.socket, &["personal"], &pty);

        let output = pty.read_until(r#""ok":true"#, PTY_TIMEOUT);
        assert!(
            !output.contains("Unlock personal"),
            "the terminal was asked: {output}"
        );
        assert!(
            child
                .wait()
                .expect("failed to wait for kpa unlock")
                .success()
        );
    }

    #[test]
    fn unlock_tty_with_a_wrong_password_is_wrong_credentials() {
        let daemon = in_process_with_prompt("exit 1");
        let pty = Pty::open();
        let mut child = spawn_unlock(&daemon.socket, &["--tty", "personal"], &pty);

        pty.read_until("Unlock personal: ", PTY_TIMEOUT);
        pty.type_text("not-the-real-password\n");

        let output = pty.read_until(r#""error""#, PTY_TIMEOUT);
        assert!(output.contains("wrong_credentials"), "{output}");
        assert!(
            !child
                .wait()
                .expect("failed to wait for kpa unlock")
                .success()
        );
    }

    /// `^C` while the daemon is reading the password: the daemon has put the
    /// terminal back by the time the CLI exits, so the shell that takes the
    /// terminal over finds echo on, and the unlock ends as cancelled.
    #[test]
    fn interrupting_the_unlock_restores_the_terminal_before_the_cli_exits() {
        let daemon = in_process_with_prompt("exit 1");
        let pty = Pty::open();
        let mut child = spawn_unlock(&daemon.socket, &["--tty", "personal"], &pty);

        pty.read_until("Unlock personal: ", PTY_TIMEOUT);
        assert!(!pty.echoing());
        pty.type_text("\u{3}");

        let started = Instant::now();
        let status = child.wait().expect("failed to wait for kpa unlock");
        assert!(pty.echoing(), "the terminal was handed back with echo off");
        assert!(!status.success());
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the CLI waited for the daemon's timeout instead of its answer"
        );
        // macOS drops what a program wrote to a terminal when the last
        // program holding it closes it, before anyone reads it from the
        // master, so the CLI's own line can't be read there.
        if cfg!(target_os = "linux") {
            let output = pty.read_until("prompt_cancelled", PTY_TIMEOUT);
            assert!(output.contains("prompt_cancelled"), "{output}");
        }
        assert_eq!(
            daemon.run(&["status"])["databases"][0]["locked"],
            true,
            "nothing was unlocked"
        );
    }

    /// No controlling terminal at all: the CLI passes none, and a daemon
    /// that can't ask on screen has nowhere to ask. It says `no_prompt`, and
    /// so does the CLI's exit status.
    #[test]
    fn unlock_without_a_controlling_terminal_has_nowhere_to_ask() {
        let daemon = failing_prompt_daemon();
        // On this daemon's desktop (the screen unlocked) a plain unlock asks
        // the failing prompt on screen instead; `--tty` never does.
        let on_screen = match common::serve_display() {
            common::ServeDisplay::Unlocked => "prompt_cancelled",
            common::ServeDisplay::None | common::ServeDisplay::Locked => "no_prompt",
        };

        for (args, expected) in [
            (&["personal"][..], on_screen),
            (&["--tty", "personal"][..], "no_prompt"),
        ] {
            let output = unlock_without_a_terminal(&daemon.socket, args);

            assert!(!output.status.success(), "{args:?}");
            let line = printed(&output);
            assert_eq!(line["error"], expected, "{args:?}: {line}");
        }
    }

    // No pty test for a password that overflows the answer limit: the
    // kernel's own canonical-mode line buffer caps an unterminated line at
    // very close to that same size, with no documented, version-stable
    // behavior for what happens past it (deliver what's queued so far,
    // drop the rest, or block the writer) — exactly the ambiguity that
    // makes a real tty the wrong tool for pinning this bound down. That
    // bound is the prompt's own, tested deterministically against a socket
    // pair in `src/prompt/terminal.rs`'s
    // `a_line_over_the_limit_is_refused_and_one_at_the_limit_is_not`.
}
