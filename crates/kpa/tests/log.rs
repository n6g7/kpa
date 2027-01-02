//! What the daemon writes to its log, for the cases that need an unlock:
//! the daemon runs in-process (`common::InProcessDaemon`, see
//! `tests/control.rs`), with this process's stderr pointed at a file while
//! it serves.
//!
//! Its own test binary because stderr and the log level are process-wide.
//! The tests here take turns through `common::capture_stderr`.

mod common;

use common::{InProcessDaemon, capture_stderr, config_toml};
use kpa_core::log::Level;

/// What the daemon logs names operations and databases, never what a
/// database holds — at the most verbose level too (`docs/design.md`
/// § Secrets).
#[test]
fn the_log_never_carries_database_contents_or_the_password() {
    let daemon = InProcessDaemon::start(&config_toml(
        &format!("printf %s '{}'", common::PASSWORD),
        &common::password_db().display().to_string(),
    ));
    let mut listed = serde_json::Value::Null;
    let log = capture_stderr(|| {
        kpa_core::log::set_level(Level::Debug);
        assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
        listed = daemon.run(&["list"]);
        assert_eq!(listed["ok"], true);
        assert_eq!(daemon.run(&["unlock", "nope"])["ok"], false);
        assert_eq!(daemon.run(&["lock"])["ok"], true);
        kpa_core::log::set_level(Level::Info);
    });

    assert!(log.contains(" INFO  unlocked \"personal\""), "{log}");
    assert!(log.contains(" DEBUG prompting for \"personal\""), "{log}");
    assert!(log.contains(" DEBUG connection from the desktop"), "{log}");
    assert!(log.contains(" WARN  unlock failed"), "{log}");
    assert!(log.contains(" INFO  locked every database"), "{log}");

    let mut secrets = vec![common::PASSWORD.to_string()];
    for entry in listed["entries"].as_array().expect("entries") {
        for field in ["title", "username", "url"] {
            if let Some(text) = entry[field].as_str().filter(|t| t.len() > 2) {
                secrets.push(text.to_string());
            }
        }
    }
    assert!(
        secrets.len() > 1,
        "the fixture listed no entry text: {listed}"
    );
    for secret in &secrets {
        assert!(
            !log.contains(secret.as_str()),
            "{secret:?} reached the log:\n{log}"
        );
    }
}

/// A lock the freshness guard makes is logged with its reason, as every lock
/// is (`docs/design.md` § Logging).
#[test]
fn a_changed_file_is_logged_as_the_reason_for_a_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let copy = dir.path().join("personal.kdbx");
    std::fs::copy(common::password_db(), &copy).expect("copy the fixture");
    let daemon = InProcessDaemon::start(&config_toml(
        &format!("printf %s '{}'", common::PASSWORD),
        &copy.display().to_string(),
    ));
    // The whole run is under the capture: stderr is process-wide, and the
    // other tests read it.
    let log = capture_stderr(|| {
        assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
        std::fs::OpenOptions::new()
            .append(true)
            .open(&copy)
            .and_then(|mut file| std::io::Write::write_all(&mut file, b"x"))
            .expect("append to the copy");
        assert_eq!(daemon.run(&["list"])["ok"], false);
    });

    assert!(
        log.contains(" INFO  locked \"personal\" (file changed)"),
        "{log}"
    );
}

/// `docs/threat-model.md` T-4: "the prompt gets its own stderr, never the
/// daemon's." A prompt script writing to its own stderr must not have that
/// output land in the daemon's log, unescaped and without a level or
/// timestamp. The prompt is spawned while fd 2 is the capture file, so a
/// prompt that inherited the daemon's stderr would write there.
#[test]
fn the_prompts_stderr_never_reaches_the_daemons() {
    let daemon = InProcessDaemon::start(&config_toml(
        &format!(
            "echo MARKER:{} >&2; printf %s '{}'",
            common::PASSWORD,
            common::PASSWORD
        ),
        &common::password_db().display().to_string(),
    ));
    let log = capture_stderr(|| {
        assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    });

    assert!(log.contains(" INFO  unlocked \"personal\""), "{log}");
    assert!(
        !log.contains("MARKER:"),
        "the prompt's stderr reached the daemon's log:\n{log}"
    );
}

/// Unlocking an already-unlocked database succeeds without opening
/// anything, so it logs nothing.
#[test]
fn unlocking_twice_logs_one_unlocked_line() {
    let daemon = InProcessDaemon::start(&config_toml(
        &format!("printf %s '{}'", common::PASSWORD),
        &common::password_db().display().to_string(),
    ));
    let log = capture_stderr(|| {
        assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
        assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    });

    assert_eq!(log.matches(" INFO  unlocked").count(), 1, "{log}");
}

/// `kpa ssh keys` hands entry titles and attachment names to its caller.
/// The daemon's log, at the most verbose level, names neither.
#[test]
fn the_log_never_carries_what_ssh_keys_returns() {
    let daemon = InProcessDaemon::start(&config_toml(
        &format!("printf %s '{}'", common::PASSWORD),
        &common::ssh_db().display().to_string(),
    ));
    let mut printed = String::new();
    let log = capture_stderr(|| {
        kpa_core::log::set_level(Level::Debug);
        assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_kpa"))
            .arg("--socket")
            .arg(&daemon.socket)
            .args(["ssh", "keys", "--full"])
            .output()
            .expect("failed to spawn kpa");
        assert!(output.status.success());
        printed = String::from_utf8(output.stdout).expect("UTF-8");
        kpa_core::log::set_level(Level::Info);
    });

    for secret in ["Ed25519", "Ecdsa", "Rsa", "id_ed25519", "id_rsa_pem"] {
        assert!(printed.contains(secret), "sanity: {secret:?} not printed");
        assert!(!log.contains(secret), "{secret:?} reached the log:\n{log}");
    }
}

/// An `[[database.ssh_key]]` override that matches no SSH key kpa can sign with
/// is a warning at each unlock of its database: the fingerprint the config
/// names and the database, nothing of the database. One that matches isn't, and
/// neither is one for a key marked `serve = false`.
#[test]
fn an_ssh_override_that_matches_no_key_is_a_warning_at_each_unlock() {
    // A fingerprint that no key of the fixture has (`ssh_key`'s own doc example).
    const ABSENT: &str = "SHA256:Nh0Me49Zh9fDw/VYUfq43IJmI1T+XrjiYONPND8GzaM";
    let ed25519 = common::ssh_fixture_fingerprint("Ed25519");
    let rsa = common::ssh_fixture_fingerprint("Rsa");
    let daemon = InProcessDaemon::start(&format!(
        "password_prompt = [\"/bin/sh\", \"-c\", \"printf %s '{password}'\"]\n\n\
         [ssh_agent]\n\
         confirm_prompt = [\"/bin/sh\", \"-c\", \"head -n1\"]\n\n\
         [[database]]\n\
         name = \"personal\"\n\
         path = \"{path}\"\n\
         serve_ssh_keys = true\n\n\
         [[database.ssh_key]]\nfingerprint = \"{ed25519}\"\nconfirm = \"always\"\n\n\
         [[database.ssh_key]]\nfingerprint = \"{ABSENT}\"\n\n\
         [[database.ssh_key]]\nfingerprint = \"{rsa}\"\nserve = false\n",
        password = common::PASSWORD,
        path = common::ssh_db().display(),
    ));

    let log = capture_stderr(|| {
        assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
        assert_eq!(daemon.run(&["lock", "personal"])["ok"], true);
        assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    });

    let warnings: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("[[database.ssh_key]]"))
        .collect();
    let expected = format!(
        " WARN  ssh key scan: [[database.ssh_key]] for {ABSENT} in \"personal\" matches no SSH \
         key kpa can sign with"
    );
    assert_eq!(warnings.len(), 2, "{log}");
    for warning in warnings {
        assert!(warning.ends_with(&expected), "{log}");
    }
    for matched in [&ed25519, &rsa] {
        assert!(
            !log.contains(matched.as_str()),
            "{matched} in the log:\n{log}"
        );
    }
    for secret in ["Ed25519", "Rsa", "id_ed25519", "id_rsa"] {
        assert!(!log.contains(secret), "{secret:?} reached the log:\n{log}");
    }
}

/// `kpa passkeys` hands entry titles, site ids and account names to its
/// caller. The daemon's log, at the most verbose level, names none of them.
#[test]
fn the_log_never_carries_what_passkeys_returns() {
    let daemon = InProcessDaemon::start(&config_toml(
        &format!("printf %s '{}'", common::PASSWORD),
        &common::passkeys_db().display().to_string(),
    ));
    let mut printed = String::new();
    let log = capture_stderr(|| {
        kpa_core::log::set_level(Level::Debug);
        assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_kpa"))
            .arg("--socket")
            .arg(&daemon.socket)
            .args(["passkeys", "--full"])
            .output()
            .expect("failed to spawn kpa");
        assert!(output.status.success());
        printed = String::from_utf8(output.stdout).expect("UTF-8");
        kpa_core::log::set_level(Level::Info);
    });

    for secret in [
        "GitHub",
        "github.com",
        "alice",
        "Old forum",
        "mail.example.net",
    ] {
        assert!(printed.contains(secret), "sanity: {secret:?} not printed");
        assert!(!log.contains(secret), "{secret:?} reached the log:\n{log}");
    }
}

/// A fill is logged as a copy is: the fields, the entry's title and the
/// database, and nothing else. Not the site, which the entry's URL names,
/// nor a value, the username included, nor the code (`docs/design.md`
/// § Secrets). `logins` is a read and is not logged.
#[test]
fn a_fill_is_logged_by_its_fields_title_and_database_and_nothing_else() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("personal.kdbx");
    common::write_login_db(
        &path,
        &[common::LoginEntry {
            title: "Bank",
            fields: &[
                ("URL", "https://bank.example"),
                ("UserName", "alice-the-customer"),
                ("Password", "Hunter2Secret"),
                ("otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"),
            ],
        }],
    );
    let daemon = InProcessDaemon::start(&format!(
        "[[database]]\nname = \"personal\"\npath = {:?}\n",
        path.display().to_string()
    ));
    let browser = common::start_browser(&daemon);

    let mut answer = serde_json::Value::Null;
    // The unlock is under the capture too: its line is logged when it
    // happens, and another test's capture must not take it.
    let log = capture_stderr(|| {
        daemon.unlock("personal");
        kpa_core::log::set_level(Level::Debug);
        let listed = common::ask_line(
            &browser.path,
            r#"{"v":3,"op":"logins","origin":"https://bank.example"}"#,
        );
        let uuid = listed["logins"][0]["uuid"].clone();
        answer = common::ask_line(
            &browser.path,
            &serde_json::json!({
                "v": 3, "op": "fill", "origin": "https://bank.example", "db": "personal",
                "uuid": uuid, "fields": ["username", "password", "totp"],
            })
            .to_string(),
        );
        kpa_core::log::set_level(Level::Info);
    });

    assert_eq!(answer["ok"], true, "{answer}");
    let filled: Vec<&str> = log.lines().filter(|line| line.contains("filled")).collect();
    assert_eq!(filled.len(), 1, "{log}");
    assert!(
        filled[0].ends_with(" INFO  filled username, password, totp of \"Bank\" from \"personal\""),
        "{log}"
    );
    let mut secrets = vec!["bank.example", "alice-the-customer", "Hunter2Secret"];
    let code = answer["values"]["totp"].as_str().expect("a code");
    secrets.push(code);
    for secret in secrets {
        assert!(!log.contains(secret), "{secret:?} reached the log:\n{log}");
    }
}

/// A fill of what a search found says so in the log, and is otherwise logged
/// as any fill is: still not the site, a value or the code, and a search
/// itself, a read, isn't logged.
#[test]
fn a_searched_fill_is_logged_as_one_and_still_without_the_site() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("personal.kdbx");
    common::write_login_db(
        &path,
        &[common::LoginEntry {
            title: "Bank",
            fields: &[
                ("URL", "https://bank.example"),
                ("UserName", "alice-the-customer"),
                ("Password", "Hunter2Secret"),
            ],
        }],
    );
    let daemon = InProcessDaemon::start(&format!(
        "[[database]]\nname = \"personal\"\npath = {:?}\n",
        path.display().to_string()
    ));
    let browser = common::start_browser(&daemon);

    let mut answer = serde_json::Value::Null;
    // The unlock is under the capture too: its line is logged when it
    // happens, and another test's capture must not take it.
    let log = capture_stderr(|| {
        daemon.unlock("personal");
        kpa_core::log::set_level(Level::Debug);
        let found = common::ask_line(
            &browser.path,
            r#"{"v":3,"op":"search","origin":"https://elsewhere.example","query":"bank"}"#,
        );
        let uuid = found["results"][0]["uuid"].clone();
        answer = common::ask_line(
            &browser.path,
            &serde_json::json!({
                "v": 3, "op": "fill", "origin": "https://elsewhere.example", "db": "personal",
                "uuid": uuid, "fields": ["password"], "from_search": true,
            })
            .to_string(),
        );
        kpa_core::log::set_level(Level::Info);
    });

    assert_eq!(answer["ok"], true, "{answer}");
    let filled: Vec<&str> = log.lines().filter(|line| line.contains("filled")).collect();
    assert_eq!(filled.len(), 1, "{log}");
    assert!(
        filled[0]
            .ends_with(" INFO  filled password of \"Bank\" from \"personal\", found by search"),
        "{log}"
    );
    for secret in [
        "bank.example",
        "elsewhere.example",
        "alice-the-customer",
        "Hunter2Secret",
    ] {
        assert!(!log.contains(secret), "{secret:?} reached the log:\n{log}");
    }
}

/// A passkey sign-in is logged with its site and database when it was
/// signed, and when it was refused after the prompt; a request handed back to
/// the browser is logged without the site. Never the account, the entry's
/// title, a credential id, a user handle or a key.
#[test]
fn a_passkey_sign_in_is_logged_without_the_account_the_title_or_the_credential_id() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use common::passkeys::{Algorithm, Passkey, Setup};

    let passkeys = [Passkey {
        account: "ACCOUNT-OF-A-PASSKEY",
        site: "github.com",
        id: "ID-OF-A-PASSKEY",
        algorithm: Algorithm::Es256,
        flags: None,
    }];
    // What the database stores of the passkey and what the wire carries are the
    // ids as base64url, and the key as base64.
    let encoded_id = URL_SAFE_NO_PAD.encode(passkeys[0].id);
    let encoded_handle = URL_SAFE_NO_PAD.encode(passkeys[0].user_handle());
    let pem = Algorithm::Es256.pem();
    let key_body: Vec<&str> = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let setup = Setup::locked(&passkeys, &[], &[], "", true);
    let origin = |site: &str| format!("https://{site}");
    // The unlocks are under the capture too: their lines are logged when
    // they happen, and another test's capture must not take them.
    let log = capture_stderr(|| {
        setup.unlock_all();
        kpa_core::log::set_level(Level::Debug);
        setup.answer("Allow");
        assert_eq!(
            setup.sign_in(&origin("github.com"), "github.com", &[])["ok"],
            true
        );
        setup.answer("Deny");
        assert_eq!(
            setup.sign_in(&origin("github.com"), "github.com", &[])["error"],
            "refused"
        );
        setup.answer("Use another authenticator");
        assert_eq!(
            setup.sign_in(&origin("github.com"), "github.com", &[])["error"],
            "another_authenticator"
        );
        assert_eq!(
            setup.sign_in(&origin("example.org"), "example.org", &[])["error"],
            "not_found"
        );
        assert_eq!(
            setup.sign_in("http://github.com", "github.com", &[])["error"],
            "site_mismatch"
        );
        kpa_core::log::set_level(Level::Info);
    });

    assert!(
        log.contains(
            " INFO  passkey sign-in signed: github.com in \"personal\", approved on screen"
        ),
        "{log}"
    );
    assert!(
        log.contains(" WARN  passkey sign-in refused: github.com in \"personal\", approval denied"),
        "{log}"
    );
    let handed_back: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("passkey sign-in handed back"))
        .collect();
    assert_eq!(handed_back.len(), 3, "{log}");
    for line in &handed_back {
        assert!(line.contains(" DEBUG "), "{line}");
        assert!(
            !line.contains("github.com") && !line.contains("example.org"),
            "{line}"
        );
    }
    assert!(
        handed_back.iter().any(|line| line
            .ends_with("passkey sign-in handed back: the user chose another authenticator")),
        "{log}"
    );
    for secret in [
        "ACCOUNT-OF-A-PASSKEY",
        "Entry of",
        "ID-OF-A-PASSKEY",
        "user-handle",
        "PRIVATE KEY",
        "example.org",
        &encoded_id,
        &encoded_handle,
    ] {
        assert!(!log.contains(secret), "{secret:?} reached the log:\n{log}");
    }
    // Neither a line of the key nor a stretch of one, whichever way it is cut.
    assert!(key_body.len() >= 2, "the key is read");
    for line in key_body {
        for slice in [
            line,
            &line[..line.len().min(24)],
            &line[line.len().saturating_sub(24)..],
        ] {
            assert!(!log.contains(slice), "{slice:?} reached the log:\n{log}");
        }
    }
}

/// A passkey sign-in that asked nothing is logged at `info` with the setting
/// that said so, and one the user approved says it was approved on screen, a
/// `"once"` one included. So does one that asked nothing after an unlock the
/// sign-in raised: the password approved nothing, and `"never"` says so. Never
/// the account, the entry's title, a credential id or a user handle.
#[test]
fn a_passkey_sign_in_that_asked_nothing_is_logged_with_the_confirm_that_said_so() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use common::passkeys::{Algorithm, Passkey, Setup};
    use kpa::config::Confirm;

    let passkey = |account, site, id| Passkey {
        account,
        site,
        id,
        algorithm: Algorithm::Es256,
        flags: None,
    };
    let passkeys = [
        passkey("ACCOUNT-NEVER", "never.example", "ID-NEVER"),
        passkey("ACCOUNT-ONCE", "once.example", "ID-ONCE"),
    ];
    let setup = Setup::locked_confirming(
        &passkeys,
        &[passkey("ACCOUNT-WORK", "work.example", "ID-WORK")],
        &[],
        &[
            ("personal", "never.example", Confirm::Never),
            ("personal", "once.example", Confirm::Once),
            ("work", "work.example", Confirm::Never),
        ],
    );
    let origin = |site: &str| format!("https://{site}");
    let log = capture_stderr(|| {
        setup.unlock_all();
        setup.answer("Allow");
        for site in ["never.example", "once.example", "once.example"] {
            assert_eq!(setup.sign_in(&origin(site), site, &[])["ok"], true);
        }
        // Locked, `work` is unlocked on demand, and then signed with at once.
        setup.lock("work");
        assert_eq!(
            setup.sign_in(&origin("work.example"), "work.example", &[])["ok"],
            true
        );
    });

    let signed: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("passkey sign-in signed"))
        .collect();
    assert_eq!(signed.len(), 4, "{log}");
    for (line, words) in signed.iter().zip([
        "never.example in \"personal\", not asked (confirm = \"never\")",
        "once.example in \"personal\", approved on screen",
        "once.example in \"personal\", not asked (confirm = \"once\")",
        "work.example in \"work\", not asked (confirm = \"never\")",
    ]) {
        assert!(line.contains(" INFO  "), "{line}");
        assert!(
            line.ends_with(&format!("passkey sign-in signed: {words}")),
            "{line}"
        );
    }
    for secret in [
        "ACCOUNT-NEVER",
        "ACCOUNT-ONCE",
        "ACCOUNT-WORK",
        "Entry of",
        "ID-NEVER",
        "ID-ONCE",
        "ID-WORK",
        "user-handle",
        &URL_SAFE_NO_PAD.encode("ID-NEVER"),
        &URL_SAFE_NO_PAD.encode("ID-ONCE"),
        &URL_SAFE_NO_PAD.encode(passkeys[0].user_handle()),
        &URL_SAFE_NO_PAD.encode(passkeys[1].user_handle()),
    ] {
        assert!(!log.contains(secret), "{secret:?} reached the log:\n{log}");
    }
}

/// A page that waits is logged as a button's request is: a sign-in at `info`
/// with how it was approved, a refusal at `warn`, and a request nothing
/// answers, a site without `autofill`, at `debug` and without the site. Never
/// the account, the entry's title, a credential id or a user handle.
#[test]
fn a_passkey_sign_in_for_a_page_that_waits_is_logged_as_a_button_is() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use common::passkeys::{Algorithm, Passkey, Setup};
    use kpa::config::{Confirm, PasskeySettings};

    let passkey = |account, site, id| Passkey {
        account,
        site,
        id,
        algorithm: Algorithm::Es256,
        flags: None,
    };
    let passkeys = [
        passkey("ACCOUNT-AUTOFILL", "autofill.example", "ID-AUTOFILL"),
        passkey("ACCOUNT-PLAIN", "plain.example", "ID-PLAIN"),
    ];
    let setup = Setup::locked_overriding(
        &passkeys,
        &[],
        &[],
        &[
            (
                "personal",
                "autofill.example",
                PasskeySettings {
                    confirm: Confirm::Always,
                    autofill: true,
                },
            ),
            (
                "personal",
                "plain.example",
                PasskeySettings {
                    confirm: Confirm::Never,
                    autofill: false,
                },
            ),
        ],
    );
    let origin = |site: &str| format!("https://{site}");
    let log = capture_stderr(|| {
        setup.unlock_all();
        kpa_core::log::set_level(Level::Debug);
        setup.answer("Allow");
        assert_eq!(
            setup.sign_in_waiting(&origin("autofill.example"), "autofill.example", &[])["ok"],
            true
        );
        setup.answer("Deny");
        assert_eq!(
            setup.sign_in_waiting(&origin("autofill.example"), "autofill.example", &[])["error"],
            "refused"
        );
        assert_eq!(
            setup.sign_in_waiting(&origin("plain.example"), "plain.example", &[])["error"],
            "not_found"
        );
        kpa_core::log::set_level(Level::Info);
    });

    assert!(
        log.contains(
            " INFO  passkey sign-in signed: autofill.example in \"personal\", approved on screen"
        ),
        "{log}"
    );
    assert!(
        log.contains(
            " WARN  passkey sign-in refused: autofill.example in \"personal\", approval denied"
        ),
        "{log}"
    );
    let handed_back: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("passkey sign-in handed back"))
        .collect();
    assert_eq!(handed_back.len(), 1, "{log}");
    assert!(handed_back[0].contains(" DEBUG "), "{log}");
    assert!(
        handed_back[0].ends_with("passkey sign-in handed back: no passkey answers the request"),
        "{log}"
    );
    assert!(!log.contains("plain.example"), "{log}");
    for secret in [
        "ACCOUNT-AUTOFILL",
        "ACCOUNT-PLAIN",
        "Entry of",
        "ID-AUTOFILL",
        "ID-PLAIN",
        "user-handle",
        &URL_SAFE_NO_PAD.encode("ID-AUTOFILL"),
        &URL_SAFE_NO_PAD.encode(passkeys[0].user_handle()),
    ] {
        assert!(!log.contains(secret), "{secret:?} reached the log:\n{log}");
    }
}

/// An override that matches no passkey kpa can sign with is a warning at each
/// unlock of its database: the site as the config names it and the database,
/// nothing of the database. One that matches isn't, and neither is a database that
/// has none.
#[test]
fn an_override_that_matches_no_passkey_is_a_warning_at_each_unlock() {
    use common::passkeys::{Algorithm, Passkey, Setup};
    use kpa::config::Confirm;

    let passkey = |account, site, id| Passkey {
        account,
        site,
        id,
        algorithm: Algorithm::Es256,
        flags: None,
    };
    let setup = Setup::locked_confirming(
        &[
            passkey("ACCOUNT-OF-A-PASSKEY", "github.com", "ID-OF-A-PASSKEY"),
            // Not a host name in lower case: kpa can't sign with it.
            passkey("ACCOUNT-OF-A-SKIPPED", "Skipped.Example", "ID-OF-A-SKIPPED"),
        ],
        &[passkey("ACCOUNT-AT-WORK", "work.example", "ID-AT-WORK")],
        &[],
        &[
            ("personal", "github.com", Confirm::Never),
            ("personal", "git.example.org", Confirm::Once),
            ("personal", "skipped.example", Confirm::Never),
            ("work", "work.example", Confirm::Once),
        ],
    );
    let log = capture_stderr(|| {
        setup.unlock_all();
        setup.lock("personal");
        setup.daemon.unlock("personal");
    });

    let warnings: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("[[database.passkey]]"))
        .collect();
    // Two unlocks of `personal`, and two of its overrides match nothing.
    assert_eq!(warnings.len(), 4, "{log}");
    for site in ["git.example.org", "skipped.example"] {
        let line = format!(
            " WARN  passkey scan: [[database.passkey]] for \"{site}\" in \"personal\" matches \
             no passkey kpa can sign with"
        );
        assert_eq!(
            warnings.iter().filter(|w| w.ends_with(&line)).count(),
            2,
            "{site}: {log}"
        );
    }
    for secret in [
        "ACCOUNT-OF-A-PASSKEY",
        "ACCOUNT-OF-A-SKIPPED",
        "ACCOUNT-AT-WORK",
        "ID-OF-A-PASSKEY",
        "ID-OF-A-SKIPPED",
        "ID-AT-WORK",
        "Skipped.Example",
    ] {
        assert!(!log.contains(secret), "{secret:?} reached the log:\n{log}");
    }
}

/// With no cache directory nothing is written, and the warning is said all the
/// same: the scan that finds it is not the cache's to skip.
#[test]
fn without_a_cache_directory_an_override_that_matches_nothing_is_still_a_warning() {
    use std::sync::Arc;
    use std::time::Duration;

    use common::passkeys::{Algorithm, Passkey, write_passkeys_db};
    use kpa::config::DatabaseConfigs;
    use kpa::frontends::browser::warn_unmatched;
    use kpa_core::databases::{Begin, Databases, Settings};
    use kpa_core::passkeys::HashCache;
    use zeroize::Zeroizing;

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("personal.kdbx");
    write_passkeys_db(
        &path,
        &[Passkey {
            account: "alice",
            site: "github.com",
            id: "id-alice",
            algorithm: Algorithm::Es256,
            flags: None,
        }],
    );
    let config = kpa::config::Config::parse(&format!(
        "[[database]]\nname = \"personal\"\npath = {:?}\nserve_passkeys = true\n\n\
         [[database.passkey]]\nrelying_party = \"github.com\"\n\n\
         [[database.passkey]]\nrelying_party = \"git.example.org\"\n",
        path.display().to_string()
    ))
    .expect("valid config");
    let mut databases = Databases::new(Settings {
        databases: config
            .databases
            .iter()
            .map(kpa::config::DatabaseConfig::settings)
            .collect(),
        idle_timeout: Duration::from_secs(3600),
    });
    databases.observe(Arc::new(
        HashCache::new(None).reporting(warn_unmatched(&DatabaseConfigs::new(config.databases))),
    ));

    let log = capture_stderr(|| {
        let Ok(Begin::Started(unlocking)) = databases.begin_unlock("personal") else {
            panic!("expected to start an unlock");
        };
        unlocking
            .finish(Some(&Zeroizing::new(common::PASSWORD.to_string())))
            .expect("unlocked");
    });

    assert!(
        log.contains(
            " WARN  passkey scan: [[database.passkey]] for \"git.example.org\" in \"personal\" \
             matches no passkey kpa can sign with"
        ),
        "{log}"
    );
    assert!(!log.contains("\"github.com\""), "{log}");
}

/// What the capture holds so far: stderr is the capture's file while a body
/// runs, and reading it from the start, whatever the descriptor's own
/// offset, shows what has been written to it.
fn logged_so_far() -> String {
    use std::os::fd::BorrowedFd;

    // SAFETY: descriptor 2 is open for the life of the process.
    let stderr = unsafe { BorrowedFd::borrow_raw(2) };
    let mut text = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(read) = rustix::io::pread(stderr, &mut chunk, text.len() as u64) {
        if read == 0 {
            break;
        }
        text.extend_from_slice(&chunk[..read]);
    }
    String::from_utf8_lossy(&text).into_owned()
}

/// A passkey sign-in whose requester left while the approval was up was
/// neither signed nor refused by anyone, and the site, which the request was
/// about, is not in the log: a page that ends its request is routine.
#[test]
fn a_passkey_sign_in_whose_requester_left_is_logged_without_the_site() {
    use common::passkeys::{Algorithm, Passkey, Setup};

    let setup = Setup::locked(
        &[Passkey {
            account: "ACCOUNT-OF-A-PASSKEY",
            site: "github.com",
            id: "ID-OF-A-PASSKEY",
            algorithm: Algorithm::Es256,
            flags: None,
        }],
        &[],
        &[],
        "",
        true,
    );
    let log = capture_stderr(|| {
        setup.unlock_all();
        kpa_core::log::set_level(Level::Debug);
        setup.hold();
        setup.answer("Allow");
        let requester = setup.start_sign_in("https://github.com", "github.com");
        setup.wait_until_asked();

        drop(requester);

        setup.wait_until_prompt_program_gone();
        // The line follows the prompt's end, on the request's own thread.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !logged_so_far().contains("passkey sign-in ended") {
            assert!(
                std::time::Instant::now() < deadline,
                "the sign-in was never logged"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        kpa_core::log::set_level(Level::Info);
    });

    let ended: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("passkey sign-in"))
        .collect();
    assert_eq!(ended.len(), 1, "{log}");
    assert!(
        ended[0].ends_with(" DEBUG passkey sign-in ended: its requester left"),
        "{log}"
    );
    for secret in ["github.com", "ACCOUNT-OF-A-PASSKEY", "ID-OF-A-PASSKEY"] {
        assert!(!log.contains(secret), "{secret:?} reached the log:\n{log}");
    }
}

/// What a database that serves passkeys leaves at its unlock, and a sign-in
/// that unlocks one, say in the log: the skipped entry by its uuid and why, a
/// signed sign-in by its site and database, a refusal with how the unlock
/// ended, and a request handed back with no site. Never what the database holds,
/// or what the cache of hashes holds of it.
#[test]
fn a_sign_in_that_unlocks_a_database_is_logged_without_what_the_database_or_the_cache_holds() {
    use common::passkeys::{Algorithm, Passkey, Setup};
    use sha2::{Digest, Sha256};

    let passkey = |account, site, id| Passkey {
        account,
        site,
        id,
        algorithm: Algorithm::Es256,
        flags: None,
    };
    let hash = |text: &str| -> String {
        Sha256::digest(text)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    };
    let setup = Setup::locked(
        &[
            passkey("ACCOUNT-OF-A-PASSKEY", "github.com", "ID-OF-A-PASSKEY"),
            // A site id that is an address is skipped by the scan.
            passkey(
                "ACCOUNT-OF-A-SKIPPED-ONE",
                "127.0.0.1",
                "ID-OF-A-SKIPPED-ONE",
            ),
        ],
        &[],
        &[],
        "",
        true,
    );
    let origin = |site: &str| format!("https://{site}");
    let log = capture_stderr(|| {
        kpa_core::log::set_level(Level::Debug);
        setup.unlock_all();
        setup.lock("personal");
        setup.answer("Allow");
        assert_eq!(
            setup.sign_in(&origin("github.com"), "github.com", &[])["ok"],
            true
        );

        setup.lock("personal");
        setup.unlock_dismiss();
        assert_eq!(
            setup.sign_in(&origin("github.com"), "github.com", &[])["error"],
            "another_authenticator"
        );
        setup.unlock_accept();
        setup.unlock_answer("not the password");
        assert_eq!(
            setup.sign_in(&origin("github.com"), "github.com", &[])["error"],
            "refused"
        );
        kpa_core::log::set_level(Level::Info);
    });

    let skipped: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("passkey scan: skipped"))
        .collect();
    assert!(!skipped.is_empty(), "{log}");
    for line in &skipped {
        assert!(
            line.contains(" DEBUG passkey scan: skipped entry ")
                && line.ends_with(" in \"personal\": a site id that is an IP address"),
            "{log}"
        );
    }
    assert!(
        log.contains(
            " INFO  passkey sign-in signed: github.com in \"personal\", approved on screen"
        ),
        "{log}"
    );
    assert!(
        log.contains(
            " WARN  passkey sign-in refused: github.com in \"personal\", \
             unlock failed: WrongCredentials { db: \"personal\" }"
        ),
        "{log}"
    );
    let handed_back: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("passkey sign-in handed back"))
        .collect();
    assert_eq!(handed_back.len(), 1, "{log}");
    assert!(
        handed_back[0].contains(" DEBUG ") && !handed_back[0].contains("github.com"),
        "{log}"
    );
    assert!(
        handed_back[0].ends_with("passkey sign-in handed back: the password prompt was dismissed"),
        "{log}"
    );
    for secret in [
        "ACCOUNT-OF-A-PASSKEY",
        "ACCOUNT-OF-A-SKIPPED-ONE",
        "ID-OF-A-PASSKEY",
        "ID-OF-A-SKIPPED-ONE",
        "127.0.0.1",
        "Entry of",
        "not the password",
        &hash("github.com"),
        &hash("ID-OF-A-PASSKEY"),
    ] {
        assert!(!log.contains(secret), "{secret:?} reached the log:\n{log}");
    }
}

/// A cache of hashes that can't be written is a warning, and no reason not to
/// unlock: the database is served as any other, and nothing is known of it
/// once it is locked, so a sign-in for it is the browser's.
#[test]
fn a_cache_that_cannot_be_written_is_a_warning_and_the_unlock_goes_on() {
    use common::passkeys::{Algorithm, Passkey, Setup};

    let setup = Setup::locked(
        &[Passkey {
            account: "ACCOUNT-OF-A-PASSKEY",
            site: "github.com",
            id: "ID-OF-A-PASSKEY",
            algorithm: Algorithm::Es256,
            flags: None,
        }],
        &[],
        &[],
        "",
        true,
    );
    // A file where the cache's directory should be.
    let cache = setup
        .daemon
        .paths
        .cache_dir
        .clone()
        .expect("the daemon's cache directory");
    std::fs::create_dir_all(&cache).expect("the cache directory");
    std::fs::write(cache.join("kpa"), b"in the way").expect("a file");

    let log = capture_stderr(|| {
        setup.unlock_all();
        setup.lock("personal");
        setup.answer("Allow");
        assert_eq!(
            setup.sign_in("https://github.com", "github.com", &[])["error"],
            "not_found"
        );
    });

    assert!(
        log.contains(" WARN  passkey cache: failed to write \"personal\": "),
        "{log}"
    );
    assert!(log.contains(" INFO  unlocked \"personal\""), "{log}");
    assert!(!setup.cache_file("personal").exists());
    for secret in ["ACCOUNT-OF-A-PASSKEY", "ID-OF-A-PASSKEY"] {
        assert!(!log.contains(secret), "{secret:?} reached the log:\n{log}");
    }
}
