//! Passkeys for the tests that sign in through the browser socket: throwaway
//! PKCS#8 keys of each algorithm, made by `tests/fixture.sh` for each run and
//! written into a database the way a KeePass client writes a passkey, and the
//! check a site makes of what comes back.

use std::io::Write as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use kpa::config::{Confirm, PasskeySettings};
use kpa::lock_cause::LockCause;
use serde_json::Value;
use sha2::{Digest, Sha256};
use signature::Verifier as _;

use super::{BrowserSocket, InProcessDaemon, LoginEntry, ask_line, start_browser, write_login_db};

/// What a passkey's key signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Es256,
    EdDsa,
    Rs256,
}

impl Algorithm {
    fn file(self) -> &'static str {
        match self {
            Algorithm::Es256 => "es256",
            Algorithm::EdDsa => "eddsa",
            Algorithm::Rs256 => "rs256",
        }
    }

    /// The key's PKCS#8, as the PEM text a client stores: one `tests/fixture.sh`
    /// made for this run.
    pub fn pem(self) -> String {
        let path = super::ensure_fixtures()
            .join("passkey-keys")
            .join(self.file());
        std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("reading {}: {err}", path.display()))
    }

    fn der(self) -> Vec<u8> {
        let pem = self.pem();
        let body: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        STANDARD.decode(body).expect("the key is base64")
    }
}

/// One passkey to write: an entry for `site` whose account is `account`, with
/// the credential id `id` and the user handle `user-handle-` and the account,
/// as a client writes them.
pub struct Passkey<'a> {
    pub account: &'a str,
    pub site: &'a str,
    pub id: &'a str,
    pub algorithm: Algorithm,
    /// The values of the backup-eligible and backed-up flags, if the client
    /// wrote them.
    pub flags: Option<(&'a str, &'a str)>,
}

impl Passkey<'_> {
    pub fn user_handle(&self) -> Vec<u8> {
        format!("user-handle-{}", self.account).into_bytes()
    }
}

/// Writes a real database to `path` that the fixtures' password opens, holding
/// `passkeys`, each on an entry titled `Entry of <account>`.
pub fn write_passkeys_db(path: &Path, passkeys: &[Passkey<'_>]) {
    let titles: Vec<String> = passkeys
        .iter()
        .map(|passkey| format!("Entry of {}", passkey.account))
        .collect();
    let fields: Vec<Vec<(&str, String)>> = passkeys
        .iter()
        .map(|passkey| {
            let mut fields = vec![
                ("KPEX_PASSKEY_RELYING_PARTY", passkey.site.to_string()),
                (
                    "KPEX_PASSKEY_CREDENTIAL_ID",
                    URL_SAFE_NO_PAD.encode(passkey.id),
                ),
                (
                    "KPEX_PASSKEY_USER_HANDLE",
                    URL_SAFE_NO_PAD.encode(passkey.user_handle()),
                ),
                ("KPEX_PASSKEY_USERNAME", passkey.account.to_string()),
                ("KPEX_PASSKEY_PRIVATE_KEY_PEM", passkey.algorithm.pem()),
            ];
            if let Some((eligible, backed_up)) = passkey.flags {
                fields.push(("KPEX_PASSKEY_FLAG_BE", eligible.to_string()));
                fields.push(("KPEX_PASSKEY_FLAG_BS", backed_up.to_string()));
            }
            fields
        })
        .collect();
    let borrowed: Vec<Vec<(&str, &str)>> = fields
        .iter()
        .map(|fields| {
            fields
                .iter()
                .map(|(key, value)| (*key, value.as_str()))
                .collect()
        })
        .collect();
    let entries: Vec<LoginEntry<'_>> = titles
        .iter()
        .zip(&borrowed)
        .map(|(title, fields)| LoginEntry { title, fields })
        .collect();
    write_login_db(path, &entries);
}

/// What a successful `passkey_sign_in` answered, decoded.
pub struct Answer {
    pub credential_id: Vec<u8>,
    pub client_data: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Vec<u8>,
}

impl Answer {
    /// The five fields of `answer`, each strictly base64url without padding.
    pub fn of(answer: &Value) -> Answer {
        assert_eq!(answer["ok"], true, "{answer}");
        let field = |name: &str| {
            let text = answer[name]
                .as_str()
                .unwrap_or_else(|| panic!("{name} in {answer}"));
            URL_SAFE_NO_PAD
                .decode(text)
                .unwrap_or_else(|_| panic!("{name} is not base64url: {text}"))
        };
        Answer {
            credential_id: field("credential_id"),
            client_data: field("client_data"),
            authenticator_data: field("authenticator_data"),
            signature: field("signature"),
            user_handle: field("user_handle"),
        }
    }

    /// Whether the signature is the key's over the authenticator data and the
    /// hash of the client data, as a site checks it: ASN.1 DER for ES256, the
    /// raw 64 bytes for EdDSA, PKCS#1 v1.5 with SHA-256 for RS256.
    pub fn verifies(&self, algorithm: Algorithm) -> bool {
        let mut message = self.authenticator_data.clone();
        message.extend_from_slice(&Sha256::digest(&self.client_data));
        let der = algorithm.der();
        match algorithm {
            Algorithm::Es256 => {
                use p256::pkcs8::DecodePrivateKey as _;
                let key = p256::ecdsa::SigningKey::from_pkcs8_der(&der).expect("a key");
                p256::ecdsa::Signature::from_der(&self.signature).is_ok_and(|signature| {
                    p256::ecdsa::VerifyingKey::from(&key)
                        .verify(&message, &signature)
                        .is_ok()
                })
            }
            Algorithm::EdDsa => {
                use ed25519_dalek::pkcs8::DecodePrivateKey as _;
                let key = ed25519_dalek::SigningKey::from_pkcs8_der(&der).expect("a key");
                ed25519_dalek::Signature::from_slice(&self.signature)
                    .is_ok_and(|signature| key.verifying_key().verify(&message, &signature).is_ok())
            }
            Algorithm::Rs256 => {
                use rsa::pkcs8::DecodePrivateKey as _;
                let key = rsa::PrivateKey::from_pkcs8_der(&der).expect("a key");
                let public = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(key.to_public_key());
                rsa::pkcs1v15::Signature::try_from(self.signature.as_slice())
                    .is_ok_and(|signature| public.verify(&message, &signature).is_ok())
            }
        }
    }
}

/// What the approval program does: it writes what it was asked (the lines on
/// its stdin, the message and the data) and its process id to files in `$D`,
/// says it is up, waits for as long as `$D/wait` exists, and prints the first
/// line of `$D/queue` and removes it, or what `$D/answer` holds once the queue
/// is empty.
const APPROVAL_PROGRAM: &str = r#"cat > "$D/lines"; printf %s "$KPA_PROMPT_MESSAGE" > "$D/message"; printf %s "$KPA_PROMPT_DATA" > "$D/data"; printf %s "$$" > "$D/pid"; : > "$D/up"; while [ -e "$D/wait" ]; do sleep 0.05; done; if [ -s "$D/queue" ]; then head -n 1 "$D/queue" | tr -d '\n'; tail -n +2 "$D/queue" > "$D/queue.next"; mv "$D/queue.next" "$D/queue"; else cat "$D/answer"; fi"#;

/// What the unlock program does: the same, then it exits with a failure if
/// `$D/dismiss` exists, as a prompt the user dismisses does, and otherwise
/// prints what `$D/answer` holds, which is the password until a test says
/// otherwise.
const UNLOCK_PROGRAM: &str = r#"printf %s "$KPA_PROMPT_MESSAGE" > "$D/message"; printf %s "$KPA_PROMPT_DATA" > "$D/data"; printf %s "$$" > "$D/pid"; : > "$D/up"; while [ -e "$D/wait" ]; do sleep 0.05; done; if [ -e "$D/dismiss" ]; then exit 1; fi; cat "$D/answer""#;

/// An in-process daemon with the browser socket, and databases written to a
/// temp directory: `personal` and `work`, which serve passkeys, and `private`,
/// which serves logins only, each unlocked.
pub struct Setup {
    pub daemon: InProcessDaemon,
    pub socket: BrowserSocket,
    dir: tempfile::TempDir,
}

impl Setup {
    /// A daemon whose approval program answers what a test writes with
    /// [`Setup::answer`], whose connections come from the desktop, with every
    /// database unlocked.
    pub fn start(personal: &[Passkey<'_>], work: &[Passkey<'_>], private: &[Passkey<'_>]) -> Setup {
        Setup::configured(personal, work, private, "", true)
    }

    /// Like `start`, with `settings` as more of the `[passkeys]` table (an
    /// approval program of its own, if it sets one) and connections that come
    /// from the desktop only if `on_desktop`.
    pub fn configured(
        personal: &[Passkey<'_>],
        work: &[Passkey<'_>],
        private: &[Passkey<'_>],
        settings: &str,
        on_desktop: bool,
    ) -> Setup {
        let setup = Setup::locked(personal, work, private, settings, on_desktop);
        setup.unlock_all();
        setup
    }

    /// Like `configured`, with every database locked: for a test that
    /// captures the log, which must take the unlocks' lines too
    /// ([`Setup::unlock_all`]).
    pub fn locked(
        personal: &[Passkey<'_>],
        work: &[Passkey<'_>],
        private: &[Passkey<'_>],
        settings: &str,
        on_desktop: bool,
    ) -> Setup {
        Setup::locked_with("", personal, work, private, settings, on_desktop)
    }

    /// Like `locked`, with `top_level` as more of the config's top level, where
    /// the unlock prompt's timeout is.
    pub fn locked_with(
        top_level: &str,
        personal: &[Passkey<'_>],
        work: &[Passkey<'_>],
        private: &[Passkey<'_>],
        settings: &str,
        on_desktop: bool,
    ) -> Setup {
        Setup::built(
            top_level,
            [personal, work, private],
            settings,
            on_desktop,
            &[],
            &[],
        )
    }

    /// Like `locked`, with `[[database.passkey]]` overrides: for each
    /// `(database, site, confirm)`, the passkeys of `site` in that database are
    /// approved as `confirm` says.
    pub fn locked_confirming(
        personal: &[Passkey<'_>],
        work: &[Passkey<'_>],
        private: &[Passkey<'_>],
        confirms: &[(&str, &str, Confirm)],
    ) -> Setup {
        let overrides: Vec<_> = confirms
            .iter()
            .map(|(database, site, confirm)| {
                (
                    *database,
                    *site,
                    PasskeySettings {
                        confirm: *confirm,
                        ..PasskeySettings::default()
                    },
                )
            })
            .collect();
        Setup::locked_overriding(personal, work, private, &overrides)
    }

    /// Like `locked`, with `[[database.passkey]]` overrides: for each
    /// `(database, site, settings)`, the passkeys of `site` in that database are
    /// approved, and a page of `site` that waits is answered, as `settings` say.
    pub fn locked_overriding(
        personal: &[Passkey<'_>],
        work: &[Passkey<'_>],
        private: &[Passkey<'_>],
        overrides: &[(&str, &str, PasskeySettings)],
    ) -> Setup {
        Setup::built("", [personal, work, private], "", true, overrides, &[])
    }

    /// Like `locked_overriding`, with `autofill_passkeys` on for each database
    /// of `autofilling`: its sites answer a page that waits unless an override
    /// says otherwise.
    pub fn locked_autofilling(
        personal: &[Passkey<'_>],
        work: &[Passkey<'_>],
        private: &[Passkey<'_>],
        autofilling: &[&str],
        overrides: &[(&str, &str, PasskeySettings)],
    ) -> Setup {
        Setup::built(
            "",
            [personal, work, private],
            "",
            true,
            overrides,
            autofilling,
        )
    }

    fn built(
        top_level: &str,
        [personal, work, private]: [&[Passkey<'_>]; 3],
        settings: &str,
        on_desktop: bool,
        overrides: &[(&str, &str, PasskeySettings)],
        autofilling: &[&str],
    ) -> Setup {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("prompt")).expect("the approval program's directory");
        std::fs::create_dir(dir.path().join("unlock")).expect("the unlock program's directory");
        std::fs::write(dir.path().join("unlock/answer"), super::PASSWORD).expect("the password");
        let path = |name: &str| dir.path().join(format!("{name}.kdbx"));
        write_passkeys_db(&path("personal"), personal);
        write_passkeys_db(&path("work"), work);
        write_passkeys_db(&path("private"), private);
        let program = format!(
            "D={}; {APPROVAL_PROGRAM}",
            dir.path().join("prompt").display()
        );
        let unlock_program = format!(
            "D={}; {UNLOCK_PROGRAM}",
            dir.path().join("unlock").display()
        );
        let default_program = if settings.contains("confirm_prompt =") {
            String::new()
        } else {
            format!("confirm_prompt = [\"/bin/sh\", \"-c\", {program:?}]\n")
        };
        let serving = |name: &str| {
            if autofilling.contains(&name) {
                "serve_passkeys = true\nautofill_passkeys = true"
            } else {
                "serve_passkeys = true"
            }
        };
        let database = |name: &str, extra: &str| {
            let overrides: String = overrides
                .iter()
                .filter(|(database, _, _)| *database == name)
                .map(|(_, site, PasskeySettings { confirm, autofill })| {
                    format!(
                        "\n[[database.passkey]]\nrelying_party = {site:?}\n\
                         confirm = \"{confirm}\"\nautofill = {autofill}\n"
                    )
                })
                .collect();
            format!(
                "[[database]]\nname = {name:?}\npath = {:?}\n{extra}\n{overrides}\n",
                path(name).display().to_string()
            )
        };
        let config = kpa::config::Config::parse(&format!(
            "password_prompt = [\"/bin/sh\", \"-c\", {unlock_program:?}]\n{top_level}\n\
             [passkeys]\n{default_program}{settings}\n\n{}{}{}",
            database("personal", serving("personal")),
            database("work", serving("work")),
            database("private", ""),
        ))
        .expect("valid config");
        let daemon = InProcessDaemon::with_requester_on(config, on_desktop);
        let socket = start_browser(&daemon);
        Setup {
            daemon,
            socket,
            dir,
        }
    }

    pub fn unlock_all(&self) {
        for name in ["personal", "work", "private"] {
            self.daemon.unlock(name);
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.path().join("prompt").join(name)
    }

    /// What the approval program prints when it is asked: a line it was
    /// offered, or anything else.
    pub fn answer(&self, text: &str) {
        std::fs::write(self.file("answer"), text).expect("write the answer");
    }

    /// What the approval program prints for its next prompts, one line for
    /// each, before it goes back to what [`Setup::answer`] says: for a request
    /// that asks more than once.
    pub fn answers(&self, lines: &[&str]) {
        std::fs::write(self.file("queue"), lines.join("\n")).expect("write the queue");
    }

    /// Makes the approval program wait, with its prompt up, until
    /// [`Setup::release`].
    pub fn hold(&self) {
        std::fs::write(self.file("wait"), "").expect("write the marker");
    }

    pub fn release(&self) {
        let _ = std::fs::remove_file(self.file("wait"));
    }

    /// Whether the approval program has been asked since the last
    /// [`Setup::forget`].
    pub fn asked(&self) -> bool {
        self.file("up").exists()
    }

    /// Waits for the approval program to be up. Panics instead of hanging.
    pub fn wait_until_asked(&self) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !self.asked() {
            assert!(
                std::time::Instant::now() < deadline,
                "the approval program was never started"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    pub fn forget(&self) {
        let _ = std::fs::remove_file(self.file("up"));
    }

    /// Waits for the approval program that was up to be gone: killed, or
    /// ended. Panics instead of hanging.
    pub fn wait_until_approval_program_gone(&self) {
        use rustix::process::{Pid, test_kill_process};

        let pid = std::fs::read_to_string(self.file("pid")).expect("the program wrote its pid");
        let pid = Pid::from_raw(pid.trim().parse().expect("a pid")).expect("a pid");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while test_kill_process(pid).is_ok() {
            assert!(
                std::time::Instant::now() < deadline,
                "the approval program was never ended"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// The question the approval program was asked last: its message, the
    /// lines on its stdin, and the JSON data.
    pub fn question(&self) -> (String, Vec<String>, Value) {
        let read = |name: &str| std::fs::read_to_string(self.file(name)).expect("asked");
        let lines = read("lines").lines().map(str::to_string).collect();
        let data = serde_json::from_str(&read("data")).expect("JSON data");
        (read("message"), lines, data)
    }

    fn unlock_file(&self, name: &str) -> PathBuf {
        self.dir.path().join("unlock").join(name)
    }

    /// What the unlock program prints when it is asked, which is the password
    /// until a test says otherwise: nothing at all, say.
    pub fn unlock_answer(&self, text: &str) {
        std::fs::write(self.unlock_file("answer"), text).expect("write the answer");
    }

    /// Makes the unlock program exit with a failure, as a prompt the user
    /// dismisses does.
    pub fn unlock_dismiss(&self) {
        std::fs::write(self.unlock_file("dismiss"), "").expect("write the marker");
    }

    /// Makes the unlock program print its answer again.
    pub fn unlock_accept(&self) {
        let _ = std::fs::remove_file(self.unlock_file("dismiss"));
    }

    /// Makes the unlock program wait, with its prompt up, until
    /// [`Setup::unlock_release`].
    pub fn unlock_hold(&self) {
        std::fs::write(self.unlock_file("wait"), "").expect("write the marker");
    }

    pub fn unlock_release(&self) {
        let _ = std::fs::remove_file(self.unlock_file("wait"));
    }

    /// Whether the unlock program has been asked since the last
    /// [`Setup::forget_unlock`].
    pub fn unlock_asked(&self) -> bool {
        self.unlock_file("up").exists()
    }

    pub fn forget_unlock(&self) {
        let _ = std::fs::remove_file(self.unlock_file("up"));
    }

    /// Waits for the unlock program to be up. Panics instead of hanging.
    pub fn wait_until_unlock_asked(&self) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !self.unlock_asked() {
            assert!(
                std::time::Instant::now() < deadline,
                "the unlock program was never started"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// Whether the unlock program that was up still runs.
    pub fn unlock_program_runs(&self) -> bool {
        use rustix::process::{Pid, test_kill_process};

        let pid =
            std::fs::read_to_string(self.unlock_file("pid")).expect("the program wrote its pid");
        let pid = Pid::from_raw(pid.trim().parse().expect("a pid")).expect("a pid");
        test_kill_process(pid).is_ok()
    }

    /// Waits for the unlock program that was up to be gone: killed, or ended.
    /// Panics instead of hanging.
    pub fn wait_until_unlock_program_gone(&self) {
        use rustix::process::{Pid, test_kill_process};

        let pid =
            std::fs::read_to_string(self.unlock_file("pid")).expect("the program wrote its pid");
        let pid = Pid::from_raw(pid.trim().parse().expect("a pid")).expect("a pid");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while test_kill_process(pid).is_ok() {
            assert!(
                std::time::Instant::now() < deadline,
                "the unlock program was never ended"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// The question the unlock program was asked last: its message and the
    /// JSON data.
    pub fn unlock_question(&self) -> (String, Value) {
        let read = |name: &str| std::fs::read_to_string(self.unlock_file(name)).expect("asked");
        let data = serde_json::from_str(&read("data")).expect("JSON data");
        (read("message"), data)
    }

    /// Where the daemon keeps what it knows of `database`'s passkeys while it
    /// is locked.
    pub fn cache_file(&self, database: &str) -> PathBuf {
        self.daemon
            .paths
            .cache_dir
            .as_ref()
            .expect("the daemon has a cache directory")
            .join("kpa/passkeys")
            .join(database)
    }

    /// Replaces what `database`'s file holds, as a KeePass client saving it
    /// would, without telling the daemon.
    pub fn rewrite(&self, database: &str, passkeys: &[Passkey<'_>]) {
        write_passkeys_db(&self.dir.path().join(format!("{database}.kdbx")), passkeys);
    }

    pub fn lock(&self, database: &str) {
        self.daemon
            .databases
            .lock(database, LockCause::UserRequest)
            .expect("a configured database");
    }

    /// A `passkey_sign_in` for `site` from the page at `origin`, which is
    /// also the tab, with these credential ids on the allow list, and the
    /// challenge `AQID`.
    pub fn sign_in(&self, origin: &str, site: &str, allow: &[&[u8]]) -> Value {
        self.sign_in_framed(origin, origin, site, allow)
    }

    pub fn sign_in_framed(
        &self,
        origin: &str,
        top_origin: &str,
        site: &str,
        allow: &[&[u8]],
    ) -> Value {
        ask_line(
            &self.socket.path,
            &sign_in_request(origin, top_origin, site, allow).to_string(),
        )
    }

    /// Like [`Setup::sign_in`], for a page that waits for a passkey: the
    /// request has `waiting`.
    pub fn sign_in_waiting(&self, origin: &str, site: &str, allow: &[&[u8]]) -> Value {
        ask_line(
            &self.socket.path,
            &waiting(sign_in_request(origin, origin, site, allow)).to_string(),
        )
    }

    /// Sends a `passkey_sign_in` like [`Setup::sign_in`]'s and doesn't wait
    /// for the answer: the connection it went on, which closing is leaving.
    pub fn start_sign_in(&self, origin: &str, site: &str) -> UnixStream {
        self.send(&sign_in_request(origin, origin, site, &[]))
    }

    /// Like [`Setup::start_sign_in`], for a page that waits for a passkey.
    pub fn start_waiting_sign_in(&self, origin: &str, site: &str) -> UnixStream {
        self.send(&waiting(sign_in_request(origin, origin, site, &[])))
    }

    fn send(&self, request: &Value) -> UnixStream {
        let mut connection = UnixStream::connect(&self.socket.path).expect("connect");
        connection
            .write_all(format!("{request}\n").as_bytes())
            .expect("send");
        connection
    }
}

fn sign_in_request(origin: &str, top_origin: &str, site: &str, allow: &[&[u8]]) -> Value {
    let allow: Vec<String> = allow.iter().map(|id| URL_SAFE_NO_PAD.encode(id)).collect();
    serde_json::json!({
        "v": 3,
        "op": "passkey_sign_in",
        "origin": origin,
        "top_origin": top_origin,
        "site": site,
        "allow": allow,
        "challenge": "AQID",
    })
}

/// `request` with `waiting`: the page asked as it loaded and waits.
fn waiting(mut request: Value) -> Value {
    request["waiting"] = Value::Bool(true);
    request
}
