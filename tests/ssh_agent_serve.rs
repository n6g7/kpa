//! Integration tests for the local SSH agent (`docs/ssh-agent.md` § 6),
//! driving `kpa`'s agent socket with the real OpenSSH tools against the
//! `fixture-ssh.kdbx` fixture.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{InProcessDaemon, SshAgent, start_ssh_agent};

/// A config with one database, `personal`, pointed at `db_path`, serving
/// SSH keys. `password_prompt` always answers with `common::PASSWORD` — these tests
/// aren't about the password prompt itself — and the confirm prompt always
/// answers `Allow`.
fn config(db_path: &Path) -> String {
    format!(
        "password_prompt = [\"/bin/sh\", \"-c\", \"printf {password}\"]\n\n\
         [ssh_agent]\n\
         confirm_prompt = [\"/bin/sh\", \"-c\", \"head -n1\"]\n\n\
         [[database]]\n\
         name = \"personal\"\n\
         path = \"{path}\"\n\
         serve_ssh_keys = true\n",
        password = common::PASSWORD,
        path = db_path.display(),
    )
}

fn ssh_add<'a>(agent: &SshAgent, args: impl IntoIterator<Item = &'a str>) -> std::process::Output {
    Command::new("ssh-add")
        .args(args)
        .env("SSH_AUTH_SOCK", &agent.socket)
        .output()
        .expect("failed to spawn ssh-add")
}

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

/// With nothing cached and the database locked, `ssh-add -L` reaches the
/// agent and hears it has no identities (exit 1; 2 would mean it couldn't
/// connect). The agent never takes a key or a secret either
/// (`docs/ssh-agent.md` § 6.1): adding a key, removing every key and
/// locking the agent all fail.
#[test]
fn ssh_add_lists_nothing_without_a_cache_and_never_takes_a_key() {
    use std::os::unix::fs::OpenOptionsExt as _;

    let daemon = InProcessDaemon::start(&config(&common::ssh_db()));
    let agent = start_ssh_agent(&daemon);

    let listed = ssh_add(&agent, ["-L"]);
    assert_eq!(
        listed.status.code(),
        Some(1),
        "a fresh cache should list nothing: {}",
        stdout(&listed)
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let keyfile = dir.path().join("id_ed25519");
    let pem = raw::throwaway_key(7)
        .to_openssh(ssh_key::LineEnding::LF)
        .expect("key encodes");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&keyfile)
        .and_then(|mut file| std::io::Write::write_all(&mut file, pem.as_bytes()))
        .expect("write key file");
    let keyfile = keyfile.to_str().expect("utf-8 path");
    assert!(!ssh_add(&agent, [keyfile]).status.success());
    assert!(!ssh_add(&agent, ["-D"]).status.success());
    assert!(!ssh_add(&agent, ["-x"]).status.success());
}

/// The comment column of one `ssh-add -L` line (`<type> <base64> <comment>`).
/// Matching against it, not the whole line, keeps a title from matching a
/// stretch of the random base64 key.
fn comment(line: &str) -> &str {
    line.splitn(3, ' ').nth(2).unwrap_or("")
}

/// `ssh-add -L`'s comment column is each key's name — the entry title
/// while unlocked, per `docs/ssh-agent.md` § 6.4 "Names".
fn public_key_line(listed: &str, title: &str) -> String {
    listed
        .lines()
        .find(|line| comment(line) == title)
        .unwrap_or_else(|| panic!("no identity named {title:?} in: {listed:?}"))
        .to_string()
}

#[test]
fn identities_list_from_the_cache_while_locked_and_live_once_unlocked() {
    let daemon = InProcessDaemon::start(&config(&common::ssh_db()));
    let agent = start_ssh_agent(&daemon);

    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    let unlocked = stdout(&ssh_add(&agent, ["-L"]));
    for title in ["Ed25519", "Ecdsa", "Rsa"] {
        public_key_line(&unlocked, title);
    }
    assert!(
        unlocked.lines().all(|line| comment(line) != "Pem"),
        "the skipped PEM attachment must never be listed"
    );

    assert_eq!(daemon.run(&["lock", "personal"])["ok"], true);
    let locked = stdout(&ssh_add(&agent, ["-L"]));
    // The cache holds no titles, so a locked listing falls back to
    // "<database> <fingerprint>" instead. Pinning that whole shape shows
    // no title is there without matching titles against base64.
    assert!(
        locked
            .lines()
            .all(|line| comment(line).starts_with("personal SHA256:")),
        "a locked listing must name the database and fingerprint, not titles: {locked:?}"
    );
    assert!(locked.contains("personal SHA256:"));
}

/// Writes `line` (one `ssh-add -L` line) to its own file, for
/// `ssh-keygen -Y sign`'s `-f`.
fn write_pubkey(dir: &Path, name: &str, line: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("{line}\n")).expect("write pubkey");
    path
}

/// `ssh-keygen -Y sign` of `data_path` with the public key at
/// `pubkey_path`, through `agent`: its signature lands next to the data.
fn sign(agent: &SshAgent, pubkey_path: &Path, data_path: &Path) -> std::process::Output {
    Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(pubkey_path)
        .args(["-n", "test"])
        .arg(data_path)
        .env("SSH_AUTH_SOCK", &agent.socket)
        .output()
        .expect("failed to spawn ssh-keygen -Y sign")
}

/// Signs `data_path` with the identity named `title`, verifies it, and
/// signs the same data again: the first signature raises one confirm
/// prompt (counted in `counter`), the second none.
fn sign_and_verify(agent: &SshAgent, dir: &Path, listed: &str, title: &str, counter: &Path) {
    let pubkey_line = public_key_line(listed, title);
    let pubkey_path = write_pubkey(dir, &format!("{title}.pub"), &pubkey_line);
    let data_path = dir.join(format!("{title}-data"));
    std::fs::write(&data_path, format!("hello from {title}")).expect("write data");
    let prompts = count_lines(counter);

    let signed = sign(agent, &pubkey_path, &data_path);
    assert!(
        signed.status.success(),
        "{title}: signing should succeed after the confirm prompt answers Allow: {}",
        String::from_utf8_lossy(&signed.stderr)
    );
    assert_eq!(count_lines(counter), prompts + 1, "{title}: one prompt");

    let allowed_signers = dir.join(format!("{title}-allowed_signers"));
    std::fs::write(&allowed_signers, format!("tester {pubkey_line}\n")).expect("write");

    let verify = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(&allowed_signers)
        .args(["-I", "tester", "-n", "test", "-s"])
        .arg(data_path.with_extension("sig"))
        .stdin(std::process::Stdio::from(
            std::fs::File::open(&data_path).expect("open data"),
        ))
        .output()
        .expect("failed to spawn ssh-keygen -Y verify");
    assert!(
        verify.status.success(),
        "{title}: verification should accept kpa's signature: {}",
        String::from_utf8_lossy(&verify.stderr)
    );

    let signed_again = sign(agent, &pubkey_path, &data_path);
    assert!(
        signed_again.status.success(),
        "{title}: a second signature with the same key should succeed"
    );
    assert_eq!(
        count_lines(counter),
        prompts + 1,
        "{title}: a second signature with the same key shouldn't need another approval"
    );
}

/// Every served key type (`docs/ssh-agent.md` § 6.5) can sign and the
/// result verifies, both through the real OpenSSH tools.
#[test]
fn signing_and_verifying_works_after_unlock_and_approval() {
    let dir = tempfile::tempdir().expect("tempdir");
    let counter = dir.path().join("prompts");
    let daemon = InProcessDaemon::start(&config_counting_prompts(&common::ssh_db(), &counter));
    let agent = start_ssh_agent(&daemon);

    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    let listed = stdout(&ssh_add(&agent, ["-L"]));
    for title in ["Ed25519", "Ecdsa", "Rsa"] {
        sign_and_verify(&agent, dir.path(), &listed, title, &counter);
    }
}

/// A config whose password prompt answers with the password until `flag`
/// exists and appends a line to `unlocks` and fails from then on, and whose
/// confirm prompt appends a line to `approvals` and allows.
fn config_with_cancelling_unlock(
    db_path: &Path,
    flag: &Path,
    unlocks: &Path,
    approvals: &Path,
) -> String {
    format!(
        "password_prompt = [\"/bin/sh\", \"-c\", \"if [ -e '{flag}' ]; then echo x >> '{unlocks}'; exit 1; fi; printf {password}\"]\n\n\
         [ssh_agent]\n\
         confirm_prompt = [\"/bin/sh\", \"-c\", \"echo x >> '{approvals}'; head -n1\"]\n\n\
         [[database]]\n\
         name = \"personal\"\n\
         path = \"{path}\"\n\
         serve_ssh_keys = true\n",
        flag = flag.display(),
        unlocks = unlocks.display(),
        approvals = approvals.display(),
        password = common::PASSWORD,
        path = db_path.display(),
    )
}

/// A signature for a locked database unlocks it, and the key's confirm
/// prompt follows: answering the unlock approves nothing (`docs/ssh-agent.md`
/// § 6.6, § 6.7).
#[test]
fn a_signature_for_a_locked_database_unlocks_it_and_then_asks_for_the_approval() {
    let counters = tempfile::tempdir().expect("tempdir");
    let (unlocks, approvals) = (
        counters.path().join("unlocks"),
        counters.path().join("approvals"),
    );
    let daemon = InProcessDaemon::start(&config_with_cancelling_unlock(
        &common::ssh_db(),
        &counters.path().join("never-created"),
        &unlocks,
        &approvals,
    ));
    let agent = start_ssh_agent(&daemon);
    let dir = tempfile::tempdir().expect("tempdir");

    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    let listed = stdout(&ssh_add(&agent, ["-L"]));
    let pubkey_path = write_pubkey(dir.path(), "key.pub", &public_key_line(&listed, "Ed25519"));
    let data_path = dir.path().join("data");
    std::fs::write(&data_path, b"hello").expect("write data");
    assert_eq!(daemon.run(&["lock", "personal"])["ok"], true);

    let signed = sign(&agent, &pubkey_path, &data_path);
    assert!(
        signed.status.success(),
        "a signature for a locked database should unlock it: {}",
        String::from_utf8_lossy(&signed.stderr)
    );
    assert_eq!(daemon.run(&["status"])["databases"][0]["locked"], false);
    assert_eq!(
        count_lines(&approvals),
        1,
        "the approval followed the unlock"
    );
}

/// A cancelled password prompt fails the signature, and the next one fails at
/// once, without a prompt, until the backoff has passed or the database is
/// unlocked. Locking doesn't end it.
#[test]
fn a_cancelled_password_prompt_holds_back_the_next_one() {
    let counters = tempfile::tempdir().expect("tempdir");
    let (flag, unlocks, approvals) = (
        counters.path().join("cancel-from-now-on"),
        counters.path().join("unlocks"),
        counters.path().join("approvals"),
    );
    let daemon = InProcessDaemon::start(&config_with_cancelling_unlock(
        &common::ssh_db(),
        &flag,
        &unlocks,
        &approvals,
    ));
    let agent = start_ssh_agent(&daemon);
    let dir = tempfile::tempdir().expect("tempdir");

    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    let listed = stdout(&ssh_add(&agent, ["-L"]));
    let pubkey_path = write_pubkey(dir.path(), "key.pub", &public_key_line(&listed, "Ed25519"));
    let data_path = dir.path().join("data");
    std::fs::write(&data_path, b"hello").expect("write data");
    assert_eq!(daemon.run(&["lock", "personal"])["ok"], true);
    std::fs::write(&flag, b"").expect("create flag");

    assert!(!sign(&agent, &pubkey_path, &data_path).status.success());
    assert_eq!(
        count_lines(&unlocks),
        1,
        "the prompt was shown and cancelled"
    );
    assert!(!sign(&agent, &pubkey_path, &data_path).status.success());
    assert_eq!(
        count_lines(&unlocks),
        1,
        "no second prompt during the backoff"
    );
    assert_eq!(count_lines(&approvals), 0);
}

/// A config whose confirm prompt appends a line to `counter` on every
/// invocation (always answering `Allow`), with `[[database.ssh_key]]`
/// overriding `fingerprint`'s `confirm` setting.
fn config_with_override(
    db_path: &Path,
    counter: &Path,
    fingerprint: &str,
    confirm: &str,
) -> String {
    format!(
        "password_prompt = [\"/bin/sh\", \"-c\", \"printf {password}\"]\n\n\
         [ssh_agent]\n\
         confirm_prompt = [\"/bin/sh\", \"-c\", \"echo x >> '{counter}'; head -n1\"]\n\n\
         [[database]]\n\
         name = \"personal\"\n\
         path = \"{path}\"\n\
         serve_ssh_keys = true\n\n\
         [[database.ssh_key]]\n\
         fingerprint = \"{fingerprint}\"\n\
         confirm = \"{confirm}\"\n",
        password = common::PASSWORD,
        counter = counter.display(),
        path = db_path.display(),
    )
}

fn count_lines(path: &Path) -> usize {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .count()
}

/// `confirm = "always"` asks on every signature, forwarded or not — here,
/// three signatures with the same key and destination each raise their own
/// prompt (`docs/ssh-agent.md` § 6.7).
#[test]
fn confirm_always_prompts_every_signature() {
    let fingerprint = common::ssh_fixture_fingerprint("Ed25519");
    let counter_dir = tempfile::tempdir().expect("tempdir");
    let counter = counter_dir.path().join("prompts");
    let daemon = InProcessDaemon::start(&config_with_override(
        &common::ssh_db(),
        &counter,
        &fingerprint,
        "always",
    ));
    let agent = start_ssh_agent(&daemon);
    let dir = tempfile::tempdir().expect("tempdir");

    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    let listed = stdout(&ssh_add(&agent, ["-L"]));
    let pubkey_line = public_key_line(&listed, "Ed25519");
    let pubkey_path = write_pubkey(dir.path(), "key.pub", &pubkey_line);
    let data_path = dir.path().join("data");
    std::fs::write(&data_path, b"always").expect("write data");

    for i in 0..3 {
        assert!(
            sign(&agent, &pubkey_path, &data_path).status.success(),
            "sign {i} should succeed"
        );
    }
    assert_eq!(
        count_lines(&counter),
        3,
        "confirm = always should prompt on every signature"
    );
}

/// `confirm = "never"` never asks for local use — the confirm prompt here
/// would fail the test outright if it were ever invoked, so a successful
/// signature already proves it wasn't.
#[test]
fn confirm_never_never_prompts() {
    let fingerprint = common::ssh_fixture_fingerprint("Ed25519");
    let marker_dir = tempfile::tempdir().expect("tempdir");
    let marker = marker_dir.path().join("prompted");
    let daemon = InProcessDaemon::start(&format!(
        "password_prompt = [\"/bin/sh\", \"-c\", \"printf {password}\"]\n\n\
         [ssh_agent]\n\
         confirm_prompt = [\"/bin/sh\", \"-c\", \"touch '{marker}'; exit 1\"]\n\n\
         [[database]]\n\
         name = \"personal\"\n\
         path = \"{path}\"\n\
         serve_ssh_keys = true\n\n\
         [[database.ssh_key]]\n\
         fingerprint = \"{fingerprint}\"\n\
         confirm = \"never\"\n",
        password = common::PASSWORD,
        marker = marker.display(),
        path = common::ssh_db().display(),
    ));
    let agent = start_ssh_agent(&daemon);
    let dir = tempfile::tempdir().expect("tempdir");

    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    let listed = stdout(&ssh_add(&agent, ["-L"]));
    let pubkey_line = public_key_line(&listed, "Ed25519");
    let pubkey_path = write_pubkey(dir.path(), "key.pub", &pubkey_line);
    let data_path = dir.path().join("data");
    std::fs::write(&data_path, b"never").expect("write data");

    let signed = sign(&agent, &pubkey_path, &data_path);
    assert!(
        signed.status.success(),
        "confirm = never should sign without a prompt: {}",
        String::from_utf8_lossy(&signed.stderr)
    );
    assert!(
        !marker.exists(),
        "confirm = never must never run the confirm prompt"
    );
}

/// A lock drops every approval along with the key cache
/// (`docs/ssh-agent.md` § 6.9): re-unlocking the same database asks again,
/// rather than remembering the approval across the lock.
#[test]
fn locking_clears_approvals() {
    let fingerprint = common::ssh_fixture_fingerprint("Ed25519");
    let counter_dir = tempfile::tempdir().expect("tempdir");
    let counter = counter_dir.path().join("prompts");
    let daemon = InProcessDaemon::start(&config_with_override(
        &common::ssh_db(),
        &counter,
        &fingerprint,
        "once",
    ));
    let agent = start_ssh_agent(&daemon);
    let dir = tempfile::tempdir().expect("tempdir");

    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    let listed = stdout(&ssh_add(&agent, ["-L"]));
    let pubkey_line = public_key_line(&listed, "Ed25519");
    let pubkey_path = write_pubkey(dir.path(), "key.pub", &pubkey_line);
    let data_path = dir.path().join("data");
    std::fs::write(&data_path, b"before and after a lock").expect("write data");

    let sign_once = |label: &str| {
        assert!(
            sign(&agent, &pubkey_path, &data_path).status.success(),
            "{label} sign should succeed"
        );
    };

    sign_once("first");
    assert_eq!(count_lines(&counter), 1);

    assert_eq!(daemon.run(&["lock", "personal"])["ok"], true);
    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);

    sign_once("after re-unlock");
    assert_eq!(
        count_lines(&counter),
        2,
        "a lock should have dropped the earlier approval"
    );
}

/// A lock in flight kills an SSH confirm prompt exactly like it kills
/// `unlock`'s own: once the prompt is up (it touches a marker first),
/// `ssh-keygen -Y sign` fails quickly rather than waiting out the whole
/// (deliberately long) prompt.
#[test]
fn locking_kills_an_open_confirm_prompt() {
    let marker_dir = tempfile::tempdir().expect("tempdir");
    let marker = marker_dir.path().join("prompt-up");
    let daemon = InProcessDaemon::start(&format!(
        "password_prompt = [\"/bin/sh\", \"-c\", \"printf {password}\"]\n\n\
         [ssh_agent]\n\
         confirm_prompt = [\"/bin/sh\", \"-c\", \"touch '{marker}'; sleep 30; printf Allow\"]\n\n\
         [[database]]\n\
         name = \"personal\"\n\
         path = \"{path}\"\n\
         serve_ssh_keys = true\n",
        password = common::PASSWORD,
        marker = marker.display(),
        path = common::ssh_db().display(),
    ));
    let agent = start_ssh_agent(&daemon);
    let dir = tempfile::tempdir().expect("tempdir");

    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    let listed = stdout(&ssh_add(&agent, ["-L"]));
    let pubkey_line = public_key_line(&listed, "Ed25519");
    let pubkey_path = write_pubkey(dir.path(), "key.pub", &pubkey_line);
    let data_path = dir.path().join("data");
    std::fs::write(&data_path, b"interrupted").expect("write data");

    let socket = agent.socket.clone();
    let sign_thread = std::thread::spawn(move || {
        Command::new("ssh-keygen")
            .args(["-Y", "sign", "-f"])
            .arg(&pubkey_path)
            .args(["-n", "test"])
            .arg(&data_path)
            .env("SSH_AUTH_SOCK", socket)
            .output()
            .expect("failed to spawn ssh-keygen -Y sign")
    });

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !marker.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "the confirm prompt never came up"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let started = std::time::Instant::now();
    assert_eq!(daemon.run(&["lock", "personal"])["ok"], true);

    let sign = sign_thread.join().expect("sign thread panicked");
    assert!(
        !sign.status.success(),
        "a signature whose confirm prompt got killed by a lock must not succeed"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "the confirm prompt should have been killed by the lock, not run its full 30s"
    );
}

/// Raw agent-protocol driving, for cases the real OpenSSH tools can't
/// easily exercise: binding a connection to a specific (fake) destination
/// host key, and claiming `is_forwarding` — both without needing a real
/// `sshd`.
mod raw {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::Path;

    use signature::Signer;
    use ssh_key::encoding::Encode;
    use ssh_key::{Algorithm, PrivateKey};

    /// A deterministic, non-cryptographic stand-in for `OsRng` — these
    /// tests only need *a* valid keypair. It duplicates
    /// `src/ssh/testing.rs`'s, which is test-only code inside the
    /// library crate and so out of reach of an integration test.
    pub struct TestRng(pub u64);

    impl TestRng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
    }

    impl ssh_key::rand_core::TryRng for TestRng {
        type Error = std::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.next() as u32)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(self.next())
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in dst.chunks_mut(8) {
                chunk.copy_from_slice(&self.next().to_le_bytes()[..chunk.len()]);
            }
            Ok(())
        }
    }

    impl ssh_key::rand_core::TryCryptoRng for TestRng {}

    pub fn throwaway_key(seed: u64) -> PrivateKey {
        PrivateKey::random(&mut TestRng(seed), Algorithm::Ed25519).expect("key generation")
    }

    fn string(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + bytes.len());
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(bytes);
        out
    }

    /// `EXTENSION session-bind@openssh.com`, signed by `host`.
    pub fn session_bind(host: &PrivateKey, session_id: &[u8], is_forwarding: bool) -> Vec<u8> {
        let sig: ssh_key::Signature = host.try_sign(session_id).expect("sign session id");
        let mut message = vec![27u8];
        message.extend(string(b"session-bind@openssh.com"));
        message.extend(string(
            &host.public_key().to_bytes().expect("encode hostkey"),
        ));
        message.extend(string(session_id));
        message.extend(string(&sig.encode_vec().expect("encode signature")));
        message.push(u8::from(is_forwarding));
        message
    }

    /// `SIGN_REQUEST`, `data` already built (e.g. by [`login_data`]).
    pub fn sign_request(key_blob: &[u8], data: &[u8]) -> Vec<u8> {
        let mut message = vec![13u8];
        message.extend(string(key_blob));
        message.extend(string(data));
        message.extend_from_slice(&0u32.to_be_bytes());
        message
    }

    /// A well-formed SSH login signing request (`docs/ssh-agent.md` § 6.3),
    /// matching what OpenSSH's own `ssh` builds in `sign_and_send_pubkey`.
    pub fn login_data(session_id: &[u8], user: &str, pkalg: &str, key_blob: &[u8]) -> Vec<u8> {
        let mut data = string(session_id);
        data.push(50); // SSH2_MSG_USERAUTH_REQUEST
        data.extend(string(user.as_bytes()));
        data.extend(string(b"ssh-connection"));
        data.extend(string(b"publickey"));
        data.push(1); // sig-follows
        data.extend(string(pkalg.as_bytes()));
        data.extend(string(key_blob));
        data
    }

    /// A `publickey-hostbound-v00@openssh.com` login signing request naming
    /// `host`'s key, which a forwarded connection's login must be
    /// (`docs/ssh-agent.md` § 6.3).
    pub fn hostbound_login_data(
        session_id: &[u8],
        user: &str,
        pkalg: &str,
        key_blob: &[u8],
        host: &PrivateKey,
    ) -> Vec<u8> {
        let mut data = string(session_id);
        data.push(50); // SSH2_MSG_USERAUTH_REQUEST
        data.extend(string(user.as_bytes()));
        data.extend(string(b"ssh-connection"));
        data.extend(string(b"publickey-hostbound-v00@openssh.com"));
        data.push(1); // sig-follows
        data.extend(string(pkalg.as_bytes()));
        data.extend(string(key_blob));
        data.extend(string(
            &host.public_key().to_bytes().expect("encode hostkey"),
        ));
        data
    }

    /// A connection to the agent socket, for sending frames built above and
    /// reading back just the response's type byte — all these tests need.
    pub struct Connection(UnixStream);

    impl Connection {
        pub fn open(socket: &Path) -> Connection {
            Connection(UnixStream::connect(socket).expect("connect to ssh agent socket"))
        }

        /// Sends `message` framed, and returns the response's type byte
        /// (`6` = `SUCCESS`, `14` = `SIGN_RESPONSE`, `28` =
        /// `EXTENSION_FAILURE`, `5` = `FAILURE`).
        pub fn send(&mut self, message: &[u8]) -> u8 {
            self.0
                .write_all(&kpa::frontends::ssh_agent::wire::encode_frame(message))
                .expect("write request");
            let mut len_buf = [0u8; 4];
            self.0
                .read_exact(&mut len_buf)
                .expect("read response length");
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; len];
            self.0.read_exact(&mut body).expect("read response body");
            body[0]
        }
    }
}

/// A config whose confirm prompt counts its invocations, with no
/// per-key overrides — every served key keeps the default `confirm =
/// "once"`.
fn config_counting_prompts(db_path: &Path, counter: &Path) -> String {
    format!(
        "password_prompt = [\"/bin/sh\", \"-c\", \"printf {password}\"]\n\n\
         [ssh_agent]\n\
         confirm_prompt = [\"/bin/sh\", \"-c\", \"echo x >> '{counter}'; head -n1\"]\n\n\
         [[database]]\n\
         name = \"personal\"\n\
         path = \"{path}\"\n\
         serve_ssh_keys = true\n",
        password = common::PASSWORD,
        counter = counter.display(),
        path = db_path.display(),
    )
}

/// Both prompt programs get the data behind their message as JSON in
/// `KPA_PROMPT_DATA`: the password prompt about the database, the confirm
/// prompt about the key and what it signs (`docs/design.md`, "Configuration
/// and logging").
#[test]
fn the_prompt_programs_get_the_data_behind_their_message() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (unlock_data, confirm_data) = (dir.path().join("unlock"), dir.path().join("confirm"));
    let daemon = InProcessDaemon::start(&format!(
        "password_prompt = [\"/bin/sh\", \"-c\", \"printf %s \\\"$KPA_PROMPT_DATA\\\" > '{unlock_data}'; printf {password}\"]\n\n\
         [ssh_agent]\n\
         confirm_prompt = [\"/bin/sh\", \"-c\", \"printf %s \\\"$KPA_PROMPT_DATA\\\" > '{confirm_data}'; head -n1\"]\n\n\
         [[database]]\n\
         name = \"personal\"\n\
         path = \"{path}\"\n\
         serve_ssh_keys = true\n",
        unlock_data = unlock_data.display(),
        confirm_data = confirm_data.display(),
        password = common::PASSWORD,
        path = common::ssh_db().display(),
    ));
    let agent = start_ssh_agent(&daemon);

    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    let json = |path: &Path| -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(path).expect("the prompt ran"))
            .expect("JSON data")
    };
    assert_eq!(
        json(&unlock_data),
        serde_json::json!({"v": 1, "database": "personal"})
    );

    let listed = stdout(&ssh_add(&agent, ["-L"]));
    let pubkey = write_pubkey(dir.path(), "key.pub", &public_key_line(&listed, "Ed25519"));
    let data = dir.path().join("data");
    std::fs::write(&data, "hello").expect("write data");
    assert!(sign(&agent, &pubkey, &data).status.success());

    let confirm = json(&confirm_data);
    assert_eq!(confirm["database"], "personal");
    assert_eq!(confirm["key"]["name"], "Ed25519");
    assert_eq!(confirm["key"]["type"], "ssh-ed25519");
    assert!(
        confirm["key"]["fingerprint"]
            .as_str()
            .is_some_and(|f| f.starts_with("SHA256:"))
    );
    assert_eq!(confirm["purpose"], "sshsig");
    assert_eq!(confirm["namespace"], "test");
}

/// A login forwarded through several hosts gives the confirm prompt the whole
/// chain of them in `KPA_PROMPT_DATA`, in the order their bindings arrived,
/// the forwarding host first (`docs/design.md`, "Configuration and logging").
#[test]
fn the_confirm_prompt_gets_the_chain_of_forwarding_hosts() {
    use base64::Engine as _;
    use ssh_key::HashAlg;

    let dir = tempfile::tempdir().expect("tempdir");
    let confirm_data = dir.path().join("confirm");
    let daemon = InProcessDaemon::start(&format!(
        "password_prompt = [\"/bin/sh\", \"-c\", \"printf {password}\"]\n\n\
         [ssh_agent]\n\
         confirm_prompt = [\"/bin/sh\", \"-c\", \"printf %s \\\"$KPA_PROMPT_DATA\\\" > '{confirm_data}'; head -n1\"]\n\n\
         [[database]]\n\
         name = \"personal\"\n\
         path = \"{path}\"\n\
         serve_ssh_keys = true\n",
        confirm_data = confirm_data.display(),
        password = common::PASSWORD,
        path = common::ssh_db().display(),
    ));
    let agent = start_ssh_agent(&daemon);
    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    let listed = stdout(&ssh_add(&agent, ["-L"]));
    let key_blob = base64::engine::general_purpose::STANDARD
        .decode(
            public_key_line(&listed, "Ed25519")
                .split_whitespace()
                .nth(1)
                .expect("ssh-add -L line has a base64 field"),
        )
        .expect("valid base64 key blob");

    let hops = [
        raw::throwaway_key(3),
        raw::throwaway_key(4),
        raw::throwaway_key(5),
    ];
    let destination = raw::throwaway_key(6);
    let mut conn = raw::Connection::open(&agent.socket);
    for (n, hop) in hops.iter().enumerate() {
        let session = format!("hop-{n}");
        assert_eq!(
            conn.send(&raw::session_bind(hop, session.as_bytes(), true)),
            6
        );
    }
    assert_eq!(
        conn.send(&raw::session_bind(&destination, b"login", false)),
        6
    );
    let data = raw::hostbound_login_data(b"login", "alice", "ssh-ed25519", &key_blob, &destination);
    assert_eq!(conn.send(&raw::sign_request(&key_blob, &data)), 14);

    let confirm: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&confirm_data).expect("the prompt ran"))
            .expect("JSON data");
    let fingerprint =
        |key: &ssh_key::PrivateKey| key.public_key().fingerprint(HashAlg::Sha256).to_string();
    assert_eq!(confirm["v"], 1);
    assert_eq!(
        confirm["forwarding_chain"],
        serde_json::json!([
            {"fingerprint": fingerprint(&hops[0])},
            {"fingerprint": fingerprint(&hops[1])},
            {"fingerprint": fingerprint(&hops[2])},
        ])
    );
    assert_eq!(confirm["forwarding_host"], confirm["forwarding_chain"][0]);
    assert_eq!(
        confirm["destination"],
        serde_json::json!({"fingerprint": fingerprint(&destination)})
    );
}

/// A local, bound connection's first signature for a destination prompts;
/// a second signature to that *same* destination, over the same
/// connection, doesn't; a *different* destination — a fresh connection
/// bound to a different host key — prompts again
/// (`docs/ssh-agent.md` § 6.7).
#[test]
fn a_different_destination_prompts_again_but_the_same_one_does_not() {
    use base64::Engine as _;

    let counter_dir = tempfile::tempdir().expect("tempdir");
    let counter = counter_dir.path().join("prompts");
    let daemon = InProcessDaemon::start(&config_counting_prompts(&common::ssh_db(), &counter));
    let agent = start_ssh_agent(&daemon);

    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    let listed = stdout(&ssh_add(&agent, ["-L"]));
    let pubkey_line = public_key_line(&listed, "Ed25519");
    let key_blob = base64::engine::general_purpose::STANDARD
        .decode(
            pubkey_line
                .split_whitespace()
                .nth(1)
                .expect("ssh-add -L line has a base64 field"),
        )
        .expect("valid base64 key blob");

    let host_a = raw::throwaway_key(1);
    let host_b = raw::throwaway_key(2);

    // First destination: binds, then signs twice over the same connection.
    let mut conn_a = raw::Connection::open(&agent.socket);
    assert_eq!(
        conn_a.send(&raw::session_bind(&host_a, b"session-a", false)),
        6
    );
    let data_a = raw::login_data(b"session-a", "alice", "ssh-ed25519", &key_blob);
    assert_eq!(conn_a.send(&raw::sign_request(&key_blob, &data_a)), 14);
    assert_eq!(
        count_lines(&counter),
        1,
        "the first signature should prompt"
    );
    assert_eq!(conn_a.send(&raw::sign_request(&key_blob, &data_a)), 14);
    assert_eq!(
        count_lines(&counter),
        1,
        "a second signature to the same destination must not prompt again"
    );

    // A different destination: a new connection, bound to a different host
    // key, must prompt again even though the key itself is the same.
    let mut conn_b = raw::Connection::open(&agent.socket);
    assert_eq!(
        conn_b.send(&raw::session_bind(&host_b, b"session-b", false)),
        6
    );
    let data_b = raw::login_data(b"session-b", "alice", "ssh-ed25519", &key_blob);
    assert_eq!(conn_b.send(&raw::sign_request(&key_blob, &data_b)), 14);
    assert_eq!(
        count_lines(&counter),
        2,
        "a different destination must prompt again"
    );
}

/// Forwarded signatures are refused: every `SIGN_REQUEST` over a forwarded
/// connection gets `FAILURE` (`docs/ssh-agent.md` § 6.3), even a
/// well-formed, approvable login.
#[test]
fn forwarded_signatures_are_refused() {
    use base64::Engine as _;

    let daemon = InProcessDaemon::start(&config(&common::ssh_db()));
    let agent = start_ssh_agent(&daemon);

    assert_eq!(daemon.run(&["unlock", "personal"])["ok"], true);
    let listed = stdout(&ssh_add(&agent, ["-L"]));
    let pubkey_line = public_key_line(&listed, "Ed25519");
    let key_blob = base64::engine::general_purpose::STANDARD
        .decode(
            pubkey_line
                .split_whitespace()
                .nth(1)
                .expect("ssh-add -L line has a base64 field"),
        )
        .expect("valid base64 key blob");

    let forwarding_host = raw::throwaway_key(3);
    let mut conn = raw::Connection::open(&agent.socket);
    assert_eq!(
        conn.send(&raw::session_bind(&forwarding_host, b"fwd-session", true)),
        6
    );
    let data = raw::login_data(b"fwd-session", "alice", "ssh-ed25519", &key_blob);
    assert_eq!(
        conn.send(&raw::sign_request(&key_blob, &data)),
        5,
        "a forwarded signature must be refused (FAILURE), not signed"
    );
}

/// Pending requests and their approval (`docs/ssh-agent.md` § 6.8): a
/// request from outside the desktop is refused and pending, `ssh_approve`
/// (`kpa ssh approve <id>`) approves it by its id, and the retry signs.
mod pending {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Output};

    use serde_json::{Value, json};

    use super::{InProcessDaemon, SshAgent, config, sign, start_ssh_agent, stdout, write_pubkey};
    use crate::common;

    /// A daemon whose every connection comes from outside the desktop, with
    /// `personal` unlocked at the desk, as the tray's menu does: a request
    /// from outside the desktop can't unlock it on screen.
    fn outside_daemon() -> InProcessDaemon {
        let config = kpa::config::Config::parse(&config(&common::ssh_db())).expect("valid config");
        let daemon = InProcessDaemon::with_requester_on(config, false);
        daemon.unlock("personal");
        daemon
    }

    fn request(daemon: &InProcessDaemon, request: &Value) -> Value {
        let mut stream = UnixStream::connect(&daemon.socket).expect("connect");
        writeln!(stream, "{request}").expect("write");
        let mut reply = String::new();
        BufReader::new(stream).read_line(&mut reply).expect("read");
        serde_json::from_str(&reply).expect("a JSON reply")
    }

    fn ed25519_pubkey(agent: &SshAgent, dir: &std::path::Path) -> std::path::PathBuf {
        let listed = stdout(&super::ssh_add(agent, ["-L"]));
        let line = listed
            .lines()
            .find(|line| super::comment(line).starts_with("Ed25519"))
            .unwrap_or_else(|| panic!("no Ed25519 identity in {listed:?}"));
        let key_only = line
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        write_pubkey(dir, "key.pub", &key_only)
    }

    /// `kpa <args>` against `daemon`, its text output as it is.
    fn kpa(daemon: &InProcessDaemon, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_kpa"))
            .arg("--socket")
            .arg(&daemon.socket)
            .args(args)
            .output()
            .expect("failed to run kpa")
    }

    /// The id in the first row of `kpa ssh pending`'s table.
    fn first_id(pending: &str) -> String {
        pending
            .lines()
            .nth(1)
            .and_then(|row| row.split_whitespace().next())
            .unwrap_or_else(|| panic!("no request listed in {pending:?}"))
            .to_string()
    }

    fn pending(daemon: &InProcessDaemon) -> Vec<Value> {
        let listed = request(daemon, &json!({"v": 3, "op": "ssh_pending"}));
        assert_eq!(listed["ok"], true, "{listed}");
        listed["pending"].as_array().expect("a list").clone()
    }

    #[test]
    fn a_refused_request_is_listed_approved_by_its_id_and_the_retry_signs() {
        let daemon = outside_daemon();
        let agent = start_ssh_agent(&daemon);
        let dir = tempfile::tempdir().expect("tempdir");
        let pubkey = ed25519_pubkey(&agent, dir.path());
        let data = dir.path().join("data");
        std::fs::write(&data, b"approve me").expect("write data");

        assert!(!sign(&agent, &pubkey, &data).status.success());
        let listed = pending(&daemon);
        assert_eq!(listed.len(), 1, "{listed:?}");
        let key = &listed[0]["scope"]["key"];
        assert_eq!(key["db"], "personal");
        assert_eq!(key["name"], "Ed25519");
        assert_eq!(listed[0]["remember"], true);
        assert_eq!(listed[0]["request"]["purpose"], "sshsig");
        assert_eq!(listed[0]["request"]["namespace"], "test");
        // Where the OS names the requester's command (not macOS yet).
        if cfg!(target_os = "linux") {
            assert!(listed[0]["request"]["command"].is_string(), "{listed:?}");
        }
        // The key is the object `ssh_keys` reports for it.
        let reported = request(&daemon, &json!({"v": 3, "op": "ssh_keys"}));
        let reported = reported["keys"]
            .as_array()
            .expect("a list")
            .iter()
            .find(|reported| reported["fingerprint"] == key["fingerprint"])
            .expect("the key is reported");
        assert_eq!(reported, key);

        let id = listed[0]["id"].clone();
        let approved = request(&daemon, &json!({"v": 3, "op": "ssh_approve", "id": id}));
        assert_eq!(approved["ok"], true, "{approved}");
        assert!(pending(&daemon).is_empty());

        let signed = sign(&agent, &pubkey, &data);
        assert!(
            signed.status.success(),
            "{}",
            String::from_utf8_lossy(&signed.stderr)
        );
    }

    /// Without an approval the retry is still refused, and the repeated
    /// request is the one pending request, with the same id.
    #[test]
    fn an_unapproved_request_stays_pending_and_refused() {
        let daemon = outside_daemon();
        let agent = start_ssh_agent(&daemon);
        let dir = tempfile::tempdir().expect("tempdir");
        let pubkey = ed25519_pubkey(&agent, dir.path());
        let data = dir.path().join("data");
        std::fs::write(&data, b"leave me").expect("write data");

        assert!(!sign(&agent, &pubkey, &data).status.success());
        let first = pending(&daemon);
        assert!(!sign(&agent, &pubkey, &data).status.success());
        let second = pending(&daemon);

        assert_eq!(second.len(), 1, "{second:?}");
        assert_eq!(first[0]["id"], second[0]["id"]);
    }

    #[test]
    fn approving_what_is_not_pending_is_an_error() {
        let daemon = outside_daemon();

        let none = request(
            &daemon,
            &json!({"v": 3, "op": "ssh_approve", "id": "00000000-0000-4000-8000-000000000000"}),
        );
        assert_eq!(none["error"], "not_pending");
        let malformed = request(
            &daemon,
            &json!({"v": 3, "op": "ssh_approve", "id": "not an id"}),
        );
        assert_eq!(malformed["error"], "malformed_request");
    }

    /// The commands do what the requests do: `kpa ssh pending` lists the
    /// refused request with its id, `kpa ssh approve <id>` approves it, and
    /// the retry signs.
    #[test]
    fn kpa_lists_a_refused_request_and_approves_it_by_its_id() {
        let daemon = outside_daemon();
        let agent = start_ssh_agent(&daemon);
        let dir = tempfile::tempdir().expect("tempdir");
        let pubkey = ed25519_pubkey(&agent, dir.path());
        let data = dir.path().join("data");
        std::fs::write(&data, b"approve me").expect("write data");
        assert!(!sign(&agent, &pubkey, &data).status.success());

        let listed = kpa(&daemon, &["ssh", "pending"]);
        assert!(listed.status.success());
        let listed = stdout(&listed);
        let row = listed.lines().nth(1).expect("one request listed");
        for cell in ["Ed25519", "personal", "sign (\"test\")"] {
            assert!(row.contains(cell), "{listed}");
        }
        assert!(listed.contains("kpa ssh approve <id>"), "{listed}");

        let id = first_id(&listed);
        let approved = kpa(&daemon, &["ssh", "approve", &id]);
        assert!(approved.status.success());
        assert_eq!(
            stdout(&approved),
            format!("Approved {id}. Retry the command that was refused.\n")
        );
        assert!(sign(&agent, &pubkey, &data).status.success());
        assert_eq!(
            stdout(&kpa(&daemon, &["ssh", "pending"])),
            "No SSH request is pending.\n"
        );
    }

    /// `--json` is the daemon's line for both commands, and the exit status
    /// follows its `ok`.
    #[test]
    fn json_is_the_daemons_response_line() {
        let daemon = outside_daemon();
        let agent = start_ssh_agent(&daemon);
        let dir = tempfile::tempdir().expect("tempdir");
        let pubkey = ed25519_pubkey(&agent, dir.path());
        let data = dir.path().join("data");
        std::fs::write(&data, b"json").expect("write data");
        assert!(!sign(&agent, &pubkey, &data).status.success());

        let listed = kpa(&daemon, &["--json", "ssh", "pending"]);
        let line: Value = serde_json::from_str(&stdout(&listed)).expect("a JSON line");
        assert_eq!(line["ok"], true, "{line}");
        let id = line["pending"][0]["id"]
            .as_str()
            .expect("an id")
            .to_string();

        let approved = kpa(&daemon, &["--json", "ssh", "approve", &id]);
        assert!(approved.status.success());
        let line: Value = serde_json::from_str(&stdout(&approved)).expect("a JSON line");
        assert_eq!(line["ok"], true, "{line}");

        let again = kpa(&daemon, &["--json", "ssh", "approve", &id]);
        assert!(!again.status.success());
        let line: Value = serde_json::from_str(&stdout(&again)).expect("a JSON line");
        assert_eq!(line["error"], "not_pending");
    }

    #[test]
    fn approving_what_is_not_pending_is_a_sentence() {
        let daemon = outside_daemon();
        let id = "00000000-0000-4000-8000-000000000000";

        let approve = kpa(&daemon, &["ssh", "approve", id]);
        assert!(!approve.status.success());
        let stderr = String::from_utf8_lossy(&approve.stderr);
        assert!(stderr.contains("no such request is pending"), "{stderr}");
        assert!(
            !kpa(&daemon, &["ssh", "approve", "not an id"])
                .status
                .success()
        );
    }

    /// A requester outside the desktop is told what to run in the key's
    /// comment, until the key is approved.
    #[test]
    fn the_key_comment_names_the_remedy_until_the_key_is_approved() {
        let daemon = outside_daemon();
        let agent = start_ssh_agent(&daemon);
        let dir = tempfile::tempdir().expect("tempdir");
        let pubkey = ed25519_pubkey(&agent, dir.path());
        let data = dir.path().join("data");
        std::fs::write(&data, b"approve me").expect("write data");
        let comment = |agent: &SshAgent| {
            let listed = stdout(&super::ssh_add(agent, ["-L"]));
            listed
                .lines()
                .map(super::comment)
                .find(|comment| comment.starts_with("Ed25519"))
                .unwrap_or_else(|| panic!("no Ed25519 identity in {listed:?}"))
                .to_string()
        };

        assert_eq!(comment(&agent), "Ed25519 (needs approval: kpa ssh pending)");
        assert!(!sign(&agent, &pubkey, &data).status.success());
        let id = first_id(&stdout(&kpa(&daemon, &["ssh", "pending"])));
        assert!(kpa(&daemon, &["ssh", "approve", &id]).status.success());
        assert_eq!(comment(&agent), "Ed25519");
    }
}
