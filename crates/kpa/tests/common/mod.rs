//! Shared test fixture setup.
//!
//! `mod.rs` under `tests/common/` (rather than `tests/common.rs`) so cargo
//! doesn't treat this as its own standalone test binary — it's a helper
//! module, imported by the actual test files.
//!
//! Cargo compiles this module once per integration-test binary, so a
//! helper only some binaries call (e.g. `tests/control.rs` doesn't need
//! `keyfile_db`) shows up as dead code in the others. The allow is for that
//! structural fact, not for genuinely unused fixtures.
#![allow(dead_code)]

use std::io::{Read as _, Seek as _};
use std::os::fd::AsFd as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, Once};

pub mod passkeys;

/// Where `kpa` and the host find the per-user runtime directory (the sockets'
/// directory) for a process given `home`: `home` itself where
/// `$XDG_RUNTIME_DIR` says (Linux), and `home/Library/Application Support`
/// where only `$HOME` does (macOS). Made if missing.
pub fn runtime_dir(home: &Path) -> PathBuf {
    let dir = if cfg!(target_os = "macos") {
        home.join("Library/Application Support")
    } else {
        home.to_path_buf()
    };
    std::fs::create_dir_all(&dir).expect("the runtime directory");
    dir
}

/// Points `command`'s per-user locations at `home` ([`runtime_dir`]).
pub fn set_home(command: &mut Command, home: &Path) {
    if cfg!(target_os = "macos") {
        command.env("HOME", home);
    } else {
        command.env("XDG_RUNTIME_DIR", home);
    }
}

/// Leaves `command` with no per-user runtime directory.
pub fn unset_home(command: &mut Command) {
    if cfg!(target_os = "macos") {
        command.env_remove("HOME");
    } else {
        command.env_remove("XDG_RUNTIME_DIR");
    }
}

static FIXTURES_INIT: Once = Once::new();

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Build the fixtures (via `tests/fixture.sh`) on first use, once per test
/// binary process. `fixture.sh` itself is idempotent (skips work if the
/// files already exist). `Once` only dedupes calls within this one process
/// — cargo runs test binaries as separate parallel processes, so it does
/// not protect against two of them racing to create the same directory.
/// Latent today because only one binary uses these fixtures.
fn ensure_fixtures() -> PathBuf {
    let dir = fixtures_dir();
    FIXTURES_INIT.call_once(|| {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixture.sh");
        let status = Command::new("sh")
            .arg(&script)
            .arg(&dir)
            .status()
            .expect("failed to spawn tests/fixture.sh — is `sh` on PATH?");
        assert!(
            status.success(),
            "tests/fixture.sh exited with {status}; is keepassxc-cli on PATH?"
        );
    });
    dir
}

/// The password every fixture in the password-only database was created
/// with (`tests/fixture.sh`).
pub const PASSWORD: &str = "testpass123";

pub fn password_db() -> PathBuf {
    ensure_fixtures().join("fixture.kdbx")
}

pub fn keyfile_db() -> PathBuf {
    ensure_fixtures().join("fixture-kf.kdbx")
}

pub fn keyfile() -> PathBuf {
    ensure_fixtures().join("fixture-kf.keyx")
}

/// A genuine KDBX4 database (built with pykeepass — keepassxc-cli's
/// `db-create` has no way to request KDBX4, see `tests/fixture.sh`).
pub fn kdbx4_db() -> PathBuf {
    ensure_fixtures().join("fixture-kdbx4.kdbx")
}

/// A database whose entry text is full of characters a terminal acts on
/// (`tests/fixture.sh`).
pub fn hostile_db() -> PathBuf {
    ensure_fixtures().join("fixture-hostile.kdbx")
}

/// A database for `copy`'s custom-field, collision, and `totp` cases
/// (`tests/fixture.sh`): entry `"Example"` has a custom `api-key` field, a
/// custom `PASSWORD` field colliding with the built-in, and a valid `otp`
/// field; `"NoOtp"` has none; `"BadOtp"`'s `otp` field doesn't parse.
pub fn fields_db() -> PathBuf {
    ensure_fixtures().join("fixture-fields.kdbx")
}

/// A database for `ssh::keys` (`tests/fixture.sh`): entries `"Ed25519"`,
/// `"Ecdsa"` and `"Rsa"` each hold one OpenSSH private-key attachment;
/// `"Pem"` holds a PEM-format key that must be skipped; `"Historical"`'s
/// key is reachable only through its history, and `"Recycled"`'s only
/// through the recycle bin — both must be invisible to a scan. `"Encrypted"`
/// holds a passphrase-protected key, which a scan skips.
pub fn ssh_db() -> PathBuf {
    ensure_fixtures().join("fixture-ssh.kdbx")
}

/// A KDBX3 database for `ssh::keys` (`tests/fixture.sh`): entry `"EntryA"`
/// holds an Ed25519 key as `id_ed25519` and `"EntryB"` an ECDSA key as
/// `id_ecdsa`, both pooled in the file's metadata.
pub fn ssh_kdbx3_db() -> PathBuf {
    ensure_fixtures().join("fixture-ssh-kdbx3.kdbx")
}

/// A database for `kpa passkeys` (`tests/fixture.sh`): entries `"GitHub"`
/// (ES256, on a login with a password and a TOTP seed), `"Git host"` (EdDSA),
/// `"Mail"` (RS256, in an older client's attribute names, its key not marked
/// protected) and `"Hidden site"`
/// (ES256, its site id protected) hold passkeys that are served; `"Old
/// forum"` (an ECDSA P-384 key), `"Tiny"` (an RSA key of 1024 bits) and
/// `"Router"` (a site id that is an IP address) hold passkeys that are
/// skipped; `"Historical"`'s is reachable only through its history, and
/// `"Recycled"`'s only through the recycle bin, so neither is seen.
pub fn passkeys_db() -> PathBuf {
    ensure_fixtures().join("fixture-passkeys.kdbx")
}

/// A database for `list`'s `icon` and `icons` (`tests/fixture.sh`): entries
/// `"Plain"` (no icon), `"Default key"` (standard 0), `"Standard"` (5),
/// `"Custom"` and `"Shared"` (one valid PNG), and `"Dangling"` (a custom icon
/// the database lacks, over standard 7) are named; `"Svg"`, `"Wide"` (300 by
/// 300) and `"Heavy"` (over 64 KiB) hold custom icons that fail the checks;
/// `"Hidden title"` and `"Hidden url"` have a protected title or URL.
pub fn icons_db() -> PathBuf {
    ensure_fixtures().join("fixture-icons.kdbx")
}

/// A database for the order of an entry's elements (`tests/fixture.sh`): entry
/// `"Bank"` stands as pykeepass writes one that was edited, its `<History>`
/// before its strings, and `"Next"` follows it. In the first database every
/// string of `"Bank"` was set again, in the second only its password.
pub fn order_all_db() -> PathBuf {
    ensure_fixtures().join("fixture-order-all.kdbx")
}

/// See [`order_all_db`].
pub fn order_one_db() -> PathBuf {
    ensure_fixtures().join("fixture-order-one.kdbx")
}

/// A `Databases` holding the one fixture at `path`, named `"fixture"`,
/// unlocked with the fixtures' password.
pub fn unlocked_fixture(path: &Path) -> kpa_core::databases::Databases {
    let databases = kpa_core::databases::Databases::new(kpa_core::databases::Settings {
        databases: vec![
            kpa::config::DatabaseConfig {
                name: "fixture".to_string(),
                path: path.to_path_buf(),
                keyfile: None,
                serve_ssh_keys: true,
                serve_passkeys: false,
                autofill_passkeys: false,
                quick_unlock_ttl: None,
                serve_logins: true,
                ssh_keys: Vec::new(),
                passkeys: Vec::new(),
            }
            .settings(),
        ],
        idle_timeout: std::time::Duration::from_secs(3600),
    });
    let password = zeroize::Zeroizing::new(PASSWORD.to_string());
    match databases.begin_unlock("fixture") {
        Ok(kpa_core::databases::Begin::Started(unlocking)) => {
            unlocking.finish(Some(&password)).expect("fixture unlocks");
        }
        _ => panic!("expected to start an unlock of the fixture"),
    }
    databases
}

/// The fingerprint of `ssh_db()`'s entry named `title` (`"Ed25519"`,
/// `"Ecdsa"` or `"Rsa"`), for building a `[[database.ssh_key]]` override
/// before a daemon that serves it has started: a fresh fixture has
/// different keys every run.
///
/// The unlock logs `unlocked "fixture"` to the process's stderr, so it runs
/// under a capture turn: a test in another thread that is capturing stderr
/// at the same moment doesn't find that line in its log.
pub fn ssh_fixture_fingerprint(title: &str) -> String {
    let mut fingerprint = String::new();
    capture_stderr(|| {
        let db = unlocked_fixture(&ssh_db());
        fingerprint = kpa::ssh::keys::scan(&db.open("fixture").expect("unlocked"))
            .found
            .into_iter()
            .find(|key| key.entry_title.as_deref() == Some(title))
            .unwrap_or_else(|| panic!("no {title:?} key found in the ssh fixture"))
            .fingerprint
            .to_string();
    });
    fingerprint
}

/// A config whose one database is `db_path` under the name `"personal"`,
/// and whose `password_prompt` runs `prompt_script` under `sh -c`, standing in for a
/// real dmenu-style prompt.
pub fn config_toml(prompt_script: &str, db_path: &str) -> String {
    format!(
        "password_prompt = [\"/bin/sh\", \"-c\", \"{prompt_script}\"]\n\n\
         [[database]]\n\
         name = \"personal\"\n\
         path = \"{db_path}\"\n",
    )
}

/// Runs `kpa --socket <socket> --json <args>` with the real binary and
/// parses its printed response line. Read as plain JSON on purpose: these
/// tests check what goes over the wire, literally, rather than what a typed
/// client makes of it.
pub fn run_cli(socket: &Path, args: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_kpa"))
        .arg("--socket")
        .arg(socket)
        .arg("--json")
        .args(args)
        .output()
        .expect("failed to spawn kpa client");
    let text = String::from_utf8(output.stdout).expect("client stdout is not valid UTF-8");
    serde_json::from_str(text.trim())
        .unwrap_or_else(|err| panic!("could not decode response {text:?}: {err}"))
}

/// Where a peer on the desktop runs, or one in a system service when not
/// `on_desktop`.
pub fn origin_on(on_desktop: bool) -> kpa::authn::Origin {
    if on_desktop {
        kpa::authn::Origin::desktop()
    } else {
        kpa::authn::Origin::outside()
    }
}

/// The daemon, run on threads of the test process rather than as a
/// spawned `kpa serve`, built by `kpa::daemon` and driven with the real
/// `kpa` CLI over its socket.
///
/// Every connection counts as coming from the desktop by default
/// (`authn::assume_origin`; `with_requester_on` overrides it), so `unlock`
/// raises the configured prompt wherever the tests run: a test runner is
/// rarely in the display session. No logind watch runs unless a test asks
/// for one (`on_bus`), so nothing publishes the display session's state on
/// its own: the other constructors seed it as an active, unlocked display session,
/// standing in for logind the same way `authn::assume_origin` stands in
/// for where the peer runs, so `copy` passes its gate. A test about the gate
/// itself (a requester outside the desktop, or a locked, inactive or absent
/// display session) sets it through `display`. The daemon's threads run
/// until the test binary exits.
///
/// What this doesn't cover, and the tests on the spawned binary do:
/// `kpa serve`'s argument and config-file handling and its startup
/// (`PR_SET_DUMPABLE`), and logging to a stderr of its own.
pub struct InProcessDaemon {
    pub socket: PathBuf,
    /// Where its connections are taken to run, on this socket and on an
    /// agent socket a test starts (`kpa::authn::assume_origin`).
    pub origin: kpa::authn::Origin,
    /// What serves the sockets: a test that wants the SSH agent's starts it
    /// with `serve_agent`.
    pub daemon: Arc<kpa::daemon::Daemon>,
    pub databases: Arc<kpa_core::databases::Databases>,
    /// The display session as the daemon's front ends read it. Written by
    /// the test, or by the logind watch of `on_bus` (then `None`).
    pub display: Option<Arc<kpa::display_session::DisplayWriter>>,
    /// The daemon's file locations: its SSH key cache lives under its own
    /// tempdir, so a test never touches the real one.
    pub paths: kpa::paths::Paths,
    /// The one `known_hosts` file the daemon reads, in its own tempdir
    /// rather than the user's and the system's.
    pub known_hosts: PathBuf,
    _dir: tempfile::TempDir,
}

/// The sleep hold's place in a daemon with no logind watch.
struct NoSleepHold;

impl kpa_core::databases::Observer for NoSleepHold {}

impl InProcessDaemon {
    /// Starts a daemon on `config`, TOML as in a config file.
    pub fn start(config: &str) -> InProcessDaemon {
        InProcessDaemon::with_config(kpa::config::Config::parse(config).expect("valid config"))
    }

    pub fn with_config(config: kpa::config::Config) -> InProcessDaemon {
        InProcessDaemon::with_requester_on(config, true)
    }

    /// Like `with_config`, but every connection runs on the desktop only if
    /// `on_desktop`: for copy-gating tests that need a requester outside it.
    pub fn with_requester_on(config: kpa::config::Config, on_desktop: bool) -> InProcessDaemon {
        let (writer, display) = kpa::display_session::channel();
        writer.set(kpa::display_session::DisplaySession::Unlocked {
            id: "test".into(),
            active: true,
        });
        InProcessDaemon::build(
            config,
            origin_on(on_desktop),
            Some(writer),
            display,
            Arc::new(NoSleepHold),
            None,
        )
    }

    /// A daemon whose auto-lock events come from a message bus at `address`
    /// (a private bus a test runs a mock logind on), and whose display
    /// session is whatever that bus reports; its connections run on the
    /// desktop.
    #[cfg(target_os = "linux")]
    pub fn on_bus(config: kpa::config::Config, address: &str) -> InProcessDaemon {
        let (writer, display) = kpa::display_session::channel();
        let (sleep_hold, auto_lock) = kpa::frontends::auto_lock::start(
            writer,
            std::sync::Arc::new(kpa::notify::Notifier::off()),
        );
        let auto_lock = auto_lock.watching(kpa::frontends::auto_lock::Source::at(address));
        InProcessDaemon::build(
            config,
            origin_on(true),
            None,
            display,
            Arc::new(sleep_hold),
            Some(auto_lock),
        )
    }

    fn build(
        mut config: kpa::config::Config,
        origin: kpa::authn::Origin,
        writer: Option<kpa::display_session::DisplayWriter>,
        display: kpa::display_session::DisplayHandle,
        sleep_hold: Arc<dyn kpa_core::databases::Observer>,
        auto_lock: Option<kpa::frontends::auto_lock::AutoLock>,
    ) -> InProcessDaemon {
        let dir = tempfile::tempdir().expect("failed to create tempdir");
        let socket = dir.path().join("sock");
        let paths = kpa::paths::Paths {
            cache_dir: Some(dir.path().join("cache")),
            ..kpa::paths::Paths::default()
        };
        let known_hosts = dir.path().join("known_hosts");
        config.ssh_agent.known_hosts = vec![known_hosts.clone()];
        let idle_timeout = config.idle_timeout;
        // A test never posts a real notification.
        let backends =
            kpa::daemon::Backends::real(&config, std::sync::Arc::new(kpa::notify::Notifier::off()));
        // No tray is run: there is no session bus to show one on.
        let daemon = kpa::daemon::build(config, paths.clone(), backends, display, sleep_hold);
        let daemon = Arc::new(daemon);
        let databases = Arc::clone(&daemon.databases);
        match auto_lock {
            Some(auto_lock) => {
                let databases = Arc::clone(&databases);
                std::thread::spawn(move || auto_lock.run(databases, idle_timeout));
            }
            // No logind watch, so no idle tick either: this one stands in for
            // `auto_lock`'s, at the same rate.
            None => {
                let databases = Arc::clone(&databases);
                let tick = (idle_timeout / 10).clamp(
                    std::time::Duration::from_millis(10),
                    std::time::Duration::from_secs(1),
                );
                std::thread::spawn(move || {
                    loop {
                        std::thread::sleep(tick);
                        databases.expire_idle(kpa_core::clock::Moment::now());
                    }
                });
            }
        }
        kpa::authn::assume_origin(&socket, origin.clone());
        // Not `socket::bind_socket`: it sets the process-wide umask for the
        // bind, and a directory another test thread created meanwhile
        // would come out without its search bit.
        let listener =
            std::os::unix::net::UnixListener::bind(&socket).expect("failed to bind socket");
        let serving = Arc::clone(&daemon);
        std::thread::spawn(move || serving.serve_control(listener));
        InProcessDaemon {
            socket,
            origin,
            daemon,
            databases,
            display: writer.map(Arc::new),
            paths,
            known_hosts,
            _dir: dir,
        }
    }

    /// Unlocks `name` with the fixtures' password, as an unlock at the desk
    /// would.
    pub fn unlock(&self, name: &str) {
        let password = zeroize::Zeroizing::new(PASSWORD.to_string());
        match self.databases.begin_unlock(name) {
            Ok(kpa_core::databases::Begin::Started(unlocking)) => {
                unlocking.finish(Some(&password)).expect("unlock");
            }
            _ => panic!("expected to start an unlock of {name}"),
        }
    }

    /// Sets the display session the daemon's front ends read.
    pub fn set_display(&self, session: kpa::display_session::DisplaySession) {
        self.display
            .as_ref()
            .expect("the logind watch writes this daemon's display session")
            .set(session);
    }

    pub fn run(&self, args: &[&str]) -> serde_json::Value {
        run_cli(&self.socket, args)
    }
}

/// The running SSH agent socket for a `daemon`, in its own
/// tempdir. The key cache is the daemon's own, under its tempdir
/// (`InProcessDaemon::paths`), never this process's real
/// `$XDG_CACHE_HOME`.
pub struct SshAgent {
    pub socket: PathBuf,
    _socket_dir: tempfile::TempDir,
}

pub fn start_ssh_agent(daemon: &InProcessDaemon) -> SshAgent {
    let socket_dir = tempfile::tempdir().expect("tempdir");
    let socket = socket_dir.path().join("agent.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind ssh agent socket");
    kpa::authn::assume_origin(&socket, daemon.origin.clone());
    let serving = std::sync::Arc::clone(&daemon.daemon);
    std::thread::spawn(move || serving.serve_agent(listener));
    SshAgent {
        socket,
        _socket_dir: socket_dir,
    }
}

/// The running browser socket for a `daemon`, in its own tempdir.
pub struct BrowserSocket {
    pub path: PathBuf,
    _dir: tempfile::TempDir,
}

pub fn start_browser(daemon: &InProcessDaemon) -> BrowserSocket {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("browser.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind browser socket");
    kpa::authn::assume_origin(&path, daemon.origin.clone());
    let serving = Arc::clone(&daemon.daemon);
    std::thread::spawn(move || serving.serve_browser(listener));
    BrowserSocket { path, _dir: dir }
}

/// One entry of a database written by [`write_login_db`].
pub struct LoginEntry<'a> {
    pub title: &'a str,
    pub fields: &'a [(&'a str, &'a str)],
}

/// Writes a real database to `path` that [`PASSWORD`] opens, holding `entries`
/// with the string fields they name. Its key derivation is one round, so
/// unlocking it is quick.
pub fn write_login_db(path: &Path, entries: &[LoginEntry<'_>]) {
    let mut db = keepass::Database::new();
    {
        let mut root = db.root_mut();
        for entry in entries {
            let mut added = root.add_entry();
            added.set_unprotected(keepass::db::fields::TITLE, entry.title);
            for (key, value) in entry.fields {
                added.set_unprotected(*key, *value);
            }
        }
    }
    db.config.kdf_config = keepass::config::KdfConfig::Aes { rounds: 1 };
    let mut file = std::fs::File::create(path).expect("create the database file");
    db.save(
        &mut file,
        keepass::DatabaseKey::new().with_password(PASSWORD),
    )
    .expect("save the database");
}

/// The display session a `kpa serve` started by a test has, whatever the test
/// environment says. On macOS it has one exactly when the test runs in a login
/// session (an audit session with graphic access), and it is locked while the
/// screen is locked or the session is off the console. A Linux test makes
/// the daemon's display session absent through the environment instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeDisplay {
    /// No display session: a request can't be asked on screen or let in.
    None,
    /// A display session whose screen is unlocked and in front.
    Unlocked,
    /// A display session that is locked or off the console. A daemon treats
    /// it as it does none: nothing is asked on screen and no secret goes
    /// out.
    Locked,
}

/// The display session a daemon started now would have.
pub fn serve_display() -> ServeDisplay {
    #[cfg(target_os = "macos")]
    {
        use kpa::display_session::DisplaySession;
        match kpa::frontends::auto_lock::display_session_now() {
            DisplaySession::None => ServeDisplay::None,
            DisplaySession::Unlocked { active: true, .. } => ServeDisplay::Unlocked,
            _ => ServeDisplay::Locked,
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        ServeDisplay::None
    }
}

/// Sends `line`, newline-terminated, on a new connection to `socket` and
/// returns the answer, parsed.
pub fn ask_line(socket: &Path, line: &str) -> serde_json::Value {
    use std::io::{BufRead, Write};

    let mut stream = std::os::unix::net::UnixStream::connect(socket).expect("connect");
    stream
        .write_all(format!("{line}\n").as_bytes())
        .expect("send");
    let mut answer = String::new();
    std::io::BufReader::new(stream)
        .read_line(&mut answer)
        .expect("read the answer");
    serde_json::from_str(answer.trim())
        .unwrap_or_else(|err| panic!("could not decode answer {answer:?}: {err}"))
}

/// How long a test waits on a pty for what a spawned `kpa` writes there. It
/// is a hang detector, not a performance bound: an unlock of the fixture
/// spends about half a second of CPU in its key derivation, and a loaded
/// runner, with several of these running side by side, takes many times that.
pub const PTY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// A pseudo-terminal, for driving `kpa unlock`'s terminal prompt
/// (`docs/headless.md` § 4) the way a real shell would: a spawned process
/// attaches the slave as its controlling terminal (`attach`), and the test
/// types into and reads from the master (`type_text`, `read_until`),
/// including checking that echo is actually off (`echoing`).
pub struct Pty {
    pub master: std::fs::File,
    slave_path: std::ffi::CString,
}

impl Pty {
    pub fn open() -> Pty {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

        // `NOCTTY`: opening the master must not make it *this* process's
        // controlling terminal — only the spawned child's, via `attach`.
        // `CLOEXEC`: otherwise every other test's spawned `kpa` inherits
        // this master too, across `fork` — tests run as threads of one
        // process, and `exec` is the only place a leftover fd like that
        // gets closed.
        // macOS's `openpt` has no flag for it, so it is set right after.
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("openpt");
        rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC).expect("cloexec");
        grantpt(&master).expect("grantpt");
        unlockpt(&master).expect("unlockpt");
        let slave_path = ptsname(&master, Vec::new()).expect("ptsname");
        Pty {
            master: std::fs::File::from(master),
            slave_path,
        }
    }

    /// The slave end, opened as a client's `/dev/tty` would be, for passing
    /// to the daemon on a socket.
    pub fn open_slave(&self) -> std::os::fd::OwnedFd {
        use rustix::fs::{Mode, OFlags, open};

        open(
            self.slave_path.as_c_str(),
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("open the pty's slave")
    }

    /// Makes the slave `cmd`'s controlling terminal and its stdin, stdout
    /// and stderr, so `/dev/tty` inside it resolves to this pty.
    ///
    /// The closure runs in the forked child, between `fork` and `exec`
    /// (`CommandExt::pre_exec`), where only async-signal-safe calls are
    /// safe to make — `setsid`, `open`, `ioctl` and `dup2`/`close` all
    /// qualify. `setsid` first detaches the child from any controlling
    /// terminal the test binary itself has, so opening the slave right
    /// after, without `O_NOCTTY`, acquires it as this child's own;
    /// `TIOCSCTTY` is belt and suspenders for a kernel that didn't do that
    /// implicitly.
    pub fn attach(&self, cmd: &mut Command) {
        let slave_path = self.slave_path.clone();
        // SAFETY: see the doc comment above — every call the closure makes
        // is async-signal-safe.
        unsafe {
            cmd.pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                let fd = libc::open(slave_path.as_ptr(), libc::O_RDWR);
                if fd < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let _ = libc::ioctl(fd, libc::TIOCSCTTY as _, 0);
                libc::dup2(fd, 0);
                libc::dup2(fd, 1);
                libc::dup2(fd, 2);
                if fd > 2 {
                    libc::close(fd);
                }
                Ok(())
            });
        }
    }

    /// Whether the pty's termios currently has `ECHO` set. Queryable from
    /// either end of the pair, which is what lets a test check it without
    /// opening the slave itself.
    pub fn echoing(&self) -> bool {
        rustix::termios::tcgetattr(&self.master)
            .expect("tcgetattr on the pty master")
            .local_modes
            .contains(rustix::termios::LocalModes::ECHO)
    }

    /// Whether the screen has anything on it to read now.
    pub fn shows_anything(&self) -> bool {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};

        let mut fds = [PollFd::new(&self.master, PollFlags::IN)];
        let now = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        poll(&mut fds, Some(&now)).expect("poll on pty master");
        // Not just any event: the master hangs up once every slave is closed,
        // which macOS reports as readable too. Data is what counts.
        fds[0].revents().contains(PollFlags::IN)
            && rustix::io::ioctl_fionread(&self.master).is_ok_and(|waiting| waiting > 0)
    }

    /// Types `text` into whatever's attached to the slave.
    pub fn type_text(&self, text: &str) {
        use std::io::Write as _;
        (&self.master)
            .write_all(text.as_bytes())
            .expect("writing to pty master");
    }

    /// Reads from the master until `needle` appears in what's been read so
    /// far, or `timeout` passes (panicking then — a test hang is a bug,
    /// not a slow pass). Polls with a deadline rather than blocking, so a
    /// child that never answers shows up as a timeout instead of a hang.
    pub fn read_until(&self, needle: &str, timeout: std::time::Duration) -> String {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};

        let deadline = std::time::Instant::now() + timeout;
        let mut out = String::new();
        let mut buf = [0u8; 4096];
        loop {
            if out.contains(needle) {
                return out;
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(
                !left.is_zero(),
                "timed out waiting for {needle:?}; read so far: {out:?}"
            );
            let mut fds = [PollFd::new(&self.master, PollFlags::IN)];
            let ts = Timespec {
                tv_sec: left.as_secs().try_into().unwrap_or(i64::MAX),
                tv_nsec: left.subsec_nanos().into(),
            };
            match poll(&mut fds, Some(&ts)) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(err) => panic!("poll on pty master: {err}"),
            }
            if fds[0].revents().is_empty() {
                continue; // The poll above timed out this round.
            }
            match rustix::io::read(&self.master, &mut buf[..]) {
                Ok(0) => continue,
                Ok(n) => out.push_str(&String::from_utf8_lossy(&buf[..n])),
                Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => continue,
                Err(err) => panic!("reading pty master: {err}"),
            }
        }
    }
}

static STDERR_LOCK: Mutex<()> = Mutex::new(());

/// Runs `body` with fd 2 pointed at a temp file, puts the original back,
/// and returns what was written. `crate::log` writes to fd 2 directly, so
/// the test harness's output capture doesn't see it. Stderr is process-wide,
/// so captures take turns.
pub fn capture_stderr(body: impl FnOnce()) -> String {
    let _turn = STDERR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let original = rustix::io::dup(std::io::stderr().as_fd()).expect("dup stderr");
    let mut file = tempfile::tempfile().expect("tempfile");
    rustix::stdio::dup2_stderr(&file).expect("point stderr at the file");
    body();
    rustix::stdio::dup2_stderr(&original).expect("restore stderr");
    let mut log = String::new();
    file.rewind().expect("rewind");
    file.read_to_string(&mut log).expect("read log");
    log
}
