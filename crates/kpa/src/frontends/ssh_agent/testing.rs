//! Test helpers for this subsystem's unit tests: real
//! `session-bind@openssh.com` messages, and a real `Databases` with the agent
//! on it, with the stand-ins at the lowest seams: in-memory databases,
//! scripted prompts, and a display session the test sets.
//!
//! The real clock runs: a test that needs a backoff to have passed builds
//! the agent with none, and one that needs it to last builds it with a long
//! one.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use signature::Signer;
use ssh_key::certificate::{Builder, CertType};
use ssh_key::encoding::Encode;
use ssh_key::{Fingerprint, HashAlg, PrivateKey, Signature};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::wire::SessionBind;
use super::{Agent, SshState};
use crate::authn::{Origin, Requester};
use crate::config::{Confirm, DatabaseConfig, DatabaseConfigs, SshKeyConfig};
use crate::display_session::{self, DisplaySession, DisplayWriter};
use crate::notify::{Notifier, Recorder, Settings, Shown, ShownHandle};
use crate::paths::Paths;
use crate::prompt::{ConfirmAsker, Decision, PasswordAsker, PromptQueue, Scripted};
use crate::ssh::grants::{Grant, GrantSource, Grants, PendingRequest, Scope};
use crate::ssh::keys;
use crate::ssh::testing::{database, key_entry};
use kpa_core::databases::Databases;
use kpa_core::password_cache::PasswordCache;

/// A real `session-bind@openssh.com` message for `session_id`, signed by
/// `host`.
pub(super) fn signed_bind(
    host: &PrivateKey,
    session_id: &[u8],
    is_forwarding: bool,
) -> SessionBind {
    let signature: Signature = host.try_sign(session_id).expect("signing should succeed");
    SessionBind {
        hostkey: host.public_key().to_bytes().expect("key encodes"),
        session_id: session_id.to_vec(),
        signature: signature.encode_vec().expect("signature encodes"),
        is_forwarding,
    }
}

/// A `session-bind@openssh.com` message as a host that presents a certificate
/// sends it: the host key is a host certificate for `host` and the host name
/// `principal`, made by `ca` for as long as there is time, and `host` signs
/// the session identifier.
pub(super) fn certified_bind(
    host: &PrivateKey,
    ca: &PrivateKey,
    principal: &str,
    session_id: &[u8],
    is_forwarding: bool,
) -> SessionBind {
    let mut builder = Builder::new(
        vec![0; 16],
        host.public_key().key_data().clone(),
        0,
        u64::MAX,
    )
    .expect("a valid window");
    builder
        .cert_type(CertType::Host)
        .expect("a host certificate")
        .valid_principal(principal)
        .expect("a principal");
    let certificate = builder.sign(ca).expect("the CA signs");
    SessionBind {
        hostkey: certificate.to_bytes().expect("certificate encodes"),
        ..signed_bind(host, session_id, is_forwarding)
    }
}

/// The data of an SSH session for `user` with `key`, signed over `session_id`:
/// a `SSH2_MSG_USERAUTH_REQUEST`, as the `ssh` client asks the agent to sign
/// it.
pub(super) fn login_data(key: &PrivateKey, session_id: &[u8], user: &str) -> Vec<u8> {
    userauth_request(key, session_id, user, None)
}

/// [`login_data`] for `publickey-hostbound-v00@openssh.com`, naming `hostkey`.
pub(super) fn hostbound_login_data(
    key: &PrivateKey,
    session_id: &[u8],
    user: &str,
    hostkey: &ssh_key::public::KeyData,
) -> Vec<u8> {
    userauth_request(key, session_id, user, Some(hostkey))
}

fn userauth_request(
    key: &PrivateKey,
    session_id: &[u8],
    user: &str,
    hostbound: Option<&ssh_key::public::KeyData>,
) -> Vec<u8> {
    fn string(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend((bytes.len() as u32).to_be_bytes());
        out.extend(bytes);
    }
    let mut data = Vec::new();
    string(&mut data, session_id);
    data.push(50);
    string(&mut data, user.as_bytes());
    string(&mut data, b"ssh-connection");
    string(
        &mut data,
        match hostbound {
            Some(_) => b"publickey-hostbound-v00@openssh.com".as_slice(),
            None => b"publickey",
        },
    );
    data.push(1);
    string(&mut data, key.algorithm().as_str().as_bytes());
    string(
        &mut data,
        &key.public_key().to_bytes().expect("key encodes"),
    );
    if let Some(hostkey) = hostbound {
        string(&mut data, &hostkey.encode_vec().expect("host key encodes"));
    }
    data
}

/// The display session the fixture starts with, and so the one a requester
/// on the desktop runs in.
pub(super) const SESSION: &str = "3";

/// How long a cancelled prompt holds its database's prompts back, in a
/// fixture that lets it.
pub(super) const BACKOFF: Duration = Duration::from_secs(120);

/// How long a database may sit idle before the core locks it.
pub(super) const IDLE: Duration = Duration::from_secs(3600);

/// A requester on the desktop of the display session the fixture starts
/// with, so prompts may appear for it.
pub(super) fn requester() -> Requester {
    Requester {
        uid: crate::authn::process_uid(),
        origin: Origin::desktop(),
        command: None,
        terminal: None,
        preferred: None,
    }
}

/// A requester outside the desktop, in a system service, where no prompt
/// may appear for it.
pub(super) fn outside() -> Requester {
    Requester {
        origin: Origin::outside(),
        ..requester()
    }
}

/// A requester outside the desktop, running `command`.
pub(super) fn outside_running(command: &str) -> Requester {
    Requester {
        command: Some(command.to_string()),
        ..outside()
    }
}

/// What a fixture is built with.
#[derive(Clone)]
pub(super) struct Options {
    pub(super) backoff: Duration,
    /// Where the agent finds `known_hosts`.
    pub(super) known_hosts: Vec<PathBuf>,
    /// Whether the public-key cache has a directory.
    pub(super) cache: bool,
    /// The sealed passwords a fingerprint unlocks with; none by default.
    pub(super) password_cache: Option<Arc<PasswordCache>>,
    /// What the notifier is set to.
    pub(super) notifications: Settings,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            backoff: BACKOFF,
            known_hosts: Vec::new(),
            cache: true,
            password_cache: None,
            notifications: Settings::default(),
        }
    }
}

/// The real core, with the agent's state and the grants registered as
/// observers, and an agent on it. Prompts may appear for [`requester`]
/// unless [`Fixture::without_prompts`] says otherwise.
pub(super) struct Fixture {
    pub(super) databases: Arc<Databases>,
    pub(super) state: Arc<SshState>,
    pub(super) grants: Arc<Grants>,
    pub(super) agent: Arc<Agent>,
    /// The notifications the agent asked for.
    pub(super) notifier: Arc<Notifier>,
    pub(super) shown: ShownHandle,
    /// The script the password prompt follows.
    pub(super) unlocks: Scripted<Zeroizing<String>>,
    /// The script the confirm prompts follow.
    pub(super) confirms: Scripted<Decision>,
    pub(super) display: Arc<DisplayWriter>,
    cache_dir: Option<tempfile::TempDir>,
}

impl Fixture {
    /// What the notifier has posted so far, once it has posted everything
    /// the agent handed it.
    pub(super) fn notified(&self) -> Vec<Shown> {
        self.notifier.settle();
        self.shown.lock().unwrap().clone()
    }

    /// Every database in `configs`, locked.
    pub(super) fn new(configs: Vec<DatabaseConfig>, options: Options) -> Fixture {
        let cache_dir = options.cache.then(|| tempfile::tempdir().expect("tempdir"));
        let state = Arc::new(SshState::new(
            cache_dir.as_ref().and_then(cache_under),
            options.backoff,
            DatabaseConfigs::new(configs.clone()),
        ));
        let grants = Arc::new(Grants::new());
        let mut databases =
            Databases::for_test(configs.iter().map(DatabaseConfig::settings).collect(), IDLE);
        databases.observe(grants.clone());
        databases.observe(state.clone());
        let databases = Arc::new(databases);
        let (writer, display) = display_session::channel();
        writer.set(DisplaySession::Unlocked {
            id: SESSION.into(),
            active: true,
        });
        let queue = Arc::new(PromptQueue::new());
        let unlocks = Scripted::new();
        let confirms = Scripted::new();
        let (notifications, shown) = Recorder::new();
        let notifier = Arc::new(Notifier::new(
            options.notifications.clone(),
            Box::new(notifications),
            display.clone(),
        ));
        let agent = Agent::new(
            Arc::clone(&databases),
            Arc::clone(&state),
            Arc::clone(&grants),
            display,
            Arc::new(PasswordAsker::new(
                Arc::clone(&queue),
                Arc::new(unlocks.clone()),
                Duration::from_secs(60),
            )),
            options
                .password_cache
                .unwrap_or_else(|| Arc::new(PasswordCache::off())),
            ConfirmAsker::new(
                queue,
                Some(Arc::new(confirms.clone())),
                Duration::from_secs(60),
            ),
            options.known_hosts,
            Arc::clone(&notifier),
        );
        Fixture {
            databases,
            state,
            grants,
            agent: Arc::new(agent),
            notifier,
            shown,
            unlocks,
            confirms,
            display: Arc::new(writer),
            cache_dir,
        }
    }

    /// One database, `personal`, serving `key` as `github` under `confirm`,
    /// unlocked.
    pub(super) fn unlocked(key: &PrivateKey, confirm: Confirm) -> Fixture {
        Fixture::unlocked_with(key, confirm, Options::default())
    }

    pub(super) fn unlocked_with(key: &PrivateKey, confirm: Confirm, options: Options) -> Fixture {
        let fixture = Fixture::new(vec![serving(key, confirm)], options);
        fixture.unlock(key);
        fixture
    }

    /// As [`Fixture::unlocked`], but locked as an earlier unlock leaves it:
    /// the cache lists `key`, and a password prompt that is answered with the
    /// right password opens the database with `key` in it.
    pub(super) fn locked(key: &PrivateKey, confirm: Confirm) -> Fixture {
        Fixture::locked_with(key, confirm, Options::default())
    }

    pub(super) fn locked_with(key: &PrivateKey, confirm: Confirm, options: Options) -> Fixture {
        let fixture = Fixture::new(vec![serving(key, confirm)], options);
        let cache = fixture.cache_dir().expect("a fixture with a cache");
        keys::write_cache(&cache, "personal", &[key.public_key().clone()]).expect("write cache");
        fixture.write(key);
        fixture
    }

    /// No prompt may appear: there is no display session.
    pub(super) fn without_prompts(self) -> Fixture {
        self.display.set(DisplaySession::None);
        self
    }

    /// Where the public-key cache lives.
    pub(super) fn cache_dir(&self) -> Option<PathBuf> {
        self.cache_dir.as_ref().and_then(cache_under)
    }

    /// `personal` is unlocked, as the user's own `kpa unlock` leaves it.
    pub(super) fn unlock(&self, key: &PrivateKey) {
        self.databases
            .install_for_test("personal", vec![key_entry("github", key)]);
    }

    /// `personal`'s file is a real database holding `key`, which the next
    /// unlock reads: `databases::testing::PASSWORD` opens it.
    pub(super) fn write(&self, key: &PrivateKey) {
        self.databases
            .write_for_test("personal", vec![key_entry("github", key)]);
    }

    /// Whether `personal` is unlocked.
    pub(super) fn is_unlocked(&self) -> bool {
        self.databases.any_unlocked()
    }

    /// What `kpa ssh pending` lists for `personal`.
    pub(super) fn pending(&self) -> Vec<PendingRequest> {
        match self.databases.open("personal") {
            Ok(open) => self.grants.pending(&open, SystemTime::now()),
            Err(_) => Vec::new(),
        }
    }

    /// What `kpa ssh approve` does for the request `id` of `personal`: the
    /// key it approved, `None` if `personal` has no such request.
    pub(super) fn approve(&self, id: Uuid, window: Duration) -> Option<Fingerprint> {
        let open = self.databases.open("personal").ok()?;
        self.grants
            .approve(&open, id, Instant::now(), SystemTime::now(), window)
    }

    /// What `kpa ssh grants` lists for `personal`.
    pub(super) fn grants(&self) -> Vec<Grant> {
        match self.databases.open("personal") {
            Ok(open) => self.grants.granted(&open, Instant::now()),
            Err(_) => Vec::new(),
        }
    }

    /// Whether a grant covers `scope` in `personal` now.
    pub(super) fn is_approved(&self, scope: &Scope) -> bool {
        match self.databases.open("personal") {
            Ok(open) => self.grants.covers(&open, scope, Instant::now()),
            Err(_) => false,
        }
    }

    /// Approves `scope` in `personal` until it locks.
    pub(super) fn grant(&self, scope: Scope) {
        let open = self.databases.open("personal").expect("unlocked");
        self.grants
            .grant(&open, scope, GrantSource::OnScreen, SystemTime::now());
    }
}

/// Where the public-key cache lives under `dir`.
fn cache_under(dir: &tempfile::TempDir) -> Option<PathBuf> {
    keys::cache_dir(&Paths {
        cache_dir: Some(dir.path().to_path_buf()),
        ..Paths::default()
    })
}

/// `personal`, serving `key` as `github` under `confirm`.
pub(super) fn serving(key: &PrivateKey, confirm: Confirm) -> DatabaseConfig {
    let settings = SshKeyConfig {
        fingerprint: key.public_key().fingerprint(HashAlg::Sha256),
        name: None,
        confirm,
        forwarded: true,
        serve: true,
    };
    database("personal", vec![settings])
}
