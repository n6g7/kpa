//! A real `Databases` with the browser socket's handlers on it, scripted
//! prompts, and a display session the test sets.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use zeroize::Zeroizing;

use super::{Api, PasskeyGrants};
use crate::authn::{self, Requester};
use crate::config::{Confirm, DatabaseConfig, DatabaseConfigs, PasskeyConfig, PasskeySettings};
use crate::display_session::{self, DisplaySession, DisplayWriter};
use crate::notify::{Notifier, Recorder, Settings, Shown, ShownHandle};
use crate::prompt::{MenuAsker, PasswordAsker, PromptQueue, Scripted};
use kpa_core::databases::fields;
use kpa_core::databases::testing::{PASSWORD, TestEntry};
use kpa_core::databases::{Begin, Databases};
use kpa_core::lock_cause::LockCause;
use kpa_core::passkeys::testing::{self as passkey_testing, Armour};
use kpa_core::passkeys::{Algorithm, HashCache};
use kpa_core::password_cache::PasswordCache;
use kpa_core::web_origin::Origin;

/// The display session the tests' display sessions name, and so the one a
/// requester on the desktop runs in.
pub(super) const SESSION: &str = "1";

pub(super) struct Fixture {
    pub api: Api,
    pub databases: Arc<Databases>,
    pub display: Arc<DisplayWriter>,
    /// The password prompt: what it was asked, and how it answers.
    pub prompts: Scripted<Zeroizing<String>>,
    /// The passkey confirm prompt: the same, and its answer is the index of
    /// the line it picked.
    pub passkey_prompts: Scripted<usize>,
    /// The notifications the front end asked for.
    pub notifier: Arc<Notifier>,
    pub shown: ShownHandle,
    /// The directory the cache of hashes is under, which the fixture's
    /// databases write at each unlock of one that serves passkeys.
    pub cache_dir: tempfile::TempDir,
}

impl Fixture {
    /// What the notifier has posted so far, once it has posted everything
    /// the front end handed it.
    pub(super) fn notified(&self) -> Vec<Shown> {
        self.notifier.settle();
        self.shown.lock().unwrap().clone()
    }

    /// The database `name` as one that was unlocked once and is locked now:
    /// its file is a real database that [`PASSWORD`](kpa_core::databases::testing::PASSWORD)
    /// opens, holding `entries`, and its cache of hashes says so, as the unlock
    /// that left it would have.
    pub(super) fn lock_holding(&self, name: &str, entries: Vec<TestEntry>) {
        self.databases.write_for_test(name, entries.clone());
        self.databases.install_for_test(name, entries);
        self.databases
            .lock(name, LockCause::UserRequest)
            .expect("a configured database");
    }

    /// The database `name` unlocked from its file, which is a real database
    /// that [`PASSWORD`] opens and holds `entries`: another unlock of the file
    /// ([`Fixture::unlock`]) finds the same entries, with the same uuids, as an
    /// unlock of a database does.
    pub(super) fn unlock_file_holding(&self, name: &str, entries: Vec<TestEntry>) {
        self.databases.write_for_test(name, entries);
        self.unlock(name);
    }

    /// An unlock of the locked database `name` from its file.
    pub(super) fn unlock(&self, name: &str) {
        unlock_from_file(&self.databases, name);
    }
}

/// An unlock of the locked database `name` from its file, which
/// [`PASSWORD`] opens.
pub(super) fn unlock_from_file(databases: &Databases, name: &str) {
    let Ok(Begin::Started(unlocking)) = databases.begin_unlock(name) else {
        panic!("expected to start an unlock of {name}");
    };
    unlocking
        .finish(Some(&Zeroizing::new(PASSWORD.to_string())))
        .expect("unlocked");
}

/// A database named `name` that serves what `serve_logins` and
/// `serve_passkeys` say.
pub(super) fn config(name: &str, serve_logins: bool, serve_passkeys: bool) -> DatabaseConfig {
    DatabaseConfig {
        name: name.to_string(),
        path: PathBuf::new(),
        keyfile: None,
        serve_ssh_keys: false,
        serve_passkeys,
        autofill_passkeys: false,
        quick_unlock_ttl: None,
        serve_logins,
        ssh_keys: Vec::new(),
        passkeys: Vec::new(),
    }
}

/// The databases named, in order, each with its `serve_logins` and none
/// serving passkeys, all locked, behind an active, unlocked display session.
pub(super) fn fixture(databases: &[(&str, bool)]) -> Fixture {
    fixture_of(
        databases
            .iter()
            .map(|(name, serve)| config(name, *serve, false))
            .collect(),
        true,
    )
}

/// The databases named, in order, each with its `serve_passkeys` and all
/// serving logins, otherwise as [`fixture`].
pub(super) fn passkey_fixture(databases: &[(&str, bool)]) -> Fixture {
    passkey_fixture_of(databases, true)
}

/// Like [`passkey_fixture`], with no cache directory to keep the cache of
/// hashes in, as where the environment names no home.
pub(super) fn passkey_fixture_without_a_cache_directory(databases: &[(&str, bool)]) -> Fixture {
    passkey_fixture_of(databases, false)
}

fn passkey_fixture_of(databases: &[(&str, bool)], with_a_cache_directory: bool) -> Fixture {
    fixture_of(passkey_configs(databases), with_a_cache_directory)
}

fn passkey_configs(databases: &[(&str, bool)]) -> Vec<DatabaseConfig> {
    databases
        .iter()
        .map(|(name, serve)| config(name, true, *serve))
        .collect()
}

/// Like [`passkey_fixture`], with `[[database.passkey]]` overrides: for each
/// `(database, site, confirm)`, the passkeys of `site` in `database` are
/// approved as `confirm` says.
pub(super) fn passkey_fixture_confirming(
    databases: &[(&str, bool)],
    confirms: &[(&str, &str, Confirm)],
) -> Fixture {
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
    passkey_fixture_overriding(databases, &overrides)
}

/// Like [`passkey_fixture`], with `[[database.passkey]]` overrides: for each
/// `(database, site, settings)`, the passkeys of `site` in `database` are
/// approved, and a page of `site` that waits is answered, as `settings` say.
pub(super) fn passkey_fixture_overriding(
    databases: &[(&str, bool)],
    overrides: &[(&str, &str, PasskeySettings)],
) -> Fixture {
    let mut configs = passkey_configs(databases);
    for (database, site, settings) in overrides {
        configs
            .iter_mut()
            .find(|config| config.name == *database)
            .expect("a configured database")
            .passkeys
            .push(PasskeyConfig {
                relying_party: site.to_string(),
                confirm: settings.confirm,
                autofill: Some(settings.autofill),
            });
    }
    fixture_of(configs, true)
}

fn fixture_of(configs: Vec<DatabaseConfig>, with_a_cache_directory: bool) -> Fixture {
    fixture_with_quick(
        configs,
        with_a_cache_directory,
        Arc::new(PasswordCache::off()),
    )
}

/// As [`fixture_of`], with `password_cache` as the sealed passwords.
pub(super) fn fixture_with_quick(
    configs: Vec<DatabaseConfig>,
    with_a_cache_directory: bool,
    password_cache: Arc<PasswordCache>,
) -> Fixture {
    let cache_dir = tempfile::tempdir().expect("a temp dir");
    let cache = Arc::new(HashCache::new(
        with_a_cache_directory.then(|| cache_dir.path().join("kpa/passkeys")),
    ));
    let mut databases = Databases::for_test(
        configs.iter().map(DatabaseConfig::settings).collect(),
        Duration::from_secs(3600),
    );
    let configs = DatabaseConfigs::new(configs);
    let grants = Arc::new(PasskeyGrants::new());
    databases.observe(grants.clone());
    databases.observe(cache.clone());
    let databases = Arc::new(databases);
    let (display, handle) = display_session::channel();
    display.set(DisplaySession::Unlocked {
        id: SESSION.into(),
        active: true,
    });
    let queue = Arc::new(PromptQueue::new());
    let prompts = Scripted::new();
    let screen_unlock = Arc::new(PasswordAsker::new(
        Arc::clone(&queue),
        Arc::new(prompts.clone()),
        Duration::from_secs(60),
    ));
    let passkey_prompts = Scripted::new();
    let passkey_prompt = Arc::new(MenuAsker::new(
        queue,
        Some(Arc::new(passkey_prompts.clone())),
        Some(Arc::new(passkey_prompts.clone())),
        Duration::from_secs(60),
    ));
    let (notifications, shown) = Recorder::new();
    let notifier = Arc::new(Notifier::new(
        Settings::default(),
        Box::new(notifications),
        handle.clone(),
    ));
    Fixture {
        api: Api::new(
            Arc::clone(&databases),
            configs.clone(),
            handle,
            screen_unlock,
            password_cache,
            passkey_prompt,
            cache,
            grants,
            Arc::clone(&notifier),
        ),
        databases,
        display: Arc::new(display),
        prompts,
        passkey_prompts,
        notifier,
        shown,
        cache_dir,
    }
}

/// An entry that has a username and a password, for `url`.
pub(super) fn site(title: &str, url: &str) -> TestEntry {
    TestEntry::new(title)
        .field("URL", url)
        .field("UserName", "alice")
        .field("Password", "hunter2")
}

pub(super) fn origin(text: &str) -> Origin {
    Origin::parse(text).expect("an origin")
}

/// An entry that holds a passkey for `site` with the account `account` and
/// the credential id `id`, whose key is of `algorithm`.
pub(super) fn passkey_entry(
    account: &str,
    site: &str,
    id: &str,
    algorithm: Algorithm,
) -> TestEntry {
    let der = match algorithm {
        Algorithm::Es256 => passkey_testing::es256_der(),
        Algorithm::EdDsa => passkey_testing::eddsa_der(),
        Algorithm::Rs256 => passkey_testing::rs256_der(),
    };
    let key = passkey_testing::pem(&der, Armour::Lines);
    passkey_testing::passkey_entry("Entry", site, &key)
        .field(
            fields::PASSKEY_CREDENTIAL_ID,
            &passkey_testing::id_text(id.as_bytes()),
        )
        .field(
            fields::PASSKEY_USER_HANDLE,
            &passkey_testing::id_text(b"user-handle"),
        )
        .field(fields::PASSKEY_USERNAME, account)
}

/// Where a requester on the desktop of the display session [`SESSION`] runs,
/// or one in a system service if not `on_desktop`.
fn origin_in(on_desktop: bool) -> authn::Origin {
    if on_desktop {
        authn::Origin::desktop()
    } else {
        authn::Origin::outside()
    }
}

/// A requester on the desktop of [`SESSION`], or, if not `on_desktop`, in a
/// system service.
pub(super) fn requester_in(on_desktop: bool) -> Requester {
    Requester {
        uid: crate::authn::process_uid(),
        origin: origin_in(on_desktop),
        command: None,
        terminal: None,
        preferred: None,
    }
}
