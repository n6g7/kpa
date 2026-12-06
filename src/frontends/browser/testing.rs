//! A real `Databases` with the browser socket's handlers on it, scripted
//! prompts, and a display session the test sets.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use zeroize::Zeroizing;

use super::Api;
use super::origin::Origin;
use crate::authn::Requester;
use crate::config::DatabaseConfig;
use crate::databases::Databases;
use crate::databases::fields;
use crate::databases::testing::TestEntry;
use crate::display_session::{self, DisplaySession, DisplayWriter};
use crate::passkeys::Algorithm;
use crate::passkeys::testing::{self as passkey_testing, Armour};
use crate::prompt::{Prompt, PromptQueue, Scripted};

/// The display session the tests' display sessions name, and so the one a
/// requester on the desktop runs in.
pub(super) const SESSION: &str = "1";

pub(super) struct Fixture {
    pub api: Api,
    pub databases: Arc<Databases>,
    pub display: Arc<DisplayWriter>,
    /// The unlock prompt: what it was asked, and how it answers.
    pub prompts: Scripted<Zeroizing<String>>,
    /// The passkey approval prompt: the same, and its answer is the index of
    /// the line it picked.
    pub passkey_prompts: Scripted<usize>,
}

/// A database named `name` that serves what `serve_logins` and
/// `serve_passkeys` say.
fn config(name: &str, serve_logins: bool, serve_passkeys: bool) -> DatabaseConfig {
    DatabaseConfig {
        name: name.to_string(),
        path: PathBuf::new(),
        keyfile: None,
        serve_ssh_keys: false,
        serve_passkeys,
        serve_logins,
        ssh_keys: Vec::new(),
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
    )
}

/// The databases named, in order, each with its `serve_passkeys` and all
/// serving logins, otherwise as [`fixture`].
pub(super) fn passkey_fixture(databases: &[(&str, bool)]) -> Fixture {
    fixture_of(
        databases
            .iter()
            .map(|(name, serve)| config(name, true, *serve))
            .collect(),
    )
}

fn fixture_of(configs: Vec<DatabaseConfig>) -> Fixture {
    let databases = Arc::new(Databases::for_test(configs, Duration::from_secs(3600)));
    let (display, handle) = display_session::channel();
    display.set(DisplaySession::Unlocked {
        id: SESSION.to_string(),
        active: true,
    });
    let queue = Arc::new(PromptQueue::new());
    let prompts = Scripted::new();
    let screen_unlock = Arc::new(Prompt::new(
        Arc::clone(&queue),
        prompts.clone(),
        Duration::from_secs(60),
    ));
    let passkey_prompts = Scripted::new();
    let passkey_prompt = Arc::new(Prompt::new(
        queue,
        passkey_prompts.clone(),
        Duration::from_secs(60),
    ));
    Fixture {
        api: Api::new(
            Arc::clone(&databases),
            handle,
            screen_unlock,
            passkey_prompt,
        ),
        databases,
        display: Arc::new(display),
        prompts,
        passkey_prompts,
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

/// The cgroup of a requester on the desktop of the display session
/// [`SESSION`], or in a system service if not `on_desktop`.
fn cgroup_in(on_desktop: bool) -> String {
    let uid = crate::authn::process_uid();
    if on_desktop {
        format!("0::/user.slice/user-{uid}.slice/session-{SESSION}.scope\n")
    } else {
        "0::/system.slice/cron.service\n".to_string()
    }
}

/// A requester on the desktop of [`SESSION`], or, if not `on_desktop`, in a
/// system service.
pub(super) fn requester_in(on_desktop: bool) -> Requester {
    Requester {
        uid: crate::authn::process_uid(),
        cgroup: Some(cgroup_in(on_desktop)),
        command: None,
        terminal: None,
        preferred: None,
    }
}
