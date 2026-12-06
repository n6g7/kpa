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
use crate::databases::testing::TestEntry;
use crate::display_session::{self, DisplaySession, DisplayWriter};
use crate::prompt::{Prompt, PromptQueue, Scripted};

/// The display session the tests' display sessions name, and so the one a
/// requester on the desktop runs in.
pub(super) const SESSION: &str = "1";

pub(super) struct Fixture {
    pub api: Api,
    pub databases: Arc<Databases>,
    pub display: DisplayWriter,
    /// The unlock prompt: what it was asked, and how it answers.
    pub prompts: Scripted<Zeroizing<String>>,
}

fn config(name: &str, serve_logins: bool) -> DatabaseConfig {
    DatabaseConfig {
        name: name.to_string(),
        path: PathBuf::new(),
        keyfile: None,
        serve_ssh_keys: false,
        serve_passkeys: false,
        serve_logins,
        ssh_keys: Vec::new(),
    }
}

/// The databases named, in order, each with its `serve_logins`, all locked,
/// behind an active, unlocked display session.
pub(super) fn fixture(databases: &[(&str, bool)]) -> Fixture {
    let configs = databases
        .iter()
        .map(|(name, serve)| config(name, *serve))
        .collect();
    let databases = Arc::new(Databases::for_test(configs, Duration::from_secs(3600)));
    let (display, handle) = display_session::channel();
    display.set(DisplaySession::Unlocked {
        id: SESSION.to_string(),
        active: true,
    });
    let prompts = Scripted::new();
    let screen_unlock = Arc::new(Prompt::new(
        Arc::new(PromptQueue::new()),
        prompts.clone(),
        Duration::from_secs(60),
    ));
    Fixture {
        api: Api::new(Arc::clone(&databases), handle, screen_unlock),
        databases,
        display,
        prompts,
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
