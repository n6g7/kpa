//! What the tray's tests share: databases behind a display session and
//! scripted prompts.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use zeroize::Zeroizing;

use super::{Changed, Controls};
use crate::config::{Config, DatabaseConfig};
use crate::databases::testing::LockCauses;
use crate::databases::{BeginError, Databases, Snapshot};
use crate::display_session::{self, DisplaySession, DisplayWriter};
use crate::password_cache::PasswordCache;
use crate::prompt::{PromptOutcome, PromptQueue, Scripted, PasswordAsker, Step};

/// The display session the tests' display sessions name.
pub(super) const SESSION: &str = "1";

pub(super) fn locked(name: &str) -> Snapshot {
    Snapshot {
        name: name.to_string(),
        entries: None,
    }
}

pub(super) fn unlocked(name: &str, entries: usize) -> Snapshot {
    Snapshot {
        name: name.to_string(),
        entries: Some(entries),
    }
}

pub(super) fn configs(names: &[&str]) -> Vec<DatabaseConfig> {
    let text: String = names
        .iter()
        .map(|name| format!("[[database]]\nname = \"{name}\"\npath = \"{name}.kdbx\"\n"))
        .collect();
    Config::parse(&text).expect("valid config").databases
}

pub(super) fn display_session(locked: bool) -> DisplaySession {
    DisplaySession::new(SESSION, locked, true)
}

/// A real `Databases` with `names` configured and [`Changed`]
/// registered, behind an unlocked display session and scripted prompts.
pub(super) struct Fixture {
    pub controls: Controls,
    pub databases: Arc<Databases>,
    pub display: Arc<DisplayWriter>,
    pub prompts: Scripted<Zeroizing<String>>,
    /// What [`Changed`] sends on.
    pub wake: Receiver<()>,
    /// The cause of each lock the databases were told of.
    pub causes: Arc<LockCauses>,
}

pub(super) fn fixture(names: &[&str]) -> Fixture {
    fixture_with_quick(names, PasswordCache::off())
}

/// As [`fixture`], with `password_cache` as the sealed passwords.
pub(super) fn fixture_with_quick(names: &[&str], password_cache: PasswordCache) -> Fixture {
    let (sender, wake) = mpsc::channel();
    let password_cache = Arc::new(password_cache);
    let mut core = Databases::for_test(configs(names), Duration::from_secs(3600));
    let causes = Arc::new(LockCauses::default());
    core.observe(causes.clone());
    core.observe(Arc::new(Changed::new(sender)));
    let databases = Arc::new(core);
    let (display, handle) = display_session::channel();
    display.set(display_session(false));
    let prompts = Scripted::new();
    let unlock = Arc::new(PasswordAsker::new(
        Arc::new(PromptQueue::new()),
        Arc::new(prompts.clone()),
        Duration::from_secs(60),
    ));
    Fixture {
        controls: Controls {
            databases: Arc::clone(&databases),
            display: handle,
            unlock,
            password_cache,
        },
        databases,
        display: Arc::new(display),
        prompts,
        wake,
        causes,
    }
}

impl Fixture {
    /// What the tray's unlock click comes to.
    pub fn unlock(&self, name: &str) -> Result<(), &'static str> {
        self.controls.unlock(name)
    }

    /// Whether `personal`'s one unlock is taken.
    pub fn claimed(&self) -> bool {
        matches!(
            self.databases.begin_unlock("personal"),
            Err(BeginError::InProgress)
        )
    }
}

/// A prompt answered with `password`.
pub(super) fn typed(password: &str) -> Step<Zeroizing<String>> {
    Step::new(PromptOutcome::Answer(Zeroizing::new(password.to_string())))
}
