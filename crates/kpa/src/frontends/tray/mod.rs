//! The tray: kpa's icon in the OS's status area, with a menu to lock
//! and unlock.
//!
//! A front end like the others: it calls the core ([`Databases`]) directly,
//! and asks for an unlock password on screen through the screen unlock
//! prompt the daemon shares. It has no requester: a click can't be traced to
//! a requester (a same-user process with session-bus access can trigger a menu
//! entry, `docs/threat-model.md` T-15), so a requester's origin would decide
//! nothing real. Its one gate is [`display_allows_prompt`](crate::authz::display_allows_prompt); lock needs none.
//!
//! This file is what the tray is on any OS: [`Controls`], what its entries
//! do; [`lock_shape`], [`status_lines`] and `menu.rs`, what it shows, as pure
//! functions of the databases' [`Snapshot`]s; and the loop that has the OS's item
//! refresh ([`Tray::run`]). The unlock click's flow is `unlock.rs`. The item
//! itself is the OS's: `sni.rs` on Linux, a StatusNotifierItem over D-Bus,
//! via `ksni`, and `macos/`, an `NSStatusItem` in the menu bar.
//!
//! The tray learns of every lock and unlock, whatever caused it, as an
//! observer ([`Changed`]) that only sends on a channel. The loop wakes and
//! has the item read the databases again. The observer must not refresh the
//! item itself: a refresh can wait for a lock the item holds while it runs a
//! menu callback, and a menu "Lock" runs [`Databases::lock`], which tells the
//! observer.

#[cfg(any(target_os = "macos", test))]
mod animation;
mod menu;
mod unlock;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(test)]
mod quick_unlock_tests;
#[cfg(target_os = "linux")]
mod sni;
#[cfg(test)]
mod testing;

use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender};
use std::thread;

#[cfg(target_os = "macos")]
use self::macos as imp;
#[cfg(target_os = "linux")]
use self::sni as imp;
use crate::display_session::DisplayHandle;
use crate::prompt::PasswordAsker;
use kpa_core::cancel::CancelToken;
use kpa_core::databases::{Databases, Observer, Snapshot, UnknownDb};
use kpa_core::lock_cause::LockCause;
use kpa_core::log;
use kpa_core::password_cache::PasswordCache;

/// Tells the tray's loop that a database was unlocked or locked, by anything.
/// Registered with the core before it is shared.
pub struct Changed(Sender<()>);

impl Changed {
    pub fn new(sender: Sender<()>) -> Changed {
        Changed(sender)
    }

    /// A tray that is gone has nobody to tell.
    fn tell(&self) {
        let _ = self.0.send(());
    }
}

impl Observer for Changed {
    fn unlocked(&self, _: &Databases, _: &str, _: &CancelToken) {
        self.tell();
    }

    fn locked(&self, _: &Databases, _: &str, _: &CancelToken) {
        self.tell();
    }
}

/// The tray: what its entries do, and the channel [`Changed`] sends on.
pub struct Tray {
    controls: Controls,
    wake: Receiver<()>,
}

impl Tray {
    /// `unlock` asks for passwords on screen, after `password_cache` has offered a
    /// Touch ID; `wake` is the receiving end of
    /// the [`Changed`] registered with `databases`.
    pub fn new(
        databases: Arc<Databases>,
        display: DisplayHandle,
        unlock: Arc<PasswordAsker>,
        password_cache: Arc<PasswordCache>,
        wake: Receiver<()>,
    ) -> Tray {
        Tray {
            controls: Controls {
                databases,
                display,
                unlock,
                password_cache,
            },
            wake,
        }
    }

    /// Runs the tray for the daemon's life, on the calling thread.
    pub fn run(self) {
        let Tray { controls, wake } = self;
        imp::run(controls, wake);
    }
}

#[cfg(test)]
impl Tray {
    /// What a click on "Unlock" comes to, on the calling thread.
    pub(crate) fn unlock(&self, name: &str) -> Result<(), &'static str> {
        self.controls.unlock(name)
    }
}

/// Calls `refresh` once for each run of wakes, until it says the service is
/// gone or every sender is.
fn refresh_when_told(wake: &Receiver<()>, mut refresh: impl FnMut() -> bool) {
    while wake.recv().is_ok() {
        // `lock_all` tells once per database; one refresh covers them all.
        while wake.try_recv().is_ok() {}
        if !refresh() {
            return;
        }
    }
}

/// The database and the label of the most recent failed unlock (the names
/// the wire uses for the same failure), cleared by the next lock or unlock.
/// Never a prompt's own error text, and never set by a prompt the user
/// dismissed.
type LastError = (String, &'static str);

/// What the tray's entries do, whatever draws them: the core they act on,
/// the display session they check, and the prompt an unlock asks on.
#[derive(Clone)]
struct Controls {
    databases: Arc<Databases>,
    display: DisplayHandle,
    /// How an unlock asks for the password.
    unlock: Arc<PasswordAsker>,
    /// The sealed passwords Touch ID can unlock with.
    password_cache: Arc<PasswordCache>,
}

impl Controls {
    fn snapshot(&self) -> Vec<Snapshot> {
        self.databases.snapshot()
    }

    /// "Lock all" (`None`) and "Lock". Runs inline: it only takes the core's
    /// lock for a moment, so the item can refresh right after.
    fn lock(&self, db: Option<&str>) {
        match db {
            Some(name) => match self.databases.lock(name, LockCause::UserRequest) {
                Ok(()) => {
                    log::info(format_args!("locked {name:?}"));
                }
                Err(UnknownDb) => log::warn(format_args!("lock failed: no database {name:?}")),
            },
            None => {
                self.databases.lock_all(LockCause::UserRequest);
                log::info(format_args!("locked every database"));
            }
        }
    }

    /// "Unlock". Runs on its own thread, since it waits on a human and a
    /// KDF, and calls `finished` with the database and the outcome once
    /// done, so the item can refresh.
    fn start_unlock(
        &self,
        name: &str,
        finished: impl FnOnce(String, Result<(), &'static str>) + Send + 'static,
    ) {
        let controls = self.clone();
        let name = name.to_string();
        let _ = thread::Builder::new().spawn(move || {
            let result = controls.unlock(&name);
            if let Err(label) = result {
                log::warn(format_args!("unlock of {name:?} failed: {label}"));
            }
            finished(name, result);
        });
    }

    /// Unlocks `name` and waits for the outcome: see [`unlock::unlock`].
    fn unlock(&self, name: &str) -> Result<(), &'static str> {
        unlock::unlock(
            &self.databases,
            &self.display,
            &self.unlock,
            &self.password_cache,
            name,
        )
    }
}

fn any_unlocked(databases: &[Snapshot]) -> bool {
    databases.iter().any(|db| !db.is_locked())
}

/// One line per database, plus a trailing line for the last failed unlock.
fn status_lines(databases: &[Snapshot], last_error: Option<&LastError>) -> Vec<String> {
    let mut lines: Vec<String> = databases
        .iter()
        .map(|db| match db.entries {
            Some(n) => format!("{}: unlocked ({n} entries)", db.name),
            None => format!("{}: locked", db.name),
        })
        .collect();
    if let Some((name, label)) = last_error {
        lines.push(format!("{name}: unlock failed ({label})"));
    }
    lines
}

/// Which padlock the icon shows, named after the
/// `assets/tray/<name>-<size>.png` files the Linux item embeds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LockShape {
    Locked,
    Unlocked,
    Error,
}

fn lock_shape(databases: &[Snapshot], has_error: bool) -> LockShape {
    if has_error {
        LockShape::Error
    } else if any_unlocked(databases) {
        LockShape::Unlocked
    } else {
        LockShape::Locked
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::testing::*;
    use super::*;
    use kpa_core::clock::Moment;

    #[test]
    fn no_configured_databases_reads_as_all_locked() {
        assert_eq!(lock_shape(&[], false), LockShape::Locked);
    }

    #[test]
    fn lock_shape_follows_the_documented_priority() {
        assert_eq!(lock_shape(&[locked("personal")], false), LockShape::Locked);
        assert_eq!(
            lock_shape(&[unlocked("personal", 1)], false),
            LockShape::Unlocked
        );
        // An error wins even when something is unlocked.
        assert_eq!(
            lock_shape(&[unlocked("personal", 1)], true),
            LockShape::Error
        );
    }

    #[test]
    fn the_loop_is_told_of_every_unlock_and_lock() {
        let (sender, wake) = mpsc::channel();
        let mut databases = Databases::for_test(databases(&["personal", "work"]), Duration::ZERO);
        databases.observe(Arc::new(Changed::new(sender)));
        let told = || wake.try_iter().count();

        databases.install_for_test("personal", vec![]);
        assert_eq!(told(), 1, "an unlock");

        databases
            .lock("personal", LockCause::UserRequest)
            .expect("configured");
        assert_eq!(told(), 1, "a lock of one database");

        databases.install_for_test("personal", vec![]);
        databases.install_for_test("work", vec![]);
        told();
        databases.lock_all(LockCause::UserRequest);
        assert_eq!(told(), 2, "a lock of everything tells once per database");

        databases.install_for_test("personal", vec![]);
        told();
        databases.expire_idle(Moment::now());
        assert_eq!(told(), 1, "an idle lock");

        databases.install_for_test("work", vec![]);
        told();
        databases.change_file_for_test("work");
        databases.drop_stale(["work"]);
        assert_eq!(told(), 1, "a lock for a changed file");
    }

    /// A tray that is gone has nobody to tell, and the core carries on.
    #[test]
    fn a_core_with_no_tray_left_to_tell_still_locks() {
        let (sender, wake) = mpsc::channel();
        let mut databases = Databases::for_test(databases(&["personal"]), Duration::from_secs(60));
        databases.observe(Arc::new(Changed::new(sender)));
        drop(wake);

        databases.install_for_test("personal", vec![]);
        databases.lock_all(LockCause::UserRequest);

        assert!(databases.snapshot()[0].is_locked());
    }

    #[test]
    fn the_loop_refreshes_once_for_a_run_of_wakes() {
        let (sender, wake) = mpsc::channel();
        for _ in 0..3 {
            sender.send(()).unwrap();
        }
        drop(sender);
        let mut refreshes = 0;

        refresh_when_told(&wake, || {
            refreshes += 1;
            true
        });

        assert_eq!(refreshes, 1);
    }

    #[test]
    fn the_loop_ends_when_the_service_is_gone() {
        let (sender, wake) = mpsc::channel();
        sender.send(()).unwrap();
        let mut refreshes = 0;

        refresh_when_told(&wake, || {
            refreshes += 1;
            false
        });

        assert_eq!(refreshes, 1, "it returns with a sender still alive");
    }
}
