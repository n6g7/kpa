//! The passkeys the user approved under `confirm = "once"` (`docs/browser.md`
//! § 8), held per database and per unlock, in memory only. [`PasskeyApprovals`]
//! is an observer of the core: a lock drops what it ended.
//!
//! What is held is the uuid of the passkey's entry, nothing of the database's
//! values. Within one unlock the entries can't change (a changed file locks
//! the database), so an entry's uuid names the same passkey for as long as the
//! approval lasts.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use uuid::Uuid;

use crate::cancel::CancelToken;
use crate::databases::{Databases, Observer, Open};
use crate::passkeys::Passkey;

/// The passkeys the user approved under `confirm = "once"`, per database and
/// per unlock. Its own lock is the last in the order (the core's, then this)
/// and is never held while calling the core.
///
/// Each call that reads or writes takes the guard of the database it is about,
/// so the caller shows it holds it, and the state a call sees is the one of
/// that guard's unlock. State tagged with another unlock's token reads as
/// empty; a write replaces it.
#[derive(Default)]
pub struct PasskeyApprovals {
    held: Mutex<HashMap<String, Held>>,
}

/// One database's approvals: those of the unlock `unlock` is the token of.
struct Held {
    unlock: CancelToken,
    /// The entries of the passkeys approved in that unlock.
    passkeys: HashSet<Uuid>,
}

impl PasskeyApprovals {
    pub fn new() -> PasskeyApprovals {
        PasskeyApprovals::default()
    }

    fn held(&self) -> MutexGuard<'_, HashMap<String, Held>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `passkey` was approved in the unlock `open` is in.
    pub(super) fn holds(&self, open: &Open<'_>, passkey: &Passkey) -> bool {
        let unlock = open.unlock_token();
        self.held()
            .get(open.name())
            .is_some_and(|state| state.unlock == unlock && state.passkeys.contains(&passkey.entry))
    }

    /// Keeps the approval of `passkey` until the lock that ends the unlock
    /// `open` is in, replacing what is kept for another unlock of the database.
    pub(super) fn grant(&self, open: &Open<'_>, passkey: &Passkey) {
        let unlock = open.unlock_token();
        let mut held = self.held();
        let state = held.entry(open.name().to_string()).or_insert_with(|| Held {
            unlock: unlock.clone(),
            passkeys: HashSet::new(),
        });
        if state.unlock != unlock {
            *state = Held {
                unlock,
                passkeys: HashSet::new(),
            };
        }
        state.passkeys.insert(passkey.entry);
    }
}

impl Observer for PasskeyApprovals {
    /// Drops `db`'s approvals if they are tagged with `unlock`, and nothing
    /// else: a late notice for an old unlock leaves a new unlock's approvals.
    fn locked(&self, _: &Databases, db: &str, unlock: &CancelToken) {
        let mut held = self.held();
        if held.get(db).is_some_and(|state| state.unlock == *unlock) {
            held.remove(db);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::databases::testing::TestEntry;
    use crate::frontends::browser::testing::{Fixture, passkey_entry, passkey_fixture};
    use crate::lock_cause::LockCause;
    use crate::passkeys::{self, Algorithm};

    /// `personal` and `work`, each unlocked from a file that holds two passkeys
    /// for `example.org`, `a` and `b`: an unlock again finds the same entries,
    /// with the same uuids.
    fn fixture() -> Fixture {
        let fx = passkey_fixture(&[("personal", true), ("work", true)]);
        for db in ["personal", "work"] {
            fx.unlock_file_holding(db, entries());
        }
        fx
    }

    fn entries() -> Vec<TestEntry> {
        vec![
            passkey_entry("a", "example.org", "id-a", Algorithm::Es256),
            passkey_entry("b", "example.org", "id-b", Algorithm::Es256),
        ]
    }

    /// A lock, then an unlock of the same file.
    fn unlock_again(fx: &Fixture, db: &str) {
        fx.databases
            .lock(db, LockCause::UserRequest)
            .expect("configured");
        fx.unlock(db);
    }

    /// The passkey of the account `account` as database `db` holds it.
    fn passkey(fx: &Fixture, db: &str, account: &str) -> Passkey {
        let open = fx.databases.open(db).expect("unlocked");
        passkeys::answering(&open, "example.org", &[])
            .into_iter()
            .find(|passkey| passkey.account == account)
            .expect("the account has a passkey")
    }

    fn holds(fx: &Fixture, db: &str, passkey: &Passkey) -> bool {
        let open = fx.databases.open(db).expect("unlocked");
        fx.api.passkey_approvals.holds(&open, passkey)
    }

    fn grant(fx: &Fixture, db: &str, passkey: &Passkey) {
        let open = fx.databases.open(db).expect("unlocked");
        fx.api.passkey_approvals.grant(&open, passkey);
    }

    /// An approval is for the passkey approved, and nothing is held before one.
    #[test]
    fn an_approval_is_held_for_the_passkey_that_was_approved_and_no_other() {
        let fx = fixture();
        let (a, b) = (passkey(&fx, "personal", "a"), passkey(&fx, "personal", "b"));
        assert!(!holds(&fx, "personal", &a));

        grant(&fx, "personal", &a);

        assert!(holds(&fx, "personal", &a));
        assert!(!holds(&fx, "personal", &b));
    }

    /// An approval is one database's: another database holds none, and a lock
    /// of that other database leaves it.
    #[test]
    fn two_databases_keep_their_approvals_apart() {
        let fx = fixture();
        let personal = passkey(&fx, "personal", "a");
        let work = passkey(&fx, "work", "a");
        grant(&fx, "personal", &personal);
        assert!(holds(&fx, "personal", &personal));
        assert!(!holds(&fx, "work", &work));

        grant(&fx, "work", &work);
        fx.databases
            .lock("personal", LockCause::UserRequest)
            .expect("configured");
        assert!(holds(&fx, "work", &work));
    }

    /// Granting twice is granting once, and the approvals of one unlock add up.
    #[test]
    fn a_grant_is_idempotent_and_the_grants_of_one_unlock_add_up() {
        let fx = fixture();
        let (a, b) = (passkey(&fx, "personal", "a"), passkey(&fx, "personal", "b"));
        grant(&fx, "personal", &a);
        grant(&fx, "personal", &a);
        assert_eq!(
            fx.api.passkey_approvals.held()["personal"].passkeys.len(),
            1
        );
        grant(&fx, "personal", &b);

        assert!(holds(&fx, "personal", &a));
        assert!(holds(&fx, "personal", &b));
        assert_eq!(
            fx.api.passkey_approvals.held()["personal"].passkeys.len(),
            2
        );
    }

    /// The lock that ends the unlock ends its approvals, and the next unlock of
    /// the same file, whose passkey is the same one, starts with none. Another
    /// database's lock leaves them.
    #[test]
    fn a_lock_ends_the_approvals_of_its_unlock() {
        let fx = fixture();
        let a = passkey(&fx, "personal", "a");
        grant(&fx, "personal", &a);

        fx.databases
            .lock("work", LockCause::UserRequest)
            .expect("configured");
        assert!(holds(&fx, "personal", &a));

        unlock_again(&fx, "personal");
        let again = passkey(&fx, "personal", "a");
        assert_eq!(again.entry, a.entry);
        assert!(!holds(&fx, "personal", &again));
        assert!(!fx.api.passkey_approvals.held().contains_key("personal"));
    }

    /// A notice of an old unlock's lock that comes after the new unlock
    /// leaves the new unlock's approvals.
    #[test]
    fn a_late_notice_for_an_old_unlock_leaves_the_new_unlocks_approvals() {
        let fx = fixture();
        let old = fx
            .databases
            .open("personal")
            .expect("unlocked")
            .unlock_token();
        unlock_again(&fx, "personal");
        let a = passkey(&fx, "personal", "a");
        grant(&fx, "personal", &a);

        fx.api
            .passkey_approvals
            .locked(&fx.databases, "personal", &old);

        assert!(holds(&fx, "personal", &a));
    }

    /// What the map still holds for another unlock reads as empty, and a grant
    /// replaces it rather than adding to it.
    #[test]
    fn approvals_of_another_unlock_read_as_empty_and_a_grant_replaces_them() {
        let fx = fixture();
        let a = passkey(&fx, "personal", "a");
        grant(&fx, "personal", &a);
        // The old unlock's state is still in the map, as if its notice were late.
        let stale = fx.api.passkey_approvals.held().remove("personal").unwrap();
        unlock_again(&fx, "personal");
        fx.api
            .passkey_approvals
            .held()
            .insert("personal".to_string(), stale);
        let a = passkey(&fx, "personal", "a");
        let b = passkey(&fx, "personal", "b");

        assert!(!holds(&fx, "personal", &a));

        grant(&fx, "personal", &b);

        assert!(holds(&fx, "personal", &b));
        assert!(!holds(&fx, "personal", &a));
        assert_eq!(
            fx.api.passkey_approvals.held()["personal"].passkeys.len(),
            1
        );
    }
}
