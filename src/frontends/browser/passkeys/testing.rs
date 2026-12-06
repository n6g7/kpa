//! What the tests of the passkey sign-in share: candidates without a database
//! behind them.

use super::candidates::Candidate;
use crate::cancel::CancelToken;
use crate::databases::Databases;
use crate::frontends::browser::testing::passkey_entry;
use crate::passkeys::{self, Algorithm};

/// A candidate in the database `db`, whose account is `account`, for
/// `example.org`, with `unlock` as the token of its database's unlock. It has
/// no database behind it: it only stands for one.
pub(super) fn candidate(db: &str, account: &str, unlock: &CancelToken) -> Candidate {
    let databases = Databases::with_entries_for_test(vec![passkey_entry(
        account,
        "example.org",
        "id",
        Algorithm::Es256,
    )]);
    let open = databases.open("personal").expect("unlocked");
    let mut found = passkeys::answering(&open, "example.org", &[]);
    Candidate {
        db: db.to_string(),
        unlock: unlock.clone(),
        passkey: found.remove(0),
    }
}
