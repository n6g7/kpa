//! The freshness guard: a database whose content is no longer the one it was
//! read from is locked before anything reads it (`docs/threat-model.md`
//! T-12).
//!
//! A database is checked by its source's metadata first and then by a second
//! read of its bytes, compared with the digest taken at unlock
//! (`file::is_unchanged`): a store through a shared writable mapping moves
//! no timestamp.
//!
//! The check runs without the core's lock. A metadata call or a read can
//! stall for good on a network or FUSE mount whose server is gone, and with
//! the core's one mutex held that would stall every lock behind it. So a
//! check copies what it needs under the lock, releases it, checks the source
//! on helper threads under a deadline, takes the lock again and applies the
//! verdict only if no lock has come in meanwhile: the slot's token is the one
//! it copied.

use std::fmt;
use std::sync::{Arc, MutexGuard, mpsc};
use std::time::{Duration, Instant};

use super::file::{self, Stamp};
use super::source::Source;
use super::{Covered, Databases, Slot, Sources};
use crate::cancel::CancelToken;
use crate::lock_cause::LockCause;
use crate::log;

/// How long a check waits for its sources: the metadata and, for a source
/// whose metadata matches, the read of its bytes (at most 128 MiB, from the
/// page cache when it is warm). A source that hasn't answered by then counts
/// as changed, which locks its database: the fail-safe answer.
///
/// A healthy mount answers a `stat` in milliseconds and a database's read in
/// a few more, so this only bounds how long the caller of `open`,
/// `begin_unlock` or `drop_stale` waits; the locks don't wait behind a check
/// at all. A thread per source, rather than one worker
/// for all, keeps a hung mount from reading as a change on every other
/// mount. And threads don't pile up behind a hung one: the timeout locks the
/// database, and a locked database is not looked at again until it is
/// unlocked again, so a hung call costs a thread until it returns, plus the
/// callers that were already inside the check.
const CHECK_DEADLINE: Duration = Duration::from_secs(2);

/// What a check copies under the core's lock.
struct Check {
    source: Arc<dyn Source>,
    /// The stamp the database had when it was read.
    stamp: Stamp,
    /// The unlock the stamp belongs to: a lock replaces the slot's source, so
    /// this token is still the slot's only while no lock has come in.
    token: CancelToken,
}

/// Why the freshness guard locked a database.
enum Why {
    /// Its content is no longer the one it was read from.
    Changed,
    /// Its source did not answer within the deadline.
    Unanswered(Duration),
}

impl Why {
    /// Why a database with `verdict` (`None`: no answer) is locked, `None` if
    /// it is unchanged.
    fn of(verdict: Option<bool>, deadline: Duration) -> Option<Why> {
        match verdict {
            Some(true) => None,
            Some(false) => Some(Why::Changed),
            None => Some(Why::Unanswered(deadline)),
        }
    }
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Why::Changed => write!(f, "file changed"),
            Why::Unanswered(deadline) => write!(f, "file did not answer in {deadline:?}"),
        }
    }
}

/// A lock the guard made: the token of the unlock it ended, and why.
pub(super) struct Ended {
    token: CancelToken,
    why: Why,
}

impl Slot {
    /// What the freshness guard needs to check this slot's database, `None`
    /// if it is locked.
    fn freshness_check(&self, sources: &Sources) -> Option<Check> {
        let loaded = self.loaded.as_ref()?;
        Some(Check {
            source: Arc::clone(&sources.database),
            stamp: loaded.stamp.clone(),
            token: self.source.token(),
        })
    }
}

impl Databases {
    /// The core's lock, with `index`'s freshness check applied: if its
    /// database has changed, or its source did not answer in time, the
    /// database is locked, and the lock is returned for the caller to log and tell the observers of
    /// ([`Databases::logged`]), once it has released the core's lock.
    ///
    /// The check is made before the lock is handed back and nothing can lock
    /// or unlock the database in between, so a caller that goes on under the
    /// lock goes on with a database that was checked. The check itself is
    /// still before its use: a file can change after it (`docs/threat-model.md`
    /// T-12).
    pub(super) fn checked_slots(&self, index: usize) -> (MutexGuard<'_, Vec<Slot>>, Option<Ended>) {
        #[cfg(any(test, feature = "testing"))]
        self.freshness_checks
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.checked_slots_with(index, CHECK_DEADLINE)
    }

    /// [`Databases::checked_slots`] with its deadline given, so that a test
    /// can make a source stall.
    pub(super) fn checked_slots_with(
        &self,
        index: usize,
        deadline: Duration,
    ) -> (MutexGuard<'_, Vec<Slot>>, Option<Ended>) {
        // Looks again when a lock came in during the check. That can't spin:
        // a pass is repeated only if the database was locked and then unlocked
        // again meanwhile (a lock alone leaves nothing to check), and each
        // pass needs a lock and a fresh unlock in between.
        loop {
            let slots = self.slots();
            let Some(check) = slots[index].freshness_check(&self.sources[index]) else {
                return (slots, None);
            };
            drop(slots);

            let verdict = unchanged_within([(check.source, check.stamp)], deadline)[0];

            let mut slots = self.slots();
            if slots[index].source.token() != check.token {
                continue;
            }
            let Some(why) = Why::of(verdict, deadline) else {
                return (slots, None);
            };
            let token = self.lock_slot(&mut slots[index], index, LockCause::FileChanged);
            return (slots, Some(Ended { token, why }));
        }
    }

    /// The freshness guard for the named databases: locks each whose content
    /// has changed, or whose source did not answer in time, then tells the
    /// observers. One deadline covers all the sources.
    pub fn drop_stale<'a>(&self, names: impl IntoIterator<Item = &'a str>) {
        self.drop_stale_with(names, CHECK_DEADLINE);
    }

    /// [`Databases::drop_stale`] with its deadline given.
    pub(super) fn drop_stale_with<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
        deadline: Duration,
    ) {
        let mut indices = Vec::new();
        for name in names {
            if let Some(index) = self.index(name)
                && !indices.contains(&index)
            {
                indices.push(index);
            }
        }
        let checks: Vec<(usize, Check)> = {
            let slots = self.slots();
            indices
                .into_iter()
                .filter_map(|index| {
                    let check = slots[index].freshness_check(&self.sources[index])?;
                    Some((index, check))
                })
                .collect()
        };
        if checks.is_empty() {
            return;
        }
        let verdicts = unchanged_within(
            checks
                .iter()
                .map(|(_, check)| (Arc::clone(&check.source), check.stamp.clone())),
            deadline,
        );

        let ended: Vec<(usize, Ended)> = {
            let mut slots = self.slots();
            checks
                .into_iter()
                .zip(verdicts)
                .filter_map(|((index, check), verdict)| {
                    // A lock since the copy has made the verdict moot.
                    if slots[index].source.token() != check.token {
                        return None;
                    }
                    let why = Why::of(verdict, deadline)?;
                    let token = self.lock_slot(&mut slots[index], index, LockCause::FileChanged);
                    Some((index, Ended { token, why }))
                })
                .collect()
        };
        let covered: Vec<Covered> = ended
            .into_iter()
            .map(|(index, ended)| self.logged(index, ended))
            .collect();
        self.tell_locked(&covered);
    }

    /// Logs a lock the guard made, with its reason, and says which database
    /// and unlock it covered. Not under the core's lock: a write to the log
    /// can stall.
    pub(super) fn logged(&self, index: usize, ended: Ended) -> Covered {
        log::info(format_args!(
            "locked {:?} ({})",
            self.served[index].name, ended.why
        ));
        self.covered(index, ended.token)
    }
}

/// Whether each database is still the one its stamp was taken from, in the
/// order given, `None` for one whose source has not answered. Each source is
/// checked on a thread of its own, all under one `deadline`: a source that has
/// not answered by then, and one whose thread could not be started, have no
/// answer, which the guard reads as changed.
fn unchanged_within(
    sources: impl IntoIterator<Item = (Arc<dyn Source>, Stamp)>,
    deadline: Duration,
) -> Vec<Option<bool>> {
    let sources: Vec<_> = sources.into_iter().collect();
    let mut verdicts = vec![None; sources.len()];
    let (answers, answered) = mpsc::channel();
    for (position, (source, stamp)) in sources.into_iter().enumerate() {
        let answers = answers.clone();
        // A thread that can't be started never answers.
        let _ = std::thread::Builder::new()
            .name("freshness-check".to_string())
            .spawn(move || {
                let _ = answers.send((position, file::is_unchanged(source.as_ref(), &stamp)));
            });
    }
    drop(answers);

    let deadline = Instant::now() + deadline;
    // Ends when every thread has answered, or at the deadline.
    while let Ok((position, unchanged)) =
        answered.recv_timeout(deadline.saturating_duration_since(Instant::now()))
    {
        verdicts[position] = Some(unchanged);
    }
    verdicts
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEADLINE: Duration = Duration::from_secs(2);

    /// A file that answered "unchanged" is not locked; a changed one and one
    /// that didn't answer are, each for its own reason, as the log says it.
    #[test]
    fn a_lock_says_whether_the_file_changed_or_did_not_answer() {
        assert!(Why::of(Some(true), DEADLINE).is_none());
        assert_eq!(
            Why::of(Some(false), DEADLINE).unwrap().to_string(),
            "file changed"
        );
        assert_eq!(
            Why::of(None, DEADLINE).unwrap().to_string(),
            "file did not answer in 2s"
        );
    }
}
