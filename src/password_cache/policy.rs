//! What quick unlock decides, as pure functions: whether a fingerprint is
//! offered, and what a recall's outcome does to the sealed password. No OS
//! types and no I/O.

use std::time::Duration;

use crate::clock::Moment;
use crate::lock_cause::LockCause;

/// How long a database goes without an offer after the user cancels the
/// sheet.
pub(super) const COOLDOWN: Duration = Duration::from_secs(30);

/// Consecutive fingerprints that didn't match before the password is
/// discarded.
pub(super) const MAX_STRIKES: u8 = 3;

/// What is known of one database's sealed password, apart from the
/// ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Record {
    /// When the master password last unlocked the database: the TTL counts
    /// from here, and a recall never moves it.
    pub(super) enrolled_at: Moment,
    /// Fingerprints in a row that didn't match.
    pub(super) strikes: u8,
    /// No offer before this.
    pub(super) cooldown_until: Option<Moment>,
}

impl Record {
    pub(super) fn new(now: Moment) -> Record {
        Record {
            enrolled_at: now,
            strikes: 0,
            cooldown_until: None,
        }
    }

    /// How long the TTL has left.
    pub(super) fn remaining(&self, now: Moment, ttl: Duration) -> Duration {
        ttl.saturating_sub(now.saturating_duration_since(self.enrolled_at))
    }
}

/// Why no fingerprint is offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Skip {
    NoMaterial,
    /// The TTL has run out: the password is to be discarded.
    Expired,
    Cooling,
}

/// Whether a fingerprint is offered for a database whose sealed password is
/// described by `record` (`None`: there is none), with `ttl` as its TTL.
pub(super) fn offer(record: Option<&Record>, now: Moment, ttl: Duration) -> Result<(), Skip> {
    let record = record.ok_or(Skip::NoMaterial)?;
    if record.remaining(now, ttl).is_zero() {
        return Err(Skip::Expired);
    }
    if record.cooldown_until.is_some_and(|until| now < until) {
        return Err(Skip::Cooling);
    }
    Ok(())
}

/// How a recall ended, as the OS side maps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) enum Verdict {
    /// The fingerprint matched and the password came out.
    Opened,
    /// The user dismissed the sheet.
    Cancelled,
    /// The token was cancelled; the sheet is gone.
    Interrupted,
    /// The deadline came before an answer; the sheet is gone.
    TimedOut,
    /// No fingerprint can be read now: no reader, none enrolled, locked out
    /// after too many wrong fingers, no graphic session to draw in, or the
    /// system closed the sheet.
    Unavailable,
    /// The finger didn't match.
    NoMatch,
    /// The key can't open it any more: the enrolled fingers changed, or it
    /// is gone.
    Unusable,
}

/// What happens next to the request that asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Then {
    /// It unlocks with the password that came out.
    Unlock,
    /// It asks the password prompt.
    Prompt,
    /// It ends, as a prompt a lock ended does.
    Interrupted,
    /// It ends, as a prompt nobody answered does.
    TimedOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Ruling {
    /// Whether the sealed password stays.
    pub(super) keep: bool,
    pub(super) then: Then,
}

/// What `verdict` does to the sealed password `record` describes.
pub(super) fn rule(record: &mut Record, verdict: Verdict, now: Moment) -> Ruling {
    let (keep, then) = match verdict {
        Verdict::Opened => {
            record.strikes = 0;
            (true, Then::Unlock)
        }
        Verdict::Cancelled => {
            record.cooldown_until = Some(now + COOLDOWN);
            (true, Then::Prompt)
        }
        // Ending the sheet from outside ends its key, so there is nothing left
        // to keep.
        Verdict::Interrupted => (false, Then::Interrupted),
        Verdict::TimedOut => (false, Then::TimedOut),
        Verdict::Unavailable => (true, Then::Prompt),
        Verdict::NoMatch => {
            record.strikes = record.strikes.saturating_add(1);
            (record.strikes < MAX_STRIKES, Then::Prompt)
        }
        Verdict::Unusable => (false, Then::Prompt),
    };
    Ruling { keep, then }
}

/// Whether a lock for `cause` discards the sealed password. What the user
/// asked for, and leaving for another account, do; a screen lock, a sleep, an
/// idle timeout, a lost watch and a changed file leave it for the TTL. Every
/// cause is named: a new one doesn't compile until it is decided here.
pub(super) fn discards(cause: LockCause) -> bool {
    match cause {
        LockCause::UserRequest | LockCause::UserSwitch => true,
        LockCause::ScreenLock
        | LockCause::Sleep
        | LockCause::Idle
        | LockCause::WatchLost
        | LockCause::FileChanged => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one table of which locks discard: each cause, once.
    const DISCARDS: [(LockCause, bool); 7] = [
        (LockCause::UserRequest, true),
        (LockCause::UserSwitch, true),
        (LockCause::ScreenLock, false),
        (LockCause::Sleep, false),
        (LockCause::Idle, false),
        (LockCause::WatchLost, false),
        (LockCause::FileChanged, false),
    ];

    #[test]
    fn an_explicit_lock_and_a_user_switch_discard_and_no_other_cause_does() {
        for (cause, discard) in DISCARDS {
            assert_eq!(discards(cause), discard, "{cause:?}");
        }
    }

    #[test]
    fn the_table_names_every_cause_once() {
        for cause in LockCause::ALL {
            let rows = DISCARDS.iter().filter(|(row, _)| *row == cause).count();
            assert_eq!(rows, 1, "{cause:?}");
        }
        assert_eq!(DISCARDS.len(), LockCause::ALL.len());
    }

    const TTL: Duration = Duration::from_secs(3600);

    fn kept(then: Then) -> Ruling {
        Ruling { keep: true, then }
    }

    fn discarded(then: Then) -> Ruling {
        Ruling { keep: false, then }
    }

    #[test]
    fn a_fingerprint_is_offered_for_material_within_its_ttl() {
        let now = Moment::now();
        let record = Record::new(now);

        assert_eq!(offer(Some(&record), now, TTL), Ok(()));
        assert_eq!(
            offer(Some(&record), now + (TTL - Duration::from_secs(1)), TTL),
            Ok(())
        );
    }

    #[test]
    fn nothing_is_offered_without_material_or_after_the_ttl() {
        let now = Moment::now();
        let record = Record::new(now);

        assert_eq!(offer(None, now, TTL), Err(Skip::NoMaterial));
        assert_eq!(offer(Some(&record), now + TTL, TTL), Err(Skip::Expired));
        assert_eq!(
            offer(Some(&record), now + TTL + TTL, TTL),
            Err(Skip::Expired)
        );
    }

    #[test]
    fn nothing_is_offered_during_a_cooldown_and_it_ends() {
        let now = Moment::now();
        let mut record = Record::new(now);
        rule(&mut record, Verdict::Cancelled, now);

        assert_eq!(offer(Some(&record), now, TTL), Err(Skip::Cooling));
        assert_eq!(
            offer(Some(&record), now + COOLDOWN - Duration::from_secs(1), TTL),
            Err(Skip::Cooling)
        );
        assert_eq!(offer(Some(&record), now + COOLDOWN, TTL), Ok(()));
    }

    #[test]
    fn a_recall_does_not_move_the_ttl() {
        let now = Moment::now();
        let mut record = Record::new(now);
        let later = now + Duration::from_secs(1800);

        rule(&mut record, Verdict::Opened, later);

        assert_eq!(record.enrolled_at, now);
        assert_eq!(record.remaining(later, TTL), Duration::from_secs(1800));
    }

    #[test]
    fn the_ttl_left_counts_down_to_zero() {
        let now = Moment::now();
        let record = Record::new(now);

        assert_eq!(record.remaining(now, TTL), TTL);
        assert_eq!(record.remaining(now + TTL * 2, TTL), Duration::ZERO);
    }

    #[test]
    fn a_match_unlocks_and_clears_the_strikes() {
        let now = Moment::now();
        let mut record = Record::new(now);
        rule(&mut record, Verdict::NoMatch, now);

        assert_eq!(rule(&mut record, Verdict::Opened, now), kept(Then::Unlock));
        assert_eq!(record.strikes, 0);
    }

    #[test]
    fn a_cancel_keeps_the_password_with_no_strike_and_asks_the_prompt() {
        let now = Moment::now();
        let mut record = Record::new(now);

        for _ in 0..10 {
            assert_eq!(
                rule(&mut record, Verdict::Cancelled, now),
                kept(Then::Prompt)
            );
        }

        assert_eq!(record.strikes, 0);
        assert_eq!(record.cooldown_until, Some(now + COOLDOWN));
    }

    #[test]
    fn the_third_fingerprint_in_a_row_that_does_not_match_discards() {
        let now = Moment::now();
        let mut record = Record::new(now);

        for _ in 1..MAX_STRIKES {
            assert_eq!(rule(&mut record, Verdict::NoMatch, now), kept(Then::Prompt));
        }

        assert_eq!(
            rule(&mut record, Verdict::NoMatch, now),
            discarded(Then::Prompt)
        );
    }

    #[test]
    fn a_cancel_between_misses_does_not_clear_them() {
        let now = Moment::now();
        let mut record = Record::new(now);
        rule(&mut record, Verdict::NoMatch, now);
        rule(&mut record, Verdict::Cancelled, now);
        rule(&mut record, Verdict::NoMatch, now);

        assert_eq!(record.strikes, 2);
        assert_eq!(
            rule(&mut record, Verdict::NoMatch, now),
            discarded(Then::Prompt)
        );
    }

    #[test]
    fn a_reader_that_cannot_be_used_keeps_the_password_with_no_strike() {
        let now = Moment::now();
        let mut record = Record::new(now);

        assert_eq!(
            rule(&mut record, Verdict::Unavailable, now),
            kept(Then::Prompt)
        );

        assert_eq!(record, Record::new(now));
    }

    #[test]
    fn a_key_that_cannot_open_it_discards() {
        let now = Moment::now();
        let mut record = Record::new(now);

        assert_eq!(
            rule(&mut record, Verdict::Unusable, now),
            discarded(Then::Prompt)
        );
    }

    #[test]
    fn an_interrupt_and_a_timeout_end_the_request_and_the_key_with_no_strike_or_cooldown() {
        for (verdict, then) in [
            (Verdict::Interrupted, Then::Interrupted),
            (Verdict::TimedOut, Then::TimedOut),
        ] {
            let now = Moment::now();
            let mut record = Record::new(now);

            assert_eq!(rule(&mut record, verdict, now), discarded(then));
            assert_eq!(record, Record::new(now));
        }
    }
}
