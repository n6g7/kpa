//! What the session dictionary says about the display session, as a pure
//! function over a dictionary-like input.
//!
//! macOS's own keys, as `CGSessionCopyCurrentDictionary` has them:
//!
//! - `CGSSessionScreenIsLocked` is 1 while the screen is locked and absent
//!   while it isn't.
//! - `kCGSSessionOnConsoleKey` says whether the session is the one on the
//!   console. A user who switches to another account leaves theirs off it,
//!   where the dictionary shows no locked key either.
//!
//! So an unlocked key says nothing by itself: a session is one a prompt can
//! go to only when it is on the console *and* unlocked. A session off the
//! console counts as locked, since the Mac is in someone else's hands.

use crate::display_session::{DisplaySession, SessionId};

/// The key that is 1 while the screen is locked.
pub(super) const SCREEN_IS_LOCKED: &str = "CGSSessionScreenIsLocked";

/// The key that says whether the session is on the console.
pub(super) const ON_CONSOLE: &str = "kCGSSessionOnConsoleKey";

/// The display session `id` as `dictionary` says it: `number` gives the
/// number or boolean a key holds, if it has one. No dictionary is no
/// display session.
pub(super) fn display_session(
    id: &SessionId,
    dictionary: Option<impl Fn(&str) -> Option<i64>>,
) -> DisplaySession {
    let Some(number) = dictionary else {
        return DisplaySession::None;
    };
    let locked = number(SCREEN_IS_LOCKED).is_some_and(|value| value != 0);
    let on_console = number(ON_CONSOLE) == Some(1);
    DisplaySession::new(id.clone(), locked || !on_console, on_console)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn id() -> SessionId {
        "100020".into()
    }

    /// The display session for a dictionary holding `entries`.
    fn read(entries: &[(&str, i64)]) -> DisplaySession {
        let dictionary: HashMap<&str, i64> = entries.iter().copied().collect();
        display_session(&id(), Some(|key: &str| dictionary.get(key).copied()))
    }

    #[test]
    fn no_dictionary_is_no_display_session() {
        let none: Option<fn(&str) -> Option<i64>> = None;
        assert_eq!(display_session(&id(), none), DisplaySession::None);
    }

    #[test]
    fn a_session_on_the_console_with_no_locked_key_is_unlocked_and_active() {
        assert_eq!(
            read(&[(ON_CONSOLE, 1)]),
            DisplaySession::Unlocked {
                id: id(),
                active: true
            }
        );
    }

    #[test]
    fn a_locked_key_of_1_is_a_locked_session() {
        assert_eq!(
            read(&[(ON_CONSOLE, 1), (SCREEN_IS_LOCKED, 1)]),
            DisplaySession::Locked {
                id: id(),
                active: true
            }
        );
    }

    #[test]
    fn a_locked_key_of_0_is_not_a_lock() {
        assert!(!read(&[(ON_CONSOLE, 1), (SCREEN_IS_LOCKED, 0)]).is_locked());
    }

    /// A user switch sends the unlock of the old session while it is
    /// already off the console, so an unlocked key alone never makes a
    /// session that a prompt can go to.
    #[test]
    fn a_session_off_the_console_is_locked_and_inactive_whatever_the_locked_key_says() {
        for locked in [None, Some(1)] {
            let mut entries = vec![(ON_CONSOLE, 0)];
            entries.extend(locked.map(|value| (SCREEN_IS_LOCKED, value)));
            assert_eq!(
                read(&entries),
                DisplaySession::Locked {
                    id: id(),
                    active: false
                },
                "{entries:?}"
            );
        }
    }

    #[test]
    fn a_dictionary_that_does_not_say_whether_it_is_on_the_console_is_locked() {
        assert!(read(&[]).is_locked());
    }
}
