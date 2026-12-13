//! Who may do what, about a [`Requester`], decided when a request is
//! answered against the display session as it is then
//! (`docs/headless.md` §§ 2, 3 and 5).
//!
//! These are the checks every front end shares (`may_connect`, `on_desktop`,
//! `display_allows_prompt`, `may_prompt_on_screen`, `may_receive_secret`).
//! Each front end builds its own policy on them: `control::authz` for kpa's
//! own socket, `ssh_agent::authz` for the agent, and the tray (which has no
//! requester) asks `display_allows_prompt` alone.
//!
//! A requester holds facts read from its socket. Whether it runs on the
//! desktop is not one of them: it depends on which session is the display
//! session now, and a connection outlives sessions. So each decision here
//! takes the requester and the current [`DisplaySession`], and nothing
//! caches the answer. Every function is pure.
//!
//! This decides where to ask, not who may ask: a same-uid process can move
//! work into another cgroup (NG-1). Every failure, from an origin that
//! wasn't read to one that doesn't parse, counts as outside the desktop.
//! [`on_desktop`] is the one place a requester's [`Origin`] is judged, and
//! how that is done is the OS's (`linux.rs`).
//!
//! [`Origin`]: crate::authn::Origin

use crate::authn::Requester;
use crate::display_session::DisplaySession;

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;

/// Whether `requester` may talk to the daemon at all: only `owner`, the
/// daemon's own user, may.
pub fn may_connect(requester: &Requester, owner: u32) -> bool {
    requester.uid == owner
}

/// Whether `requester` runs on the desktop of `display_session`: where the
/// compositor and everything it spawns live.
pub fn on_desktop(requester: &Requester, display_session: &DisplaySession) -> bool {
    display_session
        .id()
        .is_some_and(|session| imp::on_desktop(requester, session))
}

/// Whether a prompt may be raised on screen at all: there is a display
/// session, and it isn't known to be locked. Never reads `active`: an
/// inactive display session (a VT switch) still shows a prompt.
pub fn display_allows_prompt(display_session: &DisplaySession) -> bool {
    matches!(display_session, DisplaySession::Unlocked { .. })
}

/// Whether a prompt may be raised on screen for `requester`: it runs on the
/// desktop, and the display session allows a prompt.
pub fn may_prompt_on_screen(requester: &Requester, display_session: &DisplaySession) -> bool {
    on_desktop(requester, display_session) && display_allows_prompt(display_session)
}

/// Whether a secret may go to `requester`: it runs on the desktop, and the
/// display session is active and not locked (`docs/headless.md` § 5), so
/// that whoever receives it is at the desk. The gate of `copy`, and of the
/// browser socket, whose every answer needs it.
pub fn may_receive_secret(requester: &Requester, display_session: &DisplaySession) -> bool {
    matches!(
        display_session,
        DisplaySession::Unlocked { active: true, .. }
    ) && on_desktop(requester, display_session)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authn::{Origin, process_uid};

    const SESSION: &str = "3";

    fn requester(origin: Origin) -> Requester {
        Requester {
            uid: process_uid(),
            origin,
            command: None,
            terminal: None,
            preferred: None,
        }
    }

    fn unlocked(id: &str, active: bool) -> DisplaySession {
        DisplaySession::Unlocked {
            id: id.into(),
            active,
        }
    }

    fn locked(id: &str) -> DisplaySession {
        DisplaySession::Locked {
            id: id.into(),
            active: true,
        }
    }

    #[test]
    fn nothing_is_the_desktop_without_a_display_session() {
        let requester = requester(Origin::desktop());
        assert!(on_desktop(&requester, &unlocked(SESSION, true)));
        assert!(!on_desktop(&requester, &DisplaySession::None));
    }

    #[test]
    fn a_requester_whose_origin_was_not_read_is_outside() {
        assert!(!on_desktop(
            &requester(Origin::unknown()),
            &unlocked(SESSION, true)
        ));
    }

    #[test]
    fn only_a_requester_on_the_desktop_may_prompt_and_not_while_locked() {
        let (desktop, outside) = (requester(Origin::desktop()), requester(Origin::outside()));
        assert!(may_prompt_on_screen(&desktop, &unlocked(SESSION, true)));
        assert!(!may_prompt_on_screen(&desktop, &locked(SESSION)));
        assert!(!may_prompt_on_screen(&outside, &unlocked(SESSION, true)));
        assert!(!may_prompt_on_screen(&outside, &locked(SESSION)));
        assert!(!may_prompt_on_screen(&outside, &DisplaySession::None));
    }

    /// `may_prompt_on_screen` never reads `active`: an inactive display
    /// session (a VT switch) is treated like an active one for prompting.
    #[test]
    fn may_prompt_ignores_whether_the_display_session_is_active() {
        assert!(may_prompt_on_screen(
            &requester(Origin::desktop()),
            &unlocked(SESSION, false)
        ));
        assert!(display_allows_prompt(&unlocked(SESSION, false)));
    }

    /// A prompt needs a display session that isn't known to be locked, and
    /// that is all the tray asks: it has no requester to place.
    #[test]
    fn a_prompt_needs_a_display_session_that_is_not_locked() {
        assert!(display_allows_prompt(&unlocked(SESSION, true)));
        assert!(!display_allows_prompt(&locked(SESSION)));
        assert!(!display_allows_prompt(&DisplaySession::None));
    }

    /// `docs/headless.md` § 5: a secret goes to a requester on the desktop,
    /// while the display session is active and not locked; every other
    /// combination gets none.
    #[test]
    fn only_a_desktop_requester_on_an_active_unlocked_display_session_may_receive_a_secret() {
        let (desktop, outside) = (requester(Origin::desktop()), requester(Origin::outside()));
        let unknown = requester(Origin::unknown());
        assert!(may_receive_secret(&desktop, &unlocked(SESSION, true)));
        for (requester, display_session) in [
            (&outside, unlocked(SESSION, true)),
            (&desktop, locked(SESSION)),
            (&outside, locked(SESSION)),
            (&desktop, unlocked(SESSION, false)),
            (&outside, unlocked(SESSION, false)),
            (&desktop, DisplaySession::None),
            (&outside, DisplaySession::None),
            (&unknown, unlocked(SESSION, true)),
        ] {
            assert!(
                !may_receive_secret(requester, &display_session),
                "{requester:?} on {display_session:?}"
            );
        }
    }

    #[test]
    fn only_the_daemons_own_user_may_connect() {
        let requester = requester(Origin::desktop());
        assert!(may_connect(&requester, process_uid()));
        assert!(!may_connect(&requester, process_uid().wrapping_add(1)));
    }
}
