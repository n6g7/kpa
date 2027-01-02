//! What kpa's own socket lets a request do, decided against the display
//! session as it is when the request is answered: where a `copy` may put its
//! secret. Pure: a requester and a display session in, what the request may
//! use or its refusal out.

use super::proto::CopyError;
use crate::authn::Requester;
use crate::authz::may_receive_secret;
use crate::display_session::DisplaySession;

/// The display session whose clipboard a `copy` from `requester` may put
/// its secret on: the requester is on the desktop, and the display session
/// is active and not locked (`docs/headless.md` § 5). Anything else is
/// `no_display`, and the clipboard is never touched. It is the display
/// session itself that comes back, not just its id: the clipboard backend
/// judges the compositor against it.
pub fn authorize_copy<'s>(
    requester: &Requester,
    display_session: &'s DisplaySession,
) -> Result<&'s DisplaySession, CopyError> {
    may_receive_secret(requester, display_session)
        .then_some(display_session)
        .ok_or(CopyError::NoDisplay)
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::authn::Origin;

    fn requester(origin: Origin) -> Requester {
        Requester {
            uid: crate::authn::process_uid(),
            origin,
            command: None,
            terminal: None,
            preferred: None,
        }
    }

    fn unlocked(id: &str, active: bool) -> DisplaySession {
        DisplaySession::new(id, false, active)
    }

    fn locked(id: &str) -> DisplaySession {
        DisplaySession::new(id, true, true)
    }

    /// `docs/headless.md` § 5: `copy` needs a requester on the desktop, an
    /// active display session, and `LockedHint` false; every other
    /// combination gets `no_display`.
    #[test]
    fn only_a_desktop_requester_on_an_active_unlocked_display_session_may_copy() {
        let (desktop, outside) = (requester(Origin::desktop()), requester(Origin::outside()));
        let active = unlocked("3", true);
        assert_eq!(authorize_copy(&desktop, &active), Ok(&active));
        for (requester, display_session) in [
            (&outside, unlocked("3", true)),
            (&desktop, locked("3")),
            (&outside, locked("3")),
            (&desktop, unlocked("3", false)),
            (&outside, unlocked("3", false)),
            (&desktop, DisplaySession::None),
            (&outside, DisplaySession::None),
        ] {
            assert_eq!(
                authorize_copy(requester, &display_session),
                Err(CopyError::NoDisplay),
                "{requester:?} on {display_session:?}"
            );
        }
    }
}
