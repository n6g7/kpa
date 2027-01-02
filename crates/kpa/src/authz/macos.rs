//! macOS: the desktop is the daemon's own audit session. A requester is on
//! it when the audit session its token named when it connected is the
//! display session's, which the OS side of `auto_lock` has only while the
//! daemon's session has graphic access. The origin tests build for a
//! desktop peer counts as on it whichever session that is.

use crate::authn::{Origin, Requester};
use crate::display_session::SessionId;

/// Whether `requester` runs in the audit session `session`.
pub(super) fn on_desktop(requester: &Requester, session: &SessionId) -> bool {
    requester.origin == Origin::desktop()
        || requester
            .origin
            .as_text()
            .is_some_and(|origin| !origin.is_empty() && origin == session.as_str())
}

#[cfg(test)]
mod tests {
    use super::super::on_desktop;
    use super::*;
    use crate::display_session::DisplaySession;

    fn requester(origin: Origin) -> Requester {
        Requester {
            uid: crate::authn::process_uid(),
            origin,
            command: None,
            terminal: None,
            preferred: None,
        }
    }

    fn display(id: &str) -> DisplaySession {
        DisplaySession::new(id, false, true)
    }

    #[test]
    fn the_desktop_is_the_display_sessions_audit_session() {
        let peer = requester(Origin::from_text("100020"));
        assert!(on_desktop(&peer, &display("100020")));
        assert!(!on_desktop(&peer, &display("100021")));
        assert!(!on_desktop(&peer, &DisplaySession::None));
    }

    #[test]
    fn a_session_id_that_only_starts_like_the_display_sessions_is_outside() {
        let peer = requester(Origin::from_text("1000200"));
        assert!(!on_desktop(&peer, &display("100020")));
    }

    #[test]
    fn a_peer_whose_session_was_not_read_is_outside() {
        assert!(!on_desktop(
            &requester(Origin::unknown()),
            &display("100020")
        ));
        assert!(!on_desktop(&requester(Origin::unknown()), &display("")));
        assert!(!on_desktop(&requester(Origin::from_text("")), &display("")));
    }

    #[test]
    fn the_origins_tests_use_are_the_desktop_and_outside_it() {
        for session in ["3", "test", "100020"] {
            assert!(on_desktop(&requester(Origin::desktop()), &display(session)));
            assert!(!on_desktop(
                &requester(Origin::outside()),
                &display(session)
            ));
        }
    }
}
