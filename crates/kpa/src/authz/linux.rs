//! Linux: the desktop is a cgroup, judged against logind's session.

use crate::authn::Requester;
use crate::display_session::SessionId;

/// Whether `requester` runs on the desktop of the logind session `session`:
/// under the user's service manager, or in the display session's scope.
pub(super) fn on_desktop(requester: &Requester, session: &SessionId) -> bool {
    in_desktop_cgroup(requester, session.as_str())
}

/// Whether the requester's cgroup is the desktop of the logind session
/// `session`.
///
/// Only the unified hierarchy's line (`0::<path>`) is read: there must be
/// exactly one, with an absolute path (a cgroup namespace shows a path
/// outside it as `/..`, which fails the prefix check anyway). The desktop is
/// a path under `/user.slice/user-<uid>.slice/`, in either
/// `user@<uid>.service` or `session-<session>.scope`.
fn in_desktop_cgroup(requester: &Requester, session: &str) -> bool {
    let Some(cgroup) = requester.origin.as_text() else {
        return false;
    };
    if session.is_empty() {
        return false;
    }
    let mut unified = cgroup.lines().filter_map(|line| line.strip_prefix("0::"));
    let (Some(path), None) = (unified.next(), unified.next()) else {
        return false;
    };
    let uid = requester.uid;
    let Some(rest) = path.strip_prefix(&format!("/user.slice/user-{uid}.slice/")) else {
        return false;
    };
    let unit = rest.split('/').next().unwrap_or_default();
    unit == format!("user@{uid}.service") || unit == format!("session-{session}.scope")
}

#[cfg(test)]
mod tests {
    use super::super::on_desktop;
    use super::*;
    use crate::authn::Origin;
    use crate::display_session::DisplaySession;

    const UID: u32 = 1000;
    const SESSION: &str = "3";
    const DESKTOP: &str = "0::/user.slice/user-1000.slice/session-3.scope\n";

    fn requester(cgroup: &str) -> Requester {
        Requester {
            uid: UID,
            origin: Origin::from_text(cgroup),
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

    /// Whether a requester with `cgroup` is on the desktop of the display
    /// session `SESSION`.
    fn on_desktop_of_session(cgroup: &str) -> bool {
        on_desktop(&requester(cgroup), &unlocked(SESSION, true))
    }

    #[test]
    fn the_desktop_is_the_service_manager_and_the_display_session() {
        let desktop = [
            // A compositor child: an app the compositor or launcher spawned.
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-foot-1234.scope\n",
            // The compositor itself, run as a user service.
            "0::/user.slice/user-1000.slice/user@1000.service/session.slice/compositor.service\n",
            // The service manager's own cgroup.
            "0::/user.slice/user-1000.slice/user@1000.service\n",
            // The display session's scope: a compositor started from a
            // login shell, and everything it spawns.
            "0::/user.slice/user-1000.slice/session-3.scope\n",
            // A hybrid hierarchy: only the `0::` line counts.
            "12:pids:/user.slice\n1:name=systemd:/user.slice\n0::/user.slice/user-1000.slice/session-3.scope\n",
        ];
        for cgroup in desktop {
            assert!(on_desktop_of_session(cgroup), "{cgroup:?}");
        }
    }

    #[test]
    fn everything_else_is_outside() {
        let outside = [
            // An SSH session, or any other session that isn't the display one.
            "0::/user.slice/user-1000.slice/session-5.scope\n",
            // A session id that only starts with the display session's.
            "0::/user.slice/user-1000.slice/session-31.scope\n",
            // A system service: a cron job, or a terminal server's shell,
            // even one used at the desk.
            "0::/system.slice/cron.service\n",
            "0::/system.slice/terminal-server.service/shell-7.scope\n",
            // A terminal server registered as a logind session: each
            // connection is its own remote session under the user's slice,
            // with a scope that isn't the display session's.
            "0::/user.slice/user-1000.slice/session-12.scope/shell.scope\n",
            // Another user's service manager and session.
            "0::/user.slice/user-1001.slice/user@1001.service/app.slice/a.scope\n",
            "0::/user.slice/user-1001.slice/session-3.scope\n",
            // Names that only start like the desktop's units.
            "0::/user.slice/user-1000.slice/user@1000.service-x/a.scope\n",
            "0::/user.slice/user-1000.slice/session-3.scope.d\n",
            // The user slice itself, and the root.
            "0::/user.slice/user-1000.slice\n",
            "0::/\n",
        ];
        for cgroup in outside {
            assert!(!on_desktop_of_session(cgroup), "{cgroup:?}");
        }
    }

    #[test]
    fn malformed_input_is_outside() {
        let malformed = [
            "",
            "\n",
            "garbage",
            // No unified line: a v1-only hierarchy.
            "1:name=systemd:/user.slice/user-1000.slice/session-3.scope\n",
            // A relative path, and a path outside a cgroup namespace.
            "0::user.slice/user-1000.slice/session-3.scope\n",
            "0::/../../user.slice/user-1000.slice/session-3.scope\n",
            // Two unified lines.
            "0::/user.slice/user-1000.slice/session-3.scope\n0::/system.slice/x.service\n",
            "0::/system.slice/x.service\n0::/user.slice/user-1000.slice/session-3.scope\n",
            // The prefix without its separator.
            "0::/user.slice/user-1000.sliceuser@1000.service\n",
        ];
        for cgroup in malformed {
            assert!(!on_desktop_of_session(cgroup), "{cgroup:?}");
        }
    }

    #[test]
    fn nothing_is_the_desktop_without_a_display_session() {
        let cgroups = [
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-foot-1234.scope\n",
            "0::/user.slice/user-1000.slice/session-3.scope\n",
            "0::/user.slice/user-1000.slice/session-.scope\n",
        ];
        for cgroup in cgroups {
            assert!(
                !on_desktop(&requester(cgroup), &DisplaySession::None),
                "{cgroup:?}"
            );
            assert!(
                !on_desktop(&requester(cgroup), &unlocked("", true)),
                "{cgroup:?}"
            );
        }
    }

    /// The same cgroup is the desktop in one session and outside it in
    /// another, or once there is none.
    #[test]
    fn a_requester_is_classified_against_the_session_it_is_asked_with() {
        let requester = requester(DESKTOP);
        assert!(on_desktop(&requester, &unlocked("3", true)));
        assert!(!on_desktop(&requester, &unlocked("4", true)));
        assert!(!on_desktop(&requester, &DisplaySession::None));
    }

    /// What tests give a requester stands for the desktop of whichever
    /// session it is asked with, and for a system service.
    #[test]
    fn the_origins_tests_use_are_the_desktop_and_outside_it() {
        let with = |origin| Requester {
            uid: crate::authn::process_uid(),
            origin,
            command: None,
            terminal: None,
            preferred: None,
        };
        for session in ["3", "test", "c1"] {
            let session = unlocked(session, true);
            assert!(on_desktop(&with(Origin::desktop()), &session));
            assert!(!on_desktop(&with(Origin::outside()), &session));
        }
    }
}
