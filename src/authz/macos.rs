//! macOS: nobody is on the desktop yet. A requester's origin is outside the
//! desktop whatever the display session is, since neither the peer's audit
//! session nor the display session's is read. The origin tests build for a
//! desktop peer is the one that counts as on it.

use crate::authn::{Origin, Requester};
use crate::display_session::SessionId;

/// Whether `requester` runs on the desktop of the display session
/// `session`.
pub(super) fn on_desktop(requester: &Requester, _session: &SessionId) -> bool {
    requester.origin == Origin::desktop()
}
