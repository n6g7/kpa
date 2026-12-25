//! What the notification of a signature says (`docs/ssh-agent.md` § 6.7): the
//! words of the confirm prompt (`message`), said of what was done, and the
//! name of the program that asked.

use super::message;
use super::request::Request;
use crate::authn::Requester;
use crate::notify::{Approval, Kind, Notice};
use crate::output::quoted;
use crate::ssh::keys::ServedKey;

/// The longest program name the notification quotes.
const MAX_PROGRAM_LEN: usize = 32;

/// The notification for a signature of `request` with `served`, asked for by
/// `requester`. `asked` says the user answered the confirm prompt for it.
pub(super) fn signed(
    served: &ServedKey,
    request: &Request<'_>,
    requester: &Requester,
    asked: bool,
) -> Notice {
    let headline = if request.class.is_forwarded() {
        "kpa: SSH key used on a forwarded connection"
    } else {
        "kpa: SSH key used"
    };
    let mut detail = message::used(
        served,
        &request.purpose,
        request.destination.as_ref(),
        &request.forwarding_chain,
    );
    if let Some(command) = &requester.command {
        detail.push_str(&format!(
            ", asked by \"{}\"",
            quoted(command, MAX_PROGRAM_LEN)
        ));
    }
    Notice {
        kind: Kind::Ssh,
        headline: headline.to_string(),
        detail,
        approval: if asked {
            Approval::Asked
        } else {
            Approval::NotAsked
        },
    }
}
