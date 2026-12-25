//! Linux: the session bus's `org.freedesktop.Notifications` server.
//!
//! Each post is a `Notify` call with the app name `kpa`, no actions, the
//! `transient` hint (the server keeps no history of it), the `desktop-entry`
//! hint `fr.gnab.kpa` (kpa's `.desktop` file, which GNOME and KDE list for
//! per-app settings) and a short timeout. A server that advertises
//! `body-markup` may read markup in what it shows, so `&`, `<` and `>` are
//! escaped for it, and sent as they are to one that doesn't. The icon is
//! kpa's padlock, `fr.gnab.kpa` in the icon theme, which the Nix package
//! installs. A withdrawal is a `CloseNotification` for each id the server
//! returned.

use std::collections::HashMap;

use zbus::blocking::Connection;
use zbus::zvariant::Value;

use super::backend::{PostError, Posted};
use super::text::markup_escaped;
use crate::log;

const DESTINATION: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
const INTERFACE: &str = "org.freedesktop.Notifications";

const APP_NAME: &str = "kpa";
/// The desktop file's name without `.desktop`, and the icon's name.
const DESKTOP_ENTRY: &str = "fr.gnab.kpa";
/// How long the server shows a notification before it takes it down.
const TIMEOUT_MS: i32 = 10_000;

/// The notification server, reached over a connection made at the first post
/// and made again after an error.
pub(super) struct Native {
    connection: Option<Connected>,
}

/// A connection to the session bus.
struct Connected {
    bus: Connection,
}

impl Native {
    pub(super) fn new() -> Native {
        Native { connection: None }
    }

    fn connection(&mut self) -> Result<&Connected, PostError> {
        if self.connection.is_none() {
            let bus =
                Connection::session().map_err(|err| PostError(format!("no session bus: {err}")))?;
            self.connection = Some(Connected { bus });
        }
        Ok(self.connection.as_ref().expect("just connected"))
    }
}

/// Whether the server that owns the name now shows markup (`GetCapabilities`
/// lists `body-markup`). Asked at each post, since another server may have
/// taken the name since the last. A server that doesn't answer is taken to,
/// so that text is escaped when in doubt.
fn reads_markup(bus: &Connection) -> bool {
    let capabilities = bus
        .call_method(
            Some(DESTINATION),
            PATH,
            Some(INTERFACE),
            "GetCapabilities",
            &(),
        )
        .map_err(|err| err.to_string())
        .and_then(|reply| {
            reply
                .body()
                .deserialize::<Vec<String>>()
                .map_err(|err| err.to_string())
        });
    match capabilities {
        Ok(capabilities) => capabilities.iter().any(|name| name == "body-markup"),
        Err(err) => {
            log::debug(format_args!("notifications: no capabilities ({err})"));
            true
        }
    }
}

/// `text` as the server shows it: with `&`, `<` and `>` escaped where it reads
/// markup, so a title like `<a href=...>` is text there, and as it is where it
/// doesn't, so "AT&T" isn't shown as `AT&amp;T`.
fn shown(text: &str, markup: bool) -> String {
    if markup {
        markup_escaped(text)
    } else {
        text.to_string()
    }
}

impl super::Backend for Native {
    fn post(&mut self, headline: &str, detail: &str) -> Result<Posted, PostError> {
        let hints: HashMap<&str, Value<'_>> = HashMap::from([
            ("transient", Value::Bool(true)),
            ("desktop-entry", Value::from(DESKTOP_ENTRY)),
        ]);
        let connected = self.connection()?;
        let markup = reads_markup(&connected.bus);
        let reply = connected.bus.call_method(
            Some(DESTINATION),
            PATH,
            Some(INTERFACE),
            "Notify",
            &(
                APP_NAME,
                0u32,
                DESKTOP_ENTRY,
                shown(headline, markup),
                shown(detail, markup),
                Vec::<&str>::new(),
                hints,
                TIMEOUT_MS,
            ),
        );
        let id = reply
            .map_err(|err| PostError(format!("the notification server: {err}")))
            .and_then(|reply| {
                reply
                    .body()
                    .deserialize::<u32>()
                    .map_err(|err| PostError(format!("the notification server's reply: {err}")))
            });
        if id.is_err() {
            // A server that went away is found again by a new connection.
            self.connection = None;
        }
        id.map(|id| Posted::new(u64::from(id)))
    }

    fn close(&mut self, posted: &[Posted]) {
        // After a failed post the connection is gone: what was shown before it
        // is still taken down, through a new one.
        if posted.is_empty() {
            return;
        }
        let Ok(connected) = self.connection() else {
            return;
        };
        for posted in posted {
            let Ok(id) = u32::try_from(posted.id()) else {
                continue;
            };
            let closed = connected.bus.call_method(
                Some(DESTINATION),
                PATH,
                Some(INTERFACE),
                "CloseNotification",
                &(id,),
            );
            // One the server has taken down already is an error to it.
            if let Err(err) = closed {
                log::debug(format_args!("notifications: close {id}: {err}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markup_in_a_title_is_shown_as_text_where_the_server_reads_markup() {
        assert_eq!(
            shown("<a href=\"https://evil\">Click</a> & &amp;", true),
            "&lt;a href=\"https://evil\"&gt;Click&lt;/a&gt; &amp; &amp;amp;"
        );
    }

    #[test]
    fn text_is_left_as_it_is_where_the_server_shows_plain_text() {
        assert_eq!(shown("AT&T <b>", false), "AT&T <b>");
    }
}
