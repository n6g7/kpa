//! Linux: the session bus's `org.freedesktop.Notifications` server.
//!
//! Each post is a `Notify` call with the app name `kpa`, no actions, the
//! `transient` hint (the server keeps no history of it), the `desktop-entry`
//! hint `fr.gnab.kpa` (kpa's `.desktop` file, which GNOME and KDE list for
//! per-app settings) and a short timeout. A server that advertises
//! `body-markup` may read markup in what it shows, so `&`, `<` and `>` are
//! escaped for it, and sent as they are to one that doesn't. `Notify` is built
//! only once `GetCapabilities` has answered, which can take as long as the bus
//! needs to start a server, and goes out with the flag that has the bus start
//! no server for it: the detail is asked for as `Notify` is built, and no
//! second wait comes after it. The icon is
//! kpa's padlock, `fr.gnab.kpa` in the icon theme, which the Nix package
//! installs. The last [`REMEMBERED`] ids the server returned are kept: a
//! notification pushed out of those is closed at once, and a withdrawal is a
//! `CloseNotification` for each one kept.

use std::collections::HashMap;

use zbus::blocking::Connection;
use zbus::blocking::proxy::{Builder, Proxy};
use zbus::proxy::{CacheProperties, MethodFlags};
use zbus::zvariant::Value;

use super::backend::{Decide, PostError, Verdict};
use super::remembered::Remembered;
use super::text::markup_escaped;
use kpa_core::log;

const DESTINATION: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
const INTERFACE: &str = "org.freedesktop.Notifications";

const APP_NAME: &str = "kpa";
/// The desktop file's name without `.desktop`, and the icon's name.
const DESKTOP_ENTRY: &str = "fr.gnab.kpa";
/// How long the server shows a notification before it takes it down.
const TIMEOUT_MS: i32 = 10_000;
/// How many ids are kept for a withdrawal.
const REMEMBERED: usize = 64;

/// The notification server, reached over a connection made at the first post
/// and made again after an error.
pub(super) struct Native {
    connection: Option<Connected>,
    ids: Remembered<u32>,
}

/// A connection to the session bus.
struct Connected {
    bus: Connection,
}

impl Native {
    pub(super) fn new() -> Native {
        Native {
            connection: None,
            ids: Remembered::new(REMEMBERED),
        }
    }

    /// A backend that talks over `bus`, a connection to a bus of a test's own.
    #[cfg(test)]
    pub(super) fn on(bus: Connection) -> Native {
        Native {
            connection: Some(Connected { bus }),
            ids: Remembered::new(REMEMBERED),
        }
    }
}

/// The connection in `slot`, made if there is none.
fn connect(slot: &mut Option<Connected>) -> Result<&Connected, PostError> {
    if slot.is_none() {
        let bus =
            Connection::session().map_err(|err| PostError(format!("no session bus: {err}")))?;
        *slot = Some(Connected { bus });
    }
    Ok(slot.as_ref().expect("just connected"))
}

/// Closes the notifications with these ids, whatever else is shown.
fn close_ids(slot: &mut Option<Connected>, ids: &[u32]) {
    // After a failed post the connection is gone: what was shown before it
    // is still taken down, through a new one.
    if ids.is_empty() {
        return;
    }
    let Ok(connected) = connect(slot) else {
        return;
    };
    for id in ids {
        let closed = connected.bus.call_method(
            Some(DESTINATION),
            PATH,
            Some(INTERFACE),
            "CloseNotification",
            &(*id,),
        );
        // One the server has taken down already is an error to it.
        if let Err(err) = closed {
            log::debug(format_args!("notifications: close {id}: {err}"));
        }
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

/// `Notify`, sent with no start of a server for it (`NO_AUTO_START`), so that
/// nothing waits between asking for the detail and sending the call.
fn notify(
    bus: &Connection,
    headline: &str,
    detail: &str,
    markup: bool,
) -> zbus::Result<Option<u32>> {
    let hints: HashMap<&str, Value<'_>> = HashMap::from([
        ("transient", Value::Bool(true)),
        ("desktop-entry", Value::from(DESKTOP_ENTRY)),
    ]);
    let server: Proxy<'_> = Builder::new(bus)
        .destination(DESTINATION)?
        .path(PATH)?
        .interface(INTERFACE)?
        .cache_properties(CacheProperties::No)
        .build()?;
    server.call_with_flags(
        "Notify",
        MethodFlags::NoAutoStart.into(),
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
    )
}

impl super::Backend for Native {
    fn post(&mut self, headline: &str, decide: Decide<'_>) -> Result<(), PostError> {
        let connected = connect(&mut self.connection)?;
        let markup = reads_markup(&connected.bus);
        // After every wait on the server: the detail is whatever may be shown
        // now.
        let Verdict::Post { detail } = decide() else {
            return Ok(());
        };
        let id = notify(&connected.bus, headline, &detail, markup)
            .map_err(|err| PostError(format!("the notification server: {err}")))
            .and_then(|id| {
                id.ok_or_else(|| PostError("the notification server sent no id".to_string()))
            });
        if id.is_err() {
            // A server that went away is found again by a new connection.
            self.connection = None;
        }
        let id = id?;
        let connection = &mut self.connection;
        self.ids
            .push_closing(id, |oldest| close_ids(connection, &[oldest]));
        Ok(())
    }

    fn withdraw_all(&mut self) {
        let connection = &mut self.connection;
        self.ids.let_go_all(|ids| close_ids(connection, ids));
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
