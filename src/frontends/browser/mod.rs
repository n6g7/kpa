//! The browser socket (`docs/browser.md` § 7.3): the front end the browser
//! extension reaches through its native messaging host. It is a socket of its
//! own, bound and checked like the control socket's, and speaks only what the
//! extension needs, with a protocol version of its own ([`proto`]).
//!
//! What matches a page is [`matching`]'s decision, over the page's
//! [`origin`]; [`Api`] answers each request against the databases.

pub mod host;
pub mod proto;

mod fill;
mod logins;
mod matching;
mod origin;
#[cfg(test)]
mod testing;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use self::proto::{Error, Request, Response, decode_request};
use crate::authn::Requester;
use crate::authz;
use crate::databases::{Databases, Entry};
use crate::display_session::DisplayHandle;
use crate::log;
use crate::transport::{Handler, PassedDescriptor};

/// Where the browser socket is, under the user's runtime directory. The path
/// is fixed so that the native messaging host finds it without a config.
pub fn socket_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("kpa").join("browser")
}

/// What the browser socket's handlers share.
pub struct Api {
    databases: Arc<Databases>,
    display: DisplayHandle,
}

impl Api {
    pub fn new(databases: Arc<Databases>, display: DisplayHandle) -> Api {
        Api { databases, display }
    }

    /// The response to `request` from `requester`. Only a requester on the
    /// desktop, while the display session is active and unlocked, is
    /// answered (`docs/browser.md` § 5.5): anything else is `no_display`,
    /// before anything is listed.
    fn handle(&self, request: &Request, requester: &Requester) -> Response {
        if !authz::may_receive_secret(requester, &self.display.get()) {
            return Response::Error(Error::NoDisplay);
        }
        match request {
            Request::Logins(logins) => Response::Logins(self.logins(&logins.origin)),
            Request::Fill(fill) => match self.fill(fill) {
                Ok(values) => Response::Fill(values),
                Err(err) => {
                    log::warn(format_args!("fill failed: {err:?}"));
                    Response::Error(err)
                }
            },
        }
    }
}

/// The value of the entry's field `key`, unless the user marked it protected
/// in their KeePass client: what is shown or logged of an entry leaves a
/// protected field out, as `list` does.
fn unprotected<'a>(entry: &'a Entry<'_>, key: &str) -> Option<&'a str> {
    entry
        .fields()
        .find(|field| field.key == key && !field.protected)
        .and_then(|field| field.value.shareable())
}

/// A rejected request is logged at `warn`; an answered one is not: `logins`
/// is a read, and what it lists is the last thing a log should collect.
fn logged(response: Response) -> Response {
    if let Response::Error(err @ (Error::VersionMismatch { .. } | Error::MalformedRequest)) =
        &response
    {
        log::warn(format_args!("rejected browser request: {err:?}"));
    }
    response
}

impl Handler for Api {
    type Response = Response;

    /// A request that comes with a file descriptor is `malformed_request`:
    /// the extension's host passes none.
    fn answer(
        &self,
        line: &[u8],
        requester: &Requester,
        descriptor: Option<PassedDescriptor<'_>>,
    ) -> Response {
        let response = match (std::str::from_utf8(line).map(decode_request), descriptor) {
            (Ok(Ok(request)), None) => self.handle(&request, requester),
            (Ok(Err(err)), None) => Response::Error(err),
            (Ok(_) | Err(_), _) => Response::Error(Error::MalformedRequest),
        };
        logged(response)
    }

    fn malformed(&self) -> Response {
        logged(Response::Error(Error::MalformedRequest))
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::proto::{Field, FillRequest, LoginsRequest};
    use super::testing::{SESSION, fixture, origin, requester_in, site};
    use super::*;
    use crate::display_session::DisplaySession;

    fn logins() -> Request {
        Request::Logins(LoginsRequest {
            origin: origin("https://example.com"),
        })
    }

    fn fill(uuid: Uuid) -> Request {
        Request::Fill(FillRequest {
            origin: origin("https://example.com"),
            db: "personal".to_string(),
            uuid,
            fields: vec![Field::Password],
        })
    }

    /// A fixture with one unlocked database and the uuid of its one entry.
    fn unlocked() -> (testing::Fixture, Uuid) {
        let fx = fixture(&[("personal", true)]);
        fx.databases
            .install_for_test("personal", vec![site("site", "example.com")]);
        let uuid = fx
            .databases
            .open("personal")
            .ok()
            .unwrap()
            .entries()
            .next()
            .unwrap()
            .uuid();
        (fx, uuid)
    }

    /// `docs/browser.md` § 5.5: an answer, any op's, goes only to a requester
    /// on the desktop, while the display session is active and unlocked, and
    /// anything else is `no_display` before the database is read.
    #[test]
    fn only_a_desktop_requester_on_an_active_unlocked_display_session_is_answered() {
        let (fx, uuid) = unlocked();
        let (desktop, outside) = (requester_in(true), requester_in(false));
        for request in [logins(), fill(uuid)] {
            assert!(
                !matches!(
                    fx.api.handle(&request, &desktop),
                    Response::Error(Error::NoDisplay)
                ),
                "{request:?}"
            );
            for (requester, display_session) in [
                (
                    &outside,
                    DisplaySession::Unlocked {
                        id: SESSION.to_string(),
                        active: true,
                    },
                ),
                (
                    &desktop,
                    DisplaySession::Locked {
                        id: SESSION.to_string(),
                        active: true,
                    },
                ),
                (
                    &desktop,
                    DisplaySession::Unlocked {
                        id: SESSION.to_string(),
                        active: false,
                    },
                ),
                (&desktop, DisplaySession::None),
            ] {
                fx.display.set(display_session.clone());

                let response = fx.api.handle(&request, requester);

                assert_eq!(
                    response,
                    Response::Error(Error::NoDisplay),
                    "{request:?} on {display_session:?}"
                );
            }
            fx.display.set(DisplaySession::Unlocked {
                id: SESSION.to_string(),
                active: true,
            });
        }
    }

    /// A fill refused at the gate is neither answered nor activity, and says
    /// nothing of the database it names.
    #[test]
    fn a_refused_fill_says_nothing_of_the_database_it_names() {
        let fx = fixture(&[("personal", true)]);

        let response = fx.api.handle(&fill(Uuid::nil()), &requester_in(false));

        assert_eq!(response, Response::Error(Error::NoDisplay));
    }

    #[test]
    fn a_request_with_a_descriptor_is_malformed_whatever_it_asks() {
        let (fx, _) = unlocked();
        let (spare, connection) = std::os::unix::net::UnixStream::pair().expect("a pair");
        let descriptor = || {
            Some(PassedDescriptor {
                descriptor: std::os::fd::OwnedFd::from(spare.try_clone().expect("clone")),
                connection: &connection,
            })
        };
        let line = br#"{"v":1,"op":"logins","origin":"https://example.com"}"#;

        let with = fx.api.answer(line, &requester_in(true), descriptor());
        let without = fx.api.answer(line, &requester_in(true), None);

        assert_eq!(with, Response::Error(Error::MalformedRequest));
        assert!(matches!(without, Response::Logins(_)), "{without:?}");
    }

    #[test]
    fn what_is_not_utf8_is_malformed() {
        let (fx, _) = unlocked();

        let response = fx.api.answer(b"\xff\xfe", &requester_in(true), None);

        assert_eq!(response, Response::Error(Error::MalformedRequest));
    }
}
