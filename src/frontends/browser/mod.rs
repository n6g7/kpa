//! The browser socket (`docs/browser.md` § 7.3): the front end the browser
//! extension reaches through its native messaging host. It is a socket of its
//! own, bound and checked like the control socket's, and speaks only what the
//! extension needs, with a protocol version of its own ([`proto`]).
//!
//! What matches a page is [`matching`]'s decision, over the page's
//! [`origin`]; [`Api`] answers each request against the databases, and
//! `passkeys` signs a page in with a passkey. The native messaging host's relay
//! is [`host`], and `kpa browser register` ([`cli`]) writes the host's
//! manifests ([`register`]).

pub mod cli;
pub mod host;
pub mod proto;

mod fill;
mod icons;
#[cfg(test)]
mod icons_cost_tests;
mod input_wait;
mod logins;
mod matching;
mod origin;
mod passkeys;
#[cfg(test)]
mod quick_unlock_tests;
mod register;
mod search;
#[cfg(test)]
mod testing;
mod unlock;

pub use passkeys::PasskeyApprovals;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use self::proto::{Error, Request, Response, decode_request};
use crate::authn::Requester;
use crate::authz;
use crate::databases::{Databases, Entry};
use crate::display_session::DisplayHandle;
use crate::log;
use crate::notify::Notifier;
use crate::passkeys::HashCache;
use crate::password_cache::PasswordCache;
use crate::prompt::{MenuAsker, SecretAsker};
use crate::transport::{Departure, Handler, PassedDescriptor};

/// Where the browser socket is, under the user's runtime directory. The path
/// is fixed so that the native messaging host finds it without a config.
pub fn socket_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("kpa").join("browser")
}

/// What the browser socket's handlers share.
pub struct Api {
    databases: Arc<Databases>,
    display: DisplayHandle,
    /// How the password prompt asks on screen.
    screen_unlock: Arc<SecretAsker>,
    /// The sealed passwords a fingerprint can unlock with.
    password_cache: Arc<PasswordCache>,
    /// How a passkey sign-in is approved on screen: the answer is the index of
    /// the line the user picked.
    passkey_prompt: Arc<MenuAsker>,
    /// What is known of the passkeys of a locked database.
    passkey_cache: Arc<HashCache>,
    /// The passkeys the user approved under `confirm = "once"`, which `daemon`
    /// registers to hear of every lock.
    passkey_approvals: Arc<PasskeyApprovals>,
    /// Tells the user of a fill and of a passkey sign-in.
    notifier: Arc<Notifier>,
}

impl Api {
    // What the daemon shares with this front end, one argument for each: a
    // struct of them would only name the list.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        databases: Arc<Databases>,
        display: DisplayHandle,
        screen_unlock: Arc<SecretAsker>,
        password_cache: Arc<PasswordCache>,
        passkey_prompt: Arc<MenuAsker>,
        passkey_cache: Arc<HashCache>,
        passkey_approvals: Arc<PasskeyApprovals>,
        notifier: Arc<Notifier>,
    ) -> Api {
        Api {
            databases,
            display,
            screen_unlock,
            password_cache,
            passkey_prompt,
            passkey_cache,
            passkey_approvals,
            notifier,
        }
    }

    /// The response to `request` from `requester`. Only a requester on the
    /// desktop, while the display session is active and unlocked, is
    /// answered (`docs/browser.md` § 5.5): anything else is `no_display`,
    /// before anything is listed. The gate is read when the request arrives,
    /// as `copy`'s is; an `unlock` reads it once it has its token, which is
    /// its own business, and so does the unlock a `passkey_sign_in` raises.
    ///
    /// A `passkey_sign_in`'s approval and Touch ID sheet end when its requester
    /// leaves, and its unlock's password prompt doesn't once it is up
    /// (`docs/browser.md` § 7.5), nor does an `unlock`'s: it outlives the popup
    /// that asked.
    fn handle(
        &self,
        request: &Request,
        requester: &Requester,
        departure: &Departure<'_>,
    ) -> Response {
        match request {
            Request::Logins(logins) => match self.gate(requester) {
                Ok(()) => Response::Logins(self.logins(&logins.origin)),
                Err(err) => Response::Error(err),
            },
            Request::Search(search) => match self.gate(requester) {
                Ok(()) => Response::Search(self.search(search)),
                Err(err) => Response::Error(err),
            },
            Request::Fill(fill) => match self.gate(requester).and_then(|()| self.fill(fill)) {
                Ok(values) => Response::Fill(values),
                Err(err) => {
                    if err != Error::NoDisplay {
                        log::warn(format_args!("fill failed: {err:?}"));
                    }
                    Response::Error(err)
                }
            },
            Request::PasskeySignIn(sign_in) => {
                match self
                    .gate(requester)
                    .and_then(|()| self.passkey_sign_in(sign_in, requester, || departure.token()))
                {
                    Ok(signed) => Response::PasskeySignIn(signed),
                    Err(err) => Response::Error(err),
                }
            }
            Request::Unlock(unlock) => match self.unlock(unlock, requester) {
                Ok(()) => Response::Unlocked,
                Err(err) => {
                    if err != Error::NoDisplay {
                        log::warn(format_args!("unlock failed: {err:?}"));
                    }
                    Response::Error(err)
                }
            },
        }
    }

    /// Whether `requester` is on the desktop while the display session is
    /// active and unlocked.
    fn gate(&self, requester: &Requester) -> Result<(), Error> {
        if authz::may_receive_secret(requester, &self.display.get()) {
            Ok(())
        } else {
            Err(Error::NoDisplay)
        }
    }

    /// Whether `name` is a configured database that serves logins. One that
    /// opts out is as unknown to the extension as one that isn't configured.
    fn serves_logins(&self, name: &str) -> bool {
        self.databases
            .configs()
            .iter()
            .any(|config| config.name == name && config.serve_logins)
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
        departure: &Departure<'_>,
    ) -> Response {
        let response = match (std::str::from_utf8(line).map(decode_request), descriptor) {
            (Ok(Ok(request)), None) => self.handle(&request, requester, departure),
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
    use std::os::unix::net::UnixStream;

    use uuid::Uuid;

    use super::proto::{Field, FillRequest, LoginsRequest, SearchRequest, SignInRequest};
    use super::testing::{
        SESSION, fixture, origin, passkey_entry, passkey_fixture, requester_in, site,
    };
    use super::*;
    use crate::display_session::DisplaySession;
    use crate::passkeys::Algorithm;
    use crate::prompt::{PromptOutcome, Step};

    fn logins() -> Request {
        Request::Logins(LoginsRequest {
            origin: origin("https://example.com"),
        })
    }

    fn search() -> Request {
        Request::Search(SearchRequest {
            origin: origin("https://example.com"),
            query: "site".to_string(),
        })
    }

    fn fill(uuid: Uuid) -> Request {
        Request::Fill(FillRequest {
            origin: origin("https://example.com"),
            db: "personal".to_string(),
            uuid,
            fields: vec![Field::Password],
            from_search: false,
        })
    }

    fn sign_in() -> Request {
        Request::PasskeySignIn(SignInRequest {
            origin: origin("https://example.com"),
            top_origin: origin("https://example.com"),
            site: "example.com".to_string(),
            allow: Vec::new(),
            challenge: vec![1, 2, 3],
            waiting: false,
        })
    }

    /// A fixture with one unlocked database that serves logins and passkeys,
    /// holding a login and a passkey, and the uuid of the login. The confirm
    /// prompt has one step to take: another authenticator.
    fn unlocked() -> (testing::Fixture, Uuid) {
        let fx = passkey_fixture(&[("personal", true)]);
        fx.passkey_prompts.push(Step::new(PromptOutcome::Answer(1)));
        fx.databases.install_for_test(
            "personal",
            vec![
                site("site", "example.com"),
                passkey_entry("alice", "example.com", "id", Algorithm::Es256),
            ],
        );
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
        let (_requester, connection) = UnixStream::pair().expect("a pair");
        let departure = Departure::new(&connection);
        for request in [logins(), search(), fill(uuid), sign_in()] {
            assert!(
                !matches!(
                    fx.api.handle(&request, &desktop, &departure),
                    Response::Error(Error::NoDisplay)
                ),
                "{request:?}"
            );
            for (requester, display_session) in [
                (
                    &outside,
                    DisplaySession::Unlocked {
                        id: SESSION.into(),
                        active: true,
                    },
                ),
                (
                    &desktop,
                    DisplaySession::Locked {
                        id: SESSION.into(),
                        active: true,
                    },
                ),
                (
                    &desktop,
                    DisplaySession::Unlocked {
                        id: SESSION.into(),
                        active: false,
                    },
                ),
                (&desktop, DisplaySession::None),
            ] {
                fx.display.set(display_session.clone());

                let response = fx.api.handle(&request, requester, &departure);

                assert_eq!(
                    response,
                    Response::Error(Error::NoDisplay),
                    "{request:?} on {display_session:?}"
                );
            }
            fx.display.set(DisplaySession::Unlocked {
                id: SESSION.into(),
                active: true,
            });
        }
    }

    /// A fill refused at the gate is neither answered nor activity, and says
    /// nothing of the database it names.
    #[test]
    fn a_refused_fill_says_nothing_of_the_database_it_names() {
        let fx = fixture(&[("personal", true)]);
        let (_requester, connection) = UnixStream::pair().expect("a pair");

        let response = fx.api.handle(
            &fill(Uuid::nil()),
            &requester_in(false),
            &Departure::new(&connection),
        );

        assert_eq!(response, Response::Error(Error::NoDisplay));
    }

    #[test]
    fn a_request_with_a_descriptor_is_malformed_whatever_it_asks() {
        let (fx, _) = unlocked();
        let (spare, connection) = UnixStream::pair().expect("a pair");
        let departure = Departure::new(&connection);
        let descriptor = || {
            Some(PassedDescriptor {
                descriptor: std::os::fd::OwnedFd::from(spare.try_clone().expect("clone")),
                connection: &connection,
            })
        };
        let line = br#"{"v":3,"op":"logins","origin":"https://example.com"}"#;

        let with = fx
            .api
            .answer(line, &requester_in(true), descriptor(), &departure);
        let without = fx.api.answer(line, &requester_in(true), None, &departure);

        assert_eq!(with, Response::Error(Error::MalformedRequest));
        assert!(matches!(without, Response::Logins(_)), "{without:?}");
    }

    #[test]
    fn what_is_not_utf8_is_malformed() {
        let (fx, _) = unlocked();
        let (_requester, connection) = UnixStream::pair().expect("a pair");

        let response = fx.api.answer(
            b"\xff\xfe",
            &requester_in(true),
            None,
            &Departure::new(&connection),
        );

        assert_eq!(response, Response::Error(Error::MalformedRequest));
    }
}
