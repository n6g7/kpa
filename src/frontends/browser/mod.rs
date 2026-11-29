//! The browser socket (`docs/browser.md` § 7.3): the front end the browser
//! extension reaches through its native messaging host. It is a socket of its
//! own, bound and checked like the control socket's, and speaks only what the
//! extension needs, with a protocol version of its own ([`proto`]).
//!
//! What matches a page is [`matching`]'s decision, over the page's
//! [`origin`]; [`Api`] answers each request against the databases.

pub mod host;
pub mod proto;

mod logins;
mod matching;
mod origin;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use self::proto::{Error, Request, Response, decode_request};
use crate::authn::Requester;
use crate::authz;
use crate::databases::Databases;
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
        }
    }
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
