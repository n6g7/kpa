//! [`Request`]: one `SIGN_REQUEST` as the sign flow sees it, and the log
//! line it ends in (`docs/design.md` § Secrets).

use ssh_key::public::KeyData;
use ssh_key::{Fingerprint, HashAlg, PublicKey};

use super::sign::Refused;
use super::signer;
use crate::authn::Requester;
use crate::frontends::ssh_agent::bind::{BoundHost, ConnectionClass};
use crate::frontends::ssh_agent::classify::{self, Purpose};
use crate::frontends::ssh_agent::wire::SignRequest;
use crate::log;
use crate::output::escape_one_line;
use crate::ssh::approvals::RequestDetails;
use crate::ssh::known_hosts::HostNames;

/// The longest login user, `SSHSIG` namespace or command name a pending
/// request keeps: all come from the request.
const MAX_PENDING_TEXT_LEN: usize = 64;

/// The longest host name the log line and an approval's scope keep, as long
/// as one in a prompt's message.
const MAX_HOST_NAME_LEN: usize = 56;

/// A host a request is bound to: its key, and the name the daemon found for
/// it, if it found one. One place works the name out, for the prompts, the
/// log line and the approval's scope to say the same. The name is raw, as
/// `known_hosts` or a certificate spells it: each of them escapes it.
#[derive(Debug, Clone)]
pub(super) struct NamedHost {
    pub(super) key: KeyData,
    pub(super) name: Option<String>,
}

impl NamedHost {
    /// The name escaped and cut for one line (`escape_one_line`), as the log
    /// line and the approval's scope keep it.
    pub(super) fn escaped_name(&self) -> Option<String> {
        self.name
            .as_deref()
            .map(|name| escape_one_line(name, MAX_HOST_NAME_LEN))
    }
}

/// One `SIGN_REQUEST`, as the flow and its log line see it.
pub(super) struct Request<'a> {
    pub(super) key: PublicKey,
    pub(super) fingerprint: Fingerprint,
    pub(super) purpose: Purpose,
    pub(super) class: &'a ConnectionClass,
    pub(super) sign: &'a SignRequest,
    pub(super) login_session_id: Option<&'a [u8]>,
    /// The connection's bound destination, if it has one. Unnamed until
    /// [`Request::named`].
    pub(super) destination: Option<NamedHost>,
    /// The hosts the agent was forwarded through, on a forwarded
    /// connection, in order: the host the local `ssh` forwarded it to first,
    /// then the hosts that one relayed on (`docs/ssh-agent.md` § 6.7). Unnamed
    /// until [`Request::named`].
    pub(super) forwarding_chain: Vec<NamedHost>,
}

impl<'a> Request<'a> {
    /// `sign`'s request, if its key blob decodes.
    pub(super) fn parse(
        class: &'a ConnectionClass,
        sign: &'a SignRequest,
        login_session_id: Option<&'a [u8]>,
    ) -> Option<Request<'a>> {
        let key = PublicKey::new(signer::key_data_from_blob(&sign.key_blob).ok()?, "");
        let unnamed = |host: &BoundHost| NamedHost {
            key: host.key().clone(),
            name: None,
        };
        Some(Request {
            fingerprint: key.fingerprint(HashAlg::Sha256),
            purpose: classify::classify(&sign.data, &key),
            key,
            destination: destination_host(class).map(unnamed),
            forwarding_chain: class.forwarding_chain().into_iter().map(unnamed).collect(),
            class,
            sign,
            login_session_id,
        })
    }

    /// This request with its hosts named as `names` names them at the Unix
    /// time `now`: a host that presented a certificate by a principal of it
    /// a CA the file trusts signed, any host by a plain entry for its key.
    pub(super) fn named(mut self, names: &HostNames, now: u64) -> Request<'a> {
        let named = |host: &BoundHost| NamedHost {
            key: host.key().clone(),
            name: names.name_of(host.key(), host.certificate(), now),
        };
        self.destination = destination_host(self.class).map(named);
        self.forwarding_chain = self
            .class
            .forwarding_chain()
            .into_iter()
            .map(named)
            .collect();
        self
    }

    /// The host the local `ssh` forwarded the agent to, on a forwarded
    /// connection: the first of the chain.
    pub(super) fn forwarding_host(&self) -> Option<&NamedHost> {
        self.forwarding_chain.first()
    }

    /// Whether the connection is bound to a host there could be a name for.
    pub(super) fn has_hosts(&self) -> bool {
        self.destination.is_some() || !self.forwarding_chain.is_empty()
    }

    /// What this request is, for the user who is asked to approve it while
    /// it is pending (`docs/ssh-agent.md` § 6.8). Its own text is cut.
    pub(super) fn requested(&self, requester: &Requester) -> RequestDetails {
        let capped = |text: &str| capped(text, MAX_PENDING_TEXT_LEN).to_string();
        let (user, namespace) = match &self.purpose {
            Purpose::Login(login) => (Some(capped(&login.user)), None),
            Purpose::SshSig { namespace } => (None, Some(capped(namespace))),
            Purpose::Other => (None, None),
        };
        RequestDetails {
            purpose: self.purpose.label(),
            user,
            namespace,
            class: self.class.label(),
            command: requester.command.as_deref().map(capped),
        }
    }
}

/// The connection's bound destination, if it has one.
fn destination_host(class: &ConnectionClass) -> Option<&BoundHost> {
    match class {
        ConnectionClass::LocalBound { dest } => Some(dest),
        ConnectionClass::Forwarded { dest, .. } => dest.as_ref(),
        ConnectionClass::LocalUnbound => None,
    }
}

/// `text` cut to at most `max_len` bytes, on a character boundary.
fn capped(text: &str, max_len: usize) -> &str {
    let mut end = text.len().min(max_len);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// One line per `SIGN_REQUEST` for a served key (`docs/design.md`
/// § Secrets), as [`sign_line`] words it. A signature is `info`, everything else
/// `warn`.
pub(super) fn log_sign(
    db: &str,
    name: Option<String>,
    request: &Request<'_>,
    outcome: &Result<Vec<u8>, Refused>,
) {
    let log = match outcome {
        Ok(_) => log::info,
        Err(_) => log::warn,
    };
    let line = sign_line(db, name.as_deref(), request, outcome);
    log(format_args!("{line}"));
}

/// The log line for one `SIGN_REQUEST`: the key by fingerprint, and by
/// `name` if its database's config names it (already escaped); its
/// database; its purpose; the connection's class; the destination if the
/// connection is bound to one; the forwarding host if the connection is
/// forwarded; and what happened. A host is its fingerprint, led by its name
/// when the request found one: `dest github.com (SHA256:…)`. Never the entry's title, which is vault content (G-4).
pub(super) fn sign_line(
    db: &str,
    name: Option<&str>,
    request: &Request<'_>,
    outcome: &Result<Vec<u8>, Refused>,
) -> String {
    let outcome: &dyn std::fmt::Display = match outcome {
        Ok(_) => &"signed",
        Err(refused) => refused,
    };
    let name = name
        .map(|name| format!(" named \"{name}\""))
        .unwrap_or_default();
    let (purpose, class) = (request.purpose.label(), request.class.label());
    let destination = request
        .destination
        .as_ref()
        .map(|dest| format!(", dest {}", host(dest)))
        .unwrap_or_default();
    let forwarding = request
        .forwarding_host()
        .map(|via| format!(", via {}", host(via)))
        .unwrap_or_default();
    format!(
        "ssh sign {outcome}: key {}{name} in {db:?} ({purpose}, {class}{destination}{forwarding})",
        request.fingerprint,
    )
}

/// A host as a log line says it: its fingerprint, led by its name, escaped,
/// if it has one.
fn host(host: &NamedHost) -> String {
    let fingerprint = host.key.fingerprint(HashAlg::Sha256);
    match host.escaped_name() {
        Some(name) => format!("{name} ({fingerprint})"),
        None => fingerprint.to_string(),
    }
}
