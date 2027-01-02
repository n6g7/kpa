//! The browser socket's protocol (`docs/browser.md` § 7.4): line-delimited
//! JSON, a request and an answer per connection, each carrying `v`, the
//! version of this protocol alone. It is not the control socket's: it has its
//! own version, and speaks only what the browser extension needs.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::icons::{Images, WireIcon};
use kpa_core::web_origin::Origin;

/// The version of the browser protocol this build speaks. Every answer
/// carries it, whatever version the request claimed.
pub const VERSION: u32 = 3;

/// One request, by its `op`.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// The logins that match a page.
    Logins(LoginsRequest),
    /// The logins whose title, username or URL a typed query matches.
    Search(SearchRequest),
    /// The values of some fields of one of them.
    Fill(FillRequest),
    /// Unlocks a database, asking on screen, to find a login for a page.
    Unlock(UnlockRequest),
    /// Signs a page in with a passkey, after an approval on screen unless the
    /// site's `confirm` says otherwise.
    PasskeySignIn(SignInRequest),
}

/// What `passkey_sign_in` asks for: a sign-in to the site `site`, for the
/// frame at `origin` of the tab at `top_origin`, with `challenge` to sign and
/// `allow` as the credential ids the site accepts, none if it named none.
///
/// `site` is the relying party's id as the page named it, text kpa takes as it
/// is and checks (`passkeys::site`). The challenge and the ids are base64url,
/// read strictly.
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct SignInRequest {
    pub origin: Origin,
    pub top_origin: Origin,
    pub site: String,
    #[serde(deserialize_with = "credential_ids")]
    pub allow: Vec<Vec<u8>>,
    #[serde(deserialize_with = "base64url")]
    pub challenge: Vec<u8>,
    /// The page asked as it loaded and waits for a passkey to be picked, with
    /// no one asking for one now (`docs/browser.md` § 6.5). `false` unless
    /// given.
    #[serde(default)]
    pub waiting: bool,
}

/// Base64url without padding, as the alphabet writes it: a character outside
/// it, padding, white space or bits left over in the last character is no
/// base64url.
fn base64url<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    let text = String::deserialize(deserializer)?;
    decode_base64url(&text)
}

fn credential_ids<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<Vec<u8>>, D::Error> {
    Vec::<String>::deserialize(deserializer)?
        .iter()
        .map(|text| decode_base64url(text))
        .collect()
}

fn decode_base64url<E: serde::de::Error>(text: &str) -> Result<Vec<u8>, E> {
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| E::custom("not base64url"))
}

/// What `unlock` asks for: the database `db` unlocked, for the page at
/// `origin`, whose host the prompt names.
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct UnlockRequest {
    pub origin: Origin,
    pub db: String,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct LoginsRequest {
    pub origin: Origin,
}

/// The longest query accepted, in bytes: what is typed in a search box is
/// short, and a longer one is no query.
const MAX_QUERY_LEN: usize = 256;

/// What `search` asks for: the entries a typed `query` finds, with whether
/// each matches the page at `origin`.
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct SearchRequest {
    pub origin: Origin,
    #[serde(deserialize_with = "bounded_query")]
    pub query: String,
}

fn bounded_query<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let query = String::deserialize(deserializer)?;
    if query.len() > MAX_QUERY_LEN {
        return Err(serde::de::Error::custom("the query is too long"));
    }
    Ok(query)
}

/// What `fill` asks for: the entry `uuid` of database `db`, which must be
/// offered for `origin`, and the fields of it to answer with. A request for no
/// field is not one: an answered fill counts as activity, and one that fills
/// nothing would keep a database unlocked for nothing.
///
/// `from_search` says the entry was found by a `search`, and not listed for the
/// page: it is then filled although its URLs don't match `origin`. Whatever
/// else keeps an entry from being offered still does.
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct FillRequest {
    pub origin: Origin,
    pub db: String,
    pub uuid: Uuid,
    #[serde(deserialize_with = "at_least_one")]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub from_search: bool,
}

fn at_least_one<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<Field>, D::Error> {
    let fields = Vec::<Field>::deserialize(deserializer)?;
    if fields.is_empty() {
        return Err(serde::de::Error::custom("no field asked for"));
    }
    Ok(fields)
}

/// The one field of a request read before the rest is matched against
/// [`Request`], so that a request of another version is told so even when its
/// `op` is one this build doesn't know.
#[derive(Deserialize)]
struct Envelope {
    v: u64,
}

/// Decodes one request line. A line that is not JSON, has no numeric `v`, or
/// names an `op`, a field or an origin this build doesn't accept is
/// [`Error::MalformedRequest`]; one of another `v` is
/// [`Error::VersionMismatch`], whatever else is in it.
pub fn decode_request(line: &str) -> Result<Request, Error> {
    let envelope: Envelope = serde_json::from_str(line).map_err(|_| Error::MalformedRequest)?;
    if envelope.v != u64::from(VERSION) {
        return Err(Error::VersionMismatch {
            client_v: envelope.v,
        });
    }
    serde_json::from_str(line).map_err(|_| Error::MalformedRequest)
}

/// What a login has that a fill could put in a form: the names of the fields
/// of an entry that have a value, or a seed to make a code from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    Username,
    Password,
    Totp,
}

impl From<kpa_core::logins::Field> for Field {
    fn from(field: kpa_core::logins::Field) -> Field {
        match field {
            kpa_core::logins::Field::Username => Field::Username,
            kpa_core::logins::Field::Password => Field::Password,
            kpa_core::logins::Field::Totp => Field::Totp,
        }
    }
}

impl Field {
    /// The name on the wire.
    pub fn name(self) -> &'static str {
        match self {
            Field::Username => "username",
            Field::Password => "password",
            Field::Totp => "totp",
        }
    }
}

/// One entry offered for a page. A title or username the user marked
/// protected in their KeePass client, or that is empty, is left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Login {
    pub db: String,
    pub uuid: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub has: Vec<Field>,
    /// The entry's icon, left out when it has none or its image didn't fit the
    /// answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<WireIcon>,
}

/// One entry a search found: what a login says, and what shows it for the
/// page. `host` is the host of the entry's URL, in its ASCII form, left out
/// for an entry with no URL to show; `matches_origin` says whether one of its
/// URLs matches the page under the rule `logins` offers entries by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Found {
    pub db: String,
    pub uuid: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub has: Vec<Field>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub matches_origin: bool,
    /// As for a [`Login`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<WireIcon>,
}

/// The answer to `search`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Searched {
    /// What a search found, the best first.
    pub results: Vec<Found>,
    /// The images the results' custom icons name.
    pub icons: Images,
}

/// The answer to `logins`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logins {
    /// The matches of the unlocked databases, in the order they are shown.
    pub logins: Vec<Login>,
    /// The locked databases that serve logins.
    pub locked: Vec<String>,
    /// The images the logins' custom icons name.
    pub icons: Images,
}

/// The answer to `fill`: the value of each field asked for, in the order the
/// request named them, and wiped when dropped. Its `Debug` shows how many
/// there are, never what they are.
#[derive(Clone, PartialEq, Eq)]
pub struct Values(pub Vec<(Field, Zeroizing<String>)>);

impl fmt::Debug for Values {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Values({} fields)", self.0.len())
    }
}

/// The answer to `passkey_sign_in`: what the page hands to the site, each part
/// as bytes that go on the wire in base64url. The credential id and the user
/// handle are database content, wiped when dropped. Its `Debug` shows how long
/// each part is, never what it holds.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedIn {
    pub credential_id: Zeroizing<Vec<u8>>,
    /// The client data kpa wrote and signed.
    pub client_data: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for SignedIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedIn")
            .field("credential_id", &self.credential_id.len())
            .field("client_data", &self.client_data.len())
            .field("authenticator_data", &self.authenticator_data.len())
            .field("signature", &self.signature.len())
            .field("user_handle", &self.user_handle.len())
            .finish()
    }
}

/// Everything a request can fail with. Those that are about one database
/// name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The request's `v` is not [`VERSION`]; the answer names both.
    VersionMismatch { client_v: u64 },
    /// Not a request: see [`decode_request`].
    MalformedRequest,
    /// The requester isn't on the desktop, or the display session isn't
    /// active and unlocked (`docs/browser.md` § 5.5). Nothing is listed.
    NoDisplay,
    /// The answer is over the 1 MiB a browser takes from a native messaging
    /// host. Only the host makes this answer: it is the side that knows the
    /// limit.
    TooLarge,
    /// There is no daemon to ask: the host found nothing on the browser
    /// socket. Only the host makes this answer, so that the extension can
    /// tell a missing daemon from a missing host.
    DaemonUnreachable,
    /// The database isn't configured, or sets `serve_logins = false`.
    UnknownDb { db: String },
    /// The database is locked.
    Locked { db: String },
    /// The database's file changed since it was unlocked, so it is locked
    /// now.
    Stale { db: String },
    /// The database has no such entry, or the entry isn't offered for the
    /// origin.
    NotFound { db: String },
    /// A field asked for is one the entry lacks.
    FieldEmpty { db: String },
    /// Another unlock of the database is already asking for the password.
    UnlockInProgress { db: String },
    /// The prompt ended without a password: it was cancelled, nothing was
    /// entered in time, or a lock ended it.
    PromptCancelled { db: String },
    /// The password, or the keyfile, doesn't open the database.
    WrongCredentials { db: String },
    /// The database can't be opened for a reason that isn't the password:
    /// its file is missing, unreadable, not a database kpa reads or above
    /// its limits, or the prompt couldn't be shown. `detail` says why in
    /// words of kpa's own, never anything from inside the file.
    UnlockFailed { db: String, detail: Option<String> },
    /// kpa has no passkey that answers the sign-in: none for the site, or none
    /// on the request's allow list, in a database that serves passkeys and is
    /// unlocked. Not [`Error::NotFound`], which is about an entry; both are
    /// `not_found` on the wire.
    NoPasskey,
    /// The sign-in isn't one kpa serves: the site isn't the origin's host or a
    /// parent domain of it, the origin isn't secure, its host is an IP address,
    /// or the frame isn't of the tab's origin (`docs/browser.md` § 7.5).
    SiteMismatch,
    /// The user picked "use another authenticator" in the confirm prompt.
    AnotherAuthenticator,
    /// kpa won't sign: the approval was denied, cancelled, timed out or
    /// couldn't be asked, or a lock came in before the signature.
    Refused,
}

impl Error {
    /// The `error` string on the wire.
    fn code(&self) -> &'static str {
        match self {
            Error::VersionMismatch { .. } => "version_mismatch",
            Error::MalformedRequest => "malformed_request",
            Error::NoDisplay => "no_display",
            Error::TooLarge => "too_large",
            Error::DaemonUnreachable => "daemon_unreachable",
            Error::UnknownDb { .. } => "unknown_db",
            Error::Locked { .. } => "locked",
            Error::Stale { .. } => "stale",
            Error::NotFound { .. } => "not_found",
            Error::FieldEmpty { .. } => "field_empty",
            Error::UnlockInProgress { .. } => "unlock_in_progress",
            Error::PromptCancelled { .. } => "prompt_cancelled",
            Error::WrongCredentials { .. } => "wrong_credentials",
            Error::UnlockFailed { .. } => "unlock_failed",
            Error::NoPasskey => "not_found",
            Error::SiteMismatch => "site_mismatch",
            Error::AnotherAuthenticator => "another_authenticator",
            Error::Refused => "refused",
        }
    }

    /// The database the error is about, if it is about one.
    fn db(&self) -> Option<&str> {
        match self {
            Error::UnknownDb { db }
            | Error::Locked { db }
            | Error::Stale { db }
            | Error::NotFound { db }
            | Error::FieldEmpty { db }
            | Error::UnlockInProgress { db }
            | Error::PromptCancelled { db }
            | Error::WrongCredentials { db }
            | Error::UnlockFailed { db, .. } => Some(db),
            Error::VersionMismatch { .. }
            | Error::MalformedRequest
            | Error::NoDisplay
            | Error::TooLarge
            | Error::DaemonUnreachable
            | Error::NoPasskey
            | Error::SiteMismatch
            | Error::AnotherAuthenticator
            | Error::Refused => None,
        }
    }

    /// Text for a human, never made from a request's own content.
    fn detail(&self) -> Option<String> {
        match self {
            Error::VersionMismatch { client_v } => Some(format!(
                "client sent v{client_v}; this daemon speaks v{VERSION}"
            )),
            Error::Stale { .. } => Some("database changed on disk".to_string()),
            Error::UnlockFailed { detail, .. } => detail.clone(),
            Error::MalformedRequest
            | Error::NoPasskey
            | Error::SiteMismatch
            | Error::AnotherAuthenticator
            | Error::Refused
            | Error::UnknownDb { .. }
            | Error::Locked { .. }
            | Error::NotFound { .. }
            | Error::FieldEmpty { .. }
            | Error::UnlockInProgress { .. }
            | Error::PromptCancelled { .. }
            | Error::WrongCredentials { .. } => None,
            Error::NoDisplay => {
                Some("no active, unlocked display session for the requester".to_string())
            }
            Error::TooLarge => Some("the answer is over 1 MiB".to_string()),
            Error::DaemonUnreachable => Some("no answer on kpa's browser socket".to_string()),
        }
    }
}

/// One answer: the success of an op, or the error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    Logins(Logins),
    Search(Searched),
    Fill(Values),
    /// The database is unlocked.
    Unlocked,
    /// A sign-in, signed.
    PasskeySignIn(SignedIn),
    Error(Error),
}

impl Serialize for Response {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;

        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("v", &VERSION)?;
        match self {
            Response::Logins(answer) => {
                map.serialize_entry("ok", &true)?;
                map.serialize_entry("logins", &answer.logins)?;
                map.serialize_entry("locked", &answer.locked)?;
                if !answer.icons.is_empty() {
                    map.serialize_entry("icons", &answer.icons)?;
                }
            }
            Response::Search(answer) => {
                map.serialize_entry("ok", &true)?;
                map.serialize_entry("results", &answer.results)?;
                if !answer.icons.is_empty() {
                    map.serialize_entry("icons", &answer.icons)?;
                }
            }
            Response::Unlocked => map.serialize_entry("ok", &true)?,
            Response::PasskeySignIn(signed) => {
                map.serialize_entry("ok", &true)?;
                map.serialize_entry("credential_id", &WireBase64Url(&signed.credential_id))?;
                map.serialize_entry("client_data", &URL_SAFE_NO_PAD.encode(&signed.client_data))?;
                map.serialize_entry(
                    "authenticator_data",
                    &URL_SAFE_NO_PAD.encode(&signed.authenticator_data),
                )?;
                map.serialize_entry("signature", &URL_SAFE_NO_PAD.encode(&signed.signature))?;
                map.serialize_entry("user_handle", &WireBase64Url(&signed.user_handle))?;
            }
            Response::Fill(values) => {
                map.serialize_entry("ok", &true)?;
                map.serialize_entry("values", &WireValues(values))?;
            }
            Response::Error(err) => {
                map.serialize_entry("ok", &false)?;
                map.serialize_entry("error", err.code())?;
                if let Some(db) = err.db() {
                    map.serialize_entry("db", db)?;
                }
                if let Some(detail) = err.detail() {
                    map.serialize_entry("detail", &detail)?;
                }
            }
        }
        map.end()
    }
}

/// Bytes as the base64url text of a sign-in's secret parts. The text is made
/// once, into a buffer sized to it that is wiped when dropped: `encode_slice`
/// writes into the buffer itself, where `encode` makes a `String` that is freed
/// unwiped, and `encode_string` and `Base64Display` write through a 1 KiB
/// buffer on the stack, which keeps the text of the last part after they
/// return.
struct WireBase64Url<'a>(&'a [u8]);

impl Serialize for WireBase64Url<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error;

        let len =
            base64::encoded_len(self.0.len(), false).ok_or_else(|| S::Error::custom("too long"))?;
        let mut text = Zeroizing::new(vec![0; len]);
        let written = URL_SAFE_NO_PAD
            .encode_slice(self.0, &mut text)
            .map_err(S::Error::custom)?;
        serializer.serialize_str(std::str::from_utf8(&text[..written]).map_err(S::Error::custom)?)
    }
}

/// [`Values`] as the object `fill` answers with, by field name.
struct WireValues<'a>(&'a Values);

impl Serialize for WireValues<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(
            self.0
                .0
                .iter()
                .map(|(field, value)| (field, value.as_str())),
        )
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn origin(text: &str) -> Origin {
        Origin::parse(text).expect("an origin")
    }

    fn searched(results: Vec<Found>) -> Searched {
        Searched {
            results,
            icons: Images::default(),
        }
    }

    #[test]
    fn a_logins_request_names_an_origin() {
        let request = decode_request(r#"{"v":3,"op":"logins","origin":"https://example.com"}"#);
        assert_eq!(
            request,
            Ok(Request::Logins(LoginsRequest {
                origin: origin("https://example.com")
            }))
        );
    }

    #[test]
    fn a_request_of_another_version_is_told_so_whatever_else_is_in_it() {
        for line in [
            r#"{"v":2,"op":"logins","origin":"https://example.com"}"#,
            r#"{"v":4,"op":"something_new"}"#,
            r#"{"v":0}"#,
            r#"{"v":18446744073709551615,"op":["a"]}"#,
        ] {
            assert!(
                matches!(decode_request(line), Err(Error::VersionMismatch { .. })),
                "{line}"
            );
        }
        assert_eq!(
            decode_request(r#"{"v":7,"op":"x"}"#),
            Err(Error::VersionMismatch { client_v: 7 })
        );
    }

    #[test]
    fn anything_else_that_is_not_a_request_is_malformed() {
        for line in [
            "",
            "[]",
            "null",
            "{}",
            r#"{"v":"1","op":"logins","origin":"https://example.com"}"#,
            r#"{"v":-1,"op":"logins"}"#,
            r#"{"v":3}"#,
            r#"{"v":3,"op":"fill"}"#,
            r#"{"v":3,"op":"logins"}"#,
            r#"{"v":3,"op":"logins","origin":7}"#,
            r#"{"v":3,"op":"logins","origin":"file:///etc/passwd"}"#,
            r#"{"v":3,"op":"logins","origin":"example.com"}"#,
            r#"{"v":3,"op":"logins","origin":""}"#,
        ] {
            assert_eq!(decode_request(line), Err(Error::MalformedRequest), "{line}");
        }
    }

    #[test]
    fn an_answer_carries_the_version_and_whether_it_succeeded() {
        let uuid = Uuid::nil();
        let answer = Response::Logins(Logins {
            logins: vec![
                Login {
                    db: "personal".to_string(),
                    uuid,
                    title: Some("GitHub".to_string()),
                    username: Some("alice".to_string()),
                    has: vec![Field::Username, Field::Password, Field::Totp],
                    icon: None,
                },
                Login {
                    db: "work".to_string(),
                    uuid,
                    title: None,
                    username: None,
                    has: vec![Field::Totp],
                    icon: None,
                },
            ],
            locked: vec!["archive".to_string()],
            icons: Images::default(),
        });
        assert_eq!(
            serde_json::to_value(&answer).unwrap(),
            json!({
                "v": 3,
                "ok": true,
                "logins": [
                    {
                        "db": "personal",
                        "uuid": uuid,
                        "title": "GitHub",
                        "username": "alice",
                        "has": ["username", "password", "totp"],
                    },
                    {"db": "work", "uuid": uuid, "has": ["totp"]},
                ],
                "locked": ["archive"],
            })
        );
    }

    #[test]
    fn an_error_names_its_code_and_the_version_kpa_speaks() {
        let mismatch = Response::Error(Error::VersionMismatch { client_v: 1 });
        assert_eq!(
            serde_json::to_value(&mismatch).unwrap(),
            json!({
                "v": 3,
                "ok": false,
                "error": "version_mismatch",
                "detail": "client sent v1; this daemon speaks v3",
            })
        );
        let value = serde_json::to_value(Response::Error(Error::MalformedRequest)).unwrap();
        assert_eq!(
            value,
            json!({"v": 3, "ok": false, "error": "malformed_request"})
        );
        for (error, code) in [
            (Error::NoDisplay, "no_display"),
            (Error::TooLarge, "too_large"),
            (Error::DaemonUnreachable, "daemon_unreachable"),
        ] {
            let value = serde_json::to_value(Response::Error(error)).unwrap();
            assert_eq!(value["error"], code);
        }
    }

    #[test]
    fn a_fill_request_names_an_origin_an_entry_and_fields() {
        let line = r#"{"v":3,"op":"fill","origin":"https://example.com","db":"personal","uuid":"00000000-0000-0000-0000-000000000000","fields":["username","password","totp"]}"#;

        assert_eq!(
            decode_request(line),
            Ok(Request::Fill(FillRequest {
                origin: origin("https://example.com"),
                db: "personal".to_string(),
                uuid: Uuid::nil(),
                fields: vec![Field::Username, Field::Password, Field::Totp],
                from_search: false,
            }))
        );
    }

    #[test]
    fn a_fill_request_that_is_missing_something_or_names_another_field_is_malformed() {
        for line in [
            r#"{"v":3,"op":"fill","db":"p","uuid":"00000000-0000-0000-0000-000000000000","fields":["password"]}"#,
            r#"{"v":3,"op":"fill","origin":"https://example.com","uuid":"00000000-0000-0000-0000-000000000000","fields":["password"]}"#,
            r#"{"v":3,"op":"fill","origin":"https://example.com","db":"p","fields":["password"]}"#,
            r#"{"v":3,"op":"fill","origin":"https://example.com","db":"p","uuid":"00000000-0000-0000-0000-000000000000"}"#,
            r#"{"v":3,"op":"fill","origin":"https://example.com","db":"p","uuid":"not a uuid","fields":["password"]}"#,
            r#"{"v":3,"op":"fill","origin":"https://example.com","db":"p","uuid":"00000000-0000-0000-0000-000000000000","fields":["notes"]}"#,
            r#"{"v":3,"op":"fill","origin":"https://example.com","db":"p","uuid":"00000000-0000-0000-0000-000000000000","fields":["Password"]}"#,
            // Nothing asked for: not a fill, so not activity.
            r#"{"v":3,"op":"fill","origin":"https://example.com","db":"p","uuid":"00000000-0000-0000-0000-000000000000","fields":[]}"#,
            r#"{"v":3,"op":"fill","origin":"ftp://example.com","db":"p","uuid":"00000000-0000-0000-0000-000000000000","fields":["password"]}"#,
        ] {
            assert_eq!(decode_request(line), Err(Error::MalformedRequest), "{line}");
        }
    }

    #[test]
    fn an_unlock_request_names_an_origin_and_a_database() {
        let line = r#"{"v":3,"op":"unlock","origin":"https://example.com","db":"work"}"#;

        assert_eq!(
            decode_request(line),
            Ok(Request::Unlock(UnlockRequest {
                origin: origin("https://example.com"),
                db: "work".to_string(),
            }))
        );
        for line in [
            r#"{"v":3,"op":"unlock","db":"work"}"#,
            r#"{"v":3,"op":"unlock","origin":"https://example.com"}"#,
            r#"{"v":3,"op":"unlock","origin":"file:///x","db":"work"}"#,
            r#"{"v":3,"op":"unlock","origin":"https://example.com","db":7}"#,
        ] {
            assert_eq!(decode_request(line), Err(Error::MalformedRequest), "{line}");
        }
    }

    #[test]
    fn an_unlock_answers_ok_and_nothing_else() {
        assert_eq!(
            serde_json::to_value(Response::Unlocked).unwrap(),
            json!({"v": 3, "ok": true})
        );
    }

    #[test]
    fn an_unlock_that_failed_for_another_reason_than_the_password_says_why_in_words_of_kpas() {
        let failed = Error::UnlockFailed {
            db: "work".to_string(),
            detail: Some("the database file could not be read".to_string()),
        };

        assert_eq!(
            serde_json::to_value(Response::Error(failed)).unwrap(),
            json!({
                "v": 3,
                "ok": false,
                "error": "unlock_failed",
                "db": "work",
                "detail": "the database file could not be read",
            })
        );
        let unexplained = Error::UnlockFailed {
            db: "work".to_string(),
            detail: None,
        };
        let value = serde_json::to_value(Response::Error(unexplained)).unwrap();
        assert!(value.get("detail").is_none(), "{value}");
    }

    #[test]
    fn a_search_request_names_an_origin_and_a_query() {
        let line = r#"{"v":3,"op":"search","origin":"https://example.com","query":"git hub"}"#;

        assert_eq!(
            decode_request(line),
            Ok(Request::Search(SearchRequest {
                origin: origin("https://example.com"),
                query: "git hub".to_string(),
            }))
        );
        // An empty query is a request, answered with nothing.
        assert!(
            decode_request(r#"{"v":3,"op":"search","origin":"https://example.com","query":""}"#)
                .is_ok()
        );
    }

    #[test]
    fn a_search_request_that_is_missing_something_or_asks_too_much_is_malformed() {
        let too_long = format!(
            r#"{{"v":3,"op":"search","origin":"https://example.com","query":"{}"}}"#,
            "a".repeat(MAX_QUERY_LEN + 1)
        );
        let longest = format!(
            r#"{{"v":3,"op":"search","origin":"https://example.com","query":"{}"}}"#,
            "a".repeat(MAX_QUERY_LEN)
        );
        assert!(decode_request(&longest).is_ok());
        for line in [
            too_long.as_str(),
            r#"{"v":3,"op":"search","query":"x"}"#,
            r#"{"v":3,"op":"search","origin":"https://example.com"}"#,
            r#"{"v":3,"op":"search","origin":"https://example.com","query":7}"#,
            r#"{"v":3,"op":"search","origin":"file:///x","query":"x"}"#,
        ] {
            assert_eq!(decode_request(line), Err(Error::MalformedRequest), "{line}");
        }
    }

    #[test]
    fn a_fill_says_whether_a_search_found_the_entry_and_by_default_none_did() {
        let line = |extra: &str| {
            format!(
                r#"{{"v":3,"op":"fill","origin":"https://example.com","db":"p","uuid":"00000000-0000-0000-0000-000000000000","fields":["password"]{extra}}}"#
            )
        };
        let from_search = |line: String| match decode_request(&line) {
            Ok(Request::Fill(fill)) => fill.from_search,
            other => panic!("not a fill: {other:?}"),
        };

        assert!(!from_search(line("")));
        assert!(!from_search(line(r#","from_search":false"#)));
        assert!(from_search(line(r#","from_search":true"#)));
        assert_eq!(
            decode_request(&line(r#","from_search":"yes""#)),
            Err(Error::MalformedRequest)
        );
    }

    #[test]
    fn a_search_answers_with_its_results_in_order_and_no_locked_list() {
        let uuid = Uuid::nil();
        let answer = Response::Search(searched(vec![
            Found {
                db: "personal".to_string(),
                uuid,
                title: Some("GitHub".to_string()),
                username: Some("alice".to_string()),
                has: vec![Field::Username, Field::Password],
                host: Some("github.com".to_string()),
                matches_origin: true,
                icon: None,
            },
            Found {
                db: "work".to_string(),
                uuid,
                title: None,
                username: None,
                has: vec![Field::Totp],
                host: None,
                matches_origin: false,
                icon: None,
            },
        ]));

        assert_eq!(
            serde_json::to_value(&answer).unwrap(),
            json!({
                "v": 3,
                "ok": true,
                "results": [
                    {
                        "db": "personal",
                        "uuid": uuid,
                        "title": "GitHub",
                        "username": "alice",
                        "has": ["username", "password"],
                        "host": "github.com",
                        "matches_origin": true,
                    },
                    {"db": "work", "uuid": uuid, "has": ["totp"], "matches_origin": false},
                ],
            })
        );
        assert_eq!(
            serde_json::to_value(Response::Search(searched(Vec::new()))).unwrap(),
            json!({"v": 3, "ok": true, "results": []})
        );
    }

    #[test]
    fn a_fill_answers_with_the_values_by_field_name() {
        let answer = Response::Fill(Values(vec![
            (Field::Password, Zeroizing::new("hunter2".to_string())),
            (Field::Totp, Zeroizing::new("123456".to_string())),
        ]));

        assert_eq!(
            serde_json::to_value(&answer).unwrap(),
            json!({
                "v": 3,
                "ok": true,
                "values": {"password": "hunter2", "totp": "123456"},
            })
        );
    }

    #[test]
    fn values_are_never_shown_by_debug() {
        let values = Values(vec![(
            Field::Password,
            Zeroizing::new("hunter2".to_string()),
        )]);

        assert!(!format!("{values:?}").contains("hunter2"));
        assert!(!format!("{:?}", Response::Fill(values)).contains("hunter2"));
    }

    #[test]
    fn an_error_about_a_database_names_it() {
        for (err, code) in [
            (
                Error::UnknownDb {
                    db: "work".to_string(),
                },
                "unknown_db",
            ),
            (
                Error::Locked {
                    db: "work".to_string(),
                },
                "locked",
            ),
            (
                Error::Stale {
                    db: "work".to_string(),
                },
                "stale",
            ),
            (
                Error::NotFound {
                    db: "work".to_string(),
                },
                "not_found",
            ),
            (
                Error::FieldEmpty {
                    db: "work".to_string(),
                },
                "field_empty",
            ),
            (
                Error::UnlockInProgress {
                    db: "work".to_string(),
                },
                "unlock_in_progress",
            ),
            (
                Error::PromptCancelled {
                    db: "work".to_string(),
                },
                "prompt_cancelled",
            ),
            (
                Error::WrongCredentials {
                    db: "work".to_string(),
                },
                "wrong_credentials",
            ),
        ] {
            let value = serde_json::to_value(Response::Error(err)).unwrap();
            assert_eq!(value["v"], 3);
            assert_eq!(value["ok"], false);
            assert_eq!(value["error"], code);
            assert_eq!(value["db"], "work", "{code}");
        }
    }

    fn sign_in_line(site: &str, allow: &str, challenge: &str) -> String {
        format!(
            r#"{{"v":3,"op":"passkey_sign_in","origin":"https://gist.github.com","top_origin":"https://gist.github.com","site":"{site}","allow":{allow},"challenge":"{challenge}"}}"#
        )
    }

    #[test]
    fn a_sign_in_request_names_the_origins_the_site_the_allow_list_and_the_challenge() {
        let line = sign_in_line("github.com", r#"["AQID","-_-_"]"#, "BAUG");

        assert_eq!(
            decode_request(&line),
            Ok(Request::PasskeySignIn(SignInRequest {
                origin: origin("https://gist.github.com"),
                top_origin: origin("https://gist.github.com"),
                site: "github.com".to_string(),
                allow: vec![vec![1, 2, 3], vec![0xfb, 0xff, 0xbf]],
                challenge: vec![4, 5, 6],
                waiting: false,
            }))
        );
        // No credential id on the list is a site that named none, and an empty
        // challenge is a challenge.
        let line = sign_in_line("github.com", "[]", "");
        let Ok(Request::PasskeySignIn(request)) = decode_request(&line) else {
            panic!("not a sign-in");
        };
        assert!(request.allow.is_empty() && request.challenge.is_empty());
    }

    /// A field this build doesn't know is ignored, as it is in every request.
    #[test]
    fn a_sign_in_request_with_a_field_this_build_does_not_know_is_still_one() {
        let line = sign_in_line("github.com", "[]", "AQID").replace(
            r#""op":"passkey_sign_in","#,
            r#""op":"passkey_sign_in","pending":true,"#,
        );
        assert!(matches!(
            decode_request(&line),
            Ok(Request::PasskeySignIn(_))
        ));
    }

    /// `waiting` is a boolean, and a request without it, or with `false`, is the
    /// same request: one from a page's button.
    #[test]
    fn a_sign_in_request_waits_only_when_it_says_so() {
        let decode_with = |waiting: Option<serde_json::Value>| {
            let mut value: serde_json::Value =
                serde_json::from_str(&sign_in_line("github.com", "[]", "AQID")).unwrap();
            if let Some(waiting) = waiting {
                value["waiting"] = waiting;
            }
            decode_request(&value.to_string())
        };
        let waits = |waiting| match decode_with(waiting) {
            Ok(Request::PasskeySignIn(request)) => request.waiting,
            other => panic!("not a sign-in: {other:?}"),
        };

        assert!(!waits(None));
        assert!(!waits(Some(json!(false))));
        assert!(waits(Some(json!(true))));
        for wrong in [json!("true"), json!(null), json!(1), json!([true])] {
            assert_eq!(
                decode_with(Some(wrong.clone())),
                Err(Error::MalformedRequest),
                "waiting {wrong}"
            );
        }
    }

    /// Base64url is read as the alphabet writes it, and nothing else: no
    /// padding, no other alphabet, no white space, and no bits left over.
    #[test]
    fn the_challenge_and_the_ids_are_strict_base64url() {
        for bad in [
            "AQI=",
            "AQ==",
            "+/+/",
            "AQ ID",
            " AQID",
            "AQID\n",
            "A",
            "AB",
            "AQID!",
            "\u{e9}\u{e9}",
        ] {
            assert_eq!(
                decode_request(&sign_in_line("github.com", "[]", bad)),
                Err(Error::MalformedRequest),
                "challenge {bad:?}"
            );
            assert_eq!(
                decode_request(&sign_in_line("github.com", &format!("[{bad:?}]"), "AQID")),
                Err(Error::MalformedRequest),
                "id {bad:?}"
            );
        }
        // One bad id is a bad request, whatever else is on the list.
        assert_eq!(
            decode_request(&sign_in_line("github.com", r#"["AQID","AQI="]"#, "AQID")),
            Err(Error::MalformedRequest)
        );
    }

    #[test]
    fn a_sign_in_request_that_is_missing_something_or_has_the_wrong_kind_of_it_is_malformed() {
        let good = sign_in_line("github.com", "[]", "AQID");
        for field in ["origin", "top_origin", "site", "allow", "challenge"] {
            let mut value: serde_json::Value = serde_json::from_str(&good).unwrap();
            value.as_object_mut().unwrap().remove(field);
            assert_eq!(
                decode_request(&value.to_string()),
                Err(Error::MalformedRequest),
                "without {field}"
            );
        }
        for (field, wrong) in [
            ("origin", json!("file:///etc/passwd")),
            ("origin", json!("chrome-extension://abc")),
            ("top_origin", json!("github.com")),
            ("top_origin", json!(7)),
            ("site", json!(["github.com"])),
            ("site", json!(null)),
            ("allow", json!("AQID")),
            ("allow", json!([7])),
            ("allow", json!(null)),
            ("challenge", json!(["AQID"])),
            ("challenge", json!(7)),
        ] {
            let mut value: serde_json::Value = serde_json::from_str(&good).unwrap();
            value[field] = wrong.clone();
            assert_eq!(
                decode_request(&value.to_string()),
                Err(Error::MalformedRequest),
                "{field} {wrong}"
            );
        }
    }

    /// The version is the browser protocol's, and a request of another says
    /// so, whichever way it differs.
    #[test]
    fn a_sign_in_request_of_another_version_is_told_so() {
        for v in [2, 4] {
            let line = sign_in_line("github.com", "[]", "AQID")
                .replace(r#""v":3"#, &format!(r#""v":{v}"#));
            assert_eq!(
                decode_request(&line),
                Err(Error::VersionMismatch { client_v: v })
            );
        }
        assert_eq!(VERSION, 3);
    }

    /// The five answers are base64url without padding, in this order, beside
    /// the version and `ok`.
    #[test]
    fn a_sign_in_answers_with_its_five_parts_in_base64url() {
        let answer = Response::PasskeySignIn(SignedIn {
            credential_id: Zeroizing::new(vec![0xfb, 0xff, 0xbf]),
            client_data: b"{}".to_vec(),
            authenticator_data: vec![1, 2, 3, 4],
            signature: vec![5, 6],
            user_handle: Zeroizing::new(vec![7]),
        });

        assert_eq!(
            serde_json::to_string(&answer).unwrap(),
            r#"{"v":3,"ok":true,"credential_id":"-_-_","client_data":"e30","authenticator_data":"AQIDBA","signature":"BQY","user_handle":"Bw"}"#
        );
    }

    /// The credential id and the user handle are database content kpa wipes: a
    /// sign-in's answer holds both in buffers that are wiped when dropped.
    #[test]
    fn a_sign_in_holds_the_credential_id_and_the_user_handle_wiped() {
        fn wiped(_: &Zeroizing<Vec<u8>>) {}
        let SignedIn {
            credential_id,
            user_handle,
            ..
        } = SignedIn {
            credential_id: Zeroizing::new(vec![1]),
            client_data: vec![],
            authenticator_data: vec![],
            signature: vec![],
            user_handle: Zeroizing::new(vec![2]),
        };

        wiped(&credential_id);
        wiped(&user_handle);
    }

    /// What a sign-in holds is not shown by its `Debug`, only how long it is.
    #[test]
    fn a_signed_in_is_never_shown_by_debug() {
        let signed = SignedIn {
            credential_id: Zeroizing::new(b"CREDENTIAL-ID".to_vec()),
            client_data: b"CLIENT-DATA".to_vec(),
            authenticator_data: vec![0; 37],
            signature: b"SIGNATURE".to_vec(),
            user_handle: Zeroizing::new(b"USER-HANDLE".to_vec()),
        };

        let shown = format!("{:?}", Response::PasskeySignIn(signed));

        for content in ["CREDENTIAL-ID", "SIGNATURE", "USER-HANDLE", "CLIENT-DATA"] {
            assert!(!shown.contains(content), "{shown}");
        }
    }

    /// The four errors a sign-in adds carry no database and no detail, and
    /// `not_found` is the code of two of them.
    #[test]
    fn the_errors_of_a_sign_in_have_their_codes_and_say_nothing_else() {
        for (error, code) in [
            (Error::NoPasskey, "not_found"),
            (Error::SiteMismatch, "site_mismatch"),
            (Error::AnotherAuthenticator, "another_authenticator"),
            (Error::Refused, "refused"),
        ] {
            assert_eq!(
                serde_json::to_value(Response::Error(error)).unwrap(),
                json!({"v": 3, "ok": false, "error": code})
            );
        }
    }

    #[test]
    fn a_field_is_named_on_the_wire_as_it_is_by_name() {
        for field in [Field::Username, Field::Password, Field::Totp] {
            assert_eq!(serde_json::to_value(field).unwrap(), field.name());
        }
    }
}
