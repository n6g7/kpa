//! The browser socket's protocol (`docs/browser.md` § 7.4): line-delimited
//! JSON, a request and an answer per connection, each carrying `v`, the
//! version of this protocol alone. It is not the control socket's: it has its
//! own version, and speaks only what the browser extension needs.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::origin::Origin;

/// The version of the browser protocol this build speaks. Every answer
/// carries it, whatever version the request claimed.
pub const VERSION: u32 = 1;

/// One request, by its `op`.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// The logins that match a page.
    Logins(LoginsRequest),
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct LoginsRequest {
    pub origin: Origin,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    Username,
    Password,
    Totp,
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
}

/// The answer to `logins`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logins {
    /// The matches of the unlocked databases, in the order they are shown.
    pub logins: Vec<Login>,
    /// The locked databases that serve logins.
    pub locked: Vec<String>,
}

/// Everything a request can fail with.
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
        }
    }

    /// Text for a human, never made from a request's own content.
    fn detail(&self) -> Option<String> {
        match self {
            Error::VersionMismatch { client_v } => Some(format!(
                "client sent v{client_v}; this daemon speaks v{VERSION}"
            )),
            Error::MalformedRequest => None,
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
            }
            Response::Error(err) => {
                map.serialize_entry("ok", &false)?;
                map.serialize_entry("error", err.code())?;
                if let Some(detail) = err.detail() {
                    map.serialize_entry("detail", &detail)?;
                }
            }
        }
        map.end()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn origin(text: &str) -> Origin {
        Origin::parse(text).expect("an origin")
    }

    #[test]
    fn a_logins_request_names_an_origin() {
        let request = decode_request(r#"{"v":1,"op":"logins","origin":"https://example.com"}"#);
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
            r#"{"v":3,"op":"something_new"}"#,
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
            r#"{"v":1}"#,
            r#"{"v":1,"op":"fill"}"#,
            r#"{"v":1,"op":"logins"}"#,
            r#"{"v":1,"op":"logins","origin":7}"#,
            r#"{"v":1,"op":"logins","origin":"file:///etc/passwd"}"#,
            r#"{"v":1,"op":"logins","origin":"example.com"}"#,
            r#"{"v":1,"op":"logins","origin":""}"#,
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
                },
                Login {
                    db: "work".to_string(),
                    uuid,
                    title: None,
                    username: None,
                    has: vec![Field::Totp],
                },
            ],
            locked: vec!["archive".to_string()],
        });
        assert_eq!(
            serde_json::to_value(&answer).unwrap(),
            json!({
                "v": 1,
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
        let mismatch = Response::Error(Error::VersionMismatch { client_v: 2 });
        assert_eq!(
            serde_json::to_value(&mismatch).unwrap(),
            json!({
                "v": 1,
                "ok": false,
                "error": "version_mismatch",
                "detail": "client sent v2; this daemon speaks v1",
            })
        );
        let value = serde_json::to_value(Response::Error(Error::MalformedRequest)).unwrap();
        assert_eq!(
            value,
            json!({"v": 1, "ok": false, "error": "malformed_request"})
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
}
