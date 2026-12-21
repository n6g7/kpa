//! The request half of the protocol, plus the two failures that happen
//! before a request is recognized as an op at all.
//!
//! [`ProtocolError`] is the wire-facing side of [`DecodeError`]; both live
//! here rather than in an op module because neither belongs to any op —
//! at the point they arise, which op was asked for isn't known.

use serde::{Deserialize, Serialize};

use super::VERSION;
use super::copy::CopyRequest;
use super::error::{ErrorCode, ErrorFields};
use super::icons::IconsRequest;
use super::list::ListRequest;
use super::lock::LockRequest;
use super::passkeys::PasskeysRequest;
use super::ssh_approve::SshApproveRequest;
use super::ssh_keys::SshKeysRequest;
use super::unlock::UnlockRequest;
use crate::prompt::PromptOn;

/// One request. `op` is `#[serde(flatten)]`ed so the wire shape is a single
/// flat object (`{"v":3,"op":"unlock","db":"personal"}`) rather than
/// `op` nesting its own sub-object.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Request {
    pub v: u32,
    /// Where the request would like to be asked, if it ever has to ask the
    /// user something (`unlock`'s password): `"terminal"` on the terminal
    /// passed with it, even where the daemon could ask on screen;
    /// `"screen"` only on screen, never on the terminal. Omitted when the
    /// requester leaves it to the daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_prompt: Option<PromptOn>,
    #[serde(flatten)]
    pub op: Op,
}

impl Request {
    /// A request for `op` that leaves where to ask to the daemon.
    pub fn new(op: Op) -> Request {
        Request {
            v: VERSION,
            preferred_prompt: None,
            op,
        }
    }
}

/// Which op, plus its payload. Each variant wraps the request type from
/// that op's own module, and `#[serde(tag = "op")]` flattens the wrapped
/// struct's fields into the same object — so `Op::List(ListRequest { db })`
/// goes over the wire as `{"op":"list","db":"personal"}`, unchanged.
///
/// `Status` stays a unit variant: its request carries nothing, and an
/// empty struct would be ceremony with no field to hold.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    Status,
    Unlock(UnlockRequest),
    Lock(LockRequest),
    List(ListRequest),
    Copy(CopyRequest),
    SshKeys(SshKeysRequest),
    SshPending,
    SshApprove(SshApproveRequest),
    SshGrants,
    Passkeys(PasskeysRequest),
    Icons(IconsRequest),
}

/// Why `decode_request` gave up. Deliberately one bucket for every JSON/shape
/// problem: none of them give a client anything more actionable than "fix
/// the request", and (matching the policy on `vault::VaultError::Corrupt`)
/// `serde_json`'s own error text is never forwarded to the client.
#[derive(Debug)]
pub enum DecodeError {
    /// Not valid JSON, missing/non-numeric `v`, or an `op` shape this build
    /// doesn't recognize.
    MalformedRequest,
    /// The request's own `v` didn't match `VERSION`. Carries the client's
    /// claimed version so the response can name both.
    VersionMismatch(u64),
}

/// The one field `decode_request` reads before the request is matched
/// against `Request`. Every other field is skipped without being copied.
#[derive(Deserialize)]
struct Envelope {
    v: u64,
}

/// Decode one request line. Two passes over `line`:
///
/// 1. `v` first, before the rest of the request is asked to match
///    `Request`'s shape at all — a client running a different protocol
///    version may not even have a compatible `op` shape, and the version
///    mismatch is the more useful thing to report in that case.
/// 2. The whole request.
pub fn decode_request(line: &str) -> Result<Request, DecodeError> {
    let envelope: Envelope =
        serde_json::from_str(line).map_err(|_| DecodeError::MalformedRequest)?;
    if envelope.v != u64::from(VERSION) {
        return Err(DecodeError::VersionMismatch(envelope.v));
    }
    serde_json::from_str(line).map_err(|_| DecodeError::MalformedRequest)
}

/// Serialize `request` into a newline-terminated line, for `send_request`
/// to write to the socket.
pub fn encode_request(request: &Request) -> Result<Vec<u8>, serde_json::Error> {
    let mut line = serde_json::to_vec(request)?;
    line.push(b'\n');
    Ok(line)
}

/// Failures that precede dispatch. Unlike an op's error type, this one
/// names no database — there wasn't a recognized request to name one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    /// Carries the version the client claimed, so the response can name it
    /// alongside `VERSION`.
    VersionMismatch {
        client_v: u64,
    },
    MalformedRequest,
}

impl ProtocolError {
    pub(super) fn fields(&self) -> ErrorFields<'_> {
        match self {
            // The wording lives here rather than in the transport because
            // this is the module that owns `VERSION` — the two have to
            // agree, and this way they can't drift.
            ProtocolError::VersionMismatch { client_v } => {
                ErrorFields::new(ErrorCode::VersionMismatch).detail(format!(
                    "client sent v{client_v}; this daemon speaks v{VERSION}"
                ))
            }
            ProtocolError::MalformedRequest => ErrorFields::new(ErrorCode::MalformedRequest),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use uuid::Uuid;

    use super::*;

    /// The nil uuid, used everywhere below a request needs one — these
    /// tests are about wire shape, not about which entry.
    fn uuid() -> Uuid {
        Uuid::nil()
    }

    /// Every request shape from `docs/protocol.md` § Requests, and the one
    /// each `kpa` subcommand sends. Worth pinning because `Op`'s variants
    /// wrap per-op structs and it's `#[serde(tag = "op")]` that flattens
    /// them back into a single object — a change there would silently
    /// nest or rename fields.
    #[test]
    fn requests_match_the_documented_wire_shape() {
        let cases = [
            (Op::Status, json!({"v": 3, "op": "status"})),
            (
                Op::Unlock(UnlockRequest {
                    db: "personal".to_string(),
                }),
                json!({"v": 3, "op": "unlock", "db": "personal"}),
            ),
            (
                Op::Lock(LockRequest {
                    db: Some("personal".to_string()),
                }),
                json!({"v": 3, "op": "lock", "db": "personal"}),
            ),
            // Omitted, not null: the doc's "db omitted = lock all".
            (
                Op::Lock(LockRequest { db: None }),
                json!({"v": 3, "op": "lock"}),
            ),
            (
                Op::List(ListRequest {
                    db: Some("personal".to_string()),
                }),
                json!({"v": 3, "op": "list", "db": "personal"}),
            ),
            (
                Op::List(ListRequest { db: None }),
                json!({"v": 3, "op": "list"}),
            ),
            (
                Op::SshKeys(SshKeysRequest {
                    db: Some("personal".to_string()),
                }),
                json!({"v": 3, "op": "ssh_keys", "db": "personal"}),
            ),
            (
                Op::SshKeys(SshKeysRequest { db: None }),
                json!({"v": 3, "op": "ssh_keys"}),
            ),
            (
                Op::Passkeys(PasskeysRequest {
                    db: Some("personal".to_string()),
                }),
                json!({"v": 3, "op": "passkeys", "db": "personal"}),
            ),
            (
                Op::Passkeys(PasskeysRequest { db: None }),
                json!({"v": 3, "op": "passkeys"}),
            ),
            (
                Op::Icons(IconsRequest {
                    db: Some("personal".to_string()),
                }),
                json!({"v": 3, "op": "icons", "db": "personal"}),
            ),
            (
                Op::Icons(IconsRequest { db: None }),
                json!({"v": 3, "op": "icons"}),
            ),
            (
                Op::Copy(CopyRequest {
                    db: "personal".to_string(),
                    uuid: uuid(),
                    field: "Password".to_string(),
                }),
                json!({
                    "v": 3,
                    "op": "copy",
                    "db": "personal",
                    "uuid": uuid(),
                    "field": "Password",
                }),
            ),
        ];

        for (op, expected) in cases {
            let request = Request::new(op);
            assert_eq!(
                serde_json::to_value(&request).expect("request should serialize"),
                expected,
                "wrong wire shape for {:?}",
                request.op
            );
        }
    }

    /// The preference sits beside `v` and `op`, and is left out when there
    /// is none.
    #[test]
    fn a_preferred_prompt_is_a_top_level_field() {
        let unlock = Op::Unlock(UnlockRequest {
            db: "personal".to_string(),
        });
        for (preferred, wire) in [
            (PromptOn::Terminal, "terminal"),
            (PromptOn::Screen, "screen"),
        ] {
            let request = Request {
                preferred_prompt: Some(preferred),
                ..Request::new(unlock.clone())
            };
            assert_eq!(
                serde_json::to_value(&request).expect("request should serialize"),
                json!({
                    "v": 3,
                    "preferred_prompt": wire,
                    "op": "unlock",
                    "db": "personal",
                })
            );
        }
    }

    /// The decode half. The rejection cases have their own tests below;
    /// these are the ones that have to keep working for any client to be
    /// understood at all.
    #[test]
    fn decodes_each_documented_request() {
        let cases = [
            (r#"{"v":3,"op":"status"}"#, Op::Status),
            (
                r#"{"v":3,"op":"unlock","db":"personal"}"#,
                Op::Unlock(UnlockRequest {
                    db: "personal".to_string(),
                }),
            ),
            (
                r#"{"v":3,"op":"lock","db":"personal"}"#,
                Op::Lock(LockRequest {
                    db: Some("personal".to_string()),
                }),
            ),
            (r#"{"v":3,"op":"lock"}"#, Op::Lock(LockRequest { db: None })),
            // An explicit null reads the same as omitting it, so a client
            // that spells out its empty fields is still understood.
            (
                r#"{"v":3,"op":"lock","db":null}"#,
                Op::Lock(LockRequest { db: None }),
            ),
            (
                r#"{"v":3,"op":"list","db":"personal"}"#,
                Op::List(ListRequest {
                    db: Some("personal".to_string()),
                }),
            ),
            (r#"{"v":3,"op":"list"}"#, Op::List(ListRequest { db: None })),
            (
                r#"{"v":3,"op":"ssh_keys","db":"personal"}"#,
                Op::SshKeys(SshKeysRequest {
                    db: Some("personal".to_string()),
                }),
            ),
            (
                r#"{"v":3,"op":"ssh_keys"}"#,
                Op::SshKeys(SshKeysRequest { db: None }),
            ),
            (
                r#"{"v":3,"op":"passkeys","db":"personal"}"#,
                Op::Passkeys(PasskeysRequest {
                    db: Some("personal".to_string()),
                }),
            ),
            (
                r#"{"v":3,"op":"passkeys"}"#,
                Op::Passkeys(PasskeysRequest { db: None }),
            ),
            (
                r#"{"v":3,"op":"icons","db":"personal"}"#,
                Op::Icons(IconsRequest {
                    db: Some("personal".to_string()),
                }),
            ),
            (
                r#"{"v":3,"op":"icons"}"#,
                Op::Icons(IconsRequest { db: None }),
            ),
            (
                r#"{"v":3,"op":"copy","db":"personal","uuid":"00000000-0000-0000-0000-000000000000","field":"Password"}"#,
                Op::Copy(CopyRequest {
                    db: "personal".to_string(),
                    uuid: uuid(),
                    field: "Password".to_string(),
                }),
            ),
        ];

        for (line, expected) in cases {
            let request = decode_request(line).unwrap_or_else(|err| panic!("{line}: {err:?}"));
            assert_eq!(request.v, VERSION);
            assert_eq!(request.preferred_prompt, None, "{line}");
            assert_eq!(request.op, expected, "wrong decode for {line}");
        }
    }

    #[test]
    fn decodes_a_preferred_prompt() {
        let line = r#"{"v":3,"preferred_prompt":"terminal","op":"unlock","db":"personal"}"#;
        let request = decode_request(line).expect("should decode");
        assert_eq!(request.preferred_prompt, Some(PromptOn::Terminal));
        assert_eq!(
            request.op,
            Op::Unlock(UnlockRequest {
                db: "personal".to_string()
            })
        );

        let line = r#"{"v":3,"op":"unlock","db":"personal","preferred_prompt":"screen"}"#;
        let request = decode_request(line).expect("should decode");
        assert_eq!(request.preferred_prompt, Some(PromptOn::Screen));
    }

    /// What the client encodes, the daemon decodes back to the same thing.
    #[test]
    fn requests_round_trip() {
        let ops = [
            Op::Status,
            Op::Unlock(UnlockRequest {
                db: "personal".to_string(),
            }),
            Op::Lock(LockRequest { db: None }),
            Op::Lock(LockRequest {
                db: Some("work".to_string()),
            }),
            Op::List(ListRequest { db: None }),
            Op::List(ListRequest {
                db: Some("work".to_string()),
            }),
            Op::Copy(CopyRequest {
                db: "personal".to_string(),
                uuid: uuid(),
                field: "Notes".to_string(),
            }),
            Op::SshKeys(SshKeysRequest { db: None }),
            Op::SshKeys(SshKeysRequest {
                db: Some("personal".to_string()),
            }),
            Op::Passkeys(PasskeysRequest { db: None }),
            Op::Passkeys(PasskeysRequest {
                db: Some("personal".to_string()),
            }),
        ];

        for op in ops {
            for preferred_prompt in [None, Some(PromptOn::Terminal), Some(PromptOn::Screen)] {
                let request = Request {
                    preferred_prompt,
                    ..Request::new(op.clone())
                };
                let line = encode_request(&request).expect("request should encode");
                let line = std::str::from_utf8(&line).expect("a request is UTF-8");
                assert!(line.ends_with('\n'));
                let decoded =
                    decode_request(line.trim_end()).unwrap_or_else(|err| panic!("{line}: {err:?}"));
                assert_eq!(decoded, request);
            }
        }
    }

    #[test]
    fn rejects_a_mismatched_version_before_the_op_shape() {
        // The `op` here isn't one this build knows; the version mismatch is
        // still what comes back, since that's the more useful thing to say.
        let err = decode_request(r#"{"v":99,"op":"teleport"}"#)
            .expect_err("a v99 request must not decode");
        assert!(matches!(err, DecodeError::VersionMismatch(99)));
    }

    /// A client from before the protocol's second version is told so, however
    /// its request is shaped.
    #[test]
    fn a_request_of_the_first_version_is_a_version_mismatch() {
        for line in [
            r#"{"v":1,"op":"status"}"#,
            r#"{"v":1,"op":"unlock","db":"personal","password":"aHVudGVyMg=="}"#,
        ] {
            assert!(
                matches!(decode_request(line), Err(DecodeError::VersionMismatch(1))),
                "{line}"
            );
        }
    }

    #[test]
    fn rejects_malformed_input() {
        for line in [
            "not json",
            "",
            "{}",
            r#"{"op":"status"}"#,                     // no `v`
            r#"{"v":"2","op":"status"}"#,             // `v` not a number
            r#"{"v":3,"op":"teleport"}"#,             // unknown op
            r#"{"v":3,"op":"unlock"}"#,               // `unlock` needs a `db`
            r#"{"v":3,"op":"copy","db":"personal"}"#, // `copy` needs a `uuid` and `field`
            // `preferred_prompt` has two values, and these aren't them.
            r#"{"v":3,"preferred_prompt":"tty","op":"status"}"#,
            r#"{"v":3,"preferred_prompt":true,"op":"status"}"#,
        ] {
            assert!(
                matches!(decode_request(line), Err(DecodeError::MalformedRequest)),
                "should have been rejected: {line:?}"
            );
        }
    }

    /// `field` is no closed list: any string decodes, because any string
    /// might be a name the entry `copy` is asked about offers — see
    /// `proto::copy::CopyRequest`'s doc comment. A name that doesn't
    /// resolve to anything fails at `copy` time (`FieldEmpty`), not at
    /// decode time.
    #[test]
    fn an_unrecognized_field_name_still_decodes() {
        let line = r#"{"v":3,"op":"copy","db":"personal","uuid":"00000000-0000-0000-0000-000000000000","field":"notes_dump"}"#;
        let request = decode_request(line).expect("an unrecognized field name should still decode");
        assert_eq!(
            request.op,
            Op::Copy(CopyRequest {
                db: "personal".to_string(),
                uuid: uuid(),
                field: "notes_dump".to_string(),
            })
        );
    }
}
