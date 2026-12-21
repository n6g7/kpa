//! `icons`: the custom icons the entries of the unlocked databases name, as
//! images, for a client to draw (`docs/protocol.md` § Icons). Like `list` it
//! can only fail on *which* database was asked for.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// What `{"op":"icons", ...}` carries; `Op::Icons` wraps it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IconsRequest {
    /// `None` covers every unlocked database, skipping locked ones as
    /// `list` does. Omitted from the wire rather than sent as `null`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db: Option<String>,
}

/// What a successful `icons` answers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct IconsReport {
    pub icons: Vec<WireImage>,
}

/// One custom icon, which an entry's `icon` names by `db` and `id`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireImage {
    pub db: String,
    pub id: Uuid,
    /// `image/png`, `image/jpeg` or `image/gif`.
    pub mime: String,
    /// The image's bytes, in standard base64.
    pub data: String,
}
