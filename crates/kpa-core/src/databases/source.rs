//! Where the bytes of a database, or of its keyfile, come from.
//!
//! `databases` reads both through a [`Source`]: it asks for the whole
//! content under a ceiling and, separately, for the content's current
//! [`Metadata`]. A source names bytes and a value to compare, never a path,
//! a URI or a descriptor, so whatever sits behind it (a file, a document
//! reached through a callback) is the source's own. The file source is
//! `file.rs`.

use zeroize::Zeroizing;

/// A readable thing the core reads whole: a database, or a keyfile.
pub trait Source: Send + Sync {
    /// The whole content, holding no more than `limit` bytes: a source whose
    /// content is larger refuses it with [`SourceError::TooLarge`] as soon as
    /// that is known, and one that can't know in advance stops reading one
    /// byte past the ceiling. The buffer wipes itself on drop, since a
    /// keyfile can be read through it.
    fn read(&self, limit: u64) -> Result<Zeroizing<Vec<u8>>, SourceError>;

    /// What the content is like now, without reading it.
    fn metadata(&self) -> Result<Metadata, SourceError>;
}

/// What a [`Source`] says of its content without reading it. Two compare
/// equal when the source can't tell the states they describe apart.
///
/// The freshness guard compares one taken at unlock with one taken at a
/// check, and then the digest of a fresh read, since a change that moves
/// nothing here is possible (a store through a shared writable mapping).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    /// The content's size, in bytes.
    pub size: u64,
    /// When the content was last modified, in nanoseconds since the Unix
    /// epoch, `None` for a source that doesn't say. One that doesn't is
    /// compared on its size and identity, and then on the digest.
    pub modified: Option<i128>,
    /// Whatever else tells two states of the content apart, as the source
    /// encodes it, compared as bytes.
    pub identity: Vec<u8>,
}

/// Why a [`Source`] could not read, or describe, its content.
#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    /// There is nothing at the source.
    #[error("not found")]
    NotFound,
    /// The source is not a plain stream of bytes (for a file: a FIFO, a
    /// device, a directory), and is refused before anything is read.
    #[error("not a regular file")]
    NotRegular,
    /// The content is above the ceiling it was read under.
    #[error("too large")]
    TooLarge,
    /// Any other failure to reach the content.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
