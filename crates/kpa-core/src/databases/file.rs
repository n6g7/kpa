//! Thin wrapper around the `keepass` crate.
//!
//! Kept deliberately dumb: open a `.kdbx` given a password and/or keyfile.
//! No caching and no locking: that is daemon state, and it lives in
//! `databases`. The bytes come from a [`Source`]; the freshness stamp is
//! taken here, because it has to bracket the read. Reading what is inside is
//! `entry`'s.

use std::io::Cursor;
use std::panic::AssertUnwindSafe;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use keepass::config::DatabaseVersion;
use keepass::db::DatabaseOpenError;
use keepass::error::{CryptographyError, DatabaseKeyError};
use keepass::{Database, DatabaseKey};

use super::attachments;
use super::decrypted::Decrypted;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::kdf::{self, KdfCeiling};
use super::source::{Metadata, Source, SourceError};

/// Errors opening or reading a `.kdbx` file.
///
/// Deliberately collapses `keepass`'s much finer-grained error types (it
/// distinguishes XML errors, block-stream HMAC errors, cipher config errors,
/// ...) down to the handful of buckets a caller actually needs to act on.
/// Everything that isn't a credentials problem or an I/O problem gets
/// folded into `Corrupt` with the original message preserved via `Display` —
/// there is no useful *different* action to take for "bad XML" vs. "bad
/// HMAC block", they're both "this file is not a valid database".
#[derive(Debug, thiserror::Error)]
pub enum FileError {
    /// The database, or its keyfile, isn't where its source says.
    #[error("{0} not found")]
    NotFound(FileKind),

    /// Password and/or keyfile didn't decrypt the database — or the file
    /// has been modified or corrupted, which surfaces identically.
    /// `keepass` itself can't tell a wrong password from a wrong keyfile
    /// apart — both feed the same key-derivation step — and for KDBX3 it
    /// can't reliably tell either apart from certain corruption (see the
    /// `InvalidPadding` match arm below) — so neither can we.
    #[error("wrong password or keyfile, or the file has been modified")]
    WrongCredentials,

    /// The source is something other than a regular file: a FIFO, a device, a
    /// directory. Refused before anything is read from it.
    #[error("{0} is not a regular file")]
    NotRegular(FileKind),

    /// The file is larger than kpa reads (see [`FileKind::limit`]). Refused
    /// as soon as that is known, so no more than the limit is ever held. A
    /// KDBX3 database whose compressed attachments inflate to more than the
    /// limit in all is refused the same way, before `keepass` inflates them.
    #[error("{} is larger than {} MiB", .0, .0.limit() >> 20)]
    TooLarge(FileKind),
    /// The header asks for more key derivation than kpa runs: AES rounds,
    /// or Argon2 memory, lanes, work or lane passes above a ceiling (`kdf`).
    /// Refused before any key derivation, which no file may be able to make
    /// hang or abort the daemon.
    #[error("key derivation above kpa's ceiling: {0}")]
    KdfAboveCeiling(KdfCeiling),

    /// The file was readable but isn't a valid (or isn't a supported)
    /// KeePass database: truncated, garbage bytes, bad checksum, etc. (a
    /// format kpa doesn't read is `UnsupportedFormat`).
    ///
    /// Deliberately content-free in `Display`: `keepass`'s own error text
    /// can embed raw bytes out of the decrypted database (e.g. its
    /// `cs_bool` deserializer echoes the offending element's text
    /// verbatim). That must never cross a process boundary, and a `detail`
    /// string on a socket client's response is never derived from file
    /// contents (`docs/protocol.md`). The original message is
    /// kept for developers via `Debug` (`{err:?}`), which nothing currently
    /// prints.
    #[error("database file is malformed or corrupt")]
    Corrupt(String),

    /// The file is a KeePass format kpa doesn't read. kpa reads KDBX3 and
    /// KDBX4 and refuses every other format `keepass` parses (see `open`).
    #[error("not a KDBX3 or KDBX4 file; kpa reads only those")]
    UnsupportedFormat,

    /// Any other I/O error reading the database or keyfile (permissions,
    /// I/O failure mid-read, ...) — deliberately not `NotFound`, which is
    /// its own variant so callers can special-case "run `kpa unlock` after
    /// creating the file" vs. a generic failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The database's file changed while it was being read, so the bytes
    /// that were read may not match the fingerprint taken around them.
    #[error("database file changed while it was being read")]
    Changed,
}

/// Which of the two files `open` reads: the database, or the keyfile that
/// goes with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Database,
    Keyfile,
}

impl FileKind {
    /// The most kpa reads of the file, in bytes. A real database is tens of MiB
    /// at most and a keyfile a few KiB, so no honest file meets these; they
    /// are small enough that a file's writer (ACT-3) can't make the daemon
    /// hold more than a few times that: unlocking a database at the ceiling
    /// takes about six times its size in memory at its peak, and each
    /// freshness check in flight holds one more copy of it.
    pub const fn limit(self) -> u64 {
        match self {
            FileKind::Database => 128 << 20,
            FileKind::Keyfile => 16 << 20,
        }
    }
}

impl std::fmt::Display for FileKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            FileKind::Database => "database file",
            FileKind::Keyfile => "keyfile",
        })
    }
}

impl FileError {
    /// What a `source`'s failure to read `kind` comes to.
    fn from_source(err: SourceError, kind: FileKind) -> FileError {
        match err {
            SourceError::NotFound => FileError::NotFound(kind),
            SourceError::NotRegular => FileError::NotRegular(kind),
            SourceError::TooLarge => FileError::TooLarge(kind),
            SourceError::Io(err) => FileError::Io(err),
        }
    }
}

/// What the freshness guard keeps of a read: the source's [`Metadata`] and
/// the SHA-256 of the bytes that were read. The metadata is compared first
/// and costs no read; the digest catches a write that moves nothing in it (a
/// store through a shared writable mapping to a page that is already dirty).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stamp {
    metadata: Metadata,
    digest: [u8; 32],
}

impl Stamp {
    /// Reads `kind` whole from `source`, under its ceiling, and stamps what
    /// was read. The metadata taken before the read and the one taken after
    /// it must agree, or the content changed under the read
    /// (`FileError::Changed`).
    fn read(source: &dyn Source, kind: FileKind) -> Result<(Zeroizing<Vec<u8>>, Stamp), FileError> {
        let before = source
            .metadata()
            .map_err(|err| FileError::from_source(err, kind))?;
        let data = source
            .read(kind.limit())
            .map_err(|err| FileError::from_source(err, kind))?;
        let after = source
            .metadata()
            .map_err(|err| FileError::from_source(err, kind))?;
        if before != after {
            return Err(FileError::Changed);
        }
        let digest = Sha256::digest(&data[..]).into();
        Ok((
            data,
            Stamp {
                metadata: before,
                digest,
            },
        ))
    }

    /// The stamp of the database in `source`, as `open` takes it.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn of(source: &dyn Source) -> Result<Stamp, FileError> {
        Stamp::read(source, FileKind::Database).map(|(_, stamp)| stamp)
    }
}

/// Whether the database in `source` is still the one `expected` was taken
/// from.
///
/// The metadata comes first and costs no read: content that was replaced,
/// resized or touched is found changed from it alone. Content that passes is
/// read again, and its metadata and digest compared too. A source that can no
/// longer be read counts as changed. One that reports no modification time is
/// compared on its size and its digest, since the metadata then says no more.
pub(super) fn is_unchanged(source: &dyn Source, expected: &Stamp) -> bool {
    source.metadata().is_ok_and(|now| now == expected.metadata)
        && Stamp::read(source, FileKind::Database).is_ok_and(|(_, now)| now == *expected)
}

impl From<DatabaseOpenError> for FileError {
    fn from(err: DatabaseOpenError) -> Self {
        match err {
            DatabaseOpenError::Key(key_err) => match key_err {
                DatabaseKeyError::IncorrectKey => FileError::WrongCredentials,
                other => FileError::Corrupt(other.to_string()),
            },

            // Empirically verified (not assumed): keepassxc-cli 2.7.12's
            // `db-create` defaults to **KDBX3**, not KDBX4. KDBX3's wrong-key
            // detection decrypts the payload with CBC first and only *then*
            // compares a stream-start marker to decide `IncorrectKey`
            // (`format/kdbx3.rs`) — there is no pre-decryption HMAC check
            // like KDBX4 has. A wrong key very often produces invalid PKCS7
            // padding during that CBC decrypt, which surfaces as
            // `CryptographyError::InvalidPadding` *before* the code ever
            // reaches the stream-start comparison that would yield
            // `IncorrectKey`. Confirmed against the fixture: a wrong
            // password on `fixture.kdbx` actually returns this variant, not
            // `Key(IncorrectKey)` — so it has to be treated as a
            // credentials error too, not folded into `Corrupt`.
            DatabaseOpenError::Cryptography(CryptographyError::InvalidPadding(_)) => {
                FileError::WrongCredentials
            }

            DatabaseOpenError::Io(io_err) => FileError::Io(io_err),
            other => FileError::Corrupt(other.to_string()),
        }
    }
}

/// Open a `.kdbx` database, read from `database`, with a password and/or a
/// keyfile, read from `keyfile`.
///
/// Also returns the database's `Stamp`: its source's metadata, taken before
/// and after the read, and the SHA-256 of the bytes read. If the two
/// metadata differ, the content changed under the read and this fails with
/// `FileError::Changed`. Keep the returned stamp and compare it later with
/// `is_unchanged`.
///
/// At least one of `password`/`keyfile` must be `Some` or `keepass` itself
/// rejects the key as empty (`DatabaseKeyError::EmptyKey`, surfaced here as
/// `Corrupt` since it's not really a credentials mistake so much as a
/// caller bug).
///
/// `password` is `&Zeroizing<String>` rather than `&str` so callers are
/// pushed into holding it in a wiped-on-drop buffer instead of a plain
/// `String` — `&str` alone can't carry that guarantee. The daemon reads it
/// from its configured prompt command straight into `Zeroizing` buffers
/// (`control`'s unlock). That covers the copies kpa holds; the ones it can't reach
/// are inside the prompt program itself and inside `keepass`, whose
/// key-derivation intermediates are not zeroized — half of
/// `sha256(password)`, which is password-equivalent, survives a lock
/// (the fix is upstream).
///
/// Reads KDBX3 and KDBX4 only; any other format `keepass` can parse comes
/// back as `UnsupportedFormat` before the key is used.
///
/// Reads a database up to [`FileKind::limit`] and a keyfile up to its own:
/// a source that holds more, or isn't a regular file, is refused
/// (`TooLarge`, `NotRegular`) as its own read says, without holding the
/// caller or memory.
///
/// **Never panics.** `keepass` indexes past the end of short header fields
/// in several places and panics on them (the fix is upstream), so the parse
/// runs under `catch_unwind` and a panic comes back as `Corrupt`. See the
/// comment at that call for when this stops holding.
///
/// The key derivation the header asks for is checked first (`kdf::check`):
/// `keepass` runs whatever AES rounds or Argon2 memory, lanes and
/// iterations it finds, and an implausible one either aborts the process on
/// allocation failure (no unwind, so `catch_unwind` doesn't help, and every
/// unlocked database goes with it) or keeps a core busy, in a thread that
/// can't be cancelled, for as long as the database's unlock claim stays
/// taken. The source's read has returned before then. Above the ceilings
/// the file is refused (`KdfAboveCeiling`); within them an unlock takes
/// about a minute at most, each of the three things that take the time
/// being capped: AES rounds, the memory Argon2 passes over (memory times
/// iterations), and the threads Argon2 spawns (lanes times iterations,
/// whatever the memory).
///
/// Two more gaps in `keepass` 0.18.9 that `open` closes:
///
/// - **KDBX3's header hash is checked here, not by `keepass`.** KDBX3
///   authenticates its outer header only through `Meta/HeaderHash` inside
///   the encrypted payload, and `keepass` 0.18 never compares it. `open`
///   verifies it (see `verify_kdbx3_header`) before returning the database,
///   so a file whose header was altered without the key is rejected rather
///   than served with wrong protected values. That check needs the KDF to
///   run twice for a KDBX3 file (once to decrypt the payload for the hash,
///   once more inside `keepass` to get the entries), so KDBX3 unlocks cost
///   about twice as much as they did.
/// - **A KDBX3 file's compressed attachments are bounded here too.** They
///   sit in the XML, each in a gzip stream under the payload's, and `keepass`
///   inflates both without a limit. The same decrypted XML is read for them
///   (`attachments`) and a file whose attachments inflate to more than
///   [`FileKind::limit`] in all is refused as `TooLarge`.
pub fn open(
    database: &dyn Source,
    password: Option<&Zeroizing<String>>,
    keyfile: Option<&dyn Source>,
) -> Result<(Decrypted, Stamp), FileError> {
    // The whole content is read here, not inside `keepass`, so the metadata
    // can bracket the read. The source is done with before key derivation.
    let (data, stamp) = Stamp::read(database, FileKind::Database)?;

    // A fresh key per use: `DatabaseKey` is consumed by each parse, and the
    // KDBX3 check below parses the same file a second time.
    let make_key = || -> Result<DatabaseKey, FileError> {
        let mut key = DatabaseKey::new();
        if let Some(password) = password {
            key = key.with_password(password);
        }
        if let Some(keyfile) = keyfile {
            // `keepass` reads a keyfile to its end whatever its size, so the
            // bounded read is done here and it is handed the bytes.
            let keyfile_bytes = keyfile
                .read(FileKind::Keyfile.limit())
                .map_err(|err| FileError::from_source(err, FileKind::Keyfile))?;
            //
            // Upstream leak: `keepass` zeroizes its own copy of the raw keyfile,
            // but its XML keyfile parser makes about six unzeroized
            // intermediate copies of the key material, which together cover
            // the whole 32-byte key and survive a lock. Pre-parsing the
            // keyfile here would remove most of those at the cost of
            // duplicating `keepass`'s format detection; the fix belongs
            // upstream.
            key = key.with_keyfile(&mut Cursor::new(&keyfile_bytes[..]))?;
        }
        Ok(key)
    };

    // Only the formats whose header kpa authenticates are read. `keepass`
    // also parses KeePass 1.x (KDB), whose header, with the group and entry
    // counts that decide how much of the payload is read, is covered by no
    // hash or MAC: whoever can write the file could drop entries and it
    // would still open. Any other version, including one a later `keepass`
    // adds, is refused here before the key is used.
    let version =
        DatabaseVersion::parse(&data).map_err(|err| FileError::Corrupt(err.to_string()))?;
    match version {
        DatabaseVersion::KDB3(_) | DatabaseVersion::KDB4(_) => {}
        _ => return Err(FileError::UnsupportedFormat),
    }
    // Before any key derivation, including the one `verify_kdbx3_header`
    // runs: the parameters are the file writer's, and `keepass` runs them
    // as they stand.
    kdf::check(&data, &version).map_err(FileError::KdfAboveCeiling)?;
    if let DatabaseVersion::KDB3(_) = version {
        verify_kdbx3_header(&data, make_key()?)?;
    }

    // Sound because `Database::open` touches no state shared with anything
    // else — it reads `data` and consumes `key` — so nothing is left half
    // updated if it unwinds, and `DatabaseKey`'s `ZeroizeOnDrop` still runs
    // during the unwind. The panic payload is dropped rather than put in
    // the error: it's `keepass`'s text, which is never forwarded (see
    // `FileError::Corrupt`).
    //
    // This only works while panics unwind. Setting `panic = "abort"` in a
    // Cargo profile silently turns every one of these back into a process
    // abort that takes all unlocked databases with it.
    let key = make_key()?;
    std::panic::catch_unwind(AssertUnwindSafe(|| {
        Database::open(&mut Cursor::new(&data), key)
    }))
    .map_err(|_| FileError::Corrupt("keepass panicked while parsing".to_string()))?
    .map(|db| (Decrypted::new(db), stamp))
    .map_err(FileError::from)
}

/// Checks a KDBX3 file's `Meta/HeaderHash` against the outer header bytes as
/// they sit in the file (from offset 0 through the end-of-header entry, not
/// a re-serialization). The hash is stored inside the encrypted payload, so
/// the payload has to be decrypted first. The check is the gate: nothing
/// from the decrypted file is served unless it returns `Ok`. The XML it
/// decrypts is also the one place before `keepass` where a KDBX3 file's
/// attachments can be bounded (`attachments`), so a file over that bound
/// fails here too, as `TooLarge`.
fn verify_kdbx3_header(data: &[u8], key: DatabaseKey) -> Result<(), FileError> {
    let header_len = kdbx3_outer_header_len(data)
        .ok_or_else(|| FileError::Corrupt("KDBX3 outer header is truncated".to_string()))?;

    let xml = std::panic::catch_unwind(AssertUnwindSafe(|| {
        Database::get_xml(&mut Cursor::new(data), key)
    }))
    .map_err(|_| FileError::Corrupt("keepass panicked while parsing".to_string()))?
    .map_err(FileError::from)?;
    let xml = Zeroizing::new(xml);

    let stored = kdbx3_header_hash(&xml)
        .ok_or_else(|| FileError::Corrupt("KDBX3 file has no header hash".to_string()))?;
    let actual = Sha256::digest(&data[..header_len]);
    if stored.as_slice() != actual.as_slice() {
        return Err(FileError::Corrupt("KDBX3 header hash mismatch".to_string()));
    }

    // The attachments `keepass` is about to inflate: the XML is decrypted
    // and read already, and nothing of it is held past this call.
    if !attachments::within(&xml, FileKind::Database.limit()) {
        return Err(FileError::TooLarge(FileKind::Database));
    }
    Ok(())
}

/// Byte length of a KDBX3 outer header: the 12-byte version header, then
/// `(type: u8, len: u16 LE, data)` entries up to and including the
/// end-of-header entry (type 0). `None` if an entry runs past the end of
/// the file.
fn kdbx3_outer_header_len(data: &[u8]) -> Option<usize> {
    const VERSION_HEADER_LEN: usize = 12;
    let mut pos = VERSION_HEADER_LEN;
    loop {
        let entry_type = *data.get(pos)?;
        let entry_len = u16::from_le_bytes([*data.get(pos + 1)?, *data.get(pos + 2)?]) as usize;
        let end = pos.checked_add(3 + entry_len)?;
        if end > data.len() {
            return None;
        }
        if entry_type == 0 {
            return Some(end);
        }
        pos = end;
    }
}

/// The decoded `Meta/HeaderHash` value from a decrypted KDBX3 payload, or
/// `None` if it is absent or not valid base64. Only the first `<Meta>`
/// block is searched, so a same-named element elsewhere in the document
/// is ignored.
fn kdbx3_header_hash(xml: &[u8]) -> Option<Vec<u8>> {
    let meta = between(xml, b"<Meta>", b"</Meta>")?;
    let encoded = between(meta, b"<HeaderHash>", b"</HeaderHash>")?;
    let encoded = std::str::from_utf8(encoded).ok()?.trim();
    STANDARD.decode(encoded).ok()
}

/// The bytes strictly between the first `open` and the next `close` after
/// it.
fn between<'a>(haystack: &'a [u8], open: &[u8], close: &[u8]) -> Option<&'a [u8]> {
    let start = haystack.windows(open.len()).position(|w| w == open)? + open.len();
    let rest = &haystack[start..];
    let len = rest.windows(close.len()).position(|w| w == close)?;
    Some(&rest[..len])
}
