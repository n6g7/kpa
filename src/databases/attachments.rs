//! A bound on what a KDBX 3.1 file's compressed attachments inflate to
//! (`docs/threat-model.md` G-10, T-13).
//!
//! KDBX 3.1 keeps its attachments in the XML, `<Meta><Binaries><Binary
//! Compressed="True">`, each as base64 of a gzip stream of its own, and the
//! XML is itself inside a gzip stream. `keepass` inflates the two layers
//! without a limit, and the ratios multiply: a few kilobytes of file can ask
//! for gigabytes. The outer layer is `keepass`'s alone to inflate; this reads
//! the XML it hands back, and inflates each attachment into a counter, which
//! stops at the ceiling, so nothing past it is held.
//!
//! The check has to find the attachments that `keepass` will inflate, no more
//! and no fewer, so it reads them the way `keepass` does: with the same
//! XML reader, through types shaped like `keepass`'s own `Meta`, `Binaries`
//! and `Binary` (attribute names and their case, entities, CDATA, nesting,
//! a boolean's spellings), and in the same order, stopping where `keepass`
//! stops: at a repeated id, a base64 text that doesn't decode, a stream that
//! doesn't inflate. In each of those `keepass` ends the open with its own
//! error, which is the one the file gets.
//!
//! What it can't see is a compressed attachment with `Protected="True"`: its
//! gzip stream is enciphered by a key stream that runs over every protected
//! value of the document in order, and `keepass` cleans its text up before it
//! decodes it. It is counted at gzip's greatest ratio for as long as its text
//! allows, which no stream can beat.
//!
//! What is copied is wiped, but for the inflater's own 32 KiB window, which
//! holds the last bytes of an attachment until it is freed.

use std::collections::HashSet;
use std::io::Read;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flate2::read::GzDecoder;
use serde::Deserialize;
use serde::de::{self, Deserializer};
use zeroize::Zeroizing;

/// The most one byte of a gzip stream can inflate to: deflate codes 258 bytes
/// in two bits at best (1032 to 1), and the 18 bytes of a gzip member's header
/// and trailer only lower that. Rounded up.
const GREATEST_RATIO: u64 = 1100;

/// Whether the compressed attachments in `xml`, the decrypted and inflated
/// payload of a KDBX 3.1 file, inflate to at most `ceiling` bytes in all.
/// What isn't a document `keepass` will read is within: `keepass` refuses it.
pub(super) fn within(xml: &[u8], ceiling: u64) -> bool {
    inflated_up_to(xml, ceiling).is_some()
}

/// What the compressed attachments in `xml` inflate to in all, or `None` if
/// that is more than `ceiling`.
fn inflated_up_to(xml: &[u8], ceiling: u64) -> Option<u64> {
    // The reader skips a byte order mark; `keepass` strips it before it
    // parses.
    let xml = xml.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(xml);
    // Read from the slice where it is UTF-8, so the reader copies nothing
    // out of it; where it isn't, the reader `keepass` uses reads it, through
    // a buffer of its own.
    let file = match std::str::from_utf8(xml) {
        Ok(text) => quick_xml::de::from_str::<File>(text),
        Err(_) => quick_xml::de::from_reader::<_, File>(xml),
    };
    let Ok(file) = file else {
        return Some(0);
    };

    let mut total = 0u64;
    let mut seen = HashSet::new();
    let binaries = file.meta.binaries.map(|b| b.binaries).unwrap_or_default();
    for binary in binaries {
        if !seen.insert(binary.id) {
            break;
        }
        let compressed = binary.compressed.0.unwrap_or(false);
        let size = if binary.protected.0.unwrap_or(false) {
            // `keepass` trims and decodes this text itself, by rules of its
            // own (`trim_ascii`, no entities), before it deciphers it: it
            // isn't decoded here, and the most it can hold is counted.
            if !compressed {
                continue;
            }
            let stream_len = (binary.value.0.len() as u64 / 4 + 1) * 3;
            stream_len.saturating_mul(GREATEST_RATIO)
        } else {
            let Ok(data) = STANDARD
                .decode(binary.value.0.as_bytes())
                .map(Zeroizing::new)
            else {
                break;
            };
            if !compressed || data.is_empty() {
                continue;
            }
            match inflate_size(&data, ceiling.saturating_sub(total)) {
                Ok(size) => size,
                // `keepass` fails on this stream too, having inflated what
                // came before it, which was within the ceiling.
                Err(Failed) => break,
                Err(Exceeded) => return None,
            }
        };
        total = total.saturating_add(size);
        if total > ceiling {
            return None;
        }
    }
    Some(total)
}

enum Stop {
    Failed,
    Exceeded,
}
use Stop::{Exceeded, Failed};

/// How many bytes the gzip stream `data` inflates to, counted as they come
/// out and dropped, up to `budget`.
fn inflate_size(data: &[u8], budget: u64) -> Result<u64, Stop> {
    let mut decoder = GzDecoder::new(data).take(budget.saturating_add(1));
    let mut buffer = Zeroizing::new(vec![0u8; 64 << 10]);
    let mut size = 0u64;
    loop {
        match decoder.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => size += n as u64,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) if size > budget => return Err(Exceeded),
            Err(_) => return Err(Failed),
        }
    }
    if size > budget {
        return Err(Exceeded);
    }
    Ok(size)
}

// The shapes `keepass` deserializes `Meta/Binaries/Binary` with, and nothing
// else of the document.

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct File {
    #[serde(default)]
    meta: Meta,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
struct Meta {
    #[serde(default)]
    binaries: Option<Binaries>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Binaries {
    #[serde(rename = "Binary", default)]
    binaries: Vec<Binary>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Binary {
    #[serde(rename = "$value", default)]
    value: Text,
    #[serde(rename = "@ID")]
    id: usize,
    #[serde(rename = "@Compressed", default)]
    compressed: Flag,
    #[serde(rename = "@Protected", default)]
    protected: Flag,
}

/// An attachment's base64 text, wiped when dropped (the XML reader borrows
/// the document and copies nothing else out of it): it is the decrypted
/// content, or a protected value's ciphertext.
#[derive(Default)]
struct Text(Zeroizing<String>);

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Text, D::Error> {
        struct Visitor;
        impl de::Visitor<'_> for Visitor {
            type Value = Text;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("text")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Text, E> {
                Ok(Text(Zeroizing::new(v.to_string())))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Text, E> {
                Ok(Text(Zeroizing::new(v)))
            }
        }
        deserializer.deserialize_string(Visitor)
    }
}

/// An optional boolean attribute, read as `keepass` reads it: `true` or `1`
/// in any case is true, `false` or `0` false, and empty or `null` is absent.
#[derive(Default)]
struct Flag(Option<bool>);

impl<'de> Deserialize<'de> for Flag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Flag, D::Error> {
        let Some(text) = Option::<String>::deserialize(deserializer)? else {
            return Ok(Flag(None));
        };
        if text.trim().is_empty() {
            return Ok(Flag(None));
        }
        match text.to_lowercase().as_str() {
            "true" | "1" => Ok(Flag(Some(true))),
            "false" | "0" => Ok(Flag(Some(false))),
            "null" => Ok(Flag(None)),
            _ => Err(de::Error::custom("not a boolean")),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::Mutex;

    use aes::Aes256;
    use aes::cipher::block_padding::Pkcs7;
    use aes::cipher::{BlockCipherEncrypt, BlockModeEncrypt, KeyInit, KeyIvInit};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use keepass::{Database, DatabaseKey};
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::databases::file::{self, FileError, FileKind};
    use crate::databases::file_source::FileSource;

    const PASSWORD: &str = "pw";

    /// Base64 of the gzip of `n` zero bytes, written a chunk at a time.
    fn zeros(n: u64) -> String {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        let chunk = vec![0u8; 1 << 20];
        let mut left = n;
        while left > 0 {
            let len = left.min(chunk.len() as u64) as usize;
            encoder.write_all(&chunk[..len]).expect("write to memory");
            left -= len as u64;
        }
        STANDARD.encode(encoder.finish().expect("finish"))
    }

    /// The XML of a KDBX 3.1 file whose `<Meta>` carries `meta` (after its
    /// header hash) and whose root group carries `group`.
    fn document(header_hash: &str, meta: &str, group: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\
             <KeePassFile><Meta><HeaderHash>{header_hash}</HeaderHash>{meta}</Meta>\
             <Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>G</Name>{group}</Group>\
             </Root></KeePassFile>"
        )
    }

    /// A KDBX 3.1 file under `PASSWORD`, one AES round, no inner cipher, its
    /// XML (the `<Meta>` body `meta`, the group body `group`) gzipped.
    fn kdbx3(meta: &str, group: &str) -> Vec<u8> {
        let (master_seed, transform_seed, iv, stream_start) =
            ([1u8; 32], [2u8; 32], [3u8; 16], [4u8; 32]);
        let mut header = vec![0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 1, 0, 3, 0];
        let mut field = |kind: u8, value: &[u8]| {
            header.push(kind);
            header.extend((value.len() as u16).to_le_bytes());
            header.extend(value);
        };
        field(
            2,
            &[
                0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc,
                0x5a, 0xff,
            ],
        );
        field(3, &1u32.to_le_bytes());
        field(4, &master_seed);
        field(5, &transform_seed);
        field(6, &1u64.to_le_bytes());
        field(7, &iv);
        field(8, &[5u8; 32]);
        field(9, &stream_start);
        field(10, &0u32.to_le_bytes());
        field(0, b"\r\n\r\n");

        let xml = document(&STANDARD.encode(Sha256::digest(&header)), meta, group);
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(xml.as_bytes()).expect("write to memory");
        let gz = gz.finish().expect("finish");

        let mut payload = stream_start.to_vec();
        payload.extend(0u32.to_le_bytes());
        payload.extend(Sha256::digest(&gz));
        payload.extend((gz.len() as u32).to_le_bytes());
        payload.extend(&gz);
        payload.extend(1u32.to_le_bytes());
        payload.extend([0u8; 32]);
        payload.extend(0u32.to_le_bytes());

        let composite = Sha256::digest(Sha256::digest(PASSWORD.as_bytes()));
        let cipher = Aes256::new(&transform_seed.into());
        let mut halves = [[0u8; 16]; 2];
        halves[0].copy_from_slice(&composite[..16]);
        halves[1].copy_from_slice(&composite[16..]);
        for half in &mut halves {
            cipher.encrypt_block(half.into());
        }
        let transformed = Sha256::digest([halves[0], halves[1]].concat());
        let master_key = Sha256::digest([&master_seed[..], &transformed[..]].concat());
        let encrypted = cbc::Encryptor::<Aes256>::new(&master_key, &iv.into())
            .encrypt_padded_vec::<Pkcs7>(&payload);
        [header, encrypted].concat()
    }

    /// What `keepass` itself makes of `file`: the size of the attachment of
    /// each id, or `None` if it refuses the file.
    fn pool_by_keepass(file: &[u8]) -> Option<Pool> {
        let key = DatabaseKey::new().with_password(PASSWORD);
        let db = Database::open(&mut std::io::Cursor::new(file), key).ok()?;
        Some(pool_of(&db))
    }

    /// The sizes of the attachments `keepass` pooled, by id.
    type Pool = Vec<(usize, usize)>;

    fn pool_of(db: &Database) -> Pool {
        let mut pool: Vec<_> = db
            .iter_all_attachments()
            .map(|a| (a.id().id(), a.data.len()))
            .collect();
        pool.sort();
        pool
    }

    fn binary(attributes: &str, text: &str) -> String {
        format!("<Binary {attributes}>{text}</Binary>")
    }

    /// The XML a file with this `<Meta>` body holds.
    fn xml_of(meta: &str, group: &str) -> String {
        document("AAAA", meta, group)
    }

    #[test]
    fn the_total_is_over_all_the_attachments_and_the_ceiling_is_inclusive() {
        let z = zeros(1000);
        let meta = format!(
            "<Binaries>{}{}</Binaries>",
            binary(r#"ID="0" Compressed="True""#, &z),
            binary(r#"ID="1" Compressed="True""#, &z)
        );
        let xml = xml_of(&meta, "");
        assert_eq!(inflated_up_to(xml.as_bytes(), 2000), Some(2000));
        assert_eq!(inflated_up_to(xml.as_bytes(), 1999), None);
        assert_eq!(inflated_up_to(xml.as_bytes(), 1000), None);
        assert!(within(xml.as_bytes(), 2000));
        assert!(!within(xml.as_bytes(), 1999));
    }

    /// Each case is a `<Meta>` body (and a group body) with what `keepass`
    /// inflates of it: the check counts the same, and `keepass` pools the
    /// sizes listed.
    #[test]
    fn it_counts_what_keepass_inflates() {
        let z = zeros(1000);
        let gz_len = STANDARD.decode(&z).expect("base64").len();
        let ok = r#"ID="0" Compressed="True""#;
        let cases: Vec<(&str, String, u64, Pool)> = vec![
            (
                "plain",
                format!("<Binaries>{}</Binaries>", binary(ok, &z)),
                1000,
                vec![(0, 1000)],
            ),
            (
                "spellings of true",
                format!(
                    "<Binaries>{}{}{}</Binaries>",
                    binary(r#"ID="0" Compressed="true""#, &z),
                    binary(r#"ID="1" Compressed="TRUE""#, &z),
                    binary(r#"ID="2" Compressed="1""#, &z),
                ),
                3000,
                vec![(0, 1000), (1, 1000), (2, 1000)],
            ),
            (
                "a lowercase attribute name is not the attribute",
                format!(
                    "<Binaries>{}</Binaries>",
                    binary(r#"ID="0" compressed="True""#, &z)
                ),
                0,
                vec![(0, gz_len)],
            ),
            (
                "false spellings",
                format!(
                    "<Binaries>{}{}{}</Binaries>",
                    binary(r#"ID="0" Compressed="False""#, &z),
                    binary(r#"ID="1" Compressed="0""#, &z),
                    binary(r#"ID="2" Compressed="null""#, &z),
                ),
                0,
                vec![(0, gz_len), (1, gz_len), (2, gz_len)],
            ),
            (
                "an entity in the attribute",
                format!(
                    "<Binaries>{}</Binaries>",
                    binary(r#"ID="0" Compressed="&#84;rue""#, &z)
                ),
                1000,
                vec![(0, 1000)],
            ),
            (
                "an entity in the id",
                format!(
                    "<Binaries>{}</Binaries>",
                    binary(r#"ID="&#48;" Compressed="True""#, &z)
                ),
                1000,
                vec![(0, 1000)],
            ),
            (
                "CDATA",
                format!(
                    "<Binaries>{}</Binaries>",
                    binary(ok, &format!("<![CDATA[{z}]]>"))
                ),
                1000,
                vec![(0, 1000)],
            ),
            (
                "attributes in the other order, with a Protected one that is false",
                format!(
                    "<Binaries>{}</Binaries>",
                    binary(r#"Protected="False" Compressed="True" ID="0""#, &z)
                ),
                1000,
                vec![(0, 1000)],
            ),
            (
                "a self-closing element holds no stream",
                "<Binaries><Binary ID=\"0\" Compressed=\"True\"/></Binaries>".to_string(),
                0,
                vec![(0, 0)],
            ),
            (
                "an uncompressed one is not inflated",
                format!(
                    "<Binaries>{}</Binaries>",
                    binary(r#"ID="0" Compressed="False""#, &z)
                ),
                0,
                vec![(0, gz_len)],
            ),
            (
                "a Binaries inside another element of Meta",
                format!(
                    "<CustomData><Binaries>{}</Binaries></CustomData>",
                    binary(ok, &z)
                ),
                0,
                vec![],
            ),
        ];
        for (name, meta, counted, pooled) in cases {
            let xml = xml_of(&meta, "");
            assert_eq!(
                inflated_up_to(xml.as_bytes(), u64::MAX),
                Some(counted),
                "{name}"
            );
            let file = kdbx3(&meta, "");
            assert_eq!(pool_by_keepass(&file), Some(pooled), "{name}");
        }
    }

    /// Where `keepass` refuses the file, the check has nothing to add: it
    /// counts up to where `keepass` stops, and lets it give the error.
    #[test]
    fn it_stops_where_keepass_stops() {
        let z = zeros(1000);
        let big = zeros(1_000_000);
        let ok = |id: u32| format!(r#"ID="{id}" Compressed="True""#);
        let cases: Vec<(&str, String, u64)> = vec![
            (
                "two Binaries elements",
                format!(
                    "<Binaries>{}</Binaries><Binaries>{}</Binaries>",
                    binary(&ok(0), &z),
                    binary(&ok(1), &z)
                ),
                0,
            ),
            (
                "a repeated id is not inflated",
                format!(
                    "<Binaries>{}{}</Binaries>",
                    binary(&ok(0), &z),
                    binary(&ok(0), &big)
                ),
                1000,
            ),
            (
                "a text that isn't base64 ends it",
                format!(
                    "<Binaries>{}{}{}</Binaries>",
                    binary(&ok(0), &z),
                    binary(&ok(1), "not base64!"),
                    binary(&ok(2), &big)
                ),
                1000,
            ),
            (
                "a stream that doesn't inflate ends it",
                format!(
                    "<Binaries>{}{}{}</Binaries>",
                    binary(&ok(0), &z),
                    binary(&ok(1), "AAAAAAAA"),
                    binary(&ok(2), &big)
                ),
                1000,
            ),
            (
                "an id that isn't a number",
                format!(
                    "<Binaries>{}</Binaries>",
                    binary(r#"ID="x" Compressed="True""#, &z)
                ),
                0,
            ),
            (
                "a Compressed that isn't a boolean",
                format!(
                    "<Binaries>{}</Binaries>",
                    binary(r#"ID="0" Compressed="maybe""#, &z)
                ),
                0,
            ),
            (
                "a Compressed with spaces around it",
                format!(
                    "<Binaries>{}</Binaries>",
                    binary(r#"ID="0" Compressed=" True ""#, &z)
                ),
                0,
            ),
            (
                "a missing id",
                format!(
                    "<Binaries>{}</Binaries>",
                    binary(r#"Compressed="True""#, &z)
                ),
                0,
            ),
        ];
        for (name, meta, counted) in cases {
            let xml = xml_of(&meta, "");
            assert_eq!(
                inflated_up_to(xml.as_bytes(), u64::MAX),
                Some(counted),
                "{name}"
            );
            assert_eq!(pool_by_keepass(&kdbx3(&meta, "")), None, "{name}");
        }
        assert_eq!(
            inflated_up_to(b"<KeePassFile><Meta>", 10),
            Some(0),
            "not XML at all is keepass's to refuse"
        );
    }

    #[test]
    fn a_stream_that_runs_past_the_ceiling_is_refused_though_it_fails_after() {
        // A million zeros, cut short: it inflates to well past the ceiling
        // before it fails, as `keepass` would.
        let mut gz = STANDARD.decode(zeros(1_000_000)).expect("base64");
        gz.truncate(gz.len() - 4);
        let meta = format!(
            "<Binaries>{}</Binaries>",
            binary(r#"ID="0" Compressed="True""#, &STANDARD.encode(&gz))
        );
        let xml = xml_of(&meta, "");
        assert_eq!(inflated_up_to(xml.as_bytes(), 1000), None);
        assert_eq!(inflated_up_to(xml.as_bytes(), u64::MAX), Some(0));
    }

    #[test]
    fn a_byte_order_mark_is_skipped() {
        let meta = format!(
            "<Binaries>{}</Binaries>",
            binary(r#"ID="0" Compressed="True""#, &zeros(1000))
        );
        let xml = [&b"\xEF\xBB\xBF"[..], xml_of(&meta, "").as_bytes()].concat();
        assert_eq!(inflated_up_to(&xml, u64::MAX), Some(1000));
    }

    /// `keepass` trims a protected value's text with `trim_ascii`, which
    /// takes a form feed that the XML reader leaves in, and inflates a stream
    /// this check couldn't decode; later attachments are inflated too.
    #[test]
    fn a_protected_stream_with_a_form_feed_does_not_end_the_count() {
        let z = zeros(1000);
        let meta = format!(
            "<Binaries>{}{}</Binaries>",
            binary(
                r#"ID="0" Compressed="False" Protected="True""#,
                &format!("\x0c{z}")
            ),
            binary(r#"ID="1" Compressed="True""#, &z)
        );
        assert_eq!(
            pool_by_keepass(&kdbx3(&meta, "")),
            Some(vec![
                (0, STANDARD.decode(&z).expect("base64").len()),
                (1, 1000)
            ])
        );
        let xml = xml_of(&meta, "");
        assert_eq!(inflated_up_to(xml.as_bytes(), u64::MAX), Some(1000));
        let meta = format!(
            "<Binaries>{}</Binaries>",
            binary(
                r#"ID="0" Compressed="True" Protected="True""#,
                &format!("\x0c{z}")
            )
        );
        assert_eq!(pool_by_keepass(&kdbx3(&meta, "")), Some(vec![(0, 1000)]));
        let xml = xml_of(&meta, "");
        assert!(!within(xml.as_bytes(), 1000));
    }

    #[test]
    fn a_protected_stream_is_counted_at_gzips_greatest_ratio_for_its_text() {
        let z = zeros(1000);
        let meta = format!(
            "<Binaries>{}</Binaries>",
            binary(r#"ID="0" Compressed="True" Protected="True""#, &z)
        );
        let xml = xml_of(&meta, "");
        let counted = (z.len() as u64 / 4 + 1) * 3 * GREATEST_RATIO;
        assert_eq!(inflated_up_to(xml.as_bytes(), u64::MAX), Some(counted));
        assert!(within(xml.as_bytes(), counted));
        assert!(!within(xml.as_bytes(), counted - 1));
    }

    /// No stream inflates to more than `GREATEST_RATIO` times its size.
    #[test]
    fn nothing_inflates_past_the_greatest_ratio() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&vec![0u8; 8 << 20]).expect("write");
        let gz = encoder.finish().expect("finish");
        let size = inflate_size(&gz, u64::MAX - 1).ok().expect("inflates");
        assert!(size <= gz.len() as u64 * GREATEST_RATIO);
        assert!(
            size >= gz.len() as u64 * 1000,
            "the bound is not slack by far"
        );
    }

    /// The tests that build a file past the ceiling hold at most 130 MiB
    /// inflated each, one at a time.
    static BIG: Mutex<()> = Mutex::new(());

    fn open_file(file: &[u8]) -> Result<usize, FileError> {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("database.kdbx");
        std::fs::write(&path, file).expect("write the file");
        let password = Zeroizing::new(PASSWORD.to_string());
        let (db, _stamp) = file::open(&FileSource::new(path), Some(&password), None)?;
        Ok(pool_of(&db).iter().map(|(_, size)| size).sum())
    }

    fn two_attachments(each: u64) -> Vec<u8> {
        let z = zeros(each);
        kdbx3(
            &format!(
                "<Binaries>{}{}</Binaries>",
                binary(r#"ID="0" Compressed="True""#, &z),
                binary(r#"ID="1" Compressed="True""#, &z)
            ),
            "",
        )
    }

    #[test]
    fn a_database_whose_attachments_inflate_past_the_ceiling_is_refused() {
        let _one_at_a_time = BIG.lock().unwrap_or_else(|e| e.into_inner());
        let each = (FileKind::Database.limit() >> 1) + (1 << 20);
        let file = two_attachments(each);
        assert!(file.len() < 1 << 20, "a small file: {}", file.len());
        assert!(matches!(
            open_file(&file),
            Err(FileError::TooLarge(FileKind::Database))
        ));
    }

    #[test]
    fn a_database_with_large_attachments_under_the_ceiling_opens() {
        let _one_at_a_time = BIG.lock().unwrap_or_else(|e| e.into_inner());
        let each = 40 << 20;
        let file = two_attachments(each);
        assert_eq!(open_file(&file).expect("opens"), 2 * each as usize);
    }

    #[test]
    fn a_database_with_a_malformed_attachment_gets_the_error_it_got() {
        for text in ["AAAAAAAA", "not base64!", ""] {
            let meta = format!(
                "<Binaries>{}</Binaries>",
                binary(r#"ID="0" Compressed="True""#, text)
            );
            let result = open_file(&kdbx3(&meta, ""));
            if text.is_empty() {
                assert_eq!(result.expect("an empty one opens"), 0);
            } else {
                assert!(matches!(result, Err(FileError::Corrupt(_))), "{text}");
            }
        }
    }
}
