//! The cache of hashes: what is known of a database's passkeys while it is
//! locked, so that a sign-in can tell that a locked database holds one for the
//! site and offer to unlock it.
//!
//! [`HashCache`] is a directory, `kpa/passkeys` under the cache directory, with
//! a file for each database that serves passkeys, named for it. The file holds
//! one line for each passkey the database's last unlock found that kpa can
//! sign with: two SHA-256 digests as 64 lowercase hex digits each, the site's
//! id as the entry stores it and the credential id's decoded bytes, with a
//! space between and a line feed at the end. Nothing else: no site name,
//! account, title, entry or key. A database with no passkey has an empty file,
//! which says none are known, where no file says nothing is.
//!
//! The cache is written by the unlock of a database, as an [`Observer`] of the
//! core, and a lock leaves it: it is what is known while the database is
//! locked. kpa never removes a file. What reads it checks first that the
//! database serves passkeys, so the file of one that stopped is never looked
//! at.

use std::fmt::{self, Write as _};
use std::io::Read as _;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

use super::{Found, Passkey, scan};
use crate::cache_file;
use crate::cancel::CancelToken;
use crate::config::PasskeyConfig;
use crate::databases::{Databases, Observer};
use crate::log;
use crate::paths::Paths;

/// The most of a file that is read: 4 MiB, which holds 32 000 passkeys of 130
/// bytes each. A number chosen, not one derived from a measurement, and far
/// more passkeys than a database holds.
const MAX_CACHE_LEN: u64 = 4 * 1024 * 1024;

/// A digest, as the file holds it.
type Digest32 = [u8; 32];

/// The cache of hashes: where its files are, or that there is nowhere.
#[derive(Debug)]
pub struct HashCache {
    /// `None`: no cache directory, so nothing is written or read.
    dir: Option<PathBuf>,
}

/// A passkey as the cache holds it: the hashes of its site's id and of its
/// credential id, and nothing a person could read.
#[derive(Clone, Copy, PartialEq, Eq)]
struct CachedPasskey {
    site: Digest32,
    credential_id: Digest32,
}

/// Shows that there is a passkey, and none of what it is.
impl fmt::Debug for CachedPasskey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedPasskey").finish_non_exhaustive()
    }
}

impl CachedPasskey {
    fn of(passkey: &Passkey) -> CachedPasskey {
        CachedPasskey {
            site: digest(passkey.relying_party.as_bytes()),
            credential_id: digest(&passkey.credential_id),
        }
    }

    /// The line of the file, without its line feed.
    fn line(&self) -> String {
        format!("{} {}", hex(&self.site), hex(&self.credential_id))
    }

    /// The passkey a line says, or `None` for a line that isn't two digests.
    fn parse(line: &[u8]) -> Option<CachedPasskey> {
        let space = line.iter().position(|&byte| byte == b' ')?;
        Some(CachedPasskey {
            site: unhex(&line[..space])?,
            credential_id: unhex(&line[space + 1..])?,
        })
    }
}

impl HashCache {
    /// The cache under `paths`' cache directory: `kpa/passkeys`, beside the
    /// SSH key cache's `kpa/ssh-keys`. Without a cache directory it holds
    /// nothing and writes nothing.
    pub fn new(paths: &Paths) -> HashCache {
        HashCache {
            dir: paths.cache_dir.as_ref().map(|dir| dir.join("kpa/passkeys")),
        }
    }

    /// Whether `database`'s file holds a passkey for `site`, with its
    /// credential id on `allow` if that names any, that none of `served` is:
    /// one that unlocking the database could add to what the user can pick
    /// from. False where nothing is known of the database.
    pub fn answers<'a>(
        &self,
        database: &str,
        site: &str,
        allow: &[Vec<u8>],
        served: impl IntoIterator<Item = &'a Passkey>,
    ) -> bool {
        self.read(database)
            .is_some_and(|cached| has_cached_answer(&cached, site, allow, served))
    }

    /// How many passkeys `database`'s file holds, which is how many its last
    /// unlock found that kpa can sign with. `None` where nothing is known of
    /// the database, which is not the same as `Some(0)`.
    pub fn count(&self, database: &str) -> Option<usize> {
        self.read(database).map(|cached| cached.len())
    }

    /// What `database`'s file holds, a [`CachedPasskey`] for each line that is
    /// two digests, and nothing for any other. `None` where there is no file
    /// or no cache directory, which is not the same as `Some` of none. At most
    /// 4 MiB of the file are read.
    fn read(&self, database: &str) -> Option<Vec<CachedPasskey>> {
        let file = std::fs::File::open(self.dir.as_ref()?.join(database)).ok()?;
        let mut contents = Vec::new();
        file.take(MAX_CACHE_LEN).read_to_end(&mut contents).ok()?;
        Some(
            contents
                .split(|&byte| byte == b'\n')
                .filter_map(CachedPasskey::parse)
                .collect(),
        )
    }
}

impl Observer for HashCache {
    /// Scans the database that unlocked, if it serves passkeys, says what the
    /// scan skipped and which of the database's `[[database.passkey]]`
    /// overrides found no passkey, and writes the file once the core's guard is
    /// released: the scan is made where there is nowhere to write. A lock since,
    /// or a newer unlock, makes this notification late and says and writes
    /// nothing: the newer unlock's own notification does. A failed write is
    /// logged and the database is served all the same.
    fn unlocked(&self, databases: &Databases, db: &str, unlock: &CancelToken) {
        let Some(config) = databases
            .configs()
            .iter()
            .find(|config| config.name == db && config.serve_passkeys)
        else {
            return;
        };
        let Ok(open) = databases.open(db) else {
            return;
        };
        if open.unlock_token() != *unlock {
            return;
        }
        let scan = scan(&open);
        drop(open);
        for skipped in &scan.skipped {
            log::debug(format_args!(
                "passkey scan: skipped entry {} in {db:?}: {}",
                skipped.entry, skipped.reason
            ));
        }
        warn_unmatched(db, &config.passkeys, &scan.found);
        let Some(dir) = &self.dir else {
            return;
        };
        let mut body = String::new();
        for found in &scan.found {
            body.push_str(&CachedPasskey::of(&found.passkey).line());
            body.push('\n');
        }
        if let Err(err) = cache_file::write(dir, db, body.as_bytes()) {
            log::warn(format_args!("passkey cache: failed to write {db:?}: {err}"));
        }
    }
}

/// Says at `warn`, for each of `db`'s `overrides` that finds no passkey among
/// `found`, which site it is for and where: the site as the config has it, and
/// nothing of the database.
fn warn_unmatched(db: &str, overrides: &[PasskeyConfig], found: &[Found]) {
    let sites = overrides
        .iter()
        .map(|passkey| passkey.relying_party.as_str());
    for site in unmatched(sites, found) {
        log::warn(format_args!(
            "passkey scan: [[database.passkey]] for {site:?} in {db:?} matches no passkey \
             kpa can sign with"
        ));
    }
}

/// The sites of `overrides`, a database's `[[database.passkey]]` overrides,
/// that none of `found` is a passkey for, in their order: an override that does
/// nothing, since it is matched byte for byte against the site a passkey stores.
/// A passkey kpa can't sign with isn't in `found`, so it doesn't count. Pure.
fn unmatched<'a>(overrides: impl Iterator<Item = &'a str>, found: &[Found]) -> Vec<&'a str> {
    overrides
        .filter(|site| {
            !found
                .iter()
                .any(|found| found.passkey.relying_party.as_str() == *site)
        })
        .collect()
}

/// Whether `cached` holds a passkey for `site`, with its credential id on
/// `allow` if that names any, that none of `served` is: one that a locked
/// database could add to what the user can pick from. Pure.
fn has_cached_answer<'a>(
    cached: &[CachedPasskey],
    site: &str,
    allow: &[Vec<u8>],
    served: impl IntoIterator<Item = &'a Passkey>,
) -> bool {
    let site = digest(site.as_bytes());
    let allowed: Vec<Digest32> = allow.iter().map(|id| digest(id)).collect();
    let served: Vec<Digest32> = served
        .into_iter()
        .map(|passkey| digest(&passkey.credential_id))
        .collect();
    cached.iter().any(|passkey| {
        passkey.site == site
            && (allowed.is_empty() || allowed.contains(&passkey.credential_id))
            && !served.contains(&passkey.credential_id)
    })
}

fn digest(bytes: &[u8]) -> Digest32 {
    Sha256::digest(bytes).into()
}

fn hex(digest: &Digest32) -> String {
    let mut text = String::with_capacity(2 * digest.len());
    for byte in digest {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The digest 64 lowercase hex digits say, and nothing for any other text.
fn unhex(text: &[u8]) -> Option<Digest32> {
    if text.len() != 2 * 32 {
        return None;
    }
    let mut digest = [0; 32];
    for (byte, pair) in digest.iter_mut().zip(text.chunks(2)) {
        *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(digest)
}

fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::lock_cause::LockCause;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::config::DatabaseConfig;
    use crate::databases::testing::TestEntry;
    use crate::passkeys::testing::{self, Armour};
    use crate::passkeys::{Algorithm, answering};

    fn es256_key() -> String {
        testing::pem(&testing::es256_der(), Armour::Lines)
    }

    /// A passkey for `site` with the credential id `id`, whose account is
    /// `account` and whose entry's title is `title`.
    fn passkey(title: &str, site: &str, id: &str, account: &str) -> TestEntry {
        passkey_with_key(title, site, id, account, &es256_key())
    }

    /// `passkey`, with `key` as the text of its private key.
    fn passkey_with_key(title: &str, site: &str, id: &str, account: &str, key: &str) -> TestEntry {
        TestEntry::new(title)
            .field("KPEX_PASSKEY_RELYING_PARTY", site)
            .protected_field(
                "KPEX_PASSKEY_CREDENTIAL_ID",
                &testing::id_text(id.as_bytes()),
            )
            .protected_field(
                "KPEX_PASSKEY_USER_HANDLE",
                &testing::id_text(testing::USER_HANDLE),
            )
            .field("KPEX_PASSKEY_USERNAME", account)
            .protected_field("KPEX_PASSKEY_PRIVATE_KEY_PEM", key)
    }

    fn config(name: &str, serve_passkeys: bool) -> DatabaseConfig {
        DatabaseConfig {
            name: name.to_string(),
            path: PathBuf::new(),
            keyfile: None,
            serve_ssh_keys: false,
            serve_passkeys,
            autofill_passkeys: false,
            quick_unlock_ttl: None,
            serve_logins: true,
            ssh_keys: Vec::new(),
            passkeys: Vec::new(),
        }
    }

    struct Fixture {
        databases: Databases,
        cache: Arc<HashCache>,
        dir: tempfile::TempDir,
    }

    impl Fixture {
        /// `personal` serves passkeys and `private` doesn't, both locked, with
        /// the cache registered to hear of their unlocks, in a cache directory
        /// of its own.
        fn new() -> Fixture {
            let dir = tempfile::tempdir().expect("tempdir");
            let cache = Arc::new(HashCache::new(&Paths {
                cache_dir: Some(dir.path().to_path_buf()),
                ..Paths::default()
            }));
            let mut databases = Databases::for_test(
                vec![config("personal", true), config("private", false)],
                Duration::from_secs(3600),
            );
            databases.observe(cache.clone());
            Fixture {
                databases,
                cache,
                dir,
            }
        }

        fn file(&self, database: &str) -> PathBuf {
            self.dir.path().join("kpa/passkeys").join(database)
        }

        fn lines(&self, database: &str) -> Vec<String> {
            std::fs::read_to_string(self.file(database))
                .expect("the cache file")
                .lines()
                .map(str::to_string)
                .collect()
        }
    }

    fn hashes(site: &str, id: &str) -> String {
        format!(
            "{} {}",
            hex(&digest(site.as_bytes())),
            hex(&digest(id.as_bytes()))
        )
    }

    /// Whether `needle` is anywhere in `haystack`.
    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    /// An unlock of a database that serves passkeys writes a line of two
    /// digests for each passkey it can sign with, in entry order, and nothing
    /// else: not what names the passkey, nor what is in the database.
    #[test]
    fn an_unlock_writes_two_hashes_for_each_passkey_and_nothing_else() {
        let fx = Fixture::new();

        fx.databases.install_for_test(
            "personal",
            vec![
                passkey("Entry one", "github.com", "id-one", "alice"),
                TestEntry::new("A login")
                    .field("URL", "https://example.com")
                    .field("Password", "hunter2"),
                passkey("Entry two", "example.org", "id-two", "bob@example.org"),
            ],
        );

        assert_eq!(
            fx.lines("personal"),
            [
                hashes("github.com", "id-one"),
                hashes("example.org", "id-two")
            ]
        );
        let bytes = std::fs::read(fx.file("personal")).expect("the file");
        assert_eq!(bytes.len(), 2 * 130);
        for line in bytes.split_inclusive(|&byte| byte == b'\n') {
            assert_eq!(line.len(), 130);
            assert!(line[..129].iter().all(|byte| byte.is_ascii_digit()
                || (b'a'..=b'f').contains(byte)
                || *byte == b' '));
        }
        for named in [
            "github.com",
            "example.org",
            "alice",
            "bob",
            "Entry one",
            "A login",
            "hunter2",
            "id-one",
            &testing::id_text(b"id-one"),
            &testing::id_text(testing::USER_HANDLE),
            "BEGIN",
        ] {
            assert!(!contains(&bytes, named.as_bytes()), "{named}");
        }
        let uuid = fx
            .databases
            .open("personal")
            .expect("unlocked")
            .entries()
            .next()
            .expect("an entry")
            .uuid();
        assert!(!contains(&bytes, uuid.to_string().as_bytes()));
        let mode = std::fs::metadata(fx.file("personal"))
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    /// The cache lists what kpa can sign with: an entry that is skipped, one
    /// whose key doesn't parse and the recycle bin's are in no line, whatever
    /// their attributes say.
    #[test]
    fn what_kpa_cannot_sign_with_is_not_listed() {
        let fx = Fixture::new();

        fx.databases.install_for_test(
            "personal",
            vec![
                passkey("Good", "github.com", "id-good", "alice"),
                passkey_with_key("Garbage", "github.com", "id-garbage", "alice", "not a key"),
                passkey("Bin", "github.com", "id-bin", "alice").in_recycle_bin(),
                passkey("Not a host", "GitHub.com", "id-case", "alice"),
            ],
        );

        assert_eq!(fx.lines("personal"), [hashes("github.com", "id-good")]);
    }

    /// Two passkeys with one credential id are two lines: the file mirrors the
    /// scan.
    #[test]
    fn a_credential_id_found_twice_is_two_lines() {
        let fx = Fixture::new();

        fx.databases.install_for_test(
            "personal",
            vec![
                passkey("One", "github.com", "same", "alice"),
                passkey("Two", "github.com", "same", "alice"),
            ],
        );

        assert_eq!(fx.lines("personal").len(), 2);
    }

    /// A database with no passkey has an empty file, which is "none known", and
    /// reads as that, where a database never unlocked has no file and reads as
    /// nothing.
    #[test]
    fn a_database_without_passkeys_has_an_empty_file() {
        let fx = Fixture::new();
        assert_eq!(fx.cache.read("personal"), None);

        fx.databases
            .install_for_test("personal", vec![TestEntry::new("A login")]);

        assert_eq!(std::fs::read(fx.file("personal")).expect("file"), b"");
        assert_eq!(fx.cache.read("personal"), Some(Vec::new()));
        assert_eq!(fx.cache.read("work"), None);
    }

    /// Each unlock replaces the file, and a lock leaves it: it is what is known
    /// while the database is locked.
    #[test]
    fn each_unlock_replaces_the_file_and_a_lock_leaves_it() {
        let fx = Fixture::new();
        fx.databases.install_for_test(
            "personal",
            vec![passkey("Old", "github.com", "old", "alice")],
        );

        fx.databases
            .lock("personal", LockCause::UserRequest)
            .expect("configured");
        assert_eq!(fx.lines("personal"), [hashes("github.com", "old")]);

        fx.databases.install_for_test(
            "personal",
            vec![passkey("New", "example.org", "new", "alice")],
        );
        assert_eq!(fx.lines("personal"), [hashes("example.org", "new")]);
        fx.databases.lock_all(LockCause::UserRequest);
        assert_eq!(fx.lines("personal"), [hashes("example.org", "new")]);
    }

    /// A database that doesn't serve passkeys gets no file, and not even the
    /// directory is made for it.
    #[test]
    fn a_database_that_does_not_serve_passkeys_gets_no_file() {
        let fx = Fixture::new();

        fx.databases.install_for_test(
            "private",
            vec![passkey("Entry", "github.com", "id", "alice")],
        );

        assert!(!fx.file("private").exists());
        assert!(!fx.dir.path().join("kpa/passkeys").exists());
    }

    /// A notification that is late, for an unlock a lock and a newer unlock
    /// have followed, writes nothing: the newer unlock's file is the one. The
    /// file is marked after the newer unlock wrote it, so a late notification
    /// that scanned and wrote again would show; the newer unlock's own
    /// notification does write over the mark.
    #[test]
    fn a_late_notification_writes_nothing() {
        let fx = Fixture::new();
        fx.databases.install_for_test(
            "personal",
            vec![passkey("First", "github.com", "first", "alice")],
        );
        let first = fx.databases.open("personal").ok().unwrap().unlock_token();
        fx.databases
            .lock("personal", LockCause::UserRequest)
            .expect("configured");
        fx.databases.install_for_test(
            "personal",
            vec![passkey("Second", "example.org", "second", "alice")],
        );
        let second = fx.databases.open("personal").ok().unwrap().unlock_token();
        assert_ne!(first, second);
        std::fs::write(fx.file("personal"), b"marked\n").expect("mark the file");

        fx.cache.unlocked(&fx.databases, "personal", &first);

        assert_eq!(fx.lines("personal"), ["marked"]);

        fx.cache.unlocked(&fx.databases, "personal", &second);

        assert_eq!(fx.lines("personal"), [hashes("example.org", "second")]);
    }

    /// A notification for a database that is locked by the time it is heard
    /// writes nothing either.
    #[test]
    fn a_notification_for_a_database_locked_since_writes_nothing() {
        let fx = Fixture::new();
        fx.databases.install_for_test(
            "personal",
            vec![passkey("First", "github.com", "first", "alice")],
        );
        let unlock = fx.databases.open("personal").ok().unwrap().unlock_token();
        fx.databases
            .lock("personal", LockCause::UserRequest)
            .expect("configured");
        std::fs::write(fx.file("personal"), b"marked\n").expect("mark the file");

        fx.cache.unlocked(&fx.databases, "personal", &unlock);

        assert_eq!(fx.lines("personal"), ["marked"]);
    }

    /// With no cache directory nothing is written and nothing is read.
    #[test]
    fn without_a_cache_directory_there_is_nothing() {
        let mut databases =
            Databases::for_test(vec![config("personal", true)], Duration::from_secs(3600));
        let cache = Arc::new(HashCache::new(&Paths::default()));
        databases.observe(cache.clone());

        databases.install_for_test(
            "personal",
            vec![passkey("Entry", "github.com", "id", "alice")],
        );

        assert_eq!(cache.read("personal"), None);
    }

    /// A cache that can't be written is no reason not to unlock: the failure is
    /// logged, and the database is served.
    #[test]
    fn a_cache_that_cannot_be_written_leaves_the_unlock_alone() {
        let fx = Fixture::new();
        // A file where the directory should be.
        std::fs::write(fx.dir.path().join("kpa"), b"in the way").expect("write");

        fx.databases.install_for_test(
            "personal",
            vec![passkey("Entry", "github.com", "id", "alice")],
        );

        assert!(fx.databases.open("personal").is_ok());
        assert_eq!(fx.cache.read("personal"), None);
    }

    /// What is read is what was written, and a line that isn't two digests,
    /// whatever else is in the file, is dropped.
    #[test]
    fn a_file_is_read_tolerantly() {
        let fx = Fixture::new();
        let good = hashes("github.com", "id");
        let upper = good.to_uppercase();
        let short = &good[..good.len() - 1];
        let dir = fx.dir.path().join("kpa/passkeys");
        std::fs::create_dir_all(&dir).expect("dir");
        let write =
            |name: &str, contents: &[u8]| std::fs::write(dir.join(name), contents).expect("write");
        write("garbage", b"not a cache\n\xff\xfe\n\n");
        write(
            "mixed",
            format!("junk\n{good}\n{upper}\n{short}\n{good} extra\n{good}\n").as_bytes(),
        );
        write("no-feed", good.as_bytes());
        write("empty", b"");

        assert_eq!(fx.cache.read("garbage"), Some(Vec::new()));
        assert_eq!(fx.cache.read("mixed").map(|cached| cached.len()), Some(2));
        assert_eq!(fx.cache.read("no-feed").map(|cached| cached.len()), Some(1));
        assert_eq!(fx.cache.read("empty"), Some(Vec::new()));
        assert_eq!(fx.cache.read("absent"), None);
    }

    /// A file over the cap is read as far as the cap, and what is there is
    /// not read past it: a line the cap cuts is no line.
    #[test]
    fn a_file_is_read_only_as_far_as_the_cap() {
        let fx = Fixture::new();
        let dir = fx.dir.path().join("kpa/passkeys");
        std::fs::create_dir_all(&dir).expect("dir");
        let line = format!("{}\n", hashes("github.com", "id"));
        let whole_lines = MAX_CACHE_LEN as usize / line.len();
        // The line the cap reaches is cut short, and the ones after it are
        // never read.
        std::fs::write(dir.join("huge"), line.repeat(whole_lines + 10)).expect("write");

        let read = fx.cache.read("huge").expect("some");

        assert_eq!(read.len(), whole_lines);
    }

    /// A cache lists what a request can be answered with: a passkey for the
    /// site, on the allow list if the request has one.
    #[test]
    fn a_cached_passkey_answers_for_its_site_and_its_allow_list() {
        let fx = Fixture::new();
        fx.databases.install_for_test(
            "personal",
            vec![
                passkey("One", "github.com", "id-one", "alice"),
                passkey("Two", "github.com", "id-two", "bob"),
            ],
        );
        let cached = fx.cache.read("personal").expect("cached");
        let none: [&Passkey; 0] = [];

        let has = |site: &str, allow: &[&[u8]]| {
            let allow: Vec<Vec<u8>> = allow.iter().map(|id| id.to_vec()).collect();
            has_cached_answer(&cached, site, &allow, none)
        };

        assert!(has("github.com", &[]));
        assert!(has("github.com", &[b"id-two"]));
        assert!(has("github.com", &[b"nobody", b"id-one"]));
        assert!(!has("github.com", &[b"nobody"]));
        assert!(!has("example.org", &[]));
        assert!(!has("gist.github.com", &[]));
        assert!(!has("GitHub.com", &[]));
        assert!(!has_cached_answer(&[], "github.com", &[], none));
    }

    /// A passkey that a candidate already is adds nothing: with only that one
    /// cached, the database isn't worth an unlock, and with another it is.
    #[test]
    fn a_cached_passkey_that_is_served_already_is_not_an_answer() {
        let entries = |ids: &[&str]| {
            ids.iter()
                .map(|id| passkey(id, "github.com", id, "alice"))
                .collect::<Vec<_>>()
        };
        let fx = Fixture::new();
        fx.databases
            .install_for_test("personal", entries(&["one", "two"]));
        let cached = fx.cache.read("personal").expect("cached");
        let served = |ids: &[&str]| {
            let databases = Databases::with_entries_for_test(entries(ids));
            let open = databases.open("personal").expect("unlocked");
            answering(&open, "github.com", &[])
        };

        let one = served(&["one"]);
        let both = served(&["one", "two"]);

        assert!(has_cached_answer(&cached, "github.com", &[], &one));
        assert!(!has_cached_answer(&cached, "github.com", &[], &both));
        // Only the one it is served by is spoken for.
        let only_one = &cached[..1];
        assert!(!has_cached_answer(only_one, "github.com", &[], &one));
        assert!(has_cached_answer(
            only_one,
            "github.com",
            &[],
            &served(&["two"])
        ));
        // An allow list that names only the served one leaves nothing.
        assert!(!has_cached_answer(
            &cached,
            "github.com",
            &[b"one".to_vec()],
            &one
        ));
        assert!(has_cached_answer(
            &cached,
            "github.com",
            &[b"one".to_vec(), b"two".to_vec()],
            &one
        ));
    }

    #[test]
    fn debug_shows_nothing_of_a_passkey() {
        let cached = CachedPasskey::parse(hashes("github.com", "id").as_bytes()).expect("a line");

        assert_eq!(format!("{cached:?}"), "CachedPasskey { .. }");
    }

    #[test]
    fn the_cache_lives_under_the_cache_directory() {
        let paths = Paths {
            cache_dir: Some(PathBuf::from("/home/me/.cache")),
            ..Paths::default()
        };

        assert_eq!(
            HashCache::new(&paths).dir.as_deref(),
            Some(Path::new("/home/me/.cache/kpa/passkeys"))
        );
        assert_eq!(HashCache::new(&Paths::default()).dir, None);
    }

    /// Every algorithm's passkey is listed, as the scan finds it.
    #[test]
    fn a_passkey_of_each_algorithm_is_listed() {
        let fx = Fixture::new();
        let entry = |id: &str, algorithm: Algorithm| {
            let key = match algorithm {
                Algorithm::Es256 => testing::es256_der(),
                Algorithm::EdDsa => testing::eddsa_der(),
                Algorithm::Rs256 => testing::rs256_der(),
            };
            passkey_with_key(
                id,
                "github.com",
                id,
                "alice",
                &testing::pem(&key, Armour::Lines),
            )
        };

        fx.databases.install_for_test(
            "personal",
            vec![
                entry("es", Algorithm::Es256),
                entry("ed", Algorithm::EdDsa),
                entry("rs", Algorithm::Rs256),
            ],
        );

        assert_eq!(fx.lines("personal").len(), 3);
    }

    #[test]
    fn hex_is_lowercase_and_reads_back() {
        let digest = digest(b"github.com");

        assert_eq!(unhex(hex(&digest).as_bytes()), Some(digest));
        assert_eq!(hex(&digest).len(), 64);
        assert_eq!(unhex(hex(&digest).to_uppercase().as_bytes()), None);
        assert_eq!(unhex(b"zz"), None);
        assert_eq!(unhex(&[b'0'; 63]), None);
        assert_eq!(unhex(&[b'0'; 65]), None);
    }

    /// An override is unmatched unless a passkey kpa can sign with is for exactly
    /// its site: not a subdomain's, not another case, not a parent's, and not one
    /// that is skipped.
    #[test]
    fn an_override_is_unmatched_unless_a_passkey_kpa_can_sign_with_is_for_its_site() {
        let fx = Fixture::new();
        fx.databases.install_for_test(
            "personal",
            vec![
                passkey("Entry", "github.com", "id-ok", "alice"),
                passkey_with_key("Garbage", "garbage.example", "id-bad", "alice", "not a key"),
                passkey("Not a host", "Upper.Example", "id-upper", "alice"),
                passkey("Subdomain", "app.example.org", "id-sub", "alice"),
            ],
        );
        let found = scan(&fx.databases.open("personal").expect("unlocked")).found;

        assert_eq!(
            unmatched(
                [
                    "github.com",
                    "garbage.example",
                    "upper.example",
                    "example.org",
                    "app.example.org",
                    "git.example.org",
                    "hub.com",
                ]
                .into_iter(),
                &found
            ),
            [
                "garbage.example",
                "upper.example",
                "example.org",
                "git.example.org",
                "hub.com"
            ]
        );
        assert!(unmatched(std::iter::empty(), &found).is_empty());
        assert_eq!(unmatched(["github.com"].into_iter(), &[]), ["github.com"]);
    }
}
