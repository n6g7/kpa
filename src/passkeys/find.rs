//! Finding the passkeys in an open database: which entries hold one, what each
//! says once its attributes are decoded, and why an entry that holds one is not
//! served.
//!
//! KeePass clients store a passkey as string attributes on an ordinary entry,
//! which may be a login too. An entry holds a passkey when it has a value for
//! each of:
//!
//! - `KPEX_PASSKEY_RELYING_PARTY`, the site's id (`github.com`), as text;
//! - `KPEX_PASSKEY_CREDENTIAL_ID`, base64url, or the older
//!   `KPEX_PASSKEY_GENERATED_USER_ID`, which an entry that has it uses instead;
//! - `KPEX_PASSKEY_USER_HANDLE`, base64url;
//! - `KPEX_PASSKEY_PRIVATE_KEY_PEM`, the private key as PKCS#8.
//!
//! `KPEX_PASSKEY_USERNAME` (or the older `KPXC_PASSKEY_USERNAME`) names the
//! account, and `KPEX_PASSKEY_FLAG_BE` and `KPEX_PASSKEY_FLAG_BS` say whether
//! the passkey is backup eligible and backed up: `1` or `true` is set, a
//! missing flag is set too, and backed up is never set without backup
//! eligible. The entry's group, title, URL and tags play no part. Ids are read
//! as base64url or standard base64, with or without padding.
//!
//! An entry that holds a passkey is served unless it is skipped, for the first
//! of these: its site id is not a host name (letters, digits, `-` and `_`
//! between non-empty labels, at most 253 bytes) or is an IP address; its
//! credential id or user handle is not base64; its key is not PKCS#8 that
//! parses, is for an algorithm other than ES256 (P-256), EdDSA (Ed25519) or
//! RS256 (RSA), or is an RSA key of under 2048 bits. Each is reported with its
//! reason.
//!
//! What is shown of a passkey is its site id and its account: the passkey's
//! username, else the entry's username, else its title, the first the user
//! didn't mark protected, else the entry's uuid. A site id or title the user
//! marked protected is still read, and matched, but never shown.
//!
//! A scan reads each entry in two steps. [`read`] decides from an entry's
//! attributes alone, which are all shareable, what the entry is: no passkey, a
//! [`Passkey`] or a [`Skipped`] entry. Only then is the private key, which only
//! derives, revealed and parsed for what it signs with. A reader that wants
//! the passkeys of one site can stop after the first step for the others.

use std::fmt;

use uuid::Uuid;
use zeroize::Zeroizing;

use super::Passkey;
use super::decode;
use super::key::{self, Algorithm, KeyError, MIN_RSA_BITS};
use crate::databases::{Entry, Open, Secret, Value, fields};

const RELYING_PARTY: &str = "KPEX_PASSKEY_RELYING_PARTY";
const CREDENTIAL_ID: &str = "KPEX_PASSKEY_CREDENTIAL_ID";
/// What an older client calls the credential id.
const OLDER_CREDENTIAL_ID: &str = "KPEX_PASSKEY_GENERATED_USER_ID";
const USER_HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";
const USERNAME: &str = "KPEX_PASSKEY_USERNAME";
/// What an older client calls the username.
const OLDER_USERNAME: &str = "KPXC_PASSKEY_USERNAME";
const BACKUP_ELIGIBLE: &str = "KPEX_PASSKEY_FLAG_BE";
const BACKED_UP: &str = "KPEX_PASSKEY_FLAG_BS";

/// The most bytes a name may have as a host (RFC 1035): a longer one is no
/// host, and a prompt can show any host whole.
const MAX_HOST_NAME_LEN: usize = 253;

/// One string field of an entry that has a value, as [`read`] takes it. A
/// field that only derives, the private key's included, is not one.
#[derive(Debug, Clone, Copy)]
pub struct Attribute<'a> {
    pub key: &'a str,
    pub value: &'a str,
    /// Whether the user marked the field protected in their KeePass client.
    pub protected: bool,
}

/// What a scan of one database found.
#[derive(Debug, Default)]
pub struct Scan {
    /// In entry order.
    pub found: Vec<Found>,
    /// Entries that hold a passkey kpa can't serve, in entry order.
    pub skipped: Vec<Skipped>,
}

/// A passkey whose key was read: what the entry says of it, and what the key
/// signs with.
#[derive(Debug, Clone)]
pub struct Found {
    pub passkey: Passkey,
    pub algorithm: Algorithm,
}

/// An entry that holds a passkey, and isn't served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub entry: Uuid,
    /// The entry's title, vault content that is never logged. `None` when it
    /// has none, or the user marked it protected.
    pub title: Option<String>,
    pub reason: SkipReason,
}

/// Why an entry that holds a passkey isn't served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// The credential id isn't base64.
    CredentialId,
    /// The user handle isn't base64.
    UserHandle,
    /// The private key isn't one kpa signs with.
    Key(KeyError),
    /// The site's id isn't a host name, as `docs/browser.md` § 4.1 reads one.
    NotAHostName,
    /// The site's id is an IP address, which no site has a passkey for.
    IsAnIpAddress,
}

/// What a listing or a log line says about an entry that isn't served: a
/// phrase that stands on its own in a column of reasons.
impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SkipReason::CredentialId => write!(f, "a credential id that isn't base64"),
            SkipReason::UserHandle => write!(f, "a user handle that isn't base64"),
            SkipReason::Key(KeyError::Unreadable) => {
                write!(f, "a private key that isn't PKCS#8 kpa can read")
            }
            SkipReason::Key(KeyError::UnsupportedAlgorithm) => {
                write!(f, "an algorithm kpa doesn't sign with")
            }
            SkipReason::Key(KeyError::RsaTooSmall(bits)) => {
                write!(f, "an RSA key of {bits} bits, under {MIN_RSA_BITS}")
            }
            SkipReason::NotAHostName => write!(f, "a site id that isn't a host name"),
            SkipReason::IsAnIpAddress => write!(f, "a site id that is an IP address"),
        }
    }
}

/// Scans the open database's current entries, in tree order, for passkeys:
/// every entry but those in the recycle bin, and no history. An entry that
/// holds none is not reported at all.
pub fn scan(open: &Open) -> Scan {
    let mut scan = Scan::default();
    for entry in open.entries().filter(|entry| !entry.in_recycle_bin()) {
        let has_private_key = entry
            .fields()
            .any(|field| field.key == fields::PASSKEY_PRIVATE_KEY_PEM);
        match read(entry.uuid(), &attributes(&entry), has_private_key) {
            None => {}
            Some(Err(skipped)) => scan.skipped.push(skipped),
            Some(Ok(passkey)) => match read_key(&entry) {
                Ok(algorithm) => scan.found.push(Found { passkey, algorithm }),
                Err(err) => scan.skipped.push(Skipped {
                    entry: passkey.entry,
                    title: passkey.title,
                    reason: SkipReason::Key(err),
                }),
            },
        }
    }
    scan
}

/// The entry's attributes for [`read`]: its string fields that may be shared.
fn attributes<'a>(entry: &'a Entry<'_>) -> Vec<Attribute<'a>> {
    entry
        .fields()
        .filter_map(|field| {
            Some(Attribute {
                key: field.key,
                value: field.value.shareable()?,
                protected: field.protected,
            })
        })
        .collect()
}

/// What the entry's private key signs with. The key is parsed the way a
/// signature parses it and the parsed copy is dropped, which wipes it: the text
/// goes no further than this.
fn read_key(entry: &Entry<'_>) -> Result<Algorithm, KeyError> {
    let text = entry.fields().find_map(|field| match field.value {
        Value::DeriveOnly(secret) if field.key == fields::PASSKEY_PRIVATE_KEY_PEM => {
            Some(private_key_text(&secret))
        }
        _ => None,
    });
    key::algorithm(text.ok_or(KeyError::Unreadable)?)
}

/// A passkey's private key, as text, to parse a key from. Reading a key is
/// deriving from it: it is parsed to learn what it signs with, and the parsed
/// copy is dropped and wiped.
#[allow(clippy::disallowed_methods)]
fn private_key_text<'a>(secret: &Secret<'a, str>) -> &'a str {
    secret.reveal()
}

/// What the entry `entry`, with the shareable string fields `attributes` and
/// whether it has a private key (which isn't one of them), is: `None` when it
/// isn't a passkey, one that has no relying party, credential id, user handle
/// or private key (an attribute with no value is no attribute). Else the
/// passkey, or why it can't be served: the first of a site id that isn't a host
/// name, and a credential id or user handle that isn't base64. The key is not
/// read: it says what the passkey signs with, and may be wrong in ways this
/// doesn't look for.
pub fn read(
    entry: Uuid,
    attributes: &[Attribute<'_>],
    has_private_key: bool,
) -> Option<Result<Passkey, Skipped>> {
    let get = |key: &str| {
        attributes
            .iter()
            .find(|attribute| attribute.key == key && !attribute.value.is_empty())
    };
    let relying_party = get(RELYING_PARTY)?;
    let credential_id = get(OLDER_CREDENTIAL_ID).or_else(|| get(CREDENTIAL_ID))?;
    let user_handle = get(USER_HANDLE)?;
    if !has_private_key {
        return None;
    }

    let title = shown(get(fields::TITLE)).map(str::to_owned);
    let skipped = |reason| Skipped {
        entry,
        title: title.clone(),
        reason,
    };

    if let Err(reason) = check_site(relying_party.value) {
        return Some(Err(skipped(reason)));
    }
    let Some(credential_id_bytes) = decode::bytes(credential_id.value) else {
        return Some(Err(skipped(SkipReason::CredentialId)));
    };
    let Some(user_handle_bytes) = decode::bytes(user_handle.value) else {
        return Some(Err(skipped(SkipReason::UserHandle)));
    };

    // The passkey's own username, which the older name takes the place of,
    // then the entry's username, then its title: the first the user didn't
    // mark protected.
    let username = get(OLDER_USERNAME).or_else(|| get(USERNAME));
    let account = [username, get(fields::USERNAME), get(fields::TITLE)]
        .into_iter()
        .find_map(shown)
        .map_or_else(|| entry.to_string(), str::to_owned);

    let backup_eligible = flag(get(BACKUP_ELIGIBLE));
    Some(Ok(Passkey {
        entry,
        title,
        account,
        relying_party: Zeroizing::new(relying_party.value.to_owned()),
        relying_party_protected: relying_party.protected,
        credential_id: credential_id_bytes,
        user_handle: user_handle_bytes,
        backup_eligible,
        // A passkey that can't be backed up isn't.
        backed_up: backup_eligible && flag(get(BACKED_UP)),
    }))
}

/// What kpa shows of an entry: the text of a field the user didn't mark
/// protected.
fn shown<'a>(attribute: Option<&Attribute<'a>>) -> Option<&'a str> {
    attribute
        .filter(|attribute| !attribute.protected)
        .map(|attribute| attribute.value)
}

/// Whether a backup flag is set: it says `1` or `true`, or the entry has none,
/// as the entries of clients that wrote no flags are synced ones.
fn flag(attribute: Option<&Attribute<'_>>) -> bool {
    attribute.is_none_or(|attribute| {
        let value = attribute.value.trim();
        value == "1" || value.eq_ignore_ascii_case("true")
    })
}

/// Whether `relying_party` can be a site's id: a host name that isn't an IP
/// address. A host name is letters, digits, `-` and `_` between non-empty
/// labels, at most 253 bytes (`docs/browser.md` § 4.1). An address is what
/// `url` reads as one, `127.1` and `0x7f.1` included.
fn check_site(relying_party: &str) -> Result<(), SkipReason> {
    let label_ok = |label: &str| {
        !label.is_empty()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    if relying_party.len() > MAX_HOST_NAME_LEN || !relying_party.split('.').all(label_ok) {
        return Err(SkipReason::NotAHostName);
    }
    match url::Host::parse(relying_party) {
        Ok(url::Host::Domain(_)) => Ok(()),
        Ok(_) => Err(SkipReason::IsAnIpAddress),
        Err(_) => Err(SkipReason::NotAHostName),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::databases::Databases;
    use crate::databases::testing::TestEntry;
    use crate::passkeys::Algorithm;
    use crate::passkeys::testing::{
        self, Armour, CREDENTIAL_ID as CREDENTIAL_ID_BYTES, USER_HANDLE as USER_HANDLE_BYTES,
        id_text, passkey_entry,
    };

    fn scan_of(entries: Vec<TestEntry>) -> Scan {
        let databases = Databases::with_entries_for_test(entries);
        let open = databases.open("personal").expect("unlocked");
        scan(&open)
    }

    /// The one passkey of the one entry, with what its key signs with, which
    /// must be a served one.
    fn found_with_key(entry: TestEntry) -> Found {
        let mut scan = scan_of(vec![entry]);
        assert!(scan.skipped.is_empty(), "{:?}", scan.skipped);
        assert_eq!(scan.found.len(), 1);
        scan.found.remove(0)
    }

    fn found(entry: TestEntry) -> Passkey {
        found_with_key(entry).passkey
    }

    fn algorithm_of(entry: TestEntry) -> Algorithm {
        found_with_key(entry).algorithm
    }

    /// Why the one entry is skipped.
    fn skipped(entry: TestEntry) -> SkipReason {
        let mut scan = scan_of(vec![entry]);
        assert!(scan.found.is_empty(), "served: {:?}", scan.found);
        assert_eq!(scan.skipped.len(), 1);
        scan.skipped.remove(0).reason
    }

    fn es256_key() -> String {
        testing::pem(&testing::es256_der(), Armour::Lines)
    }

    /// An entry as a KeePass client writes one: the passkey's attributes beside
    /// ordinary ones, the ids and key protected, and the flags it writes.
    fn client_entry() -> TestEntry {
        passkey_entry("GitHub", "github.com", &es256_key())
            .field("UserName", "alice@example.org")
            .field("URL", "https://github.com")
            .field("KPEX_PASSKEY_USERNAME", "alice")
            .field("KPEX_PASSKEY_FLAG_BE", "1")
            .field("KPEX_PASSKEY_FLAG_BS", "1")
    }

    #[test]
    fn an_entry_a_client_wrote_is_a_passkey() {
        let Found { passkey, algorithm } = found_with_key(client_entry());

        assert_eq!(&*passkey.relying_party, "github.com");
        assert!(!passkey.relying_party_protected);
        assert_eq!(passkey.shown_relying_party(), Some("github.com"));
        assert_eq!(&**passkey.credential_id, CREDENTIAL_ID_BYTES);
        assert_eq!(&**passkey.user_handle, USER_HANDLE_BYTES);
        assert_eq!(passkey.account, "alice");
        assert_eq!(passkey.title.as_deref(), Some("GitHub"));
        assert_eq!(algorithm, Algorithm::Es256);
        assert!(passkey.backup_eligible && passkey.backed_up);
    }

    /// The algorithm is the key's own, whatever the entry says of itself.
    #[test]
    fn each_algorithm_is_read_from_its_key() {
        for (der, expected) in [
            (testing::es256_der(), Algorithm::Es256),
            (testing::eddsa_der(), Algorithm::EdDsa),
            (testing::rs256_der(), Algorithm::Rs256),
        ] {
            let key = testing::pem(&der, Armour::Lines);
            let algorithm = algorithm_of(passkey_entry("Site", "example.com", &key));
            assert_eq!(algorithm, expected);
        }
    }

    /// Clients lay the key out differently, and each is read.
    #[test]
    fn a_key_is_read_whatever_its_line_breaks_and_armour() {
        for armour in [
            Armour::Lines,
            Armour::BareLines,
            Armour::OneLine,
            Armour::BareOneLine,
            Armour::Crlf,
            Armour::Indented,
        ] {
            let key = testing::pem(&testing::eddsa_der(), armour);
            let algorithm = algorithm_of(passkey_entry("Site", "example.com", &key));
            assert_eq!(algorithm, Algorithm::EdDsa, "{armour:?}");
        }
    }

    /// The ids are base64url, padded or not, or standard base64.
    #[test]
    fn ids_are_read_in_either_alphabet_with_or_without_padding() {
        // Bytes whose base64 differs by alphabet, and by padding.
        let id: &[u8] = &[0xfb, 0xff, 0xbe, 0xff];
        for text in ["-_--_w", "-_--_w==", "+/++/w", "+/++/w=="] {
            let entry = TestEntry::new("Site")
                .field("KPEX_PASSKEY_RELYING_PARTY", "example.com")
                .field("KPEX_PASSKEY_CREDENTIAL_ID", text)
                .field("KPEX_PASSKEY_USER_HANDLE", text)
                .field("KPEX_PASSKEY_PRIVATE_KEY_PEM", &es256_key());
            let passkey = found(entry);
            assert_eq!(&**passkey.credential_id, id, "{text}");
            assert_eq!(&**passkey.user_handle, id, "{text}");
        }
    }

    /// An entry from before a client renamed its attributes has the id under
    /// its old name and the username under its old name, and an entry that
    /// has one uses it in place of the new.
    #[test]
    fn the_older_attribute_names_are_read() {
        let entry = TestEntry::new("Old")
            .field("KPEX_PASSKEY_RELYING_PARTY", "example.com")
            .field("KPEX_PASSKEY_GENERATED_USER_ID", &id_text(b"older-id"))
            .field("KPEX_PASSKEY_USER_HANDLE", &id_text(b"handle"))
            .field("KPEX_PASSKEY_PRIVATE_KEY_PEM", &es256_key())
            .field("KPXC_PASSKEY_USERNAME", "older-name");
        let passkey = found(entry);
        assert_eq!(&**passkey.credential_id, b"older-id");
        assert_eq!(passkey.account, "older-name");

        let both = TestEntry::new("Both")
            .field("KPEX_PASSKEY_RELYING_PARTY", "example.com")
            .field("KPEX_PASSKEY_GENERATED_USER_ID", &id_text(b"older-id"))
            .field("KPEX_PASSKEY_CREDENTIAL_ID", &id_text(b"newer-id"))
            .field("KPEX_PASSKEY_USER_HANDLE", &id_text(b"handle"))
            .field("KPEX_PASSKEY_PRIVATE_KEY_PEM", &es256_key())
            .field("KPXC_PASSKEY_USERNAME", "older-name")
            .field("KPEX_PASSKEY_USERNAME", "newer-name");
        let passkey = found(both);
        assert_eq!(&**passkey.credential_id, b"older-id");
        assert_eq!(passkey.account, "older-name");
    }

    /// A flag is set when it says `1` or `true` or isn't there, and not
    /// when it says anything else. A passkey that can't be backed up isn't
    /// backed up, whatever its other flag says.
    #[test]
    fn the_backup_flags_are_read_in_both_spellings() {
        let flags = |eligible: Option<&str>, backed_up: Option<&str>| {
            let mut entry = passkey_entry("Site", "example.com", &es256_key());
            if let Some(value) = eligible {
                entry = entry.field("KPEX_PASSKEY_FLAG_BE", value);
            }
            if let Some(value) = backed_up {
                entry = entry.field("KPEX_PASSKEY_FLAG_BS", value);
            }
            let passkey = found(entry);
            (passkey.backup_eligible, passkey.backed_up)
        };

        assert_eq!(flags(None, None), (true, true), "no flags at all");
        assert_eq!(flags(Some("1"), Some("1")), (true, true));
        assert_eq!(flags(Some("true"), Some("true")), (true, true));
        assert_eq!(flags(Some("True"), Some("TRUE")), (true, true));
        assert_eq!(flags(Some("1"), Some("0")), (true, false));
        assert_eq!(flags(Some("true"), Some("false")), (true, false));
        assert_eq!(flags(Some("1"), None), (true, true));
        assert_eq!(flags(None, Some("0")), (true, false));
        assert_eq!(flags(Some("0"), Some("1")), (false, false), "BS needs BE");
        assert_eq!(flags(Some("false"), Some("true")), (false, false));
        assert_eq!(flags(Some("0"), None), (false, false));
        assert_eq!(flags(Some("maybe"), Some("yes")), (false, false));
    }

    /// The account is the passkey's username, else the entry's username, else
    /// its title, skipping what the user protected, and the entry's uuid when
    /// none is left.
    #[test]
    fn the_account_is_the_first_name_the_user_did_not_protect() {
        let account = |entry: TestEntry| found(entry).account;
        let base = || passkey_entry("Title", "example.com", &es256_key());

        assert_eq!(
            account(
                base()
                    .field("KPEX_PASSKEY_USERNAME", "passkey")
                    .field("UserName", "entry")
            ),
            "passkey"
        );
        assert_eq!(account(base().field("UserName", "entry")), "entry");
        assert_eq!(account(base()), "Title");
        assert_eq!(
            account(
                base()
                    .protected_field("KPEX_PASSKEY_USERNAME", "passkey")
                    .field("UserName", "entry")
            ),
            "entry"
        );
        assert_eq!(
            account(
                base()
                    .protected_field("KPEX_PASSKEY_USERNAME", "passkey")
                    .protected_field("UserName", "entry")
            ),
            "Title"
        );
        // A protected older name is not replaced by the newer one: the
        // older is the entry's.
        assert_eq!(
            account(
                base()
                    .protected_field("KPXC_PASSKEY_USERNAME", "older")
                    .field("KPEX_PASSKEY_USERNAME", "newer")
                    .field("UserName", "entry")
            ),
            "entry"
        );

        let all_protected = passkey_entry("", "example.com", &es256_key())
            .protected_field("Title", "title")
            .protected_field("UserName", "entry")
            .protected_field("KPEX_PASSKEY_USERNAME", "passkey");
        let passkey = found(all_protected);
        assert_eq!(passkey.title, None);
        assert_eq!(passkey.account, passkey.entry.to_string());
    }

    /// A protected site id is read all the same, and marked, for a front end
    /// to leave out of what it shows.
    #[test]
    fn a_protected_relying_party_is_read_and_not_shown() {
        let key = es256_key();
        let entry = TestEntry::new("Site")
            .protected_field("KPEX_PASSKEY_RELYING_PARTY", "secret.example")
            .field("KPEX_PASSKEY_CREDENTIAL_ID", &id_text(b"id"))
            .field("KPEX_PASSKEY_USER_HANDLE", &id_text(b"handle"))
            .field("KPEX_PASSKEY_PRIVATE_KEY_PEM", &key);
        let passkey = found(entry);

        assert_eq!(&*passkey.relying_party, "secret.example");
        assert!(passkey.relying_party_protected);
        assert_eq!(passkey.shown_relying_party(), None);
    }

    /// A passkey may sit on a login entry, whose password and seed go
    /// unread, and the entry is still the passkey's.
    #[test]
    fn a_login_entry_can_hold_a_passkey() {
        let entry = client_entry()
            .protected_field("Password", "hunter2")
            .field("otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP");
        assert_eq!(found(entry).account, "alice");
    }

    /// An entry is a passkey only if it has all four attributes, with a value.
    /// One that doesn't isn't reported: most entries of a vault are not
    /// passkeys.
    #[test]
    fn an_entry_missing_an_attribute_is_not_a_passkey() {
        let key = es256_key();
        let id = id_text(b"id");
        let attributes = [
            ("KPEX_PASSKEY_RELYING_PARTY", "example.com"),
            ("KPEX_PASSKEY_CREDENTIAL_ID", id.as_str()),
            ("KPEX_PASSKEY_USER_HANDLE", id.as_str()),
            ("KPEX_PASSKEY_PRIVATE_KEY_PEM", key.as_str()),
        ];
        for (missing, _) in attributes {
            for empty in [false, true] {
                let mut entry = TestEntry::new("Half");
                for (name, value) in attributes {
                    if name != missing {
                        entry = entry.field(name, value);
                    } else if empty {
                        entry = entry.field(name, "");
                    }
                }
                let scan = scan_of(vec![entry]);
                assert!(
                    scan.found.is_empty() && scan.skipped.is_empty(),
                    "{missing} {empty}: {scan:?}"
                );
            }
        }
        let scan = scan_of(vec![
            TestEntry::new("Login")
                .field("UserName", "alice")
                .protected_field("Password", "hunter2"),
        ]);
        assert!(scan.found.is_empty() && scan.skipped.is_empty());
    }

    /// `read` takes the attributes and nothing of the key but whether there is
    /// one, so that what reads the attributes of every entry has touched no
    /// key: the key is read after, for the passkeys that are wanted.
    #[test]
    fn the_attributes_are_read_without_the_key() {
        let attribute = |key, value| Attribute {
            key,
            value,
            protected: false,
        };
        let attributes = [
            attribute("KPEX_PASSKEY_RELYING_PARTY", "example.com"),
            attribute("KPEX_PASSKEY_CREDENTIAL_ID", "aWQ"),
            attribute("KPEX_PASSKEY_USER_HANDLE", "aGFuZGxl"),
            attribute("Title", "Site"),
        ];
        let entry = Uuid::from_u128(5);

        let passkey = read(entry, &attributes, true)
            .expect("a passkey")
            .expect("served");
        assert_eq!(passkey.entry, entry);
        assert_eq!(&**passkey.credential_id, b"id");
        assert_eq!(&**passkey.user_handle, b"handle");
        assert_eq!(passkey.title.as_deref(), Some("Site"));
        assert_eq!(passkey.account, "Site");

        assert!(read(entry, &attributes, false).is_none(), "no key");
    }

    /// Every way an entry that is a passkey is not served, with its reason.
    #[test]
    fn each_skip_reason() {
        let passkey = |relying_party: &str, key: &str| passkey_entry("Site", relying_party, key);

        assert_eq!(
            skipped(
                passkey_entry("Site", "example.com", &es256_key())
                    .field("KPEX_PASSKEY_GENERATED_USER_ID", "not base64!")
            ),
            SkipReason::CredentialId
        );
        let entry = TestEntry::new("Site")
            .field("KPEX_PASSKEY_RELYING_PARTY", "example.com")
            .field("KPEX_PASSKEY_CREDENTIAL_ID", &id_text(b"id"))
            .field("KPEX_PASSKEY_USER_HANDLE", "not base64!")
            .field("KPEX_PASSKEY_PRIVATE_KEY_PEM", &es256_key());
        assert_eq!(skipped(entry), SkipReason::UserHandle);

        assert_eq!(
            skipped(passkey("example.com", "not a key")),
            SkipReason::Key(KeyError::Unreadable)
        );
        let other_curve = testing::pem(&testing::other_curve_der(), Armour::Lines);
        assert_eq!(
            skipped(passkey("example.com", &other_curve)),
            SkipReason::Key(KeyError::UnsupportedAlgorithm)
        );
        let small = testing::pem(&testing::rsa_der(1024), Armour::Lines);
        assert_eq!(
            skipped(passkey("example.com", &small)),
            SkipReason::Key(KeyError::RsaTooSmall(1024))
        );

        for not_a_host_name in [
            "exa mple.com",
            "example.com.",
            ".example.com",
            "exa..mple.com",
            "*.example.com",
            "https://example.com",
            "example.com/login",
            "example.com:8443",
            "b\u{fc}cher.example",
            "[::1]",
            "::1",
            "999.1.1.1",
            &"a".repeat(MAX_HOST_NAME_LEN + 1),
        ] {
            assert_eq!(
                skipped(passkey(not_a_host_name, &es256_key())),
                SkipReason::NotAHostName,
                "{not_a_host_name}"
            );
        }
        for address in ["127.0.0.1", "192.168.1.1", "127.1", "0x7f.1", "2130706433"] {
            assert_eq!(
                skipped(passkey(address, &es256_key())),
                SkipReason::IsAnIpAddress,
                "{address}"
            );
        }
    }

    /// What is a host name is served, however odd.
    #[test]
    fn host_names_are_served() {
        let name_of_253_bytes = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61));
        assert_eq!(name_of_253_bytes.len(), MAX_HOST_NAME_LEN);
        for name in [
            "github.com",
            "localhost",
            "intranet",
            "xn--bcher-kva.example",
            "my_host.example.com",
            "a-b.example",
            "4chan.org",
            "example.123abc",
            &name_of_253_bytes,
        ] {
            let passkey = found(passkey_entry("Site", name, &es256_key()));
            assert_eq!(&*passkey.relying_party, name);
        }
    }

    /// The first thing wrong with an entry is its reason, in a fixed order.
    #[test]
    fn an_entry_with_several_faults_has_the_first_of_them_as_its_reason() {
        let everything_wrong = TestEntry::new("Site")
            .field("KPEX_PASSKEY_RELYING_PARTY", "10.0.0.1")
            .field("KPEX_PASSKEY_CREDENTIAL_ID", "!")
            .field("KPEX_PASSKEY_USER_HANDLE", "!")
            .field("KPEX_PASSKEY_PRIVATE_KEY_PEM", "not a key");
        assert_eq!(skipped(everything_wrong), SkipReason::IsAnIpAddress);

        let ids_and_key_wrong = TestEntry::new("Site")
            .field("KPEX_PASSKEY_RELYING_PARTY", "example.com")
            .field("KPEX_PASSKEY_CREDENTIAL_ID", "!")
            .field("KPEX_PASSKEY_USER_HANDLE", "!")
            .field("KPEX_PASSKEY_PRIVATE_KEY_PEM", "not a key");
        assert_eq!(skipped(ids_and_key_wrong), SkipReason::CredentialId);
    }

    /// A skipped entry is named by its uuid, and by its title unless the user
    /// protected it.
    #[test]
    fn a_skipped_entry_has_its_uuid_and_title() {
        let bad = |entry: TestEntry| entry.field("KPEX_PASSKEY_GENERATED_USER_ID", "!");
        let scan = scan_of(vec![
            bad(passkey_entry("Old forum", "example.com", &es256_key())),
            bad(passkey_entry("", "example.com", &es256_key()).protected_field("Title", "Hidden")),
        ]);

        assert_eq!(scan.skipped.len(), 2);
        assert_eq!(scan.skipped[0].title.as_deref(), Some("Old forum"));
        assert_eq!(scan.skipped[1].title, None);
        assert_ne!(scan.skipped[0].entry, scan.skipped[1].entry);
    }

    /// The recycle bin holds no passkeys that are served or skipped.
    #[test]
    fn the_recycle_bin_is_not_scanned() {
        for deleted in [
            passkey_entry("Deleted", "example.com", &es256_key()),
            passkey_entry("Deleted and broken", "example.com", "not a key"),
        ] {
            let scan = scan_of(vec![
                passkey_entry("Kept", "example.com", &es256_key()),
                deleted.in_recycle_bin(),
            ]);

            assert_eq!(scan.found.len(), 1, "{scan:?}");
            assert_eq!(scan.found[0].passkey.title.as_deref(), Some("Kept"));
            assert!(scan.skipped.is_empty(), "{scan:?}");
        }
    }

    /// Passkeys and skipped entries come in tree order, each list in its own.
    #[test]
    fn a_scan_keeps_entry_order() {
        let scan = scan_of(vec![
            passkey_entry("first", "a.example", &es256_key()),
            passkey_entry("broken", "b.example", "not a key"),
            passkey_entry("second", "c.example", &es256_key()),
        ]);

        let titles: Vec<_> = scan
            .found
            .iter()
            .map(|f| f.passkey.title.as_deref())
            .collect();
        assert_eq!(titles, [Some("first"), Some("second")]);
        assert_eq!(scan.skipped.len(), 1);
    }

    /// What a listing says of each reason.
    #[test]
    fn reasons_read_as_phrases() {
        let said: Vec<String> = [
            SkipReason::CredentialId,
            SkipReason::UserHandle,
            SkipReason::Key(KeyError::Unreadable),
            SkipReason::Key(KeyError::UnsupportedAlgorithm),
            SkipReason::Key(KeyError::RsaTooSmall(1024)),
            SkipReason::NotAHostName,
            SkipReason::IsAnIpAddress,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();

        assert_eq!(
            said,
            [
                "a credential id that isn't base64",
                "a user handle that isn't base64",
                "a private key that isn't PKCS#8 kpa can read",
                "an algorithm kpa doesn't sign with",
                "an RSA key of 1024 bits, under 2048",
                "a site id that isn't a host name",
                "a site id that is an IP address",
            ]
        );
    }
}
