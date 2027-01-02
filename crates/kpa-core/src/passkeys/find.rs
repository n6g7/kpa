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
//! account. The entry's group, title, URL and tags play no part. Ids are read
//! as base64url or standard base64, with or without padding.
//!
//! `KPEX_PASSKEY_FLAG_BE` and `KPEX_PASSKEY_FLAG_BS` say whether the passkey
//! is backup-eligible and backed up, which a site sees in the flags of every
//! sign-in. `1` or `true` (in any case) sets a flag, and a missing attribute
//! sets it too: a passkey a client made without them is one that syncs. Any
//! other value leaves it clear, and a passkey is only backed up if it is
//! backup-eligible.
//!
//! An entry that holds a passkey is served unless it is skipped, for the first
//! of these: its site id is not a host name in the form a page's host is read
//! in (`host_name::is_canonical`: lower case, no trailing dot) or is an IP
//! address; its credential id or user handle is not base64, or is longer than
//! WebAuthn allows (1023 and 64 bytes); its key is not PKCS#8 that parses, is
//! too large to read, is for an algorithm other than ES256 (P-256), EdDSA
//! (Ed25519) or RS256 (RSA), or is an RSA key of under 2048 bits. Each is
//! reported with its reason.
//!
//! What is shown of a passkey is its site id and its account: the passkey's
//! username, else the entry's username, else its title, the first the user
//! didn't mark protected, else the entry's uuid. A site id or title the user
//! marked protected is still read, and matched, but never shown.
//!
//! A scan reads each entry in two steps. [`read`] decides from an entry's
//! attributes alone, which are all shareable, what the entry is: no passkey, a
//! [`Passkey`] or a [`Skipped`] entry. Only then is the private key, which only
//! derives, revealed and parsed for what it signs with.
//!
//! [`answering`] takes the same two steps for a request for one site, and
//! takes the second only for a passkey the first finds answers it: the site's
//! id is the passkey's, byte for byte, and its credential id is on the
//! request's allow list if there is one. So a request for one site reveals no
//! private key of another's.

use std::fmt;

use uuid::Uuid;
use zeroize::Zeroizing;

use super::Passkey;
use super::decode;
use super::key::{self, Algorithm, PrivateKey};
use super::reason::SkipReason;
use crate::databases::{Entry, Opaque, Open, Value, fields};
use crate::host_name;
use crate::stack_wipe;

/// The longest credential id WebAuthn allows, in bytes.
pub(super) const MAX_CREDENTIAL_ID_LEN: usize = 1023;
/// The longest user handle WebAuthn allows, in bytes.
pub(super) const MAX_USER_HANDLE_LEN: usize = 64;

/// One string field of an entry that has a value, as [`read`] takes it. A
/// field that only derives, the private key's included, is not one.
#[derive(Clone, Copy)]
struct Attribute<'a> {
    key: &'a str,
    value: &'a str,
    /// Whether the user marked the field protected in their KeePass client.
    protected: bool,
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
#[derive(Clone, PartialEq, Eq)]
pub struct Skipped {
    pub entry: Uuid,
    /// The entry's title, database content that is never logged. `None` when it
    /// has none, or the user marked it protected.
    pub title: Option<String>,
    pub reason: SkipReason,
}

/// Shows which entry it is and why, and not its title.
impl fmt::Debug for Skipped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Skipped")
            .field("entry", &self.entry)
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

/// Scans the open database's current entries, in tree order, for passkeys:
/// every entry but those in the recycle bin, and no history. An entry that
/// holds none is not reported at all.
pub fn scan(open: &Open) -> Scan {
    // Reading a key leaves it on this thread's stack: cleared before this
    // returns (`stack_wipe`).
    stack_wipe::clearing(|| scan_entries(open))
}

fn scan_entries(open: &Open) -> Scan {
    let mut scan = Scan::default();
    for entry in entries_to_read(open) {
        let (attributes, private_key) = fields_of(&entry);
        match read(entry.uuid(), &attributes, private_key.is_some()) {
            None => {}
            Some(Err(skipped)) => scan.skipped.push(skipped),
            Some(Ok(passkey)) => {
                let algorithm = private_key
                    .as_ref()
                    .map_or(Err(SkipReason::KeyUnreadable), |key| {
                        read_key(key).map(|key| key.algorithm())
                    });
                match algorithm {
                    Ok(algorithm) => scan.found.push(Found { passkey, algorithm }),
                    Err(reason) => scan.skipped.push(Skipped {
                        entry: passkey.entry,
                        title: passkey.title,
                        reason,
                    }),
                }
            }
        }
    }
    scan
}

/// The passkeys of `open` that answer a request for `site` with `allow` as the
/// credential ids the site accepts, in entry order: those whose site id is
/// `site`, byte for byte (no suffix or subdomain matching: a passkey is for
/// the site it was made for), and whose credential id is on `allow` if it has
/// any, and whose key kpa signs with. An entry whose attributes don't answer
/// is passed over with its key untouched. The key of one that does is revealed
/// and parsed, to know it signs, and dropped before this returns, so no other
/// passkey's key is read for the request.
pub fn answering(open: &Open<'_>, site: &str, allow: &[Vec<u8>]) -> Vec<Passkey> {
    // Reading a key leaves it on this thread's stack: cleared before this
    // returns (`stack_wipe`).
    stack_wipe::clearing(|| {
        entries_to_read(open)
            .filter_map(|entry| {
                let (attributes, private_key) = fields_of(&entry);
                let Some(Ok(passkey)) = read(entry.uuid(), &attributes, private_key.is_some())
                else {
                    return None;
                };
                (answers(&passkey, site, allow) && read_key(&private_key?).is_ok())
                    .then_some(passkey)
            })
            .collect()
    })
}

/// Whether `passkey` is one a request for `site`, with `allow` as the
/// credential ids the site accepts (none: any), is for.
fn answers(passkey: &Passkey, site: &str, allow: &[Vec<u8>]) -> bool {
    passkey.relying_party.as_str() == site
        && (allow.is_empty()
            || allow
                .iter()
                .any(|id| id.as_slice() == passkey.credential_id.as_slice()))
}

/// The private key of the passkey `entry` holds, parsed, for a signature.
/// `None` if the entry has no key or it doesn't parse.
pub(super) fn private_key(entry: &Entry<'_>) -> Option<PrivateKey> {
    let (_, private_key) = fields_of(entry);
    read_key(&private_key?).ok()
}

/// The current entries that may hold a passkey: not in the recycle bin, and
/// with a site's id. Most entries of a database hold no passkey: they are left
/// before anything is collected from them.
fn entries_to_read<'a>(open: &'a Open<'_>) -> impl Iterator<Item = Entry<'a>> {
    open.entries()
        .filter(|entry| !entry.in_recycle_bin())
        .filter(|entry| {
            entry
                .fields()
                .any(|field| field.key == fields::PASSKEY_RELYING_PARTY)
        })
}

/// The entry's string fields that may be shared, for [`read`], and its private
/// key, which only derives and is not yet revealed.
fn fields_of<'a>(entry: &'a Entry<'_>) -> (Vec<Attribute<'a>>, Option<Opaque<'a, str>>) {
    let mut attributes = Vec::new();
    let mut private_key = None;
    for field in entry.fields() {
        match field.value {
            Value::Shareable(value) => attributes.push(Attribute {
                key: field.key,
                value,
                protected: field.protected,
            }),
            Value::DeriveOnly(secret) if field.key == fields::PASSKEY_PRIVATE_KEY_PEM => {
                private_key = Some(secret);
            }
            Value::DeriveOnly(_) => {}
        }
    }
    (attributes, private_key)
}

/// The private key, parsed as a signature needs it, or why it can't be used.
/// Reading a key is deriving from it: its text is parsed into the key that
/// signs, which the caller drops, wiped, when it is done with it.
fn read_key(private_key: &Opaque<'_, str>) -> Result<PrivateKey, SkipReason> {
    #[allow(clippy::disallowed_methods)]
    let text = private_key.reveal();
    key::parse(text)
}

/// What the entry `entry`, with the shareable string fields `attributes` and
/// whether it has a private key (which isn't one of them), is: `None` when it
/// isn't a passkey, one that has no relying party, credential id, user handle
/// or private key (an attribute with no value is no attribute). Else the
/// passkey, or why it can't be served: the first of a site id that isn't a host
/// name, and a credential id or user handle that isn't base64 or is too long.
/// The passkey has its ids decoded and its flags read. The key is not read: it
/// says what the passkey signs with, and may be wrong in ways this doesn't look
/// for.
fn read(
    entry: Uuid,
    attributes: &[Attribute<'_>],
    has_private_key: bool,
) -> Option<Result<Passkey, Skipped>> {
    // An entry with no private key is no passkey, and costs nothing more.
    if !has_private_key {
        return None;
    }
    let get = |key: &str| {
        attributes
            .iter()
            .find(|attribute| attribute.key == key && !attribute.value.is_empty())
    };
    let relying_party = get(fields::PASSKEY_RELYING_PARTY)?;
    let credential_id =
        get(fields::OLDER_PASSKEY_CREDENTIAL_ID).or_else(|| get(fields::PASSKEY_CREDENTIAL_ID))?;
    let user_handle = get(fields::PASSKEY_USER_HANDLE)?;

    let title = shown(get(fields::TITLE)).map(str::to_owned);
    let skipped = |reason| Skipped {
        entry,
        title: title.clone(),
        reason,
    };

    let ids = check_site(relying_party.value).and_then(|()| {
        let credential_id = decode_id(
            credential_id.value,
            MAX_CREDENTIAL_ID_LEN,
            SkipReason::CredentialIdNotBase64,
            SkipReason::CredentialIdTooLong,
        )?;
        let user_handle = decode_id(
            user_handle.value,
            MAX_USER_HANDLE_LEN,
            SkipReason::UserHandleNotBase64,
            SkipReason::UserHandleTooLong,
        )?;
        Ok((credential_id, user_handle))
    });
    let (credential_id, user_handle) = match ids {
        Ok(ids) => ids,
        Err(reason) => return Some(Err(skipped(reason))),
    };

    // The passkey's own username, which the older name takes the place of,
    // then the entry's username, then its title: the first the user didn't
    // mark protected.
    let username = get(fields::OLDER_PASSKEY_USERNAME).or_else(|| get(fields::PASSKEY_USERNAME));
    let account = [username, get(fields::USERNAME), get(fields::TITLE)]
        .into_iter()
        .find_map(shown)
        .map_or_else(|| entry.to_string(), str::to_owned);

    let backup_eligible = flag(get(fields::PASSKEY_FLAG_BE));
    Some(Ok(Passkey {
        entry,
        title,
        account,
        credential_id,
        relying_party: Zeroizing::new(relying_party.value.to_owned()),
        relying_party_protected: relying_party.protected,
        user_handle,
        backup_eligible,
        backed_up: backup_eligible && flag(get(fields::PASSKEY_FLAG_BS)),
    }))
}

/// What kpa shows of an entry: the text of a field the user didn't mark
/// protected.
fn shown<'a>(attribute: Option<&Attribute<'a>>) -> Option<&'a str> {
    attribute
        .filter(|attribute| !attribute.protected)
        .map(|attribute| attribute.value)
}

/// Whether `relying_party` can be a site's id: a host name that isn't an IP
/// address, as a page's host is read (`docs/browser.md` § 4.1). It is taken as
/// stored, so one that isn't in canonical form (an upper-case letter, a dot at
/// the end) is no host name: a page's host never reads like it, so it could
/// never match. An address is what `url` reads as one, `127.1` and `0x7f.1`
/// included.
fn check_site(relying_party: &str) -> Result<(), SkipReason> {
    if !host_name::is_canonical(relying_party) {
        return Err(SkipReason::NotAHostName);
    }
    match url::Host::parse(relying_party) {
        Ok(url::Host::Domain(_)) => Ok(()),
        Ok(_) => Err(SkipReason::IsAnIpAddress),
        Err(_) => Err(SkipReason::NotAHostName),
    }
}

/// The bytes of `text`, if it is base64 of at most `max` of them.
fn decode_id(
    text: &str,
    max: usize,
    not_base64: SkipReason,
    too_long: SkipReason,
) -> Result<Zeroizing<Vec<u8>>, SkipReason> {
    let bytes = decode::bytes(text).ok_or(not_base64)?;
    if bytes.len() > max {
        return Err(too_long);
    }
    Ok(bytes)
}

/// Whether a flag's attribute sets it: `1` or `true`, in any case. No
/// attribute sets it too, as a passkey a client made without flags is one that
/// syncs.
fn flag(attribute: Option<&Attribute<'_>>) -> bool {
    attribute.is_none_or(|attribute| {
        attribute.value == "1" || attribute.value.eq_ignore_ascii_case("true")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::databases::Databases;
    use crate::databases::testing::TestEntry;
    use crate::passkeys::testing::{self, Armour, id_text, passkey_entry};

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

    /// An entry whose ids are `credential_id` and `user_handle`, as text.
    fn entry_with_ids(credential_id: &str, user_handle: &str) -> TestEntry {
        TestEntry::new("Site")
            .field("KPEX_PASSKEY_RELYING_PARTY", "example.com")
            .field("KPEX_PASSKEY_CREDENTIAL_ID", credential_id)
            .field("KPEX_PASSKEY_USER_HANDLE", user_handle)
            .field("KPEX_PASSKEY_PRIVATE_KEY_PEM", &es256_key())
    }

    #[test]
    fn an_entry_a_client_wrote_is_a_passkey() {
        let Found { passkey, algorithm } = found_with_key(client_entry());

        assert_eq!(&*passkey.relying_party, "github.com");
        assert!(!passkey.relying_party_protected);
        assert_eq!(passkey.shown_relying_party(), Some("github.com"));
        assert_eq!(passkey.account, "alice");
        assert_eq!(passkey.title.as_deref(), Some("GitHub"));
        assert_eq!(algorithm, Algorithm::Es256);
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
        for text in ["-_--_w", "-_--_w==", "+/++/w", "+/++/w=="] {
            found(entry_with_ids(text, text));
        }
    }

    /// The ids are as long as WebAuthn allows, and no longer.
    #[test]
    fn an_id_is_served_up_to_its_limit_and_skipped_over_it() {
        let ok = id_text(&[7; 1023]);
        let handle_ok = id_text(&[7; 64]);
        found(entry_with_ids(&ok, &handle_ok));

        assert_eq!(
            skipped(entry_with_ids(&id_text(&[7; 1024]), &handle_ok)),
            SkipReason::CredentialIdTooLong
        );
        assert_eq!(
            skipped(entry_with_ids(&ok, &id_text(&[7; 65]))),
            SkipReason::UserHandleTooLong
        );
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
        assert_eq!(found(entry).account, "older-name");

        // The older id is the one that is used: a good newer id doesn't save
        // an entry whose older one is no base64, and a bad newer one doesn't
        // sink an entry whose older one is good.
        let both = |older: &str, newer: &str| {
            TestEntry::new("Both")
                .field("KPEX_PASSKEY_RELYING_PARTY", "example.com")
                .field("KPEX_PASSKEY_GENERATED_USER_ID", older)
                .field("KPEX_PASSKEY_CREDENTIAL_ID", newer)
                .field("KPEX_PASSKEY_USER_HANDLE", &id_text(b"handle"))
                .field("KPEX_PASSKEY_PRIVATE_KEY_PEM", &es256_key())
                .field("KPXC_PASSKEY_USERNAME", "older-name")
                .field("KPEX_PASSKEY_USERNAME", "newer-name")
        };
        let good = id_text(b"id");
        assert_eq!(found(both(&good, "!")).account, "older-name");
        assert_eq!(skipped(both("!", &good)), SkipReason::CredentialIdNotBase64);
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
    /// One that doesn't isn't reported: most entries of a database are not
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
    /// one: the key is read after, for an entry that is a passkey.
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
            SkipReason::CredentialIdNotBase64
        );
        assert_eq!(
            skipped(entry_with_ids(&id_text(b"id"), "not base64!")),
            SkipReason::UserHandleNotBase64
        );

        assert_eq!(
            skipped(passkey("example.com", "not a key")),
            SkipReason::KeyUnreadable
        );
        let other_curve = testing::pem(&testing::other_curve_der(), Armour::Lines);
        assert_eq!(
            skipped(passkey("example.com", &other_curve)),
            SkipReason::UnsupportedAlgorithm
        );
        let small = testing::pem(&testing::rsa_der(1024), Armour::Lines);
        assert_eq!(
            skipped(passkey("example.com", &small)),
            SkipReason::RsaTooSmall(1024)
        );
        // A key longer than any kpa reads: an RSA key over the limit is not
        // reported as one that doesn't parse.
        let too_large = testing::pem(&vec![0; 9 * 1024], Armour::OneLine);
        assert_eq!(
            skipped(passkey("example.com", &too_large)),
            SkipReason::KeyTooLarge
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
            &"a".repeat(254),
            "GitHub.com",
            "github.COM",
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
        assert_eq!(name_of_253_bytes.len(), 253);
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
        assert_eq!(
            skipped(ids_and_key_wrong),
            SkipReason::CredentialIdNotBase64
        );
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

    /// A key that is skipped keeps the title of its entry, as any other.
    #[test]
    fn an_entry_skipped_for_its_key_has_its_title() {
        let scan = scan_of(vec![passkey_entry("Old forum", "example.com", "not a key")]);

        assert_eq!(scan.skipped.len(), 1);
        assert_eq!(scan.skipped[0].title.as_deref(), Some("Old forum"));
        assert_eq!(scan.skipped[0].reason, SkipReason::KeyUnreadable);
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

    /// The ids a passkey is read with are its own, decoded, in either
    /// alphabet.
    #[test]
    fn a_passkey_keeps_its_decoded_ids() {
        let passkey = found(entry_with_ids("-_--_w", "+/++/w=="));

        assert_eq!(passkey.credential_id.as_slice(), [0xfb, 0xff, 0xbe, 0xff]);
        assert_eq!(passkey.user_handle.as_slice(), [0xfb, 0xff, 0xbe, 0xff]);

        let passkey = found(client_entry());
        assert_eq!(passkey.credential_id.as_slice(), testing::CREDENTIAL_ID);
        assert_eq!(passkey.user_handle.as_slice(), testing::USER_HANDLE);
    }

    /// The backup flags: `1` or `true` sets one, a missing attribute sets it
    /// too, any other value clears it, and a passkey is only backed up if it
    /// can be.
    #[test]
    fn the_backup_flags_are_read_from_both_spellings() {
        let flags = |be: Option<&str>, bs: Option<&str>| {
            let mut entry = passkey_entry("Site", "example.com", &es256_key());
            if let Some(be) = be {
                entry = entry.field("KPEX_PASSKEY_FLAG_BE", be);
            }
            if let Some(bs) = bs {
                entry = entry.field("KPEX_PASSKEY_FLAG_BS", bs);
            }
            let passkey = found(entry);
            (passkey.backup_eligible, passkey.backed_up)
        };

        for set in ["1", "true", "True", "TRUE"] {
            assert_eq!(flags(Some(set), Some(set)), (true, true), "{set}");
        }
        for clear in ["0", "false", "no", "2", "yes", " 1", "tru"] {
            assert_eq!(flags(Some(clear), Some("1")), (false, false), "BE {clear}");
            assert_eq!(flags(Some("1"), Some(clear)), (true, false), "BS {clear}");
        }
        assert_eq!(flags(None, None), (true, true));
        assert_eq!(flags(Some("1"), None), (true, true));
        assert_eq!(flags(None, Some("0")), (true, false));
        assert_eq!(flags(Some("0"), None), (false, false));
    }

    /// A flag the user marked protected is read all the same.
    #[test]
    fn a_protected_flag_is_read() {
        let entry = passkey_entry("Site", "example.com", &es256_key())
            .protected_field("KPEX_PASSKEY_FLAG_BE", "1")
            .protected_field("KPEX_PASSKEY_FLAG_BS", "0");
        let passkey = found(entry);
        assert_eq!((passkey.backup_eligible, passkey.backed_up), (true, false));
    }

    fn answering_of(entries: Vec<TestEntry>, site: &str, allow: &[Vec<u8>]) -> Vec<String> {
        let databases = Databases::with_entries_for_test(entries);
        let open = databases.open("personal").expect("unlocked");
        answering(&open, site, allow)
            .into_iter()
            .map(|passkey| passkey.title.expect("a title"))
            .collect()
    }

    /// A passkey answers a request for its own site's id, byte for byte, and
    /// for no other: not a subdomain, a parent, a sibling or a host that only
    /// ends alike.
    #[test]
    fn only_the_site_a_passkey_was_made_for_is_answered() {
        let entries = || {
            [
                "github.com",
                "gist.github.com",
                "evilgithub.com",
                "github.com.evil.example",
                "com",
                "GitHub.com",
            ]
            .map(|site| passkey_entry(site, site, &es256_key()))
            .to_vec()
        };

        for site in ["github.com", "gist.github.com", "evilgithub.com", "com"] {
            assert_eq!(answering_of(entries(), site, &[]), [site], "{site}");
        }
        for site in [
            "www.github.com",
            "hub.com",
            "github.co",
            "GitHub.com",
            "github.com.",
            "",
        ] {
            assert!(answering_of(entries(), site, &[]).is_empty(), "{site}");
        }
    }

    /// With an allow list, a passkey answers if its credential id is on it,
    /// and without one, every passkey of the site does.
    #[test]
    fn the_allow_list_narrows_the_passkeys_of_a_site() {
        let entries = || {
            vec![
                entry_with_ids(&id_text(b"first"), &id_text(b"handle")).field("Title", "first"),
                entry_with_ids(&id_text(b"second"), &id_text(b"handle")).field("Title", "second"),
                entry_with_ids(&id_text(b"third"), &id_text(b"handle")).field("Title", "third"),
            ]
        };
        let answering = |allow: &[&[u8]]| {
            let allow: Vec<Vec<u8>> = allow.iter().map(|id| id.to_vec()).collect();
            answering_of(entries(), "example.com", &allow)
        };

        assert_eq!(answering(&[]), ["first", "second", "third"]);
        assert_eq!(answering(&[b"second"]), ["second"]);
        assert_eq!(answering(&[b"third", b"first"]), ["first", "third"]);
        assert!(answering(&[b"other"]).is_empty());
        assert!(answering(&[b"firs"]).is_empty(), "a prefix is not an id");
        assert!(answering(&[b"first1"]).is_empty());
    }

    /// An allow list names the ids as bytes, whatever alphabet the entry
    /// writes them in.
    #[test]
    fn an_id_on_the_allow_list_is_the_bytes_of_the_entrys() {
        let entry = entry_with_ids("-_--_w==", "AA").field("Title", "site");
        let answering =
            |id: &[u8]| answering_of(vec![entry.clone()], "example.com", &[id.to_vec()]);

        assert_eq!(answering(&[0xfb, 0xff, 0xbe, 0xff]), ["site"]);
        assert!(answering(b"-_--_w==").is_empty());
    }

    /// What isn't served doesn't answer, and what only the key says
    /// decides it: a passkey whose attributes answer but whose key doesn't
    /// parse or isn't for an algorithm kpa signs with is passed over.
    #[test]
    fn a_passkey_that_cannot_sign_does_not_answer() {
        let other_curve = testing::pem(&testing::other_curve_der(), Armour::Lines);
        let small = testing::pem(&testing::rsa_der(1024), Armour::Lines);
        let entries = vec![
            passkey_entry("signs", "example.com", &es256_key()),
            passkey_entry("garbage", "example.com", "not a key"),
            passkey_entry("other curve", "example.com", &other_curve),
            passkey_entry("small", "example.com", &small),
            // Its ids are what is wrong: no passkey is read from it at all.
            entry_with_ids("not base64!", &id_text(b"handle")).field("Title", "bad id"),
            passkey_entry("in the bin", "example.com", &es256_key()).in_recycle_bin(),
        ];

        assert_eq!(answering_of(entries, "example.com", &[]), ["signs"]);
    }

    /// The key of a passkey for another site, or off the allow list, plays no
    /// part, so what it holds is no matter: those that don't answer don't need
    /// their keys to be good, and aren't reported as skipped either.
    #[test]
    fn the_passkeys_that_do_not_answer_are_passed_over_whatever_their_keys_are() {
        let entries = vec![
            passkey_entry("elsewhere", "other.example", "not a key"),
            passkey_entry("elsewhere too", "another.example", &es256_key()),
            entry_with_ids(&id_text(b"off the list"), &id_text(b"handle"))
                .field("Title", "off the list")
                .field("KPEX_PASSKEY_PRIVATE_KEY_PEM", "not a key"),
            entry_with_ids(&id_text(b"wanted"), &id_text(b"handle")).field("Title", "wanted"),
        ];
        let mut with_garbage = entries.clone();
        with_garbage.push(TestEntry::new("not a passkey").field("KPEX_PASSKEY_RELYING_PARTY", "x"));

        assert_eq!(
            answering_of(with_garbage, "example.com", &[b"wanted".to_vec()]),
            ["wanted"]
        );
        // A scan of the same database still reports what it can't serve, so
        // the entries were there to be read.
        assert_eq!(scan_of(entries).skipped.len(), 2);
    }

    /// A site id the user marked protected answers all the same.
    #[test]
    fn a_protected_site_id_answers() {
        let entry = TestEntry::new("hidden")
            .protected_field("KPEX_PASSKEY_RELYING_PARTY", "secret.example")
            .field("KPEX_PASSKEY_CREDENTIAL_ID", &id_text(b"id"))
            .field("KPEX_PASSKEY_USER_HANDLE", &id_text(b"handle"))
            .field("KPEX_PASSKEY_PRIVATE_KEY_PEM", &es256_key());
        assert_eq!(answering_of(vec![entry], "secret.example", &[]), ["hidden"]);
    }

    /// The passkeys answer in entry order.
    #[test]
    fn the_passkeys_that_answer_come_in_entry_order() {
        let entries = ["a", "b", "c"]
            .map(|title| passkey_entry(title, "example.com", &es256_key()))
            .to_vec();
        assert_eq!(answering_of(entries, "example.com", &[]), ["a", "b", "c"]);
    }

    /// What a test failure or a log line shows of what a scan found is which
    /// entries and why, never what an entry holds.
    #[test]
    fn debug_output_has_no_entry_content() {
        let scan = scan_of(vec![
            passkey_entry(
                "TITLE-OF-A-PASSKEY",
                "site-of-a-passkey.example",
                &es256_key(),
            )
            .field("KPEX_PASSKEY_USERNAME", "ACCOUNT-OF-A-PASSKEY"),
            passkey_entry("TITLE-OF-A-SKIPPED", "site.example", "not a key"),
        ]);
        assert_eq!((scan.found.len(), scan.skipped.len()), (1, 1));

        let shown = format!("{scan:?}");
        for content in [
            "TITLE-OF-A-PASSKEY",
            "site-of-a-passkey",
            "ACCOUNT-OF-A-PASSKEY",
            "TITLE-OF-A-SKIPPED",
        ] {
            assert!(!shown.contains(content), "{content} in {shown}");
        }
        assert!(shown.contains("KeyUnreadable"), "{shown}");
    }
}
