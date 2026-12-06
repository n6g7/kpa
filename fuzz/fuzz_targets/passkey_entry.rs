#![no_main]

use libfuzzer_sys::fuzz_target;

// Reads a passkey entry the way a scan of a database does
// (`kpa::passkeys`): the attributes of an entry that a KeePass client wrote
// and anything can have edited, to `read`, and the text of its private key to
// `algorithm`. Whatever the bytes are, the answer is a passkey, a reason the
// entry is skipped, or no passkey at all, never a panic or an unbounded hang.
//
// The values are what the fuzzer makes of them; the names are the ones
// clients use, so that most inputs are entries `read` goes through to the
// end. A scan's own walk of a database is out of scope: it reads what it is
// handed.
type Entry<'a> = (
    // The relying party, credential id, user handle and private key.
    (&'a str, &'a str, &'a str, &'a str),
    // The username, its older name, the two backup flags and the entry's own
    // username and title.
    (
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
    ),
    // Which of them the user marked protected, bit by bit.
    u16,
);

fuzz_target!(|entry: Entry<'_>| {
    let ((relying_party, credential_id, user_handle, private_key), optional, protected) = entry;
    let (username, older_username, backup_eligible, backed_up, entry_username, title) = optional;

    let named = [
        ("KPEX_PASSKEY_RELYING_PARTY", Some(relying_party)),
        ("KPEX_PASSKEY_CREDENTIAL_ID", Some(credential_id)),
        ("KPEX_PASSKEY_USER_HANDLE", Some(user_handle)),
        ("KPEX_PASSKEY_USERNAME", username),
        ("KPXC_PASSKEY_USERNAME", older_username),
        ("KPEX_PASSKEY_FLAG_BE", backup_eligible),
        ("KPEX_PASSKEY_FLAG_BS", backed_up),
        ("UserName", entry_username),
        ("Title", title),
    ];
    let attributes: Vec<kpa::passkeys::Attribute<'_>> = named
        .iter()
        .enumerate()
        .filter_map(|(bit, (key, value))| {
            Some(kpa::passkeys::Attribute {
                key: *key,
                value: (*value)?,
                protected: protected & (1 << bit) != 0,
            })
        })
        .collect();

    let entry_id = uuid::Uuid::nil();
    if let Some(Ok(passkey)) = kpa::passkeys::read(entry_id, &attributes, true) {
        // What a front end shows is never a protected site id.
        assert_eq!(
            passkey.shown_relying_party().is_none(),
            passkey.relying_party_protected
        );
        assert!(!passkey.account.is_empty());
        assert!(!passkey.credential_id.is_empty() && !passkey.user_handle.is_empty());
        assert!(passkey.backup_eligible || !passkey.backed_up);
    }

    let _ = kpa::passkeys::algorithm(private_key);
});
