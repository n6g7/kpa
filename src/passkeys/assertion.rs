//! What an authenticator answers a sign-in with: [`Assertion`], the
//! credential's id, the authenticator data, the signature and the user's
//! handle, as WebAuthn's `authenticatorGetAssertion` gives them.

use std::fmt;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::Passkey;
use super::find;
use super::key::PrivateKey;
use crate::databases::Open;
use crate::stack_wipe;

/// The authenticator data's flags (WebAuthn § 6.1): the user is present, the
/// user is verified, and the credential can be backed up and is.
const USER_PRESENT: u8 = 1 << 0;
const USER_VERIFIED: u8 = 1 << 2;
const BACKUP_ELIGIBLE: u8 = 1 << 3;
const BACKED_UP: u8 = 1 << 4;

/// What a passkey answers a sign-in with.
pub struct Assertion {
    /// The passkey's credential id, wiped when dropped.
    pub credential_id: Zeroizing<Vec<u8>>,
    /// 37 bytes: the SHA-256 of the site's id, the flags, and a signature
    /// counter of 0.
    pub authenticator_data: Vec<u8>,
    /// Over the authenticator data and the hash of the client data.
    pub signature: Vec<u8>,
    /// The user handle the site gave the account, wiped when dropped.
    pub user_handle: Zeroizing<Vec<u8>>,
}

/// Shows how long each part is, and nothing of what it holds: a credential id
/// and a user handle are database content a test failure or a log line must not
/// carry.
impl fmt::Debug for Assertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Assertion")
            .field("credential_id", &self.credential_id.len())
            .field("authenticator_data", &self.authenticator_data.len())
            .field("signature", &self.signature.len())
            .field("user_handle", &self.user_handle.len())
            .finish()
    }
}

impl Assertion {
    /// Signs in with `passkey`, which was found in `open`, for the client data
    /// whose SHA-256 is `client_data_hash`: reads its private key from its
    /// entry, parsed for this signature and wiped when it is done. User
    /// presence and user verification are both set, on every sign-in: kpa's
    /// basis is the unlocked database and the approval the caller has, or the
    /// setting that says none is asked for (`docs/browser.md` § 7.5, step 8).
    /// The backup flags are the passkey's own. The signature counter is 0, as the
    /// passkeys that sync between devices report, so no sign-in writes
    /// anything.
    ///
    /// `None` if the entry is gone or its key doesn't parse or sign. Whether
    /// the sign-in may go ahead is not asked here: this signs what it is
    /// asked to.
    pub fn sign(
        open: &Open<'_>,
        passkey: &Passkey,
        client_data_hash: &[u8; 32],
    ) -> Option<Assertion> {
        // Parsing the key and signing leave it on this thread's stack:
        // cleared before this returns (`stack_wipe`).
        stack_wipe::clearing(|| {
            let key = find::private_key(&open.entry(passkey.entry)?)?;
            Assertion::signed(passkey, &key, client_data_hash)
        })
    }

    fn signed(
        passkey: &Passkey,
        key: &PrivateKey,
        client_data_hash: &[u8; 32],
    ) -> Option<Assertion> {
        let authenticator_data = authenticator_data(passkey);
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(client_data_hash);
        Some(Assertion {
            credential_id: passkey.credential_id.clone(),
            signature: key.sign(&signed)?,
            authenticator_data,
            user_handle: passkey.user_handle.clone(),
        })
    }
}

/// The 37 bytes of authenticator data for a sign-in with `passkey`: the
/// SHA-256 of its site's id, the flags, and a counter of 0.
fn authenticator_data(passkey: &Passkey) -> Vec<u8> {
    // User present and user verified are set on every sign-in, because both
    // are true of it:
    //
    // - User present tells the site a person took part in this very sign-in.
    //   Nothing is signed until the user has approved it on screen, in a
    //   prompt that names the site and the account, so each one has. Where the
    //   user's own setting for the site asks for no approval (`confirm =
    //   "never"`, or `"once"` after the first), that setting is the basis
    //   instead: no person is asked, and the flag says the user allowed the
    //   site to sign in without one.
    // - User verified tells the site the authenticator checked who the person
    //   is, which sites that take a passkey as their only factor require.
    //   kpa's check is the unlock: the user typed the database's master
    //   password for this unlock, and it has been under kpa's lock policy
    //   since. kpa doesn't ask for it again for each sign-in, and KeePass
    //   clients set the flag on that same basis.
    //
    // So the flags claim what the unlock and the approval (or the setting that
    // asks for none) establish, and no more. Whether a sign-in may be signed is
    // the caller's to decide, and this signs what it is asked to.
    let mut flags = USER_PRESENT | USER_VERIFIED;
    if passkey.backup_eligible {
        flags |= BACKUP_ELIGIBLE;
    }
    if passkey.backed_up {
        flags |= BACKED_UP;
    }
    let mut data = Vec::with_capacity(37);
    data.extend_from_slice(&Sha256::digest(passkey.relying_party.as_bytes()));
    data.push(flags);
    data.extend_from_slice(&0u32.to_be_bytes());
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::databases::Databases;
    use crate::passkeys::testing::{self, Armour, CREDENTIAL_ID, USER_HANDLE, passkey_entry};
    use crate::passkeys::{Algorithm, answering, key};
    use crate::stack_wipe::probe;

    const HASH: [u8; 32] = [0x5a; 32];

    /// A passkey for `example.org` with the flags `backup_eligible` and
    /// `backed_up`, without an entry behind it.
    fn passkey(backup_eligible: bool, backed_up: bool) -> Passkey {
        Passkey {
            entry: uuid::Uuid::from_u128(1),
            title: None,
            account: "alice".to_string(),
            credential_id: Zeroizing::new(CREDENTIAL_ID.to_vec()),
            relying_party: Zeroizing::new("example.org".to_string()),
            relying_party_protected: false,
            user_handle: Zeroizing::new(USER_HANDLE.to_vec()),
            backup_eligible,
            backed_up,
        }
    }

    fn key_of(der: &[u8]) -> PrivateKey {
        key::parse(&testing::pem(der, Armour::Lines)).expect("a key kpa signs with")
    }

    /// The bytes a signature covers: the authenticator data, then the hash.
    fn signed_bytes(assertion: &Assertion) -> Vec<u8> {
        let mut bytes = assertion.authenticator_data.clone();
        bytes.extend_from_slice(&HASH);
        bytes
    }

    #[test]
    fn the_authenticator_data_is_the_site_hash_the_flags_and_a_zero_counter() {
        let data = authenticator_data(&passkey(true, true));

        assert_eq!(data.len(), 37);
        assert_eq!(data[..32], Sha256::digest(b"example.org")[..]);
        assert_eq!(data[33..], [0, 0, 0, 0]);
    }

    /// Present and verified always; backup-eligible and backed up as the
    /// passkey says.
    #[test]
    fn the_flags_are_those_of_the_passkey() {
        for (backup_eligible, backed_up, flags) in [
            (false, false, 0b0000_0101),
            (true, false, 0b0000_1101),
            (true, true, 0b0001_1101),
            // Backed up with no eligibility is no state a passkey is in.
            (false, true, 0b0001_0101),
        ] {
            let data = authenticator_data(&passkey(backup_eligible, backed_up));
            assert_eq!(data[32], flags, "BE {backup_eligible}, BS {backed_up}");
        }
    }

    /// The answers of one sign-in are the passkey's, and the signature verifies
    /// with the key's public half in the form a site reads it, for each
    /// algorithm.
    #[test]
    fn an_assertion_verifies_with_the_public_key_for_each_algorithm() {
        for (algorithm, der, signature_len) in [
            (Algorithm::Es256, testing::es256_der(), None),
            (Algorithm::EdDsa, testing::eddsa_der(), Some(64)),
            (Algorithm::Rs256, testing::rs256_der(), Some(256)),
        ] {
            let assertion =
                Assertion::signed(&passkey(true, true), &key_of(&der), &HASH).expect("signs");

            assert_eq!(*assertion.credential_id, CREDENTIAL_ID);
            assert_eq!(*assertion.user_handle, USER_HANDLE);
            assert_eq!(assertion.authenticator_data.len(), 37);
            if let Some(len) = signature_len {
                assert_eq!(assertion.signature.len(), len, "{algorithm}");
            }
            assert!(
                testing::verifies(algorithm, &signed_bytes(&assertion), &assertion.signature),
                "{algorithm}"
            );
            // Not for any other bytes.
            assert!(
                !testing::verifies(algorithm, b"other bytes", &assertion.signature),
                "{algorithm}"
            );
        }
    }

    /// The credential id and the user handle are database content kpa wipes: an
    /// assertion holds both in buffers that are wiped when dropped, so that a
    /// sign-in frees no plain copy of either.
    #[test]
    fn the_credential_id_and_the_user_handle_are_held_wiped() {
        fn wiped(_: &Zeroizing<Vec<u8>>) {}
        let assertion =
            Assertion::signed(&passkey(true, true), &key_of(&testing::es256_der()), &HASH)
                .expect("signs");

        wiped(&assertion.credential_id);
        wiped(&assertion.user_handle);
    }

    /// What the signature covers is the hash too: another hash is another
    /// signature, and the signature is no good for it.
    #[test]
    fn the_signature_covers_the_client_data_hash() {
        let key = key_of(&testing::eddsa_der());
        let first = Assertion::signed(&passkey(true, true), &key, &[1; 32]).expect("signs");
        let second = Assertion::signed(&passkey(true, true), &key, &[2; 32]).expect("signs");

        assert_ne!(first.signature, second.signature);
        assert_eq!(first.authenticator_data, second.authenticator_data);
    }

    /// The same answers every time: nothing in a signature is random.
    #[test]
    fn a_signature_is_the_same_each_time() {
        for der in [
            testing::es256_der(),
            testing::eddsa_der(),
            testing::rs256_der(),
        ] {
            let key = key_of(&der);
            let signed = || Assertion::signed(&passkey(true, true), &key, &HASH).expect("signs");
            assert_eq!(signed().signature, signed().signature);
        }
    }

    /// Through a database: the passkey the entry holds signs with its own key,
    /// and one whose entry is gone, or isn't a key, doesn't.
    #[test]
    fn a_passkey_signs_with_the_key_of_its_entry() {
        for der in [
            testing::es256_der(),
            testing::eddsa_der(),
            testing::rs256_der(),
        ] {
            let entry = passkey_entry("Site", "example.org", &testing::pem(&der, Armour::Lines))
                .field("KPEX_PASSKEY_FLAG_BE", "1")
                .field("KPEX_PASSKEY_FLAG_BS", "0");
            let databases = Databases::with_entries_for_test(vec![entry]);
            let open = databases.open("personal").expect("unlocked");
            let found = answering(&open, "example.org", &[]);
            assert_eq!(found.len(), 1);

            let assertion = Assertion::sign(&open, &found[0], &HASH).expect("signs");

            assert_eq!(*assertion.credential_id, CREDENTIAL_ID);
            assert_eq!(*assertion.user_handle, USER_HANDLE);
            assert_eq!(assertion.authenticator_data[32], 0b0000_1101);
            assert_eq!(
                assertion.authenticator_data[..32],
                Sha256::digest(b"example.org")[..]
            );
        }
    }

    /// A 32-byte secret no other test or constant holds.
    fn secret(salt: u8) -> [u8; 32] {
        std::array::from_fn(|i| 0x11 + salt + (i as u8) * 3)
    }

    /// Neither reading a passkey's key nor a signature with it leaves a copy
    /// of the key on the thread's stack (`stack_wipe`).
    #[test]
    fn no_copy_of_a_passkeys_key_is_left_on_the_stack() {
        use p256::pkcs8::EncodePrivateKey as _;

        let scalar = secret(1);
        let seed = secret(2);
        let keys = [
            (
                p256::SecretKey::from_slice(&scalar)
                    .expect("a scalar")
                    .to_pkcs8_der()
                    .expect("encodes")
                    .as_bytes()
                    .to_vec(),
                scalar,
            ),
            (
                ed25519_dalek::SigningKey::from_bytes(&seed)
                    .to_pkcs8_der()
                    .expect("encodes")
                    .as_bytes()
                    .to_vec(),
                seed,
            ),
        ];
        let mut unwiped_keys_seen = 0;
        for (der, secret) in keys {
            let mut low_limbs = secret[8..].to_vec();
            low_limbs.reverse();
            let forms = [secret[..24].to_vec(), low_limbs];
            let found_on_stack = || forms.iter().any(|form| probe::holds(form));

            let entry = passkey_entry("Site", "example.org", &testing::pem(&der, Armour::Lines));
            let databases = Databases::with_entries_for_test(vec![entry]);
            let open = databases.open("personal").expect("unlocked");
            let passkey = answering(&open, "example.org", &[]).remove(0);

            // The same reading and signing without the clearing may leave a
            // key, depending on the build.
            probe::blank();
            unwiped_sign(&open, &passkey);
            unwiped_keys_seen += usize::from(found_on_stack());

            probe::blank();
            Assertion::sign(&open, &passkey, &HASH).expect("signs");
            assert!(!found_on_stack(), "a signature");

            probe::blank();
            assert_eq!(answering(&open, "example.org", &[]).len(), 1);
            assert!(!found_on_stack(), "a request for the site's passkeys");

            probe::blank();
            assert_eq!(crate::passkeys::scan(&open).found.len(), 1);
            assert!(!found_on_stack(), "the scan");
        }
        assert!(unwiped_keys_seen > 0, "the probe finds an unwiped key");
    }

    /// `Assertion::sign` without the clearing.
    #[inline(never)]
    fn unwiped_sign(open: &Open<'_>, passkey: &Passkey) {
        let key = find::private_key(&open.entry(passkey.entry).expect("entry")).expect("key");
        Assertion::signed(passkey, &key, &HASH).expect("signs");
    }

    #[test]
    fn a_passkey_whose_entry_is_gone_does_not_sign() {
        let databases = Databases::with_entries_for_test(vec![passkey_entry(
            "Site",
            "example.org",
            &testing::pem(&testing::es256_der(), Armour::Lines),
        )]);
        let open = databases.open("personal").expect("unlocked");

        // A passkey of an entry this database doesn't hold.
        assert!(Assertion::sign(&open, &passkey(true, true), &HASH).is_none());
    }

    #[test]
    fn debug_shows_lengths_and_nothing_the_assertion_holds() {
        let assertion = Assertion {
            credential_id: Zeroizing::new(b"CREDENTIAL-ID".to_vec()),
            authenticator_data: vec![0; 37],
            signature: b"SIGNATURE".to_vec(),
            user_handle: Zeroizing::new(b"USER-HANDLE".to_vec()),
        };

        let shown = format!("{assertion:?}");

        for content in ["CREDENTIAL-ID", "SIGNATURE", "USER-HANDLE"] {
            assert!(!shown.contains(content), "{shown}");
        }
        assert!(shown.contains("37"), "{shown}");
    }
}
