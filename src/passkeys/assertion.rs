//! What an authenticator answers a sign-in with: [`Assertion`], the
//! credential's id, the authenticator data, the signature and the user's
//! handle, as WebAuthn's `authenticatorGetAssertion` gives them.

use std::fmt;

use sha2::{Digest, Sha256};

use super::Passkey;
use super::find;
use super::key::PrivateKey;
use crate::databases::Open;

/// The authenticator data's flags (WebAuthn § 6.1): the user is present, the
/// user is verified, and the credential can be backed up and is.
const USER_PRESENT: u8 = 1 << 0;
const USER_VERIFIED: u8 = 1 << 2;
const BACKUP_ELIGIBLE: u8 = 1 << 3;
const BACKED_UP: u8 = 1 << 4;

/// What a passkey answers a sign-in with.
pub struct Assertion {
    /// The passkey's credential id.
    pub credential_id: Vec<u8>,
    /// 37 bytes: the SHA-256 of the site's id, the flags, and a signature
    /// counter of 0.
    pub authenticator_data: Vec<u8>,
    /// Over the authenticator data and the hash of the client data.
    pub signature: Vec<u8>,
    /// The user handle the site gave the account.
    pub user_handle: Vec<u8>,
}

/// Shows how long each part is, and nothing of what it holds: a credential id
/// and a user handle are vault content a test failure or a log line must not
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
    /// basis is the unlocked database and the approval the caller has. The
    /// backup flags are the passkey's own. The signature counter is 0, as the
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
        let key = find::private_key(&open.entry(passkey.entry)?)?;
        Assertion::signed(passkey, &key, client_data_hash)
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
            credential_id: passkey.credential_id.to_vec(),
            signature: key.sign(&signed)?,
            authenticator_data,
            user_handle: passkey.user_handle.to_vec(),
        })
    }
}

/// The 37 bytes of authenticator data for a sign-in with `passkey`: the
/// SHA-256 of its site's id, the flags, and a counter of 0.
fn authenticator_data(passkey: &Passkey) -> Vec<u8> {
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
    use p256::pkcs8::DecodePrivateKey as _;
    use signature::Verifier as _;
    use zeroize::Zeroizing;

    use super::*;
    use crate::databases::Databases;
    use crate::passkeys::testing::{self, Armour, CREDENTIAL_ID, USER_HANDLE, passkey_entry};
    use crate::passkeys::{answering, key};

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

    /// The five answers of one sign-in are the passkey's, and the signature
    /// verifies with the key's public half, for each algorithm.
    #[test]
    fn an_es256_assertion_verifies_with_the_public_key() {
        let der = testing::es256_der();
        let assertion =
            Assertion::signed(&passkey(true, true), &key_of(&der), &HASH).expect("signs");

        assert_eq!(assertion.credential_id, CREDENTIAL_ID);
        assert_eq!(assertion.user_handle, USER_HANDLE);
        assert_eq!(assertion.authenticator_data.len(), 37);
        let public = p256::ecdsa::VerifyingKey::from(
            p256::ecdsa::SigningKey::from_pkcs8_der(&der).expect("a key"),
        );
        let signature = p256::ecdsa::Signature::from_der(&assertion.signature)
            .expect("the signature is ASN.1 DER");
        public
            .verify(&signed_bytes(&assertion), &signature)
            .expect("verifies");
    }

    #[test]
    fn an_eddsa_assertion_verifies_with_the_public_key() {
        use ed25519_dalek::pkcs8::DecodePrivateKey as _;

        let der = testing::eddsa_der();
        let assertion =
            Assertion::signed(&passkey(true, false), &key_of(&der), &HASH).expect("signs");

        assert_eq!(assertion.signature.len(), 64);
        let public = ed25519_dalek::SigningKey::from_pkcs8_der(&der)
            .expect("a key")
            .verifying_key();
        let signature = ed25519_dalek::Signature::from_slice(&assertion.signature)
            .expect("the signature is the raw 64 bytes");
        public
            .verify(&signed_bytes(&assertion), &signature)
            .expect("verifies");
    }

    #[test]
    fn an_rs256_assertion_verifies_with_the_public_key() {
        let der = testing::rs256_der();
        let assertion =
            Assertion::signed(&passkey(false, false), &key_of(&der), &HASH).expect("signs");

        assert_eq!(assertion.signature.len(), 256);
        let private =
            <rsa::PrivateKey as rsa::pkcs8::DecodePrivateKey>::from_pkcs8_der(&der).expect("a key");
        let public = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(private.to_public_key());
        let signature = rsa::pkcs1v15::Signature::try_from(assertion.signature.as_slice())
            .expect("a PKCS#1 v1.5 signature");
        public
            .verify(&signed_bytes(&assertion), &signature)
            .expect("verifies");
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

            assert_eq!(assertion.credential_id, CREDENTIAL_ID);
            assert_eq!(assertion.user_handle, USER_HANDLE);
            assert_eq!(assertion.authenticator_data[32], 0b0000_1101);
            assert_eq!(
                assertion.authenticator_data[..32],
                Sha256::digest(b"example.org")[..]
            );
        }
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
            credential_id: b"CREDENTIAL-ID".to_vec(),
            authenticator_data: vec![0; 37],
            signature: b"SIGNATURE".to_vec(),
            user_handle: b"USER-HANDLE".to_vec(),
        };

        let shown = format!("{assertion:?}");

        for content in ["CREDENTIAL-ID", "SIGNATURE", "USER-HANDLE"] {
            assert!(!shown.contains(content), "{shown}");
        }
        assert!(shown.contains("37"), "{shown}");
    }
}
