//! Turning a served key into a signature: decoding the request's key blob,
//! reading the private key at its first use (`docs/ssh-agent.md` § 6.4),
//! and signing with the algorithm the request asked for (§ 6.5).

use std::collections::hash_map::Entry;

use ssh_key::encoding::{Decode, Decoder, Encode};
use ssh_key::public::KeyData;
use ssh_key::{Fingerprint, HashAlg, PrivateKey};

use super::hold::Hold;
use super::sign::Refused;
use crate::frontends::ssh_agent::wire::SignFlags;
use crate::ssh::keys;
use crate::ssh::wiped::WipedBox;
use kpa_core::stack_wipe;

/// Decodes a raw public-key blob off the wire (`SIGN_REQUEST`'s
/// `key_blob`), refusing trailing bytes.
pub(super) fn key_data_from_blob(blob: &[u8]) -> ssh_key::Result<KeyData> {
    let mut decoder = Decoder::from_bytes(blob)?;
    let key_data = KeyData::decode(&mut decoder)?;
    decoder.ensure_finished()?;
    Ok(key_data)
}

/// Whether `key` can sign a request with `flags` at all: an RSA key only
/// signs with SHA-2 (`docs/ssh-agent.md` § 6.5), so a request for SHA-1
/// `ssh-rsa` is refused before anyone is asked about it.
pub(super) fn supported(key: &KeyData, flags: SignFlags) -> bool {
    !matches!(key, KeyData::Rsa(_)) || rsa_hash(flags).is_some()
}

/// Signs `data` with the key the held database serves under `fingerprint`,
/// reading it from the database first if this is its first signature since
/// unlock and keeping it in the state until lock. Whether the request may be
/// signed at all is not asked here.
///
/// The key is found in the hold's own scan: only that one knows the entry it
/// came from. Refused as [`Refused::Locked`] for a locked database,
/// [`Refused::NotServed`] for a key its scan didn't find, and
/// [`Refused::SigningFailed`] if the key's attachment is gone or doesn't
/// parse, or the signature fails.
pub(super) fn sign(
    hold: &mut Hold<'_>,
    fingerprint: Fingerprint,
    data: &[u8],
    flags: SignFlags,
) -> Result<Vec<u8>, Refused> {
    // The decode and the signature leave the key on this thread's stack:
    // cleared before this returns, so no later call carries it to the heap
    // (`docs/ssh-agent.md` § 6.4).
    stack_wipe::clearing(|| {
        let entry_uuid = hold.served(fingerprint)?.entry_uuid;
        let (open, scanned) = hold.unlocked_mut().ok_or(Refused::Locked)?;
        let private_key = match scanned.private_keys.entry(fingerprint) {
            Entry::Occupied(cached) => cached.into_mut(),
            Entry::Vacant(vacant) => vacant.insert(WipedBox::new(
                keys::read_private_key(open, entry_uuid, fingerprint)
                    .ok_or(Refused::SigningFailed)?,
            )),
        };
        sign_with(private_key, data, flags).ok_or(Refused::SigningFailed)
    })
}

/// The hash an RSA signature uses: `rsa-sha2-512` or `rsa-sha2-256`,
/// whichever `flags` asks for, and `None` for a request asking for neither
/// (SHA-1 `ssh-rsa`).
fn rsa_hash(flags: SignFlags) -> Option<HashAlg> {
    if flags.rsa_sha2_512() {
        Some(HashAlg::Sha512)
    } else if flags.rsa_sha2_256() {
        Some(HashAlg::Sha256)
    } else {
        None
    }
}

/// The raw signature bytes `SIGN_RESPONSE` carries. An RSA key signs with
/// the SHA-2 algorithm `flags` asks for, and refuses SHA-1
/// ([`rsa_hash`]). Any other key signs with its own algorithm.
fn sign_with(key: &PrivateKey, data: &[u8], flags: SignFlags) -> Option<Vec<u8>> {
    use signature::Signer;

    let signature = match key.key_data() {
        ssh_key::private::KeypairData::Rsa(rsa) => {
            (rsa, Some(rsa_hash(flags)?)).try_sign(data).ok()?
        }
        _ => key.try_sign(data).ok()?,
    };
    signature.encode_vec().ok()
}

#[cfg(test)]
mod tests {
    use kpa_core::lock_cause::LockCause;
    use ssh_key::{Algorithm, Signature};
    use uuid::Uuid;

    use super::*;
    use crate::config::Confirm;
    use crate::frontends::ssh_agent::testing::Fixture;
    use crate::ssh::testing::{RSA_3072, test_key, test_key_of};
    use kpa_core::stack_wipe::probe;

    fn fingerprint(key: &PrivateKey) -> Fingerprint {
        key.public_key().fingerprint(HashAlg::Sha256)
    }

    /// Signs as the sign flow does, in one hold of `personal`.
    fn sign_in(fx: &Fixture, fingerprint: Fingerprint, flags: u32) -> Result<Vec<u8>, Refused> {
        let mut hold = fx.agent.hold("personal")?;
        sign(&mut hold, fingerprint, b"data", SignFlags::new(flags))
    }

    #[test]
    fn a_signature_verifies_and_the_key_is_kept_for_the_next() {
        let key = test_key(1);
        let fx = Fixture::unlocked(&key, Confirm::Never);

        let raw = sign_in(&fx, fingerprint(&key), 0).expect("signs");
        let signature = Signature::try_from(raw.as_slice()).expect("signature decodes");
        signature::Verifier::verify(key.public_key(), b"data", &signature).expect("verifies");
        assert!(
            fx.state.inner().scanned["personal"]
                .private_keys
                .contains_key(&fingerprint(&key))
        );
    }

    /// An RSA key signs with the SHA-2 algorithm the request asks for, and
    /// refuses a request for neither (SHA-1 `ssh-rsa`).
    #[test]
    fn an_rsa_key_signs_with_sha2_only() {
        let key = PrivateKey::from_openssh(RSA_3072).expect("test vector");
        let fx = Fixture::unlocked(&key, Confirm::Never);

        assert!(!supported(key.public_key().key_data(), SignFlags::new(0)));
        assert!(matches!(
            sign_in(&fx, fingerprint(&key), 0),
            Err(Refused::SigningFailed)
        ));
        for (flags, hash) in [(2, HashAlg::Sha256), (4, HashAlg::Sha512)] {
            assert!(supported(
                key.public_key().key_data(),
                SignFlags::new(flags)
            ));
            let raw = sign_in(&fx, fingerprint(&key), flags).expect("signs");
            let signature = Signature::try_from(raw.as_slice()).expect("signature decodes");
            assert_eq!(signature.algorithm(), Algorithm::Rsa { hash: Some(hash) });
            signature::Verifier::verify(key.public_key(), b"data", &signature).expect("verifies");
        }
    }

    #[test]
    fn any_other_key_signs_whatever_the_flags() {
        assert!(supported(
            test_key(1).public_key().key_data(),
            SignFlags::new(0)
        ));
    }

    #[test]
    fn a_key_whose_entry_is_gone_does_not_sign() {
        let key = test_key(1);
        let fx = Fixture::unlocked(&key, Confirm::Never);
        fx.state
            .inner()
            .scanned
            .get_mut("personal")
            .expect("scanned")
            .served[0]
            .entry_uuid = Uuid::new_v4();

        assert!(matches!(
            sign_in(&fx, fingerprint(&key), 0),
            Err(Refused::SigningFailed)
        ));
    }

    /// Only a key the hold's own scan found signs, and only while its
    /// database is unlocked.
    #[test]
    fn a_key_outside_the_scan_or_a_locked_database_does_not_sign() {
        let key = test_key(1);
        let fx = Fixture::unlocked(&key, Confirm::Never);
        assert!(matches!(
            sign_in(&fx, fingerprint(&test_key(2)), 0),
            Err(Refused::NotServed)
        ));

        let locked = Fixture::locked(&key, Confirm::Never);
        assert!(matches!(
            sign_in(&locked, fingerprint(&key), 0),
            Err(Refused::Locked)
        ));
    }

    /// The state keeps the private keys boxed, so growing the map (it
    /// rehashes at the fourth and eighth key) moves pointers and never a
    /// key's inline seed. A lock drops them all.
    #[test]
    fn more_keys_than_the_map_first_holds_are_kept_boxed_until_lock() {
        use std::collections::HashMap;
        use std::sync::Arc;
        use std::time::{Duration, Instant, SystemTime};

        use crate::config::DatabaseConfigs;
        use crate::frontends::ssh_agent::agent::SshState;
        use crate::ssh::testing::{database, key_entry, settings_of};
        use kpa_core::databases::Databases;

        const IDLE: Duration = Duration::from_secs(3600);
        let keys: Vec<PrivateKey> = (1..=9).map(test_key).collect();
        let configs = vec![database("personal", vec![])];
        let mut databases = Databases::for_test(settings_of(&configs), IDLE);
        let state = Arc::new(SshState::new(None, IDLE, DatabaseConfigs::new(configs)));
        databases.observe(state.clone());
        databases.install_for_test(
            "personal",
            keys.iter().map(|key| key_entry("github", key)).collect(),
        );

        let mut hold = state
            .hold(&databases, "personal", Instant::now(), SystemTime::now())
            .expect("a configured database");
        for key in &keys {
            let raw = sign(&mut hold, fingerprint(key), b"data", SignFlags::new(0)).expect("signs");
            let signature = Signature::try_from(raw.as_slice()).expect("signature decodes");
            signature::Verifier::verify(key.public_key(), b"data", &signature).expect("verifies");
        }
        let (_, scanned) = hold.unlocked().expect("unlocked");
        let kept: &HashMap<Fingerprint, WipedBox<PrivateKey>> = &scanned.private_keys;
        assert_eq!(kept.len(), keys.len());
        drop(hold);

        databases
            .lock("personal", LockCause::UserRequest)
            .expect("locks");
        assert!(state.inner().scanned.is_empty());
    }

    /// What the key's secret looks like on a stack: its first bytes as they
    /// are written, and as the integer's low-order limbs of a bignum.
    fn secret_forms(key: &PrivateKey) -> Vec<Vec<u8>> {
        use ssh_key::private::{EcdsaKeypair, KeypairData};
        let secret: Vec<u8> = match key.key_data() {
            KeypairData::Ed25519(pair) => pair.private.to_bytes().to_vec(),
            KeypairData::Ecdsa(EcdsaKeypair::NistP256 { private, .. }) => {
                private.as_slice().to_vec()
            }
            KeypairData::Rsa(pair) => pair.private().d().as_bytes().to_vec(),
            _ => unreachable!("a key of another kind"),
        };
        let first = secret[..24].to_vec();
        let mut low_limbs = secret[secret.len() - 24..].to_vec();
        low_limbs.reverse();
        vec![first, low_limbs]
    }

    fn on_the_stack(forms: &[Vec<u8>]) -> bool {
        forms.iter().any(|form| probe::holds(form))
    }

    /// The decode and the signing as `sign` does them, without clearing what
    /// they leave: shows that the probe sees a key, and that these keys leave
    /// one.
    #[inline(never)]
    fn sign_leaving_the_stack(fx: &Fixture, fingerprint: Fingerprint, flags: SignFlags) {
        let mut hold = fx.agent.hold("personal").expect("held");
        let entry_uuid = hold.served(fingerprint).expect("served").entry_uuid;
        let (open, _) = hold.unlocked_mut().expect("unlocked");
        let key = keys::read_private_key(open, entry_uuid, fingerprint).expect("reads");
        sign_with(&key, b"data", flags).expect("signs");
    }

    /// Neither the decode at a key's first signature nor a signature leaves
    /// a copy of the key on the thread's stack (`stack_wipe`).
    #[test]
    fn no_copy_of_a_key_is_left_on_the_stack_after_signing() {
        let keys = [
            (test_key(1), 0, true),
            (
                test_key_of(
                    2,
                    Algorithm::Ecdsa {
                        curve: ssh_key::EcdsaCurve::NistP256,
                    },
                ),
                0,
                true,
            ),
            // `rsa` keeps an RSA key's integers on the heap, where the probe
            // doesn't look: it has no key to find unwiped.
            (
                PrivateKey::from_openssh(RSA_3072).expect("test vector"),
                4,
                false,
            ),
        ];
        for (key, flags, leaves_a_copy) in keys {
            let forms = secret_forms(&key);
            let fx = Fixture::unlocked(&key, Confirm::Never);
            let name = key.algorithm();

            probe::blank();
            sign_leaving_the_stack(&fx, fingerprint(&key), SignFlags::new(flags));
            assert_eq!(
                on_the_stack(&forms),
                leaves_a_copy,
                "{name}: the probe finds an unwiped key"
            );

            probe::blank();
            sign_in(&fx, fingerprint(&key), flags).expect("the first signature reads the key");
            assert!(!on_the_stack(&forms), "{name}: the first signature");
            sign_in(&fx, fingerprint(&key), flags).expect("the second uses the kept key");
            assert!(!on_the_stack(&forms), "{name}: the second signature");
        }
    }

    #[test]
    fn a_blob_with_trailing_bytes_is_refused() {
        let mut blob = test_key(1).public_key().to_bytes().expect("key encodes");
        assert!(key_data_from_blob(&blob).is_ok());
        blob.push(0);
        assert!(key_data_from_blob(&blob).is_err());
    }
}
