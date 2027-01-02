//! Quick unlock's Keystore enclave (`docs/android.md` § 5.2): the
//! [`Enclave`] the core's `password_cache` seals to, over the [`Keystore`]
//! Kotlin implements, and the record a sealed password leaves in the app's
//! storage.
//!
//! The password never goes to Kotlin. Rust encrypts it with a new AES-GCM key;
//! Kotlin wraps that key with the public half of the database's key pair
//! (RSA-OAEP) and, on a recall, unwraps it in the biometric dialog, with the
//! private half that never leaves the phone's secure hardware. Rust decrypts
//! the password with the key that comes back.
//!
//! The record outlasts the process and not the boot it was made in
//! ([`Records`]).

mod records;
mod sealed;
#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;
mod turn;
mod verdict;

use std::collections::HashSet;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use kpa_core::clock::Moment;
use kpa_core::password_cache::{Enclave, PasswordCache, Sealed};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub(crate) use self::records::Records;
use self::records::StoredSeal;
use self::sealed::SealedRecord;
pub(crate) use self::turn::{DIALOG_TIMEOUT, DialogTurn};

/// What Kotlin does for quick unlock: Android Keystore and the biometric
/// dialog. Each database has a key pair, named by an alias Rust gives.
#[uniffi::export(with_foreign)]
pub trait Keystore: Send + Sync {
    /// Makes the database's key pair, in StrongBox where the phone has it,
    /// and replaces one that is there. The private half opens only after a
    /// strong biometric, once for each use, and is invalidated by a new
    /// enrolment.
    fn create_key(&self, alias: String) -> Result<(), KeystoreError>;

    /// Deletes the key pair. Nothing if there is none.
    fn delete_key(&self, alias: String);

    /// Wraps `key` with the public half: no biometric. It makes the pair
    /// again first if Android invalidated it.
    fn wrap(&self, alias: String, key: Vec<u8>) -> Result<Vec<u8>, KeystoreError>;

    /// Shows the biometric dialog, saying `reason`, and returns once it has
    /// ended with what it came to. Runs in the thread of the unlock.
    fn unwrap_in_dialog(
        &self,
        alias: String,
        wrapped: Vec<u8>,
        reason: String,
    ) -> Result<DialogEnd, KeystoreError>;

    /// Ends the dialog that is up, if any: `unwrap_in_dialog` returns
    /// [`DialogEnd::Closed`]. Runs in a thread of its own.
    fn close_dialog(&self);
}

/// Why Keystore can't make, or use, a key pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Error, thiserror::Error)]
pub enum KeystoreError {
    /// No strong biometric is enrolled, or the phone has no secure lock
    /// screen: a key that needs one can't be made.
    #[error("no strong biometric is enrolled")]
    NoBiometric,
    #[error("Keystore failed")]
    Failed,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for KeystoreError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> KeystoreError {
        KeystoreError::Failed
    }
}

/// How the biometric dialog ended, as Kotlin saw it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DialogEnd {
    /// A strong biometric matched and the key opened: the AES key.
    Unwrapped { key: Vec<u8> },
    /// `BiometricPrompt` ended with `onAuthenticationError(code)`.
    /// `onAuthenticationFailed` is no end: the dialog asks again.
    Error { code: i32 },
    /// The private key was invalidated (`KeyPermanentlyInvalidatedException`)
    /// or is gone.
    KeyInvalidated,
    /// The biometric matched and the key failed to decrypt.
    DecryptFailed,
    /// [`Keystore::close_dialog`] ended it.
    Closed,
}

/// The alias of `db`'s key pair, and the name of its record.
fn alias_of(db: &str) -> String {
    let digest = Sha256::digest(db.as_bytes());
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("kpa.quick_unlock.{hex}")
}

/// What the AES-GCM tag adds to a ciphertext.
const TAG_BYTES: usize = 16;

/// Seals to Keystore and keeps what it seals in the app's storage.
#[derive(Clone)]
pub(crate) struct KeystoreEnclave {
    keystore: Arc<dyn Keystore>,
    records: Arc<Records>,
}

impl KeystoreEnclave {
    pub(crate) fn new(keystore: Arc<dyn Keystore>, records: Arc<Records>) -> KeystoreEnclave {
        KeystoreEnclave { keystore, records }
    }

    /// Makes `db`'s key pair, in place of one there is, for the quick unlock
    /// that is being turned on.
    pub(crate) fn enable(&self, db: &str) -> Result<(), KeystoreError> {
        let alias = alias_of(db);
        self.records.remove(&alias);
        self.keystore.create_key(alias)
    }

    /// Deletes `db`'s key pair and its record, for a quick unlock that is
    /// turned off or whose database is gone.
    pub(crate) fn disable(&self, db: &str) {
        let alias = alias_of(db);
        self.records.remove(&alias);
        self.keystore.delete_key(alias);
    }

    /// Hands the cache the passwords an earlier process of this boot sealed
    /// for the databases `names`, which set a TTL; deletes every other
    /// record.
    pub(crate) fn seed<'a>(&self, cache: &PasswordCache, names: impl Iterator<Item = &'a str>) {
        let mut kept = HashSet::new();
        for name in names {
            let alias = alias_of(name);
            let Some(record) = self.records.take_current(&alias) else {
                continue;
            };
            let sealed_at = Moment::from_reading(Duration::from_millis(record.sealed_at_millis));
            let sealed = Box::new(SealedRecord {
                enclave: self.clone(),
                alias: alias.clone(),
                record,
            });
            // A record the cache doesn't take is dropped here, and deletes itself.
            if cache.seed(name, sealed, sealed_at) {
                kept.insert(alias);
            }
        }
        self.records.sweep(&kept);
    }
}

fn failure(err: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("{err:?}"))
}

fn encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn decode(text: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text).ok()
}

impl Enclave for KeystoreEnclave {
    fn seal(&self, db: &str, password: &Zeroizing<String>) -> io::Result<Box<dyn Sealed>> {
        let alias = alias_of(db);
        let mut key = Zeroizing::new([0u8; 32]);
        let mut nonce = [0u8; 12];
        let mut id = [0u8; 16];
        getrandom::fill(&mut *key).map_err(failure)?;
        getrandom::fill(&mut nonce).map_err(failure)?;
        getrandom::fill(&mut id).map_err(failure)?;

        let cipher = Aes256Gcm::new_from_slice(&*key).map_err(failure)?;
        // Room for the tag, so that the password's copy is encrypted where it
        // is and never moved to a larger allocation that is freed unwiped.
        let mut buffer = Zeroizing::new(Vec::with_capacity(password.len() + TAG_BYTES));
        buffer.extend_from_slice(password.as_bytes());
        cipher
            .encrypt_in_place(&Nonce::from(nonce), alias.as_bytes(), &mut *buffer)
            .map_err(failure)?;

        // The AES key is the one secret of the record that crosses to Kotlin:
        // the copy Kotlin receives is wiped there, and UniFFI's buffer is not.
        let wrapped = self
            .keystore
            .wrap(alias.clone(), key.to_vec())
            .map_err(failure)?;
        let sealed_at = Moment::now();
        let record = StoredSeal {
            id: encode(&id),
            boot: self.records.boot(),
            sealed_at_millis: u64::try_from(sealed_at.reading().as_millis()).unwrap_or(u64::MAX),
            wrapped_key: encode(&wrapped),
            nonce: encode(&nonce),
            ciphertext: encode(&buffer),
        };
        self.records.save(&alias, &record)?;
        Ok(Box::new(SealedRecord {
            enclave: self.clone(),
            alias,
            record,
        }))
    }
}
