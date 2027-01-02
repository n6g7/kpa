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

use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use kpa_core::cancel::CancelToken;
use kpa_core::clock::Moment;
use kpa_core::log;
use kpa_core::password_cache::{Enclave, Opened, PasswordCache, Sealed, TouchIdSheetTurn, Verdict};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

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

/// `BiometricPrompt`'s error codes that mean something here.
mod code {
    pub const HW_UNAVAILABLE: i32 = 1;
    pub const TIMEOUT: i32 = 3;
    pub const CANCELED: i32 = 5;
    pub const LOCKOUT: i32 = 7;
    pub const LOCKOUT_PERMANENT: i32 = 9;
    pub const USER_CANCELED: i32 = 10;
    pub const NO_BIOMETRICS: i32 = 11;
    pub const HW_NOT_PRESENT: i32 = 12;
    pub const NEGATIVE_BUTTON: i32 = 13;
}

/// What a way the dialog ended comes to for the policy. `NoMatch` is never
/// the answer: the dialog asks again on a finger that doesn't match, and
/// Android's lockout bounds the tries.
pub(crate) fn verdict_of(end: &DialogEnd) -> Verdict {
    match end {
        DialogEnd::Unwrapped { .. } => Verdict::Opened,
        DialogEnd::Closed => Verdict::Interrupted,
        DialogEnd::KeyInvalidated | DialogEnd::DecryptFailed => Verdict::Unusable,
        DialogEnd::Error { code } => match *code {
            code::USER_CANCELED | code::NEGATIVE_BUTTON => Verdict::Cancelled,
            code::LOCKOUT
            | code::LOCKOUT_PERMANENT
            | code::NO_BIOMETRICS
            | code::HW_NOT_PRESENT
            | code::HW_UNAVAILABLE
            | code::CANCELED
            | code::TIMEOUT => Verdict::Unavailable,
            _ => Verdict::Unusable,
        },
    }
}

/// The alias of `db`'s key pair, and the name of its record.
pub(crate) fn alias_of(db: &str) -> String {
    let digest = Sha256::digest(db.as_bytes());
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("kpa.quick_unlock.{hex}")
}

/// One sealed password as the app's storage holds it.
#[derive(Serialize, Deserialize)]
struct Record {
    /// Tells this record from another of the same database: a seal that
    /// replaced it leaves no claim to delete the new one.
    id: String,
    /// The boot it was sealed in (Android's boot count).
    boot: i64,
    /// [`Moment::reading`] of the seal, in milliseconds.
    sealed_at_millis: u64,
    /// The AES key, wrapped with the database's public key.
    wrapped_key: String,
    nonce: String,
    ciphertext: String,
}

/// The records in the app's no-backup storage, one file for each database.
pub(crate) struct Records {
    dir: PathBuf,
    boot: i64,
    // Saves and deletes one at a time: a delete that checks a record's id
    // can't delete what a save has just put there.
    lock: Mutex<()>,
}

impl Records {
    /// `storage` is the app's private directory that backups leave out;
    /// `boot` is the boot count now.
    pub(crate) fn new(storage: &Path, boot: i64) -> Records {
        Records {
            dir: storage.join("quick-unlock"),
            boot,
            lock: Mutex::new(()),
        }
    }

    fn path(&self, alias: &str) -> PathBuf {
        self.dir.join(format!("{alias}.json"))
    }

    fn save(&self, alias: &str, record: &Record) -> io::Result<()> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        fs::create_dir_all(&self.dir)?;
        let json = serde_json::to_vec(record).map_err(io::Error::other)?;
        let temporary = self.path(alias).with_extension("json.new");
        let mut file = fs::File::create(&temporary)?;
        file.write_all(&json)?;
        file.sync_all()?;
        fs::rename(&temporary, self.path(alias))
    }

    /// Deletes the record of `alias` if it is the one with `id`.
    fn remove_if(&self, alias: &str, id: &str) {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if read(&self.path(alias)).is_some_and(|record| record.id == id) {
            let _ = fs::remove_file(self.path(alias));
        }
    }

    /// The record of `alias`, if it was sealed in this boot. One from another
    /// boot, or that can't be read, is deleted unread.
    fn take_current(&self, alias: &str) -> Option<Record> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.path(alias);
        let record = read(&path).filter(|record| record.boot == self.boot);
        if record.is_none() {
            let _ = fs::remove_file(&path);
        }
        record
    }

    /// Deletes every record but those of `kept` (aliases).
    fn sweep(&self, kept: &HashSet<String>) {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let keep = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .is_some_and(|stem| kept.contains(stem))
                && path.extension().is_some_and(|ext| ext == "json");
            if !keep {
                let _ = fs::remove_file(path);
            }
        }
    }
}

/// A record is a few hundred bytes: what is larger is not one.
const MAX_RECORD_BYTES: u64 = 16 * 1024;

fn read(path: &Path) -> Option<Record> {
    use std::io::Read;
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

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
        let mut buffer = Zeroizing::new(password.as_bytes().to_vec());
        cipher
            .encrypt_in_place(&Nonce::from(nonce), alias.as_bytes(), &mut *buffer)
            .map_err(failure)?;

        let wrapped = self
            .keystore
            .wrap(alias.clone(), key.to_vec())
            .map_err(failure)?;
        let sealed_at = Moment::now();
        let record = Record {
            id: encode(&id),
            boot: self.records.boot,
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

/// A sealed password: its record, which is the ciphertext and the wrapped key.
struct SealedRecord {
    enclave: KeystoreEnclave,
    alias: String,
    record: Record,
}

impl Drop for SealedRecord {
    /// A sealed password the cache lets go of is discarded: its record goes
    /// too. The process ending runs no drop, which is how a record outlasts
    /// it.
    fn drop(&mut self) {
        self.enclave.records.remove_if(&self.alias, &self.record.id);
    }
}

impl SealedRecord {
    /// The password, from the AES key the dialog gave.
    fn decrypt(&self, key: &[u8]) -> Option<Zeroizing<String>> {
        let cipher = Aes256Gcm::new_from_slice(key).ok()?;
        let nonce: [u8; 12] = decode(&self.record.nonce)?.try_into().ok()?;
        let mut buffer = Zeroizing::new(decode(&self.record.ciphertext)?);
        cipher
            .decrypt_in_place(&Nonce::from(nonce), self.alias.as_bytes(), &mut *buffer)
            .ok()?;
        String::from_utf8(std::mem::take(&mut *buffer))
            .ok()
            .map(Zeroizing::new)
    }
}

/// What ended the dialog from our side.
const BY_NOBODY: u8 = 0;
const BY_CANCEL: u8 = 1;
const BY_DEADLINE: u8 = 2;

impl Sealed for SealedRecord {
    fn open(
        &mut self,
        reason: &str,
        until: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<Opened> {
        let ended = |verdict| Opened {
            verdict,
            password: None,
            usable: false,
        };
        let Some(cancelled) = cancel.watch()? else {
            return Ok(ended(Verdict::Interrupted));
        };
        let Some(wrapped) = decode(&self.record.wrapped_key) else {
            return Ok(ended(Verdict::Unusable));
        };
        let (done, done_read) = UnixStream::pair()?;
        let by = AtomicU8::new(BY_NOBODY);
        let keystore = &self.enclave.keystore;
        let end = thread::scope(|scope| {
            scope.spawn(|| {
                let closing = wait(&cancelled, &done_read, until);
                if closing != BY_NOBODY {
                    by.store(closing, Ordering::SeqCst);
                    keystore.close_dialog();
                }
            });
            let end = keystore.unwrap_in_dialog(self.alias.clone(), wrapped, reason.to_string());
            // The end of the stream is what says the dialog is over.
            drop(done);
            end
        });
        // A lock or the deadline wins over what the dialog came to at the
        // same moment, as on the desktop.
        match by.load(Ordering::SeqCst) {
            BY_CANCEL => return Ok(ended(Verdict::Interrupted)),
            BY_DEADLINE => return Ok(ended(Verdict::TimedOut)),
            _ => {}
        }
        let end = match end {
            Ok(end) => end,
            Err(err) => {
                log::warn(format_args!("quick unlock's dialog failed: {err}"));
                return Ok(ended(Verdict::Unusable));
            }
        };
        let verdict = verdict_of(&end);
        let mut password = None;
        if let DialogEnd::Unwrapped { mut key } = end {
            password = self.decrypt(&key);
            key.zeroize();
            if password.is_none() {
                return Ok(ended(Verdict::Unusable));
            }
        }
        Ok(Opened {
            verdict,
            password,
            // The key pair opens again for the next biometric: nothing is
            // sealed anew. What can't open it again is discarded.
            usable: matches!(
                verdict,
                Verdict::Opened | Verdict::Cancelled | Verdict::Unavailable
            ),
        })
    }
}

/// Waits until `cancelled` is readable (a lock), `done` is (the dialog
/// ended) or `until` comes: which of them, as [`BY_NOBODY`] for the dialog.
fn wait(cancelled: &UnixStream, done: &UnixStream, until: Option<Instant>) -> u8 {
    loop {
        let timeout = until.map(|until| {
            let left = until.saturating_duration_since(Instant::now());
            Timespec {
                tv_sec: left.as_secs() as _,
                tv_nsec: left.subsec_nanos() as _,
            }
        });
        if until.is_some_and(|until| Instant::now() >= until) {
            return BY_DEADLINE;
        }
        let mut fds = [
            PollFd::new(cancelled, PollFlags::IN),
            PollFd::new(done, PollFlags::IN),
        ];
        match poll(&mut fds, timeout.as_ref()) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return BY_NOBODY,
        }
        // The dialog's own end wins over a lock that comes after it.
        if !fds[1].revents().is_empty() {
            return BY_NOBODY;
        }
        if !fds[0].revents().is_empty() {
            return BY_CANCEL;
        }
    }
}

/// The dialog's place among what else is on screen is Android's: one
/// biometric dialog at a time. What the dialog says is `reason` with nothing
/// in it that draws or moves.
pub(crate) struct DialogTurn;

impl TouchIdSheetTurn for DialogTurn {
    fn in_turn(
        &self,
        cancel: &CancelToken,
        show: &mut dyn FnMut() -> io::Result<Opened>,
    ) -> io::Result<Option<Opened>> {
        if cancel.is_cancelled() {
            return Ok(None);
        }
        show().map(Some)
    }

    fn sanitize(&self, reason: &str) -> String {
        reason
            .chars()
            .map(|c| {
                if c.is_control() || c == '\u{202e}' {
                    ' '
                } else {
                    c
                }
            })
            .take(120)
            .collect()
    }
}

/// How long the dialog may stay up.
pub(crate) const DIALOG_TIMEOUT: Duration = Duration::from_secs(120);

#[cfg(test)]
pub(crate) mod testing {
    use std::collections::VecDeque;
    use std::sync::Condvar;

    use super::*;

    /// What the next dialog does.
    #[derive(Clone)]
    pub(crate) enum Dialog {
        /// A strong biometric matches.
        Match,
        /// It ends as `DialogEnd`.
        Ends(DialogEnd),
        /// It stays up until `close_dialog`.
        UntilClosed,
    }

    #[derive(Default)]
    struct State {
        keys: HashSet<String>,
        script: VecDeque<Dialog>,
        reasons: Vec<String>,
        closed: bool,
        /// Whether `create_key` is refused.
        no_biometric: bool,
    }

    /// A Keystore that wraps by reversing, and dialogs a test scripts.
    #[derive(Clone, Default)]
    pub(crate) struct FakeKeystore {
        state: Arc<(Mutex<State>, Condvar)>,
    }

    impl FakeKeystore {
        fn lock(&self) -> std::sync::MutexGuard<'_, State> {
            self.state.0.lock().unwrap_or_else(|e| e.into_inner())
        }

        pub(crate) fn push(&self, dialog: Dialog) {
            self.lock().script.push_back(dialog);
        }

        pub(crate) fn keys(&self) -> HashSet<String> {
            self.lock().keys.clone()
        }

        pub(crate) fn reasons(&self) -> Vec<String> {
            self.lock().reasons.clone()
        }

        pub(crate) fn refuse_keys(&self) {
            self.lock().no_biometric = true;
        }

        /// Whether a dialog is up.
        pub(crate) fn waiting(&self) -> bool {
            let state = self.lock();
            !state.reasons.is_empty() && !state.closed
        }
    }

    impl Keystore for FakeKeystore {
        fn create_key(&self, alias: String) -> Result<(), KeystoreError> {
            let mut state = self.lock();
            if state.no_biometric {
                return Err(KeystoreError::NoBiometric);
            }
            state.keys.insert(alias);
            Ok(())
        }

        fn delete_key(&self, alias: String) {
            self.lock().keys.remove(&alias);
        }

        fn wrap(&self, alias: String, mut key: Vec<u8>) -> Result<Vec<u8>, KeystoreError> {
            self.lock().keys.insert(alias);
            key.reverse();
            Ok(key)
        }

        fn unwrap_in_dialog(
            &self,
            _alias: String,
            mut wrapped: Vec<u8>,
            reason: String,
        ) -> Result<DialogEnd, KeystoreError> {
            let (state, changed) = &*self.state;
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            state.reasons.push(reason);
            state.closed = false;
            match state.script.pop_front().unwrap_or(Dialog::Match) {
                Dialog::Match => {
                    wrapped.reverse();
                    Ok(DialogEnd::Unwrapped { key: wrapped })
                }
                Dialog::Ends(end) => Ok(end),
                Dialog::UntilClosed => {
                    while !state.closed {
                        state = changed.wait(state).unwrap_or_else(|e| e.into_inner());
                    }
                    Ok(DialogEnd::Closed)
                }
            }
        }

        fn close_dialog(&self) {
            self.lock().closed = true;
            self.state.1.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use kpa_core::cancel::CancelSource;

    use super::testing::{Dialog, FakeKeystore};
    use super::*;

    const TTL: Duration = Duration::from_secs(3 * 24 * 3600);

    struct Setup {
        keystore: FakeKeystore,
        enclave: KeystoreEnclave,
        dir: tempfile::TempDir,
    }

    fn setup(boot: i64) -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let keystore = FakeKeystore::default();
        let records = Arc::new(Records::new(dir.path(), boot));
        let enclave = KeystoreEnclave::new(Arc::new(keystore.clone()), records);
        Setup {
            keystore,
            enclave,
            dir,
        }
    }

    fn cache(enclave: &KeystoreEnclave) -> PasswordCache {
        PasswordCache::with_enclave(
            Box::new(enclave.clone()),
            [("personal".to_string(), TTL)],
            Box::new(DialogTurn),
            DIALOG_TIMEOUT,
        )
    }

    fn password(text: &str) -> Zeroizing<String> {
        Zeroizing::new(text.to_string())
    }

    fn cancel_pair() -> (CancelSource, CancelToken) {
        let source = CancelSource::new();
        let token = source.token();
        (source, token)
    }

    fn recalled(cache: &PasswordCache) -> Option<String> {
        use kpa_core::password_cache::Recalled;
        let (_source, token) = cancel_pair();
        match cache.recall("personal", "Unlock personal", &token) {
            Recalled::Password(password) => Some(password.to_string()),
            _ => None,
        }
    }

    fn files(setup: &Setup) -> usize {
        fs::read_dir(setup.dir.path().join("quick-unlock"))
            .map(|dir| dir.count())
            .unwrap_or(0)
    }

    #[test]
    fn every_way_the_dialog_ends_has_its_verdict() {
        let error = |code| verdict_of(&DialogEnd::Error { code });
        // Success.
        assert_eq!(
            verdict_of(&DialogEnd::Unwrapped { key: vec![] }),
            Verdict::Opened
        );
        // The user's cancel and the negative button.
        assert_eq!(error(10), Verdict::Cancelled);
        assert_eq!(error(13), Verdict::Cancelled);
        // Kpa's own cancel.
        assert_eq!(verdict_of(&DialogEnd::Closed), Verdict::Interrupted);
        // A lockout, temporary and permanent; no strong biometric; no
        // hardware, and hardware unavailable; the system's cancel; a timeout.
        assert_eq!(error(7), Verdict::Unavailable);
        assert_eq!(error(9), Verdict::Unavailable);
        assert_eq!(error(11), Verdict::Unavailable);
        assert_eq!(error(12), Verdict::Unavailable);
        assert_eq!(error(1), Verdict::Unavailable);
        assert_eq!(error(5), Verdict::Unavailable);
        assert_eq!(error(3), Verdict::Unavailable);
        // A key Android invalidated and a decrypt that fails.
        assert_eq!(verdict_of(&DialogEnd::KeyInvalidated), Verdict::Unusable);
        assert_eq!(verdict_of(&DialogEnd::DecryptFailed), Verdict::Unusable);
    }

    #[test]
    fn an_error_not_listed_is_unusable_and_none_is_a_miss() {
        // UNABLE_TO_PROCESS, NO_SPACE, VENDOR, NO_DEVICE_CREDENTIAL,
        // SECURITY_UPDATE_REQUIRED, and codes nobody defined.
        for code in [2, 4, 8, 14, 15, 0, 6, 16, 1000, -1] {
            let verdict = verdict_of(&DialogEnd::Error { code });
            assert_eq!(verdict, Verdict::Unusable, "{code}");
            assert_ne!(verdict, Verdict::NoMatch);
        }
    }

    #[test]
    fn a_sealed_password_is_recalled_by_the_dialog_and_never_handed_to_keystore() {
        let setup = setup(1);
        let cache = cache(&setup.enclave);
        let (_source, token) = cancel_pair();
        cache.remember("personal", &password("hunter2"), &token);

        assert_eq!(recalled(&cache).as_deref(), Some("hunter2"));
        assert_eq!(recalled(&cache).as_deref(), Some("hunter2"), "again");
        assert_eq!(setup.keystore.reasons(), ["Unlock personal"; 2]);
        // What the record holds is not the password.
        let stored = fs::read_dir(setup.dir.path().join("quick-unlock"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert!(!fs::read_to_string(stored).unwrap().contains("hunter2"));
    }

    #[test]
    fn a_record_outlasts_the_core_that_sealed_it_within_its_boot() {
        let setup = setup(7);
        let first = cache(&setup.enclave);
        let (_source, token) = cancel_pair();
        first.remember("personal", &password("hunter2"), &token);
        // The process ends: nothing runs to drop what it holds.
        std::mem::forget(first);

        let records = Arc::new(Records::new(setup.dir.path(), 7));
        let next = KeystoreEnclave::new(Arc::new(setup.keystore.clone()), records);
        let second = cache(&next);
        assert_eq!(recalled(&second), None, "nothing is seeded yet");
        next.seed(&second, ["personal"].into_iter());
        assert_eq!(recalled(&second).as_deref(), Some("hunter2"));
        assert!(second.expires_in("personal").unwrap() <= TTL);
    }

    #[test]
    fn a_record_from_another_boot_is_deleted_unread() {
        let setup = setup(7);
        let first = cache(&setup.enclave);
        let (_source, token) = cancel_pair();
        first.remember("personal", &password("hunter2"), &token);
        std::mem::forget(first);
        assert_eq!(files(&setup), 1);

        let records = Arc::new(Records::new(setup.dir.path(), 8));
        let next = KeystoreEnclave::new(Arc::new(setup.keystore.clone()), records);
        let second = cache(&next);
        next.seed(&second, ["personal"].into_iter());

        assert_eq!(recalled(&second), None);
        assert_eq!(files(&setup), 0);
        assert!(setup.keystore.reasons().is_empty(), "no dialog, no read");
    }

    #[test]
    fn a_record_of_a_database_without_quick_unlock_or_past_its_time_is_deleted() {
        let setup = setup(1);
        let first = cache(&setup.enclave);
        let (_source, token) = cancel_pair();
        first.remember("personal", &password("hunter2"), &token);
        std::mem::forget(first);

        let next = cache(&setup.enclave);
        setup.enclave.seed(&next, ["other"].into_iter());
        assert_eq!(files(&setup), 0, "no such database");

        let (_source, token) = cancel_pair();
        let first = cache(&setup.enclave);
        first.remember("personal", &password("hunter2"), &token);
        std::mem::forget(first);
        let short = PasswordCache::with_enclave(
            Box::new(setup.enclave.clone()),
            [("personal".to_string(), Duration::from_nanos(1))],
            Box::new(DialogTurn),
            DIALOG_TIMEOUT,
        );
        thread::sleep(Duration::from_millis(5));
        setup.enclave.seed(&short, ["personal"].into_iter());
        assert_eq!(files(&setup), 0, "past its time");
    }

    #[test]
    fn an_unreadable_record_is_deleted() {
        let setup = setup(1);
        let records = &setup.enclave.records;
        fs::create_dir_all(&records.dir).unwrap();
        fs::write(records.path(&alias_of("personal")), b"not json").unwrap();
        let cache = cache(&setup.enclave);
        setup.enclave.seed(&cache, ["personal"].into_iter());
        assert_eq!(files(&setup), 0);
    }

    #[test]
    fn a_discard_deletes_the_record_and_a_new_seal_keeps_its_own() {
        let setup = setup(1);
        let cache = cache(&setup.enclave);
        let (_source, token) = cancel_pair();
        cache.remember("personal", &password("one"), &token);
        cache.remember("personal", &password("two"), &token);
        assert_eq!(
            files(&setup),
            1,
            "the first seal's drop leaves the second's"
        );
        assert_eq!(recalled(&cache).as_deref(), Some("two"));

        cache.forget("personal");
        assert_eq!(files(&setup), 0);
    }

    #[test]
    fn a_cancel_keeps_the_record_and_a_lock_while_the_dialog_is_up_discards_it() {
        use kpa_core::password_cache::Recalled;
        let setup = setup(1);
        let cache = Arc::new(cache(&setup.enclave));
        let (_source, token) = cancel_pair();
        cache.remember("personal", &password("hunter2"), &token);

        setup
            .keystore
            .push(Dialog::Ends(DialogEnd::Error { code: 10 }));
        assert!(matches!(
            cache.recall("personal", "Unlock", &token),
            Recalled::AskPassword
        ));
        assert_eq!(files(&setup), 1);
        assert!(cache.expires_in("personal").is_none(), "cooling");

        // A lock while the dialog is up: the unlock's token is cancelled.
        cache.remember("personal", &password("hunter2"), &token);
        setup.keystore.push(Dialog::UntilClosed);
        let (source, unlock) = cancel_pair();
        let locker = thread::spawn({
            let keystore = setup.keystore.clone();
            move || {
                while !keystore.waiting() {
                    thread::sleep(Duration::from_millis(2));
                }
                drop(source);
            }
        });
        assert!(matches!(
            cache.recall("personal", "Unlock", &unlock),
            Recalled::Interrupted
        ));
        locker.join().unwrap();
        assert_eq!(files(&setup), 0);
    }

    #[test]
    fn a_dialog_past_its_deadline_ends_and_times_out() {
        let setup = setup(1);
        let cache = PasswordCache::with_enclave(
            Box::new(setup.enclave.clone()),
            [("personal".to_string(), TTL)],
            Box::new(DialogTurn),
            Duration::from_millis(50),
        );
        let (_source, token) = cancel_pair();
        cache.remember("personal", &password("hunter2"), &token);
        setup.keystore.push(Dialog::UntilClosed);

        assert!(matches!(
            cache.recall("personal", "Unlock", &token),
            kpa_core::password_cache::Recalled::TimedOut
        ));
    }

    #[test]
    fn a_dialog_that_ends_without_the_password_leaves_the_sealed_one_as_the_policy_says() {
        let setup = setup(1);
        let cache = cache(&setup.enclave);
        let (_source, token) = cancel_pair();
        let kept = |end: DialogEnd| {
            cache.remember("personal", &password("hunter2"), &token);
            setup.keystore.push(Dialog::Ends(end));
            let _ = cache.recall("personal", "Unlock", &token);
            files(&setup) == 1
        };
        // Lockouts and a missing biometric keep it; so does a cancel.
        assert!(kept(DialogEnd::Error { code: 7 }));
        assert!(kept(DialogEnd::Error { code: 11 }));
        assert!(kept(DialogEnd::Error { code: 13 }));
        // A key Android invalidated, a failed decrypt and an unknown error
        // discard it.
        assert!(!kept(DialogEnd::KeyInvalidated));
        assert!(!kept(DialogEnd::DecryptFailed));
        assert!(!kept(DialogEnd::Error { code: 8 }));
    }

    #[test]
    fn a_key_that_decrypts_nothing_is_unusable() {
        let setup = setup(1);
        let cache = cache(&setup.enclave);
        let (_source, token) = cancel_pair();
        cache.remember("personal", &password("hunter2"), &token);
        setup
            .keystore
            .push(Dialog::Ends(DialogEnd::Unwrapped { key: vec![1; 32] }));

        assert_eq!(recalled(&cache), None);
        assert_eq!(files(&setup), 0);
    }

    #[test]
    fn the_reason_is_made_safe_to_show() {
        assert_eq!(
            DialogTurn.sanitize("Unlock \u{202e}per\nsonal"),
            "Unlock  per sonal"
        );
        assert_eq!(DialogTurn.sanitize(&"x".repeat(500)).chars().count(), 120);
    }

    #[test]
    fn aliases_differ_by_database_and_hold_no_name() {
        assert_ne!(alias_of("a"), alias_of("b"));
        assert!(!alias_of("personal").contains("personal"));
    }
}
