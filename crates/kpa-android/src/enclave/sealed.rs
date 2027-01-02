//! A sealed password and its recall: the biometric dialog, and what comes
//! of it.

use std::io;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU8, Ordering};
use std::thread;
use std::time::Instant;

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use kpa_core::cancel::CancelToken;
use kpa_core::log;
use kpa_core::password_cache::{Opened, Sealed, Verdict};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use zeroize::{Zeroize, Zeroizing};

use super::records::StoredSeal;
use super::verdict::verdict_of;
use super::{DialogEnd, KeystoreEnclave, decode};

/// A sealed password: its record, which is the ciphertext and the wrapped key.
pub(super) struct SealedRecord {
    pub(super) enclave: KeystoreEnclave,
    pub(super) alias: String,
    pub(super) record: StoredSeal,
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
        // Copied, so that no error of the conversion owns the plaintext.
        std::str::from_utf8(&buffer)
            .ok()
            .map(|text| Zeroizing::new(text.to_string()))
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
        let end = match end {
            Ok(end) => end,
            Err(err) => {
                log::warn(format_args!("quick unlock's dialog failed: {err}"));
                return Ok(ended(Verdict::Unusable));
            }
        };
        // A lock or the deadline wins over what the dialog came to at the
        // same moment, as on the desktop. The key that came with it is wiped.
        let closed_by = by.load(Ordering::SeqCst);
        if closed_by != BY_NOBODY {
            if let DialogEnd::Unwrapped { mut key } = end {
                key.zeroize();
            }
            let verdict = if closed_by == BY_CANCEL {
                Verdict::Interrupted
            } else {
                Verdict::TimedOut
            };
            return Ok(ended(verdict));
        }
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
            // Nothing waits for the lock or the deadline any more: close the
            // dialog rather than leave it with no way to end.
            Err(_) => return BY_CANCEL,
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
