//! macOS: a password sealed to a Secure Enclave key that opens for a
//! fingerprint (`docs/portability.md`, "Quick unlock").
//!
//! - Sealing needs no fingerprint. kpa makes a P-256 key in the Secure
//!   Enclave whose access control is `BiometryCurrentSet | PrivateKeyUsage`
//!   (usable only after a fingerprint, and gone for good once the enrolled
//!   fingers change), bound to a fresh `LAContext`, and encrypts the
//!   password to its public half. The key is not permanent: it is never
//!   added to a keychain, and it lives as long as this process holds it.
//! - Opening decrypts with the private key, which makes the Secure Enclave
//!   ask for a fingerprint, in a sheet whose text is the context's
//!   `localizedReason`. The decrypt blocks until the user touches or
//!   cancels, so it runs on a worker thread, and the calling thread waits
//!   for it next to the cancel token and the deadline. Either of those ends
//!   the sheet with `invalidate`, which also ends the context, and so the
//!   key bound to it.
//! - A context reuses its authentication: once it has been touched, a second
//!   decrypt on it shows no sheet. So after a match the context is
//!   invalidated and the password is sealed again to a new key and context,
//!   and one fingerprint answers one recall.
//!
//! The sheet has no second button, since the fallback title is empty: the
//! user can only touch or cancel. A cancel leaves the context usable.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::ptr::{self, NonNull};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use objc2::rc::Retained;
use objc2_core_foundation::{
    CFBoolean, CFData, CFDictionary, CFError, CFMutableData, CFNumber, CFRetained, CFString, CFType,
};
use objc2_foundation::NSString;
use objc2_local_authentication::{LAContext, LAError};
use objc2_security::{
    SecAccessControl, SecAccessControlCreateFlags, SecKey, kSecAttrAccessControl,
    kSecAttrAccessibleWhenUnlockedThisDeviceOnly, kSecAttrIsPermanent, kSecAttrKeySizeInBits,
    kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom, kSecAttrTokenID,
    kSecAttrTokenIDSecureEnclave,
    kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM, kSecPrivateKeyAttrs,
    kSecUseAuthenticationContext,
};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use zeroize::{Zeroize, Zeroizing};

use super::policy::Verdict;
use super::{Enclave, Opened, Sealed};
use crate::cancel::CancelToken;

pub(super) const SUPPORTED: bool = true;

/// How long a sheet that `invalidate` was called on is waited for to be
/// gone, so the next prompt doesn't open under it.
const GONE_WITHIN: Duration = Duration::from_secs(2);

/// `LAErrorDomain`: the domain of the errors LocalAuthentication fails a
/// decrypt with.
const LA_DOMAIN: &str = "com.apple.LocalAuthentication";

pub(super) fn system() -> Option<Box<dyn Enclave>> {
    Some(Box::new(SecureEnclave))
}

struct SecureEnclave;

impl Enclave for SecureEnclave {
    fn seal(&self, password: &Zeroizing<String>) -> io::Result<Box<dyn Sealed>> {
        let material = Material::seal(password.as_bytes()).map_err(|failure| failure.io())?;
        Ok(Box::new(SealedPassword {
            material: Arc::new(material),
        }))
    }
}

/// How a Security or LocalAuthentication call failed.
#[derive(Debug)]
struct Failure {
    domain: String,
    code: i64,
}

impl Failure {
    /// What `error`, which the caller owns, says.
    fn of(error: *mut CFError) -> Failure {
        let Some(error) = NonNull::new(error) else {
            return Failure {
                domain: String::new(),
                code: 0,
            };
        };
        // SAFETY: a call that fails hands its error to the caller, who
        // releases it.
        let error = unsafe { CFRetained::from_raw(error) };
        Failure {
            domain: error
                .domain()
                .map(|domain| domain.to_string())
                .unwrap_or_default(),
            code: error.code() as i64,
        }
    }

    fn io(&self) -> io::Error {
        io::Error::other(format!("{} {}", self.domain, self.code))
    }
}

/// A password's ciphertext, the key that opens it and the context the key is
/// bound to. Nothing of it is readable.
struct Material {
    ciphertext: CFRetained<CFData>,
    key: CFRetained<SecKey>,
    context: Retained<LAContext>,
}

// SAFETY: a `SecKey` and a `CFData` are immutable and may be used from any
// thread. Of the `LAContext` only two uses are made from another thread than
// the one that made it: `invalidate`, which Apple allows from any thread, and
// the decrypt on the worker, which runs under the key bound to it. Its text is
// set before the worker starts.
unsafe impl Send for Material {}
// SAFETY: as above.
unsafe impl Sync for Material {}

impl Material {
    /// Seals `plain` to a new Secure Enclave key bound to a new context.
    fn seal(plain: &[u8]) -> Result<Material, Failure> {
        // SAFETY: a fresh context.
        let context = unsafe { LAContext::new() };
        let mut error = ptr::null_mut();
        // SAFETY: the protection is Apple's constant, and `error` a valid
        // pointer.
        let access = unsafe {
            SecAccessControl::with_flags(
                None,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly.as_ref(),
                SecAccessControlCreateFlags::BiometryCurrentSet
                    | SecAccessControlCreateFlags::PrivateKeyUsage,
                &mut error,
            )
        }
        .ok_or_else(|| Failure::of(error))?;

        // The key is not permanent and no item is ever added, so nothing
        // reaches a keychain.
        let key_attributes: CFRetained<CFDictionary<CFString, CFType>> = {
            // SAFETY: Apple's constants.
            let (permanent_key, access_key) =
                unsafe { (kSecAttrIsPermanent, kSecAttrAccessControl) };
            CFDictionary::from_slices(
                &[permanent_key, access_key],
                &[CFBoolean::new(false).as_ref(), access.as_ref()],
            )
        };
        let size = CFNumber::new_i64(256);
        // SAFETY: Apple's constants; the context is an object, which a
        // dictionary holds as any other value.
        let (parameters, context_value) = unsafe {
            let context_value = &*(Retained::as_ptr(&context) as *const CFType);
            let parameters: CFRetained<CFDictionary<CFString, CFType>> = CFDictionary::from_slices(
                &[
                    kSecAttrKeyType,
                    kSecAttrKeySizeInBits,
                    kSecAttrTokenID,
                    kSecPrivateKeyAttrs,
                    kSecUseAuthenticationContext,
                ],
                &[
                    kSecAttrKeyTypeECSECPrimeRandom.as_ref(),
                    size.as_ref(),
                    kSecAttrTokenIDSecureEnclave.as_ref(),
                    key_attributes.as_ref(),
                    context_value,
                ],
            );
            (parameters, context_value)
        };
        let _ = context_value;
        let mut error = ptr::null_mut();
        // SAFETY: the parameters are a dictionary of the keys above.
        let key = unsafe { SecKey::new_random_key(parameters.as_opaque(), &mut error) }
            .ok_or_else(|| Failure::of(error))?;
        // SAFETY: a key made just now.
        let public = unsafe { key.public_key() }.ok_or(Failure {
            domain: String::new(),
            code: 0,
        })?;

        // The plaintext is handed over in a buffer that is wiped after.
        let data = CFMutableData::new(None, 0).ok_or(Failure {
            domain: String::new(),
            code: 0,
        })?;
        // SAFETY: `plain` is valid for its length.
        unsafe { CFMutableData::append_bytes(Some(&data), plain.as_ptr(), plain.len() as isize) };
        let mut error = ptr::null_mut();
        // SAFETY: Apple's constant and a valid data.
        let encrypted = unsafe {
            public.encrypted_data(
                kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM,
                &data,
                &mut error,
            )
        };
        let ptr = CFMutableData::mutable_byte_ptr(Some(&data));
        if !ptr.is_null() {
            // SAFETY: the data holds `plain.len()` bytes that nothing else
            // reads.
            unsafe { ptr::write_bytes(ptr, 0, plain.len()) };
        }
        let ciphertext = encrypted.ok_or_else(|| Failure::of(error))?;
        Ok(Material {
            ciphertext,
            key,
            context,
        })
    }

    /// Decrypts the password. It blocks while the Secure Enclave waits for the
    /// fingerprint.
    fn decrypt(&self) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let mut error = ptr::null_mut();
        // SAFETY: Apple's constant and a valid data.
        let plain = unsafe {
            self.key.decrypted_data(
                kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM,
                &self.ciphertext,
                &mut error,
            )
        }
        .ok_or_else(|| Failure::of(error))?;
        // SAFETY: the data isn't changed while it is copied.
        let bytes = Zeroizing::new(unsafe { plain.as_bytes_unchecked() }.to_vec());
        wipe(&plain);
        Ok(bytes)
    }

    fn invalidate(&self) {
        // SAFETY: any thread may invalidate a context.
        unsafe { self.context.invalidate() };
    }
}

struct SealedPassword {
    material: Arc<Material>,
}

impl Sealed for SealedPassword {
    fn open(
        &mut self,
        reason: &str,
        until: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<Opened> {
        let Some(cancel) = cancel.watch()? else {
            return Ok(Opened {
                verdict: Verdict::Interrupted,
                password: None,
                usable: true,
            });
        };
        let reason = NSString::from_str(reason);
        let no_fallback = NSString::from_str("");
        // SAFETY: strings, set before the decrypt starts. An empty fallback
        // title leaves the sheet with Cancel alone.
        unsafe {
            self.material.context.setLocalizedReason(&reason);
            self.material
                .context
                .setLocalizedFallbackTitle(Some(&no_fallback));
        }

        // The decrypt's result comes back on a channel, and a byte on a
        // socket says it is there, which is polled next to the cancel's.
        let (mut replies, reply_to) = UnixStream::pair()?;
        let (result_to, result) = mpsc::channel();
        let material = Arc::clone(&self.material);
        thread::Builder::new()
            .name("quick-unlock".to_string())
            .spawn(move || {
                let _ = result_to.send(material.decrypt());
                let _ = (&reply_to).write_all(&[1]);
            })?;

        let waited = wait(&replies, &cancel, until);
        let ended = match waited {
            Ok(Waited::Replied) => {
                let decrypted = result
                    .recv()
                    .map_err(|_| io::Error::other("the decrypt ended with no result"))?;
                return Ok(self.opened(decrypted));
            }
            Ok(Waited::TimedOut) => Verdict::TimedOut,
            Ok(Waited::Interrupted) => Verdict::Interrupted,
            Err(err) => {
                self.material.invalidate();
                return Err(err);
            }
        };
        self.material.invalidate();
        gone(&mut replies);
        Ok(Opened {
            verdict: ended,
            password: None,
            usable: false,
        })
    }
}

impl SealedPassword {
    /// What a finished decrypt comes to. After a match the context is
    /// invalidated and the password sealed again.
    fn opened(&mut self, decrypted: Result<Zeroizing<Vec<u8>>, Failure>) -> Opened {
        let plain = match decrypted {
            Ok(plain) => plain,
            Err(failure) => {
                let verdict = verdict_of(&failure.domain, failure.code);
                return Opened {
                    verdict,
                    password: None,
                    // A cancel, a wrong finger and an unavailable reader
                    // leave the context as it was; the rest end it.
                    usable: matches!(
                        verdict,
                        Verdict::Cancelled | Verdict::NoMatch | Verdict::Unavailable
                    ),
                };
            }
        };
        self.material.invalidate();
        let Ok(password) = String::from_utf8(plain.to_vec()).map(Zeroizing::new) else {
            return Opened {
                verdict: Verdict::Unusable,
                password: None,
                usable: false,
            };
        };
        let usable = match Material::seal(password.as_bytes()) {
            Ok(sealed) => {
                self.material = Arc::new(sealed);
                true
            }
            Err(failure) => {
                crate::log::warn(format_args!(
                    "quick unlock not sealed again: {}",
                    failure.io()
                ));
                false
            }
        };
        Opened {
            verdict: Verdict::Opened,
            password: Some(password),
            usable,
        }
    }
}

/// Overwrites the bytes of `data`, the plaintext password `decrypted_data`
/// returned.
fn wipe(data: &CFData) {
    let (length, bytes) = (data.len(), data.byte_ptr().cast_mut());
    if length == 0 || bytes.is_null() {
        return;
    }
    // SAFETY: `data` came from the decrypt that allocated it for the plaintext
    // and is dropped by its one caller right after, so nothing else reads or
    // writes the buffer meanwhile.
    unsafe { std::slice::from_raw_parts_mut(bytes, length) }.zeroize();
}

/// What the wait for a decrypt ended with.
#[derive(Debug, PartialEq, Eq)]
enum Waited {
    Replied,
    TimedOut,
    Interrupted,
}

/// What a `poll` that waits `left` should be given as its timeout.
fn poll_timeout(left: Duration) -> Timespec {
    Timespec {
        tv_sec: left.as_secs().try_into().unwrap_or(i64::MAX),
        tv_nsec: left.subsec_nanos().into(),
    }
}

/// Waits for a byte on `replies`, until `deadline` or until `cancel` is
/// readable, which wins over a reply that came at the same moment.
fn wait(
    replies: &UnixStream,
    cancel: &UnixStream,
    deadline: Option<Instant>,
) -> io::Result<Waited> {
    loop {
        let left = match deadline {
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Ok(Waited::TimedOut);
                }
                Some(poll_timeout(left))
            }
            None => None,
        };
        let mut fds = [
            PollFd::new(replies, PollFlags::IN),
            PollFd::new(cancel, PollFlags::IN),
        ];
        match poll(&mut fds, left.as_ref()) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(err) => return Err(err.into()),
        }
        if !fds[1].revents().is_empty() {
            return Ok(Waited::Interrupted);
        }
        if !fds[0].revents().is_empty() {
            return Ok(Waited::Replied);
        }
    }
}

/// Waits for the decrypt that an `invalidate` ended, so the sheet is gone. It
/// gives up after [`GONE_WITHIN`].
fn gone(replies: &mut UnixStream) {
    let left = poll_timeout(GONE_WITHIN);
    let mut fds = [PollFd::new(&*replies, PollFlags::IN)];
    if poll(&mut fds, Some(&left)).is_ok() && !fds[0].revents().is_empty() {
        let _ = replies.read(&mut [0u8; 1]);
    }
}

/// How a recall ended, from the error its decrypt failed with.
fn verdict_of(domain: &str, code: i64) -> Verdict {
    if domain != LA_DOMAIN {
        // The Secure Enclave's own refusals. The key's loss (the enrolled
        // fingers changed) is among the rest.
        return match code {
            // `userCanceledErr` and `errSecAuthFailed`.
            -128 => Verdict::Cancelled,
            -25293 => Verdict::NoMatch,
            _ => Verdict::Unusable,
        };
    }
    match LAError(code as isize) {
        LAError::UserCancel | LAError::UserFallback => Verdict::Cancelled,
        // Our `invalidate`, which `open` ends with its own verdict.
        LAError::AppCancel => Verdict::Interrupted,
        LAError::AuthenticationFailed => Verdict::NoMatch,
        // No reader to ask: not there, nobody enrolled, locked out after too
        // many wrong fingers, unpaired, no graphic session to draw in, or
        // the system closed the sheet.
        LAError::BiometryNotAvailable
        | LAError::BiometryNotEnrolled
        | LAError::BiometryLockout
        | LAError::PasscodeNotSet
        | LAError::BiometryNotPaired
        | LAError::BiometryDisconnected
        | LAError::NotInteractive
        | LAError::SystemCancel => Verdict::Unavailable,
        // An invalid context, and what is not known.
        _ => Verdict::Unusable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancel::CancelSource;

    /// The codes macOS gives: a cancel keeps the password, a lockout or a
    /// missing reader falls to the prompt, a wrong finger is a strike, and
    /// whatever ends the key discards it.
    #[test]
    fn a_code_is_a_verdict() {
        for (code, verdict) in [
            (-2, Verdict::Cancelled),
            (-3, Verdict::Cancelled),
            (-9, Verdict::Interrupted),
            (-1, Verdict::NoMatch),
            (-4, Verdict::Unavailable),
            (-5, Verdict::Unavailable),
            (-6, Verdict::Unavailable),
            (-7, Verdict::Unavailable),
            (-8, Verdict::Unavailable),
            (-12, Verdict::Unavailable),
            (-13, Verdict::Unavailable),
            (-1004, Verdict::Unavailable),
            (-10, Verdict::Unusable),
            (12345, Verdict::Unusable),
        ] {
            assert_eq!(verdict_of(LA_DOMAIN, code), verdict, "{code}");
        }
    }

    #[test]
    fn an_error_of_another_domain_discards_unless_it_is_a_cancel_or_a_wrong_finger() {
        assert_eq!(
            verdict_of("NSOSStatusErrorDomain", -128),
            Verdict::Cancelled
        );
        assert_eq!(
            verdict_of("NSOSStatusErrorDomain", -25293),
            Verdict::NoMatch
        );
        assert_eq!(
            verdict_of("NSOSStatusErrorDomain", -25300),
            Verdict::Unusable
        );
        assert_eq!(verdict_of("", 0), Verdict::Unusable);
        assert_eq!(verdict_of("", -2), Verdict::Unusable);
    }

    /// Sealing needs no fingerprint: it makes the key and encrypts to its
    /// public half. Opening needs a finger, so it is checked by hand. This
    /// needs a Secure Enclave, and an unsigned test binary may not be allowed
    /// one.
    #[test]
    #[ignore = "needs the Secure Enclave"]
    fn a_password_seals_without_a_fingerprint() {
        let sealed = Material::seal(b"hunter2").expect("seals");

        assert!(sealed.ciphertext.len() > "hunter2".len());
    }

    #[test]
    fn a_wiped_data_holds_zeros() {
        let data = CFData::from_bytes(b"hunter2");

        wipe(&data);

        // SAFETY: nothing else changes the data.
        assert_eq!(unsafe { data.as_bytes_unchecked() }, [0u8; 7]);
    }

    fn pair() -> (UnixStream, UnixStream) {
        UnixStream::pair().expect("pair")
    }

    #[test]
    fn a_reply_ends_the_wait() {
        let (replies, reply_to) = pair();
        let cancel = CancelSource::new();
        let watch = cancel.token().watch().expect("watch").expect("live");
        (&reply_to).write_all(&[1]).expect("reply");

        let far = Some(Instant::now() + Duration::from_secs(60));

        assert_eq!(wait(&replies, &watch, far).expect("wait"), Waited::Replied);
    }

    #[test]
    fn a_cancel_ends_the_wait_even_beside_a_reply() {
        let (replies, reply_to) = pair();
        let cancel = CancelSource::new();
        let watch = cancel.token().watch().expect("watch").expect("live");
        (&reply_to).write_all(&[1]).expect("reply");
        drop(cancel);

        assert_eq!(
            wait(&replies, &watch, None).expect("wait"),
            Waited::Interrupted
        );
    }

    #[test]
    fn the_deadline_ends_the_wait() {
        let (replies, _reply_to) = pair();
        let cancel = CancelSource::new();
        let watch = cancel.token().watch().expect("watch").expect("live");

        let soon = Some(Instant::now() + Duration::from_millis(50));

        assert_eq!(
            wait(&replies, &watch, soon).expect("wait"),
            Waited::TimedOut
        );
    }
}
