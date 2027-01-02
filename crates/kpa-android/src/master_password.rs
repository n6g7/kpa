//! The master password, on its way from the password screen to an unlock
//! (`docs/android.md` § 5.1, G-3.1).
//!
//! UniFFI passes a `String` or a byte vector through a `RustBuffer`, and the
//! copy that leaves behind in the foreign side's allocator can't be wiped.
//! So the screen never hands the password over as a value: it makes one of
//! these and pushes the UTF-8 bytes into it one at a time, as plain integers,
//! and no buffer of UniFFI's ever holds them. The bytes live in one
//! allocation, reserved whole at the start so that pushing never moves them,
//! and that allocation is wiped when the password is dropped, taken or wiped.

use std::sync::Mutex;

use zeroize::Zeroizing;

/// The most bytes a master password can have here. A longer one is refused
/// byte by byte, and nothing is stored past it.
const CAPACITY: usize = 4096;

/// One master password, filled once and used once.
///
/// The screen makes one for each question, pushes the password's UTF-8 into it
/// and hands it to Rust by returning it from `PasswordScreen::ask`. Rust moves
/// the bytes out when it unlocks, which leaves this empty and closed to more
/// bytes. The screen still owns the object, and calls `wipe` and `close` on
/// it once the unlock returns (and on an object it never handed over).
#[derive(uniffi::Object)]
pub struct MasterPassword {
    bytes: Mutex<Bytes>,
}

struct Bytes {
    data: Zeroizing<Vec<u8>>,
    /// Rust took them: the allocation is gone, so no more are accepted.
    taken: bool,
}

#[uniffi::export]
impl MasterPassword {
    /// An empty password, with room for 4096 bytes: the most a master password
    /// can have, as on the desktop.
    #[uniffi::constructor]
    pub fn new() -> MasterPassword {
        MasterPassword {
            bytes: Mutex::new(Bytes {
                data: Zeroizing::new(Vec::with_capacity(CAPACITY)),
                taken: false,
            }),
        }
    }

    /// Appends one byte of the password's UTF-8. `false` when the byte is not
    /// kept: the password already has 4096 bytes, or Rust has taken it. A
    /// password that doesn't fit is refused as a whole (as the desktop's
    /// prompt does): the caller stops, calls `wipe`, and says it is too
    /// long, and never hands over what was kept.
    pub fn push(&self, byte: u8) -> bool {
        let mut bytes = self.bytes();
        if bytes.taken || bytes.data.len() == CAPACITY {
            return false;
        }
        bytes.data.push(byte);
        true
    }

    /// Wipes what was pushed and leaves the object empty. Safe after the
    /// bytes were handed over, when there is nothing to wipe.
    pub fn wipe(&self) {
        zeroize::Zeroize::zeroize(&mut *self.bytes().data);
    }
}

impl MasterPassword {
    fn bytes(&self) -> std::sync::MutexGuard<'_, Bytes> {
        self.bytes.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The password as text, moved out of this object, which is left empty.
    /// `None` if its bytes aren't UTF-8 (which a text field never gives); they
    /// are wiped. The allocation is the one the bytes were pushed into.
    pub(crate) fn take(&self) -> Option<Zeroizing<String>> {
        let mut bytes = self.bytes();
        bytes.taken = true;
        let vec = std::mem::take(&mut *bytes.data);
        drop(bytes);
        match String::from_utf8(vec) {
            Ok(text) => Some(Zeroizing::new(text)),
            Err(err) => {
                drop(Zeroizing::new(err.into_bytes()));
                None
            }
        }
    }

    /// A password holding `text`, for the tests of this crate.
    #[cfg(test)]
    pub(crate) fn of(text: &str) -> std::sync::Arc<MasterPassword> {
        let password = MasterPassword::new();
        for byte in text.bytes() {
            assert!(password.push(byte));
        }
        std::sync::Arc::new(password)
    }
}

impl Default for MasterPassword {
    fn default() -> MasterPassword {
        MasterPassword::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_pushed_come_out_as_the_text() {
        let password = MasterPassword::of("pässwörd ✓");
        let start = password.bytes().data.as_ptr();
        let text = password.take().unwrap();
        assert_eq!(&**text, "pässwörd ✓");
        // The text is the allocation the bytes were pushed into: no copy.
        assert_eq!(text.as_ptr(), start);
        // Moved out: nothing is left.
        assert_eq!(&**password.take().unwrap(), "");
    }

    #[test]
    fn a_full_password_refuses_more_and_keeps_what_it_has() {
        let password = MasterPassword::new();
        for _ in 0..CAPACITY {
            assert!(password.push(b'a'));
        }
        assert!(!password.push(b'b'));
        assert_eq!(password.take().unwrap().len(), CAPACITY);
    }

    #[test]
    fn pushing_never_moves_the_bytes() {
        let password = MasterPassword::new();
        password.push(b'x');
        let start = password.bytes().data.as_ptr();
        for _ in 1..CAPACITY {
            password.push(b'x');
        }
        assert_eq!(password.bytes().data.as_ptr(), start);
    }

    #[test]
    fn nothing_is_accepted_once_rust_took_it() {
        let password = MasterPassword::of("x");
        assert!(password.take().is_some());
        assert!(!password.push(b'y'));
        password.wipe();
        assert_eq!(&**password.take().unwrap(), "");
    }

    #[test]
    fn an_empty_password_is_empty_text() {
        // A database that has only a keyfile.
        assert_eq!(&**MasterPassword::new().take().unwrap(), "");
    }

    #[test]
    fn what_is_not_utf8_is_refused() {
        let password = MasterPassword::new();
        password.push(0xff);
        assert!(password.take().is_none());
    }

    #[test]
    fn wiping_zeroes_the_allocation() {
        let password = MasterPassword::of("secret");
        let start = password.bytes().data.as_ptr();
        password.wipe();
        assert!(password.bytes().data.is_empty());
        // SAFETY: the allocation of `CAPACITY` bytes is still the password's, which holds it.
        let left = unsafe { std::slice::from_raw_parts(start, 6) };
        assert_eq!(left, [0u8; 6]);
    }
}
