//! Clearing the stack a private key was decoded or signed with
//! (`docs/threat-model.md` T-22, G-6).
//!
//! The crates that decode a key and sign with it keep their temporaries on
//! the stack and never wipe them. The bytes stay below the thread's stack
//! pointer, where a later call's frame holds them as uninitialized
//! memory, and a value built there and moved to the heap (a channel's
//! block, say) carries them along and is freed unwiped.

/// How many bytes below its caller [`clearing`] overwrites. A chosen bound,
/// not a computed maximum: the tests of the decode and the signature of an
/// Ed25519 and a P-256 key pass with 16 KiB in a release build and 32 KiB in
/// a debug build, so 64 KiB leaves at least twice what they need. It is a
/// small part of a thread's stack, which is 2 MiB or more.
const CLEARED: usize = 64 * 1024;

/// Runs `work`, then overwrites the stack that it and everything it called
/// used. Put the whole decode and signature of a key inside `work`: the
/// wipe reaches [`CLEARED`] bytes below the caller's frame and no further,
/// and `work` runs in a frame of its own (`#[inline(never)]`) so the
/// compiler cannot fold its locals into the caller's, above the wipe.
///
/// What `work` returns is moved out first, so a secret it returns is the
/// caller's to wipe.
pub fn clearing<R>(work: impl FnOnce() -> R) -> R {
    // Also on a panic in `work`, which unwinds past a plain call.
    let _wipe = ClearOnDrop;
    run(work)
}

/// Clears the stack when it drops, after `work`'s frame is gone.
struct ClearOnDrop;

impl Drop for ClearOnDrop {
    fn drop(&mut self) {
        zeroize::zeroize_stack::<CLEARED>();
    }
}

#[inline(never)]
fn run<R>(work: impl FnOnce() -> R) -> R {
    work()
}

/// Looking at the stack a thread has left, for the tests of what runs on it.
#[cfg(any(test, feature = "testing"))]
pub mod probe {
    use std::mem::MaybeUninit;

    /// How far below the caller's frame [`holds`] looks: past what
    /// [`super::clearing`] wipes.
    const LOOKED_AT: usize = 2 * super::CLEARED;

    /// Overwrites the stack below the caller with zeros, so what a test then
    /// finds there is what the code under test left.
    #[inline(never)]
    pub fn blank() {
        zeroize::zeroize_stack::<LOOKED_AT>();
    }

    /// Whether `needle` is in the stack below the caller's frame: where a call
    /// that has returned left its temporaries, and where the next call's
    /// frame starts out holding them.
    ///
    /// `memmem` does the reading, and no Rust code does: these bytes are
    /// uninitialized as far as Rust can tell, and reading them as `u8`
    /// would be undefined behavior.
    #[inline(never)]
    pub fn holds(needle: &[u8]) -> bool {
        let below = MaybeUninit::<[u8; LOOKED_AT]>::uninit();
        let below = std::hint::black_box(below.as_ptr());
        // SAFETY: `below` points to `LOOKED_AT` bytes of this frame, and
        // `needle` to its own length. `memmem` only reads them.
        let found = unsafe {
            libc::memmem(
                below.cast(),
                LOOKED_AT,
                needle.as_ptr().cast(),
                needle.len(),
            )
        };
        !found.is_null()
    }
}
