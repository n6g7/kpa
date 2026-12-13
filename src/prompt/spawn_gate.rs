//! The lock a prompt program's start takes, so that no descriptor that isn't
//! close-on-exec yet is inherited by it.
//!
//! Where a descriptor can't be marked close-on-exec as it is received
//! (macOS), `socket` marks it right after, holding this gate for both. A
//! prompt program starts under it too, so it starts either before the
//! descriptor exists or after it is marked. Where the receive marks it
//! itself (Linux), nothing else takes the gate.

use std::sync::{Mutex, MutexGuard, PoisonError};

static SPAWNS: Mutex<()> = Mutex::new(());

/// Takes the gate, for as long as the guard lives. Held for a short call,
/// never across a wait.
pub fn spawn_gate() -> MutexGuard<'static, ()> {
    // The gate guards no data, so a panic while it was held leaves nothing
    // inconsistent.
    SPAWNS.lock().unwrap_or_else(PoisonError::into_inner)
}
