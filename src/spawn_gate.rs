//! The lock a child's start takes, so that no descriptor that isn't
//! close-on-exec yet is inherited by it.
//!
//! Where a descriptor can't be marked close-on-exec as it is received
//! (macOS), `socket` marks it right after, holding this gate for both. The
//! daemon's one start of a child, a prompt program (`prompt/program.rs`),
//! takes it too, so it starts either before the descriptor exists or after
//! it is marked. Where the receive marks it itself (Linux), nothing else
//! takes the gate.
//!
//! This is not what keeps one prompt on screen at a time: that is the
//! `PromptQueue`, which a prompt holds for as long as it is up. The gate is
//! held only across the call that starts a child, a moment, so a receive
//! never waits on a prompt.
//!
//! Uses nothing else in kpa, so that a subsystem on either side of it can.

use std::sync::{Mutex, MutexGuard, PoisonError};

static SPAWNS: Mutex<()> = Mutex::new(());

/// Takes the gate, for as long as the guard lives. Held for a short call,
/// never across a wait: not while a prompt is up.
pub fn spawn_gate() -> MutexGuard<'static, ()> {
    // The gate guards no data, so a panic while it was held leaves nothing
    // inconsistent.
    SPAWNS.lock().unwrap_or_else(PoisonError::into_inner)
}
