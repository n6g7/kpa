//! A fake Keystore, for the tests of this subsystem and of what unlocks
//! with it: it wraps by reversing, and what a dialog does is scripted.

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex};

use super::{DialogEnd, Keystore, KeystoreError};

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
    /// Whether a dialog that stays up until it is closed is up.
    up: bool,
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

    /// Whether a dialog scripted as `UntilClosed` is up.
    pub(crate) fn waiting(&self) -> bool {
        self.lock().up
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
                state.up = true;
                while !state.closed {
                    state = changed.wait(state).unwrap_or_else(|e| e.into_inner());
                }
                state.up = false;
                Ok(DialogEnd::Closed)
            }
        }
    }

    fn close_dialog(&self) {
        self.lock().closed = true;
        self.state.1.notify_all();
    }
}
