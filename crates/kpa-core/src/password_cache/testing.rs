//! A fake of the OS's enclave, for the tests of this subsystem and of the
//! front ends that unlock with it. What a sealed password does when the
//! user is asked is scripted.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::{Enclave, Opened, PasswordCache, Sealed, TouchIdSheetTurn, Verdict};
use crate::cancel::CancelToken;

/// What the user does at the sheet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Touch {
    Match,
    Cancel,
    Miss,
    /// The key is gone, as when the enrolled fingers changed.
    Broken,
    /// The sheet is ended from outside, as a lock or the timeout does.
    Ended,
}

#[derive(Default)]
struct Shared {
    /// The password of each seal, in order.
    sealed: Vec<String>,
    /// What each sheet was asked to say.
    reasons: Vec<String>,
    script: VecDeque<Touch>,
    /// Run while a sheet is up.
    while_up: Option<Arc<dyn Fn() + Send + Sync>>,
}

/// The fake enclave and what it saw. Cloning it shares both.
#[derive(Clone, Default)]
pub struct Fake {
    shared: Arc<Mutex<Shared>>,
}

impl Fake {
    pub fn new() -> Fake {
        Fake::default()
    }

    /// The next sheet ends with `touch`; a sheet with nothing scripted matches.
    pub fn push(&self, touch: Touch) {
        self.lock().script.push_back(touch);
    }

    /// Runs `act` while the next sheets are up, as a lock that comes then.
    pub fn while_up(&self, act: impl Fn() + Send + Sync + 'static) {
        self.lock().while_up = Some(Arc::new(act));
    }

    /// The passwords sealed so far.
    pub fn sealed(&self) -> Vec<String> {
        self.lock().sealed.clone()
    }

    /// The reason of each sheet shown so far.
    pub fn reasons(&self) -> Vec<String> {
        self.lock().reasons.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A quick unlock over this enclave for the databases `ttls` names.
    pub fn password_cache(&self, ttls: &[(&str, Duration)]) -> PasswordCache {
        PasswordCache::with_enclave(
            Box::new(self.clone()),
            ttls.iter().map(|(name, ttl)| (name.to_string(), *ttl)),
            Box::new(ImmediateTurn),
            Duration::from_secs(60),
        )
    }
}

impl Enclave for Fake {
    fn seal(&self, _db: &str, password: &Zeroizing<String>) -> io::Result<Box<dyn Sealed>> {
        self.lock().sealed.push(password.to_string());
        Ok(Box::new(FakeSealed {
            fake: self.clone(),
            password: password.clone(),
        }))
    }
}

struct FakeSealed {
    fake: Fake,
    password: Zeroizing<String>,
}

impl Sealed for FakeSealed {
    fn open(
        &mut self,
        reason: &str,
        _until: Option<Instant>,
        _cancel: &CancelToken,
    ) -> io::Result<Opened> {
        let (touch, while_up) = {
            let mut shared = self.fake.lock();
            shared.reasons.push(reason.to_string());
            (
                shared.script.pop_front().unwrap_or(Touch::Match),
                shared.while_up.clone(),
            )
        };
        if let Some(act) = while_up {
            act();
        }
        let (verdict, usable) = match touch {
            Touch::Match => (Verdict::Opened, true),
            Touch::Cancel => (Verdict::Cancelled, true),
            Touch::Miss => (Verdict::NoMatch, true),
            Touch::Broken => (Verdict::Unusable, false),
            Touch::Ended => (Verdict::Interrupted, false),
        };
        let password = (verdict == Verdict::Opened).then(|| self.password.clone());
        Ok(Opened {
            verdict,
            password,
            usable,
        })
    }
}

/// A turn that is always there, unless the token is cancelled, and a reason
/// escaped to one line.
pub struct ImmediateTurn;

impl TouchIdSheetTurn for ImmediateTurn {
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
        // What a real sheet's turn escapes: control characters and the
        // right-to-left override.
        reason
            .chars()
            .map(|c| match c {
                c if c.is_control() || c == '\u{202e}' => format!("\\u{:04x}", c as u32),
                c => c.to_string(),
            })
            .collect()
    }
}
