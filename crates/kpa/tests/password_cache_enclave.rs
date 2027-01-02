//! A quick unlock over an `Enclave` that lives outside `kpa_core::password_cache`,
//! as another crate's (an Android Keystore's) would.

use std::io;
use std::time::{Duration, Instant};

use kpa_core::cancel::{CancelSource, CancelToken};
use kpa_core::password_cache::{
    Enclave, Opened, PasswordCache, Recalled, Sealed, TouchIdSheetTurn, Verdict,
};
use zeroize::Zeroizing;

/// Seals by holding the password, and opens it for every sheet.
struct Holding;

struct Held(Zeroizing<String>);

impl Enclave for Holding {
    fn seal(&self, _db: &str, password: &Zeroizing<String>) -> io::Result<Box<dyn Sealed>> {
        Ok(Box::new(Held(password.clone())))
    }
}

impl Sealed for Held {
    fn open(
        &mut self,
        reason: &str,
        _until: Option<Instant>,
        _cancel: &CancelToken,
    ) -> io::Result<Opened> {
        assert_eq!(reason, "unlock: personal");
        Ok(Opened {
            verdict: Verdict::Opened,
            password: Some(self.0.clone()),
            usable: true,
        })
    }
}

/// A sheet that is always in turn, and a reason with `:` for a `.`.
struct Alone;

impl TouchIdSheetTurn for Alone {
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
        reason.replace('.', ":")
    }
}

#[test]
fn an_enclave_and_a_turn_from_outside_seal_and_recall() {
    let hour = Duration::from_secs(3600);
    let cache = PasswordCache::with_enclave(
        Box::new(Holding),
        [("personal".to_string(), hour)],
        Box::new(Alone),
        Duration::from_secs(60),
    );
    let source = CancelSource::new();
    let token = source.token();

    cache.remember("personal", &Zeroizing::new("hunter2".to_string()), &token);

    match cache.recall("personal", "unlock. personal", &token) {
        Recalled::Password(password) => assert_eq!(password.as_str(), "hunter2"),
        _ => panic!("expected the password"),
    }
    assert!(cache.expires_in("personal").is_some());
}
