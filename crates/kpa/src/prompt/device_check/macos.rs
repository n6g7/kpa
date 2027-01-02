//! macOS: LocalAuthentication's Touch ID check (`docs/portability.md`,
//! "Prompts").
//!
//! The policy is the biometrics one, whose sheet shows the fallback button
//! from the start, beside `Cancel`, and offers no password. The sheet reads
//! `"kpa" wants to <reason>`. kpa always sets the button's title, since an
//! unset one makes macOS add a password button of its own, and an empty
//! one leaves `Cancel` alone.
//!
//! The check is asked on the calling thread, which waits for the framework's
//! reply (made on a queue of its own) next to the prompt's cancel token and
//! deadline. Either ends the sheet with `invalidate`, which fails the check
//! with `appCancel`.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAError, LAPolicy};
use rustix::event::{PollFd, PollFlags, poll};

use super::{Checker, Confirmation, Verdict};
use crate::prompt::poll_timeout;
use kpa_core::cancel::CancelToken;

pub(super) const SUPPORTED: bool = true;

const POLICY: LAPolicy = LAPolicy::DeviceOwnerAuthenticationWithBiometrics;

/// How long a sheet that `invalidate` was called on is waited for to be
/// gone, so the next prompt doesn't open under it.
const GONE_WITHIN: Duration = Duration::from_secs(2);

/// The reply's code for a check that passed: no `LAError` has it.
const PASSED: i64 = 0;

pub(super) fn system() -> Option<Box<dyn Checker>> {
    Some(Box::new(LocalAuthentication))
}

struct LocalAuthentication;

impl Checker for LocalAuthentication {
    fn can_check(&self) -> bool {
        // SAFETY: a fresh context, asked on this thread.
        let context = unsafe { LAContext::new() };
        // SAFETY: the policy is one the framework defines.
        unsafe { context.canEvaluatePolicy_error(POLICY) }.is_ok()
    }

    fn check(
        &self,
        confirmation: &Confirmation,
        deadline: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<Verdict> {
        let Some(cancel) = cancel.watch()? else {
            return Ok(Verdict::Interrupted);
        };
        // The framework replies on a queue of its own: its code comes back on
        // a socket, which is polled next to the cancel's.
        let (mut replies, reply_to) = UnixStream::pair()?;
        let reply = RcBlock::new(move |ok: Bool, error: *mut NSError| {
            let code = if ok.as_bool() {
                PASSED
            } else {
                // SAFETY: the framework hands a valid error or none.
                unsafe { error.as_ref() }.map_or(LAError::AuthenticationFailed.0 as i64, |error| {
                    error.code() as i64
                })
            };
            let _ = (&reply_to).write_all(&code.to_le_bytes());
        });

        let reason = NSString::from_str(&confirmation.reason);
        let another = NSString::from_str(confirmation.another.as_deref().unwrap_or_default());
        // SAFETY: a fresh context, kept here until the reply is in or the
        // sheet is gone, since dropping it ends the check.
        let context = unsafe { LAContext::new() };
        // SAFETY: the title is a string, empty for no button.
        unsafe { context.setLocalizedFallbackTitle(Some(&another)) };
        // SAFETY: `reply` only writes to a socket, from any thread.
        unsafe { context.evaluatePolicy_localizedReason_reply(POLICY, &reason, &reply) };

        let waited = wait(&replies, &cancel, deadline)?;
        let ended = match waited {
            Waited::Replied(code) => return Ok(verdict_of(code)),
            Waited::TimedOut => Verdict::TimedOut,
            Waited::Interrupted => Verdict::Interrupted,
        };
        // SAFETY: any thread may invalidate a context.
        unsafe { context.invalidate() };
        gone(&mut replies);
        Ok(ended)
    }
}

/// What the wait for a reply ended with.
#[derive(Debug, PartialEq, Eq)]
enum Waited {
    Replied(i64),
    TimedOut,
    Interrupted,
}

/// Waits for a code on `replies`, until `deadline` or until `cancel` is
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
            return read_code(replies).map(Waited::Replied);
        }
    }
}

fn read_code(mut replies: &UnixStream) -> io::Result<i64> {
    let mut code = [0u8; 8];
    replies.read_exact(&mut code)?;
    Ok(i64::from_le_bytes(code))
}

/// Waits for the reply an `invalidate` brings, so the sheet is gone. It
/// gives up after [`GONE_WITHIN`].
fn gone(replies: &mut UnixStream) {
    let left = poll_timeout(GONE_WITHIN);
    let mut fds = [PollFd::new(&*replies, PollFlags::IN)];
    if poll(&mut fds, Some(&left)).is_ok() && !fds[0].revents().is_empty() {
        let _ = read_code(replies);
    }
}

/// How a check ended, from the code of its reply.
fn verdict_of(code: i64) -> Verdict {
    if code == PASSED {
        return Verdict::Allowed;
    }
    let code = LAError(code as isize);
    match code {
        LAError::UserFallback => Verdict::Another,
        // No reader to ask: not there, nobody enrolled, locked out after too
        // many wrong fingers, unpaired, or no graphic session to draw in.
        LAError::BiometryNotAvailable
        | LAError::BiometryNotEnrolled
        | LAError::BiometryLockout
        | LAError::PasscodeNotSet
        | LAError::BiometryNotPaired
        | LAError::BiometryDisconnected
        | LAError::NotInteractive => Verdict::Unavailable,
        // The user's cancel, a wrong finger, or the system's: a deny. The
        // framework's `appCancel` is ours, which `check` ends with its own
        // verdict, and what is not known is a deny.
        _ => Verdict::Declined,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kpa_core::cancel::CancelSource;

    /// The codes macOS gives: the fallback button is the second answer, a
    /// missing or locked-out reader is no check at all, and the rest denies.
    #[test]
    fn a_code_is_a_verdict() {
        assert_eq!(verdict_of(PASSED), Verdict::Allowed);
        assert_eq!(verdict_of(-3), Verdict::Another);
        for unavailable in [-5, -6, -7, -8, -12, -13, -1004] {
            assert_eq!(
                verdict_of(unavailable),
                Verdict::Unavailable,
                "{unavailable}"
            );
        }
        for declined in [-1, -2, -4, -9, -10, 12345] {
            assert_eq!(verdict_of(declined), Verdict::Declined, "{declined}");
        }
    }

    fn pair() -> (UnixStream, UnixStream) {
        UnixStream::pair().expect("pair")
    }

    #[test]
    fn a_reply_ends_the_wait_with_its_code() {
        let (replies, reply_to) = pair();
        let cancel = CancelSource::new();
        let watch = cancel.token().watch().expect("watch").expect("live");
        (&reply_to)
            .write_all(&(-3i64).to_le_bytes())
            .expect("reply");

        let far = Some(Instant::now() + Duration::from_secs(60));

        assert_eq!(
            wait(&replies, &watch, far).expect("wait"),
            Waited::Replied(-3)
        );
    }

    #[test]
    fn a_cancel_ends_the_wait_even_beside_a_reply() {
        let (replies, reply_to) = pair();
        let cancel = CancelSource::new();
        let watch = cancel.token().watch().expect("watch").expect("live");
        (&reply_to).write_all(&PASSED.to_le_bytes()).expect("reply");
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
