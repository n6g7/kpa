//! How each way the biometric dialog ends comes out for quick unlock's
//! policy.

use kpa_core::password_cache::Verdict;

use super::DialogEnd;

/// `BiometricPrompt`'s error codes that mean something here.
mod code {
    pub const HW_UNAVAILABLE: i32 = 1;
    pub const TIMEOUT: i32 = 3;
    pub const CANCELED: i32 = 5;
    pub const LOCKOUT: i32 = 7;
    pub const LOCKOUT_PERMANENT: i32 = 9;
    pub const USER_CANCELED: i32 = 10;
    pub const NO_BIOMETRICS: i32 = 11;
    pub const HW_NOT_PRESENT: i32 = 12;
    pub const NEGATIVE_BUTTON: i32 = 13;
}

/// What a way the dialog ended comes to for the policy. `NoMatch` is never
/// the answer: the dialog asks again on a finger that doesn't match, and
/// Android's lockout bounds the tries.
pub(crate) fn verdict_of(end: &DialogEnd) -> Verdict {
    match end {
        DialogEnd::Unwrapped { .. } => Verdict::Opened,
        DialogEnd::Closed => Verdict::Interrupted,
        DialogEnd::KeyInvalidated | DialogEnd::DecryptFailed => Verdict::Unusable,
        DialogEnd::Error { code } => match *code {
            code::USER_CANCELED | code::NEGATIVE_BUTTON => Verdict::Cancelled,
            code::LOCKOUT
            | code::LOCKOUT_PERMANENT
            | code::NO_BIOMETRICS
            | code::HW_NOT_PRESENT
            | code::HW_UNAVAILABLE
            | code::CANCELED
            | code::TIMEOUT => Verdict::Unavailable,
            _ => Verdict::Unusable,
        },
    }
}
