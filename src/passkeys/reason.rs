//! Why an entry that holds a passkey isn't served.

use std::fmt;

use super::find::{MAX_CREDENTIAL_ID_LEN, MAX_USER_HANDLE_LEN};
use super::key::MIN_RSA_BITS;

/// Why an entry that holds a passkey isn't served. Each is a fact about the
/// entry, found by reading it, and each is reported where the entry is
/// listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// The site's id isn't a host name in the form a page's host is read in.
    NotAHostName,
    /// The site's id is an IP address, which no site has a passkey for.
    IsAnIpAddress,
    /// The credential id isn't base64.
    CredentialIdNotBase64,
    /// The credential id is longer than WebAuthn allows.
    CredentialIdTooLong,
    /// The user handle isn't base64.
    UserHandleNotBase64,
    /// The user handle is longer than WebAuthn allows.
    UserHandleTooLong,
    /// The private key isn't PKCS#8 that parses.
    KeyUnreadable,
    /// The private key's text is longer than is read.
    KeyTooLarge,
    /// The private key is for an algorithm other than ES256, EdDSA and RS256.
    UnsupportedAlgorithm,
    /// The private key is an RSA key of this many bits, under 2048.
    RsaTooSmall(usize),
}

/// What a listing or a log line says about an entry that isn't served: a
/// phrase that stands on its own in a column of reasons.
impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SkipReason::NotAHostName => write!(f, "a site id that isn't a host name"),
            SkipReason::IsAnIpAddress => write!(f, "a site id that is an IP address"),
            SkipReason::CredentialIdNotBase64 => write!(f, "a credential id that isn't base64"),
            SkipReason::CredentialIdTooLong => {
                write!(f, "a credential id over {MAX_CREDENTIAL_ID_LEN} bytes")
            }
            SkipReason::UserHandleNotBase64 => write!(f, "a user handle that isn't base64"),
            SkipReason::UserHandleTooLong => {
                write!(f, "a user handle over {MAX_USER_HANDLE_LEN} bytes")
            }
            SkipReason::KeyUnreadable => write!(f, "a private key that isn't PKCS#8 kpa can read"),
            SkipReason::KeyTooLarge => write!(f, "a private key too large to read"),
            SkipReason::UnsupportedAlgorithm => write!(f, "an algorithm kpa doesn't sign with"),
            SkipReason::RsaTooSmall(bits) => {
                write!(f, "an RSA key of {bits} bits, under {MIN_RSA_BITS}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a listing says of each reason.
    #[test]
    fn reasons_read_as_phrases() {
        let said: Vec<String> = [
            SkipReason::NotAHostName,
            SkipReason::IsAnIpAddress,
            SkipReason::CredentialIdNotBase64,
            SkipReason::CredentialIdTooLong,
            SkipReason::UserHandleNotBase64,
            SkipReason::UserHandleTooLong,
            SkipReason::KeyUnreadable,
            SkipReason::KeyTooLarge,
            SkipReason::UnsupportedAlgorithm,
            SkipReason::RsaTooSmall(1024),
        ]
        .iter()
        .map(ToString::to_string)
        .collect();

        assert_eq!(
            said,
            [
                "a site id that isn't a host name",
                "a site id that is an IP address",
                "a credential id that isn't base64",
                "a credential id over 1023 bytes",
                "a user handle that isn't base64",
                "a user handle over 64 bytes",
                "a private key that isn't PKCS#8 kpa can read",
                "a private key too large to read",
                "an algorithm kpa doesn't sign with",
                "an RSA key of 1024 bits, under 2048",
            ]
        );
    }
}
