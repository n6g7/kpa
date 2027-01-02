//! A passkey's private key as a KeePass client stores it: PKCS#8, as PEM text
//! or as the bare base64 of it, in any line breaking. Which algorithm it signs
//! with is read from the key itself, and a parsed key signs.
//!
//! The key text comes out of `databases` only as a derive-only value, so this
//! reads text a caller has revealed for it and keeps none of it: the copies of
//! it made here are wiped when dropped. A parsed key is wiped when it is
//! dropped, as far as the crate it came from wipes it: `rsa` leaves copies of
//! the primes it precomputes with (`docs/threat-model.md` NG-4).

use std::fmt;

use p256::pkcs8::{AssociatedOid, PrivateKeyInfoRef};
use rsa::traits::PublicKeyParts;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::SkipReason;
use super::decode;

/// RSA keys under this many bits are refused.
pub(super) const MIN_RSA_BITS: usize = 2048;

/// The longest key text read, in bytes. An RSA key of 8192 bits, the largest
/// the `rsa` crate takes as a public key, is 4678 bytes of PKCS#8 (6392 as
/// PEM with its line breaks, measured), so this leaves room for the optional
/// fields of PKCS#8 and for line breaks of any kind. A longer one is not read:
/// parsing an RSA key costs more the larger its modulus is, and a database
/// can hold any text.
const MAX_KEY_TEXT_LEN: usize = 16 * 1024;
/// The longest PKCS#8 read, in bytes: 8 KiB, which holds the key above.
const MAX_KEY_LEN: usize = 8 * 1024;

const ARMOUR_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const ARMOUR_END: &str = "-----END PRIVATE KEY-----";

/// What a passkey's key signs with: the COSE algorithms WebAuthn sites ask for
/// most, ES256 (ECDSA over P-256 and SHA-256), EdDSA (Ed25519) and RS256
/// (RSASSA-PKCS1-v1_5 with SHA-256).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Es256,
    EdDsa,
    Rs256,
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Algorithm::Es256 => "ES256",
            Algorithm::EdDsa => "EdDSA",
            Algorithm::Rs256 => "RS256",
        })
    }
}

/// A passkey's private key, parsed. It has no `Debug` and no `Clone`, and is
/// wiped when it is dropped.
pub(super) enum PrivateKey {
    Es256(p256::ecdsa::SigningKey),
    EdDsa(ed25519_dalek::SigningKey),
    Rs256(rsa::pkcs1v15::SigningKey<Sha256>),
}

impl PrivateKey {
    pub(super) fn algorithm(&self) -> Algorithm {
        match self {
            PrivateKey::Es256(_) => Algorithm::Es256,
            PrivateKey::EdDsa(_) => Algorithm::EdDsa,
            PrivateKey::Rs256(_) => Algorithm::Rs256,
        }
    }

    /// The signature over `message` the key's algorithm makes, as WebAuthn
    /// carries it: ASN.1 DER for ES256, the raw 64 bytes for EdDSA, and
    /// PKCS#1 v1.5 with SHA-256 for RS256. All three are deterministic, so no
    /// random numbers are needed. `None` if the key can't sign. Whether it
    /// may is not asked here.
    pub(super) fn sign(&self, message: &[u8]) -> Option<Vec<u8>> {
        use signature::{SignatureEncoding as _, Signer as _};

        match self {
            PrivateKey::Es256(key) => {
                let signature: p256::ecdsa::Signature = key.try_sign(message).ok()?;
                Some(signature.to_der().as_bytes().to_vec())
            }
            PrivateKey::EdDsa(key) => {
                let signature: ed25519_dalek::Signature = key.try_sign(message).ok()?;
                Some(signature.to_bytes().to_vec())
            }
            PrivateKey::Rs256(key) => {
                let signature: rsa::pkcs1v15::Signature = key.try_sign(message).ok()?;
                Some(signature.to_vec())
            }
        }
    }
}

/// The key in `text`, parsed the way a signature needs it: a key that doesn't
/// parse as its algorithm's own is unreadable, not a key of that algorithm. Or
/// why it isn't one kpa signs with, one of the reasons that are about a key.
pub(super) fn parse(text: &str) -> Result<PrivateKey, SkipReason> {
    let der = pkcs8(text)?;
    let info =
        PrivateKeyInfoRef::try_from(der.as_slice()).map_err(|_| SkipReason::KeyUnreadable)?;
    let oid = info.algorithm.oid;

    if oid == p256::elliptic_curve::ALGORITHM_OID {
        if info.algorithm.parameters_oid().ok() != Some(p256::NistP256::OID) {
            return Err(SkipReason::UnsupportedAlgorithm);
        }
        let key = p256::SecretKey::try_from(info).map_err(|_| SkipReason::KeyUnreadable)?;
        Ok(PrivateKey::Es256(p256::ecdsa::SigningKey::from(key)))
    } else if oid == ed25519_dalek::pkcs8::ALGORITHM_OID {
        let key =
            ed25519_dalek::SigningKey::try_from(info).map_err(|_| SkipReason::KeyUnreadable)?;
        Ok(PrivateKey::EdDsa(key))
    } else if oid == rsa::pkcs1::ALGORITHM_OID {
        let key = rsa::PrivateKey::try_from(info).map_err(|_| SkipReason::KeyUnreadable)?;
        let bits = key.n().bit_width() as usize;
        if bits < MIN_RSA_BITS {
            return Err(SkipReason::RsaTooSmall(bits));
        }
        Ok(PrivateKey::Rs256(rsa::pkcs1v15::SigningKey::new(key)))
    } else {
        Err(SkipReason::UnsupportedAlgorithm)
    }
}

/// The PKCS#8 DER in `text`, with or without the `BEGIN PRIVATE KEY` and
/// `END PRIVATE KEY` lines and with any line breaking. Any other armour (an
/// `RSA PRIVATE KEY`, an `EC PRIVATE KEY` or an `ENCRYPTED PRIVATE KEY`) isn't
/// PKCS#8 as it stands, and is left in the text, where it isn't base64. Text
/// or DER over the limits is too large to read.
fn pkcs8(text: &str) -> Result<Zeroizing<Vec<u8>>, SkipReason> {
    if text.len() > MAX_KEY_TEXT_LEN {
        return Err(SkipReason::KeyTooLarge);
    }
    let text = text.trim();
    let body = text.strip_prefix(ARMOUR_BEGIN).unwrap_or(text);
    let body = body.strip_suffix(ARMOUR_END).unwrap_or(body);
    let der = decode::bytes(body).ok_or(SkipReason::KeyUnreadable)?;
    if der.len() > MAX_KEY_LEN {
        return Err(SkipReason::KeyTooLarge);
    }
    Ok(der)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::passkeys::testing::{self, Armour};

    /// What the key in `text` signs with.
    fn algorithm(text: &str) -> Result<Algorithm, SkipReason> {
        parse(text).map(|key| key.algorithm())
    }

    /// A key of each algorithm is read as it is written by a client: with its
    /// armour in 64-character lines, as the DER alone in the same lines, in one
    /// line with or without the armour, and with the line breaks of Windows.
    #[test]
    fn each_algorithm_is_read_from_the_text_clients_write() {
        for (der, algorithm_of_it) in [
            (testing::es256_der(), Algorithm::Es256),
            (testing::eddsa_der(), Algorithm::EdDsa),
            (testing::rs256_der(), Algorithm::Rs256),
        ] {
            for armour in [
                Armour::Lines,
                Armour::BareLines,
                Armour::OneLine,
                Armour::BareOneLine,
                Armour::Crlf,
                Armour::Indented,
            ] {
                let text = testing::pem(&der, armour);
                assert_eq!(algorithm(&text), Ok(algorithm_of_it), "{armour:?}: {text}");
            }
        }
    }

    /// The same key spelled with the base64url alphabet and no padding, which
    /// no PEM does, is the same key.
    #[test]
    fn a_key_in_the_other_alphabet_is_read() {
        use base64::Engine as _;
        let der = testing::eddsa_der();
        let url_safe = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&der);
        assert_eq!(algorithm(&url_safe), Ok(Algorithm::EdDsa));
    }

    #[test]
    fn a_key_for_another_algorithm_is_unsupported() {
        for der in [testing::other_curve_der(), testing::ed448_der()] {
            let text = testing::pem(&der, Armour::Lines);
            assert_eq!(
                algorithm(&text),
                Err(SkipReason::UnsupportedAlgorithm),
                "{text}"
            );
        }
    }

    #[test]
    fn an_rsa_key_under_2048_bits_is_too_small() {
        let text = testing::pem(&testing::rsa_der(1024), Armour::Lines);
        assert_eq!(algorithm(&text), Err(SkipReason::RsaTooSmall(1024)));
    }

    /// The text is a key, or it is not read: other PEM labels, other PKCS
    /// forms, damage anywhere, and text that isn't base64.
    #[test]
    fn text_that_is_not_a_pkcs8_key_is_unreadable() {
        let der = testing::es256_der();
        let good = testing::pem(&der, Armour::Lines);
        let relabelled = |label: &str| {
            good.replace("PRIVATE KEY", &format!("{label} PRIVATE KEY"))
                .replace("BEGIN  ", "BEGIN ")
        };
        let mut truncated = der.clone();
        truncated.truncate(der.len() - 1);
        let mut extended = der.clone();
        extended.push(0);

        let cases = [
            ("empty", String::new()),
            ("blank", " \n ".to_string()),
            ("armour alone", format!("{ARMOUR_BEGIN}\n{ARMOUR_END}\n")),
            ("not base64", "not a key at all".to_string()),
            ("EC label", relabelled("EC")),
            ("RSA label", relabelled("RSA")),
            ("encrypted label", relabelled("ENCRYPTED")),
            ("the DER cut short", testing::pem(&truncated, Armour::Lines)),
            (
                "the DER with a byte too many",
                testing::pem(&extended, Armour::Lines),
            ),
            ("a half of it", good[..good.len() / 2].to_string()),
            ("SEC1", testing::pem(&testing::inner(&der), Armour::Lines)),
            (
                "PKCS#1",
                testing::pem(&testing::inner(&testing::rs256_der()), Armour::Lines),
            ),
        ];
        for (name, text) in cases {
            assert_eq!(
                algorithm(&text),
                Err(SkipReason::KeyUnreadable),
                "{name}: {text}"
            );
        }
    }

    /// A key whose algorithm identifier is right and whose key is not is
    /// unreadable rather than a key of that algorithm: an all-zero P-256
    /// scalar, and an Ed25519 key of the wrong length.
    #[test]
    fn a_key_that_fails_its_algorithms_own_checks_is_unreadable() {
        for der in [testing::es256_zero_scalar_der(), testing::eddsa_short_der()] {
            let text = testing::pem(&der, Armour::Lines);
            assert_eq!(algorithm(&text), Err(SkipReason::KeyUnreadable), "{text}");
        }
    }

    /// An RSA key whose primes don't make its modulus is unreadable.
    #[test]
    fn an_rsa_key_that_does_not_add_up_is_unreadable() {
        let text = testing::pem(&testing::rsa_wrong_modulus_der(), Armour::Lines);
        assert_eq!(algorithm(&text), Err(SkipReason::KeyUnreadable));
    }

    /// Text longer than any key is, and a key longer than any kpa reads, are
    /// too large to read; one at the limits is read as far as its DER. (These
    /// bytes are not a key.)
    #[test]
    fn text_and_keys_over_the_caps_are_not_read() {
        let der_at_the_cap = vec![0u8; MAX_KEY_LEN];
        let text = testing::pem(&der_at_the_cap, Armour::OneLine);
        assert!(
            text.len() < MAX_KEY_TEXT_LEN,
            "sanity: the DER fits the text"
        );
        assert_eq!(pkcs8(&text).map(|der| der.len()), Ok(MAX_KEY_LEN));

        // The same bytes with white space up to the limit of the text, and one
        // past it.
        let padded = |len: usize| format!("{text}{}", " ".repeat(len - text.len()));
        assert!(pkcs8(&padded(MAX_KEY_TEXT_LEN)).is_ok());
        assert_eq!(
            pkcs8(&padded(MAX_KEY_TEXT_LEN + 1)).err(),
            Some(SkipReason::KeyTooLarge)
        );

        let der_over_the_cap = vec![0u8; MAX_KEY_LEN + 1];
        let text = testing::pem(&der_over_the_cap, Armour::OneLine);
        assert!(
            text.len() < MAX_KEY_TEXT_LEN,
            "sanity: the DER is what is over"
        );
        assert_eq!(pkcs8(&text).err(), Some(SkipReason::KeyTooLarge));
        assert_eq!(algorithm(&text), Err(SkipReason::KeyTooLarge));
    }

    #[test]
    fn algorithms_are_named_as_webauthn_names_them() {
        assert_eq!(Algorithm::Es256.to_string(), "ES256");
        assert_eq!(Algorithm::EdDsa.to_string(), "EdDSA");
        assert_eq!(Algorithm::Rs256.to_string(), "RS256");
    }
}
