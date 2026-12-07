//! Test helpers for the unit tests of this subsystem and of the front ends
//! that use it: throwaway keys of each algorithm, written as KeePass clients
//! write them, and entries that hold passkeys.

use std::sync::Mutex;

use base64::Engine as _;
use ed25519_dalek::SigningKey;
use p256::pkcs8::der::Encode as _;
use p256::pkcs8::der::asn1::{AnyRef, OctetStringRef};
use p256::pkcs8::spki::{AlgorithmIdentifierRef, ObjectIdentifier};
use p256::pkcs8::{EncodePrivateKey as _, PrivateKeyInfoRef};
use rsa::rand_core::{TryCryptoRng, TryRng};

use super::Algorithm;
use crate::databases::testing::TestEntry;

/// The scalar of the P-256 key every test shares, and the seed of its Ed25519
/// key. Nothing about them is secret.
const P256_SCALAR: [u8; 32] = [7; 32];
const ED25519_SEED: [u8; 32] = [9; 32];

/// A deterministic, non-cryptographic stand-in for `OsRng`: these tests only
/// need *a* valid RSA key, the same one every run.
struct TestRng(u64);

impl TestRng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl TryRng for TestRng {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.next() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.next())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for TestRng {}

/// PKCS#8 of a P-256 key.
pub(crate) fn es256_der() -> Vec<u8> {
    let key = p256::SecretKey::from_slice(&P256_SCALAR).expect("a valid scalar");
    key.to_pkcs8_der().expect("encodes").as_bytes().to_vec()
}

/// PKCS#8 of an Ed25519 key.
pub(crate) fn eddsa_der() -> Vec<u8> {
    let key = SigningKey::from_bytes(&ED25519_SEED);
    key.to_pkcs8_der().expect("encodes").as_bytes().to_vec()
}

/// The RSA keys made so far, by size in bits, as PKCS#8.
type RsaKeys = Vec<(usize, Vec<u8>)>;

/// PKCS#8 of an RSA key of `bits` bits: made once per size and per test
/// binary, since making one takes a while and many tests want the same one.
pub(crate) fn rsa_der(bits: usize) -> Vec<u8> {
    static KEYS: Mutex<RsaKeys> = Mutex::new(Vec::new());
    let mut keys = KEYS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, der)) = keys.iter().find(|(known, _)| *known == bits) {
        return der.clone();
    }
    let key = rsa::PrivateKey::new(&mut TestRng(bits as u64), bits).expect("key generation");
    let der = key.to_pkcs8_der().expect("encodes").as_bytes().to_vec();
    keys.push((bits, der.clone()));
    der
}

/// PKCS#8 of an RSA key of the smallest size kpa signs with.
pub(crate) fn rs256_der() -> Vec<u8> {
    rsa_der(2048)
}

/// A PKCS#8 key over an elliptic curve other than P-256, P-384. What the key
/// says is not a key: the algorithm identifier alone says kpa can't sign with
/// it.
pub(crate) fn other_curve_der() -> Vec<u8> {
    const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
    pkcs8_of(
        p256::elliptic_curve::ALGORITHM_OID,
        Some(SECP384R1),
        &[0x30, 0x00],
    )
}

/// A PKCS#8 key of an algorithm that isn't one of the three, Ed448.
pub(crate) fn ed448_der() -> Vec<u8> {
    const ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");
    pkcs8_of(ED448, None, &[0x04, 0x00])
}

/// A PKCS#8 whose algorithm is Ed25519 and whose key is one byte short.
pub(crate) fn eddsa_short_der() -> Vec<u8> {
    let mut inner = vec![0x04, 31];
    inner.extend([5; 31]);
    pkcs8_of(ed25519_dalek::pkcs8::ALGORITHM_OID, None, &inner)
}

fn pkcs8_of(
    algorithm: ObjectIdentifier,
    parameters: Option<ObjectIdentifier>,
    key: &[u8],
) -> Vec<u8> {
    let algorithm = AlgorithmIdentifierRef {
        oid: algorithm,
        parameters: parameters.as_ref().map(AnyRef::from),
    };
    PrivateKeyInfoRef::new(algorithm, OctetStringRef::new(key).expect("a short key"))
        .to_der()
        .expect("encodes")
}

/// The bytes `der` wraps: SEC1 for a P-256 key, PKCS#1 for an RSA key. What a
/// client writes under an `EC PRIVATE KEY` or an `RSA PRIVATE KEY` label.
pub(crate) fn inner(der: &[u8]) -> Vec<u8> {
    PrivateKeyInfoRef::try_from(der)
        .expect("PKCS#8")
        .private_key
        .as_bytes()
        .to_vec()
}

/// `der` with its P-256 scalar zeroed, which is no key.
pub(crate) fn es256_zero_scalar_der() -> Vec<u8> {
    let der = es256_der();
    let at = der
        .windows(P256_SCALAR.len())
        .position(|window| window == P256_SCALAR)
        .expect("the scalar is in its PKCS#8");
    let mut zeroed = der;
    zeroed[at..at + P256_SCALAR.len()].fill(0);
    zeroed
}

/// The RSA key of `rs256_der` with one bit of its modulus flipped, so that
/// its primes don't make it.
pub(crate) fn rsa_wrong_modulus_der() -> Vec<u8> {
    let mut der = rs256_der();
    // The modulus is the first 257 bytes of the PKCS#1 key a few dozen bytes in.
    der[60] ^= 1;
    der
}

/// How a client lays out the key's text.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Armour {
    /// `BEGIN` and `END` lines around lines of 64 characters, as PEM is.
    Lines,
    /// Lines of 64 characters and no `BEGIN` and `END`.
    BareLines,
    /// `BEGIN`, the key and `END` in one line.
    OneLine,
    /// The key alone, in one line.
    BareOneLine,
    /// As `Lines`, with Windows line breaks.
    Crlf,
    /// As `Lines`, each line indented.
    Indented,
}

/// `der` as the text a client stores.
pub(crate) fn pem(der: &[u8], armour: Armour) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
        .collect();
    let (begin, end) = ("-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----");
    match armour {
        Armour::Lines => format!("{begin}\n{}\n{end}\n", lines.join("\n")),
        Armour::BareLines => lines.join("\n"),
        Armour::OneLine => format!("{begin}{encoded}{end}"),
        Armour::BareOneLine => encoded,
        Armour::Crlf => format!("{begin}\r\n{}\r\n{end}\r\n", lines.join("\r\n")),
        Armour::Indented => {
            let body: Vec<String> = lines.iter().map(|line| format!("    {line}")).collect();
            format!("    {begin}\n{}\n    {end}\n", body.join("\n"))
        }
    }
}

/// Whether `signature` is `message` signed with the key of `algorithm` that
/// these helpers make (`es256_der`, `eddsa_der`, `rs256_der`), checked with its
/// public half, as a site checks it: ASN.1 DER for ES256, the raw 64 bytes for
/// EdDSA, PKCS#1 v1.5 with SHA-256 for RS256.
pub(crate) fn verifies(algorithm: Algorithm, message: &[u8], signature: &[u8]) -> bool {
    use signature::Verifier as _;

    match algorithm {
        Algorithm::Es256 => {
            use p256::pkcs8::DecodePrivateKey as _;
            let key = p256::ecdsa::SigningKey::from_pkcs8_der(&es256_der()).expect("a key");
            p256::ecdsa::Signature::from_der(signature).is_ok_and(|signature| {
                p256::ecdsa::VerifyingKey::from(&key)
                    .verify(message, &signature)
                    .is_ok()
            })
        }
        Algorithm::EdDsa => {
            use ed25519_dalek::pkcs8::DecodePrivateKey as _;
            let key = SigningKey::from_pkcs8_der(&eddsa_der()).expect("a key");
            ed25519_dalek::Signature::from_slice(signature)
                .is_ok_and(|signature| key.verifying_key().verify(message, &signature).is_ok())
        }
        Algorithm::Rs256 => {
            use rsa::pkcs8::DecodePrivateKey as _;
            let key = rsa::PrivateKey::from_pkcs8_der(&rs256_der()).expect("a key");
            let public = rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key.to_public_key());
            rsa::pkcs1v15::Signature::try_from(signature)
                .is_ok_and(|signature| public.verify(message, &signature).is_ok())
        }
    }
}

/// The base64url, unpadded text KeePass clients write ids in.
pub(crate) fn id_text(id: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(id)
}

/// An entry that holds a passkey the way a KeePass client writes one: the
/// relying party as an ordinary attribute, and the credential id, the user
/// handle and the private key, whose text is `key`, as protected ones. A test
/// adds the username, the flags and the rest of the entry.
pub(crate) fn passkey_entry(title: &str, relying_party: &str, key: &str) -> TestEntry {
    TestEntry::new(title)
        .field("KPEX_PASSKEY_RELYING_PARTY", relying_party)
        .protected_field("KPEX_PASSKEY_CREDENTIAL_ID", &id_text(CREDENTIAL_ID))
        .protected_field("KPEX_PASSKEY_USER_HANDLE", &id_text(USER_HANDLE))
        .protected_field("KPEX_PASSKEY_PRIVATE_KEY_PEM", key)
}

/// The credential id and user handle of `passkey_entry`.
pub(crate) const CREDENTIAL_ID: &[u8] = b"credential-id-0123456789";
pub(crate) const USER_HANDLE: &[u8] = b"user-handle-0123";
