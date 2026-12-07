//! The client data kpa writes and signs: what a browser writes of a sign-in
//! for the site to check (`docs/browser.md` § 7.5). The page doesn't write it,
//! so what it says is what kpa checked.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::frontends::browser::origin::Origin;

/// The client data of one sign-in, and the SHA-256 the signature covers.
pub(super) struct ClientData {
    pub(super) json: Vec<u8>,
    pub(super) hash: [u8; 32],
}

impl ClientData {
    /// The JSON object WebAuthn's serialization gives a sign-in: its type,
    /// `challenge` as base64url, the `origin` kpa checked as the page's, and
    /// `crossOrigin` false, in that order and with no white space. Nothing in
    /// it needs JSON escaping: base64url is made of letters, digits, `-` and
    /// `_`, and a checked origin of those, `.`, `:` and `[`, `]`.
    pub(super) fn new(challenge: &[u8], origin: &Origin) -> ClientData {
        let json = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
            URL_SAFE_NO_PAD.encode(challenge),
        )
        .into_bytes();
        let hash = Sha256::digest(&json).into();
        ClientData { json, hash }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(challenge: &[u8], origin: &str) -> String {
        let origin = Origin::parse(origin).expect("an origin");
        String::from_utf8(ClientData::new(challenge, &origin).json).expect("UTF-8")
    }

    /// Byte for byte, as a browser writes it.
    #[test]
    fn the_client_data_is_the_object_a_browser_writes() {
        assert_eq!(
            data(&[1, 2, 3], "https://github.com"),
            r#"{"type":"webauthn.get","challenge":"AQID","origin":"https://github.com","crossOrigin":false}"#
        );
    }

    /// The origin is the checked one: a port only where it isn't the default,
    /// and nothing the page's URL had after it.
    #[test]
    fn the_origin_is_written_from_what_was_checked() {
        for (origin, written) in [
            ("https://github.com:443/login?x=1#y", "https://github.com"),
            ("https://github.com:8443", "https://github.com:8443"),
            ("http://localhost", "http://localhost"),
            ("http://localhost:3000/a", "http://localhost:3000"),
            ("https://GitHub.com.", "https://github.com"),
            ("https://user:secret@github.com", "https://github.com"),
        ] {
            let text = data(&[1, 2, 3], origin);
            assert!(
                text.contains(&format!(r#""origin":"{written}","crossOrigin":false}}"#)),
                "{origin}: {text}"
            );
        }
    }

    /// The challenge is base64url without padding, of whatever bytes it has.
    #[test]
    fn the_challenge_is_base64url_without_padding() {
        let challenge = |bytes: &[u8]| {
            let text = data(bytes, "https://github.com");
            let after = text.split(r#""challenge":""#).nth(1).expect("a challenge");
            after.split('"').next().expect("closed").to_string()
        };

        assert_eq!(challenge(&[]), "");
        assert_eq!(challenge(&[0xfb, 0xff, 0xbf]), "-_-_");
        assert_eq!(challenge(&[0xfb]), "-w");
        assert_eq!(challenge(&[0xfb, 0xff]), "-_8");
        assert_eq!(challenge(&[0; 32]), "A".repeat(43));
    }

    /// The signature covers the hash of exactly these bytes.
    #[test]
    fn the_hash_is_the_sha256_of_the_json() {
        let origin = Origin::parse("https://github.com").expect("an origin");
        let client_data = ClientData::new(&[1, 2, 3], &origin);

        assert_eq!(client_data.hash[..], Sha256::digest(&client_data.json)[..]);
        let other = ClientData::new(&[1, 2, 4], &origin);
        assert_ne!(client_data.hash, other.hash);
    }
}
