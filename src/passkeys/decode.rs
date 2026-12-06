//! Reading the base64 a KeePass client stores a passkey's ids and key in
//! (`docs/passkeys.md` § 4.1): clients differ in the alphabet, the padding and
//! the line breaks they write, and all of those are read.

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use zeroize::Zeroizing;

const CONFIG: GeneralPurposeConfig =
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);
const URL_SAFE: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, CONFIG);
const STANDARD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, CONFIG);

/// What `text` says, read as base64url or as standard base64, with or without
/// padding. White space anywhere in it is skipped, so a key broken into lines
/// with `\n` or `\r\n`, or indented, reads as it does without. `None` if it is
/// neither, mixes the two alphabets, or says nothing.
///
/// The text may be a private key or an id a site could be told apart by, so
/// the copies made here are wiped when they are dropped, and none is left
/// behind by a buffer that grew.
pub(super) fn bytes(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut compact = Zeroizing::new(String::with_capacity(text.len()));
    compact.extend(text.chars().filter(|c| !c.is_ascii_whitespace()));
    [URL_SAFE, STANDARD]
        .iter()
        .find_map(|engine| decode_with(engine, compact.as_bytes()))
        .filter(|decoded| !decoded.is_empty())
}

fn decode_with(engine: &GeneralPurpose, encoded: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut decoded = Zeroizing::new(vec![0; base64::decoded_len_estimate(encoded.len())]);
    let len = engine.decode_slice(encoded, &mut decoded).ok()?;
    decoded.truncate(len);
    Some(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `0xfb 0xff 0xbf` is `+/+/` in standard base64 and `-_-_` in base64url:
    /// the characters that tell the alphabets apart.
    const BYTES: [u8; 3] = [0xfb, 0xff, 0xbf];

    fn read(text: &str) -> Option<Vec<u8>> {
        bytes(text).map(|decoded| decoded.to_vec())
    }

    #[test]
    fn both_alphabets_are_read_with_or_without_padding() {
        for text in ["-_-_", "+/+/", "-_-_\n", " +/+/ "] {
            assert_eq!(read(text), Some(BYTES.to_vec()), "{text:?}");
        }
        for text in ["YQ", "YQ=", "YQ=="] {
            assert_eq!(read(text), Some(b"a".to_vec()), "{text:?}");
        }
        for text in ["YWI", "YWI="] {
            assert_eq!(read(text), Some(b"ab".to_vec()), "{text:?}");
        }
    }

    #[test]
    fn white_space_in_the_text_is_skipped() {
        assert_eq!(read("YW Jj\r\nZGVm\n\t"), Some(b"abcdef".to_vec()));
    }

    #[test]
    fn text_that_is_not_base64_is_not_read() {
        for text in ["-_+/", "YQ=Q", "Y", "a b!", "\u{e9}\u{e9}\u{e9}\u{e9}"] {
            assert_eq!(bytes(text), None, "{text:?}");
        }
    }

    #[test]
    fn text_that_says_nothing_is_not_read() {
        for text in ["", " \n", "="] {
            assert_eq!(bytes(text), None, "{text:?}");
        }
    }
}
