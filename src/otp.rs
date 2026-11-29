//! One-time passwords: the code of the moment, made from the seed an entry
//! stores (`docs/threat-model.md` G-3).
//!
//! The seed comes out of `databases` only as a derive-only value, and this is
//! the one place outside tests that reads it, as `ssh` is the one that reads
//! an attachment (`clippy.toml` allows nothing else): a code leaves the
//! process, the seed never does.
//!
//! Two conventions are read. The de-facto standard is an `otp` field holding
//! an `otpauth://` URL. KeePass 2.x's built-in TOTP is a seed in
//! `TimeOtp-Secret-Base32`, `-Hex`, `-Base64` or `TimeOtp-Secret` (the text's
//! own bytes), with the optional `TimeOtp-Length`, `-Period` and `-Algorithm`
//! fields beside it. An entry with several seeds uses the first of `otp` and
//! those, in that order. The older KeeOtp and KeeTrayTOTP layouts stay
//! ordinary fields.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use keepass::db::TOTP;
use zeroize::Zeroizing;

use crate::databases::{Entry, Secret, Value, fields};

/// The longest period, in seconds, an entry may ask for: a day.
const MAX_PERIOD: u64 = 86_400;
/// The most digits an `otp` field may ask a code to have.
const MAX_DIGITS: u32 = 10;
/// The most digits KeePass 2.x allows a `TimeOtp-Length`.
const MAX_TIME_OTP_DIGITS: u32 = 8;
/// What KeePass 2.x makes a code of when the `TimeOtp-*` settings are absent.
const DEFAULT_TIME_OTP_DIGITS: u32 = 6;
const DEFAULT_TIME_OTP_PERIOD: u64 = 30;

/// Whether the entry stores a seed a code can be made from: a non-empty `otp`
/// or `TimeOtp-Secret*` field. Not whether the seed is any good; [`code`]
/// decides that.
pub fn has_seed(entry: &Entry<'_>) -> bool {
    seed(entry).is_some()
}

/// The entry's seed and the key it is stored under: `otp` if there is one,
/// else the first of KeePass 2.x's seeds in [`fields::TIME_OTP_SEEDS`] order.
fn seed<'e>(entry: &'e Entry<'_>) -> Option<(&'e str, Secret<'e, str>)> {
    let rank = |key: &str| {
        if key == fields::OTP {
            return Some(0);
        }
        let position = fields::TIME_OTP_SEEDS.iter().position(|seed| *seed == key);
        position.map(|position| position + 1)
    };
    entry
        .fields()
        .filter_map(|field| {
            let Value::DeriveOnly(secret) = field.value else {
                return None;
            };
            Some((rank(field.key)?, field.key, secret))
        })
        .min_by_key(|(rank, ..)| *rank)
        .map(|(_, key, secret)| (key, secret))
}

/// The code of this moment from the entry's seed. `None` for an entry
/// without one, one that doesn't parse, one whose period or number of digits
/// is outside what a code can be made with, or a clock that can't be read:
/// `copy` reports all of these the same, as a field with nothing to give, and
/// never the parse error, which could echo back raw seed bytes.
///
/// The period and the digits are the entry author's, and the code library
/// divides by the period and raises 10 to the digits without checking either,
/// so a period of 0 or a large number of digits would panic it. Both are
/// checked before it runs: with a period of 1 to 86400 and 1 to 10 digits (a
/// code is under 2^31, so more digits add only zeros) nothing in it can
/// divide by zero or overflow.
pub fn code(entry: &Entry<'_>) -> Option<Zeroizing<String>> {
    let (key, seed) = seed(entry)?;
    // Making the code is deriving from the seed: the one use of it here.
    #[allow(clippy::disallowed_methods)]
    let seed = seed.reveal();
    let totp: TOTP = if key == fields::OTP {
        seed.parse().ok()?
    } else {
        time_otp_url(entry, key, seed)?.parse().ok()?
    };
    if !(1..=MAX_PERIOD).contains(&totp.period) || !(1..=MAX_DIGITS).contains(&totp.digits) {
        return None;
    }
    totp.value_now().ok().map(|code| Zeroizing::new(code.code))
}

/// The `otpauth://` URL that says what the entry's `TimeOtp-*` fields say, so
/// that one parser reads both conventions. `None` for a value KeePass 2.x
/// refuses: a seed that isn't in the encoding of its key or is empty, digits
/// above 8 or not a number, a period that isn't a number, an algorithm it
/// doesn't know.
///
/// The seed goes last, into room reserved for it, so no half-built copy of it
/// is left behind by a reallocation, and every copy is wiped when dropped.
/// Whitespace in a seed that is encoded is skipped, as seeds are often written
/// in groups.
fn time_otp_url(entry: &Entry<'_>, key: &str, seed: &str) -> Option<Zeroizing<String>> {
    let setting = |key: &str| {
        entry
            .fields()
            .find(|field| field.key == key)
            .and_then(|field| field.value.shareable())
            .map(str::trim)
            .filter(|value| !value.is_empty())
    };
    let digits = match setting(fields::TIME_OTP_LENGTH) {
        Some(digits) => digits.parse::<u32>().ok()?,
        None => DEFAULT_TIME_OTP_DIGITS,
    };
    if digits > MAX_TIME_OTP_DIGITS {
        return None;
    }
    let period = match setting(fields::TIME_OTP_PERIOD) {
        Some(period) => period.parse::<u64>().ok()?,
        None => DEFAULT_TIME_OTP_PERIOD,
    };
    let algorithm = match setting(fields::TIME_OTP_ALGORITHM) {
        None | Some("HMAC-SHA-1") => "SHA1",
        Some("HMAC-SHA-256") => "SHA256",
        Some("HMAC-SHA-512") => "SHA512",
        Some(_) => return None,
    };

    let mut url = Zeroizing::new(format!(
        "otpauth://totp/x?digits={digits}&period={period}&algorithm={algorithm}&secret="
    ));
    if key == fields::TIME_OTP_SECRET_BASE32 {
        url.reserve(seed.len());
        let mut empty = true;
        for c in seed.chars().filter(|c| !c.is_whitespace()) {
            empty = false;
            match c {
                'A'..='Z' | '2'..='7' | '=' => url.push(c),
                'a'..='z' => url.push(c.to_ascii_uppercase()),
                _ => return None,
            }
        }
        return (!empty).then_some(url);
    }
    // The other encodings go through the bytes, which the URL carries in
    // base32.
    let bytes: Zeroizing<Vec<u8>> = match key {
        fields::TIME_OTP_SECRET => Zeroizing::new(seed.as_bytes().to_vec()),
        fields::TIME_OTP_SECRET_HEX => decode_hex(seed)?,
        fields::TIME_OTP_SECRET_BASE64 => decode_base64(seed)?,
        _ => return None,
    };
    if bytes.is_empty() {
        return None;
    }
    let base32 = Zeroizing::new(base32::encode(
        base32::Alphabet::Rfc4648 { padding: true },
        &bytes,
    ));
    url.reserve(base32.len());
    url.push_str(&base32);
    Some(url)
}

/// `seed` without its whitespace.
fn without_whitespace(seed: &str) -> Zeroizing<String> {
    Zeroizing::new(seed.chars().filter(|c| !c.is_whitespace()).collect())
}

/// The bytes of a hex seed: an even number of hex digits.
fn decode_hex(seed: &str) -> Option<Zeroizing<Vec<u8>>> {
    let seed = without_whitespace(seed);
    let digits = seed.as_bytes();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(digits.len() / 2));
    for pair in digits.chunks(2) {
        let high = char::from(pair[0]).to_digit(16)?;
        let low = char::from(pair[1]).to_digit(16)?;
        bytes.push((high << 4 | low) as u8);
    }
    Some(bytes)
}

/// The bytes of a standard, padded base64 seed.
fn decode_base64(seed: &str) -> Option<Zeroizing<Vec<u8>>> {
    BASE64
        .decode(without_whitespace(seed).as_bytes())
        .ok()
        .map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::databases::Databases;
    use crate::databases::testing::TestEntry;

    const SEED: &str =
        "otpauth://totp/KeePassXC:none?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&issuer=KeePassXC";

    /// The code, and whether there is a seed, of an entry holding `fields`.
    fn made_from(fields: &[(&str, &str)]) -> (bool, Option<String>) {
        let mut entry = TestEntry::new("site");
        for (key, value) in fields {
            entry = entry.field(key, value);
        }
        let databases = Databases::with_entries_for_test(vec![entry]);
        let open = databases.open("personal").expect("unlocked");
        let entry = open.entries().next().expect("the entry");
        (
            has_seed(&entry),
            code(&entry).map(|code| code.as_str().to_string()),
        )
    }

    /// A valid seed makes a code of the digits it asks for.
    #[test]
    fn a_valid_seed_makes_a_code() {
        let (seed, code) = made_from(&[("otp", SEED)]);

        assert!(seed);
        let code = code.expect("a code");
        assert_eq!(code.len(), 6, "expected a 6-digit code, got {code:?}");
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    /// A seed protected in the user's client makes a code like any other.
    #[test]
    fn a_protected_seed_makes_a_code() {
        let databases = Databases::with_entries_for_test(vec![
            TestEntry::new("site").protected_field("otp", SEED),
        ]);
        let open = databases.open("personal").expect("unlocked");
        let entry = open.entries().next().expect("the entry");

        assert!(code(&entry).is_some());
    }

    /// No `otp` field, or one that doesn't parse as an `otpauth://` URL,
    /// makes no code, and an empty one is no seed. Other spellings of the key
    /// are ordinary fields, and a stored `totp` is no seed.
    #[test]
    fn without_a_valid_seed_there_is_no_code() {
        assert_eq!(made_from(&[]), (false, None));
        assert_eq!(made_from(&[("otp", "not an otpauth url")]), (true, None));
        assert_eq!(made_from(&[("otp", "")]), (false, None));
        assert_eq!(made_from(&[("OTP", SEED)]), (false, None));
        assert_eq!(made_from(&[("totp", SEED)]), (false, None));
        assert_eq!(
            made_from(&[("TimeOtp-Seed", "JBSWY3DPEHPK3PXP")]),
            (false, None)
        );
        assert_eq!(
            made_from(&[("TimeOtp-Secret-Base16", "3132")]),
            (false, None)
        );
        assert_eq!(
            made_from(&[("timeotp-secret-base32", "JBSWY3DPEHPK3PXP")]),
            (false, None)
        );
    }

    const BASE32: &str = "JBSWY3DPEHPK3PXP";

    /// Whether the code of `time_otp` fields is the code of the `otp` URL
    /// that says the same, tried either side of it so that a period ending
    /// between the two can't fail the test.
    fn same_as_url(time_otp: &[(&str, &str)], url: &str) -> bool {
        let before = made_from(&[("otp", url)]).1.expect("a code from the URL");
        let code = made_from(time_otp).1.expect("a code from the fields");
        let after = made_from(&[("otp", url)]).1.expect("a code from the URL");
        code == before || code == after
    }

    /// KeePass 2.x's built-in TOTP makes the code the equivalent `otp` URL
    /// does: 6 digits, 30 seconds and SHA-1 when its settings are absent,
    /// and the settings when they are there.
    #[test]
    fn a_time_otp_seed_makes_the_code_of_the_equivalent_url() {
        let url = |query: &str| format!("otpauth://totp/x?secret={BASE32}&{query}");

        assert!(same_as_url(
            &[("TimeOtp-Secret-Base32", BASE32)],
            &url("digits=6&period=30&algorithm=SHA1")
        ));
        for (algorithm, name) in [
            ("HMAC-SHA-1", "SHA1"),
            ("HMAC-SHA-256", "SHA256"),
            ("HMAC-SHA-512", "SHA512"),
        ] {
            assert!(
                same_as_url(
                    &[
                        ("TimeOtp-Secret-Base32", BASE32),
                        ("TimeOtp-Length", "8"),
                        ("TimeOtp-Period", "3600"),
                        ("TimeOtp-Algorithm", algorithm),
                    ],
                    &url(&format!("digits=8&period=3600&algorithm={name}"))
                ),
                "{algorithm}"
            );
        }
        // Empty settings are absent ones.
        assert!(same_as_url(
            &[
                ("TimeOtp-Secret-Base32", BASE32),
                ("TimeOtp-Length", " "),
                ("TimeOtp-Period", ""),
                ("TimeOtp-Algorithm", ""),
            ],
            &url("digits=6&period=30")
        ));
    }

    /// A seed protected in the user's client, written in lower-case groups
    /// without padding, makes the code of the plain one.
    #[test]
    fn a_time_otp_seed_may_be_grouped_lower_case_and_unpadded() {
        let plain = "JBSWY3DPEE";
        let url = format!("otpauth://totp/x?secret={plain}======&digits=6&period=3600");
        let databases = Databases::with_entries_for_test(vec![
            TestEntry::new("site")
                .protected_field("TimeOtp-Secret-Base32", "jbsw y3dp\nee")
                .field("TimeOtp-Period", "3600"),
        ]);
        let open = databases.open("personal").expect("unlocked");
        let entry = open.entries().next().expect("the entry");

        assert!(has_seed(&entry));
        let code = code(&entry).expect("a code");
        let wanted = made_from(&[("otp", &url)]).1.expect("a code from the URL");
        assert_eq!(code.as_str(), wanted);
    }

    /// The same seed in each of KeePass 2.x's encodings makes the same code.
    #[test]
    fn every_time_otp_encoding_makes_the_code_of_its_bytes() {
        // The bytes of RFC 6238's SHA-1 seed.
        let url = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=3600";
        for (key, seed) in [
            ("TimeOtp-Secret", "12345678901234567890"),
            (
                "TimeOtp-Secret-Hex",
                "3132333435363738393031323334353637383930",
            ),
            (
                "TimeOtp-Secret-Hex",
                "31323334 35363738 39303132 33343536 37383930",
            ),
            ("TimeOtp-Secret-Base32", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("TimeOtp-Secret-Base64", "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA="),
            ("TimeOtp-Secret-Base64", "MTIzNDU2 Nzg5MDEy\nMzQ1Njc4OTA="),
        ] {
            assert!(
                same_as_url(
                    &[
                        (key, seed),
                        ("TimeOtp-Length", "8"),
                        ("TimeOtp-Period", "3600"),
                    ],
                    url
                ),
                "{key} {seed:?}"
            );
        }
    }

    /// An entry with several seeds is read from `otp`, else the first of
    /// base32, hex, base64 and text.
    #[test]
    fn the_first_seed_present_is_the_one_read() {
        let key_of = |stored: &[&str]| {
            let mut entry = TestEntry::new("site");
            for key in stored {
                entry = entry.field(key, "JBSWY3DPEHPK3PXP");
            }
            let databases = Databases::with_entries_for_test(vec![entry]);
            let open = databases.open("personal").expect("unlocked");
            let entry = open.entries().next().expect("the entry");
            seed(&entry).map(|(key, _)| key.to_string())
        };

        assert_eq!(key_of(&[]), None);
        assert_eq!(
            key_of(&[
                "TimeOtp-Secret",
                "TimeOtp-Secret-Hex",
                "TimeOtp-Secret-Base64",
                "TimeOtp-Secret-Base32",
            ])
            .as_deref(),
            Some("TimeOtp-Secret-Base32")
        );
        assert_eq!(
            key_of(&[
                "TimeOtp-Secret",
                "TimeOtp-Secret-Base64",
                "TimeOtp-Secret-Hex"
            ])
            .as_deref(),
            Some("TimeOtp-Secret-Hex")
        );
        assert_eq!(
            key_of(&["TimeOtp-Secret", "TimeOtp-Secret-Base64"]).as_deref(),
            Some("TimeOtp-Secret-Base64")
        );
        assert_eq!(
            key_of(&["TimeOtp-Secret-Base32", "otp"]).as_deref(),
            Some("otp")
        );
    }

    /// An entry with both seeds uses `otp`, so that what other clients that
    /// read it show is what kpa copies.
    #[test]
    fn an_otp_field_wins_over_a_time_otp_seed() {
        let url = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8";
        let (seed, code) =
            made_from(&[("TimeOtp-Secret-Base32", "GEZDGNBVGY3TQOJQ"), ("otp", url)]);

        assert!(seed);
        assert_eq!(code.expect("a code").len(), 8);
    }

    /// `TimeOtp-Secret-Base32` alone is a seed, and a setting without one
    /// isn't.
    #[test]
    fn a_time_otp_seed_is_a_seed_and_its_settings_are_not() {
        for key in [
            "TimeOtp-Secret",
            "TimeOtp-Secret-Hex",
            "TimeOtp-Secret-Base32",
            "TimeOtp-Secret-Base64",
        ] {
            assert!(made_from(&[(key, BASE32)]).0, "{key}");
        }
        assert_eq!(
            made_from(&[("TimeOtp-Period", "60"), ("TimeOtp-Length", "8")]),
            (false, None)
        );
    }

    /// What KeePass 2.x refuses makes no code: a seed that isn't base32,
    /// digits above 8, a period outside 1 to 86400, an unknown algorithm. A
    /// seed or a setting can't add a parameter to the URL it is made into.
    #[test]
    fn a_time_otp_entry_keepass_would_refuse_makes_no_code() {
        let with = |setting: (&str, &str)| made_from(&[("TimeOtp-Secret-Base32", BASE32), setting]);
        for setting in [
            ("TimeOtp-Length", "9"),
            ("TimeOtp-Length", "0"),
            ("TimeOtp-Length", "six"),
            ("TimeOtp-Length", "-6"),
            ("TimeOtp-Length", "6&period=0"),
            ("TimeOtp-Period", "0"),
            ("TimeOtp-Period", "86401"),
            ("TimeOtp-Period", "18446744073709551615"),
            ("TimeOtp-Period", "30&digits=100"),
            ("TimeOtp-Algorithm", "MD5"),
            ("TimeOtp-Algorithm", "SHA1"),
            ("TimeOtp-Algorithm", "HMAC-SHA-1&digits=100"),
        ] {
            assert_eq!(with(setting), (true, None), "{setting:?}");
        }
        for (key, seed) in [
            ("TimeOtp-Secret-Hex", "313"),
            ("TimeOtp-Secret-Hex", "31zz"),
            ("TimeOtp-Secret-Hex", " "),
            ("TimeOtp-Secret-Hex", "3132&period=1"),
            ("TimeOtp-Secret-Base64", "MTIz!"),
            ("TimeOtp-Secret-Base64", "MTI"),
            ("TimeOtp-Secret-Base64", " "),
            ("TimeOtp-Secret-Base64", "MTIz&period=1"),
            ("TimeOtp-Secret-Base32", " "),
        ] {
            assert_eq!(made_from(&[(key, seed)]), (true, None), "{key} {seed:?}");
        }
        for seed in [
            "not base32!",
            "JBSWY3DPEHPK3PXP&digits=100",
            "JBSWY3DPEHPK3PXP#",
            "JBSWY3DPEHPK3PXP%41",
            "JBSWY3DP1",
            "ÀBCDEFGH",
        ] {
            assert_eq!(
                made_from(&[("TimeOtp-Secret-Base32", seed)]),
                (true, None),
                "{seed:?}"
            );
        }
    }

    /// An `otp` field's period and number of digits are the entry author's:
    /// a period of 0 or a huge number of digits would panic the code library,
    /// so such a field has no code, as an unparsable one has none, and the
    /// bounds themselves still give one.
    #[test]
    fn a_period_or_digit_count_a_code_cannot_be_made_with_makes_no_code() {
        let url = |query: &str| format!("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&{query}");
        for query in [
            "period=0&digits=6",
            "period=86401&digits=6",
            "period=18446744073709551615&digits=6",
            "period=30&digits=0",
            "period=30&digits=11",
            "period=30&digits=19",
            "period=30&digits=20",
            "period=30&digits=100",
            "period=0&digits=100",
        ] {
            assert_eq!(made_from(&[("otp", &url(query))]), (true, None), "{query}");
        }
        for (query, length) in [
            ("period=1&digits=1", 1),
            ("period=30&digits=6", 6),
            ("period=86400&digits=10", 10),
            ("digits=8", 8),
            ("", 8),
        ] {
            let (_, code) = made_from(&[("otp", &url(query))]);
            let code = code.unwrap_or_else(|| panic!("a code for {query:?}"));
            assert_eq!(code.len(), length, "{query}");
            assert!(code.chars().all(|c| c.is_ascii_digit()), "{query}");
        }
    }
}
