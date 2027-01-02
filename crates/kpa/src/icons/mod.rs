//! The icon an entry shows, for a front end to name and to send: one of
//! KeePass's standard icons, or an image the database holds
//! (`docs/protocol.md` § Icons, `docs/threat-model.md` A-3).
//!
//! [`of`] is the one decision about it, so every front end gives the same
//! answer:
//!
//! - An entry whose title or URL the user marked protected has no icon: a
//!   favicon names its site, and would reveal one the user chose to hide.
//! - The default key (standard icon 0) and an icon number KeePass has no icon
//!   for are no icon: the front end draws its own.
//! - A custom icon is only named if it is an image kpa serves: a PNG, JPEG or
//!   GIF within a size and dimension cap (`image`). One that is not is no
//!   icon. (KeePass keeps no standard number beside a custom icon, so there
//!   is none to fall back to.)

mod budget;
mod image;

pub use budget::Budget;

use uuid::Uuid;

use kpa_core::databases::{Entry, StoredIcon, StoredImage, fields};

/// The highest standard icon number: KeePass has 69 icons, numbered from 0.
const LAST_STANDARD: usize = 68;

/// What an entry shows.
pub enum Icon<'a> {
    /// One of KeePass's standard icons, 1 to 68. The front end draws it.
    Standard(u8),
    /// An image of the database that passed the checks.
    Custom(CustomIcon<'a>),
}

/// A custom icon that is a PNG, JPEG or GIF of at most 64 KiB and 256 by 256
/// pixels.
pub struct CustomIcon<'a> {
    image: StoredImage<'a>,
    mime: &'static str,
}

impl CustomIcon<'_> {
    pub fn id(&self) -> Uuid {
        self.image.id()
    }

    /// `image/png`, `image/jpeg` or `image/gif`.
    pub fn mime(&self) -> &'static str {
        self.mime
    }

    pub fn bytes(&self) -> &[u8] {
        self.image.bytes()
    }
}

/// The icon `entry` shows, if kpa names one.
pub fn of<'a>(entry: &Entry<'a>) -> Option<Icon<'a>> {
    let protected = entry.fields().map(|field| (field.key, field.protected));
    if hides_its_site(protected) {
        return None;
    }
    match entry.icon()? {
        StoredIcon::Standard(number) => standard(number).map(Icon::Standard),
        StoredIcon::Custom(image) => {
            let mime = image::mime(image.bytes())?;
            Some(Icon::Custom(CustomIcon { image, mime }))
        }
    }
}

/// Whether the fields, as (key, protected) pairs, include a protected title
/// or a protected URL: `URL` or any extra URL (`KP2A_URL*`) that matching
/// reads as one of the entry's URLs.
fn hides_its_site<'a>(fields: impl IntoIterator<Item = (&'a str, bool)>) -> bool {
    fields
        .into_iter()
        .any(|(key, protected)| protected && (key == fields::TITLE || fields::is_url(key)))
}

/// The number as a standard icon the front end draws: 1 to 68.
fn standard(number: usize) -> Option<u8> {
    match number {
        1..=LAST_STANDARD => u8::try_from(number).ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kpa_core::databases::Databases;
    use kpa_core::databases::testing::TestEntry;

    #[test]
    fn a_protected_title_or_url_hides_the_icon() {
        assert!(hides_its_site([("Title", true)]));
        assert!(hides_its_site([("UserName", false), ("URL", true)]));
        assert!(!hides_its_site([("Title", false), ("URL", false)]));
        assert!(!hides_its_site([("Password", true), ("UserName", true)]));
        assert!(!hides_its_site([]));
        // Keys are exact: `url` is a field of its own.
        assert!(!hides_its_site([("url", true), ("title", true)]));
        // Nor is a field that only ends like an extra URL.
        assert!(!hides_its_site([("NotKP2A_URL", true)]));
        assert!(hides_its_site([("URL", false), ("KP2A_URL", true)]));
        assert!(hides_its_site([("URL", false), ("KP2A_URL_2", true)]));
    }

    #[test]
    fn only_numbers_1_to_68_are_standard_icons() {
        assert_eq!(standard(0), None);
        assert_eq!(standard(1), Some(1));
        assert_eq!(standard(68), Some(68));
        assert_eq!(standard(69), None);
        assert_eq!(standard(usize::MAX), None);
    }

    fn png() -> Vec<u8> {
        let mut bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        bytes.extend_from_slice(&[0, 0, 0, 16, 0, 0, 0, 16]);
        bytes
    }

    /// What `of` says of each entry, as `(standard number, custom mime)`.
    fn shown(entries: Vec<TestEntry>) -> Vec<(Option<u8>, Option<&'static str>)> {
        let databases = Databases::with_entries_for_test(entries);
        let open = databases.open("personal").ok().unwrap();
        open.entries()
            .map(|entry| match of(&entry) {
                None => (None, None),
                Some(Icon::Standard(number)) => (Some(number), None),
                Some(Icon::Custom(custom)) => (None, Some(custom.mime())),
            })
            .collect()
    }

    #[test]
    fn an_entry_shows_its_standard_or_custom_icon() {
        assert_eq!(
            shown(vec![
                TestEntry::new("none"),
                TestEntry::new("default").standard_icon(0),
                TestEntry::new("standard").standard_icon(5),
                TestEntry::new("beyond").standard_icon(69),
                TestEntry::new("custom").custom_icon(png()),
                TestEntry::new("svg").custom_icon("<svg/>"),
            ]),
            [
                (None, None),
                (None, None),
                (Some(5), None),
                (None, None),
                (None, Some("image/png")),
                (None, None),
            ]
        );
    }

    #[test]
    fn an_entry_with_a_protected_title_or_url_shows_no_icon() {
        assert_eq!(
            shown(vec![
                TestEntry::new("")
                    .protected_field("Title", "hidden")
                    .standard_icon(5),
                TestEntry::new("shown")
                    .protected_field("URL", "https://hidden.test")
                    .custom_icon(png()),
                TestEntry::new("shown")
                    .protected_field("Password", "pw")
                    .standard_icon(6),
            ]),
            [(None, None), (None, None), (Some(6), None)]
        );
    }

    #[test]
    fn an_entry_with_a_protected_extra_url_shows_no_icon() {
        assert_eq!(
            shown(vec![
                TestEntry::new("kp2a")
                    .field("URL", "https://example.com")
                    .protected_field("KP2A_URL", "https://hidden.test")
                    .custom_icon(png()),
                TestEntry::new("kp2a 2")
                    .field("URL", "https://example.com")
                    .protected_field("KP2A_URL_2", "https://hidden.test")
                    .standard_icon(5),
                TestEntry::new("plain")
                    .field("URL", "https://example.com")
                    .field("KP2A_URL", "https://other.test")
                    .standard_icon(6),
            ]),
            [(None, None), (None, None), (Some(6), None)]
        );
    }
}
