//! Icons on the browser socket: the `icon` of each login and search result,
//! and the one `icons` map of the answer that holds the images the custom ones
//! name (`docs/browser.md` § 7.4). What an entry's icon is, and whether it may
//! be named or sent, is the [`icons`](crate::icons) subsystem's; this maps it
//! to the wire and keeps an answer within its budget.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::Serialize;
use uuid::Uuid;

use super::Api;
use crate::icons::{self, Budget, Icon};
use kpa_core::databases::Entry;

/// The most base64 icon data one answer carries. The host replaces an answer
/// over 1 MiB with `too_large` (`host`), which would drop the whole list, so
/// the icons that don't fit are left out instead.
pub(super) const BUDGET: usize = 256 * 1024;

/// An entry's icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WireIcon {
    /// One of KeePass's icons, 1 to 68.
    Standard(u8),
    /// An image of the answer's `icons` map, under this id.
    Custom(Uuid),
}

/// What a listing reads of the icon of an entry, under the guard it reads the
/// entry with.
pub(super) struct Shown {
    pub icon: Option<WireIcon>,
    /// What the image of a custom icon is, to decide whether it fits before it
    /// is read again and encoded ([`Api::attach_images`]).
    pub note: Option<Note>,
}

/// The icon `entry` shows, by name.
pub(super) fn shown(entry: &Entry<'_>) -> Shown {
    match icons::of(entry) {
        None => Shown {
            icon: None,
            note: None,
        },
        Some(Icon::Standard(number)) => Shown {
            icon: Some(WireIcon::Standard(number)),
            note: None,
        },
        Some(Icon::Custom(custom)) => Shown {
            icon: Some(WireIcon::Custom(custom.id())),
            note: Some(Note::of(&custom)),
        },
    }
}

/// An image's type and size: what it costs the budget, and what the image
/// is expected to be when it is read again. A listing holds the database's
/// guard, so it takes no more of the image than that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Note {
    mime: &'static str,
    /// The length of its base64.
    cost: usize,
}

impl Note {
    fn of(custom: &icons::CustomIcon<'_>) -> Self {
        Self {
            mime: custom.mime(),
            cost: custom.bytes().len().div_ceil(3) * 4,
        }
    }
}

/// An image of an answer's `icons` map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WireImage {
    pub mime: String,
    /// The image, in base64.
    pub data: String,
}

/// The custom icons an answer's entries name, once each, by id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Images {
    held: BTreeMap<Uuid, WireImage>,
}

impl Images {
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }
}

impl Serialize for Images {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.held.serialize(serializer)
    }
}

/// One row of an answer, as [`Api::attach_images`] takes it.
pub(super) struct Row<'r> {
    pub db: &'r str,
    pub uuid: Uuid,
    pub note: Option<Note>,
    pub icon: &'r mut Option<WireIcon>,
}

impl Api {
    /// Adds the images the icons name to a map, in the order the rows come,
    /// and clears each icon whose image is not in it: one that doesn't fit the
    /// budget, or whose entry the database no longer holds.
    ///
    /// The budget is spent on the rows' notes, which were read with the rows.
    /// Then each database is opened once, whatever the number of its rows, and
    /// only an image that is to be in the answer is read and encoded, once.
    pub(super) fn attach_images<'r>(&self, rows: impl IntoIterator<Item = Row<'r>>) -> Images {
        let mut rows: Vec<Row<'r>> = rows.into_iter().collect();
        let mut budget = Budget::new(BUDGET);
        // The note and the first entry of each image the answer is to hold.
        let mut admitted: BTreeMap<Uuid, (Note, &str, Uuid)> = BTreeMap::new();
        for row in &mut rows {
            let Some(WireIcon::Custom(id)) = *row.icon else {
                continue;
            };
            let fits = match (row.note, admitted.get(&id)) {
                (None, _) => false,
                // Two databases could give different images one id.
                (Some(note), Some((held, _, _))) => note == *held,
                (Some(note), None) => {
                    let fits = budget.admit(id, note.cost);
                    if fits {
                        admitted.insert(id, (note, row.db, row.uuid));
                    }
                    fits
                }
            };
            if !fits {
                *row.icon = None;
            }
        }

        // What is admitted, by the database that holds it.
        let mut by_db: BTreeMap<&str, Vec<(Uuid, Note, Uuid)>> = BTreeMap::new();
        for (&id, &(note, db, uuid)) in &admitted {
            by_db.entry(db).or_default().push((id, note, uuid));
        }
        let mut images = Images::default();
        for (db, wanted) in by_db {
            let Ok(open) = self.databases.open(db) else {
                continue;
            };
            for (id, note, uuid) in wanted {
                if let Some(image) = open
                    .entry(uuid)
                    .and_then(|entry| image_of(&entry, id, note))
                {
                    images.held.insert(id, image);
                }
            }
        }
        for row in &mut rows {
            if let Some(WireIcon::Custom(id)) = *row.icon
                && !images.held.contains_key(&id)
            {
                *row.icon = None;
            }
        }
        images
    }
}

/// The image of the custom icon `entry` shows, if it is the image `id` and
/// `note` name.
fn image_of(entry: &Entry<'_>, id: Uuid, note: Note) -> Option<WireImage> {
    let Some(Icon::Custom(custom)) = icons::of(entry) else {
        return None;
    };
    if custom.id() != id || Note::of(&custom) != note {
        return None;
    }
    Some(WireImage {
        mime: custom.mime().to_string(),
        data: BASE64.encode(custom.bytes()),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::super::proto::{Response, SearchRequest};
    use super::super::testing::{Fixture, fixture, origin, site};
    use super::*;
    use kpa_core::databases::testing::TestEntry;

    /// A 16 by 16 PNG header followed by `padding` filler bytes, which `tag`
    /// makes unlike the filler of any other.
    fn png(tag: u8, padding: usize) -> Vec<u8> {
        let mut bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        bytes.extend_from_slice(&[0, 0, 0, 16, 0, 0, 0, 16]);
        bytes.resize(bytes.len() + padding, tag);
        bytes
    }

    /// JPEGs whose frame header (16 by 16) comes after thousands of fill
    /// bytes, restart markers or empty segments: a walk that follows them
    /// all would name an icon.
    fn slow_to_walk_jpegs() -> Vec<Vec<u8>> {
        [&[0xFF][..], &[0xFF, 0xD0], &[0xFF, 0xE0, 0x00, 0x02]]
            .iter()
            .map(|unit| {
                let mut bytes = vec![0xFF, 0xD8];
                bytes.extend(unit.repeat(10_000));
                bytes.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 0x08, 0, 16, 0, 16]);
                bytes
            })
            .collect()
    }

    /// The answers to `logins` and `search`, as JSON, with the name of the
    /// list each holds.
    fn answers(fx: &Fixture) -> [(&'static str, Value); 2] {
        let logins = fx.api.logins(&origin("https://example.com"));
        let request = SearchRequest {
            origin: origin("https://example.com"),
            query: "shop".to_string(),
        };
        let search = fx.api.search(&request);
        [
            (
                "logins",
                serde_json::to_value(Response::Logins(logins)).expect("serializes"),
            ),
            (
                "results",
                serde_json::to_value(Response::Search(search)).expect("serializes"),
            ),
        ]
    }

    #[test]
    fn logins_and_search_name_icons_and_send_each_custom_image_once() {
        let fx = fixture(&[("personal", true)]);
        fx.databases.install_for_test(
            "personal",
            vec![
                site("shop a", "https://example.com").custom_icon(png(1, 0)),
                site("shop b", "https://example.com").custom_icon(png(1, 0)),
                site("shop c", "https://example.com").custom_icon(png(2, 4)),
                site("shop d", "https://example.com").standard_icon(7),
                site("shop e", "https://example.com"),
                site("shop f", "https://example.com").standard_icon(0),
                site("shop g", "https://example.com").custom_icon("<svg/>"),
                site("shop h", "https://example.com")
                    .protected_field("Title", "hidden")
                    .standard_icon(7),
                // Matches the page through a URL it keeps hidden.
                TestEntry::new("shop j")
                    .protected_field("URL", "https://example.com")
                    .field("UserName", "alice")
                    .field("Password", "x")
                    .custom_icon(png(4, 0)),
                // A plain URL that matches, and an extra URL it keeps hidden.
                site("shop k", "https://example.com")
                    .protected_field("KP2A_URL", "https://hidden.test")
                    .custom_icon(png(5, 0)),
            ],
        );

        for (list, answer) in answers(&fx) {
            let rows = answer[list].as_array().expect("a list");
            // A search can't find the entry whose title is protected.
            assert_eq!(rows.len(), if list == "logins" { 10 } else { 9 }, "{list}");
            let by_title = |title: &str| {
                rows.iter()
                    .find(|row| row["title"] == title)
                    .unwrap_or_else(|| panic!("{title} in {rows:?}"))
                    .clone()
            };
            let a = by_title("shop a")["icon"]["custom"].clone();
            let b = by_title("shop b")["icon"]["custom"].clone();
            let c = by_title("shop c")["icon"]["custom"].clone();
            assert!(a.is_string() && a != c, "{list}");
            // Two entries that share an icon share its id.
            assert_eq!(a, b, "{list}");
            assert_eq!(by_title("shop d")["icon"], json!({"standard": 7}));
            // The default key, no icon, and an image kpa doesn't serve.
            for none in ["shop e", "shop f", "shop g"] {
                assert!(by_title(none).get("icon").is_none(), "{none}");
            }
            // A protected URL or extra URL, and a protected title: no icon, no image.
            assert!(by_title("shop j").get("icon").is_none());
            assert!(by_title("shop k").get("icon").is_none());
            if list == "logins" {
                let hidden = rows.iter().find(|row| row.get("title").is_none());
                assert!(hidden.expect("a login with a protected title")["icon"].is_null());
            }
            let icons = answer["icons"].as_object().expect("an icons map");
            // One image for a and b together, one for c, and nothing for j.
            assert_eq!(icons.len(), 2, "{list}: {icons:?}");
            assert_eq!(
                icons[a.as_str().unwrap()],
                json!({"mime": "image/png", "data": BASE64.encode(png(1, 0))})
            );
        }
    }

    #[test]
    fn logins_and_search_name_no_icon_for_a_jpeg_that_is_slow_to_walk() {
        let fx = fixture(&[("personal", true)]);
        let entries = slow_to_walk_jpegs()
            .into_iter()
            .map(|jpeg| site("shop", "https://example.com").custom_icon(jpeg))
            .collect();
        fx.databases.install_for_test("personal", entries);

        for (list, answer) in answers(&fx) {
            let rows = answer[list].as_array().expect("a list");
            assert_eq!(rows.len(), 3, "{list}");
            assert!(rows.iter().all(|row| row.get("icon").is_none()), "{list}");
            assert!(answer.get("icons").is_none(), "{list}");
        }
    }

    #[test]
    fn an_answer_with_no_custom_icon_has_no_icons_map() {
        let fx = fixture(&[("personal", true)]);
        fx.databases.install_for_test(
            "personal",
            vec![site("shop", "https://example.com").standard_icon(3)],
        );

        for (list, answer) in answers(&fx) {
            assert_eq!(answer[list][0]["icon"], json!({"standard": 3}));
            assert!(answer.get("icons").is_none(), "{list}");
        }
    }

    /// Icons of 48 KiB are 64 KiB as base64, so that four fill the budget.
    #[test]
    fn icons_past_the_budget_are_left_out_and_the_list_stays() {
        let fx = fixture(&[("personal", true)]);
        let entries: Vec<TestEntry> = (0..6u8)
            .map(|n| {
                site(&format!("shop {n}"), "https://example.com")
                    .custom_icon(png(n, 48 * 1024 - 24))
            })
            .collect();
        fx.databases.install_for_test("personal", entries);

        for (list, answer) in answers(&fx) {
            let rows = answer[list].as_array().expect("a list");
            assert_eq!(rows.len(), 6, "{list}");
            let icons = answer["icons"].as_object().expect("an icons map");
            assert_eq!(icons.len(), 4, "{list}");
            let total: usize = icons
                .values()
                .map(|image| image["data"].as_str().expect("data").len())
                .sum();
            assert!(total <= BUDGET);
            // The first four, in the order shown, have their icons; the
            // others are listed without.
            for (n, row) in rows.iter().enumerate() {
                assert_eq!(row["title"], format!("shop {n}"));
                match row.get("icon") {
                    Some(icon) => assert!(icons.contains_key(icon["custom"].as_str().unwrap())),
                    None => assert!(n >= 4, "{n}"),
                }
            }
            // Far under what the host lets an answer be.
            assert!(serde_json::to_vec(&answer).unwrap().len() < 1024 * 1024);
        }
    }

    #[test]
    fn a_shared_icon_costs_the_budget_once() {
        let fx = fixture(&[("personal", true)]);
        let entries: Vec<TestEntry> = (0..8)
            .map(|n| {
                site(&format!("shop {n}"), "https://example.com")
                    .custom_icon(png(9, 48 * 1024 - 24))
            })
            .collect();
        fx.databases.install_for_test("personal", entries);

        for (list, answer) in answers(&fx) {
            assert_eq!(answer["icons"].as_object().unwrap().len(), 1, "{list}");
            let named = answer[list]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row.get("icon").is_some())
                .count();
            assert_eq!(named, 8, "{list}");
        }
    }
}
