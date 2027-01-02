//! Icons on the wire: the `icon` of each entry `list` answers, and the
//! `icons` op, which serves the custom icons those name. What an entry's
//! icon is, and whether it may be named or sent, is the
//! [`icons`](crate::icons) subsystem's; this maps it to the wire.

use std::collections::HashSet;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

use super::Api;
use super::proto::{IconRef, IconsReport, IconsRequest, ReadError, WireIcon, WireImage};
use crate::icons::{self, Budget, Icon};
use kpa_core::databases::Entry;

/// The `icon` `list` gives `entry`.
pub(super) fn wire_icon(entry: &Entry<'_>) -> Option<WireIcon> {
    match icons::of(entry)? {
        Icon::Standard(number) => Some(WireIcon::Standard(number)),
        Icon::Custom(custom) => Some(WireIcon::Custom(custom.id())),
    }
}

/// The most base64 icon data one `icons` answer carries. A database file holds
/// icons compressed, so what an answer holds is not bounded by the file's
/// size; this bounds it, and the icons that don't fit are left out and named
/// in `left_out`.
pub(super) const BUDGET: usize = 4 * 1024 * 1024;

impl Api {
    /// Each custom icon the entries `list` would give name, once per
    /// database, in the order the entries come, within [`BUDGET`] in all: an icon that
    /// doesn't fit is named in `left_out` instead. Like `list` it counts as
    /// activity for each database it reads.
    pub(super) fn icons(&self, request: &IconsRequest) -> Result<IconsReport, ReadError> {
        let mut report = IconsReport::default();
        let mut budget = Budget::new(BUDGET);
        self.read_covered(request.db.as_deref(), |name, open| {
            let mut seen = HashSet::new();
            for entry in open.entries() {
                let Some(Icon::Custom(custom)) = icons::of(&entry) else {
                    continue;
                };
                if !seen.insert(custom.id()) {
                    continue;
                }
                let id = custom.id();
                if budget.admit((name.to_string(), id), custom.bytes().len().div_ceil(3) * 4) {
                    report.icons.push(WireImage {
                        db: name.to_string(),
                        id,
                        mime: custom.mime().to_string(),
                        data: BASE64.encode(custom.bytes()),
                    });
                } else {
                    report.left_out.push(IconRef {
                        db: name.to_string(),
                        id,
                    });
                }
            }
            open.touch();
        })?;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frontends::control::proto::ListRequest;
    use crate::frontends::control::testing::{Fixture, fixture};
    use kpa_core::databases::testing::TestEntry;

    /// A PNG header of `side` by `side` pixels, and nothing else.
    fn png(side: u32) -> Vec<u8> {
        let mut bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        bytes.extend_from_slice(&side.to_be_bytes());
        bytes.extend_from_slice(&side.to_be_bytes());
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

    fn request(db: Option<&str>) -> IconsRequest {
        IconsRequest {
            db: db.map(str::to_string),
        }
    }

    fn listed(fx: &Fixture, db: &str) -> Vec<Option<WireIcon>> {
        let list = ListRequest {
            db: Some(db.to_string()),
        };
        fx.api
            .list(&list)
            .expect("lists")
            .iter()
            .map(|entry| entry.icon)
            .collect()
    }

    #[test]
    fn list_gives_standard_and_custom_icons_and_leaves_out_the_rest() {
        let fx = fixture();
        fx.databases.install_for_test(
            "personal",
            vec![
                TestEntry::new("none"),
                TestEntry::new("default").standard_icon(0),
                TestEntry::new("standard").standard_icon(5),
                TestEntry::new("custom").custom_icon(png(16)),
                TestEntry::new("svg").custom_icon("<svg/>"),
                TestEntry::new("big").custom_icon(png(257)),
                TestEntry::new("")
                    .protected_field("Title", "hidden")
                    .standard_icon(5),
                TestEntry::new("site")
                    .protected_field("URL", "https://hidden.test")
                    .custom_icon(png(16)),
            ],
        );

        let icons = listed(&fx, "personal");

        assert_eq!(icons[..3], [None, None, Some(WireIcon::Standard(5))]);
        assert!(matches!(icons[3], Some(WireIcon::Custom(_))));
        assert_eq!(icons[4..], [None, None, None, None]);
    }

    #[test]
    fn list_and_icons_name_no_icon_for_a_jpeg_that_is_slow_to_walk() {
        let fx = fixture();
        let entries = slow_to_walk_jpegs()
            .into_iter()
            .map(|jpeg| TestEntry::new("slow").custom_icon(jpeg))
            .collect();
        fx.databases.install_for_test("personal", entries);

        assert_eq!(listed(&fx, "personal"), [None, None, None]);
        let report = fx.api.icons(&request(Some("personal"))).expect("answers");
        assert!(report.icons.is_empty());
    }

    #[test]
    fn icons_serves_each_custom_icon_the_entries_name() {
        let fx = fixture();
        fx.databases.install_for_test(
            "personal",
            vec![
                TestEntry::new("a").custom_icon(png(16)),
                TestEntry::new("b").custom_icon(png(32)),
                TestEntry::new("standard").standard_icon(5),
                TestEntry::new("svg").custom_icon("<svg/>"),
                TestEntry::new("")
                    .protected_field("Title", "hidden")
                    .custom_icon(png(64)),
            ],
        );
        fx.databases
            .install_for_test("work", vec![TestEntry::new("c").custom_icon(png(8))]);

        let all = fx.api.icons(&request(None)).expect("icons");
        let one = fx.api.icons(&request(Some("work"))).expect("icons");

        let shown: Vec<_> = all
            .icons
            .iter()
            .map(|image| (image.db.as_str(), image.mime.as_str()))
            .collect();
        assert_eq!(
            shown,
            [
                ("personal", "image/png"),
                ("personal", "image/png"),
                ("work", "image/png")
            ]
        );
        assert_eq!(BASE64.decode(&all.icons[0].data).expect("base64"), png(16));
        assert_eq!(one.icons, all.icons[2..]);
        // What `list` names is what `icons` serves.
        let named: Vec<_> = listed(&fx, "personal")
            .into_iter()
            .flatten()
            .filter_map(|icon| match icon {
                WireIcon::Custom(id) => Some(id),
                WireIcon::Standard(_) => None,
            })
            .collect();
        assert_eq!(named, [all.icons[0].id, all.icons[1].id]);
    }

    /// A PNG header of `side` by `side` pixels, then `tag` bytes up to 64 KiB.
    fn big_png(tag: u32) -> Vec<u8> {
        let mut bytes = png(16);
        bytes.extend_from_slice(&tag.to_be_bytes());
        bytes.resize(64 * 1024, 0);
        bytes
    }

    #[test]
    fn icons_stays_within_its_budget_and_names_what_it_left_out() {
        let fx = fixture();
        // Far more than the budget holds, of icons that differ only in a tag.
        let count = BUDGET / (64 * 1024 / 3 * 4) * 2;
        let entries = (0..count)
            .map(|i| {
                TestEntry::new(&format!("e{i}")).custom_icon(big_png(u32::try_from(i).unwrap()))
            })
            .collect();
        fx.databases.install_for_test("personal", entries);

        let report = fx.api.icons(&request(None)).expect("icons");

        let sent: usize = report.icons.iter().map(|image| image.data.len()).sum();
        assert!(sent <= BUDGET, "{sent}");
        assert!(!report.icons.is_empty());
        assert!(!report.left_out.is_empty());
        assert_eq!(report.icons.len() + report.left_out.len(), count);
        // `list` names each icon, and each is served or left out, never lost.
        let mut served: Vec<_> = report
            .icons
            .iter()
            .map(|image| image.id)
            .chain(report.left_out.iter().map(|icon| icon.id))
            .collect();
        let mut named: Vec<_> = listed(&fx, "personal")
            .into_iter()
            .flatten()
            .filter_map(|icon| match icon {
                WireIcon::Custom(id) => Some(id),
                WireIcon::Standard(_) => None,
            })
            .collect();
        served.sort();
        named.sort();
        assert_eq!(served, named);
    }

    #[test]
    fn icons_fails_as_list_does() {
        let fx = fixture();
        fx.databases
            .install_for_test("personal", vec![TestEntry::new("a").custom_icon(png(16))]);

        assert_eq!(
            fx.api.icons(&request(Some("work"))),
            Err(ReadError::Locked {
                db: "work".to_string()
            })
        );
        assert_eq!(
            fx.api.icons(&request(Some("nope"))),
            Err(ReadError::UnknownDb {
                db: "nope".to_string()
            })
        );
        // Without a name, the locked database is skipped.
        assert_eq!(fx.api.icons(&request(None)).expect("icons").icons.len(), 1);
    }
}
