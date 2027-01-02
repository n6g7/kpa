//! What an answer with custom icons costs: how often it checks a database's
//! file, however many of its rows have an icon.

use super::proto::SearchRequest;
use super::testing::{Fixture, fixture, origin, site};
use kpa_core::databases::testing::TestEntry;

/// A 16 by 16 PNG header followed by filler that `tag` makes unlike any
/// other's.
fn png(tag: usize) -> Vec<u8> {
    let mut bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    bytes.extend_from_slice(&[0, 0, 0, 16, 0, 0, 0, 16]);
    bytes.extend_from_slice(&tag.to_le_bytes());
    bytes
}

/// A fixture whose one database holds `rows` entries that match the page
/// and the search, each with an icon of its own, and `plain` that show none.
fn with_icons(rows: usize, plain: usize) -> Fixture {
    let fx = fixture(&[("personal", true)]);
    let entries: Vec<TestEntry> = (0..rows)
        .map(|n| site(&format!("shop {n}"), "https://example.com").custom_icon(png(n)))
        .chain((0..plain).map(|n| site(&format!("shop plain {n}"), "https://example.com")))
        .collect();
    fx.databases.install_for_test("personal", entries);
    fx
}

/// The freshness checks of one `logins` and of one `search`.
fn checks(fx: &Fixture) -> (usize, usize) {
    let before = fx.databases.freshness_checks_for_test();
    let logins = fx.api.logins(&origin("https://example.com"));
    let middle = fx.databases.freshness_checks_for_test();
    let search = fx.api.search(&SearchRequest {
        origin: origin("https://example.com"),
        query: "shop".to_string(),
    });
    let after = fx.databases.freshness_checks_for_test();
    assert!(!logins.logins.is_empty() && !search.results.is_empty());
    (middle - before, after - middle)
}

#[test]
fn an_answer_checks_each_file_the_same_number_of_times_for_one_icon_or_many() {
    let one = checks(&with_icons(1, 19));
    let many = checks(&with_icons(20, 0));
    assert_eq!(one, many);
    // The listing, and one more look for the images.
    assert!(one.0 <= 2 && one.1 <= 2, "{one:?}");
}

#[test]
fn an_answer_with_no_custom_icon_checks_each_file_once() {
    assert_eq!(checks(&with_icons(0, 5)), (1, 1));
}
