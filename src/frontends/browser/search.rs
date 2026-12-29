//! The `search` op: the entries a typed query finds, for a login the page's
//! URL doesn't lead to (`docs/browser.md` § 5.1). It looks through every
//! unlocked database that serves logins, answers at most [`MAX_RESULTS`], and
//! says of each whether it matches the page, so that the popup can tell a
//! suggestion for the page from a pick of the user's own.

use super::icons::{Note, Row, Shown, shown};
use super::matching::{Closeness, Query, find};
use super::proto::{Found, SearchRequest, Searched};
use super::{Api, unprotected};
use crate::databases::fields;

/// The most results one search answers: the popup shows what fits, and what a
/// query leaves out the user narrows by typing more.
const MAX_RESULTS: usize = 20;

impl Api {
    /// The entries the query finds in the unlocked databases that serve logins.
    /// Those that match the page come first, as `logins` orders them, then the
    /// others by title; ties keep the databases' order. A query with no word in
    /// it finds nothing. A locked database is not searched, and not listed:
    /// `logins` offers to unlock it. Nothing is counted as activity, as for
    /// `logins`: a search reads, and fills nothing.
    pub(super) fn search(&self, request: &SearchRequest) -> Searched {
        let Some(query) = Query::parse(&request.query) else {
            return Searched::default();
        };
        let mut hits: Vec<(Option<Closeness>, String, Found, Option<Note>)> = Vec::new();
        for config in self.databases.configs().iter().filter(|db| db.serve_logins) {
            // A locked database, or one whose file changed, has nothing to
            // search.
            let Ok(open) = self.databases.open(&config.name) else {
                continue;
            };
            hits.extend(open.entries().filter_map(|entry| {
                let hit = find(&entry, &request.origin, &query)?;
                let Shown { icon, note } = shown(&entry);
                let found = Found {
                    db: config.name.clone(),
                    uuid: entry.uuid(),
                    title: unprotected(&entry, fields::TITLE).map(str::to_owned),
                    username: unprotected(&entry, fields::USERNAME).map(str::to_owned),
                    has: hit.has,
                    host: hit.host.map(|host| host.to_string()),
                    matches_origin: hit.closeness.is_some(),
                    icon,
                };
                Some((
                    hit.closeness,
                    super::logins::sort_key(found.title.as_deref()),
                    found,
                    note,
                ))
            }));
        }
        // Stable, so what ties keeps the databases' order. A match for the
        // page sorts before one that isn't (`None` is the lesser `Option`, so
        // the test comes first).
        hits.sort_by(|(a_closeness, a_title, ..), (b_closeness, b_title, ..)| {
            a_closeness
                .is_none()
                .cmp(&b_closeness.is_none())
                .then_with(|| a_closeness.cmp(b_closeness))
                .then_with(|| a_title.cmp(b_title))
        });
        hits.truncate(MAX_RESULTS);
        let (mut results, notes): (Vec<Found>, Vec<Option<Note>>) = hits
            .into_iter()
            .map(|(_, _, found, note)| (found, note))
            .unzip();
        let icons = self.attach_images(results.iter_mut().zip(notes).map(|(found, note)| Row {
            db: found.db.as_str(),
            uuid: found.uuid,
            note,
            icon: &mut found.icon,
        }));
        Searched { results, icons }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::super::testing::{Fixture, fixture, origin, site};
    use super::*;
    use crate::clock::Moment;
    use crate::databases::testing::TestEntry;

    fn request(query: &str, page: &str) -> SearchRequest {
        SearchRequest {
            origin: origin(page),
            query: query.to_string(),
        }
    }

    /// The database and title of each result, in the order they are listed.
    fn listed(found: &[Found]) -> Vec<(&str, &str)> {
        found
            .iter()
            .map(|found| (found.db.as_str(), found.title.as_deref().unwrap_or("")))
            .collect()
    }

    fn searched(fx: &Fixture, query: &str, page: &str) -> Vec<Found> {
        fx.api.search(&request(query, page)).results
    }

    #[test]
    fn a_result_says_what_a_login_says_and_whether_it_matches_the_page() {
        let fx = fixture(&[("personal", true)]);
        fx.databases.install_for_test(
            "personal",
            vec![
                site("Shop", "https://shop.example.com")
                    .field("otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"),
                TestEntry::new("Shop forum").field("Password", "x"),
            ],
        );

        let found = searched(&fx, "shop", "https://shop.example.com");

        assert_eq!(found.len(), 2);
        assert_eq!(
            serde_json::to_value(&found[0]).unwrap(),
            serde_json::json!({
                "db": "personal",
                "uuid": found[0].uuid,
                "title": "Shop",
                "username": "alice",
                "has": ["username", "password", "totp"],
                "host": "shop.example.com",
                "matches_origin": true,
            })
        );
        // No URL to show, and no match.
        assert_eq!(
            serde_json::to_value(&found[1]).unwrap(),
            serde_json::json!({
                "db": "personal",
                "uuid": found[1].uuid,
                "title": "Shop forum",
                "has": ["password"],
                "matches_origin": false,
            })
        );
    }

    /// The matches for the page first, the closer host first, then the rest;
    /// each group by title, and the databases' order breaks ties.
    #[test]
    fn matches_for_the_page_come_first_then_the_rest_by_title() {
        let fx = fixture(&[("personal", true), ("work", true)]);
        fx.databases.install_for_test(
            "personal",
            vec![
                site("zeta shop", "https://other.test"),
                site("beta shop", "https://example.com"),
                site("Alpha shop", "https://eu.shop.example.com"),
                site("same shop", "https://other.test"),
            ],
        );
        fx.databases.install_for_test(
            "work",
            vec![
                site("same shop", "https://other.test"),
                site("work shop", "https://shop.example.com"),
            ],
        );

        let found = searched(&fx, "shop", "https://eu.shop.example.com");

        assert_eq!(
            listed(&found),
            [
                // The page's own host, then one label up, then two.
                ("personal", "Alpha shop"),
                ("work", "work shop"),
                ("personal", "beta shop"),
                // The rest, by title.
                ("personal", "same shop"),
                ("work", "same shop"),
                ("personal", "zeta shop"),
            ]
        );
        let matching: Vec<bool> = found.iter().map(|found| found.matches_origin).collect();
        assert_eq!(matching, [true, true, true, false, false, false]);
    }

    #[test]
    fn at_most_twenty_results_come_back_the_best_of_them() {
        let fx = fixture(&[("personal", true)]);
        let mut entries: Vec<TestEntry> = (0..30)
            .map(|n| site(&format!("shop {n:02}"), "https://other.test"))
            .collect();
        entries.push(site("zzz shop for the page", "https://example.com"));
        fx.databases.install_for_test("personal", entries);

        let found = searched(&fx, "shop", "https://example.com");

        assert_eq!(found.len(), 20);
        // The one that matches the page is first although its title is last.
        assert_eq!(found[0].title.as_deref(), Some("zzz shop for the page"));
        assert_eq!(found[1].title.as_deref(), Some("shop 00"));
        assert_eq!(found[19].title.as_deref(), Some("shop 18"));
    }

    #[test]
    fn a_query_with_no_word_finds_nothing() {
        let fx = fixture(&[("personal", true)]);
        fx.databases
            .install_for_test("personal", vec![site("shop", "https://example.com")]);

        for query in ["", " ", "\t\n"] {
            assert!(
                searched(&fx, query, "https://example.com").is_empty(),
                "{query:?}"
            );
        }
        assert_eq!(searched(&fx, "shop", "https://example.com").len(), 1);
    }

    #[test]
    fn only_unlocked_databases_that_serve_logins_are_searched() {
        let fx = fixture(&[
            ("open", true),
            ("locked", true),
            ("private", false),
            ("stale", true),
        ]);
        fx.databases
            .install_for_test("open", vec![site("open shop", "https://example.com")]);
        fx.databases
            .install_for_test("private", vec![site("private shop", "https://example.com")]);
        fx.databases
            .install_for_test("stale", vec![site("stale shop", "https://example.com")]);
        fx.databases.change_file_for_test("stale");

        let found = searched(&fx, "shop", "https://example.com");

        assert_eq!(listed(&found), [("open", "open shop")]);
    }

    #[test]
    fn what_a_login_would_not_offer_is_not_found() {
        let fx = fixture(&[("personal", true)]);
        fx.databases.install_for_test(
            "personal",
            vec![
                site("shop", "https://example.com"),
                site("shop in the recycle bin", "https://example.com").in_recycle_bin(),
                site("shop hidden", "https://example.com").hidden_from_browsers(),
                site("shop in a hidden group", "https://example.com")
                    .in_group_hidden_from_browsers(),
                TestEntry::new("shop with nothing to fill").field("URL", "https://example.com"),
            ],
        );

        let found = searched(&fx, "shop", "https://example.com");

        assert_eq!(listed(&found), [("personal", "shop")]);
    }

    #[test]
    fn a_search_is_not_activity() {
        let fx = fixture(&[("personal", true)]);
        fx.databases
            .install_for_test("personal", vec![site("shop", "https://example.com")]);
        let at = Moment::now() + Duration::from_secs(60);
        let left = || fx.databases.open("personal").unwrap().idle_left(at);
        let before = left();

        assert_eq!(searched(&fx, "shop", "https://example.com").len(), 1);

        assert_eq!(left(), before);
    }
}
