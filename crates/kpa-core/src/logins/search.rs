//! Which entries a typed query finds (`docs/browser.md` § 5.1), and what the
//! search says of each. Pure: an entry, a page and a query in, a decision out.

use super::matching::{Closeness, Field, best_match, fillable};
use super::unprotected;
use super::urls::{url_texts, urls};
use crate::databases::{Entry, fields};
use crate::web_origin::{Host, Origin};

/// A typed query: its words, lowercased. An entry matches it when each word
/// is somewhere in what a login lists of the entry (its title, its
/// username) or in one of its URLs, without regard to case. A value the user
/// marked protected in their KeePass client is not searched, as it isn't shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    words: Vec<String>,
}

impl Query {
    /// `None` for a query with no word in it, which finds nothing.
    pub fn parse(text: &str) -> Option<Query> {
        let words: Vec<String> = text.split_whitespace().map(str::to_lowercase).collect();
        (!words.is_empty()).then_some(Query { words })
    }

    /// Whether the query finds `entry`, whatever page or app it is for: the
    /// words are in what a login lists of it or in one of its URLs.
    pub fn matches(&self, entry: &Entry<'_>) -> bool {
        let mut haystack = String::new();
        let shown = [
            unprotected(entry, fields::TITLE),
            unprotected(entry, fields::USERNAME),
        ];
        for text in shown.into_iter().flatten() {
            haystack.push_str(&text.to_lowercase());
            haystack.push('\n');
        }
        for text in url_texts(entry, false) {
            haystack.push_str(&text.to_lowercase());
            haystack.push('\n');
        }
        self.words
            .iter()
            .all(|word| haystack.contains(word.as_str()))
    }
}

/// What a search says of an entry it found (a hit).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// What a fill could take from it.
    pub has: Vec<Field>,
    /// How closely one of its URLs matches the page; `None` if none does.
    pub closeness: Option<Closeness>,
    /// The host of its URL to show: that of the URL that matches the page, if
    /// one does, else of the first one the user didn't mark protected.
    pub host: Option<Host>,
}

/// Whether the query finds `entry`, and as what. The entry must be
/// [`fillable`]; its URLs only decide whether it matches `page`, not whether
/// it is found. The database being unlocked and serving logins is for the
/// caller to check.
pub fn find(entry: &Entry<'_>, page: &Origin, query: &Query) -> Option<Hit> {
    let has = fillable(entry)?;
    if !query.matches(entry) {
        return None;
    }
    let best = best_match(entry, page);
    let closeness = best.as_ref().map(|(closeness, _)| *closeness);
    let host = match best {
        Some((_, host)) => Some(host),
        None => urls(entry, false).next().map(|url| url.host),
    };
    Some(Hit {
        has,
        closeness,
        host,
    })
}

#[cfg(test)]
mod search_tests {
    use super::*;
    use crate::databases::Databases;
    use crate::databases::testing::TestEntry;
    use crate::logins::offered;
    use crate::web_origin::Origin;

    fn page(origin: &str) -> Origin {
        Origin::parse(origin).expect("an origin")
    }

    fn query(text: &str) -> Query {
        Query::parse(text).expect("a query with a word in it")
    }

    /// What the query finds of `entry`, for the page origin `origin`.
    fn finds(entry: TestEntry, text: &str, origin: &str) -> Option<Hit> {
        let databases = Databases::with_entries_for_test(vec![entry]);
        let open = databases.open("personal").expect("unlocked");
        find(
            &open.entries().next().expect("the entry"),
            &page(origin),
            &query(text),
        )
    }

    fn shop() -> TestEntry {
        TestEntry::new("Corner Shop")
            .field("UserName", "Alice@Example.org")
            .field("Password", "hunter2")
            .field("URL", "https://shop.example.com/login")
    }

    #[test]
    fn a_query_is_its_words_lowercased_and_one_with_none_finds_nothing() {
        assert_eq!(
            Query::parse("  Corner \t SHOP\n"),
            Some(Query {
                words: vec!["corner".to_string(), "shop".to_string()]
            })
        );
        assert_eq!(Query::parse(""), None);
        assert_eq!(Query::parse(" \t\n "), None);
    }

    #[test]
    fn a_word_is_found_in_the_title_the_username_or_a_url_without_regard_to_case() {
        for word in [
            "corner",
            "CORNER",
            "orner sh",
            "alice",
            "EXAMPLE.org",
            "shop.example",
            "/login",
        ] {
            // `orner sh` is two words, `orner` and `sh`, both in the title.
            assert!(
                finds(shop(), word, "https://other.test").is_some(),
                "{word}"
            );
        }
        for word in ["bob", "hunter2", "nothing"] {
            assert!(
                finds(shop(), word, "https://other.test").is_none(),
                "{word}"
            );
        }
    }

    #[test]
    fn every_word_must_be_found_but_not_in_the_same_field() {
        assert!(finds(shop(), "corner alice", "https://other.test").is_some());
        assert!(finds(shop(), "corner example.com", "https://other.test").is_some());
        assert!(finds(shop(), "corner bob", "https://other.test").is_none());
    }

    #[test]
    fn the_extra_urls_of_android_clients_are_searched() {
        let entry = shop().field("KP2A_URL_1", "https://kiosk.example.net");
        assert!(finds(entry, "kiosk", "https://other.test").is_some());
    }

    /// What a login does not list is not searched either: a query can't
    /// find an entry by its protected title, username or URL.
    #[test]
    fn what_the_user_marked_protected_is_not_searched() {
        let entry = TestEntry::new("")
            .protected_field("Title", "Secret title")
            .protected_field("UserName", "secret-user")
            .protected_field("URL", "https://secret.example.com")
            .field("Password", "x");

        for word in ["secret", "title", "secret-user", "secret.example.com"] {
            assert!(
                finds(entry.clone(), word, "https://other.test").is_none(),
                "{word}"
            );
        }
    }

    #[test]
    fn an_entry_that_cannot_be_filled_is_not_found() {
        let found = |entry: TestEntry| finds(entry, "corner", "https://shop.example.com");

        assert!(found(shop()).is_some());
        assert!(found(shop().in_recycle_bin()).is_none());
        assert!(found(shop().hidden_from_browsers()).is_none());
        assert!(found(shop().in_group_hidden_from_browsers()).is_none());
        let nothing_to_fill =
            TestEntry::new("Corner Shop").field("URL", "https://shop.example.com");
        assert!(found(nothing_to_fill).is_none());
    }

    #[test]
    fn a_hit_says_what_can_be_filled_and_whether_a_url_matches_the_page() {
        let hit = finds(shop(), "corner", "https://shop.example.com").expect("found");
        assert_eq!(hit.has, [Field::Username, Field::Password]);
        assert_eq!(hit.closeness, Some(Closeness(0)));

        let hit = finds(shop(), "corner", "https://eu.shop.example.com").expect("found");
        assert_eq!(hit.closeness, Some(Closeness(1)));

        let hit = finds(shop(), "corner", "https://elsewhere.test").expect("found");
        assert_eq!(hit.closeness, None);
    }

    #[test]
    fn the_host_shown_is_that_of_the_url_that_matches_the_page_else_the_first_unprotected_one() {
        let entry = TestEntry::new("Shop")
            .field("Password", "x")
            .field("URL", "https://www.Shop.example.com/a")
            .field("KP2A_URL", "https://app.shop.example.org");
        let host = |origin: &str| {
            finds(entry.clone(), "shop", origin)
                .and_then(|hit| hit.host)
                .map(|host| host.to_string())
        };

        assert_eq!(
            host("https://app.shop.example.org"),
            Some("app.shop.example.org".to_string())
        );
        assert_eq!(
            host("https://elsewhere.test"),
            Some("www.shop.example.com".to_string())
        );

        let none = TestEntry::new("Shop").field("Password", "x");
        assert!(
            finds(none, "shop", "https://elsewhere.test")
                .expect("found")
                .host
                .is_none()
        );
        let not_a_web_address = TestEntry::new("Shop")
            .field("Password", "x")
            .field("URL", "androidapp://com.example");
        assert!(
            finds(not_a_web_address, "shop", "https://elsewhere.test")
                .expect("found")
                .host
                .is_none()
        );
        let protected = TestEntry::new("Shop")
            .field("Password", "x")
            .protected_field("URL", "https://hidden.example.com");
        assert!(
            finds(protected.clone(), "shop", "https://elsewhere.test")
                .expect("found")
                .host
                .is_none()
        );
        // A protected URL that matches the page still says that it does.
        let hit = finds(protected, "shop", "https://hidden.example.com").expect("found");
        assert_eq!(hit.closeness, Some(Closeness(0)));
    }

    /// An entry's fields have no order of their own, so the host shown is
    /// decided by the keys: `URL` first, then the extra URLs by key.
    #[test]
    fn the_host_shown_does_not_depend_on_the_order_the_fields_come_in() {
        let entry = TestEntry::new("Shop")
            .field("Password", "x")
            .field("KP2A_URL_2", "https://two.example.com")
            .field("KP2A_URL_10", "https://ten.example.com")
            .field("KP2A_URL", "https://zero.example.com")
            .field("KP2A_URL_1", "https://one.example.com");
        let shown = |entry: TestEntry| {
            finds(entry, "shop", "https://elsewhere.test")
                .and_then(|hit| hit.host)
                .map(|host| host.to_string())
        };

        // Many times: a map's order differs from one entry to the next.
        for _ in 0..50 {
            assert_eq!(shown(entry.clone()), Some("zero.example.com".to_string()));
        }
        let with_url = entry.field("URL", "https://primary.example.com");
        for _ in 0..50 {
            assert_eq!(
                shown(with_url.clone()),
                Some("primary.example.com".to_string())
            );
        }
    }

    #[test]
    fn what_is_fillable_does_not_depend_on_the_urls() {
        let bare = TestEntry::new("Shop").field("UserName", "alice");
        let databases = Databases::with_entries_for_test(vec![bare]);
        let open = databases.open("personal").expect("unlocked");
        let entry = open.entries().next().expect("the entry");

        assert_eq!(fillable(&entry), Some(vec![Field::Username]));
        assert!(offered(&entry, &page("https://example.com")).is_none());
    }
}
