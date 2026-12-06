//! Which entries are offered for a page, and how closely each matches
//! (`docs/browser.md` § 4.3, § 4.4), and which entries a typed query finds.
//! Pure: an entry and an origin or a query in, a decision out. Nothing here
//! reads a database or knows who is asking.

use super::origin::{EntryUrl, Host, Origin, Scheme};
use super::proto::Field;
use super::unprotected;
use crate::databases::{Entry, fields};
use crate::otp;

/// The prefix of the custom fields in which Android KeePass clients keep an
/// entry's extra URLs (`KP2A_URL`, `KP2A_URL_1`, …).
const EXTRA_URL_PREFIX: &str = "KP2A_URL";

/// How far a page's host is below an entry URL's host, in labels: `0` for the
/// same host, `1` for a direct subdomain. A lower one is listed first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Closeness(usize);

/// What the offer of one entry says: how closely its best URL matches, and
/// what a fill could take from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Offered {
    pub(super) closeness: Closeness,
    /// In the order username, password, totp. Never empty.
    pub(super) has: Vec<Field>,
}

/// Whether `entry` is offered for `page`, and as what: one of its URLs
/// matches the page, and the entry is [`fillable`]. The database being
/// unlocked and serving logins is for the caller to check.
pub(super) fn offered(entry: &Entry<'_>, page: &Origin) -> Option<Offered> {
    let has = fillable(entry)?;
    let (closeness, _) = best_match(entry, page)?;
    Some(Offered { closeness, has })
}

/// What a fill could take from `entry`, if it may be filled at all, whatever
/// its URLs say: it isn't in the recycle bin, neither it nor a group above it
/// is marked as kept out of browsers, and it has a username, a password or a
/// one-time-password seed. In the order username, password, totp.
pub(super) fn fillable(entry: &Entry<'_>) -> Option<Vec<Field>> {
    if entry.in_recycle_bin() || entry.hidden_from_browsers() {
        return None;
    }
    let has: Vec<Field> = [
        (has_value(entry, fields::USERNAME), Field::Username),
        (has_value(entry, fields::PASSWORD), Field::Password),
        (otp::has_seed(entry), Field::Totp),
    ]
    .into_iter()
    .filter_map(|(has, field)| has.then_some(field))
    .collect();
    (!has.is_empty()).then_some(has)
}

fn has_value(entry: &Entry<'_>, key: &str) -> bool {
    entry.fields().any(|field| field.key == key)
}

/// The closest match among the entry's URLs, and the host it is for: its `URL`
/// field and every field whose key starts with `KP2A_URL`, protected ones
/// included, since the text is only read here and only the fact of a match
/// leaves.
fn best_match(entry: &Entry<'_>, page: &Origin) -> Option<(Closeness, Host)> {
    urls(entry, true)
        .filter_map(|url| Some((url_closeness(&url, page)?, url.host)))
        .min_by_key(|(closeness, _)| *closeness)
}

/// The text of the fields of the entry that hold a URL: `URL` and every
/// `KP2A_URL*`, protected ones too if `protected`. `URL` comes first and the
/// others by key, since an entry's fields come in no order of their own and
/// which URL is first decides which host a search shows. Borrowed from the
/// entry: a protected value is never copied into a plain `String`.
fn url_texts<'e>(entry: &'e Entry<'_>, protected: bool) -> Vec<&'e str> {
    let mut urls: Vec<(bool, &str, &str)> = entry
        .fields()
        .filter(|field| protected || !field.protected)
        .filter(|field| field.key == fields::URL || field.key.starts_with(EXTRA_URL_PREFIX))
        .filter_map(|field| {
            let text = field.value.shareable()?;
            Some((field.key != fields::URL, field.key, text))
        })
        .collect();
    urls.sort();
    urls.into_iter().map(|(_, _, text)| text).collect()
}

fn urls(entry: &Entry<'_>, protected: bool) -> impl Iterator<Item = EntryUrl> {
    url_texts(entry, protected)
        .into_iter()
        .filter_map(EntryUrl::parse)
}

/// How closely `url` matches `page`, `None` if it doesn't (§ 4.3): the page's
/// host is the URL's or a subdomain of it on a label boundary (an IP address
/// is only itself), an `https` page takes `https` and `http` URLs and an
/// `http` page only `http` ones, and a port the URL names is the page's.
fn url_closeness(url: &EntryUrl, page: &Origin) -> Option<Closeness> {
    let scheme_matches = match page.scheme {
        Scheme::Https => true,
        Scheme::Http => url.scheme == Scheme::Http,
    };
    let port_matches = url.port.is_none_or(|port| port == page.port);
    if !(scheme_matches && port_matches) {
        return None;
    }
    match (&url.host, &page.host) {
        (Host::Ip(url_ip), Host::Ip(page_ip)) => (url_ip == page_ip).then_some(Closeness(0)),
        (Host::Domain(url_host), Host::Domain(page_host)) => {
            if page_host == url_host {
                return Some(Closeness(0));
            }
            let below = page_host.strip_suffix(url_host.as_str())?;
            let labels = below.strip_suffix('.')?;
            Some(Closeness(labels.split('.').count()))
        }
        (Host::Ip(_), Host::Domain(_)) | (Host::Domain(_), Host::Ip(_)) => None,
    }
}

/// A typed query: its words, lowercased. An entry matches it when each word
/// is somewhere in what the popup would show of the entry (its title, its
/// username) or in one of its URLs, without regard to case. A value the user
/// marked protected in their KeePass client is not searched, as it isn't shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Query {
    words: Vec<String>,
}

impl Query {
    /// `None` for a query with no word in it, which finds nothing.
    pub(super) fn parse(text: &str) -> Option<Query> {
        let words: Vec<String> = text.split_whitespace().map(str::to_lowercase).collect();
        (!words.is_empty()).then_some(Query { words })
    }

    fn matches(&self, entry: &Entry<'_>) -> bool {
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
pub(super) struct Hit {
    /// What a fill could take from it.
    pub(super) has: Vec<Field>,
    /// How closely one of its URLs matches the page; `None` if none does.
    pub(super) closeness: Option<Closeness>,
    /// The host of its URL to show: that of the URL that matches the page, if
    /// one does, else of the first one the user didn't mark protected.
    pub(super) host: Option<Host>,
}

/// Whether the query finds `entry`, and as what. The entry must be
/// [`fillable`]; its URLs only decide whether it matches `page`, not whether
/// it is found. The database being unlocked and serving logins is for the
/// caller to check.
pub(super) fn find(entry: &Entry<'_>, page: &Origin, query: &Query) -> Option<Hit> {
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
mod tests {
    use super::*;
    use crate::databases::Databases;
    use crate::databases::testing::TestEntry;

    fn page(origin: &str) -> Origin {
        Origin::parse(origin).expect("an origin")
    }

    /// Whether the entry URL `url` matches `origin`.
    fn matches(url: &str, origin: &str) -> bool {
        EntryUrl::parse(url)
            .and_then(|url| url_closeness(&url, &page(origin)))
            .is_some()
    }

    /// `docs/browser.md` § 4.3's table, every cell.
    #[test]
    fn the_rule_matches_what_the_table_says() {
        let table: [(&str, &[&str], &[&str]); 4] = [
            (
                "example.com",
                &[
                    "https://example.com",
                    "https://login.example.com",
                    "https://example.com:8443",
                ],
                &[
                    "http://example.com",
                    "https://notexample.com",
                    "https://example.org",
                ],
            ),
            (
                "https://login.example.com/sso",
                &["https://login.example.com", "https://eu.login.example.com"],
                &["https://example.com", "https://www.example.com"],
            ),
            (
                "http://router.lan",
                &["http://router.lan", "https://router.lan"],
                &[],
            ),
            (
                "https://192.168.1.1:8443",
                &["https://192.168.1.1:8443"],
                &["https://192.168.1.1", "https://192.168.1.10:8443"],
            ),
        ];
        for (url, matching, not_matching) in table {
            for origin in matching {
                assert!(matches(url, origin), "{url} should match {origin}");
            }
            for origin in not_matching {
                assert!(!matches(url, origin), "{url} should not match {origin}");
            }
        }
    }

    #[test]
    fn a_secret_saved_for_https_never_goes_to_an_http_page() {
        assert!(!matches("https://example.com", "http://example.com"));
        assert!(!matches("example.com", "http://example.com"));
        assert!(!matches("https://example.com", "http://login.example.com"));
        assert!(matches("http://example.com", "http://login.example.com"));
    }

    #[test]
    fn the_port_a_url_names_is_the_pages() {
        assert!(matches(
            "https://example.com:8443/x",
            "https://example.com:8443"
        ));
        assert!(!matches(
            "https://example.com:8443/x",
            "https://example.com"
        ));
        assert!(!matches(
            "https://example.com:8443/x",
            "https://example.com:9443"
        ));
        assert!(!matches(
            "http://example.com:8080",
            "https://example.com:8443/"
        ));
        // A URL naming no port takes any.
        assert!(matches("example.com", "https://example.com:9443"));
        assert!(matches("http://example.com", "http://example.com:8080"));
    }

    #[test]
    fn a_subdomain_is_on_a_label_boundary() {
        assert!(matches("example.com", "https://a.b.example.com"));
        assert!(!matches("example.com", "https://badexample.com"));
        assert!(!matches("example.com", "https://example.com.evil.test"));
        assert!(!matches("a.example.com", "https://example.com"));
        assert!(!matches("example.com", "https://xample.com"));
    }

    #[test]
    fn a_host_is_compared_lowercase_in_ascii_without_a_trailing_dot() {
        assert!(matches("Example.COM.", "https://example.com"));
        assert!(matches("example.com", "https://EXAMPLE.com./login"));
        assert!(matches("bücher.example", "https://xn--bcher-kva.example"));
        assert!(matches(
            "https://xn--bcher-kva.example",
            "https://BÜCHER.example"
        ));
        assert!(matches("bücher.example", "https://shop.bücher.example"));
        assert!(!matches("bücher.example", "https://bucher.example"));
    }

    #[test]
    fn an_ip_address_matches_only_itself() {
        assert!(matches("http://10.0.0.1", "http://10.0.0.1"));
        assert!(matches("10.0.0.1", "https://10.0.0.1"));
        assert!(!matches("http://10.0.0.1", "http://10.0.0.11"));
        assert!(!matches("http://0.0.1", "http://10.0.0.1"));
        assert!(!matches("http://1", "http://10.0.0.1"));
        assert!(matches("https://[::1]", "https://[::1]"));
        assert!(!matches("https://[::1]", "https://[::2]"));
        // A name never matches an address, nor an address a name.
        assert!(!matches("http://10.0.0.1", "http://a.10.0.0.1.example"));
        assert!(!matches("example.com", "https://10.0.0.1"));
        // An address in another notation is the same address.
        assert!(matches("http://0x7f.1", "http://127.0.0.1"));
    }

    #[test]
    fn values_that_are_not_web_addresses_match_nothing() {
        for url in [
            "androidapp://com.example.app",
            "ssh://example.com",
            "*.example.com",
            "https://*.example.com",
            "https://example.*",
            "",
        ] {
            assert!(!matches(url, "https://example.com"), "{url:?}");
            assert!(!matches(url, "https://login.example.com"), "{url:?}");
        }
    }

    /// Closeness counts the labels a page is below the URL's host.
    #[test]
    fn closeness_counts_labels_below_the_urls_host() {
        let closeness = |url: &str, origin: &str| {
            url_closeness(&EntryUrl::parse(url).unwrap(), &page(origin)).unwrap()
        };
        assert_eq!(
            closeness("example.com", "https://example.com"),
            Closeness(0)
        );
        assert_eq!(
            closeness("example.com", "https://a.example.com"),
            Closeness(1)
        );
        assert_eq!(
            closeness("example.com", "https://a.b.example.com"),
            Closeness(2)
        );
        assert!(Closeness(0) < Closeness(1));
    }

    /// What `offered` says of `entry` for `origin`.
    fn offered_for(entry: TestEntry, origin: &str) -> Option<Offered> {
        let databases = Databases::with_entries_for_test(vec![entry]);
        let open = databases.open("personal").expect("unlocked");
        offered(&open.entries().next().expect("the entry"), &page(origin))
    }

    fn site(url: &str) -> TestEntry {
        TestEntry::new("site")
            .field("URL", url)
            .field("UserName", "alice")
            .field("Password", "hunter2")
    }

    fn has(offered: Option<Offered>) -> Option<Vec<Field>> {
        offered.map(|offered| offered.has)
    }

    #[test]
    fn an_entry_is_offered_for_a_page_its_url_matches() {
        assert_eq!(
            has(offered_for(site("example.com"), "https://example.com")),
            Some(vec![Field::Username, Field::Password])
        );
        assert_eq!(
            has(offered_for(site("example.com"), "https://example.org")),
            None
        );
        assert_eq!(
            has(offered_for(
                TestEntry::new("no url").field("Password", "x"),
                "https://example.com"
            )),
            None
        );
    }

    #[test]
    fn the_extra_urls_of_android_clients_count() {
        let entry = TestEntry::new("site")
            .field("URL", "https://example.com")
            .field("KP2A_URL", "https://other.example")
            .field("KP2A_URL_1", "app.example.net")
            .field("NotKP2A_URL", "https://nope.example")
            .field("Password", "x");
        for origin in [
            "https://example.com",
            "https://other.example",
            "https://login.app.example.net",
        ] {
            assert!(offered_for(entry.clone(), origin).is_some(), "{origin}");
        }
        assert!(offered_for(entry.clone(), "https://nope.example").is_none());
    }

    #[test]
    fn a_protected_url_counts() {
        let entry = TestEntry::new("site")
            .protected_field("URL", "https://example.com")
            .protected_field("KP2A_URL_2", "https://other.example")
            .field("Password", "x");
        assert!(offered_for(entry.clone(), "https://example.com").is_some());
        assert!(offered_for(entry, "https://other.example").is_some());
    }

    /// A protected URL is read where the entry holds it: the texts are
    /// slices of the entry's own fields, not copies.
    #[test]
    fn the_url_texts_are_borrowed_from_the_entry() {
        let entry = TestEntry::new("site")
            .protected_field("URL", "https://example.com/?token=abc")
            .protected_field("KP2A_URL", "example.org");
        let databases = Databases::with_entries_for_test(vec![entry]);
        let open = databases.open("personal").expect("unlocked");
        let entry = open.entries().next().expect("the entry");

        let texts = url_texts(&entry, true);

        assert_eq!(texts, ["https://example.com/?token=abc", "example.org"]);
        for (text, key) in texts.into_iter().zip([fields::URL, "KP2A_URL"]) {
            let own = entry
                .fields()
                .find(|field| field.key == key)
                .and_then(|field| field.value.shareable())
                .expect("the field");
            assert!(std::ptr::eq(text, own), "{key}");
        }
        assert!(url_texts(&entry, false).is_empty());
    }

    #[test]
    fn the_closest_of_an_entrys_urls_is_the_one_that_counts() {
        let entry = TestEntry::new("site")
            .field("URL", "example.com")
            .field("KP2A_URL", "https://login.example.com")
            .field("Password", "x");
        let closeness = |origin: &str| offered_for(entry.clone(), origin).unwrap().closeness;
        assert_eq!(closeness("https://login.example.com"), Closeness(0));
        assert_eq!(closeness("https://eu.login.example.com"), Closeness(1));
        assert_eq!(closeness("https://www.example.com"), Closeness(1));
    }

    #[test]
    fn an_entry_in_the_recycle_bin_is_not_offered() {
        assert!(offered_for(site("example.com").in_recycle_bin(), "https://example.com").is_none());
    }

    #[test]
    fn an_entry_marked_hidden_from_browsers_is_not_offered() {
        let hidden = site("example.com").hidden_from_browsers();
        assert!(offered_for(hidden, "https://example.com").is_none());
    }

    #[test]
    fn an_entry_in_a_group_marked_hidden_from_browsers_is_not_offered() {
        let in_hidden = site("example.com").in_group_hidden_from_browsers();
        assert!(offered_for(in_hidden, "https://example.com").is_none());
    }

    #[test]
    fn what_an_entry_has_is_what_a_fill_could_take_from_it() {
        let seed = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP";
        let on = |entry: TestEntry| has(offered_for(entry, "https://example.com"));
        let url = |entry: TestEntry| entry.field("URL", "example.com");

        assert_eq!(
            on(url(TestEntry::new("a").field("UserName", "alice"))),
            Some(vec![Field::Username])
        );
        assert_eq!(
            on(url(TestEntry::new("a").field("Password", "x"))),
            Some(vec![Field::Password])
        );
        assert_eq!(
            on(url(TestEntry::new("a").field("otp", seed))),
            Some(vec![Field::Totp])
        );
        assert_eq!(
            on(url(
                TestEntry::new("a").field("TimeOtp-Secret-Base32", "JBSWY3DPEHPK3PXP")
            )),
            Some(vec![Field::Totp])
        );
        assert_eq!(
            on(url(TestEntry::new("a")
                .field("Password", "x")
                .field("UserName", "alice")
                .field("otp", seed))),
            Some(vec![Field::Username, Field::Password, Field::Totp])
        );
        // Nothing to fill: notes and an empty username are not enough.
        assert_eq!(
            on(url(TestEntry::new("a")
                .field("Notes", "n")
                .field("UserName", "")
                .field("Password", ""))),
            None
        );
    }
}

#[cfg(test)]
mod search_tests {
    use super::*;
    use crate::databases::Databases;
    use crate::databases::testing::TestEntry;

    fn page(origin: &str) -> Origin {
        Origin::parse(origin).expect("an origin")
    }

    fn query(text: &str) -> Query {
        Query::parse(text).expect("a query with a word in it")
    }

    /// What the query finds of `entry`, for the page `origin`.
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

    /// What the popup would not show is not searched either: a query can't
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
