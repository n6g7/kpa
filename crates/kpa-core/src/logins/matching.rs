//! Which entries are offered for a page, and how closely each matches
//! (`docs/browser.md` § 4.3, § 4.4). Pure: an entry and a page origin in, a
//! decision out. Nothing here reads a database or knows who is asking.

use super::urls::{EntryUrl, urls};
use crate::databases::{Entry, fields};
use crate::otp;
use crate::web_origin::{Host, Origin, Scheme};

/// What a fill could take from an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Username,
    Password,
    Totp,
}

/// How far a page's host is below an entry URL's host, in labels: `0` for the
/// same host, `1` for a direct subdomain. A lower one is listed first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Closeness(pub(super) usize);

/// What the offer of one entry says: how closely its best URL matches, and
/// what a fill could take from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offered {
    pub closeness: Closeness,
    /// In the order username, password, totp. Never empty.
    pub has: Vec<Field>,
}

/// Whether `entry` is offered for `page`, and as what: one of its URLs
/// matches the page, and the entry is [`fillable`]. The database being
/// unlocked and serving logins is for the caller to check.
pub fn offered(entry: &Entry<'_>, page: &Origin) -> Option<Offered> {
    let has = fillable(entry)?;
    let (closeness, _) = best_match(entry, page)?;
    Some(Offered { closeness, has })
}

/// What a fill could take from `entry`, if it may be filled at all, whatever
/// its URLs say: it isn't in the recycle bin, neither it nor a group above it
/// is marked as kept out of browsers, and it has a username, a password or a
/// one-time-password seed. In the order username, password, totp.
pub fn fillable(entry: &Entry<'_>) -> Option<Vec<Field>> {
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
pub(super) fn best_match(entry: &Entry<'_>, page: &Origin) -> Option<(Closeness, Host)> {
    urls(entry, true)
        .filter_map(|url| Some((url_closeness(&url, page)?, url.host)))
        .min_by_key(|(closeness, _)| *closeness)
}

/// How closely `url` matches `page`, `None` if it doesn't (§ 4.3): the page's
/// host is the URL's or a subdomain of it on a label boundary (an IP address
/// is only itself), an `https` page takes `https` and `http` URLs and an
/// `http` page only `http` ones, and a port the URL names is the page's.
fn url_closeness(url: &EntryUrl, page: &Origin) -> Option<Closeness> {
    let scheme_matches = match page.scheme() {
        Scheme::Https => true,
        Scheme::Http => url.scheme == Scheme::Http,
    };
    let port_matches = url.port.is_none_or(|port| port == page.port());
    if !(scheme_matches && port_matches) {
        return None;
    }
    match (&url.host, page.host()) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::databases::Databases;
    use crate::databases::testing::TestEntry;
    use crate::logins::urls::url_texts;
    use crate::web_origin::Origin;

    fn page(origin: &str) -> Origin {
        Origin::parse(origin).expect("an origin")
    }

    /// Whether the entry URL `url` matches the page origin `origin`.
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

    /// What `offered` says of `entry` for the page origin `origin`.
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
