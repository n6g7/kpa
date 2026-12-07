//! Whether kpa serves a sign-in request at all: a decision from the page's
//! origin and the site the page named, before any database is read
//! (`docs/browser.md` § 7.5).

use crate::frontends::browser::origin::{Host, Origin, Scheme};

/// Whether kpa serves a sign-in to `site` from a frame at `origin` of the tab
/// at `top_origin`: only if all of these hold, and a request that fails one
/// goes back to the browser, which refuses it or applies its own rules.
///
/// - the origin is secure: `https`, or `http` on `localhost` or a name under
///   it, which browsers treat as secure without TLS;
/// - the frame is of the tab's own origin (the scheme, the host and the port),
///   so a page framed by another can't ask;
/// - `site` is the origin's host or one of its parent domains, on a label
///   boundary: `github.com` for `gist.github.com`, never for `evilgithub.com`;
/// - the host is a name: an IP address has no site's id.
///
/// `site` is compared as it came, byte for byte, with a host that is already
/// lower case and without a trailing dot, so a site that isn't written the
/// same way is never one of its parents. There is no public suffix list: a
/// browser doesn't let a page use a public suffix as its site's id, so no
/// passkey a browser made has one, and one a database holds for it was made by
/// whoever wrote the entry, whose signature gives nothing away.
pub(super) fn serves(origin: &Origin, top_origin: &Origin, site: &str) -> bool {
    let Host::Domain(host) = &origin.host else {
        return false;
    };
    let secure = origin.scheme == Scheme::Https
        || host.as_str() == "localhost"
        || host.ends_with(".localhost");
    let parent = host.as_str() == site
        || host
            .strip_suffix(site)
            .is_some_and(|rest| rest.ends_with('.'));
    secure && origin == top_origin && parent
}

#[cfg(test)]
mod tests {
    use super::*;

    fn serves_from(origin: &str, top_origin: &str, site: &str) -> bool {
        serves(
            &Origin::parse(origin).expect("an origin"),
            &Origin::parse(top_origin).expect("an origin"),
            site,
        )
    }

    /// The page's own host, and each of its parent domains.
    #[test]
    fn the_sites_of_a_host_are_itself_and_its_parent_domains() {
        for site in ["gist.github.com", "github.com", "com"] {
            assert!(
                serves_from("https://gist.github.com", "https://gist.github.com", site),
                "{site}"
            );
        }
        assert!(serves_from(
            "https://a.b.c.example.org",
            "https://a.b.c.example.org",
            "b.c.example.org"
        ));
    }

    /// A name that only ends alike, or isn't above the host at all, is no
    /// site of it.
    #[test]
    fn a_site_is_not_what_only_ends_like_a_host_or_sits_beside_it() {
        for site in [
            "hub.com",
            "evilgithub.com",
            "ithub.com",
            "github.co",
            "github.com.evil.example",
            "gist.github.com.",
            ".github.com",
            ".com",
            "www.github.com",
            "other.github.com",
            "x.gist.github.com",
            "gist.github.comx",
            "",
            ".",
            "*.github.com",
            "https://github.com",
            "github.com:443",
            "GITHUB.COM",
            "GitHub.com",
            "git\u{200b}hub.com",
        ] {
            assert!(
                !serves_from("https://gist.github.com", "https://gist.github.com", site),
                "{site:?}"
            );
        }
        // A sibling is not a parent, nor is a child.
        assert!(!serves_from(
            "https://github.com",
            "https://github.com",
            "gist.github.com"
        ));
    }

    /// The site is the host's, in the form hosts are compared in: a page whose
    /// URL isn't written so is read as it is, and a site that is isn't served.
    #[test]
    fn a_host_is_read_in_its_canonical_form_and_a_site_is_taken_as_it_is() {
        assert!(serves_from(
            "https://GitHub.COM./login",
            "https://github.com",
            "github.com"
        ));
        assert!(!serves_from(
            "https://github.com",
            "https://github.com",
            "GitHub.com"
        ));
        assert!(serves_from(
            "https://xn--bcher-kva.example",
            "https://xn--bcher-kva.example",
            "xn--bcher-kva.example"
        ));
        assert!(!serves_from(
            "https://xn--bcher-kva.example",
            "https://xn--bcher-kva.example",
            "b\u{fc}cher.example"
        ));
    }

    /// `https` anywhere, `http` only on `localhost` and the names under it.
    #[test]
    fn a_page_is_secure_over_https_or_on_localhost() {
        for origin in [
            "https://github.com",
            "https://localhost",
            "http://localhost",
            "http://localhost:8080",
            "http://app.localhost",
            "http://a.b.localhost:3000",
        ] {
            let site = origin
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split(':')
                .next()
                .unwrap()
                .to_string();
            assert!(serves_from(origin, origin, &site), "{origin}");
        }
        for origin in [
            "http://github.com",
            "http://example.org:80",
            "http://notlocalhost",
            "http://localhost.example",
            "http://evil.example/localhost",
            "http://localhost.evil.example",
        ] {
            let site = Origin::parse(origin).expect("an origin").to_string();
            let site = site
                .trim_start_matches("http://")
                .split(':')
                .next()
                .unwrap();
            assert!(!serves_from(origin, origin, site), "{origin}");
        }
    }

    /// A host that is an address has no site's id, whatever it is called.
    #[test]
    fn an_address_has_no_site() {
        for (origin, site) in [
            ("https://127.0.0.1", "127.0.0.1"),
            ("http://127.0.0.1:8080", "127.0.0.1"),
            ("https://192.168.1.2", "1.2"),
            ("https://192.168.1.2", "168.1.2"),
            ("https://[::1]", "::1"),
            ("https://[::1]", "[::1]"),
            ("https://[2001:db8::1]", "1"),
        ] {
            assert!(!serves_from(origin, origin, site), "{origin} {site}");
        }
    }

    /// A frame is served only if it is of the tab's own origin: the scheme,
    /// the host and the port all alike.
    #[test]
    fn a_frame_of_another_origin_is_not_served() {
        let site = "github.com";
        assert!(serves_from(
            "https://github.com",
            "https://github.com:443",
            site
        ));
        for top in [
            "https://example.org",
            "https://gist.github.com",
            "https://evil.example",
            "https://github.com:8443",
            "http://github.com",
            "http://localhost",
        ] {
            assert!(!serves_from("https://github.com", top, site), "{top}");
        }
        // The top-level page of another origin is the frame's problem, not the
        // site's: it may be a parent of the frame, or another host entirely.
        assert!(!serves_from(
            "https://gist.github.com",
            "https://github.com",
            "github.com"
        ));
        assert!(!serves_from(
            "http://localhost:3000",
            "http://localhost:3001",
            "localhost"
        ));
    }

    /// A single-label site is a parent domain on a label boundary, so it is
    /// served: the check has no list of public suffixes.
    #[test]
    fn a_single_label_site_is_served() {
        assert!(serves_from(
            "https://example.com",
            "https://example.com",
            "com"
        ));
        assert!(serves_from(
            "https://example.co.uk",
            "https://example.co.uk",
            "co.uk"
        ));
    }
}
