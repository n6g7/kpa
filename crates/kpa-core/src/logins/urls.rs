//! An entry's URLs: which fields hold them, and what each says about the pages
//! it belongs to (`docs/browser.md` § 4.2). Pure: an entry's text in, parsed
//! URLs out.

use url::Url;
use zeroize::Zeroizing;

use crate::databases::{Entry, fields};
use crate::web_origin::{Host, Scheme};

/// The prefix of the custom fields in which Android KeePass clients keep an
/// entry's extra URLs (`KP2A_URL`, `KP2A_URL_1`, …).
const EXTRA_URL_PREFIX: &str = "KP2A_URL";

/// What an entry's URL says about the pages it belongs to: a scheme, a host,
/// and a port only where the URL names one (`https://host:443` names none,
/// as `url` reads it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EntryUrl {
    pub(super) scheme: Scheme,
    pub(super) host: Host,
    pub(super) port: Option<u16>,
}

impl EntryUrl {
    /// `value` read as a URL (`docs/browser.md` § 4.2): one without a scheme
    /// is an `https` URL, and one with any other scheme than `http` and
    /// `https`, without a host, or with a host that is a pattern is `None`.
    pub(super) fn parse(value: &str) -> Option<EntryUrl> {
        let value = value.trim();
        let url = if has_scheme(value) {
            Url::parse(value)
        } else {
            // A copy of what may be a protected value.
            Url::parse(&Zeroizing::new(format!("https://{value}")))
        }
        .ok()?;
        Some(EntryUrl {
            scheme: Scheme::of(&url)?,
            host: Host::of(&url)?,
            port: url.port(),
        })
    }
}

/// Whether `value` starts with a scheme: `<scheme>:` where what follows is
/// not a port. `example.com:8443/login` is a host and a port, though a URL
/// parser reads `example.com` as its scheme; `mailto:me@example.com` and
/// `androidapp://com.example` have schemes.
fn has_scheme(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    let is_scheme = chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    let digits = rest.chars().take_while(char::is_ascii_digit).count();
    let is_port = digits > 0 && rest[digits..].starts_with(['/', '?', '#']) || rest.len() == digits;
    is_scheme && !is_port
}

/// The text of the fields of the entry that hold a URL: `URL` and every
/// `KP2A_URL*`, protected ones too if `protected`. `URL` comes first and the
/// others by key, since an entry's fields come in no order of their own and
/// which URL is first decides which host a search shows. Borrowed from the
/// entry: a protected value is never copied into a plain `String`.
pub(super) fn url_texts<'e>(entry: &'e Entry<'_>, protected: bool) -> Vec<&'e str> {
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

pub(super) fn urls(entry: &Entry<'_>, protected: bool) -> impl Iterator<Item = EntryUrl> {
    url_texts(entry, protected)
        .into_iter()
        .filter_map(EntryUrl::parse)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web_origin::Origin;

    fn domain(name: &str) -> Host {
        Host::Domain(Zeroizing::new(name.to_string()))
    }

    #[test]
    fn a_host_is_no_longer_than_a_name_may_be() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(longest.len(), 253);
        assert!(Origin::parse(&format!("https://{longest}")).is_ok());
        assert!(Origin::parse(&format!("https://{longest}b")).is_err());
        assert!(EntryUrl::parse(&format!("{longest}b")).is_none());
    }

    #[test]
    fn an_entry_url_without_a_scheme_is_https() {
        assert_eq!(
            EntryUrl::parse("example.com/login").unwrap(),
            EntryUrl {
                scheme: Scheme::Https,
                host: domain("example.com"),
                port: None
            }
        );
        assert_eq!(
            EntryUrl::parse("  example.com:8443/login ").unwrap(),
            EntryUrl {
                scheme: Scheme::Https,
                host: domain("example.com"),
                port: Some(8443)
            }
        );
        assert_eq!(
            EntryUrl::parse("example.com/go?to=http://other.example")
                .unwrap()
                .host,
            domain("example.com")
        );
    }

    #[test]
    fn an_entry_url_names_a_port_only_when_it_isnt_the_schemes_default() {
        assert_eq!(EntryUrl::parse("http://router.lan").unwrap().port, None);
        assert_eq!(EntryUrl::parse("https://x.example:443").unwrap().port, None);
        assert_eq!(
            EntryUrl::parse("https://x.example:8443").unwrap().port,
            Some(8443)
        );
    }

    #[test]
    fn an_entry_url_that_is_not_a_web_address_is_ignored() {
        for value in [
            "",
            "androidapp://com.example.app",
            "ssh://example.com",
            "ftp://example.com",
            "mailto:me@example.com",
            "*.example.com",
            "https://*.example.com",
            "https://login.*.example.com/",
            "https://exa*mple.com",
            "{REF:A@I:0123}",
            "not a url",
            "https://",
        ] {
            assert_eq!(EntryUrl::parse(value), None, "{value:?}");
        }
    }

    #[test]
    fn an_entry_url_host_is_lowercase_ascii_without_a_trailing_dot() {
        for value in ["EXAMPLE.com.", "https://Example.com./x", "example.com."] {
            assert_eq!(
                EntryUrl::parse(value).unwrap().host,
                domain("example.com"),
                "{value}"
            );
        }
        assert_eq!(
            EntryUrl::parse("bücher.example").unwrap().host,
            domain("xn--bcher-kva.example")
        );
    }
}
