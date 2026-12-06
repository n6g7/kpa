//! Where a page is, and where an entry's URL says its page is: the scheme and
//! host both have, and the port of the page's origin (`docs/browser.md`
//! § 4.1, § 4.2). Pure: text in, a parsed location or a refusal out.

use std::fmt;
use std::net::IpAddr;

use url::Url;
use zeroize::Zeroizing;

use crate::host_name;

/// The schemes kpa serves: pages other than these never match anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Scheme {
    Http,
    Https,
}

impl Scheme {
    fn of(url: &Url) -> Option<Scheme> {
        match url.scheme() {
            "http" => Some(Scheme::Http),
            "https" => Some(Scheme::Https),
            _ => None,
        }
    }
}

/// A host in the one form two of them are compared in: a name lowercased,
/// in its ASCII form (an IDN host as punycode) and without a trailing dot,
/// or an IP address. A name is zeroized when it drops, since an entry's
/// protected URL can be what it was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Host {
    Domain(Zeroizing<String>),
    Ip(IpAddr),
}

impl Host {
    /// The host of `url`, `None` for a URL without one or with a name that
    /// can't be a host's: once lower-cased and without a trailing dot, it is
    /// not a canonical host name (`host_name::is_canonical`), as a pattern such
    /// as `*.example.com` is not.
    fn of(url: &Url) -> Option<Host> {
        match url.host()? {
            url::Host::Ipv4(ip) => Some(Host::Ip(IpAddr::V4(ip))),
            url::Host::Ipv6(ip) => Some(Host::Ip(IpAddr::V6(ip))),
            url::Host::Domain(name) => {
                let name = name.strip_suffix('.').unwrap_or(name);
                // Made before it is checked, so it is zeroized whatever is
                // decided: an entry's protected URL can be what it came from.
                let name = Zeroizing::new(name.to_ascii_lowercase());
                host_name::is_canonical(&name).then_some(Host::Domain(name))
            }
        }
    }
}

impl fmt::Display for Host {
    /// The host as a URL writes it: an IPv6 address in brackets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Domain(name) => f.write_str(name),
            Host::Ip(IpAddr::V4(ip)) => write!(f, "{ip}"),
            Host::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
        }
    }
}

/// The page a tab shows, as the browser reports it: `http` or `https`, a
/// host, and a port, the scheme's default when the URL names none. Anything
/// after the port (a path, a query, user info) is ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub(super) scheme: Scheme,
    pub(super) host: Host,
    pub(super) port: u16,
}

/// What an [`Origin`] was asked to be made of: not an `http` or `https` URL
/// with a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAnOrigin;

impl Origin {
    /// The page's host, as a prompt names the site.
    pub(super) fn site(&self) -> String {
        self.host.to_string()
    }

    pub fn parse(text: &str) -> Result<Origin, NotAnOrigin> {
        let url = Url::parse(text).map_err(|_| NotAnOrigin)?;
        Ok(Origin {
            scheme: Scheme::of(&url).ok_or(NotAnOrigin)?,
            host: Host::of(&url).ok_or(NotAnOrigin)?,
            port: url.port_or_known_default().ok_or(NotAnOrigin)?,
        })
    }
}

/// The origin as a browser writes one in a web page's client data: the scheme,
/// the host and the port, which is left out when it is the scheme's default
/// (`https://github.com`, `http://localhost:8080`). It is made from what was
/// checked, never from the text the request carried.
impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (scheme, default_port) = match self.scheme {
            Scheme::Http => ("http", 80),
            Scheme::Https => ("https", 443),
        };
        write!(f, "{scheme}://{}", self.host)?;
        if self.port != default_port {
            write!(f, ":{}", self.port)?;
        }
        Ok(())
    }
}

impl<'de> serde::Deserialize<'de> for Origin {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Origin, D::Error> {
        let text = String::deserialize(deserializer)?;
        Origin::parse(&text).map_err(|NotAnOrigin| serde::de::Error::custom("not an origin"))
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    fn domain(name: &str) -> Host {
        Host::Domain(Zeroizing::new(name.to_string()))
    }

    #[test]
    fn an_origin_has_a_scheme_a_host_and_a_port() {
        assert_eq!(
            Origin::parse("https://example.com").unwrap(),
            Origin {
                scheme: Scheme::Https,
                host: domain("example.com"),
                port: 443
            }
        );
        assert_eq!(
            Origin::parse("http://example.com:8080").unwrap(),
            Origin {
                scheme: Scheme::Http,
                host: domain("example.com"),
                port: 8080
            }
        );
        assert_eq!(Origin::parse("http://example.com").unwrap().port, 80);
    }

    /// An origin is written as a browser writes one: with a port only where it
    /// isn't the scheme's own, and whatever the text it was read from had
    /// besides.
    #[test]
    fn an_origin_is_written_with_a_port_only_if_it_is_not_the_default() {
        for (text, written) in [
            ("https://github.com", "https://github.com"),
            (
                "https://github.com:443/login?next=/#top",
                "https://github.com",
            ),
            ("https://GitHub.com./", "https://github.com"),
            ("https://github.com:8443", "https://github.com:8443"),
            ("http://localhost", "http://localhost"),
            ("http://localhost:80", "http://localhost"),
            ("http://localhost:8080/x", "http://localhost:8080"),
            ("http://app.localhost:443", "http://app.localhost:443"),
            ("https://example.com:80", "https://example.com:80"),
            ("https://user:pw@example.com", "https://example.com"),
            ("http://[::1]:3000", "http://[::1]:3000"),
            (
                "https://xn--bcher-kva.example",
                "https://xn--bcher-kva.example",
            ),
        ] {
            assert_eq!(Origin::parse(text).unwrap().to_string(), written, "{text}");
        }
    }

    #[test]
    fn a_host_is_lowercase_ascii_without_a_trailing_dot() {
        for text in [
            "https://Example.COM",
            "https://example.com.",
            "https://example.com./login?next=/",
            "https://user:pw@example.com/",
        ] {
            assert_eq!(
                Origin::parse(text).unwrap().host,
                domain("example.com"),
                "{text}"
            );
        }
        assert_eq!(
            Origin::parse("https://bücher.example").unwrap().host,
            domain("xn--bcher-kva.example")
        );
        assert_eq!(
            Origin::parse("https://BÜCHER.example").unwrap().host,
            domain("xn--bcher-kva.example")
        );
    }

    #[test]
    fn an_ip_address_is_a_host_of_its_own() {
        assert_eq!(
            Origin::parse("http://192.168.1.1:8443").unwrap().host,
            Host::Ip("192.168.1.1".parse().unwrap())
        );
        assert_eq!(
            Origin::parse("https://[::1]/").unwrap().host,
            Host::Ip("::1".parse().unwrap())
        );
    }

    #[test]
    fn the_site_is_the_host_as_a_url_writes_it() {
        for (origin, site) in [
            ("https://Example.com:8443/login", "example.com"),
            ("http://192.168.1.1", "192.168.1.1"),
            ("https://[::1]:8080", "[::1]"),
        ] {
            assert_eq!(Origin::parse(origin).unwrap().site(), site, "{origin}");
        }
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
    fn only_http_and_https_with_a_host_are_origins() {
        for text in [
            "",
            "example.com",
            "ftp://example.com",
            "file:///etc/passwd",
            "chrome://settings",
            "about:blank",
            "data:text/html,hi",
            "https://",
            "https://*.example.com",
            "https://exa mple.com",
            "https://example..com",
        ] {
            assert!(Origin::parse(text).is_err(), "{text:?}");
        }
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
