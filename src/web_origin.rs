//! Where a page is: the page origin, an `http` or `https` scheme, a host and a
//! port (`docs/browser.md` § 4.1), read in the one form two origins are
//! compared in. The login matching of `logins` and the passkey origin check
//! of `passkeys` both read a page origin; this is the reading and nothing of
//! either one's rules. Pure: text in, a parsed page origin or a refusal out.

use std::fmt;
use std::net::IpAddr;

use url::Url;
use zeroize::Zeroizing;

use crate::host_name;

/// The schemes kpa serves: pages other than these never match anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    /// The scheme of `url`, `None` for any but `http` and `https`.
    pub fn of(url: &Url) -> Option<Scheme> {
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
pub enum Host {
    Domain(Zeroizing<String>),
    Ip(IpAddr),
}

impl Host {
    /// The host of `url`, `None` for a URL without one or with a name that
    /// can't be a host's: once lower-cased and without a trailing dot, it is
    /// not a canonical host name (`host_name::is_canonical`), as a pattern such
    /// as `*.example.com` is not.
    pub fn of(url: &Url) -> Option<Host> {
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
    scheme: Scheme,
    host: Host,
    port: u16,
}

/// What an [`Origin`] was asked to be made of: not an `http` or `https` URL
/// with a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAnOrigin;

impl Origin {
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn host(&self) -> &Host {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The page's host, as a prompt names the site.
    pub fn site(&self) -> String {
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
}
