//! Who is asking (`docs/android.md` § 6.1): the list of browsers whose word
//! for a web page kpa takes, and what a request is for, a page or an app.
//! Pure: what the system reports in, a decision out. Reading the package's
//! signing certificates is Kotlin's; the digests are what it hands over.

use std::sync::OnceLock;

use kpa_core::logins::AppPackage;
use kpa_core::web_origin::Origin;
use serde::Deserialize;

/// The list of browsers Google publishes for credential providers
/// (`https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json`), as
/// published. `browsers.source` records where and when it was fetched and its
/// SHA-256; `android/dev browsers` refreshes both by hand.
const PUBLISHED: &str = include_str!("browsers.json");

/// The only build of a listed browser kpa trusts: the release one. The
/// others (`userdebug`, signed for development devices) are treated as an app.
const TRUSTED_BUILD: &str = "release";

/// The length of a signing certificate's SHA-256 digest.
const DIGEST_LEN: usize = 32;

#[derive(Deserialize)]
struct Published {
    apps: Vec<PublishedApp>,
}

#[derive(Deserialize)]
struct PublishedApp {
    info: PublishedInfo,
}

#[derive(Deserialize)]
struct PublishedInfo {
    package_name: String,
    signatures: Vec<PublishedSignature>,
}

#[derive(Deserialize)]
struct PublishedSignature {
    build: String,
    cert_fingerprint_sha256: String,
}

struct Browser {
    package: String,
    digests: Vec<[u8; DIGEST_LEN]>,
}

/// The listed browsers. A list that doesn't parse is an empty one, so every
/// requester is an app.
fn browsers() -> &'static [Browser] {
    static BROWSERS: OnceLock<Vec<Browser>> = OnceLock::new();
    BROWSERS.get_or_init(|| {
        let Ok(published) = serde_json::from_str::<Published>(PUBLISHED) else {
            return Vec::new();
        };
        published
            .apps
            .into_iter()
            .map(|app| Browser {
                package: app.info.package_name,
                digests: app
                    .info
                    .signatures
                    .iter()
                    .filter(|signature| signature.build == TRUSTED_BUILD)
                    .filter_map(|signature| digest(&signature.cert_fingerprint_sha256))
                    .collect(),
            })
            .collect()
    })
}

/// A fingerprint as the list writes it: 32 bytes in hex, colon-separated.
fn digest(text: &str) -> Option<[u8; DIGEST_LEN]> {
    let mut digest = [0u8; DIGEST_LEN];
    let mut bytes = text.split(':');
    for slot in &mut digest {
        let byte = bytes.next()?;
        if byte.len() != 2 {
            return None;
        }
        *slot = u8::from_str_radix(byte, 16).ok()?;
    }
    bytes.next().is_none().then_some(digest)
}

/// Whether `package` is a listed browser, signed with one of the
/// certificates whose SHA-256 digests are `certificates`: the package and
/// a certificate of the app both match one entry of the list.
fn is_listed_browser(package: &str, certificates: &[Vec<u8>]) -> bool {
    browsers()
        .iter()
        .filter(|browser| browser.package == package)
        .any(|browser| {
            browser
                .digests
                .iter()
                .any(|listed| certificates.iter().any(|seen| seen.as_slice() == listed))
        })
}

/// The digests of the certificates `package` is listed with: what the system
/// reports for the real app.
#[cfg(test)]
pub(crate) fn listed_certificates(package: &str) -> Vec<Vec<u8>> {
    browsers()
        .iter()
        .filter(|browser| browser.package == package)
        .flat_map(|browser| browser.digests.iter().map(|digest| digest.to_vec()))
        .collect()
}

/// What a request is for: the page a listed browser names, or the app that
/// asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Page(Origin),
    App(AppPackage),
}

/// What a fill request is for. `package` is the one the system reports,
/// `certificates` the SHA-256 digests of that app's signing certificates,
/// and `web` the scheme and domain its form names, if it names any.
///
/// A listed browser is for the page it names, and for no page when it names
/// none, or one that isn't a plain `http` or `https` host. Any other app is
/// for its package, and the web domain in its form is ignored: an app writes
/// its own view structure, so it can put any domain in it. `None` when the
/// package isn't a package name.
pub fn target(
    package: &str,
    certificates: &[Vec<u8>],
    web: Option<(&str, &str)>,
) -> Option<Target> {
    let package = AppPackage::parse(package)?;
    if !is_listed_browser(package.as_str(), certificates) {
        return Some(Target::App(package));
    }
    let (scheme, domain) = web?;
    page(scheme, domain).map(Target::Page)
}

/// The page a listed browser names by `webScheme` and `webDomain`. The
/// system reports no port. Only letters, digits, `-` and `.` are accepted, in
/// the form a browser writes a host; `Origin` then decides what is a host. The origin is made from what was
/// checked, never from the text the request carried.
fn page(scheme: &str, domain: &str) -> Option<Origin> {
    let scheme = match scheme {
        s if s.eq_ignore_ascii_case("https") => "https",
        s if s.eq_ignore_ascii_case("http") => "http",
        _ => return None,
    };
    let is_host = !domain.is_empty()
        && domain.len() <= 253
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'));
    is_host
        .then(|| Origin::parse(&format!("{scheme}://{domain}")).ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Chrome's release certificate, as the list publishes it.
    const CHROME_DIGEST: &str = "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83";
    /// Chrome's `userdebug` certificate.
    const CHROME_USERDEBUG_DIGEST: &str = "19:75:B2:F1:71:77:BC:89:A5:DF:F3:1F:9E:64:A6:CA:E2:81:A5:3D:C1:D1:D5:9B:1D:14:7F:E1:C8:2A:FA:00";

    fn chrome() -> Vec<Vec<u8>> {
        vec![digest(CHROME_DIGEST).unwrap().to_vec()]
    }

    /// The list is a security boundary, so it changes only through
    /// `android/dev browsers`, which writes the digest beside it.
    #[test]
    fn the_list_is_the_one_browsers_source_records() {
        use sha2::{Digest, Sha256};
        let recorded = include_str!("browsers.source")
            .lines()
            .find_map(|line| line.strip_prefix("sha256 = "))
            .expect("browsers.source records a sha256");
        let actual = Sha256::digest(PUBLISHED.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(
            actual, recorded,
            "browsers.json isn't the list browsers.source records: refresh it with `android/dev browsers`, never by hand"
        );
    }

    #[test]
    fn the_published_list_is_read_whole() {
        let published: Published = serde_json::from_str(PUBLISHED).expect("the list parses");
        assert_eq!(browsers().len(), published.apps.len());
        assert!(browsers().len() > 50);
        // Every fingerprint parses: one that didn't would silently shrink a
        // browser's certificates.
        let fingerprints: usize = published
            .apps
            .iter()
            .flat_map(|app| &app.info.signatures)
            .filter(|signature| signature.build == TRUSTED_BUILD)
            .count();
        let parsed: usize = browsers().iter().map(|browser| browser.digests.len()).sum();
        assert_eq!(parsed, fingerprints);
    }

    /// kpa reads a listed browser's certificates only if the manifest's
    /// `<queries>` shows it the package.
    #[test]
    fn the_manifest_declares_every_listed_browser_and_no_other_app() {
        let manifest = include_str!("../../../android/app/src/main/AndroidManifest.xml");
        let queried: Vec<&str> = manifest
            .split("<package android:name=\"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .collect();
        let listed: Vec<&str> = browsers().iter().map(|b| b.package.as_str()).collect();
        assert_eq!(queried, listed);
    }

    #[test]
    fn a_fingerprint_is_32_colon_separated_bytes() {
        assert_eq!(digest(CHROME_DIGEST).unwrap()[..2], [0xF0, 0xFD]);
        let short = &CHROME_DIGEST[..CHROME_DIGEST.len() - 3];
        for bad in [short, "", "F0:FD", &format!("{CHROME_DIGEST}:00"), "ZZ"] {
            assert_eq!(digest(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_browser_is_listed_by_its_package_and_a_certificate() {
        assert!(is_listed_browser("com.android.chrome", &chrome()));
        // A certificate among others.
        let mut certificates = vec![vec![0u8; DIGEST_LEN]];
        certificates.extend(chrome());
        assert!(is_listed_browser("com.android.chrome", &certificates));
    }

    #[test]
    fn a_listed_package_with_another_certificate_is_an_app() {
        // Anyone can build an app under Chrome's package name, signed with
        // their own key.
        assert!(!is_listed_browser(
            "com.android.chrome",
            &[vec![7; DIGEST_LEN]]
        ));
        assert!(!is_listed_browser("com.android.chrome", &[]));
        // A certificate that isn't a SHA-256 digest is no match.
        assert!(!is_listed_browser(
            "com.android.chrome",
            &[vec![0xF0, 0xFD]]
        ));
    }

    #[test]
    fn another_browsers_certificate_is_not_chromes() {
        let firefox = browsers()
            .iter()
            .find(|browser| browser.package == "org.mozilla.firefox")
            .expect("Firefox is listed");
        let certificates: Vec<Vec<u8>> = firefox.digests.iter().map(|d| d.to_vec()).collect();
        assert!(is_listed_browser("org.mozilla.firefox", &certificates));
        assert!(!is_listed_browser("com.android.chrome", &certificates));
    }

    #[test]
    fn a_development_build_is_not_trusted() {
        let userdebug = vec![digest(CHROME_USERDEBUG_DIGEST).unwrap().to_vec()];
        assert!(!is_listed_browser("com.android.chrome", &userdebug));
    }

    #[test]
    fn a_listed_browser_is_for_the_page_it_names() {
        let target = target(
            "com.android.chrome",
            &chrome(),
            Some(("https", "Example.com")),
        );
        assert_eq!(
            target,
            Some(Target::Page(Origin::parse("https://example.com").unwrap()))
        );
        let http = target_of_chrome(Some(("http", "192.168.1.1")));
        assert_eq!(
            http,
            Some(Target::Page(Origin::parse("http://192.168.1.1").unwrap()))
        );
    }

    fn target_of_chrome(web: Option<(&str, &str)>) -> Option<Target> {
        target("com.android.chrome", &chrome(), web)
    }

    #[test]
    fn a_browser_that_names_no_usable_page_is_for_none() {
        assert_eq!(target_of_chrome(None), None);
        for (scheme, domain) in [
            ("ftp", "example.com"),
            ("", "example.com"),
            ("https", ""),
            ("https", "example.com:8443"),
            ("https", "example.com/login"),
            ("https", "user@example.com"),
            ("https", "example.com?x"),
            ("https", "example.com#x"),
            ("https", "exa mple.com"),
            ("https", "*.example.com"),
            ("https", "[::1]"),
            ("https", "bücher.example"),
            ("https", "a..b"),
        ] {
            assert_eq!(
                target_of_chrome(Some((scheme, domain))),
                None,
                "{scheme}://{domain}"
            );
        }
    }

    /// An app writes its own view structure, so any app can put any domain
    /// in a fill request.
    #[test]
    fn any_other_app_is_for_its_package_whatever_domain_it_names() {
        let app = Some(Target::App(AppPackage::parse("com.example.app").unwrap()));
        assert_eq!(
            target("com.example.app", &[], Some(("https", "bank.example"))),
            app
        );
        assert_eq!(target("com.example.app", &chrome(), None), app);
        // The browser's package without the browser's certificate.
        let fake = target(
            "com.android.chrome",
            &[vec![7; DIGEST_LEN]],
            Some(("https", "bank.example")),
        );
        assert_eq!(
            fake,
            Some(Target::App(
                AppPackage::parse("com.android.chrome").unwrap()
            ))
        );
    }

    #[test]
    fn a_requester_that_is_no_package_is_for_none() {
        for package in ["", "chrome", "com.example app", "com.example.app\n"] {
            assert_eq!(target(package, &[], None), None, "{package:?}");
        }
    }
}
