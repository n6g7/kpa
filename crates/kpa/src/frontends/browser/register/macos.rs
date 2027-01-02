//! macOS: every browser's directory is under `~/Library/Application Support`,
//! whatever the config directory is.

use std::path::Path;

use super::{Browser, Directories};

pub(super) fn directories(browser: Browser, home: &Path, _config: &Path) -> Directories {
    let support = home.join("Library/Application Support");
    let (configuration, manifests) = match browser {
        Browser::Firefox => ("Firefox", "Mozilla/NativeMessagingHosts"),
        Browser::Chromium => ("Chromium", "Chromium/NativeMessagingHosts"),
        Browser::GoogleChrome => ("Google/Chrome", "Google/Chrome/NativeMessagingHosts"),
        Browser::Brave => (
            "BraveSoftware/Brave-Browser",
            "BraveSoftware/Brave-Browser/NativeMessagingHosts",
        ),
        Browser::Vivaldi => ("Vivaldi", "Vivaldi/NativeMessagingHosts"),
    };
    Directories {
        configuration: support.join(configuration),
        manifests: support.join(manifests),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_browsers_manifests_are_under_application_support() {
        let support = Path::new("/Users/me/Library/Application Support");
        for (browser, dir) in [
            (Browser::Firefox, "Mozilla/NativeMessagingHosts"),
            (Browser::Chromium, "Chromium/NativeMessagingHosts"),
            (Browser::GoogleChrome, "Google/Chrome/NativeMessagingHosts"),
            (
                Browser::Brave,
                "BraveSoftware/Brave-Browser/NativeMessagingHosts",
            ),
            (Browser::Vivaldi, "Vivaldi/NativeMessagingHosts"),
        ] {
            let found = directories(
                browser,
                Path::new("/Users/me"),
                Path::new("/Users/me/.config"),
            );
            assert_eq!(found.manifests, support.join(dir), "{}", browser.name());
        }
    }
}
