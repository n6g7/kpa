//! Linux: Firefox under `~/.mozilla`, and the Chromium-based browsers under
//! the config directory (`$XDG_CONFIG_HOME`).

use std::path::Path;

use super::{Browser, Directories};

pub(super) fn directories(browser: Browser, home: &Path, config: &Path) -> Directories {
    let chromium_based = |name: &str| {
        let configuration = config.join(name);
        Directories {
            manifests: configuration.join("NativeMessagingHosts"),
            configuration,
        }
    };
    match browser {
        Browser::Firefox => {
            let configuration = home.join(".mozilla");
            Directories {
                manifests: configuration.join("native-messaging-hosts"),
                configuration,
            }
        }
        Browser::Chromium => chromium_based("chromium"),
        Browser::GoogleChrome => chromium_based("google-chrome"),
        Browser::Brave => chromium_based("BraveSoftware/Brave-Browser"),
        Browser::Vivaldi => chromium_based("vivaldi"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firefox_is_under_the_home_and_the_others_under_the_config_directory() {
        let (home, config) = (Path::new("/home/me"), Path::new("/home/me/.config"));
        let firefox = directories(Browser::Firefox, home, config);
        assert_eq!(firefox.configuration, Path::new("/home/me/.mozilla"));
        assert_eq!(
            firefox.manifests,
            Path::new("/home/me/.mozilla/native-messaging-hosts")
        );
        let chrome = directories(Browser::GoogleChrome, home, config);
        assert_eq!(
            chrome.configuration,
            Path::new("/home/me/.config/google-chrome")
        );
        assert_eq!(
            chrome.manifests,
            Path::new("/home/me/.config/google-chrome/NativeMessagingHosts")
        );
    }
}
