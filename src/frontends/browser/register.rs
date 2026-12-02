//! `kpa browser register` (`docs/browser.md` § 9.4): the host manifest a
//! browser reads to start `kpa-browser-host` for kpa's extension, written for
//! each supported browser that is installed, with no home-manager.
//!
//! A manifest names the host by absolute path and the extension that may
//! start it, by the id the extension's own manifest fixes.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::paths::Paths;

/// The program the manifests name.
const HOST_NAME: &str = "kpa-browser-host";

/// The manifest's file name in a browser's directory for them.
const MANIFEST_NAME: &str = "kpa.json";

/// The id of the extension in Chromium-based browsers, which the public `key`
/// in `extension/manifest.chromium.json` determines: the first 16 bytes of the
/// SHA-256 of the key's DER, in hex with the digits `0` to `f` written as the
/// letters `a` to `p`. A unit test derives it from that manifest.
const CHROMIUM_EXTENSION_ID: &str = "mndkcnkeggflkhkelhgfikpopiegeofc";

/// The id of the extension in Firefox: the `gecko.id` in
/// `extension/manifest.firefox.json`. A unit test reads it from there.
const FIREFOX_EXTENSION_ID: &str = "{1e0c0ac0-17e8-4ed2-9c5c-f12a036f82ea}";

/// A browser that can have a host manifest written for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Browser {
    Firefox,
    Chromium,
    GoogleChrome,
    Brave,
    Vivaldi,
}

impl Browser {
    const ALL: [Browser; 5] = [
        Browser::Firefox,
        Browser::Chromium,
        Browser::GoogleChrome,
        Browser::Brave,
        Browser::Vivaldi,
    ];

    /// The name `kpa browser register` reports it by.
    pub fn name(self) -> &'static str {
        match self {
            Browser::Firefox => "firefox",
            Browser::Chromium => "chromium",
            Browser::GoogleChrome => "google-chrome",
            Browser::Brave => "brave",
            Browser::Vivaldi => "vivaldi",
        }
    }

    /// The browser's own configuration directory, which exists once it is
    /// installed and has run, and the directory it reads host manifests
    /// from.
    fn directories(self, home: &Path, config: &Path) -> Directories {
        let chromium_based = |name: &str| {
            let configuration = config.join(name);
            Directories {
                manifests: configuration.join("NativeMessagingHosts"),
                configuration,
            }
        };
        match self {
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

    /// The manifest this browser reads, naming the host at `host`.
    fn manifest(self, host: &str) -> String {
        let mut manifest = HostManifest {
            name: "kpa",
            description: "kpa",
            kind: "stdio",
            path: host,
            allowed_origins: None,
            allowed_extensions: None,
        };
        match self {
            Browser::Firefox => manifest.allowed_extensions = Some([FIREFOX_EXTENSION_ID.into()]),
            _ => {
                manifest.allowed_origins =
                    Some([format!("chrome-extension://{CHROMIUM_EXTENSION_ID}/")]);
            }
        }
        let mut text = serde_json::to_string_pretty(&manifest).expect("a manifest is JSON");
        text.push('\n');
        text
    }
}

struct Directories {
    configuration: PathBuf,
    manifests: PathBuf,
}

/// A native messaging host manifest, in the order its fields are written.
#[derive(Serialize)]
struct HostManifest<'a> {
    name: &'a str,
    description: &'a str,
    #[serde(rename = "type")]
    kind: &'a str,
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowed_origins: Option<[String; 1]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowed_extensions: Option<[String; 1]>,
}

/// Why nothing could be registered.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("HOME is not set to an absolute path")]
    NoHome,
    #[error("{HOST_NAME} is not on PATH")]
    HostNotFound,
    #[error("the path of {HOST_NAME} is not UTF-8, which a manifest can't hold")]
    HostPathNotUtf8,
}

/// What happened to one browser's manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Written,
    /// The manifest was already as it would be written.
    Unchanged,
    /// The manifest is a link, which a package manager or a home-manager
    /// module owns: replacing it with a file would make the next activation
    /// fail on a file it would overwrite.
    ManagedElsewhere,
}

/// One supported browser that is installed, and what was done for it.
#[derive(Debug)]
pub struct Registration {
    pub browser: Browser,
    pub manifest: PathBuf,
    pub outcome: io::Result<Outcome>,
}

/// The path `kpa-browser-host` is found at on `path_var`, a `PATH`: the
/// first directory in it that holds one, as that directory names it. A link
/// is not followed, so that a link which outlives an upgrade is what the
/// manifest names, and not the path it points to now. A relative directory is
/// skipped, since a manifest needs an absolute path.
pub fn find_host(path_var: &OsStr) -> Option<PathBuf> {
    std::env::split_paths(path_var)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(HOST_NAME))
        .find(|candidate| is_executable_file(candidate))
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// Writes the host manifest, naming `host`, for each supported browser whose
/// configuration directory exists under `paths`, and returns what was done
/// for each. A browser whose manifest can't be written doesn't keep the
/// others from being written.
pub fn register(paths: &Paths, host: &Path) -> Result<Vec<Registration>, Error> {
    let (Some(home), Some(config)) = (&paths.home_dir, &paths.config_dir) else {
        return Err(Error::NoHome);
    };
    let host = host.to_str().ok_or(Error::HostPathNotUtf8)?;
    Ok(Browser::ALL
        .into_iter()
        .filter_map(|browser| {
            let directories = browser.directories(home, config);
            directories.configuration.is_dir().then(|| {
                let manifest = directories.manifests.join(MANIFEST_NAME);
                let outcome = install(&manifest, &browser.manifest(host));
                Registration {
                    browser,
                    manifest,
                    outcome,
                }
            })
        })
        .collect())
}

/// Makes the file at `path` hold `content`, leaving it alone if it already
/// does, or if it is a link. A new file takes `path`'s place whole, so a
/// browser never reads half of one.
fn install(path: &Path, content: &str) -> io::Result<Outcome> {
    if fs::symlink_metadata(path).is_ok_and(|meta| meta.is_symlink()) {
        return Ok(Outcome::ManagedElsewhere);
    }
    if fs::read(path).is_ok_and(|existing| existing == content.as_bytes()) {
        return Ok(Outcome::Unchanged);
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let new = path.with_extension("json.new");
    fs::write(&new, content)?;
    fs::rename(&new, path).inspect_err(|_| {
        let _ = fs::remove_file(&new);
    })?;
    Ok(Outcome::Written)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use base64::Engine;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    use super::*;

    const CHROMIUM_MANIFEST: &str = include_str!("../../../extension/manifest.chromium.json");
    const FIREFOX_MANIFEST: &str = include_str!("../../../extension/manifest.firefox.json");

    #[test]
    fn the_chromium_id_is_the_one_the_extensions_key_determines() {
        let manifest: Value = serde_json::from_str(CHROMIUM_MANIFEST).unwrap();
        let key = base64::engine::general_purpose::STANDARD
            .decode(manifest["key"].as_str().expect("a key"))
            .expect("a base64 key");
        let id: String = Sha256::digest(key)[..16]
            .iter()
            .flat_map(|byte| [byte >> 4, byte & 0xf])
            .map(|nibble| char::from(b'a' + nibble))
            .collect();

        assert_eq!(CHROMIUM_EXTENSION_ID, id);
    }

    #[test]
    fn the_firefox_id_is_the_one_in_the_extensions_manifest() {
        let manifest: Value = serde_json::from_str(FIREFOX_MANIFEST).unwrap();

        assert_eq!(
            manifest["browser_specific_settings"]["gecko"]["id"],
            FIREFOX_EXTENSION_ID
        );
    }

    #[test]
    fn a_chromium_manifest_names_the_host_and_the_origin_that_may_start_it() {
        let manifest: Value =
            serde_json::from_str(&Browser::Chromium.manifest("/bin/kpa-browser-host")).unwrap();
        assert_eq!(
            manifest,
            json!({
                "name": "kpa",
                "description": "kpa",
                "type": "stdio",
                "path": "/bin/kpa-browser-host",
                "allowed_origins": [format!("chrome-extension://{CHROMIUM_EXTENSION_ID}/")],
            })
        );
    }

    #[test]
    fn a_firefox_manifest_names_the_extension_by_id() {
        let manifest: Value =
            serde_json::from_str(&Browser::Firefox.manifest("/bin/kpa-browser-host")).unwrap();
        assert_eq!(
            manifest["allowed_extensions"],
            json!([FIREFOX_EXTENSION_ID])
        );
        assert!(manifest.get("allowed_origins").is_none());
    }

    #[test]
    fn every_chromium_based_browser_gets_the_same_manifest() {
        let chromium = Browser::Chromium.manifest("/bin/kpa-browser-host");
        for browser in [Browser::GoogleChrome, Browser::Brave, Browser::Vivaldi] {
            assert_eq!(browser.manifest("/bin/kpa-browser-host"), chromium);
        }
    }

    fn executable(path: &Path) {
        fs::write(path, "#!/bin/sh\n").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn the_host_is_the_first_one_on_path_by_the_path_it_is_found_at() {
        let dir = tempfile::tempdir().unwrap();
        let (first, second, empty) = (
            dir.path().join("first"),
            dir.path().join("second"),
            dir.path().join("empty"),
        );
        for dir in [&first, &second, &empty] {
            fs::create_dir(dir).unwrap();
        }
        executable(&second.join(HOST_NAME));
        let real = dir.path().join("real");
        executable(&real);
        symlink(&real, first.join(HOST_NAME)).unwrap();

        let path = std::env::join_paths([&empty, &first, &second]).unwrap();

        assert_eq!(find_host(&path), Some(first.join(HOST_NAME)));
    }

    #[test]
    fn a_file_that_is_not_executable_is_not_the_host() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(HOST_NAME), "").unwrap();
        fs::create_dir(dir.path().join("sub")).unwrap();

        assert_eq!(find_host(dir.path().as_os_str()), None);
    }

    #[test]
    fn a_second_install_of_the_same_content_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts").join(MANIFEST_NAME);

        assert_eq!(install(&path, "one\n").unwrap(), Outcome::Written);
        assert_eq!(install(&path, "one\n").unwrap(), Outcome::Unchanged);
        assert_eq!(install(&path, "two\n").unwrap(), Outcome::Written);
        assert_eq!(fs::read_to_string(&path).unwrap(), "two\n");
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn a_link_in_the_place_of_the_manifest_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("managed.json");
        fs::write(&managed, "owned by something else\n").unwrap();
        let path = dir.path().join(MANIFEST_NAME);
        symlink(&managed, &path).unwrap();

        assert_eq!(install(&path, "one\n").unwrap(), Outcome::ManagedElsewhere);

        assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
        assert_eq!(
            fs::read_to_string(&managed).unwrap(),
            "owned by something else\n"
        );
    }

    #[test]
    fn without_a_home_nothing_is_registered() {
        let result = register(&Paths::default(), Path::new("/bin/kpa-browser-host"));
        assert!(matches!(result, Err(Error::NoHome)));
    }
}
