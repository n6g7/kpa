//! `kpa browser register`, the program, run against a scratch home: which
//! browsers get a manifest, what it names, and what a second run does.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};

/// Each browser's name, its own directory under the home, and the directory
/// it reads host manifests from.
#[cfg(target_os = "linux")]
const DIRECTORIES: [(&str, &str, &str); 5] = [
    ("firefox", ".mozilla", ".mozilla/native-messaging-hosts"),
    (
        "chromium",
        ".config/chromium",
        ".config/chromium/NativeMessagingHosts",
    ),
    (
        "google-chrome",
        ".config/google-chrome",
        ".config/google-chrome/NativeMessagingHosts",
    ),
    (
        "brave",
        ".config/BraveSoftware/Brave-Browser",
        ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
    ),
    (
        "vivaldi",
        ".config/vivaldi",
        ".config/vivaldi/NativeMessagingHosts",
    ),
];
#[cfg(target_os = "macos")]
const DIRECTORIES: [(&str, &str, &str); 5] = [
    (
        "firefox",
        "Library/Application Support/Firefox",
        "Library/Application Support/Mozilla/NativeMessagingHosts",
    ),
    (
        "chromium",
        "Library/Application Support/Chromium",
        "Library/Application Support/Chromium/NativeMessagingHosts",
    ),
    (
        "google-chrome",
        "Library/Application Support/Google/Chrome",
        "Library/Application Support/Google/Chrome/NativeMessagingHosts",
    ),
    (
        "brave",
        "Library/Application Support/BraveSoftware/Brave-Browser",
        "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts",
    ),
    (
        "vivaldi",
        "Library/Application Support/Vivaldi",
        "Library/Application Support/Vivaldi/NativeMessagingHosts",
    ),
];

fn directories(browser: &str) -> (&'static str, &'static str) {
    DIRECTORIES
        .iter()
        .find(|(name, ..)| *name == browser)
        .map(|(_, configuration, manifests)| (*configuration, *manifests))
        .expect("a browser kpa registers")
}

/// A scratch home with a `PATH` directory holding `kpa-browser-host`.
struct Setup {
    dir: tempfile::TempDir,
}

impl Setup {
    fn new() -> Setup {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir(dir.path().join("home")).expect("home");
        let setup = Setup { dir };
        fs::create_dir_all(setup.bin()).expect("bin");
        setup.install_host(&setup.bin());
        setup
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    /// The directory the host is found in on `PATH`.
    fn bin(&self) -> PathBuf {
        self.dir.path().join("bin")
    }

    fn install_host(&self, dir: &Path) {
        let host = dir.join("kpa-browser-host");
        fs::write(&host, "#!/bin/sh\n").expect("write the host");
        fs::set_permissions(&host, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    /// Makes `browser`'s own directory under the home, as installing it does.
    fn browser(&self, browser: &str) {
        fs::create_dir_all(self.home().join(directories(browser).0)).expect("browser directory");
    }

    /// The directory `browser` reads host manifests from.
    fn manifests(&self, browser: &str) -> PathBuf {
        self.home().join(directories(browser).1)
    }

    fn manifest(&self, browser: &str) -> PathBuf {
        self.manifests(browser).join("kpa.json")
    }

    fn register_with_path(&self, path: &std::ffi::OsStr) -> Output {
        Command::new(env!("CARGO_BIN_EXE_kpa"))
            .args(["browser", "register"])
            .env_clear()
            .env("HOME", self.home())
            .env("PATH", path)
            .output()
            .expect("run kpa")
    }

    fn register(&self) -> Output {
        self.register_with_path(self.bin().as_os_str())
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn read(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).expect("a manifest")).expect("JSON")
}

#[test]
fn a_manifest_is_written_for_each_browser_that_is_installed_and_only_those() {
    let setup = Setup::new();
    for browser in ["firefox", "chromium", "brave"] {
        setup.browser(browser);
    }

    let output = setup.register();

    assert!(output.status.success(), "{output:?}");
    for browser in ["firefox", "chromium", "brave"] {
        assert!(setup.manifest(browser).is_file(), "{browser}");
    }
    for browser in ["google-chrome", "vivaldi"] {
        assert!(!setup.home().join(directories(browser).0).exists());
    }
    let said = stdout(&output);
    for browser in ["firefox", "chromium", "brave"] {
        assert!(said.contains(&format!("{browser}: wrote ")), "{said}");
    }
    assert!(!said.contains("google-chrome"), "{said}");
    assert!(!said.contains("vivaldi"), "{said}");
}

#[test]
fn the_other_chromium_based_browsers_have_directories_of_their_own() {
    let setup = Setup::new();
    setup.browser("google-chrome");
    setup.browser("vivaldi");

    assert!(setup.register().status.success());

    assert!(setup.manifest("google-chrome").is_file());
    assert!(setup.manifest("vivaldi").is_file());
}

#[cfg(target_os = "linux")]
#[test]
fn a_configuration_home_of_its_own_moves_the_chromium_browsers() {
    let setup = Setup::new();
    let config = setup.dir.path().join("config");
    fs::create_dir_all(config.join("chromium")).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_kpa"))
        .args(["browser", "register"])
        .env_clear()
        .env("HOME", setup.home())
        .env("XDG_CONFIG_HOME", &config)
        .env("PATH", setup.bin())
        .output()
        .expect("run kpa");

    assert!(output.status.success(), "{output:?}");
    assert!(
        config
            .join("chromium/NativeMessagingHosts/kpa.json")
            .is_file()
    );
}

/// A Mac's browsers are under the home's `Library` whatever the
/// configuration home is.
#[cfg(target_os = "macos")]
#[test]
fn a_configuration_home_of_its_own_does_not_move_the_browsers() {
    let setup = Setup::new();
    let config = setup.dir.path().join("config");
    fs::create_dir_all(config.join("chromium")).unwrap();
    setup.browser("chromium");

    let output = Command::new(env!("CARGO_BIN_EXE_kpa"))
        .args(["browser", "register"])
        .env_clear()
        .env("HOME", setup.home())
        .env("XDG_CONFIG_HOME", &config)
        .env("PATH", setup.bin())
        .output()
        .expect("run kpa");

    assert!(output.status.success(), "{output:?}");
    assert!(setup.manifest("chromium").is_file());
    assert!(!config.join("chromium/NativeMessagingHosts").exists());
}

#[test]
fn the_manifests_name_the_host_and_the_extensions_that_may_start_it() {
    let setup = Setup::new();
    setup.browser("firefox");
    setup.browser("chromium");
    let host = setup.bin().join("kpa-browser-host");

    assert!(setup.register().status.success());

    let mut chromium = read(&setup.manifest("chromium"));
    let origin = chromium["allowed_origins"][0]
        .as_str()
        .expect("an origin")
        .to_string();
    let id = origin
        .strip_prefix("chrome-extension://")
        .and_then(|rest| rest.strip_suffix('/'))
        .expect("an extension origin");
    assert!(
        id.len() == 32 && id.bytes().all(|byte| (b'a'..=b'p').contains(&byte)),
        "{id}"
    );
    chromium["allowed_origins"] = json!([]);
    assert_eq!(
        chromium,
        json!({
            "name": "kpa",
            "description": "kpa",
            "type": "stdio",
            "path": host,
            "allowed_origins": [],
        })
    );
    let firefox = read(&setup.manifest("firefox"));
    assert_eq!(
        firefox,
        json!({
            "name": "kpa",
            "description": "kpa",
            "type": "stdio",
            "path": host,
            "allowed_extensions": [firefox_id()],
        })
    );
}

#[test]
fn a_link_on_path_stays_a_link() {
    let setup = Setup::new();
    setup.browser("chromium");
    let store = setup.dir.path().join("store");
    fs::create_dir(&store).unwrap();
    setup.install_host(&store);
    let profile = setup.dir.path().join("profile-bin");
    fs::create_dir(&profile).unwrap();
    symlink(
        store.join("kpa-browser-host"),
        profile.join("kpa-browser-host"),
    )
    .unwrap();

    let output = setup.register_with_path(profile.as_os_str());

    assert!(output.status.success(), "{output:?}");
    let manifest = read(&setup.manifest("chromium"));
    assert_eq!(manifest["path"], json!(profile.join("kpa-browser-host")));
}

#[test]
fn a_second_run_changes_nothing() {
    let setup = Setup::new();
    setup.browser("firefox");
    assert!(setup.register().status.success());
    let manifest = setup.manifest("firefox");
    let before = fs::read(&manifest).unwrap();
    // A run that tried to write would fail here: no new file fits.
    let hosts = manifest.parent().unwrap();
    fs::set_permissions(hosts, fs::Permissions::from_mode(0o555)).unwrap();

    let output = setup.register();

    fs::set_permissions(hosts, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read(&manifest).unwrap(), before);
    let said = stdout(&output);
    assert!(
        said.contains("firefox:") && !said.contains("wrote"),
        "{said}"
    );
}

#[test]
fn a_manifest_that_names_another_host_is_rewritten() {
    let setup = Setup::new();
    setup.browser("firefox");
    assert!(setup.register().status.success());
    let moved = setup.dir.path().join("moved");
    fs::create_dir(&moved).unwrap();
    setup.install_host(&moved);

    let output = setup.register_with_path(moved.as_os_str());

    assert!(output.status.success(), "{output:?}");
    let manifest = read(&setup.manifest("firefox"));
    assert_eq!(manifest["path"], json!(moved.join("kpa-browser-host")));
    assert!(stdout(&output).contains("firefox: wrote "));
}

#[test]
fn a_manifest_that_is_a_link_is_left_alone_and_the_others_are_written() {
    let setup = Setup::new();
    setup.browser("firefox");
    setup.browser("chromium");
    let hosts = setup.manifests("firefox");
    fs::create_dir_all(&hosts).unwrap();
    let managed = setup.dir.path().join("managed.json");
    fs::write(&managed, "{}\n").unwrap();
    symlink(&managed, hosts.join("kpa.json")).unwrap();

    let output = setup.register();

    assert!(output.status.success(), "{output:?}");
    assert!(
        fs::symlink_metadata(hosts.join("kpa.json"))
            .unwrap()
            .is_symlink()
    );
    assert_eq!(fs::read_to_string(&managed).unwrap(), "{}\n");
    let said = stdout(&output);
    assert!(
        said.contains("firefox: ") && said.contains("is managed elsewhere, left alone"),
        "{said}"
    );
    assert!(said.contains("chromium: wrote "), "{said}");
    assert!(setup.manifest("chromium").is_file());
}

#[test]
fn with_no_host_on_path_nothing_is_written() {
    let setup = Setup::new();
    setup.browser("firefox");

    let output = setup.register_with_path(setup.dir.path().as_os_str());

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("kpa-browser-host is not on PATH"));
    assert!(!setup.manifests("firefox").exists());
}

#[test]
fn with_no_browser_installed_it_says_so_and_writes_nothing() {
    let setup = Setup::new();

    let output = setup.register();

    assert!(output.status.success(), "{output:?}");
    assert!(stdout(&output).contains("wrote nothing"));
    assert_eq!(fs::read_dir(setup.home()).unwrap().count(), 0);
}

#[test]
fn a_browser_whose_manifest_cannot_be_written_does_not_stop_the_others() {
    let setup = Setup::new();
    setup.browser("firefox");
    setup.browser("chromium");
    // A file where the manifests' directory goes.
    let hosts = setup.manifests("firefox");
    fs::create_dir_all(hosts.parent().unwrap()).unwrap();
    fs::write(hosts, "").unwrap();

    let output = setup.register();

    assert!(!output.status.success());
    assert!(setup.manifest("chromium").is_file());
    assert!(String::from_utf8_lossy(&output.stderr).contains("firefox:"));
}

/// The id the Firefox extension's own manifest fixes. Which id the Chromium
/// one has is checked against its key by `register`'s unit tests.
fn firefox_id() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../extension/manifest.firefox.json");
    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(path).expect("the extension's manifest"))
            .expect("JSON");
    manifest["browser_specific_settings"]["gecko"]["id"]
        .as_str()
        .expect("an id")
        .to_string()
}
