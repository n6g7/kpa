//! `kpa browser register`, the program, run against a scratch home: which
//! browsers get a manifest, what it names, and what a second run does.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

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

    /// Makes `name`, a browser's configuration directory under the home.
    fn browser(&self, name: &str) {
        fs::create_dir_all(self.home().join(name)).expect("browser directory");
    }

    fn manifest(&self, directory: &str) -> PathBuf {
        self.home().join(directory).join("kpa.json")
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
    setup.browser(".mozilla");
    setup.browser(".config/chromium");
    setup.browser(".config/BraveSoftware/Brave-Browser");

    let output = setup.register();

    assert!(output.status.success(), "{output:?}");
    assert!(setup.manifest(".mozilla/native-messaging-hosts").is_file());
    assert!(
        setup
            .manifest(".config/chromium/NativeMessagingHosts")
            .is_file()
    );
    assert!(
        setup
            .manifest(".config/BraveSoftware/Brave-Browser/NativeMessagingHosts")
            .is_file()
    );
    assert!(!setup.home().join(".config/google-chrome").exists());
    assert!(!setup.home().join(".config/vivaldi").exists());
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
    setup.browser(".config/google-chrome");
    setup.browser(".config/vivaldi");

    assert!(setup.register().status.success());

    assert!(
        setup
            .manifest(".config/google-chrome/NativeMessagingHosts")
            .is_file()
    );
    assert!(
        setup
            .manifest(".config/vivaldi/NativeMessagingHosts")
            .is_file()
    );
}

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

#[test]
fn the_manifests_name_the_host_and_the_extensions_that_may_start_it() {
    let setup = Setup::new();
    setup.browser(".mozilla");
    setup.browser(".config/chromium");
    let host = setup.bin().join("kpa-browser-host");

    assert!(setup.register().status.success());

    let chromium = read(&setup.manifest(".config/chromium/NativeMessagingHosts"));
    assert_eq!(
        chromium,
        json!({
            "name": "kpa",
            "description": "kpa",
            "type": "stdio",
            "path": host,
            "allowed_origins": [format!("chrome-extension://{}/", chromium_id())],
        })
    );
    let firefox = read(&setup.manifest(".mozilla/native-messaging-hosts"));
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
    setup.browser(".config/chromium");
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
    let manifest = read(&setup.manifest(".config/chromium/NativeMessagingHosts"));
    assert_eq!(manifest["path"], json!(profile.join("kpa-browser-host")));
}

#[test]
fn a_second_run_changes_nothing() {
    let setup = Setup::new();
    setup.browser(".mozilla");
    assert!(setup.register().status.success());
    let manifest = setup.manifest(".mozilla/native-messaging-hosts");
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
    setup.browser(".mozilla");
    assert!(setup.register().status.success());
    let moved = setup.dir.path().join("moved");
    fs::create_dir(&moved).unwrap();
    setup.install_host(&moved);

    let output = setup.register_with_path(moved.as_os_str());

    assert!(output.status.success(), "{output:?}");
    let manifest = read(&setup.manifest(".mozilla/native-messaging-hosts"));
    assert_eq!(manifest["path"], json!(moved.join("kpa-browser-host")));
    assert!(stdout(&output).contains("firefox: wrote "));
}

#[test]
fn a_manifest_that_is_a_link_is_left_alone_and_the_others_are_written() {
    let setup = Setup::new();
    setup.browser(".mozilla");
    setup.browser(".config/chromium");
    let hosts = setup.home().join(".mozilla/native-messaging-hosts");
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
    assert!(
        setup
            .manifest(".config/chromium/NativeMessagingHosts")
            .is_file()
    );
}

#[test]
fn with_no_host_on_path_nothing_is_written() {
    let setup = Setup::new();
    setup.browser(".mozilla");

    let output = setup.register_with_path(setup.dir.path().as_os_str());

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("kpa-browser-host is not on PATH"));
    assert!(
        !setup
            .home()
            .join(".mozilla/native-messaging-hosts")
            .exists()
    );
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
    setup.browser(".mozilla");
    setup.browser(".config/chromium");
    // A file where the manifests' directory goes.
    fs::write(setup.home().join(".mozilla/native-messaging-hosts"), "").unwrap();

    let output = setup.register();

    assert!(!output.status.success());
    assert!(
        setup
            .manifest(".config/chromium/NativeMessagingHosts")
            .is_file()
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("firefox:"));
}

fn extension_manifest(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("extension")
        .join(name);
    serde_json::from_str(&fs::read_to_string(path).expect("the extension's manifest"))
        .expect("JSON")
}

/// The id Chromium gives an unpacked extension whose manifest has `key`: the
/// first 16 bytes of the SHA-256 of the DER public key, each nibble written as
/// a letter from `a` to `p`.
fn chromium_id() -> String {
    let manifest = extension_manifest("manifest.chromium.json");
    let key = base64::engine::general_purpose::STANDARD
        .decode(manifest["key"].as_str().expect("a key"))
        .expect("a base64 key");
    Sha256::digest(key)[..16]
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0xf])
        .map(|nibble| char::from(b'a' + nibble))
        .collect()
}

fn firefox_id() -> String {
    extension_manifest("manifest.firefox.json")["browser_specific_settings"]["gecko"]["id"]
        .as_str()
        .expect("an id")
        .to_string()
}
