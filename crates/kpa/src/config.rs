//! The config file, matching the shape settled in `docs/design.md`
//! § Configuration and logging. `Config::load` does everything from finding the file to
//! expanding `~` in its paths; `main.rs`'s `serve` calls it once at startup,
//! and `daemon` hands each part of the result to what uses it.

use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::notify;
use crate::paths::Paths;
use kpa_core::databases::{DatabaseSettings, FileSource, Serves, Settings};
use kpa_core::host_name;
use kpa_core::log::Level;

/// Top-level config, `$XDG_CONFIG_HOME/kpa/config.toml`. An unknown key is an
/// error naming the keys there are: a setting under a name kpa doesn't read
/// would otherwise stay at its default.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Lock each database after this much time with no activity on it: a
    /// successful `list`, `icons`, `ssh_keys`, `copy` or `fill` of it, a local
    /// signature, an approved passkey sign-in or the unlock that installed it
    /// (`list` of all databases counts for each one it reads). `status`,
    /// `lock` and refused requests don't count (`docs/threat-model.md` G-5.2). Each database has its own timer:
    /// using one does not keep another unlocked. Defaults to 30 minutes,
    /// matching `docs/design.md`'s settled decision #7 — logind's
    /// `Lock` signal already covers screen-lock, this only catches walking
    /// away without locking.
    #[serde(with = "humantime_serde", default = "default_idle_timeout")]
    pub idle_timeout: Duration,

    /// argv for the password prompt. Required on Linux, where no program
    /// that asks for a password is on every desktop: an unset one is a config
    /// error (`ConfigError::PasswordPromptRequired`). On macOS it defaults to
    /// an `osascript` dialog with a hidden answer
    /// (`prompt::default_password_prompt`), a program every Mac has.
    /// Swappable per decision #9 in the design doc — `pinentry-qt` is the
    /// long-term answer but fiddly, so this stays a plain argv rather than
    /// an enum.
    /// Runs exactly as configured: `prompt::PasswordProgram` passes what the
    /// prompt is about through the `KPA_PROMPT_MESSAGE` environment
    /// variable instead of touching the argv.
    #[serde(default = "default_password_prompt")]
    pub password_prompt: Vec<String>,

    /// Whether an approval, an SSH signature or a passkey sign-in with one
    /// account, is answered by the Mac's own check of the user (Touch ID)
    /// where one can be made, with no prompt program. Unset it is off, and the
    /// approvals go to their prompt programs; the setting is a config error
    /// where the OS has no device check ([`Config::device_check`],
    /// `Config::validate`).
    #[serde(default)]
    pub device_check: Option<bool>,

    /// How long the password prompt may stay open unanswered. Past this the
    /// prompt is killed and the unlock fails with `prompt_cancelled`, so a
    /// prompt raised where nobody is looking doesn't wait there indefinitely.
    /// The SSH agent's confirm prompt and the passkeys' confirm prompt wait
    /// this long too unless they have a timeout of their own.
    #[serde(with = "humantime_serde", default = "default_password_prompt_timeout")]
    pub password_prompt_timeout: Duration,

    /// How long a copied secret stays on the clipboard before kpa drops
    /// its own clipboard offer (see § Clipboard).
    #[serde(with = "humantime_serde", default = "default_clipboard_timeout")]
    pub clipboard_timeout: Duration,

    /// How much `serve` logs; `--log-level` overrides it. See
    /// `docs/design.md` § Configuration and logging.
    #[serde(default)]
    pub log_level: Level,

    /// One or more `.kdbx` files to manage. TOML array-of-tables, per
    /// decision #10 — each database unlocks and tracks tray state
    /// independently.
    #[serde(rename = "database", default)]
    pub databases: Vec<DatabaseConfig>,

    /// `[ssh_agent]` — settings for the SSH agent socket
    /// (`docs/ssh-agent.md` § 7). Present (with its own field defaults)
    /// even when no database serves SSH keys.
    #[serde(default)]
    pub ssh_agent: SshAgentConfig,

    /// `[passkeys]` — settings for passkey sign-in (`docs/browser.md` § 8).
    /// Present (with its own field defaults) even when no database serves
    /// passkeys.
    #[serde(default)]
    pub passkeys: PasskeysConfig,

    /// `[notifications]` — which uses of a secret notify the user
    /// (`docs/design.md` § Notifications). On for every kind unless set.
    #[serde(default)]
    pub notifications: notify::Settings,
}

/// One `[[database]]` entry. An unknown key is an error: a misspelt
/// `serve_logins` would otherwise serve the database it was meant to keep
/// out of the browser.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseConfig {
    /// Stable id used in requests and the tray — not derived from the
    /// filename, so renaming the file on disk doesn't break references to
    /// it in flight.
    pub name: String,

    pub path: PathBuf,

    /// Optional keyfile alongside the password. `None` means
    /// password-only.
    #[serde(default)]
    pub keyfile: Option<PathBuf>,

    /// Serve this database's OpenSSH-formatted key attachments over the
    /// SSH agent socket (`docs/ssh-agent.md` § 6.4).
    #[serde(default)]
    pub serve_ssh_keys: bool,

    /// Offer this database's logins to the browser extension
    /// (`docs/browser.md` § 8). On unless the database opts out.
    #[serde(default = "default_serve_logins")]
    pub serve_logins: bool,

    /// Sign pages in to sites with this database's passkeys, over the browser
    /// socket and after an approval on screen unless a site's `confirm` says
    /// otherwise (`docs/browser.md` § 8). Off unless the database opts in.
    #[serde(default)]
    pub serve_passkeys: bool,

    /// Answer a page that waits for a passkey (passkey autofill) with this
    /// database's passkeys, for every site whose `[[database.passkey]]` doesn't
    /// say otherwise with its own `autofill` (`docs/browser.md` § 8). Off unless
    /// set, and a config error unless `serve_passkeys` is also true
    /// (`Config::validate`).
    #[serde(default)]
    pub autofill_passkeys: bool,

    /// Per-key overrides, matched by fingerprint against the keys this
    /// database's entries hold. A config error unless `serve_ssh_keys` is
    /// also true (`Config::validate`).
    #[serde(rename = "ssh_key", default)]
    pub ssh_keys: Vec<SshKeyConfig>,

    /// Per-site overrides of how this database's passkeys are approved. A
    /// config error unless `serve_passkeys` is also true
    /// (`Config::validate`).
    #[serde(rename = "passkey", default)]
    pub passkeys: Vec<PasskeyConfig>,

    /// How long after a master-password unlock of this database Touch ID
    /// can unlock it again, with quick unlock (`docs/design.md` § Unlocking).
    /// Unset means off. A setting of macOS only, and a config error elsewhere,
    /// when zero, or above [`MAX_QUICK_UNLOCK_TTL`] (`Config::validate`).
    #[serde(with = "humantime_serde", default)]
    pub quick_unlock_ttl: Option<Duration>,
}

/// The longest `quick_unlock_ttl`: Touch ID is no stand-in for the
/// master password for longer than this.
pub const MAX_QUICK_UNLOCK_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// `[ssh_agent]` (`docs/ssh-agent.md` § 7). An unknown key is an error, so
/// a typo fails the load rather than leaving a setting at its default.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshAgentConfig {
    /// The agent socket's path: absolute, or under `~/`, which `load`
    /// expands. `None` means the default, `$XDG_RUNTIME_DIR/kpa/ssh-agent`,
    /// resolved by [`SshAgentConfig::socket_path`] rather than at parse
    /// time, since the default depends on the environment.
    #[serde(default)]
    pub socket: Option<PathBuf>,

    /// argv for the confirm prompt, dmenu style (`docs/ssh-agent.md`
    /// § 6.7). Empty (the default) until set — required once any database
    /// has `serve_ssh_keys = true` (`Config::validate`).
    #[serde(default)]
    pub confirm_prompt: Vec<String>,

    /// How long the confirm prompt may stay open unanswered before it is
    /// killed and the signature refused. `None` (unset) means the
    /// top-level `password_prompt_timeout`, as [`Config::ssh_agent_confirm_prompt_timeout`]
    /// resolves it.
    #[serde(with = "humantime_serde", default)]
    pub confirm_prompt_timeout: Option<Duration>,

    /// How long a cancelled or timed-out password or confirm prompt holds
    /// back prompts for its database (`docs/ssh-agent.md` § 6.6).
    #[serde(with = "humantime_serde", default = "default_ssh_agent_backoff")]
    pub backoff: Duration,

    /// How long the retry has after an `ssh_approve` approves a request for
    /// a `confirm = "always"` key (`docs/ssh-agent.md` § 6.8): the approval
    /// covers one signature, and only until this has passed.
    #[serde(with = "humantime_serde", default = "default_ssh_agent_retry_window")]
    pub retry_window: Duration,

    /// The OpenSSH `known_hosts` files that name the hosts a signature goes
    /// to (`docs/ssh-agent.md` § 6.2), in the order `ssh` checks them. A
    /// path is absolute or under `~/`, which `load` expands, and a `~/` one
    /// is left out where `$HOME` isn't set. An empty list names no host.
    #[serde(default = "default_known_hosts")]
    pub known_hosts: Vec<PathBuf>,
}

impl Default for SshAgentConfig {
    fn default() -> Self {
        SshAgentConfig {
            socket: None,
            confirm_prompt: Vec::new(),
            confirm_prompt_timeout: None,
            backoff: default_ssh_agent_backoff(),
            retry_window: default_ssh_agent_retry_window(),
            known_hosts: default_known_hosts(),
        }
    }
}

impl SshAgentConfig {
    /// The socket path: `socket` if set, else `runtime_dir.join("kpa/ssh-agent")`.
    /// `runtime_dir` is a parameter, not read from the environment here, so
    /// this can be tested without touching the process environment — the
    /// same reason [`Config::expand_home`] takes `home` as a parameter.
    /// `None` if `socket` is unset and no `runtime_dir` is given.
    pub fn socket_path(&self, runtime_dir: Option<&Path>) -> Option<PathBuf> {
        self.socket
            .clone()
            .or_else(|| runtime_dir.map(|dir| dir.join("kpa/ssh-agent")))
    }
}

/// `[passkeys]` (`docs/browser.md` § 8). An unknown key is an error, so a
/// typo fails the load rather than leaving a setting at its default.
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeysConfig {
    /// argv for the confirm prompt, dmenu style (`docs/browser.md` § 8).
    /// Empty (the default) until set — required once any database has
    /// `serve_passkeys = true` (`Config::validate`).
    #[serde(default)]
    pub confirm_prompt: Vec<String>,

    /// How long the confirm prompt may stay open unanswered before it is
    /// killed and the sign-in refused. `None` (unset) means the top-level
    /// `password_prompt_timeout`, as [`Config::passkeys_confirm_prompt_timeout`]
    /// resolves it.
    #[serde(with = "humantime_serde", default)]
    pub confirm_prompt_timeout: Option<Duration>,
}

/// `[[database.passkey]]`: how one site's passkeys in this database are
/// approved (`docs/browser.md` § 8). An unknown key is an error: a misspelt
/// `confirm` would otherwise leave the site asking every time.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyConfig {
    /// The site's id, as `kpa passkeys` prints it: a host name in lower case.
    /// Matched byte for byte, in this database only.
    pub relying_party: String,

    /// When a sign-in with the site's passkeys here asks the user:
    /// `"always"` (unless set) asks every time, `"once"` asks for the first
    /// sign-in with a passkey after each unlock, `"never"` doesn't ask.
    #[serde(default = "PasskeyConfig::default_confirm")]
    pub confirm: Confirm,

    /// Whether a page of the site that waits for a passkey (passkey
    /// autofill) is answered by this database's passkeys, with the prompt
    /// `confirm` says. Unset, it is the database's `autofill_passkeys`.
    #[serde(default)]
    pub autofill: Option<bool>,
}

impl PasskeyConfig {
    fn default_confirm() -> Confirm {
        Confirm::Always
    }
}

/// A site's effective passkey settings in one database: its
/// `[[database.passkey]]` override, or the defaults when none matches
/// (`DatabaseConfig::passkey_settings`): asks every time, and autofill as the
/// database says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasskeySettings {
    pub confirm: Confirm,
    pub autofill: bool,
}

impl Default for PasskeySettings {
    fn default() -> Self {
        PasskeySettings {
            confirm: PasskeyConfig::default_confirm(),
            autofill: false,
        }
    }
}

/// `[[database.ssh_key]]`: an override for one key, matched by fingerprint
/// (`docs/ssh-agent.md` § 7). An unknown key is an error: a typo such as
/// `fowarded = false` must fail the load, not leave the key forwardable.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshKeyConfig {
    /// `SHA256:…`, as `ssh-add -l` and `kpa ssh keys` print it. Parsed
    /// as the config loads, so one that doesn't parse, or isn't SHA-256,
    /// fails the load.
    #[serde(deserialize_with = "deserialize_fingerprint")]
    pub fingerprint: ssh_key::Fingerprint,

    /// Identity comment, shown in prompts and logs. Defaults to the
    /// entry's title while unlocked, or `<database> <fingerprint>` while
    /// locked.
    #[serde(default)]
    pub name: Option<String>,

    /// Local approval policy (`docs/ssh-agent.md` § 6.7), `"once"` unless
    /// set. `"always"`: every signature asks, forwarded ones included.
    /// `"once"`: the first local signature after each unlock asks.
    /// `"never"`: no local signature asks, and a forwarded use still needs
    /// its own per-session approval.
    #[serde(default = "SshKeySettings::default_confirm")]
    pub confirm: Confirm,

    /// Usable through `ssh -A`, with its own approval. `false` keeps the
    /// key off every forwarded connection.
    #[serde(default = "SshKeySettings::default_forwarded")]
    pub forwarded: bool,

    /// `false` keeps this key out of the agent entirely.
    #[serde(default = "SshKeySettings::default_serve")]
    pub serve: bool,
}

/// Reads an `SshKeyConfig::fingerprint`. An invalid one is a parse error,
/// which TOML reports at the offending line. Only a SHA-256 fingerprint is
/// accepted: kpa matches keys by theirs, so any other kind would never
/// match and the override would silently do nothing.
fn deserialize_fingerprint<'de, D>(deserializer: D) -> Result<ssh_key::Fingerprint, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let text = String::deserialize(deserializer)?;
    let fingerprint: ssh_key::Fingerprint = text.parse().map_err(|err| {
        serde::de::Error::custom(format!("ssh_key fingerprint {text:?} is invalid: {err}"))
    })?;
    match fingerprint {
        ssh_key::Fingerprint::Sha256(_) => Ok(fingerprint),
        _ => Err(serde::de::Error::custom(format!(
            "ssh_key fingerprint {text:?} is not a SHA-256 one: write it as `SHA256:…`, \
             as `ssh-add -l` prints it"
        ))),
    }
}

/// A key's effective settings: its `[[database.ssh_key]]` override, or the
/// defaults when none matches (`DatabaseConfig::ssh_key_settings`). The
/// serde defaults of `SshKeyConfig` and the no-override case share these
/// values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeySettings {
    pub name: Option<String>,
    pub confirm: Confirm,
    pub forwarded: bool,
    pub serve: bool,
}

impl SshKeySettings {
    fn default_confirm() -> Confirm {
        Confirm::Once
    }

    fn default_forwarded() -> bool {
        true
    }

    fn default_serve() -> bool {
        true
    }
}

impl Default for SshKeySettings {
    fn default() -> Self {
        SshKeySettings {
            name: None,
            confirm: Self::default_confirm(),
            forwarded: Self::default_forwarded(),
            serve: Self::default_serve(),
        }
    }
}

impl From<&SshKeyConfig> for SshKeySettings {
    fn from(key: &SshKeyConfig) -> Self {
        SshKeySettings {
            name: key.name.clone(),
            confirm: key.confirm,
            forwarded: key.forwarded,
            serve: key.serve,
        }
    }
}

impl DatabaseConfig {
    /// What `databases` takes of this database: its name, its file and
    /// keyfile, and what it serves. The rest of the table (the SSH key and
    /// passkey site overrides, the quick unlock time) is read from the config.
    pub fn settings(&self) -> DatabaseSettings {
        DatabaseSettings {
            name: self.name.clone(),
            source: Arc::new(FileSource::new(self.path.clone())),
            keyfile: self
                .keyfile
                .clone()
                .map(|path| Arc::new(FileSource::new(path)) as _),
            serves: Serves {
                logins: self.serve_logins,
                passkeys: self.serve_passkeys,
            },
        }
    }

    /// The settings for the key with `fingerprint` in this database: its
    /// `[[database.ssh_key]]` override, or the defaults if none matches.
    pub fn ssh_key_settings(&self, fingerprint: ssh_key::Fingerprint) -> SshKeySettings {
        self.ssh_keys
            .iter()
            .find(|key| key.fingerprint == fingerprint)
            .map(SshKeySettings::from)
            .unwrap_or_default()
    }

    /// The settings for the site `relying_party` in this database: the
    /// `[[database.passkey]]` override for exactly that site, whose `autofill`,
    /// where it sets none, is the database's `autofill_passkeys`, or the
    /// defaults if there is none.
    pub fn passkey_settings(&self, relying_party: &str) -> PasskeySettings {
        let found = self
            .passkeys
            .iter()
            .find(|passkey| passkey.relying_party == relying_party);
        PasskeySettings {
            confirm: found.map_or_else(PasskeyConfig::default_confirm, |passkey| passkey.confirm),
            autofill: found
                .and_then(|passkey| passkey.autofill)
                .unwrap_or(self.autofill_passkeys),
        }
    }
}

/// Every `[[database]]` table, in config order, shared by the front ends that
/// read what `databases` doesn't hold: a database's SSH key and passkey site
/// overrides.
#[derive(Debug, Clone, Default)]
pub struct DatabaseConfigs(Arc<[DatabaseConfig]>);

impl DatabaseConfigs {
    pub fn new(configs: Vec<DatabaseConfig>) -> DatabaseConfigs {
        DatabaseConfigs(configs.into())
    }

    /// The table of the database called `name`.
    pub fn get(&self, name: &str) -> Option<&DatabaseConfig> {
        self.0.iter().find(|config| config.name == name)
    }

    pub fn iter(&self) -> std::slice::Iter<'_, DatabaseConfig> {
        self.0.iter()
    }
}

/// A `confirm` setting: when a use of what it guards asks the user. The
/// setting names its own default and says what its words mean for it: an SSH
/// key's in `docs/ssh-agent.md` § 6.7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confirm {
    /// Every use asks.
    Always,
    /// The first use after each unlock asks, and the approval holds until the
    /// database locks.
    Once,
    /// No use asks.
    Never,
}

impl Confirm {
    /// The word the config spells it with.
    pub fn as_str(self) -> &'static str {
        match self {
            Confirm::Always => "always",
            Confirm::Once => "once",
            Confirm::Never => "never",
        }
    }
}

impl fmt::Display for Confirm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn default_idle_timeout() -> Duration {
    Duration::from_secs(30 * 60)
}

fn default_password_prompt_timeout() -> Duration {
    Duration::from_secs(60)
}

fn default_clipboard_timeout() -> Duration {
    Duration::from_secs(30)
}

fn default_password_prompt() -> Vec<String> {
    // Empty is "unset" here; `load` refuses it, so no default is a config
    // error rather than a program that doesn't exist.
    crate::prompt::default_password_prompt().unwrap_or_default()
}

fn default_serve_logins() -> bool {
    true
}

fn default_ssh_agent_backoff() -> Duration {
    Duration::from_secs(2 * 60)
}

fn default_ssh_agent_retry_window() -> Duration {
    Duration::from_secs(60)
}

/// The user's file, then the system's: the order `ssh` reads them in.
fn default_known_hosts() -> Vec<PathBuf> {
    vec![
        PathBuf::from("~/.ssh/known_hosts"),
        PathBuf::from("/etc/ssh/ssh_known_hosts"),
    ]
}

impl Config {
    /// What `databases` is built from: each `[[database]]` table's
    /// [`DatabaseConfig::settings`], and the one idle timeout.
    pub fn database_settings(&self) -> Settings {
        Settings {
            databases: self
                .databases
                .iter()
                .map(DatabaseConfig::settings)
                .collect(),
            idle_timeout: self.idle_timeout,
        }
    }

    /// Whether approvals are answered by the device check: `device_check`
    /// if set, else off.
    pub fn device_check(&self) -> bool {
        self.device_check.unwrap_or(false)
    }

    /// Whether an SSH signature's approval has the device check alone to
    /// rest on: a database serves SSH keys, and no `ssh_agent.confirm_prompt`
    /// answers where no check can be made. `kpa serve` says so at start.
    pub fn ssh_approvals_rest_on_device_check(&self) -> bool {
        self.device_check()
            && self.ssh_agent.confirm_prompt.is_empty()
            && self.databases.iter().any(|db| db.serve_ssh_keys)
    }

    /// How long the SSH agent's confirm prompt may stay open:
    /// `ssh_agent.confirm_prompt_timeout` if set, `password_prompt_timeout`
    /// otherwise.
    pub fn ssh_agent_confirm_prompt_timeout(&self) -> Duration {
        self.ssh_agent
            .confirm_prompt_timeout
            .unwrap_or(self.password_prompt_timeout)
    }

    /// How long the passkey confirm prompt may stay open:
    /// `passkeys.confirm_prompt_timeout` if set, `password_prompt_timeout` otherwise.
    pub fn passkeys_confirm_prompt_timeout(&self) -> Duration {
        self.passkeys
            .confirm_prompt_timeout
            .unwrap_or(self.password_prompt_timeout)
    }

    /// Find, read, parse and resolve the config: `path` if given (from
    /// `--config`), otherwise `kpa/config.toml` under `paths`' config
    /// directory (`$XDG_CONFIG_HOME`, else `~/.config`).
    ///
    /// A leading `~/` in any database or keyfile path is expanded to
    /// `paths`' home directory. `~user/...` is an error rather than a literal directory
    /// name: nobody means a directory called `~user`, and silently looking
    /// for one is exactly the failure expansion exists to prevent. Other
    /// relative paths are left as written, and resolve against the
    /// daemon's working directory.
    pub fn load(path: Option<&Path>, paths: &Paths) -> Result<Config, ConfigError> {
        let path = match path {
            Some(path) => path.to_path_buf(),
            None => default_path(paths)?,
        };
        let text = std::fs::read_to_string(&path).map_err(|source| ConfigError::Read {
            path: path.clone(),
            source,
        })?;
        let config = Config::parse(&text).map_err(|source| ConfigError::Parse {
            path: path.clone(),
            source,
        })?;
        let config = config.expand_home(paths.home_dir.as_deref(), &path)?;
        config.validate(&path)?;
        if config.password_prompt.is_empty() {
            // On Linux there is no default; an empty one set by hand is no
            // program on either OS.
            return Err(ConfigError::PasswordPromptRequired { config: path });
        }
        Ok(config)
    }

    /// Parse a config from a TOML string, paths exactly as written — the
    /// pure half of `load`, and what tests use to build a `Config`.
    pub fn parse(input: &str) -> Result<Config, toml::de::Error> {
        toml::from_str(input)
    }

    /// `home` is a parameter, not read here, so this can be tested without
    /// touching the process environment (`set_var` is `unsafe` in Rust
    /// 2024 for good reason, with tests on parallel threads). `load` passes
    /// the real `$HOME`; tests that build a daemon in-process pass their
    /// own. `config` is the config file's path, for error messages.
    pub fn expand_home(
        mut self,
        home: Option<&Path>,
        config: &Path,
    ) -> Result<Config, ConfigError> {
        let expand = |path: &Path| {
            expand(path, home).map_err(|kind| ConfigError::Path {
                config: config.to_path_buf(),
                path: path.to_path_buf(),
                kind,
            })
        };
        for db in &mut self.databases {
            db.path = expand(&db.path)?;
            if let Some(keyfile) = &db.keyfile {
                db.keyfile = Some(expand(keyfile)?);
            }
        }
        if let Some(socket) = &self.ssh_agent.socket {
            self.ssh_agent.socket = Some(expand(socket)?);
        }
        let mut known_hosts = Vec::new();
        for path in &self.ssh_agent.known_hosts {
            match self::expand(path, home) {
                Ok(path) => known_hosts.push(path),
                // The default's `~/` file can't be found without a home, and
                // the files after it still count.
                Err(TildeError::NoHome) => {}
                Err(kind) => {
                    return Err(ConfigError::Path {
                        config: config.to_path_buf(),
                        path: path.clone(),
                        kind,
                    });
                }
            }
        }
        self.ssh_agent.known_hosts = known_hosts;
        Ok(self)
    }

    /// Checks the rules TOML's own shape can't express
    /// (`docs/ssh-agent.md` § 7):
    ///
    /// - `device_check` is set only where the OS has a device check;
    /// - `quick_unlock_ttl` is set only where the OS has a quick unlock, and
    ///   is more than zero and at most [`MAX_QUICK_UNLOCK_TTL`];
    /// - `ssh_agent.confirm_prompt` is required once any database opts in
    ///   with `serve_ssh_keys`, unless `device_check = true` answers, and
    ///   `passkeys.confirm_prompt` once any does with `serve_passkeys`;
    /// - `ssh_agent.socket`, if set, is absolute, since a relative one
    ///   would bind against the daemon's working directory;
    /// - `ssh_agent.known_hosts` paths are absolute, for the same reason;
    /// - a `[[database.ssh_key]]` override needs its database's
    ///   `serve_ssh_keys = true`;
    /// - fingerprints are unique within one database. The same fingerprint
    ///   in two databases is not a conflict: config order decides which
    ///   one serves it;
    /// - a `[[database.passkey]]` override needs its database's
    ///   `serve_passkeys = true`, names its site as a host name in lower case
    ///   (anything else would never match a passkey) and is unique within one
    ///   database. The same site in two databases is not a conflict;
    /// - `autofill_passkeys = true` needs the database's
    ///   `serve_passkeys = true`.
    ///
    /// `load` runs this after `expand_home`; `config` is the file's path,
    /// for error messages.
    pub fn validate(&self, config: &Path) -> Result<(), ConfigError> {
        if let Some(socket) = &self.ssh_agent.socket
            && !socket.is_absolute()
        {
            return Err(ConfigError::RelativeSshAgentSocket {
                config: config.to_path_buf(),
                socket: socket.clone(),
            });
        }
        if let Some(path) = self
            .ssh_agent
            .known_hosts
            .iter()
            .find(|path| !path.is_absolute() && !path.starts_with("~"))
        {
            // (`load` expands a `~/` path before this, so one that is still
            // here is for a caller that validates without expanding.)
            return Err(ConfigError::RelativeKnownHosts {
                config: config.to_path_buf(),
                path: path.clone(),
            });
        }
        if self.device_check.is_some() && !crate::prompt::DEVICE_CHECK_SUPPORTED {
            return Err(ConfigError::DeviceCheckUnsupported {
                config: config.to_path_buf(),
            });
        }
        if self.databases.iter().any(|db| db.serve_ssh_keys)
            && self.ssh_agent.confirm_prompt.is_empty()
            && !self.device_check()
        {
            return Err(ConfigError::SshAgentConfirmRequired {
                config: config.to_path_buf(),
            });
        }
        if self.databases.iter().any(|db| db.serve_passkeys)
            && self.passkeys.confirm_prompt.is_empty()
        {
            return Err(ConfigError::PasskeysConfirmRequired {
                config: config.to_path_buf(),
            });
        }
        for db in &self.databases {
            if let Some(ttl) = db.quick_unlock_ttl {
                if !kpa_core::password_cache::SUPPORTED {
                    return Err(ConfigError::QuickUnlockUnsupported {
                        config: config.to_path_buf(),
                        database: db.name.clone(),
                    });
                }
                if ttl.is_zero() || ttl > MAX_QUICK_UNLOCK_TTL {
                    return Err(ConfigError::QuickUnlockTtl {
                        config: config.to_path_buf(),
                        database: db.name.clone(),
                    });
                }
            }
            if !db.serve_ssh_keys && !db.ssh_keys.is_empty() {
                return Err(ConfigError::SshKeyOverrideWithoutAgent {
                    config: config.to_path_buf(),
                    database: db.name.clone(),
                });
            }
            let mut seen = std::collections::HashSet::new();
            for key in &db.ssh_keys {
                if !seen.insert(key.fingerprint) {
                    return Err(ConfigError::DuplicateSshKeyFingerprint {
                        config: config.to_path_buf(),
                        database: db.name.clone(),
                        fingerprint: key.fingerprint,
                    });
                }
            }
            if !db.serve_passkeys && !db.passkeys.is_empty() {
                return Err(ConfigError::PasskeyOverrideWithoutServing {
                    config: config.to_path_buf(),
                    database: db.name.clone(),
                });
            }
            if !db.serve_passkeys && db.autofill_passkeys {
                return Err(ConfigError::AutofillPasskeysWithoutServing {
                    config: config.to_path_buf(),
                    database: db.name.clone(),
                });
            }
            let mut sites = std::collections::HashSet::new();
            for passkey in &db.passkeys {
                if !host_name::is_canonical(&passkey.relying_party) {
                    return Err(ConfigError::PasskeyRelyingPartyNotCanonical {
                        config: config.to_path_buf(),
                        database: db.name.clone(),
                        relying_party: passkey.relying_party.clone(),
                    });
                }
                if !sites.insert(passkey.relying_party.as_str()) {
                    return Err(ConfigError::DuplicatePasskeyRelyingParty {
                        config: config.to_path_buf(),
                        database: db.name.clone(),
                        relying_party: passkey.relying_party.clone(),
                    });
                }
            }
        }
        Ok(())
    }
}

fn default_path(paths: &Paths) -> Result<PathBuf, ConfigError> {
    paths
        .config_dir
        .as_ref()
        .map(|dir| dir.join("kpa/config.toml"))
        .ok_or(ConfigError::NoDefaultPath)
}

/// Everything `Config::load` can fail with. Each names the file involved.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error(
        "no config path given, and neither XDG_CONFIG_HOME nor HOME is set to an absolute path"
    )]
    NoDefaultPath,
    #[error("reading {}: {source}", path.display())]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("parsing {}: {source}", path.display())]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("in {}: {}: {kind}", config.display(), path.display())]
    Path {
        config: PathBuf,
        path: PathBuf,
        kind: TildeError,
    },
    #[error(
        "in {}: password_prompt is required: set it to a program that asks for the master password and prints it (config.example.toml has an example)",
        config.display()
    )]
    PasswordPromptRequired { config: PathBuf },
    #[error(
        "in {}: ssh_agent.confirm_prompt is required once a database has serve_ssh_keys = true: set it to a prompt program, or on macOS set device_check = true to approve with Touch ID",
        config.display()
    )]
    SshAgentConfirmRequired { config: PathBuf },
    #[error("in {}: device_check is a setting of macOS only", config.display())]
    DeviceCheckUnsupported { config: PathBuf },
    #[error(
        "in {}: database {database:?} sets quick_unlock_ttl, a setting of macOS only",
        config.display()
    )]
    QuickUnlockUnsupported { config: PathBuf, database: String },
    #[error(
        "in {}: database {database:?} has a quick_unlock_ttl of zero or longer than 30 days",
        config.display()
    )]
    QuickUnlockTtl { config: PathBuf, database: String },
    #[error(
        "in {}: passkeys.confirm_prompt is required once a database has serve_passkeys = true",
        config.display()
    )]
    PasskeysConfirmRequired { config: PathBuf },
    #[error(
        "in {}: ssh_agent.socket {} is relative; give an absolute path or one under ~/",
        config.display(),
        socket.display()
    )]
    RelativeSshAgentSocket { config: PathBuf, socket: PathBuf },
    #[error(
        "in {}: ssh_agent.known_hosts {} is relative; give an absolute path or one under ~/",
        config.display(),
        path.display()
    )]
    RelativeKnownHosts { config: PathBuf, path: PathBuf },
    #[error(
        "in {}: database {database:?} has [[database.ssh_key]] overrides but serve_ssh_keys is not true",
        config.display()
    )]
    SshKeyOverrideWithoutAgent { config: PathBuf, database: String },
    #[error(
        "in {}: database {database:?} has a duplicate ssh_key fingerprint: {fingerprint}",
        config.display()
    )]
    DuplicateSshKeyFingerprint {
        config: PathBuf,
        database: String,
        fingerprint: ssh_key::Fingerprint,
    },
    #[error(
        "in {}: database {database:?} has [[database.passkey]] overrides but serve_passkeys is not true",
        config.display()
    )]
    PasskeyOverrideWithoutServing { config: PathBuf, database: String },
    #[error(
        "in {}: database {database:?} sets autofill_passkeys but serve_passkeys is not true",
        config.display()
    )]
    AutofillPasskeysWithoutServing { config: PathBuf, database: String },
    #[error(
        "in {}: database {database:?} has more than one [[database.passkey]] override for \
         relying_party {relying_party:?}",
        config.display()
    )]
    DuplicatePasskeyRelyingParty {
        config: PathBuf,
        database: String,
        relying_party: String,
    },
    #[error(
        "in {}: database {database:?}: [[database.passkey]] relying_party {relying_party:?} is \
         not a host name in lower case, as `kpa passkeys` prints it",
        config.display()
    )]
    PasskeyRelyingPartyNotCanonical {
        config: PathBuf,
        database: String,
        relying_party: String,
    },
}

/// Why a `~` path couldn't be expanded.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TildeError {
    #[error("`~` needs $HOME, which is not set")]
    NoHome,
    #[error("`~user` paths are not supported; use an absolute path")]
    OtherUser,
}

fn expand(path: &Path, home: Option<&Path>) -> Result<PathBuf, TildeError> {
    let mut components = path.components();
    let Some(Component::Normal(first)) = components.next() else {
        return Ok(path.to_path_buf());
    };
    if first == "~" {
        Ok(home.ok_or(TildeError::NoHome)?.join(components.as_path()))
    } else if first.as_encoded_bytes().starts_with(b"~") {
        Err(TildeError::OtherUser)
    } else {
        Ok(path.to_path_buf())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_example_from_design_doc() {
        // Verbatim from docs/design.md § Configuration and logging, so this test is
        // really "does the design doc's own example parse".
        let input = r#"
            idle_timeout = "30m"
            password_prompt = ["sh", "-c", "exec fuzzel --dmenu --password --prompt \"$KPA_PROMPT_MESSAGE\""]
            password_prompt_timeout = "60s"         # an unanswered prompt is killed after this
            clipboard_timeout = "30s"
            log_level = "info"             # error | warn | info | debug

            [[database]]
            name    = "personal"           # stable id used in requests and the tray
            path    = "~/database/personal.kdbx"
            keyfile = "~/.keys/personal.key"   # optional

            [[database]]
            name = "work"
            path = "~/database/work.kdbx"
        "#;

        let config = Config::parse(input).expect("valid config should parse");

        assert_eq!(config.idle_timeout, Duration::from_secs(30 * 60));
        assert_eq!(
            config.password_prompt,
            vec![
                "sh",
                "-c",
                "exec fuzzel --dmenu --password --prompt \"$KPA_PROMPT_MESSAGE\""
            ]
        );
        assert_eq!(config.password_prompt_timeout, Duration::from_secs(60));
        assert_eq!(config.clipboard_timeout, Duration::from_secs(30));

        assert_eq!(config.databases.len(), 2);

        let personal = &config.databases[0];
        assert_eq!(personal.name, "personal");
        assert_eq!(personal.path, PathBuf::from("~/database/personal.kdbx"));
        assert_eq!(
            personal.keyfile,
            Some(PathBuf::from("~/.keys/personal.key"))
        );

        let work = &config.databases[1];
        assert_eq!(work.name, "work");
        assert_eq!(work.path, PathBuf::from("~/database/work.kdbx"));
        assert_eq!(work.keyfile, None);
    }

    #[test]
    fn parses_short_human_durations() {
        let input = r#"
            idle_timeout = "10s"
            password_prompt_timeout = "2m"
            clipboard_timeout = "5s"
        "#;

        let config = Config::parse(input).expect("valid config should parse");
        assert_eq!(config.idle_timeout, Duration::from_secs(10));
        assert_eq!(config.password_prompt_timeout, Duration::from_secs(120));
        assert_eq!(config.clipboard_timeout, Duration::from_secs(5));
        assert!(config.databases.is_empty());
    }

    /// Without its own timeout, the SSH agent's confirm prompt uses
    /// `password_prompt_timeout`.
    #[test]
    fn the_ssh_agent_confirm_prompt_timeout_falls_back_to_password_prompt_timeout() {
        let config = Config::parse("password_prompt_timeout = \"2m\"\n").expect("valid config");
        assert_eq!(config.ssh_agent.confirm_prompt_timeout, None);
        assert_eq!(
            config.ssh_agent_confirm_prompt_timeout(),
            Duration::from_secs(120)
        );

        let default = Config::parse("").expect("valid config");
        assert_eq!(
            default.ssh_agent_confirm_prompt_timeout(),
            default.password_prompt_timeout
        );
    }

    /// Set, it overrides `password_prompt_timeout` for the SSH agent's confirm
    /// prompt only, and parses as `password_prompt_timeout` does.
    #[test]
    fn the_ssh_agent_confirm_prompt_timeout_overrides_password_prompt_timeout() {
        let config = Config::parse(
            "password_prompt_timeout = \"2m\"\n\n\
             [ssh_agent]\nconfirm_prompt_timeout = \"15s\"\n",
        )
        .expect("valid config");
        assert_eq!(
            config.ssh_agent_confirm_prompt_timeout(),
            Duration::from_secs(15)
        );
        assert_eq!(config.password_prompt_timeout, Duration::from_secs(120));

        let config = Config::parse("[ssh_agent]\nconfirm_prompt_timeout = \"1m 30s\"\n")
            .expect("valid config");
        assert_eq!(
            config.ssh_agent_confirm_prompt_timeout(),
            Duration::from_secs(90)
        );
        assert!(Config::parse("[ssh_agent]\nconfirm_prompt_timeout = \"soon\"\n").is_err());
    }

    #[test]
    fn defaults_apply_when_top_level_keys_are_omitted() {
        // An empty config is valid: every top-level key has a default, and
        // an empty database list is meaningful (nothing configured yet).
        let config = Config::parse("").expect("empty config should parse");

        assert_eq!(config.idle_timeout, Duration::from_secs(30 * 60));
        assert_eq!(config.password_prompt_timeout, Duration::from_secs(60));
        assert_eq!(config.clipboard_timeout, Duration::from_secs(30));
        assert_eq!(
            config.password_prompt,
            crate::prompt::default_password_prompt().unwrap_or_default()
        );
        assert!(config.databases.is_empty());
        assert_eq!(config.ssh_agent.socket, None);
        assert!(config.ssh_agent.confirm_prompt.is_empty());
        assert_eq!(config.ssh_agent.backoff, Duration::from_secs(2 * 60));
        assert_eq!(config.ssh_agent.retry_window, Duration::from_secs(60));
    }

    #[test]
    fn the_retry_window_parses_as_a_duration() {
        let config = Config::parse("[ssh_agent]\nretry_window = \"30s\"\n").expect("valid config");
        assert_eq!(config.ssh_agent.retry_window, Duration::from_secs(30));
        assert!(Config::parse("[ssh_agent]\nretry_window = \"soon\"\n").is_err());
    }

    /// A config that still says `prompt` or `prompt_timeout` is refused, and
    /// the error names what to write instead.
    #[test]
    fn the_old_names_of_the_password_prompt_are_refused_naming_the_new_ones() {
        for old in ["prompt = [\"fuzzel\"]\n", "prompt_timeout = \"30s\"\n"] {
            let err = Config::parse(old).expect_err("an old name is refused");
            let message = err.to_string();
            assert!(message.contains("unknown field"), "{message}");
            assert!(message.contains("`password_prompt`"), "{message}");
            assert!(message.contains("`password_prompt_timeout`"), "{message}");
        }
        let config =
            Config::parse("password_prompt = [\"fuzzel\"]\npassword_prompt_timeout = \"30s\"\n")
                .expect("the new names");
        assert_eq!(config.password_prompt, ["fuzzel"]);
        assert_eq!(config.password_prompt_timeout, Duration::from_secs(30));
    }

    /// Any key kpa doesn't read is refused, so a typo can't leave a setting at
    /// its default.
    #[test]
    fn an_unknown_top_level_key_is_an_error_naming_it() {
        let err = Config::parse("idle_timeot = \"5m\"\n").expect_err("a misspelt key");
        assert!(err.to_string().contains("idle_timeot"), "{err}");
    }

    #[test]
    fn rejects_malformed_duration() {
        let input = r#"
            idle_timeout = "not-a-duration"
        "#;

        assert!(Config::parse(input).is_err());
    }

    fn one_database(path: &str, keyfile: Option<&str>) -> Config {
        let keyfile = keyfile
            .map(|k| format!("keyfile = \"{k}\"\n"))
            .unwrap_or_default();
        Config::parse(&format!(
            "[[database]]\nname = \"personal\"\npath = \"{path}\"\n{keyfile}"
        ))
        .expect("valid config should parse")
    }

    fn expanded(path: &str, home: Option<&str>) -> Result<PathBuf, TildeError> {
        expand(Path::new(path), home.map(Path::new))
    }

    #[test]
    fn a_leading_tilde_expands_to_home() {
        assert_eq!(
            expanded("~/database/personal.kdbx", Some("/home/alice")),
            Ok(PathBuf::from("/home/alice/database/personal.kdbx"))
        );
        assert_eq!(
            expanded("~", Some("/home/alice")),
            Ok(PathBuf::from("/home/alice"))
        );
    }

    #[test]
    fn paths_without_a_leading_tilde_are_untouched() {
        for path in [
            "/abs/database.kdbx",
            "relative/database.kdbx",
            "database~.kdbx",
            "dir/~/database.kdbx",
        ] {
            assert_eq!(expanded(path, Some("/home/alice")), Ok(PathBuf::from(path)));
        }
    }

    /// Without `$HOME`, only a path that actually needs it is an error.
    #[test]
    fn a_missing_home_only_matters_when_a_path_needs_it() {
        assert_eq!(
            expanded("/abs/database.kdbx", None),
            Ok(PathBuf::from("/abs/database.kdbx"))
        );
        assert_eq!(expanded("~/database.kdbx", None), Err(TildeError::NoHome));
    }

    #[test]
    fn another_users_home_is_refused_not_taken_literally() {
        assert_eq!(
            expanded("~bob/database.kdbx", Some("/home/alice")),
            Err(TildeError::OtherUser)
        );
    }

    #[test]
    fn keyfiles_expand_too() {
        let config = one_database("/database.kdbx", Some("~/.keys/personal.key"))
            .expand_home(Some(Path::new("/home/alice")), Path::new("config.toml"))
            .expect("should expand");
        assert_eq!(
            config.databases[0].keyfile,
            Some(PathBuf::from("/home/alice/.keys/personal.key"))
        );
    }

    /// `load` end to end on a real file. Absolute paths only, so the
    /// result doesn't depend on this process's `$HOME`; `~` through `load`
    /// is covered by spawning the daemon with its own `HOME`, in
    /// `tests/control.rs`.
    #[test]
    fn load_reads_and_parses_a_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "password_prompt = [\"p\"]\nidle_timeout = \"10s\"\n[[database]]\nname = \"p\"\npath = \"/v.kdbx\"\n",
        )
        .expect("write");

        let config = Config::load(Some(&path), &Paths::default()).expect("should load");
        assert_eq!(config.idle_timeout, Duration::from_secs(10));
        assert_eq!(config.databases[0].path, PathBuf::from("/v.kdbx"));
    }

    /// With no `--config`, the file is `kpa/config.toml` under the config
    /// directory, and `~/` is the home directory, both from `Paths`.
    #[test]
    fn load_finds_the_default_file_and_the_home_through_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("kpa")).expect("mkdir");
        std::fs::write(
            dir.path().join("kpa/config.toml"),
            "password_prompt = [\"p\"]\n[[database]]\nname = \"p\"\npath = \"~/v.kdbx\"\n",
        )
        .expect("write");
        let paths = Paths {
            config_dir: Some(dir.path().to_path_buf()),
            home_dir: Some(PathBuf::from("/home/alice")),
            ..Paths::default()
        };

        let config = Config::load(None, &paths).expect("should load");

        assert_eq!(
            config.databases[0].path,
            PathBuf::from("/home/alice/v.kdbx")
        );
        assert!(matches!(
            Config::load(None, &Paths::default()),
            Err(ConfigError::NoDefaultPath)
        ));
    }

    /// A config with no password prompt program doesn't load: on Linux that is
    /// an unset one, which has no default; the error names the setting and the
    /// file.
    #[test]
    fn load_requires_a_password_prompt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "password_prompt = []\n").expect("write");

        let err = Config::load(Some(&path), &Paths::default())
            .expect_err("an empty password_prompt should fail");

        assert!(matches!(err, ConfigError::PasswordPromptRequired { .. }));
        let message = err.to_string();
        assert!(message.contains("password_prompt"), "{message}");
        assert!(message.contains("config.toml"), "{message}");
    }

    /// Every failure names the file, so the daemon's startup error says
    /// where to look.
    #[test]
    fn load_errors_name_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");

        let missing = dir.path().join("missing.toml");
        let err = Config::load(Some(&missing), &Paths::default())
            .expect_err("a missing file should fail");
        assert!(matches!(err, ConfigError::Read { .. }));
        assert!(err.to_string().contains("missing.toml"), "{err}");

        let bad = dir.path().join("bad.toml");
        std::fs::write(&bad, "idle_timeout = [").expect("write");
        let err = Config::load(Some(&bad), &Paths::default()).expect_err("bad TOML should fail");
        assert!(matches!(err, ConfigError::Parse { .. }));
        assert!(err.to_string().contains("bad.toml"), "{err}");

        let tilde = dir.path().join("tilde.toml");
        std::fs::write(
            &tilde,
            "[[database]]\nname = \"p\"\npath = \"~bob/v.kdbx\"\n",
        )
        .expect("write");
        let err = Config::load(Some(&tilde), &Paths::default()).expect_err("~user should fail");
        assert!(matches!(
            err,
            ConfigError::Path {
                kind: TildeError::OtherUser,
                ..
            }
        ));
        assert!(err.to_string().contains("tilde.toml"), "{err}");
    }

    /// A real `SHA256:…` fingerprint — `ssh_key`'s own doc example
    /// (`fingerprint.rs`), reused here rather than computed fresh, so this
    /// test is independently checkable.
    const FINGERPRINT: &str = "SHA256:Nh0Me49Zh9fDw/VYUfq43IJmI1T+XrjiYONPND8GzaM";

    /// `docs/ssh-agent.md` § 7's example, with real fingerprints in place of
    /// its elided ones.
    #[test]
    fn parses_the_example_in_ssh_agent_md() {
        let input = r#"
            idle_timeout = "30m"
            clipboard_timeout = "30s"
            password_prompt = ["sh", "-c", "exec fuzzel --dmenu --password --prompt \"$KPA_PROMPT_MESSAGE\""]
            password_prompt_timeout = "60s"

            [ssh_agent]
            confirm_prompt = ["sh", "-c", "exec fuzzel --dmenu --prompt \"$KPA_PROMPT_MESSAGE\""]

            [[database]]
            name = "personal"
            path = "~/databases/personal.kdbx"
            serve_ssh_keys = true

              # A key that signs into production: ask on every use, and never forward it.
              [[database.ssh_key]]
              fingerprint = "SHA256:Nh0Me49Zh9fDw/VYUfq43IJmI1T+XrjiYONPND8GzaM"
              name = "prod-root"
              confirm = "always"
              forwarded = false

              # An old key that is kept in the database but no longer used.
              [[database.ssh_key]]
              fingerprint = "SHA256:ZMuWmr4ohuhbbvJAsN3CAUIuKhHjpBgWMPyNuDsxZ3I"
              serve = false

            [[database]]
            name = "work"
            path = "~/databases/work.kdbx"
            # No `serve_ssh_keys`: this database's keys are never served.
        "#;

        let config = Config::parse(input).expect("`docs/ssh-agent.md`'s own example should parse");

        assert_eq!(
            config.ssh_agent.confirm_prompt,
            vec![
                "sh",
                "-c",
                "exec fuzzel --dmenu --prompt \"$KPA_PROMPT_MESSAGE\""
            ]
        );
        assert_eq!(config.ssh_agent.socket, None);
        assert_eq!(config.ssh_agent.backoff, Duration::from_secs(2 * 60));

        let personal = &config.databases[0];
        assert!(personal.serve_ssh_keys);
        assert_eq!(personal.ssh_keys.len(), 2);
        assert_eq!(personal.ssh_keys[0].name.as_deref(), Some("prod-root"));
        assert_eq!(personal.ssh_keys[0].confirm, Confirm::Always);
        assert!(!personal.ssh_keys[0].forwarded);
        assert!(personal.ssh_keys[0].serve);
        assert_eq!(personal.ssh_keys[1].name, None);
        assert_eq!(personal.ssh_keys[1].confirm, Confirm::Once);
        assert!(personal.ssh_keys[1].forwarded);
        assert!(!personal.ssh_keys[1].serve);

        let work = &config.databases[1];
        assert!(!work.serve_ssh_keys);
        assert!(work.ssh_keys.is_empty());

        config
            .validate(Path::new("config.toml"))
            .expect("`docs/ssh-agent.md`'s own example should validate");
    }

    #[test]
    fn ssh_agent_socket_defaults_to_none_and_resolves_against_runtime_dir() {
        let config = Config::parse("").expect("empty config should parse");
        assert_eq!(config.ssh_agent.socket_path(None), None);
        assert_eq!(
            config
                .ssh_agent
                .socket_path(Some(Path::new("/run/user/1000"))),
            Some(PathBuf::from("/run/user/1000/kpa/ssh-agent"))
        );
    }

    #[test]
    fn ssh_agent_socket_override_wins_over_runtime_dir() {
        let config = Config::parse(
            r#"[ssh_agent]
socket = "/custom/sock"
"#,
        )
        .expect("valid config should parse");
        assert_eq!(
            config
                .ssh_agent
                .socket_path(Some(Path::new("/run/user/1000"))),
            Some(PathBuf::from("/custom/sock"))
        );
    }

    #[test]
    fn database_serve_logins_defaults_to_true_and_can_be_turned_off() {
        let config = Config::parse(
            "[[database]]\nname = \"personal\"\npath = \"/p.kdbx\"\n\n\
             [[database]]\nname = \"work\"\npath = \"/w.kdbx\"\nserve_logins = false\n",
        )
        .expect("valid config");
        assert!(config.databases[0].serve_logins);
        assert!(!config.databases[1].serve_logins);
    }

    /// A misspelt `serve_logins` would otherwise serve the database it was
    /// meant to keep out of the browser.
    #[test]
    fn an_unknown_key_in_a_database_is_an_error_naming_it() {
        let err = Config::parse(
            "[[database]]\nname = \"work\"\npath = \"/w.kdbx\"\nserve_login = false\n",
        )
        .expect_err("a misspelt key should fail");
        assert!(err.to_string().contains("serve_login"), "{err}");
    }

    #[test]
    fn database_serve_ssh_keys_defaults_to_false_and_ssh_keys_to_empty() {
        let config = one_database("/database.kdbx", None);
        assert!(!config.databases[0].serve_ssh_keys);
        assert!(config.databases[0].ssh_keys.is_empty());
    }

    #[test]
    fn ssh_key_override_defaults_confirm_once_and_forwarded_and_serve_true() {
        let input = format!(
            "[[database]]\nname = \"personal\"\npath = \"/v.kdbx\"\nserve_ssh_keys = true\n\n\
             [[database.ssh_key]]\nfingerprint = \"{FINGERPRINT}\"\n"
        );
        let config = Config::parse(&input).expect("valid config should parse");
        let key = &config.databases[0].ssh_keys[0];
        assert_eq!(key.fingerprint.to_string(), FINGERPRINT);
        assert_eq!(key.name, None);
        assert_eq!(key.confirm, Confirm::Once);
        assert!(key.forwarded);
        assert!(key.serve);
    }

    #[test]
    fn ssh_key_settings_fall_back_to_the_defaults_without_a_matching_override() {
        let input = format!(
            "[[database]]\nname = \"personal\"\npath = \"/v.kdbx\"\nserve_ssh_keys = true\n\n\
             [[database.ssh_key]]\nfingerprint = \"{FINGERPRINT}\"\nforwarded = false\n"
        );
        let config = Config::parse(&input).expect("valid config should parse");
        let db = &config.databases[0];

        let matched = db.ssh_key_settings(FINGERPRINT.parse().expect("fingerprint"));
        assert!(!matched.forwarded);
        assert!(matched.serve);

        let other = "SHA256:ZMuWmr4ohuhbbvJAsN3CAUIuKhHjpBgWMPyNuDsxZ3I"
            .parse()
            .expect("fingerprint");
        assert_eq!(db.ssh_key_settings(other), SshKeySettings::default());
        assert_eq!(SshKeySettings::default().confirm, Confirm::Once);
        assert!(SshKeySettings::default().forwarded);
        assert!(SshKeySettings::default().serve);
    }

    /// An override must name its key by SHA-256 fingerprint, the only kind
    /// kpa matches: a SHA-512 one would never match, so its settings
    /// (`forwarded = false`, say) would silently do nothing.
    #[test]
    fn ssh_key_override_with_a_sha512_fingerprint_fails_to_parse() {
        let sha512 = ssh_key::PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti",
        )
        .expect("test key")
        .fingerprint(ssh_key::HashAlg::Sha512);
        let input = format!(
            "[[database]]\nname = \"personal\"\npath = \"/v.kdbx\"\nserve_ssh_keys = true\n\n\
             [[database.ssh_key]]\nfingerprint = \"{sha512}\"\nforwarded = false\n"
        );
        let err = Config::parse(&input).expect_err("only SHA-256 fingerprints are accepted");
        assert!(err.to_string().contains("SHA256:"), "{err}");
    }

    /// A typo in an override's or `[ssh_agent]`'s keys fails the load
    /// rather than leaving the setting at its default.
    #[test]
    fn unknown_ssh_keys_fail_to_parse() {
        let typo_in_override = format!(
            "[[database]]\nname = \"personal\"\npath = \"/v.kdbx\"\nserve_ssh_keys = true\n\n\
             [[database.ssh_key]]\nfingerprint = \"{FINGERPRINT}\"\nfowarded = false\n"
        );
        let err = Config::parse(&typo_in_override).expect_err("fowarded is not a key");
        assert!(err.to_string().contains("fowarded"), "{err}");

        let typo_in_agent = "[ssh_agent]\nconfirm_promt = [\"true\"]\n";
        let err = Config::parse(typo_in_agent).expect_err("confirm_promt is not a key");
        assert!(err.to_string().contains("confirm_promt"), "{err}");
    }

    #[test]
    fn the_ssh_agent_socket_expands_home_and_must_be_absolute() {
        let expanded = Config::parse("[ssh_agent]\nsocket = \"~/agent.sock\"\n")
            .expect("valid config should parse")
            .expand_home(Some(Path::new("/home/alice")), Path::new("config.toml"))
            .expect("expands");
        assert_eq!(
            expanded.ssh_agent.socket.as_deref(),
            Some(Path::new("/home/alice/agent.sock"))
        );
        expanded
            .validate(Path::new("config.toml"))
            .expect("an absolute socket is valid");

        let relative = Config::parse("[ssh_agent]\nsocket = \"agent.sock\"\n")
            .expect("valid config should parse");
        let err = relative
            .validate(Path::new("config.toml"))
            .expect_err("a relative socket is refused");
        assert!(matches!(err, ConfigError::RelativeSshAgentSocket { .. }));
    }

    /// The default is the user's file and the system's, in the order `ssh`
    /// reads them, and `~/` expands as it does in the other paths.
    #[test]
    fn the_known_hosts_default_is_the_users_file_then_the_systems() {
        let config = Config::parse("").expect("an empty config parses");
        assert_eq!(
            config.ssh_agent.known_hosts,
            [
                PathBuf::from("~/.ssh/known_hosts"),
                PathBuf::from("/etc/ssh/ssh_known_hosts")
            ]
        );

        let expanded = config
            .expand_home(Some(Path::new("/home/alice")), Path::new("config.toml"))
            .expect("expands");
        assert_eq!(
            expanded.ssh_agent.known_hosts,
            [
                PathBuf::from("/home/alice/.ssh/known_hosts"),
                PathBuf::from("/etc/ssh/ssh_known_hosts")
            ]
        );
        expanded
            .validate(Path::new("config.toml"))
            .expect("the default is valid");
    }

    /// Without a home the `~/` file can't be found and is left out, and the
    /// other files still count.
    #[test]
    fn a_home_file_is_left_out_without_a_home() {
        let expanded = Config::parse("")
            .expect("parses")
            .expand_home(None, Path::new("config.toml"))
            .expect("expands");

        assert_eq!(
            expanded.ssh_agent.known_hosts,
            [PathBuf::from("/etc/ssh/ssh_known_hosts")]
        );
    }

    #[test]
    fn the_known_hosts_list_is_the_configs_to_set_or_empty() {
        let config = Config::parse("[ssh_agent]\nknown_hosts = [\"~/kh\", \"/srv/known_hosts\"]\n")
            .expect("parses")
            .expand_home(Some(Path::new("/home/alice")), Path::new("config.toml"))
            .expect("expands");
        assert_eq!(
            config.ssh_agent.known_hosts,
            [
                PathBuf::from("/home/alice/kh"),
                PathBuf::from("/srv/known_hosts")
            ]
        );

        let none = Config::parse("[ssh_agent]\nknown_hosts = []\n").expect("parses");
        assert!(none.ssh_agent.known_hosts.is_empty());
    }

    #[test]
    fn a_relative_or_other_users_known_hosts_path_is_refused() {
        let relative = Config::parse("[ssh_agent]\nknown_hosts = [\"kh\"]\n").expect("parses");
        let err = relative
            .validate(Path::new("config.toml"))
            .expect_err("a relative path is refused");
        assert!(matches!(err, ConfigError::RelativeKnownHosts { .. }));

        let other = Config::parse("[ssh_agent]\nknown_hosts = [\"~bob/kh\"]\n").expect("parses");
        let err = other
            .expand_home(Some(Path::new("/home/alice")), Path::new("config.toml"))
            .expect_err("~user is refused");
        assert!(matches!(err, ConfigError::Path { .. }));
    }

    #[test]
    fn ssh_key_override_without_a_fingerprint_fails_to_parse() {
        let input = "[[database]]\nname = \"personal\"\npath = \"/v.kdbx\"\nserve_ssh_keys = true\n\n\
             [[database.ssh_key]]\nname = \"no-fingerprint\"\n";
        assert!(Config::parse(input).is_err());
    }

    #[test]
    fn validate_requires_confirm_once_a_database_opts_in() {
        let input =
            "[[database]]\nname = \"personal\"\npath = \"/v.kdbx\"\nserve_ssh_keys = true\n";
        let config = Config::parse(input).expect("valid config should parse");
        let err = config
            .validate(Path::new("config.toml"))
            .expect_err("ssh_agent.confirm_prompt is required");
        assert!(matches!(err, ConfigError::SshAgentConfirmRequired { .. }));
        assert!(err.to_string().contains("config.toml"), "{err}");
        // The message says how to fix it.
        assert!(
            err.to_string().contains("ssh_agent.confirm_prompt"),
            "{err}"
        );
        assert!(err.to_string().contains("device_check = true"), "{err}");
    }

    /// The device check is off unless the config sets it to true, on either
    /// OS, and a setting where the OS has none is an error.
    #[test]
    fn the_device_check_is_a_setting_where_the_os_has_one() {
        let default = Config::parse("").expect("empty config");
        assert_eq!(default.device_check, None);
        assert!(!default.device_check());

        for value in [true, false] {
            let config = Config::parse(&format!("device_check = {value}\n")).expect("parses");
            let checked = config.validate(Path::new("config.toml"));
            if crate::prompt::DEVICE_CHECK_SUPPORTED {
                checked.expect("a setting here");
                assert_eq!(config.device_check(), value);
            } else {
                let err = checked.expect_err("not a setting here");
                assert!(matches!(err, ConfigError::DeviceCheckUnsupported { .. }));
                assert!(err.to_string().contains("config.toml"), "{err}");
            }
        }
        assert!(Config::parse("device_check = \"yes\"\n").is_err());
    }

    fn with_ttl(ttl: &str) -> Config {
        Config::parse(&format!(
            "[[database]]\nname = \"a\"\npath = \"/a.kdbx\"\nquick_unlock_ttl = \"{ttl}\"\n\
             [[database]]\nname = \"b\"\npath = \"/b.kdbx\"\n"
        ))
        .expect("parses")
    }

    /// Quick unlock is a per-database setting, off unless set, and a setting
    /// where the OS has one.
    #[test]
    fn quick_unlock_is_a_per_database_setting_where_the_os_has_one() {
        let config = with_ttl("8h");
        assert_eq!(
            config.databases[0].quick_unlock_ttl,
            Some(Duration::from_secs(8 * 3600))
        );
        assert_eq!(config.databases[1].quick_unlock_ttl, None);

        let checked = config.validate(Path::new("config.toml"));
        if kpa_core::password_cache::SUPPORTED {
            checked.expect("a setting here");
        } else {
            let err = checked.expect_err("not a setting here");
            assert!(matches!(err, ConfigError::QuickUnlockUnsupported { .. }));
            assert!(err.to_string().contains("config.toml"), "{err}");
            assert!(err.to_string().contains("\"a\""), "{err}");
        }
        let unset = Config::parse("[[database]]\nname = \"a\"\npath = \"/a.kdbx\"\n").expect("ok");
        unset.validate(Path::new("config.toml")).expect("off");
        assert!(
            Config::parse(
                "[[database]]\nname = \"a\"\npath = \"/a\"\nquick_unlock_ttl = \"soon\"\n"
            )
            .is_err()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_quick_unlock_ttl_of_zero_or_over_thirty_days_is_an_error() {
        for ttl in ["0s", "721h", "31d"] {
            let err = with_ttl(ttl)
                .validate(Path::new("config.toml"))
                .expect_err(ttl);
            assert!(matches!(err, ConfigError::QuickUnlockTtl { .. }), "{ttl}");
        }
        with_ttl("720h")
            .validate(Path::new("config.toml"))
            .expect("the longest");
        with_ttl("1m")
            .validate(Path::new("config.toml"))
            .expect("a short one");
    }

    /// Where `device_check = true` answers, an SSH signature's confirm
    /// prompt is optional, and `kpa serve` says that approvals rest on the check.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_device_check_makes_the_ssh_confirm_prompt_optional() {
        let serving =
            "[[database]]\nname = \"personal\"\npath = \"/v.kdbx\"\nserve_ssh_keys = true\n";
        // Unset, the check is off and the confirm prompt is required.
        let config = Config::parse(serving).expect("parses");
        assert!(!config.ssh_approvals_rest_on_device_check());
        let err = config
            .validate(Path::new("config.toml"))
            .expect_err("the confirm prompt is required");
        assert!(matches!(err, ConfigError::SshAgentConfirmRequired { .. }));

        let on = format!("device_check = true\n{serving}");
        let config = Config::parse(&on).expect("parses");
        config
            .validate(Path::new("config.toml"))
            .expect("the device check answers");
        assert!(config.ssh_approvals_rest_on_device_check());

        let with_program =
            format!("device_check = true\n[ssh_agent]\nconfirm_prompt = [\"fuzzel\"]\n\n{serving}");
        let config = Config::parse(&with_program).expect("parses");
        assert!(!config.ssh_approvals_rest_on_device_check());

        let off = format!("device_check = false\n{serving}");
        let config = Config::parse(&off).expect("parses");
        assert!(!config.ssh_approvals_rest_on_device_check());
        assert!(config.validate(Path::new("config.toml")).is_err());

        let config = Config::parse("").expect("parses");
        assert!(!config.ssh_approvals_rest_on_device_check());
    }

    #[test]
    fn validate_passes_once_confirm_is_set() {
        let input = "[ssh_agent]\nconfirm_prompt = [\"fuzzel\", \"--dmenu\"]\n\n\
             [[database]]\nname = \"personal\"\npath = \"/v.kdbx\"\nserve_ssh_keys = true\n";
        let config = Config::parse(input).expect("valid config should parse");
        config
            .validate(Path::new("config.toml"))
            .expect("confirm_prompt is set, so validate should pass");
    }

    #[test]
    fn validate_ignores_confirm_when_no_database_opts_in() {
        let config = Config::parse("").expect("empty config should parse");
        config
            .validate(Path::new("config.toml"))
            .expect("no database opts into serve_ssh_keys, so confirm_prompt isn't required");
    }

    #[test]
    fn database_serve_passkeys_defaults_to_false() {
        let config = Config::parse(
            "[[database]]\nname = \"personal\"\npath = \"/p.kdbx\"\n\n\
             [[database]]\nname = \"work\"\npath = \"/w.kdbx\"\nserve_passkeys = true\n",
        )
        .expect("valid config");
        assert!(!config.databases[0].serve_passkeys);
        assert!(config.databases[1].serve_passkeys);
    }

    #[test]
    fn the_passkeys_table_has_defaults() {
        let config = Config::parse("").expect("empty config should parse");
        assert!(config.passkeys.confirm_prompt.is_empty());
        assert_eq!(config.passkeys.confirm_prompt_timeout, None);

        let config = Config::parse("[passkeys]\nconfirm_prompt = [\"fuzzel\", \"--dmenu\"]\n")
            .expect("valid config");
        assert_eq!(config.passkeys.confirm_prompt, ["fuzzel", "--dmenu"]);
    }

    /// A typo in `[passkeys]` fails the load, as one in `[ssh_agent]` does.
    #[test]
    fn an_unknown_key_in_the_passkeys_table_is_an_error_naming_it() {
        let err = Config::parse("[passkeys]\nconfirm_promt = [\"x\"]\n")
            .expect_err("a misspelt key should fail");
        assert!(err.to_string().contains("confirm_promt"), "{err}");
    }

    /// Without its own timeout, the confirm prompt uses `password_prompt_timeout`;
    /// set, it overrides it for that prompt only. The SSH agent's timeout is
    /// a different setting.
    #[test]
    fn the_passkeys_confirm_prompt_timeout_falls_back_to_password_prompt_timeout() {
        let config = Config::parse("password_prompt_timeout = \"2m\"\n").expect("valid config");
        assert_eq!(
            config.passkeys_confirm_prompt_timeout(),
            Duration::from_secs(120)
        );

        let config = Config::parse(
            "password_prompt_timeout = \"2m\"\n\n\
             [ssh_agent]\nconfirm_prompt_timeout = \"5s\"\n\n\
             [passkeys]\nconfirm_prompt_timeout = \"15s\"\n",
        )
        .expect("valid config");
        assert_eq!(
            config.passkeys_confirm_prompt_timeout(),
            Duration::from_secs(15)
        );
        assert_eq!(config.password_prompt_timeout, Duration::from_secs(120));
        assert!(Config::parse("[passkeys]\nconfirm_prompt_timeout = \"soon\"\n").is_err());
    }

    #[test]
    fn validate_requires_the_passkeys_confirm_prompt_once_a_database_opts_in() {
        let opted_in =
            "[[database]]\nname = \"personal\"\npath = \"/v.kdbx\"\nserve_passkeys = true\n";
        let config = Config::parse(opted_in).expect("valid config should parse");
        let err = config
            .validate(Path::new("config.toml"))
            .expect_err("passkeys.confirm_prompt is required");
        assert!(matches!(err, ConfigError::PasskeysConfirmRequired { .. }));
        assert!(err.to_string().contains("config.toml"), "{err}");

        let with_prompt =
            format!("[passkeys]\nconfirm_prompt = [\"fuzzel\", \"--dmenu\"]\n\n{opted_in}");
        Config::parse(&with_prompt)
            .expect("valid config should parse")
            .validate(Path::new("config.toml"))
            .expect("confirm_prompt is set");

        // The SSH agent's program is not the passkeys' one.
        let ssh_prompt = format!("[ssh_agent]\nconfirm_prompt = [\"fuzzel\"]\n\n{opted_in}");
        let err = Config::parse(&ssh_prompt)
            .expect("valid config should parse")
            .validate(Path::new("config.toml"))
            .expect_err("passkeys.confirm_prompt is required");
        assert!(matches!(err, ConfigError::PasskeysConfirmRequired { .. }));

        // A database that doesn't opt in needs none.
        Config::parse("[[database]]\nname = \"personal\"\npath = \"/v.kdbx\"\n")
            .expect("valid config should parse")
            .validate(Path::new("config.toml"))
            .expect("no database serves passkeys");
    }

    #[test]
    fn validate_rejects_an_override_without_serve_ssh_keys() {
        let input = format!(
            "[[database]]\nname = \"personal\"\npath = \"/v.kdbx\"\n\n\
             [[database.ssh_key]]\nfingerprint = \"{FINGERPRINT}\"\n"
        );
        let config = Config::parse(&input).expect("valid config should parse");
        let err = config
            .validate(Path::new("config.toml"))
            .expect_err("an override needs serve_ssh_keys = true");
        assert!(matches!(
            err,
            ConfigError::SshKeyOverrideWithoutAgent { ref database, .. } if database == "personal"
        ));
    }

    #[test]
    fn validate_rejects_a_duplicate_fingerprint_within_one_database() {
        let input = format!(
            "[ssh_agent]\nconfirm_prompt = [\"fuzzel\"]\n\n\
             [[database]]\nname = \"personal\"\npath = \"/v.kdbx\"\nserve_ssh_keys = true\n\n\
             [[database.ssh_key]]\nfingerprint = \"{FINGERPRINT}\"\n\n\
             [[database.ssh_key]]\nfingerprint = \"{FINGERPRINT}\"\n"
        );
        let config = Config::parse(&input).expect("valid config should parse");
        let err = config
            .validate(Path::new("config.toml"))
            .expect_err("a duplicate fingerprint within one database is an error");
        assert!(matches!(
            err,
            ConfigError::DuplicateSshKeyFingerprint { ref database, .. } if database == "personal"
        ));
    }

    #[test]
    fn validate_allows_the_same_fingerprint_in_two_different_databases() {
        let input = format!(
            "[ssh_agent]\nconfirm_prompt = [\"fuzzel\"]\n\n\
             [[database]]\nname = \"personal\"\npath = \"/a.kdbx\"\nserve_ssh_keys = true\n\n\
             [[database.ssh_key]]\nfingerprint = \"{FINGERPRINT}\"\n\n\
             [[database]]\nname = \"work\"\npath = \"/b.kdbx\"\nserve_ssh_keys = true\n\n\
             [[database.ssh_key]]\nfingerprint = \"{FINGERPRINT}\"\n"
        );
        let config = Config::parse(&input).expect("valid config should parse");
        config
            .validate(Path::new("config.toml"))
            .expect("the same fingerprint in two different databases is not a conflict");
    }

    #[test]
    fn an_invalid_fingerprint_fails_to_parse() {
        let input = "[ssh_agent]\nconfirm_prompt = [\"fuzzel\"]\n\n\
             [[database]]\nname = \"personal\"\npath = \"/v.kdbx\"\nserve_ssh_keys = true\n\n\
             [[database.ssh_key]]\nfingerprint = \"not-a-fingerprint\"\n";
        let err = Config::parse(input).expect_err("a malformed fingerprint is an error");
        let message = err.to_string();
        assert!(
            message.contains("ssh_key fingerprint \"not-a-fingerprint\" is invalid"),
            "{message}"
        );
        assert!(message.contains("line 10"), "{message}");
    }

    #[test]
    fn load_runs_validate_too() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "[[database]]\nname = \"p\"\npath = \"/v.kdbx\"\nserve_ssh_keys = true\n",
        )
        .expect("write");

        let err = Config::load(Some(&path), &Paths::default())
            .expect_err("missing ssh_agent.confirm_prompt should fail");
        assert!(matches!(err, ConfigError::SshAgentConfirmRequired { .. }));
    }

    /// A config whose `[passkeys]` table sets the prompt `serve_passkeys`
    /// needs, with `databases` after it.
    fn with_passkey_prompt(databases: &str) -> String {
        format!("[passkeys]\nconfirm_prompt = [\"fuzzel\"]\n\n{databases}")
    }

    /// A database named `name` that serves passkeys, with `overrides` after it.
    fn serving_passkeys(name: &str, overrides: &str) -> String {
        format!(
            "[[database]]\nname = \"{name}\"\npath = \"/{name}.kdbx\"\nserve_passkeys = true\n\n\
             {overrides}\n"
        )
    }

    /// Like [`serving_passkeys`], and a page that waits is answered by default.
    fn serving_passkeys_by_default(name: &str, overrides: &str) -> String {
        format!(
            "[[database]]\nname = \"{name}\"\npath = \"/{name}.kdbx\"\nserve_passkeys = true\n\
             autofill_passkeys = true\n\n{overrides}\n"
        )
    }

    /// Each `confirm` word parses, an override without one is `"always"`, and a
    /// database has none by default.
    #[test]
    fn a_passkey_override_has_a_site_and_a_confirm_that_defaults_to_always() {
        let config = Config::parse(&with_passkey_prompt(&serving_passkeys(
            "personal",
            "[[database.passkey]]\nrelying_party = \"a.example\"\nconfirm = \"always\"\n\n\
             [[database.passkey]]\nrelying_party = \"b.example\"\nconfirm = \"once\"\n\n\
             [[database.passkey]]\nrelying_party = \"c.example\"\nconfirm = \"never\"\n\n\
             [[database.passkey]]\nrelying_party = \"d.example\"\n",
        )))
        .expect("valid config");
        let overrides = &config.databases[0].passkeys;
        assert_eq!(
            overrides
                .iter()
                .map(|o| (o.relying_party.as_str(), o.confirm))
                .collect::<Vec<_>>(),
            [
                ("a.example", Confirm::Always),
                ("b.example", Confirm::Once),
                ("c.example", Confirm::Never),
                ("d.example", Confirm::Always),
            ]
        );
        config
            .validate(Path::new("config.toml"))
            .expect("a valid config");

        let config = Config::parse("[[database]]\nname = \"p\"\npath = \"/p.kdbx\"\n")
            .expect("valid config");
        assert!(config.databases[0].passkeys.is_empty());
    }

    /// `autofill` is a boolean an override can set, and is unset unless it does.
    #[test]
    fn a_passkey_overrides_autofill_is_a_boolean_that_is_unset_unless_given() {
        let config = Config::parse(&with_passkey_prompt(&serving_passkeys(
            "personal",
            "[[database.passkey]]\nrelying_party = \"a.example\"\nautofill = true\n\n\
             [[database.passkey]]\nrelying_party = \"b.example\"\nautofill = false\n\n\
             [[database.passkey]]\nrelying_party = \"c.example\"\nconfirm = \"never\"\n",
        )))
        .expect("valid config");
        assert_eq!(
            config.databases[0]
                .passkeys
                .iter()
                .map(|o| (o.relying_party.as_str(), o.autofill))
                .collect::<Vec<_>>(),
            [
                ("a.example", Some(true)),
                ("b.example", Some(false)),
                ("c.example", None)
            ]
        );

        let err = Config::parse(&serving_passkeys(
            "personal",
            "[[database.passkey]]\nrelying_party = \"a.example\"\nautofill = \"yes\"\n",
        ))
        .expect_err("autofill is a boolean");
        assert!(err.to_string().contains("invalid type"), "{err}");
    }

    /// A passkey override can't leave its site out: it would be for no site.
    #[test]
    fn a_passkey_override_needs_a_relying_party() {
        let err = Config::parse(&serving_passkeys(
            "personal",
            "[[database.passkey]]\nconfirm = \"never\"\n",
        ))
        .expect_err("an override names its site");
        assert!(
            err.to_string().contains("missing field `relying_party`"),
            "{err}"
        );
    }

    /// A misspelt key, or a word `confirm` doesn't have, fails the load naming
    /// what there is: left alone it would keep asking, or mean another thing.
    #[test]
    fn an_unknown_key_or_confirm_in_a_passkey_override_is_an_error_naming_what_there_is() {
        let err = Config::parse(&serving_passkeys(
            "personal",
            "[[database.passkey]]\nrelying_party = \"a.example\"\nconfrim = \"never\"\n",
        ))
        .expect_err("a misspelt key");
        let message = err.to_string();
        assert!(message.contains("unknown field `confrim`"), "{message}");
        assert!(
            message.contains("`relying_party`")
                && message.contains("`confirm`")
                && message.contains("`autofill`"),
            "{message}"
        );

        let err = Config::parse(&serving_passkeys(
            "personal",
            "[[database.passkey]]\nrelying_party = \"a.example\"\nconfirm = \"sometimes\"\n",
        ))
        .expect_err("a word confirm doesn't have");
        let message = err.to_string();
        assert!(message.contains("unknown variant `sometimes`"), "{message}");
        assert!(
            message.contains("`always`")
                && message.contains("`once`")
                && message.contains("`never`"),
            "{message}"
        );
    }

    /// An override is for exactly the site it names, in the database it is
    /// under: not another case, a subdomain, a parent or a suffix, and not
    /// another database's. A site without one has the defaults.
    #[test]
    fn a_passkey_override_matches_its_site_byte_for_byte_in_its_own_database() {
        let config = Config::parse(&with_passkey_prompt(&format!(
            "{}{}",
            serving_passkeys(
                "personal",
                "[[database.passkey]]\nrelying_party = \"example.org\"\nconfirm = \"never\"\n\n\
                 [[database.passkey]]\nrelying_party = \"git.example.org\"\n\
                 confirm = \"once\"\nautofill = true\n",
            ),
            serving_passkeys("work", ""),
        )))
        .expect("valid config");
        let personal = &config.databases[0];
        let work = &config.databases[1];

        assert_eq!(
            personal.passkey_settings("example.org"),
            PasskeySettings {
                confirm: Confirm::Never,
                autofill: false
            }
        );
        assert_eq!(
            personal.passkey_settings("git.example.org"),
            PasskeySettings {
                confirm: Confirm::Once,
                autofill: true
            }
        );
        for other in [
            "Example.org",
            "example.org.",
            "app.example.org",
            "org",
            "xexample.org",
            "example.org ",
            "",
            "other.example",
        ] {
            assert_eq!(
                personal.passkey_settings(other),
                PasskeySettings::default(),
                "{other}"
            );
        }
        assert_eq!(
            work.passkey_settings("example.org"),
            PasskeySettings::default()
        );
    }

    /// No override asks every time and doesn't answer a page that waits.
    #[test]
    fn a_site_without_an_override_asks_every_time_and_has_no_autofill() {
        assert_eq!(
            PasskeySettings::default(),
            PasskeySettings {
                confirm: Confirm::Always,
                autofill: false
            }
        );
        let config = Config::parse(&with_passkey_prompt(&serving_passkeys("personal", "")))
            .expect("valid config");
        assert_eq!(
            config.databases[0].passkey_settings("example.org"),
            PasskeySettings::default()
        );
    }

    /// `autofill_passkeys` is the default of every site of its database: a site
    /// with no override has it, and an override's `autofill`, where it sets one,
    /// wins either way. The database's default doesn't touch another database.
    #[test]
    fn autofill_passkeys_is_the_default_that_a_sites_autofill_overrides_either_way() {
        let overrides = "[[database.passkey]]\nrelying_party = \"off.example\"\nautofill = false\n\n\
             [[database.passkey]]\nrelying_party = \"on.example\"\nautofill = true\n\n\
             [[database.passkey]]\nrelying_party = \"inherit.example\"\nconfirm = \"never\"\n";
        let config = Config::parse(&with_passkey_prompt(&format!(
            "{}{}",
            serving_passkeys_by_default("personal", overrides),
            serving_passkeys("work", overrides),
        )))
        .expect("valid config");
        config
            .validate(Path::new("config.toml"))
            .expect("a valid config");
        let settings = |database: usize, site: &str| {
            let settings = config.databases[database].passkey_settings(site);
            (settings.confirm, settings.autofill)
        };

        // A database whose default is on: a site that sets nothing, and one with
        // no override, have it; a site that sets `autofill = false` hasn't.
        assert_eq!(settings(0, "off.example"), (Confirm::Always, false));
        assert_eq!(settings(0, "on.example"), (Confirm::Always, true));
        assert_eq!(settings(0, "inherit.example"), (Confirm::Never, true));
        assert_eq!(settings(0, "other.example"), (Confirm::Always, true));
        // A database whose default is off: only a site that sets `autofill = true`
        // has it.
        assert_eq!(settings(1, "off.example"), (Confirm::Always, false));
        assert_eq!(settings(1, "on.example"), (Confirm::Always, true));
        assert_eq!(settings(1, "inherit.example"), (Confirm::Never, false));
        assert_eq!(settings(1, "other.example"), (Confirm::Always, false));
    }

    /// A database answers a page that waits for none of its sites unless it says
    /// so, and says so only if it serves passkeys.
    #[test]
    fn autofill_passkeys_is_off_unless_set_and_needs_serve_passkeys() {
        let off = Config::parse(&with_passkey_prompt(&serving_passkeys("personal", "")))
            .expect("valid config");
        assert!(!off.databases[0].autofill_passkeys);

        let on = Config::parse(&with_passkey_prompt(&serving_passkeys_by_default(
            "personal", "",
        )))
        .expect("valid config");
        assert!(on.databases[0].autofill_passkeys);
        on.validate(Path::new("config.toml"))
            .expect("serving passkeys, it may autofill them");

        let unserved = |value: &str| {
            Config::parse(&format!(
                "[[database]]\nname = \"work\"\npath = \"/w.kdbx\"\nautofill_passkeys = {value}\n"
            ))
            .expect("parses")
        };
        let err = unserved("true")
            .validate(Path::new("config.toml"))
            .expect_err("autofill_passkeys needs serve_passkeys = true");
        assert!(matches!(
            err,
            ConfigError::AutofillPasskeysWithoutServing { ref database, .. } if database == "work"
        ));
        assert_eq!(
            err.to_string(),
            "in config.toml: database \"work\" sets autofill_passkeys but serve_passkeys is not true"
        );
        unserved("false")
            .validate(Path::new("config.toml"))
            .expect("off is what a database that doesn't serve passkeys has");

        let err = Config::parse(
            &serving_passkeys_by_default("personal", "")
                .replace("autofill_passkeys = true", "autofill_passkeys = \"yes\""),
        )
        .expect_err("a boolean");
        assert!(err.to_string().contains("invalid type"), "{err}");
    }

    /// An override in a database that doesn't serve passkeys would do nothing.
    #[test]
    fn validate_rejects_a_passkey_override_without_serve_passkeys() {
        let config = Config::parse(
            "[[database]]\nname = \"work\"\npath = \"/w.kdbx\"\n\n\
             [[database.passkey]]\nrelying_party = \"example.org\"\n",
        )
        .expect("valid config should parse");
        let err = config
            .validate(Path::new("config.toml"))
            .expect_err("an override needs serve_passkeys = true");
        assert!(matches!(
            err,
            ConfigError::PasskeyOverrideWithoutServing { ref database, .. } if database == "work"
        ));
        assert_eq!(
            err.to_string(),
            "in config.toml: database \"work\" has [[database.passkey]] overrides but \
             serve_passkeys is not true"
        );
    }

    /// A site that isn't a host name in lower case could never match a
    /// passkey's, so the override would silently do nothing.
    #[test]
    fn validate_rejects_a_relying_party_that_is_not_a_host_name_in_lower_case() {
        for site in [
            "Example.org",
            "example.org.",
            "example.org:8443",
            "https://example.org",
            "example.org/login",
            "*.example.org",
            "",
            " example.org",
        ] {
            let config = Config::parse(&with_passkey_prompt(&serving_passkeys(
                "personal",
                &format!("[[database.passkey]]\nrelying_party = {site:?}\n"),
            )))
            .expect("valid config should parse");
            let err = config.validate(Path::new("config.toml")).expect_err(site);
            assert!(
                matches!(
                    err,
                    ConfigError::PasskeyRelyingPartyNotCanonical {
                        ref database,
                        ref relying_party,
                        ..
                    } if database == "personal" && relying_party == site
                ),
                "{site}: {err:?}"
            );
        }
        let config = Config::parse(&with_passkey_prompt(&serving_passkeys(
            "personal",
            "[[database.passkey]]\nrelying_party = \"Example.org\"\n",
        )))
        .expect("valid config should parse");
        assert_eq!(
            config
                .validate(Path::new("config.toml"))
                .expect_err("not canonical")
                .to_string(),
            "in config.toml: database \"personal\": [[database.passkey]] relying_party \
             \"Example.org\" is not a host name in lower case, as `kpa passkeys` prints it"
        );
    }

    /// One site twice in a database is a mistake, whichever would apply; the
    /// same site in two databases is two settings.
    #[test]
    fn validate_rejects_a_site_twice_in_one_database_and_allows_it_in_two() {
        let twice = "[[database.passkey]]\nrelying_party = \"example.org\"\n\n\
                     [[database.passkey]]\nrelying_party = \"example.org\"\nconfirm = \"never\"\n";
        let config = Config::parse(&with_passkey_prompt(&serving_passkeys("personal", twice)))
            .expect("valid config should parse");
        let err = config
            .validate(Path::new("config.toml"))
            .expect_err("a site twice in one database");
        assert!(matches!(
            err,
            ConfigError::DuplicatePasskeyRelyingParty {
                ref database,
                ref relying_party,
                ..
            } if database == "personal" && relying_party == "example.org"
        ));
        assert_eq!(
            err.to_string(),
            "in config.toml: database \"personal\" has more than one [[database.passkey]] \
             override for relying_party \"example.org\""
        );

        let once = "[[database.passkey]]\nrelying_party = \"example.org\"\nconfirm = \"once\"\n";
        let config = Config::parse(&with_passkey_prompt(&format!(
            "{}{}",
            serving_passkeys("personal", once),
            serving_passkeys("work", once),
        )))
        .expect("valid config should parse");
        config
            .validate(Path::new("config.toml"))
            .expect("the same site in two databases is not a conflict");
    }

    /// An SSH key's `confirm` is the same setting, with its own default.
    #[test]
    fn an_ssh_keys_confirm_is_the_same_enum_with_its_own_default() {
        let input = format!(
            "[[database]]\nname = \"personal\"\npath = \"/v.kdbx\"\nserve_ssh_keys = true\n\n\
             [[database.ssh_key]]\nfingerprint = \"{FINGERPRINT}\"\nconfirm = \"never\"\n"
        );
        let config = Config::parse(&input).expect("valid config should parse");
        assert_eq!(config.databases[0].ssh_keys[0].confirm, Confirm::Never);
        assert_eq!(PasskeyConfig::default_confirm(), Confirm::Always);
        assert_eq!(SshKeySettings::default().confirm, Confirm::Once);
    }

    /// The override `config.example.toml` shows, with its comment marks taken
    /// off, is one a database that serves passkeys accepts.
    #[test]
    fn the_passkey_override_in_the_example_config_parses_and_validates() {
        let example = include_str!("../../../config.example.toml");
        let block: Vec<&str> = example
            .lines()
            .skip_while(|line| !line.contains("[[database.passkey]]"))
            .take(4)
            .map(|line| line.trim_start_matches('#').trim_start())
            .collect();
        assert_eq!(block.len(), 4, "the example has its four lines");

        let config = Config::parse(&with_passkey_prompt(&serving_passkeys(
            "work",
            &block.join("\n"),
        )))
        .expect("the example's override parses");

        config
            .validate(Path::new("config.toml"))
            .expect("the example's override validates");
        assert_eq!(
            config.databases[0].passkey_settings("git.example.org"),
            PasskeySettings {
                confirm: Confirm::Once,
                autofill: true
            }
        );
    }

    /// Notifications are on for every kind unless the config says otherwise.
    #[test]
    fn notifications_are_on_for_every_kind_by_default() {
        let config = Config::parse("").expect("valid config");
        assert_eq!(
            config.notifications.kinds,
            [
                notify::Kind::Ssh,
                notify::Kind::Passkey,
                notify::Kind::Fill,
                notify::Kind::Copy
            ]
        );
        assert_eq!(config.notifications.when, notify::When::Unasked);
    }

    #[test]
    fn the_notifications_table_sets_the_kinds_and_when() {
        let config = Config::parse("[notifications]\nkinds = [\"copy\"]\nwhen = \"always\"\n")
            .expect("valid config");
        assert_eq!(config.notifications.kinds, [notify::Kind::Copy]);
        assert_eq!(config.notifications.when, notify::When::Always);
        let off = Config::parse("[notifications]\nkinds = []\n").expect("valid config");
        assert!(off.notifications.kinds.is_empty());
    }

    #[test]
    fn an_unknown_notification_kind_or_key_is_an_error_naming_it() {
        for (text, named) in [
            ("[notifications]\nkinds = [\"paste\"]\n", "paste"),
            ("[notifications]\nwindow = \"30s\"\n", "window"),
        ] {
            let err = Config::parse(text).expect_err("should fail");
            assert!(err.to_string().contains(named), "{err}");
        }
    }
}
