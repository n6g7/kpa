//! Where kpa's sockets and caches live on this machine.
//! [`Paths::from_env`] reads them from the environment once, at startup,
//! and the code that needs one is handed the `Paths` it resolved; a test
//! builds its own `Paths` rather than depending on this process's
//! environment. One lookup stays with its own subsystem, outside this
//! module's empty-or-relative rule: `wayland` reads `$XDG_RUNTIME_DIR` for
//! the compositor's socket. `config` finds the config file under
//! [`Paths::config_dir`] and expands `~/` to [`Paths::home_dir`], and
//! `kpa browser register` reads the browsers' directories from the same two.
//!
//! These are the per-user base directories, not kpa's own files: each
//! caller joins its own name under `kpa/` (the main socket in `main.rs`,
//! the SSH agent's socket in `config::SshAgentConfig::socket_path`, its key
//! cache in `ssh::keys::cache_dir`).
//!
//! Depends on nothing else in kpa.

use std::ffi::OsString;
use std::path::PathBuf;

/// The per-user locations kpa uses. Each is `None` when the environment
/// doesn't say where it is; whoever needs one decides whether that's an
/// error. A variable that is empty or holds a relative path counts as
/// unset, as the XDG Base Directory specification says for its own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Paths {
    /// The per-user runtime directory, for sockets: `$XDG_RUNTIME_DIR`.
    pub runtime_dir: Option<PathBuf>,
    /// The per-user cache directory: `$XDG_CACHE_HOME`, or `$HOME/.cache`
    /// if that's unset.
    pub cache_dir: Option<PathBuf>,
    /// The user's home directory: `$HOME`.
    pub home_dir: Option<PathBuf>,
    /// The per-user configuration directory, where browsers keep theirs:
    /// `$XDG_CONFIG_HOME`, or `$HOME/.config` if that's unset.
    pub config_dir: Option<PathBuf>,
}

impl Paths {
    /// Every location, read from this process's environment.
    pub fn from_env() -> Paths {
        Paths::from_vars(|name| std::env::var_os(name))
    }

    /// [`Paths::from_env`] with the environment lookup passed in, so tests
    /// don't read or change the process's own.
    fn from_vars(var: impl Fn(&str) -> Option<OsString>) -> Paths {
        let dir = |name| absolute(var(name));
        let home = dir("HOME");
        Paths {
            runtime_dir: dir("XDG_RUNTIME_DIR"),
            cache_dir: dir("XDG_CACHE_HOME")
                .or_else(|| home.as_ref().map(|home| home.join(".cache"))),
            config_dir: dir("XDG_CONFIG_HOME")
                .or_else(|| home.as_ref().map(|home| home.join(".config"))),
            home_dir: home,
        }
    }
}

/// `value` as a path, if it is an absolute one. Empty and relative values
/// are `None`.
fn absolute(value: Option<OsString>) -> Option<PathBuf> {
    value.map(PathBuf::from).filter(|path| path.is_absolute())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::Paths;

    fn paths(vars: &[(&str, &str)]) -> Paths {
        let vars: HashMap<&str, OsString> = vars
            .iter()
            .map(|(name, value)| (*name, OsString::from(value)))
            .collect();
        Paths::from_vars(|name| vars.get(name).cloned())
    }

    #[test]
    fn every_location_comes_from_its_variable() {
        let paths = paths(&[
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ("XDG_CACHE_HOME", "/var/cache/me"),
            ("XDG_CONFIG_HOME", "/etc/me"),
            ("HOME", "/home/me"),
        ]);
        assert_eq!(paths.runtime_dir, Some(PathBuf::from("/run/user/1000")));
        assert_eq!(paths.cache_dir, Some(PathBuf::from("/var/cache/me")));
        assert_eq!(paths.config_dir, Some(PathBuf::from("/etc/me")));
        assert_eq!(paths.home_dir, Some(PathBuf::from("/home/me")));
    }

    #[test]
    fn the_cache_and_config_dirs_fall_back_to_home() {
        let paths = paths(&[("HOME", "/home/me")]);
        assert_eq!(paths.cache_dir, Some(PathBuf::from("/home/me/.cache")));
        assert_eq!(paths.config_dir, Some(PathBuf::from("/home/me/.config")));
        assert_eq!(paths.runtime_dir, None);
    }

    #[test]
    fn empty_and_relative_values_count_as_unset() {
        let resolved = paths(&[
            ("XDG_RUNTIME_DIR", ""),
            ("XDG_CACHE_HOME", "cache"),
            ("HOME", "/home/me"),
        ]);
        assert_eq!(resolved.runtime_dir, None);
        assert_eq!(resolved.cache_dir, Some(PathBuf::from("/home/me/.cache")));

        assert_eq!(paths(&[("HOME", "home/me")]), Paths::default());
        assert_eq!(paths(&[("HOME", "")]), Paths::default());
    }

    #[test]
    fn an_empty_environment_has_no_locations() {
        assert_eq!(paths(&[]), Paths::default());
    }
}
