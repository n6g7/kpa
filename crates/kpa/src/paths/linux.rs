//! Linux: the XDG Base Directory locations, under `$HOME` where one isn't
//! set. A variable that is empty or holds a relative path counts as unset,
//! as the specification says for its own.

use std::ffi::OsString;

use super::{Paths, absolute};

/// The longest socket path `bind` takes: `sun_path` is 108 bytes, one of
/// them the terminating NUL.
pub(super) const MAX_SOCKET_PATH_LEN: usize = 107;

/// Every location, read through `var`: `$XDG_RUNTIME_DIR`, `$XDG_CACHE_HOME`
/// or `$HOME/.cache`, `$XDG_CONFIG_HOME` or `$HOME/.config`, and `$HOME`.
/// `var` is a parameter so tests don't read or change the process's own
/// environment.
pub(super) fn paths(var: impl Fn(&str) -> Option<OsString>) -> Paths {
    let dir = |name| absolute(var(name));
    let home = dir("HOME");
    Paths {
        runtime_dir: dir("XDG_RUNTIME_DIR"),
        cache_dir: dir("XDG_CACHE_HOME").or_else(|| home.as_ref().map(|home| home.join(".cache"))),
        config_dir: dir("XDG_CONFIG_HOME")
            .or_else(|| home.as_ref().map(|home| home.join(".config"))),
        home_dir: home,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::super::Paths;
    use super::paths as from_vars;

    fn paths(vars: &[(&str, &str)]) -> Paths {
        let vars: HashMap<&str, OsString> = vars
            .iter()
            .map(|(name, value)| (*name, OsString::from(value)))
            .collect();
        from_vars(|name| vars.get(name).cloned())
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
