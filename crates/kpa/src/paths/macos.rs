//! macOS: sockets under `~/Library/Application Support`, caches under
//! `~/Library/Caches`, and the config where it is on Linux, under
//! `$XDG_CONFIG_HOME` or `~/.config`. Nothing but the home directory (and
//! the config's own variable) names a place, so the daemon, a browser's host
//! and a shell's CLI, each with an environment of its own, compute the same
//! socket path. A variable that is empty or holds a relative path counts as
//! unset.

use std::ffi::OsString;

use super::{Paths, absolute};

/// The longest socket path `bind` takes: `sun_path` is 104 bytes, one of
/// them the terminating NUL.
pub(super) const MAX_SOCKET_PATH_LEN: usize = 103;

/// Every location, read through `var`: `$HOME`, and `$XDG_CONFIG_HOME` or
/// `$HOME/.config`. `var` is a parameter so tests don't read or change the
/// process's own environment.
pub(super) fn paths(var: impl Fn(&str) -> Option<OsString>) -> Paths {
    let home = absolute(var("HOME"));
    Paths {
        runtime_dir: home
            .as_ref()
            .map(|home| home.join("Library/Application Support")),
        cache_dir: home.as_ref().map(|home| home.join("Library/Caches")),
        config_dir: absolute(var("XDG_CONFIG_HOME"))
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
    fn sockets_and_caches_are_under_the_home_library() {
        let paths = paths(&[("HOME", "/Users/me")]);
        assert_eq!(
            paths.runtime_dir,
            Some(PathBuf::from("/Users/me/Library/Application Support"))
        );
        assert_eq!(
            paths.cache_dir,
            Some(PathBuf::from("/Users/me/Library/Caches"))
        );
        assert_eq!(paths.config_dir, Some(PathBuf::from("/Users/me/.config")));
        assert_eq!(paths.home_dir, Some(PathBuf::from("/Users/me")));
    }

    #[test]
    fn no_xdg_variable_but_the_configs_moves_a_location() {
        let paths = paths(&[
            ("HOME", "/Users/me"),
            ("XDG_RUNTIME_DIR", "/run/me"),
            ("XDG_CACHE_HOME", "/var/cache/me"),
            ("XDG_CONFIG_HOME", "/etc/me"),
        ]);
        assert_eq!(
            paths.runtime_dir,
            Some(PathBuf::from("/Users/me/Library/Application Support"))
        );
        assert_eq!(
            paths.cache_dir,
            Some(PathBuf::from("/Users/me/Library/Caches"))
        );
        assert_eq!(paths.config_dir, Some(PathBuf::from("/etc/me")));
    }

    #[test]
    fn an_unusable_home_leaves_every_location_unset() {
        assert_eq!(paths(&[]), Paths::default());
        assert_eq!(paths(&[("HOME", "")]), Paths::default());
        assert_eq!(paths(&[("HOME", "me")]), Paths::default());
    }
}
