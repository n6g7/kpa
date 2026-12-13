//! Where kpa's sockets and caches live on this machine.
//! [`Paths::from_env`] reads them once, at startup, and the code that needs
//! one is handed the `Paths` it resolved; a test builds its own `Paths`
//! rather than depending on this process's environment. Where the OS keeps
//! each one is in `linux.rs`. One lookup stays with its own subsystem,
//! outside this module's empty-or-relative rule: `wayland` reads
//! `$XDG_RUNTIME_DIR` for the compositor's socket. `config` finds the config file under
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

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;

/// The per-user locations kpa uses. Each is `None` when the OS doesn't say
/// where it is; whoever needs one decides whether that's an error. A value
/// that is empty or a relative path counts as unset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Paths {
    /// The per-user runtime directory, for sockets.
    pub runtime_dir: Option<PathBuf>,
    /// The per-user cache directory.
    pub cache_dir: Option<PathBuf>,
    /// The user's home directory.
    pub home_dir: Option<PathBuf>,
    /// The per-user configuration directory, where browsers keep theirs.
    pub config_dir: Option<PathBuf>,
}

impl Paths {
    /// Every location, read from this process's environment.
    pub fn from_env() -> Paths {
        imp::paths(|name| std::env::var_os(name))
    }
}

/// `value` as a path, if it is an absolute one. Empty and relative values
/// are `None`.
fn absolute(value: Option<OsString>) -> Option<PathBuf> {
    value.map(PathBuf::from).filter(|path| path.is_absolute())
}
