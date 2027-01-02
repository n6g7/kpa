//! Library half of the `kpa` crate.
//!
//! Split out from `main.rs` purely so integration tests under `tests/` can
//! `use kpa::...` — a binary-only crate has nothing for them to link
//! against. `main.rs` uses these same modules for the actual CLI.

pub mod authn;
pub mod authz;
mod cache_file;
pub mod cancel;
pub mod clipboard;
pub mod clock;
pub mod config;
pub mod daemon;
pub mod databases;
pub mod display_session;
pub mod frontends;
pub mod hardening;
pub mod host_name;
pub mod icons;
pub mod lock_cause;
pub mod log;
pub mod logins;
#[cfg(target_os = "macos")]
pub mod main_thread;
pub mod notify;
pub mod otp;
pub mod output;
pub mod passkeys;
pub mod password_cache;
pub mod password_unlock;
pub mod paths;
mod prompt;
pub mod socket;
mod spawn_gate;
pub mod ssh;
mod stack_wipe;
pub mod transport;
pub mod web_origin;

/// The crate version alone (e.g. `0.1.0`) when built from an exact release
/// tag, `{crate_version}+{short hash}` otherwise. Set by `build.rs`.
pub const VERSION: &str = env!("KPA_VERSION");
