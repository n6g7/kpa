//! Library half of the `kpa` crate: `kpa serve`, the CLI and the browser
//! host, over `kpa-core`.
//!
//! Split out from `main.rs` purely so integration tests under `tests/` can
//! `use kpa::...` — a binary-only crate has nothing for them to link
//! against. `main.rs` uses these same modules for the actual CLI.

pub mod authn;
pub mod authz;
pub mod clipboard;
pub mod config;
pub mod daemon;
pub mod display_session;
pub mod frontends;
pub mod hardening;
pub mod icons;
#[cfg(target_os = "macos")]
pub mod main_thread;
pub mod notify;
pub mod output;
pub mod password_unlock;
pub mod paths;
mod prompt;
pub mod socket;
mod spawn_gate;
pub mod ssh;
pub mod transport;

/// The crate version alone (e.g. `0.1.0`) when built from an exact release
/// tag, `{crate_version}+{short hash}` otherwise. Set by `build.rs`.
pub const VERSION: &str = env!("KPA_VERSION");
