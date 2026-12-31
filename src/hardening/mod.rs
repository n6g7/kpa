//! What every kpa process does about its own memory before anything else.
//! Both binaries, `kpa` and `kpa-browser-host`, make this call first.
//!
//! What it does for a process is the OS's: the Linux side is in `linux.rs`.
//!
//! Depends on nothing else in kpa.

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;

/// Keeps this process's memory out of core files and away from other
/// processes of the same user, before anything secret is loaded. What a
/// crash leaves behind then holds no decrypted database.
pub fn forbid_core_dumps() -> std::io::Result<()> {
    imp::forbid_core_dumps()
}
