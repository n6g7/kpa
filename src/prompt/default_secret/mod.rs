//! The password prompt kpa asks with when `password_prompt` is unset: a
//! program every machine of the OS has or is expected to have, so an
//! unconfigured kpa can unlock. The program is the OS's (`linux.rs`,
//! `macos.rs`); both read the message from `KPA_PROMPT_MESSAGE`, so nothing
//! of the question is on a command line.

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;

/// The argv of the built-in password prompt.
pub fn default_password_prompt() -> Vec<String> {
    imp::argv()
}
