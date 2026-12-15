//! The password prompt kpa asks with when `password_prompt` is unset, as an
//! argv. The OS decides whether it has one (`linux.rs`, `macos.rs`): `None`
//! is no default, and the config requires one then. A built-in program
//! reads the message from `KPA_PROMPT_MESSAGE`, so nothing of the question is
//! on a command line.

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;

/// The argv of the built-in password prompt, `None` where the OS has none.
pub fn default_password_prompt() -> Option<Vec<String>> {
    imp::argv()
}
