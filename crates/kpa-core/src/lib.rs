//! What kpa's Linux and macOS daemon and its Android app both serve from.
//!
//! `databases` reads the KeePass files, and `otp`, `passkeys`, `logins` and
//! `password_cache` answer from what it holds. Below them sit `web_origin`,
//! `lock_cause`, `stack_wipe`, `host_name`, `clock`, `cache_file`, `cancel`
//! and `log`. Nothing here knows of a socket, a prompt or a screen: the
//! crates above decide how to ask the user and hand this one the answer.
//! `docs/module-structure.md` says which subsystem uses which.

pub mod cache_file;
pub mod cancel;
pub mod clock;
pub mod databases;
pub mod host_name;
pub mod lock_cause;
pub mod log;
pub mod logins;
pub mod otp;
pub mod passkeys;
pub mod password_cache;
pub mod stack_wipe;
pub mod web_origin;
