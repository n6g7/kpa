//! The log: one line per event, at one of four levels.
//!
//! Everything kpa says about itself goes through [`log`], so there is one
//! place to audit for what may reach a log. The rule (`docs/design.md`
//! § Secrets): a line names the operation, the database and the error kind,
//! never what was in a database. No level is exempt, `debug` included: a log
//! outlives the unlock that produced it and lands somewhere far less guarded
//! than the socket (`docs/threat-model.md` TB-7).
//!
//! Where the lines go is the OS's (`docs/portability.md`): stderr on Linux
//! and macOS, in `stderr.rs`, and logcat on Android, in `android.rs`. Each
//! escapes control characters in what it writes, so a crafted database name
//! cannot start a second line.
//!
//! The one exception to a line per event is [`intro`], the block the daemon
//! opens its log with: what it serves and how, laid out to be read.

use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU8, Ordering};

use serde::Deserialize;

#[cfg(target_os = "android")]
#[path = "android.rs"]
mod imp;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "stderr.rs"]
mod imp;

/// How much is said. A level shows its own lines and every more
/// severe one's: `warn` shows warnings and errors.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Something the daemon needed to do failed and it cannot recover.
    Error,
    /// Something failed or was refused, and the daemon carried on.
    Warn,
    /// A change in what the daemon is holding: unlock, lock, copy.
    #[default]
    Info,
    /// Why the daemon did what it did: prompts, bus state, clipboard offers.
    Debug,
}

impl Level {
    /// The names [`name`](Level::name) gives, most severe first.
    pub const NAMES: [&'static str; 4] = ["error", "warn", "info", "debug"];

    /// The name the config and `--log-level` give it.
    pub fn name(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
        }
    }
}

impl FromStr for Level {
    type Err = String;

    fn from_str(name: &str) -> Result<Level, String> {
        match name {
            "error" => Ok(Level::Error),
            "warn" => Ok(Level::Warn),
            "info" => Ok(Level::Info),
            "debug" => Ok(Level::Debug),
            _ => Err(format!("{name:?} is not a log level")),
        }
    }
}

static MAX_LEVEL: AtomicU8 = AtomicU8::new(Level::Info as u8);

/// Set the most verbose level that gets logged. Called once, after the
/// config is read; until then the level is `info`.
pub fn set_level(level: Level) {
    MAX_LEVEL.store(level as u8, Ordering::Relaxed);
}

fn enabled(level: Level) -> bool {
    level as u8 <= MAX_LEVEL.load(Ordering::Relaxed)
}

pub fn error(args: fmt::Arguments<'_>) {
    log(Level::Error, args);
}

pub fn warn(args: fmt::Arguments<'_>) {
    log(Level::Warn, args);
}

pub fn info(args: fmt::Arguments<'_>) {
    log(Level::Info, args);
}

pub fn debug(args: fmt::Arguments<'_>) {
    log(Level::Debug, args);
}

/// Write one line. Never panics, unlike `eprintln!`: a closed or broken
/// stderr must not take the daemon down with it. `args` is only formatted
/// when the level is enabled.
pub fn log(level: Level, args: fmt::Arguments<'_>) {
    if enabled(level) {
        imp::write_line(level, args);
    }
}

/// What a row of [`intro`] says about its value: whether something is served,
/// shown in colour on a terminal that has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// A fact that is neither: the version, the log level.
    Plain,
    /// Something kpa serves.
    On,
    /// Something kpa does not serve; the value says why.
    Off,
}

/// Write what a log opens with, at `info`: a line that says `heading`, then
/// one row per fact, its label right-aligned so the values line up. Every line
/// is an ordinary `info` one, with the prefix of any other, and all share one
/// timestamp. On a terminal a value is coloured by its [`Status`]. Written in
/// one piece (on Android, one entry per row), so nothing else lands inside it. What a row says follows the
/// rule for every line: names and kinds, never what a database holds.
pub fn intro(heading: &str, rows: &[(&str, &str, Status)]) {
    if enabled(Level::Info) {
        imp::write_intro(heading, rows);
    }
}

/// Append `text`, control characters escaped.
fn push_escaped(into: &mut String, text: &str) {
    use std::fmt::Write as _;
    for c in text.chars() {
        if c.is_control() {
            let _ = write!(into, "{}", c.escape_default());
        } else {
            into.push(c);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn more_verbose_levels_are_ordered_after_less_verbose_ones() {
        assert!(Level::Error < Level::Warn);
        assert!(Level::Warn < Level::Info);
        assert!(Level::Info < Level::Debug);
    }

    #[test]
    fn a_level_is_read_back_from_its_name() {
        for name in Level::NAMES {
            assert_eq!(name.parse::<Level>().unwrap().name(), name);
        }
        assert!("loud".parse::<Level>().is_err());
    }
}
