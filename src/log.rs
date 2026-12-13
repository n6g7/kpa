//! The daemon's log: one line per event on stderr, at one of four levels.
//!
//! Everything the daemon says about itself goes through [`log`], so there is
//! one place to audit for what may reach a log. The rule (`docs/design.md`
//! § Secrets): a line names the operation, the database and the error kind,
//! never what was in a database. No level is exempt, `debug` included: a log
//! outlives the unlocked session that produced it and lands somewhere far
//! less guarded than the socket (`docs/threat-model.md` TB-7).
//!
//! A line to a terminal or file starts with a local-time RFC 3339 timestamp. Under journald
//! there is none: the journal stamps its own, and a second clock here would
//! only disagree with it.
//!
//! The one exception to a line per event is [`intro`], the block the daemon
//! opens its log with: what it serves and how, laid out to be read.

use chrono::{DateTime, FixedOffset, Local, SecondsFormat};
use std::fmt::{self, Write as _};
use std::io::{IsTerminal as _, Write as _};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};

use serde::Deserialize;

/// How much the daemon says. A level shows its own lines and every more
/// severe one's: `warn` shows warnings and errors.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
#[value(rename_all = "lowercase")]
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
    /// The name the config and `--log-level` give it.
    pub fn name(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
        }
    }

    /// Upper case and padded to a common width, so messages line up.
    fn label(self) -> &'static str {
        match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN ",
            Level::Info => "INFO ",
            Level::Debug => "DEBUG",
        }
    }

    /// The SGR colour code for the level's label.
    fn colour(self) -> &'static str {
        match self {
            Level::Error => "1;31",
            Level::Warn => "33",
            Level::Info => "32",
            Level::Debug => "34",
        }
    }

    /// The syslog severity journald reads from a `<N>` line prefix.
    fn priority(self) -> u8 {
        match self {
            Level::Error => 3,
            Level::Warn => 4,
            Level::Info => 6,
            Level::Debug => 7,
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

/// Write one line to stderr. Never panics, unlike `eprintln!`: a closed or
/// broken stderr must not take the daemon down with it. `args` is only
/// formatted when the level is enabled.
pub fn log(level: Level, args: fmt::Arguments<'_>) {
    if !enabled(level) {
        return;
    }
    let line = format_line(level, style(), Local::now().fixed_offset(), args);
    let _ = std::io::stderr().lock().write_all(line.as_bytes());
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

impl Status {
    /// The SGR colour code of a value: green and yellow, which every terminal
    /// theme draws to be read on its own background.
    fn colour(self) -> Option<&'static str> {
        match self {
            Status::Plain => None,
            Status::On => Some("32"),
            Status::Off => Some("33"),
        }
    }
}

/// Write what a log opens with, at `info`: a line that says `heading`, then
/// one row per fact, its label right-aligned so the values line up. Every line
/// is an ordinary `info` one, with the prefix of any other, and all share one
/// timestamp. On a terminal a value is coloured by its [`Status`]. Written in
/// one piece, so nothing else lands inside it. What a row says follows the
/// rule for every line: names and kinds, never what a database holds.
pub fn intro(heading: &str, rows: &[(&str, &str, Status)]) {
    if !enabled(Level::Info) {
        return;
    }
    let block = format_intro(style(), Local::now().fixed_offset(), heading, rows);
    let _ = std::io::stderr().lock().write_all(block.as_bytes());
}

/// The lines [`intro`] writes. Control characters in any piece are escaped, as
/// in a line, so a value cannot start another line.
fn format_intro(
    style: Style,
    now: DateTime<FixedOffset>,
    heading: &str,
    rows: &[(&str, &str, Status)],
) -> String {
    let width = rows
        .iter()
        .map(|(label, _, _)| label.chars().count())
        .max()
        .unwrap_or(0);
    let mut block = format_line(Level::Info, style, now, format_args!("{heading}"));
    for (label, value, status) in rows {
        block.push_str(&prefix(Level::Info, style, now));
        let pad = width - label.chars().count();
        block.push_str(&" ".repeat(pad + 2));
        push_escaped(&mut block, label);
        block.push_str(": ");
        match status.colour().filter(|_| style == Style::Colour) {
            Some(colour) => {
                let _ = write!(block, "\x1b[{colour}m");
                push_escaped(&mut block, value);
                block.push_str("\x1b[0m");
            }
            None => push_escaped(&mut block, value),
        }
        block.push('\n');
    }
    block
}

/// Append `text`, control characters escaped.
fn push_escaped(into: &mut String, text: &str) {
    for c in text.chars() {
        if c.is_control() {
            let _ = write!(into, "{}", c.escape_default());
        } else {
            into.push(c);
        }
    }
}

/// How lines are laid out, decided once from where stderr goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    /// `<N>message`: journald reads the priority and adds its own timestamp.
    Journal,
    /// `2026-11-06T09:33:05-08:00 WARN  message`.
    Plain,
    /// `Plain` with the timestamp dimmed and the level coloured.
    Colour,
}

fn style() -> Style {
    static STYLE: OnceLock<Style> = OnceLock::new();
    *STYLE.get_or_init(|| {
        if journal_attached() {
            Style::Journal
        } else if wants_colour(
            std::io::stderr().is_terminal(),
            std::env::var_os("NO_COLOR").as_deref(),
            std::env::var_os("TERM").as_deref(),
        ) {
            Style::Colour
        } else {
            Style::Plain
        }
    })
}

/// Colour only on a terminal that can show it. `NO_COLOR` set to anything
/// non-empty turns it off (https://no-color.org), and `TERM=dumb` can't
/// show it.
fn wants_colour(
    is_terminal: bool,
    no_colour: Option<&std::ffi::OsStr>,
    term: Option<&std::ffi::OsStr>,
) -> bool {
    is_terminal && no_colour.is_none_or(|v| v.is_empty()) && term.is_some_and(|t| t != "dumb")
}

/// One finished line, newline included. The journal style ignores `now`. Control characters in the message
/// are escaped, so a crafted database name in a request cannot start a
/// second line (or, under journald, a second `<N>` priority) or inject
/// terminal escapes.
fn format_line(
    level: Level,
    style: Style,
    now: DateTime<FixedOffset>,
    args: fmt::Arguments<'_>,
) -> String {
    let mut line = prefix(level, style, now);
    let mut message = String::new();
    let _ = message.write_fmt(args);
    push_escaped(&mut line, &message);
    line.push('\n');
    line
}

/// What starts every line: the timestamp and the level, or under journald the
/// priority.
fn prefix(level: Level, style: Style, now: DateTime<FixedOffset>) -> String {
    let stamp = now.to_rfc3339_opts(SecondsFormat::Secs, true);
    match style {
        Style::Journal => format!("<{}>", level.priority()),
        Style::Plain => format!("{} {} ", stamp, level.label()),
        Style::Colour => format!(
            "\x1b[2m{}\x1b[0m \x1b[{}m{}\x1b[0m ",
            stamp,
            level.colour(),
            level.label()
        ),
    }
}

/// Whether stderr is the journal. systemd sets `JOURNAL_STREAM` to the
/// `device:inode` of the stream it connected to a service's stdout and
/// stderr; stderr being that same file is what says lines will be parsed
/// for `<N>` priorities. The variable alone is not enough: it is inherited
/// by children whose stderr has been redirected elsewhere.
fn journal_attached() -> bool {
    static ATTACHED: OnceLock<bool> = OnceLock::new();
    *ATTACHED.get_or_init(|| {
        let Ok(var) = std::env::var("JOURNAL_STREAM") else {
            return false;
        };
        match rustix::fs::fstat(std::io::stderr()) {
            // `st_dev` is narrower than 64 bits on some OSes.
            #[allow(clippy::unnecessary_cast)]
            Ok(stat) => matches_journal_stream(&var, stat.st_dev as u64, stat.st_ino),
            Err(_) => false,
        }
    })
}

fn matches_journal_stream(var: &str, dev: u64, ino: u64) -> bool {
    var.split_once(':')
        .and_then(|(d, i)| Some((d.parse::<u64>().ok()?, i.parse::<u64>().ok()?)))
        == Some((dev, ino))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn epoch() -> DateTime<FixedOffset> {
        DateTime::from_timestamp(0, 0).unwrap().fixed_offset()
    }

    #[test]
    fn plain_lines_carry_a_timestamp_and_the_level() {
        assert_eq!(
            format_line(
                Level::Warn,
                Style::Plain,
                epoch(),
                format_args!("unlock failed")
            ),
            "1970-01-01T00:00:00Z WARN  unlock failed\n"
        );
    }

    #[test]
    fn colour_lines_dim_the_timestamp_and_colour_the_level() {
        assert_eq!(
            format_line(Level::Error, Style::Colour, epoch(), format_args!("x")),
            "\x1b[2m1970-01-01T00:00:00Z\x1b[0m \x1b[1;31mERROR\x1b[0m x\n"
        );
    }

    #[test]
    fn colour_needs_a_capable_terminal_and_no_opt_out() {
        use std::ffi::OsStr;
        let xterm = Some(OsStr::new("xterm-256color"));
        assert!(wants_colour(true, None, xterm));
        assert!(wants_colour(true, Some(OsStr::new("")), xterm));
        assert!(!wants_colour(false, None, xterm));
        assert!(!wants_colour(true, Some(OsStr::new("1")), xterm));
        assert!(!wants_colour(true, None, Some(OsStr::new("dumb"))));
        assert!(!wants_colour(true, None, None));
    }

    #[test]
    fn timestamps_keep_the_local_offset() {
        let now = DateTime::parse_from_rfc3339("2026-11-06T09:33:05.678-08:00").unwrap();
        assert_eq!(
            format_line(Level::Info, Style::Plain, now, format_args!("x")),
            "2026-11-06T09:33:05-08:00 INFO  x\n"
        );
    }

    #[test]
    fn journal_lines_carry_a_syslog_priority() {
        assert_eq!(
            format_line(Level::Error, Style::Journal, epoch(), format_args!("x")),
            "<3>x\n"
        );
        assert_eq!(
            format_line(Level::Warn, Style::Journal, epoch(), format_args!("x")),
            "<4>x\n"
        );
        assert_eq!(
            format_line(Level::Info, Style::Journal, epoch(), format_args!("x")),
            "<6>x\n"
        );
        assert_eq!(
            format_line(Level::Debug, Style::Journal, epoch(), format_args!("x")),
            "<7>x\n"
        );
    }

    #[test]
    fn control_characters_cannot_start_another_line() {
        let line = format_line(
            Level::Info,
            Style::Journal,
            epoch(),
            format_args!("a\n<3>b\r\x1b[2J"),
        );
        assert_eq!(line.matches('\n').count(), 1, "{line:?}");
        assert!(line.ends_with('\n'));
        assert!(!line.contains('\x1b'));
    }

    const ROWS: [(&str, &str, Status); 3] = [
        ("Version", "kpa 1.2.3", Status::Plain),
        ("Control socket", "/run/example/kpa/sock", Status::On),
        ("SSH agent", "off: no database serves SSH keys", Status::Off),
    ];

    #[test]
    fn an_intro_is_info_lines_with_the_usual_prefix_and_the_labels_aligned_to_the_right() {
        assert_eq!(
            format_intro(Style::Plain, epoch(), "kpa starting up", &ROWS),
            "1970-01-01T00:00:00Z INFO  kpa starting up\n\
             1970-01-01T00:00:00Z INFO           Version: kpa 1.2.3\n\
             1970-01-01T00:00:00Z INFO    Control socket: /run/example/kpa/sock\n\
             1970-01-01T00:00:00Z INFO         SSH agent: off: no database serves SSH keys\n"
        );
    }

    #[test]
    fn an_intro_under_journald_is_info_lines_with_the_same_indent() {
        assert_eq!(
            format_intro(Style::Journal, epoch(), "kpa starting up", &ROWS),
            "<6>kpa starting up\n\
             <6>         Version: kpa 1.2.3\n\
             <6>  Control socket: /run/example/kpa/sock\n\
             <6>       SSH agent: off: no database serves SSH keys\n"
        );
    }

    /// Only on a terminal that can show it, and only the value, by its
    /// status: green for what is served, yellow for what is off. The prefix
    /// is any line's, a dim timestamp and a coloured level.
    #[test]
    fn an_intro_on_a_terminal_colours_the_values_by_status() {
        let block = format_intro(Style::Colour, epoch(), "kpa starting up", &ROWS);
        let lines: Vec<&str> = block.lines().collect();
        let prefix = "\x1b[2m1970-01-01T00:00:00Z\x1b[0m \x1b[32mINFO \x1b[0m ";
        assert_eq!(lines[0], format!("{prefix}kpa starting up"));
        assert_eq!(lines[1], format!("{prefix}         Version: kpa 1.2.3"));
        assert_eq!(
            lines[2],
            format!("{prefix}  Control socket: \x1b[32m/run/example/kpa/sock\x1b[0m")
        );
        assert_eq!(
            lines[3],
            format!("{prefix}       SSH agent: \x1b[33moff: no database serves SSH keys\x1b[0m")
        );
    }

    #[test]
    fn an_intro_value_cannot_start_another_line() {
        let rows = [("Path", "/a\n<3>b\x1b[2J", Status::On)];
        let block = format_intro(Style::Journal, epoch(), "h", &rows);
        assert_eq!(block.lines().count(), 2, "{block:?}");
        assert!(!block.contains('\x1b'));
    }

    #[test]
    fn more_verbose_levels_are_ordered_after_less_verbose_ones() {
        assert!(Level::Error < Level::Warn);
        assert!(Level::Warn < Level::Info);
        assert!(Level::Info < Level::Debug);
    }

    #[test]
    fn journal_stream_must_match_stderr_exactly() {
        assert!(matches_journal_stream("12:345", 12, 345));
        assert!(!matches_journal_stream("12:346", 12, 345));
        assert!(!matches_journal_stream("13:345", 12, 345));
        assert!(!matches_journal_stream("12", 12, 345));
        assert!(!matches_journal_stream("a:b", 12, 345));
    }
}
