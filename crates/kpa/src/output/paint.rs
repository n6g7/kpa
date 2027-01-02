//! Colour for text on a terminal. [`Paint`] wraps a piece of untrusted text
//! in colour codes, escaping it first, so the only escape sequences in what
//! it builds are the ones it adds itself.

use std::ffi::OsStr;
use std::io::IsTerminal as _;

use super::escape_one_line;

/// Longest escaped piece of text.
const MAX_TEXT_LEN: usize = 128;

/// Colours text, or leaves it plain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Paint {
    colour: bool,
}

impl Paint {
    /// Colour for stdout where it is a terminal that can show it. A
    /// non-empty `NO_COLOR` turns it off (https://no-color.org), and
    /// `TERM=dumb` can't show it.
    pub fn for_stdout() -> Paint {
        Paint {
            colour: wants_colour(
                std::io::stdout().is_terminal(),
                std::env::var_os("NO_COLOR").as_deref(),
                std::env::var_os("TERM").as_deref(),
            ),
        }
    }

    pub fn plain() -> Paint {
        Paint { colour: false }
    }

    pub fn colour() -> Paint {
        Paint { colour: true }
    }

    pub fn bold(self, text: &str) -> String {
        self.wrap("1", text)
    }

    pub fn dim(self, text: &str) -> String {
        self.wrap("2", text)
    }

    pub fn green(self, text: &str) -> String {
        self.wrap("32", text)
    }

    pub fn yellow(self, text: &str) -> String {
        self.wrap("33", text)
    }

    /// `text` escaped for one line (`escape_one_line`), in the style `code`.
    fn wrap(self, code: &str, text: &str) -> String {
        let text = escape_one_line(text, MAX_TEXT_LEN);
        if self.colour {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text
        }
    }
}

fn wants_colour(is_terminal: bool, no_colour: Option<&OsStr>, term: Option<&OsStr>) -> bool {
    is_terminal && no_colour.is_none_or(|v| v.is_empty()) && term.is_some_and(|t| t != "dumb")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_paint_adds_nothing() {
        assert_eq!(Paint::plain().green("ok"), "ok");
    }

    #[test]
    fn colour_paint_wraps_and_resets() {
        assert_eq!(Paint::colour().green("ok"), "\x1b[32mok\x1b[0m");
        assert_eq!(Paint::colour().bold("ok"), "\x1b[1mok\x1b[0m");
    }

    /// Text that carries its own escape sequence can't change the colour,
    /// move the cursor or end the line.
    #[test]
    fn text_cannot_bring_its_own_escape_sequences() {
        let painted = Paint::colour().green("a\x1b[31mb\nc\u{9b}d");
        assert_eq!(painted, "\x1b[32ma\\u001b[31mb\\u000ac\\u009bd\x1b[0m");
    }

    #[test]
    fn colour_only_on_a_terminal_that_can_show_it() {
        let xterm = Some(OsStr::new("xterm-256color"));
        assert!(wants_colour(true, None, xterm));
        assert!(wants_colour(true, Some(OsStr::new("")), xterm));
        assert!(!wants_colour(false, None, xterm));
        assert!(!wants_colour(true, Some(OsStr::new("1")), xterm));
        assert!(!wants_colour(true, None, Some(OsStr::new("dumb"))));
        assert!(!wants_colour(true, None, None));
    }
}
