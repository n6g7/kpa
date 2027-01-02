//! What the CLI writes to a terminal. Everything printed on stdout or stderr
//! goes through `escape_for_terminal`, because the text it carries (entry
//! titles, usernames, group names, and any input echoed back in an error)
//! comes from the database or the user and must not be able to drive the
//! terminal. [`Table`] lays such text out in columns.
//!
//! Knows nothing of the protocol or of any subsystem: text in, text out.

mod escape;
mod paint;
mod table;

pub use escape::{escape_for_terminal, escape_one_line, quoted, shown_host, shown_user};
pub use paint::Paint;
pub use table::{MAX_CELL_LEN, Table, render_columns};

/// Prints `text` to stdout with no trailing newline added, escaped.
pub fn print_escaped(text: &str) {
    print!("{}", escape_for_terminal(text));
}

/// Prints `text` to stdout as it is, with no trailing newline added. For text
/// built with [`Paint`] and [`Table`]: every piece of untrusted text in it is
/// already escaped, and the only escape sequences left are the colours.
pub fn print_styled(text: &str) {
    print!("{text}");
}

/// Prints `error: <message>` to stderr, with the message escaped.
pub fn report_error(message: impl std::fmt::Display) {
    eprintln!("error: {}", escape_for_terminal(&message.to_string()));
}
