//! Escaping text from the database or the user for a terminal
//! (`docs/threat-model.md` T-13), and the rules for writing text that a
//! requester or a database chose into a sentence a person reads (T-25).

use std::fmt::Write as _;

/// Escapes the characters a terminal could act on, as `\uXXXX`. Every byte
/// the CLI writes to a terminal goes through here: the daemon's JSON line,
/// and any error text that can echo input or database content.
///
/// Escaped: C0 controls other than tab and newline, DEL, the C1 controls,
/// ALM, the zero-width and bidi format characters, the line and paragraph
/// separators, and the word joiner and invisible-operator range.
///
/// Every escaped character is in the BMP, so `\uXXXX` is valid JSON inside a
/// string. A serialized line therefore still parses to the same values, and
/// `\` and ASCII are never touched, so serde's own escapes pass through as
/// they are. Tab and newline are kept because they are layout, not control.
pub fn escape_for_terminal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if needs_terminal_escape(c) {
            let _ = write!(out, "\\u{:04x}", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

fn needs_terminal_escape(c: char) -> bool {
    matches!(
        c,
        '\0'..='\u{8}'
            | '\u{b}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{61c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
    )
}

/// `text` escaped for a one-line display of untrusted text, at most
/// `max_len` bytes: what [`escape_for_terminal`] escapes, plus tab and
/// newline, which it keeps for terminal output but which would break a
/// line here. The cap falls between whole characters and whole escapes,
/// never inside one. Used for a prompt's message and an SSH identity's
/// comment.
pub fn escape_one_line(text: &str, max_len: usize) -> String {
    let mut line = String::with_capacity(text.len().min(max_len));
    let mut piece = String::new();
    let mut utf8 = [0u8; 4];
    for c in text.chars() {
        piece.clear();
        if needs_terminal_escape(c) || matches!(c, '\t' | '\n') {
            let _ = write!(piece, "\\u{:04x}", c as u32);
        } else {
            piece.push_str(c.encode_utf8(&mut utf8));
        }
        if line.len() + piece.len() > max_len {
            break;
        }
        line.push_str(&piece);
    }
    line
}

/// `text` to write between a pair of quotes in a sentence, at most `max_len`
/// bytes of it: escaped as [`escape_one_line`] does, with a `"` written as `\"`
/// and a `\` as `\\`, so the text can't end its own quotation, nor make the
/// closing quote look escaped, and carry on the sentence. It works from the
/// raw text, not from what [`escape_one_line`] made of it, where a `\` of the
/// text and the one that begins a `\uXXXX` escape can't be told apart. The cut
/// falls between whole characters and whole escapes, after quoting.
pub fn quoted(text: &str, max_len: usize) -> String {
    cut(text, max_len, |c| match c {
        '"' => "\\\"".to_string(),
        '\\' => "\\\\".to_string(),
        c => escape_one_line(c.encode_utf8(&mut [0; 4]), "\\u0000".len()),
    })
}

/// A login's user for a sentence, at most `max_len` bytes of it, with no
/// quotes: a character a user name is made of (an ASCII letter or digit, `.`,
/// `_` or `-`) as it is, and every other one as a `\uXXXX` escape. So no
/// word break, host or punctuation of the requester's survives to carry on
/// the sentence, and a plain user reads as it is.
pub fn shown_user(text: &str, max_len: usize) -> String {
    escaped_outside(text, max_len, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
    })
}

/// A host's name for a sentence, at most `max_len` bytes of it: a character a
/// host name or address is made of (an ASCII letter or digit, `.`, `-`, `_`,
/// `:`, `[` or `]`) as it is, and every other one as a `\uXXXX` escape, one
/// per UTF-16 unit. A name a certificate's principal gave a host is text its
/// issuer chose, so no word break, quote or punctuation of it survives to
/// carry on the sentence, and a real host name reads as it is.
pub fn shown_host(text: &str, max_len: usize) -> String {
    escaped_outside(text, max_len, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']')
    })
}

/// `text` with every character `plain` refuses written as `\uXXXX`, one per
/// UTF-16 unit, at most `max_len` bytes of it.
fn escaped_outside(text: &str, max_len: usize, plain: impl Fn(char) -> bool) -> String {
    cut(text, max_len, |c| {
        if plain(c) {
            c.to_string()
        } else {
            c.encode_utf16(&mut [0; 2])
                .iter()
                .map(|unit| format!("\\u{unit:04x}"))
                .collect()
        }
    })
}

/// What `piece` makes of each character of `text`, put together, at most
/// `max_len` bytes of it. The cut falls between the pieces of whole
/// characters, so it never splits an escape, and it counts what is shown, so
/// quoting or escaping can't push the rest of a sentence out.
fn cut(text: &str, max_len: usize, piece: impl Fn(char) -> String) -> String {
    let mut shown = String::new();
    for c in text.chars() {
        let piece = piece(c);
        if shown.len() + piece.len() > max_len {
            break;
        }
        shown.push_str(&piece);
    }
    shown
}

#[cfg(test)]
mod tests {
    use super::{escape_for_terminal, quoted, shown_host, shown_user};
    use crate::frontends::control::proto::{ListResponse, Response, WireEntry};

    /// The characters `escape_for_terminal` must never let through, written
    /// out as ranges independently of the function's own table.
    const HOSTILE: &[(char, char)] = &[
        ('\u{0}', '\u{8}'),
        ('\u{b}', '\u{1f}'),
        ('\u{7f}', '\u{9f}'),
        ('\u{61c}', '\u{61c}'),
        ('\u{200b}', '\u{200f}'),
        ('\u{2028}', '\u{202e}'),
        ('\u{2060}', '\u{2069}'),
        ('\u{feff}', '\u{feff}'),
        ('\u{fff9}', '\u{fffb}'),
    ];

    fn is_hostile(c: char) -> bool {
        HOSTILE.iter().any(|&(lo, hi)| (lo..=hi).contains(&c))
    }

    #[test]
    fn every_hostile_character_is_escaped_as_a_json_escape() {
        for &(lo, hi) in HOSTILE {
            for c in lo..=hi {
                let out = escape_for_terminal(&c.to_string());
                assert_eq!(
                    out,
                    format!("\\u{:04x}", c as u32),
                    "for U+{:04X}",
                    c as u32
                );
            }
        }
    }

    #[test]
    fn tab_newline_and_ordinary_text_pass_through() {
        let text = "a\tb\nc \\\" é 漢 😀 \u{a0} \u{7e}";
        assert_eq!(escape_for_terminal(text), text);
    }

    /// A `list` line whose title is full of hostile characters. What reaches
    /// the terminal has none of them, and the JSON decodes to the title the
    /// database holds.
    #[test]
    fn a_listed_title_comes_out_escaped_and_still_decodes() {
        let title = "\u{9b}c\u{9d}0;t\u{9c}\u{202e}x\u{7f}\u{2028}";
        let response = Response::List(Ok(ListResponse {
            entries: vec![WireEntry {
                db: "personal".to_string(),
                uuid: uuid::Uuid::nil(),
                title: Some(title.to_string()),
                username: Some("alice\u{2067}".to_string()),
                url: None,
                group: "Web\u{9b}".to_string(),
                fields: Vec::new(),
                icon: None,
            }],
        }));
        let line = format!(
            "{}\n",
            serde_json::to_string(&response).expect("serializes")
        );

        let printed = escape_for_terminal(&line);

        let body = printed
            .strip_suffix('\n')
            .expect("the line ends in a newline");
        assert!(
            !body.chars().any(is_hostile),
            "a hostile character reached the output: {printed:?}"
        );
        assert!(!body.contains('\n'));

        let decoded: serde_json::Value = serde_json::from_str(&printed).expect("still valid JSON");
        let entry = &decoded["entries"][0];
        assert_eq!(entry["title"], title);
        assert_eq!(entry["username"], "alice\u{2067}");
        assert_eq!(entry["group"], "Web\u{9b}");
    }

    /// A user made of the characters a user name uses is shown as it is, and
    /// every other character as a `\uXXXX` escape per UTF-16 unit, so no word
    /// break, `@`, quote or `?` of it survives.
    #[test]
    fn a_user_is_bare_when_plain_and_escaped_otherwise() {
        for (user, shown) in [
            ("git", "git"),
            ("alice.b_c-9", "alice.b_c-9"),
            ("root@prod.example", "root\\u0040prod.example"),
            ("root on x", "root\\u0020on\\u0020x"),
            ("a\"b\\c?", "a\\u0022b\\u005cc\\u003f"),
            ("caf\u{e9}", "caf\\u00e9"),
            ("\u{1f600}", "\\ud83d\\ude00"),
        ] {
            assert_eq!(shown_user(user, usize::MAX), shown, "{user:?}");
        }
    }

    /// The cut counts what is shown and falls between whole escapes.
    #[test]
    fn a_user_is_cut_between_whole_escapes() {
        assert_eq!(shown_user("ab cd", 7), "ab");
        assert_eq!(shown_user("ab cd", 8), "ab\\u0020");
        assert_eq!(
            shown_user(&"\u{1f600}".repeat(5), 30),
            "\\ud83d\\ude00".repeat(2)
        );
    }

    /// Quoted text escapes `"` and `\` and keeps the escapes it makes for
    /// control characters, once: a `\` of the text is doubled, a newline is
    /// one `\u000a`.
    #[test]
    fn quoted_text_cannot_end_its_own_quotation() {
        assert_eq!(quoted("f? x", usize::MAX), "f? x");
        assert_eq!(quoted("a\" b\\", usize::MAX), "a\\\" b\\\\");
        assert_eq!(quoted("a\nb\\u000ac", usize::MAX), "a\\u000ab\\\\u000ac");
        assert_eq!(quoted("\"\"\"", 5), "\\\"\\\"");
    }

    /// A host name or address is shown as it is, and every other character
    /// as a `\uXXXX` escape per UTF-16 unit.
    #[test]
    fn a_host_is_bare_when_it_is_a_name_or_an_address() {
        for plain in [
            "github.com",
            "build-box_1.example.org",
            "127.0.0.1",
            "[::1]:2222",
            "[2001:db8::1]",
        ] {
            assert_eq!(shown_host(plain, usize::MAX), plain);
        }
        assert_eq!(
            shown_host("x\" to log in to root@evil.example? #", usize::MAX),
            "x\\u0022\\u0020to\\u0020log\\u0020in\\u0020to\\u0020root\\u0040evil.example\\u003f\\u0020\\u0023"
        );
        assert_eq!(shown_host("h\u{f6}st", usize::MAX), "h\\u00f6st");
        assert_eq!(shown_host("a b c", 8), "a\\u0020b");
    }
}
