//! Entry text as the system's dropdown and the request screen show it
//! (G-10): an entry chooses its title and username, and they must not bend
//! the line they are drawn in.

// The desktop's `kpa::output::escape` does the same for its own lines, with its
// own list of characters; `kpa-android` can't use it, and the two lists change
// together.

/// The longest title or username shown, in characters.
const MAX_SHOWN: usize = 48;

/// `text` with every control character, line or paragraph separator,
/// zero-width character and bidirectional control replaced by U+FFFD, cut to
/// [`MAX_SHOWN`] characters with an ellipsis where it was cut.
pub fn shown(text: &str) -> String {
    let mut out: String = text
        .chars()
        .take(MAX_SHOWN)
        .map(|c| if bends_text(c) { '\u{FFFD}' } else { c })
        .collect();
    if text.chars().nth(MAX_SHOWN).is_some() {
        out.push('…');
    }
    out
}

fn bends_text(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_shown_as_it_is() {
        assert_eq!(shown("Bank — Zoë 銀行"), "Bank — Zoë 銀行");
    }

    #[test]
    fn what_bends_a_line_is_replaced() {
        assert_eq!(
            shown("a\nb\r\tc\u{0}"),
            "a\u{FFFD}b\u{FFFD}\u{FFFD}c\u{FFFD}"
        );
        assert_eq!(shown("\u{202E}evil\u{2066}"), "\u{FFFD}evil\u{FFFD}");
        assert_eq!(
            shown("a\u{2028}b\u{200B}c\u{FEFF}"),
            "a\u{FFFD}b\u{FFFD}c\u{FFFD}"
        );
    }

    #[test]
    fn a_long_text_is_cut_on_a_character() {
        let long = "é".repeat(MAX_SHOWN + 10);
        let cut = shown(&long);
        assert_eq!(cut.chars().count(), MAX_SHOWN + 1);
        assert!(cut.ends_with('…'));
        let exact = "x".repeat(MAX_SHOWN);
        assert_eq!(shown(&exact), exact);
    }
}
