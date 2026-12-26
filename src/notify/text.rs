//! The text of a notification, made safe once more. A front end passes plain
//! text it has escaped piece by piece, as its prompts do; whatever it left,
//! the notification doesn't carry a control, bidi or zero-width character, a
//! tab or a newline.

use super::Notice;
use crate::output::escape_one_line;

/// The longest headline kept.
const MAX_HEADLINE_LEN: usize = 64;
/// The longest detail kept: more than a confirm prompt's message
/// (`prompt::MAX_PROMPT_MESSAGE_LEN`), which an SSH detail is made from, plus
/// the requester's name.
const MAX_DETAIL_LEN: usize = 512;

/// The headline and the detail of `notice` as they are posted. With the
/// screen `locked` the detail is empty, so no vault fact leaves kpa.
pub(super) fn render(notice: &Notice, locked: bool) -> (String, String) {
    let headline = escape_one_line(&notice.headline, MAX_HEADLINE_LEN);
    let detail = if locked {
        String::new()
    } else {
        escape_one_line(&notice.detail, MAX_DETAIL_LEN)
    };
    (headline, detail)
}

/// `text` for a server that reads markup in what it shows: `&`, `<` and `>`
/// written as entities, so a title like `<a href=...>` is shown as text.
#[cfg(target_os = "linux")]
pub(super) fn markup_escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
