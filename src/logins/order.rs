//! The order logins are shown in (`docs/browser.md` § 4.5). Pure: what was
//! found in, the same in a better order out.

use super::matching::Closeness;

/// What entries are ordered by: the title as the popup shows it, without
/// regard to case, and an entry with no title shown first.
pub fn sort_key(title: Option<&str>) -> String {
    title.unwrap_or_default().to_lowercase()
}

/// Puts the logins offered for a page in order, each listed with its
/// closeness and its [`sort_key`]: the closer first, then by title. The sort
/// is stable, so what ties keeps the order it came in (the databases', and
/// then an entry's in its database).
pub fn order_offered<T>(listed: &mut [(Closeness, String, T)]) {
    listed.sort_by(|(a_closeness, a_title, _), (b_closeness, b_title, _)| {
        a_closeness
            .cmp(b_closeness)
            .then_with(|| a_title.cmp(b_title))
    });
}

/// Puts what a search found in order: an entry that matches the page before
/// one that doesn't, as [`order_offered`] orders those, then the others by
/// title. Stable, as `order_offered` is.
pub fn order_found<T>(listed: &mut [(Option<Closeness>, String, T)]) {
    // `None` is the lesser `Option`, so the test for a match comes first.
    listed.sort_by(|(a_closeness, a_title, _), (b_closeness, b_title, _)| {
        a_closeness
            .is_none()
            .cmp(&b_closeness.is_none())
            .then_with(|| a_closeness.cmp(b_closeness))
            .then_with(|| a_title.cmp(b_title))
    });
}
