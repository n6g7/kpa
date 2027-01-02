//! One `NSPasteboard`: what kpa writes to it, what it recognises there, and
//! when it clears it. The general pasteboard in the daemon, a named one in the
//! tests. Every call belongs on the main thread in the daemon (`crate::main_thread`).

use objc2::rc::Retained;
#[cfg(test)]
use objc2::{msg_send, runtime::AnyObject};
use objc2_app_kit::{NSPasteboard, NSPasteboardContentsOptions, NSPasteboardTypeString};
use objc2_foundation::NSString;

/// Clipboard managers skip a copy that carries this type: it is a secret.
const CONCEALED: &str = "org.nspasteboard.ConcealedType";
/// Clipboard managers skip a copy that carries this type: it is short-lived.
const TRANSIENT: &str = "org.nspasteboard.TransientType";
/// Names the program that wrote the copy.
const SOURCE: &str = "org.nspasteboard.source";
/// What kpa writes under [`SOURCE`].
const SOURCE_NAME: &str = "kpa";
/// A type of kpa's own, written empty. A pasteboard that carries it holds a
/// copy kpa made, which kpa finds by its types, without reading any content.
const KPA_COPY: &str = "io.github.n6g7.kpa.copy";

/// A pasteboard's change count: macOS raises it each time any program
/// writes the pasteboard.
pub(super) type ChangeCount = isize;

/// What a conditional clear did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cleared {
    /// The count was the one kpa kept, so the pasteboard was cleared.
    Yes,
    /// Another program wrote since, so the pasteboard was left alone.
    NewerCopy,
}

/// Whether the pasteboard still holds what kpa wrote, given the count kpa
/// kept and the count now.
pub(super) fn is_still_ours(kept: ChangeCount, now: ChangeCount) -> bool {
    kept == now
}

/// Whether `types` are those of a copy kpa made: its own marker and the two
/// that hide a secret.
pub(super) fn is_kpa_copy(types: &[String]) -> bool {
    [KPA_COPY, CONCEALED, TRANSIENT]
        .iter()
        .all(|marker| types.iter().any(|t| t == marker))
}

/// An open pasteboard.
pub(super) struct Board(Retained<NSPasteboard>);

impl Board {
    /// The general pasteboard, the one every program copies through.
    pub(super) fn general() -> Board {
        Board(NSPasteboard::generalPasteboard())
    }

    /// The pasteboard called `name`, which a test made with
    /// [`Scratch::new`].
    #[cfg(test)]
    pub(super) fn named(name: &str) -> Board {
        Board(NSPasteboard::pasteboardWithName(&NSString::from_str(name)))
    }

    /// Replaces the contents with `secret` as text, for this Mac only, with
    /// the markers. Returns the change count that write produced.
    pub(super) fn write(&self, secret: &str) -> Result<ChangeCount, String> {
        let kept = self
            .0
            .prepareForNewContentsWithOptions(NSPasteboardContentsOptions::CurrentHostOnly);
        let text = unsafe { NSPasteboardTypeString };
        let written = [
            self.0.setString_forType(&NSString::from_str(secret), text),
            self.set_marker(CONCEALED, ""),
            self.set_marker(TRANSIENT, ""),
            self.set_marker(SOURCE, SOURCE_NAME),
            self.set_marker(KPA_COPY, ""),
        ];
        if !written.iter().all(|ok| *ok) {
            self.0.clearContents();
            return Err("the pasteboard refused the copy".to_string());
        }
        Ok(kept)
    }

    fn set_marker(&self, kind: &str, value: &str) -> bool {
        self.0
            .setString_forType(&NSString::from_str(value), &NSString::from_str(kind))
    }

    /// Clears the pasteboard if its change count is still `kept`: what it
    /// holds is then kpa's copy. A copy made since raised the count and stays.
    ///
    /// macOS has no clear that checks the count itself, so a copy made
    /// between the check and the clear is lost.
    pub(super) fn clear_if_unchanged(&self, kept: ChangeCount) -> Cleared {
        if !is_still_ours(kept, self.0.changeCount()) {
            return Cleared::NewerCopy;
        }
        self.0.clearContents();
        Cleared::Yes
    }

    /// Clears a copy of kpa's left by an earlier run, found by its types
    /// alone. Returns whether there was one.
    pub(super) fn clear_stale(&self) -> bool {
        if !is_kpa_copy(&self.types()) {
            return false;
        }
        self.0.clearContents();
        true
    }

    /// The types the pasteboard holds, never its content.
    pub(super) fn types(&self) -> Vec<String> {
        self.0
            .types()
            .map(|types| types.iter().map(|t| t.to_string()).collect())
            .unwrap_or_default()
    }

    /// The current change count.
    #[cfg(test)]
    pub(super) fn change_count(&self) -> ChangeCount {
        self.0.changeCount()
    }

    /// The text on the pasteboard.
    #[cfg(test)]
    pub(super) fn text(&self) -> Option<String> {
        let text = unsafe { NSPasteboardTypeString };
        self.0.stringForType(text).map(|s| s.to_string())
    }
}

/// A pasteboard of the test's own, released when it is dropped. Tests never
/// touch the general one.
#[cfg(test)]
pub(super) struct Scratch {
    pub(super) name: String,
    board: Retained<NSPasteboard>,
}

#[cfg(test)]
impl Scratch {
    pub(super) fn new() -> Scratch {
        let board = NSPasteboard::pasteboardWithUniqueName();
        Scratch {
            name: board.name().to_string(),
            board,
        }
    }

    pub(super) fn board(&self) -> Board {
        Board::named(&self.name)
    }
}

#[cfg(test)]
impl Drop for Scratch {
    fn drop(&mut self) {
        let board: &AnyObject = &self.board;
        unsafe { msg_send![board, releaseGlobally] }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(types: &[&str]) -> Vec<String> {
        types.iter().map(|t| t.to_string()).collect()
    }

    #[test]
    fn a_copy_is_still_kpas_only_at_the_count_kpa_kept() {
        assert!(is_still_ours(7, 7));
        assert!(!is_still_ours(7, 8));
        assert!(!is_still_ours(7, 6));
    }

    #[test]
    fn a_copy_is_kpas_when_it_carries_all_three_markers() {
        let all = [KPA_COPY, CONCEALED, TRANSIENT, "public.utf8-plain-text"];
        assert!(is_kpa_copy(&strings(&all)));
        for without in 0..3 {
            let mut some: Vec<&str> = all.to_vec();
            some.remove(without);
            assert!(!is_kpa_copy(&strings(&some)), "without {}", all[without]);
        }
        // A password manager's own copy has the hiding markers and no more.
        assert!(!is_kpa_copy(&strings(&[CONCEALED, TRANSIENT, SOURCE])));
        assert!(!is_kpa_copy(&[]));
    }

    #[test]
    fn a_write_carries_the_text_and_the_markers_and_no_other_type() {
        let scratch = Scratch::new();
        let board = scratch.board();

        board.write("hunter2").unwrap();

        assert_eq!(board.text().as_deref(), Some("hunter2"));
        let types = board.types();
        assert!(is_kpa_copy(&types), "{types:?}");
        assert!(types.iter().any(|t| t == SOURCE), "{types:?}");
        // macOS adds the legacy name of the text type itself.
        let expected = [
            "public.utf8-plain-text",
            "NSStringPboardType",
            CONCEALED,
            TRANSIENT,
            SOURCE,
            KPA_COPY,
        ];
        assert!(
            types.iter().all(|t| expected.contains(&t.as_str())),
            "{types:?}"
        );
    }

    #[test]
    fn the_count_a_write_returns_is_the_count_after_all_its_parts() {
        let scratch = Scratch::new();
        let board = scratch.board();

        let kept = board.write("hunter2").unwrap();

        assert_eq!(board.change_count(), kept);
    }

    #[test]
    fn a_clear_with_the_kept_count_empties_the_pasteboard() {
        let scratch = Scratch::new();
        let board = scratch.board();
        let kept = board.write("hunter2").unwrap();

        assert_eq!(board.clear_if_unchanged(kept), Cleared::Yes);

        assert_eq!(board.text(), None);
        assert!(board.types().is_empty());
    }

    #[test]
    fn a_clear_leaves_a_newer_copy_alone() {
        let scratch = Scratch::new();
        let board = scratch.board();
        let kept = board.write("hunter2").unwrap();
        // Another program copies.
        let other = scratch.board();
        other.0.clearContents();
        other
            .0
            .setString_forType(&NSString::from_str("the user's"), unsafe {
                NSPasteboardTypeString
            });

        assert_eq!(board.clear_if_unchanged(kept), Cleared::NewerCopy);

        assert_eq!(board.text().as_deref(), Some("the user's"));
    }

    #[test]
    fn a_second_clear_with_the_same_count_finds_the_pasteboard_cleared() {
        let scratch = Scratch::new();
        let board = scratch.board();
        let kept = board.write("hunter2").unwrap();
        // Clearing is itself a write, so it raises the count.
        board.clear_if_unchanged(kept);

        assert_eq!(board.clear_if_unchanged(kept), Cleared::NewerCopy);
    }

    #[test]
    fn a_new_write_supersedes_the_one_before_it() {
        let scratch = Scratch::new();
        let board = scratch.board();
        let first = board.write("one").unwrap();
        let second = board.write("two").unwrap();

        assert_eq!(board.clear_if_unchanged(first), Cleared::NewerCopy);

        assert_eq!(board.text().as_deref(), Some("two"));
        assert_eq!(board.clear_if_unchanged(second), Cleared::Yes);
    }

    #[test]
    fn the_start_clears_a_stale_copy_of_kpas_and_nothing_else() {
        let scratch = Scratch::new();
        let board = scratch.board();

        assert!(!board.clear_stale(), "an empty pasteboard");

        // A password manager's copy has the hiding markers but not kpa's.
        board.0.clearContents();
        board.set_marker(CONCEALED, "");
        board.set_marker(TRANSIENT, "");
        board
            .0
            .setString_forType(&NSString::from_str("theirs"), unsafe {
                NSPasteboardTypeString
            });
        assert!(!board.clear_stale());
        assert_eq!(board.text().as_deref(), Some("theirs"));

        board.write("hunter2").unwrap();
        assert!(board.clear_stale());
        assert_eq!(board.text(), None);
    }
}
