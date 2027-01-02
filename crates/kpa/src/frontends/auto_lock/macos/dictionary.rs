//! The session dictionary, read from CoreGraphics.

use objc2_core_foundation::{CFBoolean, CFDictionary, CFNumber, CFString, CFType};
use objc2_core_graphics::CGSessionCopyCurrentDictionary;

use super::session;
use crate::display_session::{DisplaySession, SessionId};

/// The display session `id` as the current session dictionary says it.
/// There is no dictionary when the process has no session on the window
/// server.
pub(super) fn read(id: &SessionId) -> DisplaySession {
    let dictionary = CGSessionCopyCurrentDictionary();
    session::display_session(
        id,
        dictionary
            .as_ref()
            .map(|dictionary| |key: &str| number(dictionary, key)),
    )
}

/// What `key` holds as a number: a boolean counts as 0 or 1. `None` for a
/// missing key or a value of another type.
fn number(dictionary: &CFDictionary, key: &str) -> Option<i64> {
    // SAFETY: the session dictionary's keys are strings, and a value is
    // checked for its type before it is read.
    let typed: &CFDictionary<CFString, CFType> = unsafe { dictionary.cast_unchecked() };
    let value = typed.get(&CFString::from_str(key))?;
    if let Some(boolean) = value.downcast_ref::<CFBoolean>() {
        return Some(i64::from(boolean.as_bool()));
    }
    value.downcast_ref::<CFNumber>()?.as_i64()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_number_of_a_value_is_read_whether_it_is_a_number_or_a_boolean() {
        let number_value = CFNumber::new_i64(7);
        let keys = [
            &*CFString::from_str("number"),
            &*CFString::from_str("yes"),
            &*CFString::from_str("text"),
        ];
        let text = CFString::from_str("not a number");
        let values: [&CFType; 3] = [&number_value, CFBoolean::new(true), &text];
        let dictionary: objc2_core_foundation::CFRetained<CFDictionary<CFString, CFType>> =
            CFDictionary::from_slices(&keys, &values);
        // SAFETY: only the type parameters change.
        let untyped: &CFDictionary = unsafe { dictionary.cast_unchecked() };

        assert_eq!(number(untyped, "number"), Some(7));
        assert_eq!(number(untyped, "yes"), Some(1));
        assert_eq!(number(untyped, "text"), None);
        assert_eq!(number(untyped, "absent"), None);
    }

    #[test]
    fn this_process_reads_its_session_dictionary_without_failing() {
        // A process outside a window server session has no dictionary.
        let _ = read(&"1".into());
    }
}
