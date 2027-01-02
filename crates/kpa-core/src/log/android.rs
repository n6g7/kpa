//! Android: one logcat entry per event, under the tag `kpa`.
//!
//! logcat stamps each entry itself, so a line carries no timestamp, level
//! label or colour: the entry's priority says the level.

use std::ffi::{CString, c_char, c_int};
use std::fmt::{self, Write as _};

use super::{Level, Status, push_escaped};

/// The tag every entry is under.
const TAG: &[u8] = b"kpa\0";

#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_write(priority: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

/// logcat's priority for a level (`android/log.h`'s `ANDROID_LOG_*`).
fn priority(level: Level) -> c_int {
    match level {
        Level::Error => 6,
        Level::Warn => 5,
        Level::Info => 4,
        Level::Debug => 3,
    }
}

pub(super) fn write_line(level: Level, args: fmt::Arguments<'_>) {
    let mut message = String::new();
    let _ = message.write_fmt(args);
    let mut text = String::new();
    push_escaped(&mut text, &message);
    write(level, text);
}

/// The block as one entry per row: logcat prefixes each entry itself, and a
/// colour has nothing to show on.
pub(super) fn write_intro(heading: &str, rows: &[(&str, &str, Status)]) {
    write_line(Level::Info, format_args!("{heading}"));
    for (label, value, _) in rows {
        write_line(Level::Info, format_args!("{label}: {value}"));
    }
}

fn write(level: Level, text: String) {
    // Escaping left no control character, NUL included, for `CString` to refuse.
    let Ok(text) = CString::new(text) else {
        return;
    };
    // SAFETY: `TAG` and `text` are NUL-terminated and outlive the call.
    unsafe {
        __android_log_write(priority(level), TAG.as_ptr().cast(), text.as_ptr());
    }
}
