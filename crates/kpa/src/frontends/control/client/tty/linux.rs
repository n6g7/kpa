//! Linux: `/dev/tty`, which opens to the controlling terminal from any
//! process. A descriptor of it works in a process of another session.

use std::fs::{File, OpenOptions};

pub(super) fn controlling_terminal() -> Option<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .ok()
}
