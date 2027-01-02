//! macOS: the terminal's own node, found by its device number. A descriptor
//! opened on `/dev/tty` fails every call (`EIO`) in a process of another
//! session, which the daemon is, so it is no use passed on.

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};

/// The device number of this process's controlling terminal, from the
/// kernel's own record of the process. `None` for a process with none.
fn controlling_device() -> Option<u64> {
    // SAFETY: all-zero is a valid `proc_bsdinfo`, which the call fills in.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `info` is a live buffer of `size` bytes.
    let written = unsafe {
        libc::proc_pidinfo(
            std::process::id() as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut info).cast(),
            size,
        )
    };
    // `NODEV` is all ones; a process with no terminal has none.
    (written == size && info.e_tdev != 0 && info.e_tdev != u32::MAX).then_some(info.e_tdev.into())
}

/// This process's controlling terminal, opened by its node under `/dev`
/// (`ttys…`), for reading and writing, without making it a controlling
/// terminal of anything. `None` where there is none or the node can't be
/// found or opened.
pub(super) fn controlling_terminal() -> Option<File> {
    let device = controlling_device()?;
    let node = fs::read_dir("/dev")
        .ok()?
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("ttys"))
        .find(|entry| {
            entry.metadata().is_ok_and(|meta| {
                meta.file_type().is_char_device() && u64::from(meta.rdev() as u32) == device
            })
        })?;
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(node.path())
        .ok()
}
