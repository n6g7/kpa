//! macOS: no core file, and no debugger's attach.

use std::io;

/// Sets both limits of `RLIMIT_CORE` to zero, so a crash writes no core
/// file with the decrypted database in it, and the limit can't be raised again,
/// then forbids a debugger from attaching with `PT_DENY_ATTACH`.
///
/// `PT_DENY_ATTACH` is advisory against a debugger the user has authorised
/// and where the binary has no hardened runtime. What keeps same-user code
/// out of the process's memory is the system's rule for a process's task
/// port (`docs/design.md` § Secrets, Hardening), which this call doesn't change.
pub(super) fn forbid_core_dumps() -> io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `none` is a live `rlimit`, which the call only reads.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `PT_DENY_ATTACH` takes no address, pid or data.
    if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
