//! `kpa::hardening`, in a test process of its own: what it does changes what
//! the rest of the process can do with itself (reading its own `/proc`
//! entries, being ptraced, dumping core), so no other test shares this one.

/// `docs/design.md` § Secrets promises the daemon is non-dumpable;
/// this is what makes that a fact about the code rather than the doc.
#[cfg(target_os = "linux")]
#[test]
fn a_process_marks_itself_non_dumpable() {
    use rustix::process::{DumpableBehavior, dumpable_behavior};

    kpa::hardening::forbid_core_dumps().expect("prctl(PR_SET_DUMPABLE) should succeed");

    assert_eq!(
        dumpable_behavior().expect("prctl(PR_GET_DUMPABLE) should succeed"),
        DumpableBehavior::NotDumpable
    );
}

/// Both limits of `RLIMIT_CORE` are zero, so the process can't raise its own
/// back.
#[cfg(target_os = "macos")]
#[test]
fn a_process_forbids_its_core_file_for_good() {
    kpa::hardening::forbid_core_dumps().expect("the limit and PT_DENY_ATTACH should be set");

    let mut limit = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: `limit` is a live `rlimit`, which the call fills in.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) };
    assert_eq!(rc, 0);
    assert_eq!((limit.rlim_cur, limit.rlim_max), (0, 0));
}
