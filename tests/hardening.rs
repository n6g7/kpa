//! `kpa::hardening`, in a test process of its own: marking a process
//! non-dumpable changes what the rest of it can do with itself (reading its
//! own `/proc` entries, being ptraced), so no other test shares this one.

use rustix::process::{DumpableBehavior, dumpable_behavior};

/// `docs/design.md` § Secrets promises the daemon is non-dumpable;
/// this is what makes that a fact about the code rather than the doc.
#[test]
fn a_process_marks_itself_non_dumpable() {
    kpa::hardening::forbid_core_dumps().expect("prctl(PR_SET_DUMPABLE) should succeed");

    assert_eq!(
        dumpable_behavior().expect("prctl(PR_GET_DUMPABLE) should succeed"),
        DumpableBehavior::NotDumpable
    );
}
