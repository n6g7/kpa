//! The audit session this process runs in, and whether it has graphic
//! access: the one macOS made at login, where the Dock, the terminals and the
//! browsers run. An SSH session's has none. The id is the one a peer's audit
//! token carries (`authn`), as decimal text.

use std::ffi::c_int;

use crate::display_session::SessionId;

/// `AU_SESSION_FLAG_HAS_GRAPHIC_ACCESS`.
const HAS_GRAPHIC_ACCESS: u64 = 0x0010;

/// `struct auditinfo_addr`.
#[repr(C)]
#[derive(Default)]
struct AuditInfoAddr {
    audit_user: u32,
    mask: [u32; 2],
    terminal_port: i32,
    terminal_type: u32,
    terminal_address: [u32; 4],
    session: i32,
    flags: u64,
}

unsafe extern "C" {
    fn getaudit_addr(info: *mut AuditInfoAddr, length: c_int) -> c_int;
}

/// This process's audit session, if it has graphic access: the display
/// session's id. `None` for a process outside a login session.
pub(super) fn graphic_session() -> Option<SessionId> {
    let mut info = AuditInfoAddr::default();
    // SAFETY: `info` is a live local of the size passed.
    let rc = unsafe { getaudit_addr(&mut info, size_of::<AuditInfoAddr>() as c_int) };
    session_with_graphic_access(rc == 0, info.session, info.flags)
}

/// The session `id` if it was read and has graphic access.
fn session_with_graphic_access(read: bool, id: i32, flags: u64) -> Option<SessionId> {
    (read && id > 0 && flags & HAS_GRAPHIC_ACCESS != 0).then(|| SessionId::new(id.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_with_graphic_access_is_the_display_session() {
        assert_eq!(
            session_with_graphic_access(true, 100020, 0x6030),
            Some("100020".into())
        );
    }

    #[test]
    fn no_graphic_access_or_no_read_is_no_session() {
        assert_eq!(session_with_graphic_access(true, 100021, 0x6020), None);
        assert_eq!(session_with_graphic_access(false, 100020, 0x6030), None);
        assert_eq!(session_with_graphic_access(true, 0, 0x6030), None);
        assert_eq!(session_with_graphic_access(true, -1, 0x6030), None);
    }

    #[test]
    fn this_process_reads_its_own_session_without_failing() {
        // Whether this process has graphic access depends on where the tests
        // run: only that the read is sane is checked.
        if let Some(id) = graphic_session() {
            assert!(id.as_str().parse::<i32>().is_ok_and(|id| id > 0));
        }
    }
}
