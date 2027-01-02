//! Why a database was locked. Every lock names its cause, so that one place,
//! the password cache's policy, decides which locks throw away the sealed
//! password of a quick unlock. It is a leaf both `databases` (which carries
//! the cause to its observers) and `password_cache` (which decides on it)
//! can name, since neither may use the other.

/// The reason for a lock. Which causes discard a quick unlock's sealed
/// password is `password_cache`'s decision (`docs/design.md` § Quick unlock).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockCause {
    /// The user asked: `kpa lock`, or the tray's Lock, for one database or
    /// for all.
    UserRequest,
    /// The user left the display session for another account's.
    UserSwitch,
    /// The screen locked.
    ScreenLock,
    /// The machine is about to suspend.
    Sleep,
    /// The database sat idle for the idle timeout.
    Idle,
    /// The watch on the display session was lost, so its state is unknown.
    WatchLost,
    /// The database file changed, or did not answer in time, since it was
    /// read.
    FileChanged,
}

impl LockCause {
    /// Every cause, for a test that must cover each.
    #[cfg(any(test, feature = "testing"))]
    pub const ALL: [LockCause; 7] = [
        LockCause::UserRequest,
        LockCause::UserSwitch,
        LockCause::ScreenLock,
        LockCause::Sleep,
        LockCause::Idle,
        LockCause::WatchLost,
        LockCause::FileChanged,
    ];
}
