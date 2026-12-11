//! What tests of the code that asks share: a question that is only its
//! message, and a pseudo-terminal for what asks on one.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{Mode, OFlags, open};
use rustix::process::{Pid, PidfdFlags, PidfdGetfdFlags, pidfd_getfd, pidfd_open};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{LocalModes, tcgetattr};

use super::Question;

/// A question that is only `message`, with no data.
pub(crate) fn question(message: &str) -> Question {
    Question::new(message)
}

/// A pseudo-terminal: the master end stands for the user's keyboard and
/// screen, the slave end for what a client's `/dev/tty` opens to.
pub(crate) fn pty() -> (File, OwnedFd) {
    let master =
        openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC).expect("openpt");
    grantpt(&master).expect("grantpt");
    unlockpt(&master).expect("unlockpt");
    let name = ptsname(&master, Vec::new()).expect("ptsname");
    let slave = open(
        name.as_c_str(),
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .expect("open the slave");
    (File::from(master), slave)
}

/// A descriptor opened on `/dev/tty` by a process whose controlling terminal
/// is a pty's slave, as `kpa unlock` opens the terminal it passes. The
/// process leads a session of its own and lives as long as this does.
pub(crate) struct ClientTty {
    process: Child,
    /// The process's own open file description of `/dev/tty`, duplicated into
    /// this process as passing it on a socket would.
    pub(crate) fd: OwnedFd,
}

impl ClientTty {
    /// Starts the client of `slave`.
    pub(crate) fn start(slave: OwnedFd) -> ClientTty {
        let mut command = Command::new("sleep");
        command
            .arg("600")
            .stdin(Stdio::from(slave))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: only async-signal-safe calls run between `fork` and `exec`:
        // `setsid`, `ioctl`, `open`, `dup2` and `close`. Standard input is
        // the slave, which becomes the controlling terminal of the new
        // session, so `/dev/tty` opens to it. That descriptor replaces
        // standard input.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 || libc::ioctl(0, libc::TIOCSCTTY, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                let tty = libc::open(c"/dev/tty".as_ptr(), libc::O_RDWR);
                if tty == -1 || libc::dup2(tty, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                if tty != 0 {
                    libc::close(tty);
                }
                Ok(())
            });
        }
        let process = command.spawn().expect("start the client");
        let pid = Pid::from_raw(process.id().try_into().expect("pid")).expect("pid");
        let pidfd = pidfd_open(pid, PidfdFlags::empty()).expect("pidfd_open");
        let fd = pidfd_getfd(&pidfd, 0, PidfdGetfdFlags::empty()).expect("pidfd_getfd");
        ClientTty { process, fd }
    }
}

impl Drop for ClientTty {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Whether the terminal echoes what is typed, as its master end sees it.
pub(crate) fn echoing(master: &File) -> bool {
    tcgetattr(master)
        .expect("tcgetattr")
        .local_modes
        .contains(LocalModes::ECHO)
}

/// Whether the user's screen has anything on it to read now.
pub(crate) fn shows_anything(master: &File) -> bool {
    let mut fds = [PollFd::new(master, PollFlags::IN)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    poll(&mut fds, Some(&now)).expect("poll");
    // Not just any event: the master hangs up once every slave is closed.
    fds[0].revents().contains(PollFlags::IN)
}

/// Reads from the user's screen until `needle` shows up, and returns
/// everything read. Panics after a few seconds instead of hanging.
pub(crate) fn read_until(master: &mut File, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut seen = String::new();
    let mut buf = [0u8; 256];
    while !seen.contains(needle) {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "timed out waiting for {needle:?}; the screen showed {seen:?}"
        );
        let mut fds = [PollFd::new(&*master, PollFlags::IN)];
        let timeout = Timespec {
            tv_sec: left.as_secs().try_into().unwrap_or(i64::MAX),
            tv_nsec: left.subsec_nanos().into(),
        };
        if poll(&mut fds, Some(&timeout)).is_err() || fds[0].revents().is_empty() {
            continue;
        }
        let read = master.read(&mut buf).expect("read the screen");
        seen.push_str(&String::from_utf8_lossy(&buf[..read]));
    }
    seen
}
