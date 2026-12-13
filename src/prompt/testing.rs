//! What tests of the code that asks share: a question that is only its
//! message, and a pseudo-terminal for what asks on one.

use std::fs::File;
use std::io::IoSliceMut;
use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{Mode, OFlags, open};
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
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
    // macOS's `openpt` has no close-on-exec flag, so it is set right after.
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("openpt");
    rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC).expect("cloexec");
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

/// A descriptor of a terminal opened by a process whose controlling terminal
/// is a pty's slave, as `kpa unlock` opens the terminal it passes: on
/// `/dev/tty` on Linux, on the slave's own node on macOS, where a descriptor
/// of `/dev/tty` fails in every other session. The process leads a session
/// of its own and lives as long as this does.
pub(crate) struct ClientTty {
    process: Child,
    /// The process's own open file description of the terminal, sent to this
    /// process on a socket, as a client passes its terminal.
    pub(crate) fd: OwnedFd,
}

impl ClientTty {
    /// Starts the client of `slave`.
    pub(crate) fn start(slave: OwnedFd) -> ClientTty {
        let node = if cfg!(target_os = "linux") {
            c"/dev/tty".to_owned()
        } else {
            rustix::termios::ttyname(&slave, Vec::new()).expect("the slave's name")
        };
        let (ours, theirs) = UnixStream::pair().expect("socket pair");
        let sender = theirs.as_raw_fd();
        let mut command = Command::new("sleep");
        command
            .arg("600")
            .stdin(Stdio::from(slave))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: only async-signal-safe calls run between `fork` and `exec`:
        // `setsid`, `ioctl`, `open`, `sendmsg`, `dup2` and `close`. Standard
        // input is the slave, which becomes the controlling terminal of the
        // new session, so `/dev/tty` opens to it, as does its node. That descriptor is sent
        // to the parent and replaces standard input.
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() == -1 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                let tty = libc::open(node.as_ptr(), libc::O_RDWR);
                if tty == -1 || send_fd(sender, tty) == -1 || libc::dup2(tty, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                if tty != 0 {
                    libc::close(tty);
                }
                Ok(())
            });
        }
        let process = command.spawn().expect("start the client");
        drop(theirs);
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = RecvAncillaryBuffer::new(&mut space);
        let mut byte = [0u8];
        recvmsg(
            &ours,
            &mut [IoSliceMut::new(&mut byte)],
            &mut ancillary,
            RecvFlags::empty(),
        )
        .expect("receive the client's terminal");
        let fd = ancillary
            .drain()
            .find_map(|message| match message {
                RecvAncillaryMessage::ScmRights(mut fds) => fds.next(),
                _ => None,
            })
            .expect("the client's terminal");
        ClientTty { process, fd }
    }
}

/// Sends `fd` on the socket `sock`, with one byte. Only async-signal-safe
/// calls and no allocation, since it runs between `fork` and `exec`. Returns
/// -1 on failure.
fn send_fd(sock: RawFd, fd: RawFd) -> libc::c_int {
    // The control buffer, aligned for a `cmsghdr`, with room for one `int`.
    let mut space = [0u64; 4];
    let mut byte = 0u8;
    let mut iov = libc::iovec {
        iov_base: (&raw mut byte).cast(),
        iov_len: 1,
    };
    // SAFETY: all-zero is a valid `msghdr`.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = space.as_mut_ptr().cast();
    // SAFETY: `CMSG_SPACE` only computes a size.
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as _;
    // SAFETY: `msg_control` is `space`, which is zeroed, aligned and large
    // enough for one header and one `int`, so the first header and its data
    // are inside it. `sendmsg` reads `msg`, which refers to live locals. The
    // socket is an inherited descriptor, still close-on-exec in the child
    // until `exec`, which is no matter here.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
        libc::CMSG_DATA(cmsg).cast::<RawFd>().write(fd);
        if libc::sendmsg(sock, &msg, 0) == -1 {
            -1
        } else {
            0
        }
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
