//! Linux: the peer's credentials from `SO_PEERCRED` and `SO_PEERPIDFD`, and
//! its cgroup and command name from `/proc`.

use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;

use super::Origin;

/// Longest `/proc/<pid>/` file accepted. A unified hierarchy's `cgroup` has
/// one line; a hybrid one adds a line per v1 controller, still well under
/// this. `comm` is at most 16 bytes.
const MAX_PROC_FILE_LEN: u64 = 16 * 1024;

/// The uid of the process on the other end of `stream`, from `SO_PEERCRED`.
/// Fails if the kernel can't say, and the caller must treat that as a
/// refusal, not as a match.
pub(super) fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    rustix::net::sockopt::socket_peercred(stream)
        .map(|cred| cred.uid.as_raw())
        .map_err(io::Error::from)
}

/// The origin of the peer: the contents of its `/proc/<pid>/cgroup`, as it
/// was when it connected. Unknown where it couldn't be read.
pub(super) fn peer_origin(stream: &UnixStream) -> Origin {
    peer_cgroup(stream)
        .inspect_err(|err| {
            kpa_core::log::debug(format_args!("could not read the peer's cgroup: {err}"));
        })
        .map(Origin::from_text)
        .unwrap_or_else(|_| Origin::unknown())
}

/// The contents of the peer's `/proc/<pid>/cgroup`: see [`peer_proc_file`].
fn peer_cgroup(stream: &UnixStream) -> io::Result<String> {
    peer_proc_file(stream, "cgroup")
}

/// The peer's command name, as the kernel records it (`/proc/<pid>/comm`,
/// at most 15 bytes): what to call the requester in front of the user. It
/// is whatever the process chose to call itself, so it names a requester
/// for display and decides nothing. `None` where it can't be read.
pub(super) fn peer_command(stream: &UnixStream) -> Option<String> {
    let comm = peer_proc_file(stream, "comm").ok()?;
    Some(comm.trim_end_matches('\n').to_string()).filter(|comm| !comm.is_empty())
}

/// The contents of `/proc/<pid>/<file>` for the peer's pid.
///
/// With a pidfd, the pid is read from the pidfd's `fdinfo`, and read again
/// after the file: a pid can only be reused once its process is reaped,
/// and a reaped process's pidfd reports pid `-1`. So an unchanged pid means
/// the read was the peer's. Without one, the `SO_PEERCRED` pid is used as
/// is, and a peer that exited in between can have its pid reused.
fn peer_proc_file(stream: &UnixStream, file: &str) -> io::Result<String> {
    match peer_pidfd(stream) {
        Ok(pidfd) => {
            let pid = pidfd_pid(&pidfd)?;
            let contents = read_proc_file(pid, file)?;
            if pidfd_pid(&pidfd)? != pid {
                return Err(io::Error::new(ErrorKind::NotFound, "the peer exited"));
            }
            Ok(contents)
        }
        Err(err) if err.raw_os_error() == Some(libc::ENOPROTOOPT) => {
            peer_proc_file_by_pid(stream, file)
        }
        Err(err) => Err(err),
    }
}

/// `peer_proc_file` for a kernel without `SO_PEERPIDFD`.
fn peer_proc_file_by_pid(stream: &UnixStream, file: &str) -> io::Result<String> {
    let cred = rustix::net::sockopt::socket_peercred(stream)?;
    read_proc_file(cred.pid.as_raw_nonzero().get(), file)
}

/// `SO_PEERPIDFD`: a pidfd for the process that connected. Linux 6.5 and
/// later; older kernels fail with `ENOPROTOOPT`.
fn peer_pidfd(stream: &UnixStream) -> io::Result<OwnedFd> {
    let mut fd: libc::c_int = -1;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // TODO: once https://github.com/bytecodealliance/rustix/pull/1474 ships,
    // rustix's `socket_peerpidfd` replaces this `unsafe`, and the direct
    // `libc` dependency can go if nothing else uses it.
    // SAFETY: `fd` and `len` are live locals of the size passed in `len`,
    // and the kernel writes at most that many bytes.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&raw mut fd).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if fd < 0 || len as usize != size_of::<libc::c_int>() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "SO_PEERPIDFD returned no descriptor",
        ));
    }
    // SAFETY: the kernel just installed `fd` (close-on-exec, as every pidfd
    // is) for this call alone, so nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The pid a pidfd refers to, from its `Pid:` line in `fdinfo`. Fails if
/// the process is gone (`-1`) or outside this pid namespace (`0`).
fn pidfd_pid(pidfd: &OwnedFd) -> io::Result<i32> {
    let path = format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd());
    let info = read_bounded(&path)?;
    let pid = info
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|pid| pid.trim().parse::<i32>().ok())
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "no Pid in the pidfd's fdinfo"))?;
    if pid <= 0 {
        return Err(io::Error::new(ErrorKind::NotFound, "the peer exited"));
    }
    Ok(pid)
}

fn read_proc_file(pid: i32, file: &str) -> io::Result<String> {
    read_bounded(&format!("/proc/{pid}/{file}"))
}

/// Read a small text file whole, refusing one over `MAX_PROC_FILE_LEN`.
fn read_bounded(path: &str) -> io::Result<String> {
    let mut text = String::new();
    File::open(path)?
        .take(MAX_PROC_FILE_LEN + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_PROC_FILE_LEN {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("{path} exceeds {MAX_PROC_FILE_LEN} bytes"),
        ));
    }
    Ok(text)
}

/// The origins tests give a requester, in Linux's terms: the cgroup of a
/// process under the user's service manager, which is on the desktop of
/// whichever display session `authz::on_desktop` is asked about, and the
/// cgroup of a system service, which never is.
impl Origin {
    /// A peer on the desktop, running as this process's user.
    #[doc(hidden)]
    pub fn desktop() -> Origin {
        let uid = super::process_uid();
        Origin::from_text(format!(
            "0::/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/app-kpa-test.scope\n"
        ))
    }

    /// A peer outside the desktop: a system service.
    #[doc(hidden)]
    pub fn outside() -> Origin {
        Origin::from_text("0::/system.slice/cron.service\n")
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Requester, process_uid};
    use super::*;

    #[test]
    fn the_peer_of_a_socket_pair_is_this_process() {
        let (ours, _theirs) = UnixStream::pair().expect("socket pair");
        let own = std::fs::read_to_string("/proc/self/cgroup").expect("own cgroup");
        assert_eq!(peer_cgroup(&ours).expect("peer cgroup"), own);
        assert_eq!(
            peer_proc_file_by_pid(&ours, "cgroup").expect("peer cgroup"),
            own
        );
    }

    #[test]
    fn the_peer_of_a_socket_pair_has_this_process_command_name() {
        let (ours, _theirs) = UnixStream::pair().expect("socket pair");
        let own = std::fs::read_to_string("/proc/self/comm").expect("own comm");
        assert_eq!(peer_command(&ours), Some(own.trim_end().to_string()));
    }

    #[test]
    fn the_requester_of_a_socket_pair_has_this_process_cgroup_and_command_name() {
        let (ours, _theirs) = UnixStream::pair().expect("socket pair");

        let requester = Requester::of(&ours).expect("peer credentials");

        assert_eq!(requester.uid, process_uid());
        assert_eq!(
            requester.origin.as_text(),
            Some(
                std::fs::read_to_string("/proc/self/cgroup")
                    .expect("own cgroup")
                    .as_str()
            )
        );
        let own = std::fs::read_to_string("/proc/self/comm").expect("own comm");
        assert_eq!(requester.command.as_deref(), Some(own.trim_end()));
    }
}
