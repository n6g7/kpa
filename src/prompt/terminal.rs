//! Asking on a terminal a requester passed with its request: [`Terminal`] is
//! that terminal, and [`SecretTerminal`] asks for a secret on it, with echo
//! off, as `ssh` and `sudo` do on their own (`docs/headless.md` § 4).
//!
//! The daemon is not the terminal's owner and the requester may be
//! misbehaving, so the prompt never waits on it unbounded. Every wait ends
//! at the deadline, on a lock, when the requester closes its connection and
//! when the terminal hangs up, and the terminal's modes are put back on every
//! one of those paths.

use std::collections::BTreeMap;
use std::io::{self, ErrorKind};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::Errno;
use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
use zeroize::Zeroizing;

use super::{Backend, MAX_ANSWER_LEN, PromptOutcome, Question, poll_timeout};
use crate::cancel::CancelToken;

/// A terminal the peer passed along with its request, and the connection it
/// came on: the daemon asks on the terminal, and stops asking once the peer
/// closes the connection.
///
/// Cloned freely: a clone is the same terminal.
#[derive(Debug, Clone)]
pub struct Terminal {
    fd: Arc<OwnedFd>,
    connection: Arc<UnixStream>,
}

impl Terminal {
    /// `fd`, as passed on `connection`. Refused unless it is a terminal: the
    /// daemon writes a prompt to it and switches its echo off, which it must
    /// not do to a file or a socket the peer picked.
    pub fn new(fd: OwnedFd, connection: &UnixStream) -> io::Result<Terminal> {
        if !rustix::termios::isatty(&fd) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "the descriptor passed is not a terminal",
            ));
        }
        Ok(Terminal {
            fd: Arc::new(fd),
            connection: Arc::new(connection.try_clone()?),
        })
    }

    pub fn fd(&self) -> &OwnedFd {
        &self.fd
    }

    /// The connection the terminal came on, for noticing that the peer left.
    pub fn connection(&self) -> &UnixStream {
        &self.connection
    }
}

/// Two terminals are equal when one is a clone of the other, so a
/// [`Requester`](crate::authn::Requester) can be compared.
impl PartialEq for Terminal {
    fn eq(&self, other: &Terminal) -> bool {
        Arc::ptr_eq(&self.fd, &other.fd)
    }
}

impl Eq for Terminal {}

/// Asks for a secret on a terminal a requester passed
/// ([`Requester::terminal`](crate::authn::Requester::terminal)). It shows the
/// message, reads one line and returns it. It doesn't take the screen, so it
/// doesn't wait for its turn in the queue.
pub struct SecretTerminal {
    terminal: Terminal,
}

impl SecretTerminal {
    pub fn new(terminal: Terminal) -> SecretTerminal {
        SecretTerminal { terminal }
    }
}

impl Backend<Zeroizing<String>> for SecretTerminal {
    fn is_queued(&self) -> bool {
        false
    }

    fn show(
        &self,
        question: &Question,
        deadline: Option<Instant>,
        cancel: &CancelToken,
    ) -> io::Result<PromptOutcome> {
        let Some(cancel) = cancel.watch()? else {
            return Ok(PromptOutcome::Interrupted);
        };
        let tty = self.terminal.fd().as_fd();
        let asking = Asking {
            tty,
            connection: self.terminal.connection(),
            cancel: &cancel,
            deadline,
        };
        let _mode = TerminalMode::set(tty)?;
        let answer = asking.ask(&question.message);
        asking.end_line();
        answer
    }
}

/// A terminal with its echo off, and reads and writes that never block, for
/// as long as this lives. Dropping it ends the prompt; what it changed is put
/// back once no prompt is left on a terminal of the same device number.
///
/// Non-blocking so that a terminal the requester has stopped (`^S`) or never
/// reads from can't hold a write forever, and with it the unlock that is
/// waiting on this prompt.
///
/// Each prompt looks at its own descriptor and changes only what is not as it
/// needs: echo on is turned off, a blocking description is made
/// non-blocking. Everything from reading the modes to recording what was
/// changed happens under the registry's lock, and so does the end of a prompt,
/// so no prompt reads the terminal between another's decision to turn echo on
/// and its own turning it off.
///
/// What a prompt changed is put back by the last prompt on the device number
/// to end, not by the prompt itself: the flags belong to the open file
/// description, which other prompts can share, and echo to the terminal,
/// which other prompts may be on, and no descriptor says which are which. So
/// a prompt that changed something keeps a duplicate of its descriptor in
/// [`ACTIVE`], with what it changed, and the last prompt to end clears the
/// non-blocking flag and turns echo on again through each duplicate. Only
/// those bits are written, so whatever else was set on the terminal or the
/// description meanwhile is kept. A prompt that finds echo already off, or the
/// description already non-blocking, because another prompt did it or because
/// the user had, changes nothing and puts nothing back.
///
/// A device number does not identify a terminal: two pty file systems (a
/// container's, say) can each have a terminal of the same number, and no
/// descriptor says which file system it is in. Two terminals with the same
/// number each have a prompt that finds its own terminal's echo on, so each
/// has echo off while it is read from. The price is that echo comes back on
/// both together, and a description stays non-blocking, until the last prompt
/// on either ends, and not when the prompt of the first ends.
struct TerminalMode<'a> {
    registry: &'a Registry,
    key: TerminalId,
}

/// A device number, as [`terminal_id`] reads it from a descriptor. Terminals
/// opened through different nodes (`/dev/tty`, the pts node, a duplicate)
/// have the same one. Two terminals in different pty file systems can also
/// have the same one, so it groups the prompts that may be on one terminal
/// and does not say they are.
type TerminalId = u64;

/// The device number of the terminal `tty` is open on.
///
/// Not the `st_rdev` of the descriptor: every descriptor opened on
/// `/dev/tty`, as `kpa unlock` opens its own, has the same one whichever
/// terminal it is the controlling terminal of. `TIOCGDEV` asks the terminal
/// for its real device.
fn terminal_id(tty: BorrowedFd<'_>) -> io::Result<TerminalId> {
    let mut device: libc::c_uint = 0;
    // SAFETY: `TIOCGDEV` writes one `unsigned int` through the pointer, which
    // is `device`, a live one. The descriptor is borrowed, so it is open.
    let rc = unsafe { libc::ioctl(tty.as_raw_fd(), libc::TIOCGDEV, &mut device) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(TerminalId::from(device))
}

/// The most duplicated descriptors the daemon holds at once, one per prompt
/// that changed something and whose change is not yet put back. As many as it
/// takes connections to ask on that many terminals at once, so no more is held
/// than the prompts that are up can account for.
const MAX_HELD: usize = 64;

/// What one prompt changed on its terminal.
struct Change {
    /// A duplicate of the prompt's descriptor, of the same open file
    /// description, close-on-exec so that a prompt program never inherits it.
    /// It outlives its prompt, and so its request, until the last prompt on
    /// the device number ends.
    tty: OwnedFd,
    /// Whether the prompt made the description non-blocking.
    nonblock: bool,
    /// Whether the prompt turned echo off.
    echo_off: bool,
}

impl Change {
    /// Clears the non-blocking flag and turns echo on again, each only if this
    /// prompt set it, leaving every other flag and mode as it is now. A
    /// terminal that hung up refuses, and there is nothing to protect on it
    /// then.
    fn undo(&self) {
        if self.nonblock
            && let Ok(flags) = fcntl_getfl(&self.tty)
        {
            let _ = fcntl_setfl(&self.tty, flags - OFlags::NONBLOCK);
        }
        if self.echo_off {
            echo_on(&self.tty);
        }
    }
}

/// The prompts on terminals of one device number, and what they changed.
#[derive(Default)]
struct Prompts {
    /// How many prompts are up.
    count: usize,
    changes: Vec<Change>,
}

/// The device numbers with a prompt on them.
struct Registry {
    groups: Mutex<BTreeMap<TerminalId, Prompts>>,
    max_held: usize,
}

static ACTIVE: Registry = Registry::new(MAX_HELD);

impl Registry {
    const fn new(max_held: usize) -> Registry {
        Registry {
            groups: Mutex::new(BTreeMap::new()),
            max_held,
        }
    }

    fn groups(&self) -> MutexGuard<'_, BTreeMap<TerminalId, Prompts>> {
        // The map is consistent between statements, so a panic while it was
        // held leaves it usable.
        self.groups.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Turns echo on again, leaving every other mode as it is now.
fn echo_on(tty: impl AsFd) {
    if let Ok(mut modes) = tcgetattr(&tty) {
        modes.local_modes.insert(LocalModes::ECHO);
        let _ = tcsetattr(&tty, OptionalActions::Now, &modes);
    }
}

/// The places in [`TerminalMode::set_with`] and [`TerminalMode::end_with`] a
/// test can pause at, or make fail by returning an error from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The terminal's modes and flags have been read.
    Read,
    /// The description is about to be made non-blocking.
    Flags,
    /// Echo is about to be turned off.
    Echo,
    /// The last prompt on a device number has ended, and what the prompts
    /// changed is about to be put back.
    Restore,
}

impl<'a> TerminalMode<'a> {
    fn set(tty: BorrowedFd<'a>) -> io::Result<TerminalMode<'a>> {
        TerminalMode::set_with(&ACTIVE, tty, terminal_id(tty)?, &|_| Ok(()))
    }

    /// [`set`](TerminalMode::set) for a terminal of device number `key`,
    /// counted in `registry`, calling `seam` at each [`Step`]. Refused when
    /// something has to be changed and the registry already holds as many
    /// duplicated descriptors as it may. A failure leaves the terminal as it
    /// was found.
    fn set_with(
        registry: &'a Registry,
        tty: BorrowedFd<'a>,
        key: TerminalId,
        seam: &dyn Fn(Step) -> io::Result<()>,
    ) -> io::Result<TerminalMode<'a>> {
        let mut groups = registry.groups();
        let held: usize = groups.values().map(|prompts| prompts.changes.len()).sum();
        let mut modes = tcgetattr(tty)?;
        let flags = fcntl_getfl(tty)?;
        seam(Step::Read)?;
        let echoing = modes.local_modes.contains(LocalModes::ECHO);
        let blocking = !flags.contains(OFlags::NONBLOCK);
        let change = if echoing || blocking {
            if held >= registry.max_held {
                return Err(io::Error::other("too many terminals are being asked on"));
            }
            let mut change = Change {
                tty: tty.try_clone_to_owned()?,
                nonblock: false,
                echo_off: false,
            };
            if blocking {
                seam(Step::Flags)?;
                fcntl_setfl(tty, flags | OFlags::NONBLOCK)?;
                change.nonblock = true;
            }
            if echoing {
                modes.local_modes.remove(LocalModes::ECHO);
                let turned_off = seam(Step::Echo).and_then(|()| {
                    tcsetattr(tty, OptionalActions::Now, &modes).map_err(Into::into)
                });
                if let Err(err) = turned_off {
                    change.undo();
                    return Err(err);
                }
                change.echo_off = true;
            }
            Some(change)
        } else {
            None
        };
        let prompts = groups.entry(key).or_default();
        prompts.count += 1;
        prompts.changes.extend(change);
        Ok(TerminalMode { registry, key })
    }
}

impl TerminalMode<'_> {
    /// Ends the prompt, calling `seam` at [`Step::Restore`] if it is the last
    /// on its device number. Called once: by `drop`, or by a test that then
    /// forgets the prompt.
    fn end_with(&self, seam: &dyn Fn(Step) -> io::Result<()>) {
        let mut groups = self.registry.groups();
        let Some(prompts) = groups.get_mut(&self.key) else {
            return;
        };
        prompts.count -= 1;
        if prompts.count > 0 {
            return;
        }
        if let Some(prompts) = groups.remove(&self.key) {
            let _ = seam(Step::Restore);
            for change in prompts.changes {
                change.undo();
            }
        }
    }
}

impl Drop for TerminalMode<'_> {
    fn drop(&mut self) {
        self.end_with(&|_| Ok(()));
    }
}

/// One prompt on a terminal: what it waits on, and until when.
struct Asking<'a> {
    tty: BorrowedFd<'a>,
    /// The connection the requester passed the terminal on. A connection
    /// carries one request, which was read whole before this prompt began, so
    /// anything arriving on it now is the requester leaving, or misbehaving:
    /// either way the prompt ends.
    connection: &'a UnixStream,
    /// Reaches end of file once a lock has ended the prompt.
    cancel: &'a UnixStream,
    deadline: Option<Instant>,
}

impl Asking<'_> {
    /// With echo off the user's Enter was never shown, so the line the prompt
    /// is on is still open: ends it, if the terminal takes output now. A
    /// terminal that takes none is not waited for, whatever the description's
    /// flags are.
    fn end_line(&self) {
        let mut fds = [PollFd::new(&self.tty, PollFlags::OUT)];
        let ready = poll(&mut fds, Some(&poll_timeout(Duration::ZERO)));
        if ready.is_ok() && fds[0].revents().contains(PollFlags::OUT) {
            let _ = rustix::io::write(self.tty, b"\n");
        }
    }

    /// Writes `message`, then reads the line typed in answer.
    fn ask(&self, message: &str) -> io::Result<PromptOutcome> {
        match self.write_prompt(message)? {
            Ok(()) => self.read_line(),
            Err(ended) => Ok(ended),
        }
    }

    fn write_prompt(&self, message: &str) -> io::Result<Result<(), PromptOutcome>> {
        let prompt = format!("{message}: ");
        let mut rest = prompt.as_bytes();
        while !rest.is_empty() {
            let ready = match self.wait(PollFlags::OUT)? {
                Ok(ready) => ready,
                Err(ended) => return Ok(Err(ended)),
            };
            if hung_up(ready) {
                return Ok(Err(PromptOutcome::Cancelled));
            }
            match rustix::io::write(self.tty, rest) {
                Ok(written) => rest = &rest[written..],
                Err(Errno::AGAIN | Errno::INTR) => {}
                Err(err) => return Err(err.into()),
            }
        }
        Ok(Ok(()))
    }

    /// Reads up to the first newline, or to end of file (`^D`) if none comes.
    /// The line goes into a zeroizing buffer of fixed size that never grows,
    /// and one longer than `MAX_ANSWER_LEN` is refused rather than read in
    /// parts.
    fn read_line(&self) -> io::Result<PromptOutcome> {
        // One byte more than the longest answer: a line of exactly
        // `MAX_ANSWER_LEN` still has room for the newline that ends it.
        let mut buf = Zeroizing::new(vec![0u8; MAX_ANSWER_LEN + 1]);
        let mut len = 0;
        let end = loop {
            if len == buf.len() {
                return Err(too_long());
            }
            let ready = match self.wait(PollFlags::IN)? {
                Ok(ready) => ready,
                Err(ended) => return Ok(ended),
            };
            if hung_up(ready) {
                return Ok(PromptOutcome::Cancelled);
            }
            match rustix::io::read(self.tty, &mut buf[len..]) {
                Ok(0) => break len,
                Ok(read) => {
                    len += read;
                    if let Some(newline) = buf[..len].iter().position(|&byte| byte == b'\n') {
                        break newline;
                    }
                }
                Err(Errno::AGAIN | Errno::INTR) => {}
                Err(err) => return Err(err.into()),
            }
        };
        if end > MAX_ANSWER_LEN {
            return Err(too_long());
        }
        PromptOutcome::from_output(&buf[..end])
    }

    /// Waits until the terminal is ready for `events` and returns what it is
    /// ready for. `Err` is the way the prompt ended instead. A lock wins over
    /// everything else, so it beats an answer typed at the same moment.
    fn wait(&self, events: PollFlags) -> io::Result<Result<PollFlags, PromptOutcome>> {
        loop {
            let timeout = match self.deadline {
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Ok(Err(PromptOutcome::TimedOut));
                    }
                    Some(poll_timeout(left))
                }
                None => None,
            };
            let mut fds = [
                PollFd::new(&self.tty, events),
                PollFd::new(self.connection, PollFlags::IN),
                PollFd::new(self.cancel, PollFlags::IN),
            ];
            match poll(&mut fds, timeout.as_ref()) {
                Ok(_) => {}
                // A signal interrupted the wait: wait again, for the time
                // left until the same deadline.
                Err(Errno::INTR) => continue,
                Err(err) => return Err(err.into()),
            }
            if !fds[2].revents().is_empty() {
                return Ok(Err(PromptOutcome::Interrupted));
            }
            if !fds[1].revents().is_empty() {
                return Ok(Err(PromptOutcome::Cancelled));
            }
            if !fds[0].revents().is_empty() {
                return Ok(Ok(fds[0].revents()));
            }
        }
    }
}

/// Whether the terminal went away: its other end closed, or it is no longer
/// open. Nobody can answer then.
fn hung_up(ready: PollFlags) -> bool {
    ready.intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL)
}

fn too_long() -> io::Error {
    io::Error::new(
        ErrorKind::InvalidData,
        format!("answer exceeds {MAX_ANSWER_LEN} bytes"),
    )
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Write;
    use std::net::Shutdown;
    use std::sync::Arc;
    use std::time::Duration;

    use super::super::{Prompt, PromptQueue};
    use super::*;
    use crate::cancel::CancelSource;
    use crate::prompt::testing::{ClientTty, echoing, pty, question, read_until};
    use rustix::fs::fstat;
    use rustix::termios::InputModes;

    const MESSAGE: &str = "Unlock personal";

    /// What a requester passes: a terminal and the connection it passed it
    /// on. The test is the user at `master`, the terminal's other end, and
    /// `client` is the requester's end of the connection.
    struct Rig {
        master: File,
        client: UnixStream,
        backend: SecretTerminal,
    }

    fn rig() -> Rig {
        let (master, slave) = pty();
        let (client, daemon) = UnixStream::pair().expect("connection");
        let terminal = Terminal::new(slave, &daemon).expect("a terminal");
        Rig {
            master,
            client,
            backend: SecretTerminal::new(terminal),
        }
    }

    fn type_line(master: &mut File, line: &str) {
        master.write_all(line.as_bytes()).expect("type");
    }

    fn answer(outcome: io::Result<PromptOutcome>) -> String {
        match outcome {
            Ok(PromptOutcome::Answer(answer)) => answer.as_str().to_string(),
            other => panic!("expected an answer, got {other:?}"),
        }
    }

    #[test]
    fn the_prompt_reads_the_typed_line_with_echo_off_and_restores_echo() {
        let Rig {
            mut master,
            client: _client,
            backend,
        } = rig();
        let source = CancelSource::new();
        let token = source.token();
        assert!(echoing(&master));

        let outcome = std::thread::scope(|scope| {
            let asking = scope.spawn(|| backend.show(&question(MESSAGE), None, &token));
            let screen = read_until(&mut master, "Unlock personal: ");
            assert!(!echoing(&master), "echo is off while the prompt is up");
            type_line(&mut master, "hunter2\n");
            let outcome = asking.join().expect("prompt thread");
            let after = read_until(&mut master, "\n");
            assert!(!screen.contains("hunter2") && !after.contains("hunter2"));
            outcome
        });

        assert_eq!(answer(outcome), "hunter2");
        assert!(echoing(&master), "echo is back");
    }

    /// Two prompts on one terminal: the first to end leaves echo off for the
    /// one still waiting, and echo comes back when the last ends.
    #[test]
    fn echo_stays_off_until_the_last_prompt_on_a_terminal_ends() {
        let (mut master, slave) = pty();
        let (first_client, first_connection) = UnixStream::pair().expect("connection");
        let (_second_client, second_connection) = UnixStream::pair().expect("connection");
        let first = SecretTerminal::new(
            Terminal::new(slave.try_clone().expect("dup"), &first_connection).expect("a terminal"),
        );
        let second =
            SecretTerminal::new(Terminal::new(slave, &second_connection).expect("a terminal"));
        let source = CancelSource::new();
        let token = source.token();
        // So that a failed assertion ends the prompts instead of hanging.
        let deadline = Some(Instant::now() + Duration::from_secs(10));
        assert!(echoing(&master));

        std::thread::scope(|scope| {
            let asking_first = scope.spawn(|| first.show(&question("First"), deadline, &token));
            read_until(&mut master, "First: ");
            let asking_second = scope.spawn(|| second.show(&question("Second"), deadline, &token));
            read_until(&mut master, "Second: ");
            assert!(!echoing(&master), "echo is off while both prompts are up");

            // The first requester leaves.
            first_client.shutdown(Shutdown::Write).expect("shutdown");
            let outcome = asking_first.join().expect("prompt thread");
            assert!(
                matches!(outcome, Ok(PromptOutcome::Cancelled)),
                "{outcome:?}"
            );
            assert!(
                !echoing(&master),
                "echo stays off while the second prompt waits"
            );
            // The line the first prompt left open.
            read_until(&mut master, "\r\n");

            type_line(&mut master, "hunter2\n");
            let outcome = asking_second.join().expect("prompt thread");
            assert_eq!(answer(outcome), "hunter2");
            let screen = read_until(&mut master, "\r\n");
            assert!(!screen.contains("hunter2"), "{screen:?}");
        });

        assert!(echoing(&master), "echo is back once both have ended");
    }

    /// Two prompts on two terminals, each passed as a descriptor opened on
    /// `/dev/tty` from a session of its own, as `kpa unlock` passes its
    /// terminal. Both descriptors have the same `st_rdev`, so only the
    /// terminal's own device tells them apart. Echo is off on both while both
    /// wait, and each terminal has its own modes back when its own prompt
    /// ends, whichever ends first.
    fn two_terminals_through_dev_tty(first_ends_first: bool) {
        let (mut master_1, slave_1) = pty();
        let (mut master_2, slave_2) = pty();
        let client_1 = ClientTty::start(slave_1);
        let client_2 = ClientTty::start(slave_2);
        assert_eq!(
            fstat(&client_1.fd).expect("fstat").st_rdev,
            fstat(&client_2.fd).expect("fstat").st_rdev,
            "descriptors opened on /dev/tty look the same to fstat"
        );
        let (leaves_1, connection_1) = UnixStream::pair().expect("connection");
        let (leaves_2, connection_2) = UnixStream::pair().expect("connection");
        let prompt_1 = SecretTerminal::new(
            Terminal::new(client_1.fd.try_clone().expect("dup"), &connection_1).expect("terminal"),
        );
        let prompt_2 = SecretTerminal::new(
            Terminal::new(client_2.fd.try_clone().expect("dup"), &connection_2).expect("terminal"),
        );
        let source = CancelSource::new();
        let token = source.token();
        // So that a failed assertion ends the prompts instead of hanging.
        let deadline = Some(Instant::now() + Duration::from_secs(10));
        assert!(echoing(&master_1) && echoing(&master_2));

        std::thread::scope(|scope| {
            let asking_1 = scope.spawn(|| prompt_1.show(&question("First"), deadline, &token));
            read_until(&mut master_1, "First: ");
            let asking_2 = scope.spawn(|| prompt_2.show(&question("Second"), deadline, &token));
            read_until(&mut master_2, "Second: ");
            assert!(!echoing(&master_1), "echo is off on the first terminal");
            assert!(!echoing(&master_2), "echo is off on the second terminal");

            let (leaves, asking, ended, other) = if first_ends_first {
                (&leaves_1, asking_1, &master_1, (&master_2, asking_2))
            } else {
                (&leaves_2, asking_2, &master_2, (&master_1, asking_1))
            };
            leaves.shutdown(Shutdown::Write).expect("shutdown");
            let outcome = asking.join().expect("prompt thread");
            assert!(
                matches!(outcome, Ok(PromptOutcome::Cancelled)),
                "{outcome:?}"
            );
            assert!(echoing(ended), "echo is back on the terminal that ended");
            assert!(!echoing(other.0), "echo stays off on the other terminal");

            let (leaves, ended) = if first_ends_first {
                (&leaves_2, &master_2)
            } else {
                (&leaves_1, &master_1)
            };
            leaves.shutdown(Shutdown::Write).expect("shutdown");
            let outcome = other.1.join().expect("prompt thread");
            assert!(
                matches!(outcome, Ok(PromptOutcome::Cancelled)),
                "{outcome:?}"
            );
            assert!(echoing(ended), "echo is back on the other terminal");
        });
        assert!(echoing(&master_1) && echoing(&master_2));
    }

    #[test]
    fn prompts_on_two_terminals_each_keep_their_own_modes_first_ending_first() {
        two_terminals_through_dev_tty(true);
    }

    #[test]
    fn prompts_on_two_terminals_each_keep_their_own_modes_second_ending_first() {
        two_terminals_through_dev_tty(false);
    }

    /// Makes `master`'s terminal differ from any other's in a mode no prompt
    /// touches, so that putting back the wrong terminal's modes shows.
    fn mark(master: &File, on: bool) {
        let mut modes = tcgetattr(master).expect("tcgetattr");
        modes.input_modes.set(InputModes::INPCK, on);
        tcsetattr(master, OptionalActions::Now, &modes).expect("tcsetattr");
    }

    /// The modes a prompt may change or has to keep, as the master sees them.
    fn modes(master: &File) -> (InputModes, LocalModes) {
        let modes = tcgetattr(master).expect("tcgetattr");
        (modes.input_modes, modes.local_modes)
    }

    fn blocking(tty: impl AsFd) -> bool {
        !fcntl_getfl(tty).expect("flags").contains(OFlags::NONBLOCK)
    }

    /// [`TerminalMode::set_with`] with nothing paused or failed.
    fn set<'a>(
        registry: &'a Registry,
        tty: BorrowedFd<'a>,
        key: TerminalId,
    ) -> io::Result<TerminalMode<'a>> {
        TerminalMode::set_with(registry, tty, key, &|_| Ok(()))
    }

    /// How many duplicated descriptors `registry` holds.
    fn held(registry: &Registry) -> usize {
        registry
            .groups()
            .values()
            .map(|prompts| prompts.changes.len())
            .sum()
    }

    /// Two terminals that report one device number, as two in different pty
    /// file systems do: each has echo off while a prompt is on it, each has
    /// its own modes back and neither is given the other's, and echo comes
    /// back on both when the last prompt on either ends.
    fn two_terminals_of_one_number(first_ends_first: bool) {
        let registry = Registry::new(MAX_HELD);
        let (master_1, slave_1) = pty();
        let (master_2, slave_2) = pty();
        mark(&master_1, true);
        mark(&master_2, false);
        let (before_1, before_2) = (modes(&master_1), modes(&master_2));

        let prompt_1 = set(&registry, slave_1.as_fd(), 7).expect("first");
        let prompt_2 = set(&registry, slave_2.as_fd(), 7).expect("second");
        assert!(!echoing(&master_1), "echo is off on the first terminal");
        assert!(!echoing(&master_2), "echo is off on the second terminal");
        assert!(!blocking(&slave_1) && !blocking(&slave_2));

        let (first, last) = if first_ends_first {
            (prompt_1, prompt_2)
        } else {
            (prompt_2, prompt_1)
        };
        drop(first);
        assert!(
            !echoing(&master_1) && !echoing(&master_2),
            "echo stays off while a prompt is still on a terminal of that number"
        );
        assert!(
            !blocking(&slave_1) && !blocking(&slave_2),
            "a description stays non-blocking while a prompt is still on a terminal of that number"
        );
        drop(last);
        assert_eq!(modes(&master_1), before_1);
        assert_eq!(modes(&master_2), before_2);
        assert!(blocking(&slave_1) && blocking(&slave_2));
        assert!(registry.groups().is_empty());
    }

    #[test]
    fn terminals_of_one_device_number_each_get_their_own_modes_back_first_ending_first() {
        two_terminals_of_one_number(true);
    }

    #[test]
    fn terminals_of_one_device_number_each_get_their_own_modes_back_second_ending_first() {
        two_terminals_of_one_number(false);
    }

    /// What someone sets on a terminal while its echo is held off survives
    /// the restore: only echo is turned back on.
    #[test]
    fn a_late_restore_turns_only_echo_back_on() {
        let registry = Registry::new(MAX_HELD);
        let (master_1, slave_1) = pty();
        let (_master_2, slave_2) = pty();
        let first = set(&registry, slave_1.as_fd(), 7).expect("first");
        let second = set(&registry, slave_2.as_fd(), 7).expect("second");
        drop(first);
        mark(&master_1, true);
        let marked = modes(&master_1).0;

        drop(second);

        let (input, local) = modes(&master_1);
        assert_eq!(input, marked, "a mode set meanwhile is kept");
        assert!(local.contains(LocalModes::ECHO), "echo is back");
    }

    /// One terminal reached through `/dev/tty` and through its pts node: one
    /// count, echo off and both descriptions non-blocking until the last
    /// prompt ends.
    #[test]
    fn a_dev_tty_open_and_a_pts_node_open_of_one_terminal_share_their_prompts() {
        let (master, slave) = pty();
        let client = ClientTty::start(slave.try_clone().expect("dup"));
        let (through_dev_tty, through_node) = (client.fd.as_fd(), slave.as_fd());
        assert_eq!(
            terminal_id(through_dev_tty).expect("id"),
            terminal_id(through_node).expect("id"),
            "one terminal has one device number whichever node it is opened through"
        );
        mark(&master, true);
        let before = modes(&master);

        let first = TerminalMode::set(through_dev_tty).expect("first");
        let second = TerminalMode::set(through_node).expect("second");
        assert!(!echoing(&master));
        assert!(!blocking(through_dev_tty) && !blocking(through_node));

        drop(first);
        assert!(!echoing(&master), "echo stays off for the prompt still up");
        assert!(
            !blocking(through_dev_tty) && !blocking(through_node),
            "a description stays non-blocking while a prompt is still on the terminal"
        );
        drop(second);
        assert_eq!(modes(&master), before);
        assert!(blocking(through_dev_tty) && blocking(through_node));
    }

    /// Two prompts on two descriptions of one terminal: the one that made its
    /// description non-blocking ends first, and the description stays so until
    /// the last prompt on the device number ends, in either order of ending.
    fn two_descriptions_are_blocking_again_with_the_last_prompt(first_ends_first: bool) {
        let registry = Registry::new(MAX_HELD);
        let (master, slave) = pty();
        let other = ClientTty::start(slave.try_clone().expect("dup"));
        let first = set(&registry, slave.as_fd(), 7).expect("first");
        let second = set(&registry, other.fd.as_fd(), 7).expect("second");
        assert!(!blocking(&slave) && !blocking(&other.fd));

        let (ending, last) = if first_ends_first {
            (first, second)
        } else {
            (second, first)
        };
        drop(ending);
        assert!(!blocking(&slave) && !blocking(&other.fd));
        assert!(!echoing(&master));
        drop(last);
        assert!(blocking(&slave) && blocking(&other.fd));
        assert!(echoing(&master));
    }

    #[test]
    fn two_descriptions_are_blocking_again_with_the_last_prompt_first_ending_first() {
        two_descriptions_are_blocking_again_with_the_last_prompt(true);
    }

    #[test]
    fn two_descriptions_are_blocking_again_with_the_last_prompt_second_ending_first() {
        two_descriptions_are_blocking_again_with_the_last_prompt(false);
    }

    /// A terminal that did not echo before any prompt is left not echoing:
    /// nothing is put back that the prompt did not take.
    #[test]
    fn a_terminal_that_was_not_echoing_is_left_that_way() {
        let registry = Registry::new(MAX_HELD);
        let (master, slave) = pty();
        let mut quiet = tcgetattr(&master).expect("tcgetattr");
        quiet.local_modes.remove(LocalModes::ECHO);
        tcsetattr(&master, OptionalActions::Now, &quiet).expect("tcsetattr");
        let before = modes(&master);

        let prompt = set(&registry, slave.as_fd(), 7).expect("prompt");
        assert!(!blocking(&slave));
        assert_eq!(held(&registry), 1, "only the flag is to be put back");
        drop(prompt);

        assert_eq!(modes(&master), before);
        assert!(!echoing(&master));
        assert!(blocking(&slave));
    }

    /// A terminal that hung up before its prompt ended can't be written to,
    /// and ending the prompt still clears its entry.
    #[test]
    fn a_terminal_that_hung_up_is_not_a_problem_for_the_restore() {
        let registry = Registry::new(MAX_HELD);
        let (master, slave) = pty();
        let prompt = set(&registry, slave.as_fd(), 7).expect("prompt");
        drop(master);
        drop(prompt);
        assert!(registry.groups().is_empty());
    }

    /// While one prompt stays up on a device number, prompts that come and go
    /// on other terminals of that number leave their duplicated descriptors
    /// behind until it ends, up to a limit: past it a prompt that would turn
    /// echo off is refused and its terminal is left alone, and what was held
    /// is released when the last prompt ends.
    #[test]
    fn the_descriptors_held_for_a_device_number_are_bounded() {
        const MAX: usize = 4;
        let registry = Registry::new(MAX);
        let (holder_master, holder_slave) = pty();
        let holder = set(&registry, holder_slave.as_fd(), 7).expect("holder");
        let mut others = Vec::new();
        for _ in 1..MAX {
            let (master, slave) = pty();
            set(&registry, slave.as_fd(), 7).expect("a prompt that ends");
            others.push((master, slave));
        }
        assert_eq!(held(&registry), MAX);

        let (master, slave) = pty();
        assert!(set(&registry, slave.as_fd(), 7).is_err());
        assert!(echoing(&master) && blocking(&slave), "left alone");
        assert_eq!(held(&registry), MAX);
        // A prompt that changes nothing needs nothing held: a terminal that
        // is not echoing, on a description that is non-blocking already.
        let mut quiet = tcgetattr(&master).expect("tcgetattr");
        quiet.local_modes.remove(LocalModes::ECHO);
        tcsetattr(&master, OptionalActions::Now, &quiet).expect("tcsetattr");
        let flags = fcntl_getfl(&slave).expect("flags");
        fcntl_setfl(&slave, flags | OFlags::NONBLOCK).expect("non-blocking");
        drop(set(&registry, slave.as_fd(), 7).expect("nothing to hold"));
        assert_eq!(held(&registry), MAX);

        assert!(!echoing(&holder_master));
        drop(holder);
        assert_eq!(held(&registry), 0);
        assert!(registry.groups().is_empty());
        assert!(echoing(&holder_master));
        assert!(others.iter().all(|(master, _)| echoing(master)));
    }

    /// A prompt that has only to make its description non-blocking counts
    /// against the limit and is refused at it, as one that turns echo off is.
    #[test]
    fn a_prompt_that_only_needs_the_flag_change_is_refused_at_the_limit() {
        let registry = Registry::new(1);
        let quiet = |master: &File| {
            let mut modes = tcgetattr(master).expect("tcgetattr");
            modes.local_modes.remove(LocalModes::ECHO);
            tcsetattr(master, OptionalActions::Now, &modes).expect("tcsetattr");
        };
        let (holder_master, holder_slave) = pty();
        quiet(&holder_master);
        let holder = set(&registry, holder_slave.as_fd(), 7).expect("holder");
        assert_eq!(held(&registry), 1, "only the flag was changed");
        let (master, slave) = pty();
        quiet(&master);

        let refused = set(&registry, slave.as_fd(), 7);

        assert!(refused.is_err());
        assert!(blocking(&slave), "left alone");
        assert_eq!(held(&registry), 1);
        drop(holder);
        assert!(blocking(&holder_slave));
    }

    /// Only the non-blocking flag is cleared when it is put back: a flag set
    /// on the description meanwhile stays.
    #[test]
    fn only_the_non_blocking_flag_is_cleared_when_it_is_put_back() {
        let registry = Registry::new(MAX_HELD);
        let (_master, slave) = pty();
        let prompt = set(&registry, slave.as_fd(), 7).expect("prompt");
        let flags = fcntl_getfl(&slave).expect("flags");
        fcntl_setfl(&slave, flags | OFlags::APPEND).expect("append");

        drop(prompt);

        let flags = fcntl_getfl(&slave).expect("flags");
        assert!(flags.contains(OFlags::APPEND), "{flags:?}");
        assert!(!flags.contains(OFlags::NONBLOCK), "{flags:?}");
    }

    /// The end of the last prompt on a device number puts things back while
    /// holding the lock that a starting prompt takes to read the terminal:
    /// a prompt that starts meanwhile waits, then finds echo on and turns it
    /// off, instead of reading "off" and having it turned on under it.
    #[test]
    fn a_prompt_that_starts_while_the_last_one_ends_waits_for_the_restore() {
        let registry = Registry::new(MAX_HELD);
        let (master, slave) = pty();
        let twin = slave.try_clone().expect("dup");
        let first = set(&registry, slave.as_fd(), 7).expect("first");
        let (restoring_tx, restoring_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel();
        let (started_tx, started_rx) = std::sync::mpsc::channel();

        std::thread::scope(|scope| {
            let (registry, twin) = (&registry, &twin);
            let ending = scope.spawn(move || {
                first.end_with(&|step| {
                    if step == Step::Restore {
                        restoring_tx.send(()).expect("announce");
                        go_rx.recv().expect("go");
                    }
                    Ok(())
                });
                std::mem::forget(first);
            });
            restoring_rx.recv().expect("the last prompt is restoring");
            let starting = scope.spawn(move || {
                let second = set(registry, twin.as_fd(), 7).expect("second");
                started_tx.send(()).expect("started");
                second
            });
            let started_early = started_rx.recv_timeout(Duration::from_millis(300)).is_ok();
            // Released before the assertion, so that a failure fails the test
            // instead of leaving the restoring prompt waiting.
            go_tx.send(()).expect("go");
            ending.join().expect("the first prompt ends");
            let second = starting.join().expect("the second prompt starts");
            assert!(
                !started_early,
                "a prompt started while the last one was restoring"
            );
            assert!(!echoing(&master), "echo is off for the prompt that started");
            drop(second);
        });
        assert!(echoing(&master));
    }

    #[test]
    fn an_empty_line_is_an_empty_answer() {
        let Rig {
            mut master,
            client: _client,
            backend,
        } = rig();
        let source = CancelSource::new();
        let token = source.token();

        let outcome = std::thread::scope(|scope| {
            let asking = scope.spawn(|| backend.show(&question(MESSAGE), None, &token));
            read_until(&mut master, "Unlock personal: ");
            type_line(&mut master, "\n");
            asking.join().expect("prompt thread")
        });

        assert_eq!(answer(outcome), "");
    }

    #[test]
    fn an_unanswered_prompt_times_out_and_restores_echo() {
        let rig = rig();
        let source = CancelSource::new();
        let started = Instant::now();

        let outcome = rig.backend.show(
            &question(MESSAGE),
            Some(Instant::now() + Duration::from_millis(200)),
            &source.token(),
        );

        assert!(
            matches!(outcome, Ok(PromptOutcome::TimedOut)),
            "{outcome:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(echoing(&rig.master));
    }

    #[test]
    fn a_lock_ends_the_prompt_and_restores_echo() {
        let rig = rig();
        let source = CancelSource::new();
        let token = source.token();
        let started = Instant::now();

        let outcome = std::thread::scope(|scope| {
            let asking = scope.spawn(|| rig.backend.show(&question(MESSAGE), None, &token));
            std::thread::sleep(Duration::from_millis(200));
            drop(source);
            asking.join().expect("prompt thread")
        });

        assert!(
            matches!(outcome, Ok(PromptOutcome::Interrupted)),
            "{outcome:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(echoing(&rig.master));
    }

    /// A prompt whose token is cancelled already never touches the terminal.
    #[test]
    fn a_prompt_cancelled_before_it_starts_leaves_the_terminal_alone() {
        let mut rig = rig();
        let source = CancelSource::new();
        let token = source.token();
        drop(source);

        let outcome = rig.backend.show(&question(MESSAGE), None, &token);

        assert!(
            matches!(outcome, Ok(PromptOutcome::Interrupted)),
            "{outcome:?}"
        );
        // Typed now, with echo still on: the screen shows the typing and
        // nothing from the prompt.
        type_line(&mut rig.master, "x\n");
        assert_eq!(read_until(&mut rig.master, "x\r\n"), "x\r\n");
    }

    #[test]
    fn the_requester_closing_its_connection_ends_the_prompt_and_restores_echo() {
        let rig = rig();
        let source = CancelSource::new();
        let token = source.token();
        let started = Instant::now();

        let outcome = std::thread::scope(|scope| {
            let asking = scope.spawn(|| rig.backend.show(&question(MESSAGE), None, &token));
            std::thread::sleep(Duration::from_millis(200));
            // What a client that caught `^C` does: shut its end and wait.
            rig.client.shutdown(Shutdown::Write).expect("shutdown");
            asking.join().expect("prompt thread")
        });

        assert!(
            matches!(outcome, Ok(PromptOutcome::Cancelled)),
            "{outcome:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(echoing(&rig.master));
    }

    #[test]
    fn the_terminal_hanging_up_cancels_the_prompt() {
        let Rig {
            master,
            client: _client,
            backend,
        } = rig();
        let source = CancelSource::new();
        let token = source.token();

        let outcome = std::thread::scope(|scope| {
            let asking = scope.spawn(|| backend.show(&question(MESSAGE), None, &token));
            std::thread::sleep(Duration::from_millis(200));
            drop(master);
            asking.join().expect("prompt thread")
        });

        assert!(
            matches!(outcome, Ok(PromptOutcome::Cancelled)),
            "{outcome:?}"
        );
    }

    /// Writes to `tty` until the terminal takes no more, with nobody reading
    /// the other end, and leaves the description's flags as they were.
    fn fill_output(tty: BorrowedFd<'_>) {
        let flags = fcntl_getfl(tty).expect("flags");
        fcntl_setfl(tty, flags | OFlags::NONBLOCK).expect("non-blocking");
        let filler = [b'.'; 4096];
        let mut filled = 0;
        while rustix::io::write(tty, &filler).is_ok() {
            filled += filler.len();
            assert!(filled < 16 * 1024 * 1024, "the pty never filled up");
        }
        fcntl_setfl(tty, flags).expect("blocking again");
    }

    /// A prompt that starts as the last other prompt on its terminal ends
    /// reads the terminal's modes under the lock the other's end takes, so it
    /// can't read "echo off" and then have echo turned on under it. The seam
    /// holds the starting prompt after it has read the modes while the other
    /// ends.
    #[test]
    fn a_prompt_that_starts_as_the_last_other_one_ends_has_echo_off() {
        let registry = Registry::new(MAX_HELD);
        let (master, slave) = pty();
        let twin = slave.try_clone().expect("dup");
        let first = set(&registry, slave.as_fd(), 7).expect("first");
        let (read_tx, read_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel();

        let second = std::thread::scope(|scope| {
            let (registry, twin) = (&registry, &twin);
            let starting = scope.spawn(move || {
                TerminalMode::set_with(registry, twin.as_fd(), 7, &|step| {
                    if step == Step::Read {
                        read_tx.send(()).expect("announce");
                        go_rx.recv().expect("go");
                        // Long enough for the other prompt's end to run, if
                        // nothing stops it.
                        std::thread::sleep(Duration::from_millis(300));
                    }
                    Ok(())
                })
            });
            read_rx
                .recv()
                .expect("the second prompt has read the modes");
            let ending = scope.spawn(|| drop(first));
            go_tx.send(()).expect("go");
            ending.join().expect("the first prompt ends");
            starting
                .join()
                .expect("the second prompt starts")
                .expect("set")
        });

        assert!(!echoing(&master), "echo is off for the prompt that started");
        drop(second);
        assert!(echoing(&master));
    }

    /// A failed change leaves the terminal and the prompts on it as they
    /// were found, whichever step fails: nothing is turned on under a prompt
    /// still reading, and the description is blocking again.
    fn a_failed_change_leaves_things_as_found(failing: Step) {
        let registry = Registry::new(MAX_HELD);
        let (master, slave) = pty();
        let client = ClientTty::start(slave.try_clone().expect("dup"));
        let first = set(&registry, slave.as_fd(), 7).expect("first");
        // Something turns echo back on, so that the second prompt has to
        // turn it off.
        let mut echo = tcgetattr(&master).expect("tcgetattr");
        echo.local_modes.insert(LocalModes::ECHO);
        tcsetattr(&master, OptionalActions::Now, &echo).expect("tcsetattr");
        let before = modes(&master);

        let refused = TerminalMode::set_with(&registry, client.fd.as_fd(), 7, &|step| {
            if step == Step::Flags {
                assert!(echoing(&master), "echo is not touched before the flags");
            }
            if step == failing {
                Err(io::Error::other("refused"))
            } else {
                Ok(())
            }
        });

        assert!(refused.is_err());
        assert_eq!(modes(&master), before);
        assert!(blocking(&client.fd), "the description is blocking again");
        assert_eq!(registry.groups()[&7].count, 1, "only the first is up");
        drop(first);
        assert!(echoing(&master), "the first prompt's echo is back");
    }

    #[test]
    fn a_refused_flag_change_leaves_things_as_found() {
        a_failed_change_leaves_things_as_found(Step::Flags);
    }

    #[test]
    fn a_refused_echo_change_leaves_things_as_found() {
        a_failed_change_leaves_things_as_found(Step::Echo);
    }

    /// The prompt that was up first keeps echo off when a prompt that starts
    /// on its terminal fails.
    #[test]
    fn a_prompt_that_fails_to_start_leaves_echo_off_for_the_one_up() {
        let registry = Registry::new(MAX_HELD);
        let (master, slave) = pty();
        let client = ClientTty::start(slave.try_clone().expect("dup"));
        let first = set(&registry, slave.as_fd(), 7).expect("first");

        let refused = TerminalMode::set_with(&registry, client.fd.as_fd(), 7, &|step| {
            if step == Step::Flags {
                Err(io::Error::other("refused"))
            } else {
                Ok(())
            }
        });

        assert!(refused.is_err());
        assert!(!echoing(&master), "echo stays off for the first prompt");
        drop(first);
        assert!(echoing(&master));
    }

    /// A description two prompts share (two requests that passed one
    /// descriptor) is made blocking again by the last of them, in either
    /// order, and not while one of them is still on it.
    fn a_shared_description_is_blocking_again_with_the_last_prompt(first_ends_first: bool) {
        let registry = Registry::new(MAX_HELD);
        let (_master, slave) = pty();
        let twin = slave.try_clone().expect("dup");
        let first = set(&registry, slave.as_fd(), 7).expect("first");
        let second = set(&registry, twin.as_fd(), 7).expect("second");
        assert!(!blocking(&slave) && !blocking(&twin));

        let (ending, last) = if first_ends_first {
            (first, second)
        } else {
            (second, first)
        };
        drop(ending);
        assert!(!blocking(&slave), "still non-blocking for the prompt left");
        drop(last);
        assert!(blocking(&slave) && blocking(&twin));
    }

    #[test]
    fn a_shared_description_is_blocking_again_with_the_last_prompt_first_ending_first() {
        a_shared_description_is_blocking_again_with_the_last_prompt(true);
    }

    #[test]
    fn a_shared_description_is_blocking_again_with_the_last_prompt_second_ending_first() {
        a_shared_description_is_blocking_again_with_the_last_prompt(false);
    }

    /// Two prompts on one description, on a terminal that takes no output:
    /// each ends at its own deadline, the trailing newline included, and the
    /// first to end doesn't make the description blocking under the second.
    #[test]
    fn two_prompts_on_one_description_end_by_their_deadlines_on_a_terminal_that_takes_no_output() {
        let (master, slave) = pty();
        fill_output(slave.as_fd());
        let (_first_client, first_connection) = UnixStream::pair().expect("connection");
        let (_second_client, second_connection) = UnixStream::pair().expect("connection");
        let first = SecretTerminal::new(
            Terminal::new(slave.try_clone().expect("dup"), &first_connection).expect("terminal"),
        );
        let second =
            SecretTerminal::new(Terminal::new(slave, &second_connection).expect("terminal"));
        let source = CancelSource::new();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        for (name, backend, millis) in [("first", first, 300), ("second", second, 600)] {
            let token = source.token();
            let done = done_tx.clone();
            // Detached, so that a prompt that never ends fails the test
            // instead of hanging it.
            std::thread::spawn(move || {
                let deadline = Some(Instant::now() + Duration::from_millis(millis));
                let outcome = backend.show(&question(name), deadline, &token);
                let _ = done.send((name, outcome));
            });
        }

        for _ in 0..2 {
            let (name, outcome) = done_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("a prompt that took no output ended by its deadline");
            assert!(
                matches!(outcome, Ok(PromptOutcome::TimedOut)),
                "{name}: {outcome:?}"
            );
        }
        assert!(echoing(&master));
    }

    /// A peer that makes the description blocking again while its prompt is
    /// up can't make the prompt's last write wait for a terminal that takes
    /// no output either.
    #[test]
    fn a_description_made_blocking_under_a_prompt_does_not_hold_its_last_write() {
        let (master, slave) = pty();
        fill_output(slave.as_fd());
        let peers = slave.try_clone().expect("dup");
        let (_client, connection) = UnixStream::pair().expect("connection");
        let backend = SecretTerminal::new(Terminal::new(slave, &connection).expect("terminal"));
        let source = CancelSource::new();
        let token = source.token();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let deadline = Some(Instant::now() + Duration::from_millis(500));
            let _ = done_tx.send(backend.show(&question("Held"), deadline, &token));
        });
        // The prompt is up once it has made the description non-blocking.
        let up = Instant::now() + Duration::from_secs(5);
        while blocking(&peers) {
            assert!(Instant::now() < up, "the prompt never started");
            std::thread::sleep(Duration::from_millis(5));
        }
        let flags = fcntl_getfl(&peers).expect("flags");
        fcntl_setfl(&peers, flags - OFlags::NONBLOCK).expect("blocking");

        let outcome = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the prompt ended by its deadline");

        assert!(
            matches!(outcome, Ok(PromptOutcome::TimedOut)),
            "{outcome:?}"
        );
        assert!(echoing(&master));
        drop(source);
    }

    /// A lock ends both, on the same terminal.
    #[test]
    fn a_lock_ends_two_prompts_on_one_description_on_a_terminal_that_takes_no_output() {
        let (master, slave) = pty();
        fill_output(slave.as_fd());
        let (_first_client, first_connection) = UnixStream::pair().expect("connection");
        let (_second_client, second_connection) = UnixStream::pair().expect("connection");
        let first = SecretTerminal::new(
            Terminal::new(slave.try_clone().expect("dup"), &first_connection).expect("terminal"),
        );
        let second =
            SecretTerminal::new(Terminal::new(slave, &second_connection).expect("terminal"));
        let source = CancelSource::new();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        for (name, backend) in [("first", first), ("second", second)] {
            let token = source.token();
            let done = done_tx.clone();
            std::thread::spawn(move || {
                let outcome = backend.show(&question(name), None, &token);
                let _ = done.send((name, outcome));
            });
        }
        std::thread::sleep(Duration::from_millis(200));

        drop(source);

        for _ in 0..2 {
            let (name, outcome) = done_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("a lock ended the prompt");
            assert!(
                matches!(outcome, Ok(PromptOutcome::Interrupted)),
                "{name}: {outcome:?}"
            );
        }
        assert!(echoing(&master));
    }

    /// No descriptor the registry keeps is inherited by a program the daemon
    /// starts: the duplicates a prompt keeps while it is up and after it has
    /// ended are close-on-exec.
    #[test]
    fn the_duplicates_kept_are_close_on_exec() {
        let registry = Registry::new(MAX_HELD);
        let (_master, slave) = pty();
        let (_other_master, other_slave) = pty();
        let holder = set(&registry, other_slave.as_fd(), 7).expect("holder");
        let prompt = set(&registry, slave.as_fd(), 7).expect("prompt");
        let close_on_exec = |fd: &OwnedFd| {
            rustix::io::fcntl_getfd(fd)
                .expect("flags")
                .contains(rustix::io::FdFlags::CLOEXEC)
        };
        {
            let groups = registry.groups();
            assert_eq!(groups[&7].changes.len(), 2);
            assert!(
                groups[&7]
                    .changes
                    .iter()
                    .all(|change| close_on_exec(&change.tty))
            );
        }

        drop(prompt);

        let groups = registry.groups();
        assert_eq!(groups[&7].changes.len(), 2);
        assert!(
            groups[&7]
                .changes
                .iter()
                .all(|change| close_on_exec(&change.tty))
        );
        drop(groups);
        drop(holder);
    }

    /// A terminal that never takes the prompt can't hold the unlock forever:
    /// the write waits only until the deadline.
    #[test]
    fn a_terminal_that_takes_no_output_still_times_out() {
        let rig = rig();
        let tty = rig.backend.terminal.fd().as_fd();
        fill_output(tty);
        let source = CancelSource::new();
        let started = Instant::now();

        let outcome = rig.backend.show(
            &question(MESSAGE),
            Some(Instant::now() + Duration::from_millis(300)),
            &source.token(),
        );

        assert!(
            matches!(outcome, Ok(PromptOutcome::TimedOut)),
            "{outcome:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(echoing(&rig.master));
    }

    /// The buffer never grows: a line over the limit is refused. Over a
    /// socket pair, since a real terminal's own line limit is close to this
    /// one but not the same.
    #[test]
    fn a_line_over_the_limit_is_refused_and_one_at_the_limit_is_not() {
        let read = |line: &[u8]| {
            let (mut typing, tty) = UnixStream::pair().expect("tty stand-in");
            let (_client, connection) = UnixStream::pair().expect("connection");
            let (_lock, cancel) = UnixStream::pair().expect("cancel");
            typing.write_all(line).expect("type");
            Asking {
                tty: tty.as_fd(),
                connection: &connection,
                cancel: &cancel,
                deadline: None,
            }
            .read_line()
        };

        let longest = "a".repeat(MAX_ANSWER_LEN);
        assert_eq!(answer(read(format!("{longest}\n").as_bytes())), longest);
        assert!(read("a".repeat(MAX_ANSWER_LEN + 1).as_bytes()).is_err());
        assert!(read(format!("{}\n", "a".repeat(MAX_ANSWER_LEN + 1)).as_bytes()).is_err());
    }

    #[test]
    fn an_answer_that_is_not_utf8_is_refused() {
        let (mut typing, tty) = UnixStream::pair().expect("tty stand-in");
        let (_client, connection) = UnixStream::pair().expect("connection");
        let (_lock, cancel) = UnixStream::pair().expect("cancel");
        typing.write_all(b"\xff\xfe\n").expect("type");

        let outcome = Asking {
            tty: tty.as_fd(),
            connection: &connection,
            cancel: &cancel,
            deadline: None,
        }
        .read_line();

        assert!(outcome.is_err());
    }

    /// A terminal prompt asks without taking the screen, so a prompt on
    /// screen that holds the queue doesn't hold it up.
    #[test]
    fn a_terminal_prompt_does_not_wait_for_the_queue() {
        let Rig {
            mut master,
            client: _client,
            backend,
        } = rig();
        let queue = Arc::new(PromptQueue::new());
        let source = CancelSource::new();
        let token = source.token();
        let _on_screen = queue.enter(&token).expect("enter").expect("a turn");
        let prompt = Prompt::new(Arc::clone(&queue), backend, Duration::from_secs(60));

        let outcome = std::thread::scope(|scope| {
            let asking = scope.spawn(|| prompt.ask(&question(MESSAGE), &token));
            read_until(&mut master, "Unlock personal: ");
            type_line(&mut master, "hunter2\n");
            asking.join().expect("prompt thread")
        });

        assert_eq!(answer(outcome), "hunter2");
    }

    /// The message reaches the terminal sanitized, like any prompt's.
    #[test]
    fn the_message_is_escaped_before_it_reaches_the_terminal() {
        let Rig {
            mut master,
            client: _client,
            backend,
        } = rig();
        let source = CancelSource::new();
        let token = source.token();
        let prompt = Prompt::new(
            Arc::new(PromptQueue::new()),
            backend,
            Duration::from_secs(60),
        );

        std::thread::scope(|scope| {
            let asking = scope.spawn(|| prompt.ask(&question("Unlock\u{1b}[2Jevil"), &token));
            let screen = read_until(&mut master, "evil: ");
            assert!(!screen.contains('\u{1b}'), "{screen:?}");
            assert!(screen.contains("\\u001b"), "{screen:?}");
            type_line(&mut master, "\n");
            let _ = asking.join().expect("prompt thread");
        });
    }
}
