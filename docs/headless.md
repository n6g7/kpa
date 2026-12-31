# kpa — headless use

kpa's `unlock` runs a graphical prompt and its `copy` offers the secret on
the clipboard (Wayland's on Linux, the pasteboard on a Mac), both of which
assume a desktop. This doc says where each request is asked and where a copy
lands when the requester is outside the desktop: an SSH session or a
terminal-server shell into the machine that runs kpa, or a machine with no
desktop session at all.

[`design.md`](./design.md) § Unlocking has the flow these rules plug into, and
§ Clipboard the offer. The SSH agent ([`ssh-agent.md`](./ssh-agent.md)) builds on
it: unlock on demand needs the prompt routing in § 3, and remote use needs the
terminal unlock in § 4. The claims are
[`threat-model.md`](./threat-model.md)'s (G-12, T-19).

## 2. Situations

| Requester                                     | `unlock`                                           | `copy`                   |
| --------------------------------------------- | -------------------------------------------------- | ------------------------ |
| Desktop, screen unlocked                      | Prompt on screen                                   | Offered on the clipboard |
| Desktop, screen locked                        | Terminal prompt (§ 4). No prompt behind the locker | Refused, `no_display`    |
| Outside the desktop, desk screen unlocked     | Terminal prompt                                    | Refused, `no_display`    |
| Outside the desktop, desk screen locked       | Terminal prompt                                    | Refused, `no_display`    |
| No display session at all                     | Terminal prompt                                    | Refused, `no_display`    |
| Outside the desktop, no terminal (a cron job) | Refused, `no_prompt`                               | Refused, `no_display`    |

"Terminal prompt" means the terminal the request passed. Without one, the
rows that ask on the terminal answer `no_prompt` too. `status`, `lock` and
`list` answer the same wherever the requester is, except for `status`'s
`can_copy` (§ 5).

Both operations ask where the user is, from the requester's
classification. A prompt must appear where someone can answer it, and a
secret must land where the requester can paste it. `copy` also needs the
display session unlocked (§ 5).

## 3. Telling the desktop from outside it

**On Linux**, kpa takes the peer's pid from the socket (`SO_PEERPIDFD` where
the kernel has it, `SO_PEERCRED` otherwise) and reads its cgroup from
`/proc/<pid>/cgroup`. A requester counts as **from the desktop** when a
display session exists (`User.Display` is not `/`) and the requester runs
in one of two places:

- inside `user@<uid>.service`, where the compositor and everything it
  spawns live;
- inside the display session's own scope.

Everything else is **outside the desktop**:

- an SSH session, which gets its own `session-N.scope`;
- a terminal server's shell. A terminal server either runs as a system
  service, outside the user's slice, or registers each connection as its
  own remote logind session, whose `session-N.scope` isn't the display
  session's;
- a cron job;
- anything at all while there is no display session.

A requester that exits before kpa reads its cgroup counts as outside. Any
failure to classify errs toward outside, which at worst asks for the
password on a terminal instead of on screen.

**On a Mac** there are no cgroups and no `/proc`. macOS gives every login a
session of its own (the audit session), which every process started in it
inherits and none can leave without root. The daemon reads the peer's uid
with `getpeereid` and its audit token from the socket (`LOCAL_PEERTOKEN`)
once, when it accepts the connection, and keeps the session's id from the
token. That id is the counterpart of the cgroup. A requester counts as
**from the desktop** when it runs in the daemon's own audit session, while
that session has graphic access (§ 7). The daemon is a launch agent in the
login session, so its session is the one the Dock, the terminals and the
browsers run in; an SSH session gets a session of its own, marked remote, with
no graphic access. A requester whose token can't be read counts as outside,
like one that exits before its cgroup is read. The command name `kpa ssh
pending` shows is the last component of the peer's executable path, read by
the audit token, or nothing.

| Requester on a Mac | Counts as |
| --- | --- |
| A terminal, a launcher, a browser or an app started in the session the user logged in to at the Mac | On the desktop |
| Someone using the Mac through Screen Sharing, in the user's own session | On the desktop |
| An SSH session to the Mac | Outside the desktop |
| A cron job, or a launchd job outside the login session | Outside the desktop |
| A multiplexer started at the Mac and attached over SSH | On the desktop (the limit below) |
| Anything, while `kpa serve` itself runs outside a login session | Outside: there is no display session |

**This decides where to ask, not who may ask.** A same-uid process can
launder work into another cgroup, through `systemd-run --user` or by asking
the compositor to spawn it. The most it gets from that is a prompt on
screen (NG-7), or a terminal prompt it has to answer itself.

**Limits**

- **A terminal server shared between the desk and remote clients** runs
  every shell under its own service or in its own logind sessions. Its
  shells count as outside even when used at the desk. So `kpa unlock`
  there asks on the terminal, and `kpa copy` there is refused. The
  launcher and desktop terminals are unaffected.
- **A multiplexer started from the desktop and attached over SSH** runs in
  the desktop's cgroup (on a Mac, its audit session). An unlock from it
  raises the graphical prompt on the desk's screen, which the remote user
  can't see. The prompt timeout (§ 6) bounds that. A `copy` from it lands on
  the desk's clipboard.
- **A graphical session that isn't the desk**, such as a remote desktop,
  counts as outside on Linux. logind names one display session per user, and
  a screen prompt opens with the daemon's own environment, on the desk. (On a
  Mac, Screen Sharing in the user's own session is the desk's.)

## 4. Unlocking from a terminal

The daemon asks for the password, on screen or on the requester's terminal,
and the password never crosses the socket or passes through the CLI.

**The terminal comes with the request.** Any request may pass one terminal
file descriptor, as `SCM_RIGHTS` ancillary data on the same `sendmsg` that
sends its JSON line. The JSON declares nothing. The daemon keeps the
descriptor in the request's `Requester` and uses it only if it has to ask. It
refuses a request that comes with more than one descriptor, or with one that
isn't a terminal (`isatty`), as `malformed_request`, and receives it
close-on-exec so a prompt program never inherits it. `kpa unlock <db>`
passes its controlling terminal, `/dev/tty`, when it has one, as `ssh` and
`sudo` find theirs, so redirecting stdin doesn't change which terminal it is.
No other command passes one.

macOS can't mark a received descriptor close-on-exec in the same call, so
there kpa sets the flag right after the receive. A lock (`spawn_gate`) covers
the receive and the flag, and every spawn of a prompt program takes it too, so
no program kpa starts inherits a requester's terminal in between. Linux needs
no such lock. A request with more than one descriptor is counted and refused
on both: the first read of a request leaves room for several, since macOS cuts
short a control message that doesn't fit. A terminal from an SSH session works
in the daemon, which sits in another session, if the descriptor is on the
terminal's own node. A descriptor opened on `/dev/tty` fails every call with
`EIO` once it is in another session, so on a Mac the CLI finds its controlling
terminal's device (`e_tdev` of `proc_pidinfo`), opens that node,
`/dev/ttysNNN`, and passes it. Such a descriptor is read and written through
itself alone, across sessions.

**Where the daemon asks.**

- On screen when the requester is on the desktop and the display session
  isn't known to be locked (§ 3). The terminal is ignored.
- Otherwise on the passed terminal.
- `"preferred_prompt":"terminal"`, which `kpa unlock --tty` sends, skips the
  screen: a desktop terminal asks to be asked on itself. The field sits
  beside `v` and `op` and has two values. `"screen"` is screen only, never
  the terminal.
- With nowhere to ask, `no_prompt`: no screen the requester may be asked on,
  and no terminal passed. `no_display` remains `copy`'s answer (§ 5).

**What the daemon does on the terminal.** It writes the prompt's message (the
one a screen prompt shows, such as `Unlock personal`, escaped the same way)
with echo off and reads one line. The terminal's modes are put back when the
last prompt on it ends (below). The prompt behaves like a screen prompt:

- any lock ends it (§ 6), and `password_prompt_timeout` applies;
- the requester closing its connection ends it too, as `prompt_cancelled`,
  and so does the terminal hanging up;
- it doesn't wait in the prompt queue, since it doesn't take the screen,
  but each database still allows one unlock at a time
  (`unlock_in_progress`, answered before the request is asked where to
  prompt, so it comes before `no_prompt`);
- an empty line is an empty password, the one way to reach a keyfile-only
  database from here, same as from the graphical prompt;
- the line goes into a fixed, zeroizing buffer of `MAX_ANSWER_LEN` bytes
  that never grows, and a longer one is refused.

The daemon never blocks on a terminal it doesn't own: it writes without
blocking, and every wait ends at the deadline, on a lock, when the
connection closes and when the terminal hangs up, with what the prompt
changed put back on each of those paths.

Each prompt looks at the descriptor it was passed and changes only what is
not as it needs. If echo is on, it turns it off. If the open file
description is blocking, it makes it non-blocking. It reads the terminal,
decides, changes it and records the change while holding the lock that every
other prompt's start and end takes, so no prompt reads the terminal between
another's turning echo on and its own turning it off. A change that fails
leaves the terminal as it was found. A prompt that finds echo already off, or
the description already non-blocking, because another prompt did it or
because the user had, changes nothing and puts nothing back.

What a prompt changed is put back once the last prompt on the device number
has ended, not when the prompt itself ends: the flag belongs to the open file
description, which prompts can share (two unlocks that passed the same
descriptor), and echo to the terminal, which other prompts may be on, and a
descriptor doesn't say which are which. A prompt that changed something keeps
a duplicate of its descriptor, with what it changed, and the last prompt to
end clears the non-blocking flag and turns echo on again through each. Only
those bits are written, so whatever else was set on the terminal or the
description meanwhile is kept. So two prompts can be on one terminal at once,
when two unlocks passed the same one (the same descriptor, two opens of
`/dev/tty`, or one of `/dev/tty` and one of the terminal's own node): echo
goes off with the first and comes back only when the last one ends, and a
terminal that was not echoing before any prompt is left not echoing. Prompts
on two different terminals each turn their own terminal's echo off.

No write waits on a terminal that takes no output: the prompt's message waits
for the terminal to be ready, up to the deadline, and the newline that ends
the line the prompt is on is written only if the terminal takes it at once,
whatever the description's flags are.

The daemon counts prompts per device number of the terminal (`TIOCGDEV`, which
gives a descriptor opened on `/dev/tty` its terminal's real device, where
`fstat` gives every one `/dev/tty`'s; on a Mac the node the CLI passes is the
terminal's own, so its `st_rdev` is the device). A device number does not identify a
terminal: a requester in another pty file system, such as a container's, can
pass a terminal that has the same number as another's. Such terminals are
each protected the same way: each has echo off while a prompt is on it. The
price is that echo comes back on all of them together, and their descriptions
stay non-blocking until then, when the last prompt on any of them ends, and
not when the prompt on that terminal ends. That can be as late as the other
prompts' deadlines (`password_prompt_timeout`), or as long as new prompts keep
arriving on the number, and it turns echo on under a program that turned it
off on the terminal in the meantime.

The duplicated descriptors stay open until then, so the daemon holds at most
64 of them at once across all device numbers, as many as it has connections.
A prompt that would change something while that many are held, whichever
terminals they are on, is refused as an `io` error, and its terminal is left
as it was; one that finds nothing to change needs nothing held and is not
refused.

**Interrupts.** While the daemon reads, `^C`, `^Z` and a terminal hang-up
reach the CLI, not the daemon. The CLI doesn't exit at once. It shuts the
write side of its connection and waits for the daemon to close it, which the
daemon does once the prompt has ended; the CLI then exits. By then the
terminal is back as it was, unless another prompt is still up on its device
number: the last prompt to end puts it back. Without that wait the shell
takes the terminal over while the daemon still reads from it, and the daemon
restores modes the shell has changed since. If the daemon hasn't closed
within 2 seconds (an estimate), the CLI exits anyway. A daemon asking on
screen takes no notice of the interrupt, so the CLI lingers that long after
`^C` there.

**Wrong passwords** fail with `wrong_credentials`, as from a screen prompt.
kpa adds no backoff: any same-uid process can already read the `.kdbx` and
guess offline (NG-6), so the socket is no better an oracle.

**Any same-uid requester can aim a prompt at any terminal it can open**,
including one the user is typing in. Nothing the user types there reaches the
requester, only whether it unlocked, so this is no more than what a same-uid
process can already do (NG-1, NG-7, T-19).

**Rejected alternatives**

- **The CLI reads the password and sends it in the request.** The master
  password would cross the socket and sit in the CLI's memory. Keeping it
  out of serde's unwipeable scratch buffers needs a base64 field, a
  hand-written deserializer and a pre-pass that refuses escapes. A daemon
  that reads it from the terminal itself needs none of that.
- **Running a terminal pinentry on the client's tty**, as `gpg-agent` does
  with `GPG_TTY`. The daemon's sandbox would have to allow opening
  arbitrary terminals. A passed descriptor needs no such permission.

## 5. Copying

`copy` succeeds only when both of these hold:

- the requester is on the desktop (§ 3);
- the display session is active and not locked: on Linux its `LockedHint` is
  false, and on a Mac it is on the console with its screen unlocked
  ([`design.md`](./design.md) § Locking).

Otherwise it fails with `no_display` and the clipboard is left alone. A
locker that only sends the `Lock` signal never reports the unlock (ASM-7),
so kpa can't track its state, and with such a locker only the requester
decides. The `Lock` signal still locks every database, so nothing is copied
until the next unlock anyway.

`status` reports the same check, for the requester that asks, as `can_copy`
([`protocol.md`](./protocol.md) § Responses), so a client such
as `kpa pick` can tell before it lists anything.

A copy's offer lasts until `clipboard_timeout` or until a lock ends the
unlock the entry was read from, whichever comes first. A lock of another
database leaves it. A `copy` that a lock overtakes before its offer is
recorded answers `locked` and leaves nothing on the clipboard. No paste asked
after the lock is answered with the secret, even one the compositor asks for
while the `copy` is still in flight; a paste whose answer had already begun
when the lock landed may finish.

Why:

- **A copy from outside the desktop can't help its requester.** The
  clipboard is the desk's, and the requester isn't there to paste. At best
  the copy is useless. At worst it leaves a secret on the clipboard of an
  unattended machine for `clipboard_timeout`.
- **A locked desk is where a copy would sit unseen**, even for a desktop
  requester such as a timer.
- **The cost falls on a shared terminal server used at the desk**, whose
  shells count as outside (§ 3). `kpa copy` there is refused, and the
  launcher or a desktop terminal does the job.

Remote use of a secret means a database client on the machine you sit at, over
the same synced database. kpa adds no channel for it.

**Rejected alternatives**

- **Printing to stdout.** That is the `get` operation kpa doesn't have:
  secrets in shell history, scrollback and logs (T-4).
- **OSC 52.** kpa would write the secret to the requester's terminal as an
  `ESC ] 52 ; c ; <base64> BEL` escape sequence, and the terminal you sit at
  would put it on its own clipboard. It works over SSH and through
  multiplexers that pass the sequence on. kpa doesn't use it:
  - It adds a second way out for secrets, which changes G-3 from "only to
    the clipboard".
  - The secret crosses every hop: the remote pty, a multiplexer or terminal
    server that may keep it in scrollback or a session recording, and the
    terminal itself. ACT-5 sits on all of them.
  - kpa can't expire it. A clearing sequence after `clipboard_timeout`
    reaches the terminal only if it's still attached, and many terminals
    ignore clipboard writes they consider empty or unsolicited. Nothing
    carries `x-kde-passwordManagerHint`, so clipboard managers on the far
    side record it (G-7).
  - Keeping "no operation returns a secret" means the daemon writes to the
    client's terminal itself, through an fd passed with `SCM_RIGHTS`. A
    same-uid process can pass a pty it reads instead. That is no worse than
    `kpa copy` followed by `wl-paste`, which T-18 already accepts, but it
    makes the scripted read one step shorter.

  A remote session with no local database client has no way to copy.

## 6. Prompt safety nets

Some prompts are raised where nobody may be looking, so each of these holds
for a prompt on a terminal as for one on screen (§ 4).

- **Timeout.** A prompt left unanswered for `password_prompt_timeout` (default 60 s)
  is ended, and the unlock fails with `prompt_cancelled`. A screen prompt's
  program and everything it started get `SIGTERM`, so a wrapper can clean up
  after itself (a launcher's window it left open, say), and `SIGKILL` once the
  program has exited or a second has passed; the lock that ends a prompt does not wait for
  that second; a program that has closed its output but not exited is still
  bound by the timeout and by a lock, and loses the answer it printed; a terminal prompt stops reading and ends, which puts the terminal
  back unless another prompt is still up on it (§ 4).
- **A lock ends an open prompt.** Any lock (screen lock, suspend, explicit)
  ends a prompt still open for that database, on screen or on a terminal.
  A prompt raised just before a screen lock would otherwise wait behind the
  locker until the user returns.
- **The requester leaving ends a terminal prompt.** A requester that closes
  its connection, or whose terminal hangs up, can't answer, so the prompt
  ends as `prompt_cancelled`, and the terminal is put back once the last
  prompt on it has ended (§ 4). On screen, only a prompt that takes no typing
  ends so: an approval, or the Touch ID sheet of a quick unlock. A password
  prompt, a passkey sign-in's or the SSH agent's included, stays up when its
  requester leaves, since what the user types into it is the master password
  ([`browser.md`](./browser.md) § 7.5, [`ssh-agent.md`](./ssh-agent.md) § 6.6).
- **No prompt on screen while the screen is known to be locked.** A locker
  that only sends the `Lock` signal never reports the unlock (ASM-7). Then
  kpa doesn't know the screen is locked, and the timeout bounds the cost.
  A terminal prompt isn't behind the locker, so it is still allowed. On a
  Mac kpa reads the screen's state as well as hearing the notification, so
  its lock is known within a second, and macOS itself refuses a Touch ID
  check behind the screen lock.
- **The tray has no requester.** A click on its "Unlock" is asked on screen
  only while there is a display session that isn't known to be locked, and
  is `no_prompt` otherwise. Where the daemon runs (the desktop's cgroup or
  not) decides nothing: the tray is the daemon itself, and a click can't be
  traced to a caller.

## 7. Lock policy without a desktop

On Linux the daemon itself runs without a desktop. It starts with the systemd
user manager (`default.target`), not with the graphical session; the tray is
optional (without a tray host, kpa logs it and carries on); and the lock
policy talks to logind on the system bus. A machine reached only from outside
the desktop needs a user manager running before anyone logs in graphically:
the remote session can open a logind session, or lingering can be enabled.

On a Mac the daemon is a launch agent in the login session, so it runs from
login to logout, and a Mac nobody is logged in to isn't served. The display
session is the daemon's own audit session, and it exists when that session
has graphic access. A `kpa serve` started by hand from an SSH session has none:
it starts no event loop and no menu bar item, no prompt goes on screen, no
copy lands, and it watches nothing, so neither a screen lock nor a sleep of
the Mac locks it.

Notifications are posted where there is somewhere to post them: a Linux
daemon with no session bus or no notification server, or a Mac daemon with
no app bundle, has none, logs one warning at the first use and posts nothing
after it (`docs/design.md` § Notifications).

Auto-lock's events are the same everywhere; what differs is which of them can
fire:

- **No display session**: the idle timer, explicit lock, and the freshness
  guard, and on Linux suspend.
- **A display session while working from outside it**: all of the above,
  plus the desk's screen lock. Screen lock is an event, not a state. It
  locks everything when it happens, including what a remote session
  unlocked. A terminal unlock while the desk is already locked stays
  unlocked until the next trigger.

Unlocking from a terminal while the display session is locked is allowed. The user
typed the master password, the same consent the graphical prompt collects.
The desk's lock protects the desk, and the desk still gets nothing: `copy`
stays refused while it is locked (§ 5).
