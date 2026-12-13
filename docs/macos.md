# kpa — macOS

kpa runs on a Mac as it does on Linux: `kpa serve` holds the databases, and
the CLI, `kpa pick`, the SSH agent and the browser extension reach it over
its sockets. Each part that depends on the operating system
([`portability.md`](./portability.md)) has a macOS side, and this doc says
what each is built on. It is milestone 0.7.0 on the
[roadmap](../ROADMAP.md).

**Not built yet.** This doc is the design the implementation follows.
Nothing in the repository implements it, and the other docs describe kpa
on Linux alone.

It keeps kpa's rules: kpa writes no database, a database opts in to
serving SSH keys and passkeys, private keys never leave, a prompt appears
only where someone can see it, a locked database is unlocked on demand,
and a lock ends everything. What differs is what macOS gives kpa to build
them on. § 15 says where a claim of
[`threat-model.md`](./threat-model.md) reads differently on a Mac.

## 1. Overview

- **One code base.** macOS is a second target of kpa's one Cargo package.
  Each OS seam is a module with one API and a file per OS, and nothing
  above the seams knows which OS it runs on (§ 16).
- **A launch agent in the login session.** `kpa serve` is a per-user
  launchd agent in the session the user logged in to at the Mac. Its
  first thread waits for events from macOS (menu bar clicks, lock
  notifications), since macOS delivers them to that thread alone, and
  the sockets are served from other threads (§ 3).
- **The desktop is the login session.** A requester is on the desktop
  when it runs in the daemon's own audit session, the one macOS made at
  login. An SSH login has another (§ 5).
- **A lock is pushed, and the screen's state is read too.** kpa locks on
  macOS's screen-lock notification, as it does on logind's signal. macOS
  gives no way to tell a notification was missed, so kpa also reads the
  screen's state at start and once a second. Sleep waits for kpa to lock
  (§ 6).
- **Prompts are programs, as on Linux, and an approval is a
  fingerprint.** kpa draws no window of its own. The master password is
  asked by the program the config names, and an `Allow` or `Deny` by
  Touch ID where the Mac has it (§ 7).
- **The pasteboard holds a copy.** A paste doesn't ask kpa, so a lock and
  the timeout clear the pasteboard instead of refusing the paste (§ 8).
- **A launcher is a client of the CLI**, as on Linux. kpa ships none
  (§ 10).
- **The SSH agent and the browser extension carry over** unchanged, with
  other paths. The extension is how kpa fills logins and signs in with
  passkeys on a Mac, in Firefox and the Chromium-based browsers (§ 12,
  § 13).
- **Built from source**, with `cargo` or Nix, as on Linux. Nothing needs
  Apple's signature or a developer account.
- **macOS 15 or later, on Apple silicon.** macOS 15 is the oldest release
  Apple still updates.

## 2. Situations

Where a request comes from decides where it is asked and whether a copy
lands, by the rules of [`headless.md`](./headless.md) § 2. On a Mac:

| Requester | Counts as |
| --- | --- |
| A terminal, a launcher, a browser or an app started in the session the user logged in to at the Mac | On the desktop |
| Someone using the Mac through Screen Sharing, in the user's own session | On the desktop |
| An SSH login to the Mac | Outside the desktop |
| A cron job, or a launchd job outside the login session | Outside the desktop |
| A multiplexer started at the Mac and attached over SSH | On the desktop ([`headless.md`](./headless.md) § 3's limit) |
| Anything, while `kpa serve` itself runs outside a login session | Outside: there is no display session |

**Not served**

- **A Mac nobody is logged in to.** The launch agent runs in the login
  session, so kpa runs from login to logout. `kpa serve` started by hand
  from an SSH login runs with no display session
  ([`headless.md`](./headless.md) § 7), and no launchd job starts it
  there.
- **Safari, and the password fields of native apps.** Safari starts no
  native messaging host: its extensions talk only to an app extension in
  their own app. And macOS's own AutoFill, which Safari and native apps
  use, takes credentials only from a credential provider extension. That
  is a plug-in in an app bundle, signed with an entitlement Apple grants
  to paid developer accounts, and it suggests logins from an index of
  sites and usernames the provider hands the system ahead of time, kept
  on disk outside the database. kpa has neither the app nor the index.
  Firefox and the Chromium-based browsers are served by the extension
  (§ 13), and an app that signs in through a browser window with them.
- **Creating a passkey, saving a login.** kpa is read-only
  ([`design.md`](./design.md) § Scope).
- **Unlocking with Touch ID.** Every unlock is the master password. Touch
  ID approves (§ 7); it doesn't unlock.
- **Intel Macs.** kpa is built and tested on Apple silicon.

## 3. The process

**A launch agent.** `kpa serve` stays a plain foreground process. A
launchd agent starts it at login and restarts it if it dies:

- `LimitLoadToSessionType` is `Aqua`, the login session, so the agent
  runs where the pasteboard, the menu bar and the prompts are;
- `ProcessType` is `Interactive`, since a person waits on its answers;
- `KeepAlive` restarts it, and `RunAtLoad` starts it locked at login
  ([`design.md`](./design.md), decision 8);
- `StandardErrorPath` is `~/Library/Logs/kpa.log`. kpa's log is one line
  per event and holds nothing of a vault ([`design.md`](./design.md)
  § Secrets), and launchd keeps no journal of an agent's stderr.

An agent's environment is launchd's: `PATH` is
`/usr/bin:/bin:/usr/sbin:/sbin`, and no shell profile is read. A prompt
program in the config is named by its full path, or by a `PATH` the agent
sets.

**The first thread belongs to macOS's event loop.** AppKit, the macOS
framework for anything on screen, hands a program its events (a click on
the menu bar icon, a lock notification) through an event loop, and runs
that loop only on the process's first thread, the one `main` starts on.
So on macOS that thread of `kpa serve` starts the loop (`NSApplication`'s
`run`) and stays in it for the life of the process. The program is an
accessory: no Dock icon, no menu of its own. kpa writes the pasteboard
from that thread too, as AppKit's classes expect. Every socket's accept
loop, the control socket's included, runs on a thread of its own, on both
OSes, and hands the loop a task when it needs one. A daemon whose session
has no graphic access (§ 6) starts no event loop: its first thread waits,
as on Linux.

launchd ends the agent with `SIGTERM` at logout. kpa has no shutdown of
its own: the databases go with the process, and the sockets it leaves are
removed at the next start, as on Linux.

## 4. Files and sockets

| What | Linux | macOS |
| --- | --- | --- |
| Config | `$XDG_CONFIG_HOME/kpa/config.toml`, else `~/.config/kpa/config.toml` | The same |
| Sockets | `$XDG_RUNTIME_DIR/kpa/` | `~/Library/Application Support/kpa/` |
| Caches (SSH public keys, passkey hashes) | `$XDG_CACHE_HOME/kpa/`, else `~/.cache/kpa/` | `~/Library/Caches/kpa/` |
| Log | stderr, to the journal | stderr, to the file the agent names |

- **The config stays under `~/.config`.** It is a file the user writes or
  generates, like the other command-line tools' there, and the same path
  on both OSes lets one set of dotfiles serve both.
- **The sockets are under the home directory**, not the per-user
  temporary directory, for three reasons. macOS deletes files there that
  go unused for some days, a socket included. Its path
  (`/var/folders/…/T/`) can't be written in an `ssh_config` that is the
  same on every Mac. And `$TMPDIR` differs between a shell and a Nix
  shell, so a client would have to ask the system for the real one.
  `~/Library/Application Support` is the user's alone, mode 0700, and
  kpa makes `kpa/` in it 0700 and checks it as it checks its Linux
  directory.
- **No environment variable names a socket's directory on macOS.** The
  daemon runs with launchd's environment, a browser's host with the
  browser's and the CLI with a shell's, and all three have to compute the
  same path. They compute it from the home directory alone.
- **A socket path over macOS's 103 bytes is refused at start**, with an
  error that names the path. The default leaves about 50 bytes for the
  user's name.
- **The directory is persistent.** A socket a dead daemon left behind is
  removed at the next start if nothing answers on it, the check kpa makes
  on Linux too.

**Folders macOS protects.** macOS asks the user before a program first
reads `~/Documents`, `~/Desktop`, `~/Downloads`, iCloud Drive, a cloud
provider's folder or an external volume. A database kept there raises that
question, in the name of the program that reads it: the launch agent's
`kpa`, and `kpa serve` started from a terminal borrows the terminal's
answer and asks nothing of its own. The read waits for the answer, and
nothing bounds the wait, not the prompt timeout either: an unlock of such
a database stays pending until the user answers. macOS ties the answer to
the program's signature, and a build from source is signed with nothing
but its own bytes, so each update of kpa is a new program to macOS and is
asked again. An unlock of a database kpa is refused fails with `io`, with
a `detail` that says so. A database under the home directory outside
those folders raises no question.

**Files that aren't on the Mac.** iCloud Drive and other file providers
replace a file they evict with a placeholder, and reading it downloads the
file, for as long as the network takes. kpa never starts a download: the
thread that reads a database or a keyfile asks macOS to fail the read of
a placeholder. An unlock of one fails with `io`, with a `detail` that
says the file isn't downloaded. A database evicted while unlocked fails
its next freshness check, which locks it
([`design.md`](./design.md) § Files and freshness).

## 5. Who is asking

- **The uid** is `getpeereid`'s: the peer's when it connected. The daemon
  drops a peer of another uid, and kpa's clients check the daemon's the
  same way before they send (T-1).
- **The audit session.** macOS gives every login a session of its own,
  which every process started in it inherits and none can leave without
  root. The daemon reads the peer's audit token from the socket
  (`LOCAL_PEERTOKEN`) once, when it accepts the connection, and keeps the
  session's id from it. That id is the macOS counterpart of the cgroup
  ([`headless.md`](./headless.md) § 3).
- **On the desktop** means in the daemon's own audit session, while that
  session has graphic access (§ 6). The agent runs in the login session,
  so its session is the one the Dock, the terminals and the browsers run
  in. An SSH login gets a session of its own, marked remote, with no
  graphic access. A requester whose token can't be read counts as
  outside, like one that exits before its cgroup is read.
- **The command name**, which `kpa ssh pending` shows, is the last
  component of the peer's executable path, read by the audit token, or
  nothing.

This decides where to ask, not who may ask, as on Linux. Any process of
the user in the login session is on the desktop, a script a timer starts
there included (T-19).

**A terminal passed with a request** arrives as on Linux, by
`SCM_RIGHTS`. macOS can't mark a received descriptor close-on-exec in the
same call, so kpa sets the flag right after. On macOS a lock covers the
receive and the flag, and every spawn of a prompt program takes it too:
no program kpa starts inherits a requester's terminal in between. Linux
needs no such lock. A request with more than one descriptor is counted and refused,
as on Linux. A terminal from an SSH login works in the daemon, which sits
in another session, if the descriptor is on the terminal's own node. A
descriptor opened on `/dev/tty` fails every call with `EIO` once it is in
another session, so the CLI finds its controlling terminal's device
(`e_tdev` of `proc_pidinfo`), opens that node, `/dev/ttysNNN`, and passes
it. Such a descriptor is read and written through itself alone, across
sessions.

## 6. The display session

The display session ([`design.md`](./design.md) § Locking) is the
daemon's own login session.

- **It exists** when the daemon's audit session has graphic access. A
  `kpa serve` started from an SSH login has none: nothing is on the
  desktop, no prompt goes on screen and no copy lands, as on a Linux
  machine with no display session.
- **It is locked** when the session's dictionary
  (`CGSessionCopyCurrentDictionary`) carries the screen-locked key,
  `CGSSessionScreenIsLocked`, with the value 1. An unlocked screen has no
  such key.
- **It is active** when that dictionary says the session is on the
  console (`kCGSSessionOnConsoleKey` is 1). A user who switches to
  another account leaves theirs off the console, where the dictionary
  shows no locked key either. A session is one a prompt can go to only
  when it is on the console and unlocked, never on the lack of a locked
  key alone.

| Trigger | Source on macOS |
| --- | --- |
| Screen lock | The `com.apple.screenIsLocked` notification, and the session dictionary read at start and on every tick of the idle clock, at most a second apart. Whichever shows the lock first locks every database |
| Switching to another user | The workspace's session-resigned notification, and the same read. It locks every database: the Mac is in someone else's hands. The screen's lock notification comes first, then `com.apple.screenIsUnlocked` as the other user takes over, with the session already off the console, then the resignation |
| Sleep | IOKit's will-sleep message. kpa locks everything, then acknowledges it. A lid close sends the will-sleep message first, and the lock notification about 170 ms later |
| Idle, explicit, file changed | As on Linux |

**The notification, and a read behind it.** The notification locks at
once, as logind's signal does on Linux. kpa asks for it to be delivered
immediately: AppKit holds distributed notifications back from a program
that isn't the active one, and an accessory program rarely is. But a
notification is sent once, nothing says when one was missed, and Apple
documents neither the lock notification nor the key, where on Linux a
lost bus connection is seen and locks everything. So the state is also
read at start, since a daemon restarted behind a locked screen must start
marked locked, and on every tick, which bounds a missed notification to
a second. A `com.apple.screenIsUnlocked` notification doesn't reopen a
session: kpa reads the dictionary, which says whether the session is on the
console. The display session is written before anything is locked, as on Linux, so no prompt
is raised behind the lock screen.

**Sleep waits for kpa.** macOS holds a sleep up to 30 seconds for each
program that registered for power messages, until it acknowledges. kpa
registers once, for its whole life, and acknowledges only after
`lock_all` has returned: the pasteboard is cleared and the agent's keys
are gone before the Mac sleeps. Nothing is taken per unlock: the sleep
inhibitor `auto_lock` holds on Linux while a database is unlocked
(`logind::Inhibitor`) has no counterpart, and where Linux releases it on
suspend, macOS is sent the acknowledgement. A sleep that asks first whether it may happen is always
allowed: kpa never keeps a Mac awake. A will-sleep message left
unacknowledged for 5 seconds held the sleep for that long. Every wake reads the display
session again.

**What macOS has no counterpart for.**

- The lost watch. There is no connection to lose: the read either answers
  or says there is no session, which locks every database and leaves no
  display session.
- A screen saver or a dark display that hasn't locked the screen is no
  lock, as a Linux locker that tells logind nothing isn't.

## 7. Prompts

Prompts are programs, as on Linux: `password_prompt` asks for the master
password and the `confirm_prompt` settings ask for one of the lines kpa
writes, each with its message and data in its environment
([`design.md`](./design.md) § Configuration and logging). kpa draws no
window of its own on a Mac. One answer is built in: the device check.

| Question | Asked by |
| --- | --- |
| The master password | `password_prompt` |
| An approval of one thing: an SSH signature (`Allow`, `Deny`), a passkey sign-in with one account (`Allow`, `Use another authenticator`, `Deny`, or no middle line for a page that waits, [`browser.md`](./browser.md) § 7.5) | The device check. Where the Mac can't make one, or `device_check = false`, the `confirm_prompt` of `[ssh_agent]` or `[passkeys]` |
| A choice: the passkey prompt that lists accounts and locked databases ([`browser.md`](./browser.md) § 7.5) | `passkeys.confirm_prompt` |

**The device check** is LocalAuthentication's: a fingerprint on Touch ID,
or a tap on the user's watch. The system draws its sheet, which names the
program (`kpa`) and goes on with kpa's reason: it reads as
`"kpa" wants to use key "github" to log in to git@github.com`. The reason
is the verb phrase that follows the name, `use key "github" to log in to
git@github.com`, and a question carries its action in that form beside the
message, made from the same pieces (T-25). The sheet's fixed second line
tells the user to use Touch ID or to enter a password, and the sheet has
no password field.

- A fingerprint is `Allow`. No program runs and no string comes back.
- A passkey approval's `Use another authenticator` is the sheet's second
  button, LocalAuthentication's fallback button under that title. It shows
  from the start, beside `Cancel`, and clicking it ends the check with
  `LAError.userFallback`; `Cancel` ends it with `userCancel`. A wrong
  finger adds no button. The question kpa asks with no such line sets the
  fallback title to the empty string, which shows `Cancel` alone: kpa
  always sets the title, since leaving it unset makes macOS add its own
  password button.
- Its sheet offers no password in place of the fingerprint: a failed or
  dismissed check is a `Deny`.
- A lock, the prompt's timeout and a requester that leaves end it, kpa
  calling `invalidate()` from another thread, which closes the sheet and
  fails the check with `LAError.appCancel`.
- macOS refuses it while the screen is locked, and outside a login
  session. Both are a deny.
- It takes the screen, so it waits its turn in the one prompt queue.
- A fingerprint answers it, where a click answers a dialog: an approval
  is something a program can't give by sending a click (NG-8).

**Where no device check can be made**, on a Mac with no reader or with
its lid closed, an approval goes to the `confirm_prompt` program, with
the same lines as on Linux. With none configured an SSH signature's
approval is refused, and `kpa serve` says at start that approvals rest
on Touch ID alone. `passkeys.confirm_prompt` is required, as on Linux,
since a choice needs it.

**With no `password_prompt` configured**, kpa asks with `osascript`: its `display
dialog`, with a hidden answer. It is the one prompt program every Mac
has, as the built-in default on Linux is `fuzzel`. Started from a detached
process with no window in front, its dialog and a launcher's dmenu mode
(`vicinae dmenu --password`, which prints the typed text) both come to the
front and take the keystrokes without a click, whether started from a
shell or by a launch agent. Its script reads the
message from the environment, so nothing of the question is on its
command line.

**What a prompt program has to do on a Mac** is what it does on Linux:
print the password, or the chosen line, on its stdout, and exit non-zero
when the user dismisses it. Two things are macOS's:

- It is started by a launch agent, with launchd's `PATH` (§ 3) and no
  window in front. It has to bring its own window forward and take the
  keyboard, which macOS lets a program started in the background do only
  if it asks.
- The message is in the program's environment, which other users can't
  read on macOS either. A wrapper that copies it onto a command line
  shows it to every user (T-24).

**On a terminal**, a prompt is as on Linux: the daemon reads the password
from the terminal a request passed ([`headless.md`](./headless.md) § 4).

## 8. The clipboard

`copy` writes the general pasteboard, on the main thread:

1. It starts new contents marked for this Mac only, so Universal
   Clipboard doesn't carry the secret to the user's other devices.
2. It writes the text, with `org.nspasteboard.ConcealedType` and
   `org.nspasteboard.TransientType`, the markers clipboard managers skip
   a password by, and its own name under `org.nspasteboard.source`.
3. It keeps the pasteboard's change count.

The change count is a number macOS raises each time any program writes
the pasteboard. At `clipboard_timeout`, or at a lock of the unlock the
secret came from, kpa clears the pasteboard only if the count is still
the one it kept: nothing has been copied since, so what the pasteboard
holds is kpa's secret. A copy made since, by any program, raised the
count, and kpa leaves it there.
`copy`'s gate is Linux's: a requester on the desktop, a display session
that is active and unlocked ([`headless.md`](./headless.md) § 5).

What differs from Wayland, where kpa answers each paste itself:

- **The pasteboard holds the bytes.** A paste is answered by the
  pasteboard server, without asking kpa. A lock ends an offer by clearing
  it, before the lock call returns, and a paste made before that got the
  secret. macOS can hand a value over at the first paste instead, but it
  keeps the value from then on, so that buys nothing after the first
  paste.
- **Clearing is check, then clear.** macOS has no call that clears only
  if the content is unchanged. A copy another program makes between kpa's
  check and its clear is lost (A-5).
- **A daemon that dies leaves the secret there**, where on Wayland its
  offer dies with it. At start, kpa clears a pasteboard whose source
  marker is its own. It reads the pasteboard's types for that, never its
  content.

## 9. The menu bar

The tray is a status item in the menu bar: a template image, so it
follows the menu bar's colours, in three shapes (locked, unlocked, an
error), and the menu the Linux tray has: each database with `Lock` or
`Unlock`, `Lock all` and `Quit`. A change to the databases reaches it as
on Linux, through an observer that only sends on a channel, and the menu
is rebuilt on the main thread. An `Unlock` is asked on screen, behind the
tray's gate (G-12.3).

macOS lets the user hide a program's status item (System Settings, Menu
Bar). The item is listed there under Allow in the Menu Bar, with a switch
that hides and shows it, in the name of the process macOS holds
responsible for the program: the terminal a `kpa serve` was started from,
with the terminal's icon, and the entry stays listed after the program
quits. A bare binary needs no app bundle for its item to show and its
menu to work. A hidden icon changes nothing else: locking and unlocking
stay with the CLI.

## 10. Launchers

A launcher is a client of the CLI, on a Mac as on Linux: kpa ships none
and assumes none ([`design.md`](./design.md) § How it is put together).
What a launcher's scripts are given:

| Need | Command |
| --- | --- |
| The entries to search | `kpa list --json`: the index, with each entry's database, uuid, title, username and the `fields` a copy can name ([`protocol.md`](./protocol.md) § What `list` returns) |
| Copying a field | `kpa copy <db> <uuid> <field>` |
| Which databases are locked, and whether a copy would land | `kpa status --json`, and its `can_copy` |
| Unlocking and locking | `kpa unlock <db>`, `kpa lock [<db>]` |

- **`--json` is the stable shape**: the daemon's own answer, with its
  `v` ([`protocol.md`](./protocol.md) § CLI output).
- **A launcher is on the desktop.** Its scripts run in the login session,
  so a copy lands and an unlock is asked on screen, by `password_prompt`. It
  passes no terminal.
- **No secret crosses it.** `list` is an index, and `copy` puts the
  secret on the pasteboard from the daemon. What a launcher keeps of the
  index it was shown, in a history or a ranking of its own, is the
  launcher's (NG-5).
- **Its scripts name `kpa` by its full path.** A launcher runs them with
  a short `PATH`, as launchd does.

## 11. Hardening

Every kpa process starts by forbidding its own core file (both limits of
`RLIMIT_CORE` at zero) and a debugger's attach (`PT_DENY_ATTACH`).

What keeps same-uid code out of the daemon's memory on a Mac is the
system's rule for a process's task port, where on Linux it is the
dumpable flag (T-18):

- **Any build.** A program with no debugging entitlement gets no other
  process's task port, its own user's included. A debugger gets one for a
  process without the hardened runtime, once the user has authorised
  developer tools.
- **The Nix package** signs its binaries ad hoc with the hardened runtime
  flag, which macOS honours on an ad hoc signature. No debugger attaches
  to them while System Integrity Protection is on, and `DYLD_*` variables
  don't load code into them. A plain `cargo build` has no such flag.

Swap is encrypted by macOS. kpa locks no memory, as on Linux (G-4.5).

## 12. The SSH agent

The agent is Linux's ([`ssh-agent.md`](./ssh-agent.md)), on
`~/Library/Application Support/kpa/ssh-agent`. Apple's `ssh` is OpenSSH
10, which binds sessions and marks forwarding as ASM-8 needs. An approval
is the device check (§ 7).

macOS starts an agent of its own for every login session and puts its
socket in `SSH_AUTH_SOCK` for everything in the session. Pointing a Mac
at kpa is three steps, which `services.kpa.sshAgent.enable` takes:

1. **`ssh` and what runs it**: the `ssh_config` block of
   [`ssh-agent.md`](./ssh-agent.md) § 8, with kpa's path on a Mac.
   Apple's agent holds no key unless the user adds one, so the block's
   test finds it empty and kpa answers, and a forwarded agent that lists
   keys still wins:

   ```
   Match host * exec "test -z '$SSH_AUTH_SOCK' || ! ssh-add -l >/dev/null 2>&1"
       IdentityAgent "~/Library/Application Support/kpa/ssh-agent"
   ```

2. **Shells**: `SSH_AUTH_SOCK` is set to kpa's socket where it is unset
   or names launchd's own listener, for the tools that read the variable
   and not `ssh_config`. A forwarded agent's socket, set by `sshd`, is
   left alone.
3. **Apps started from the Dock or the Finder**: a second launch agent
   runs `launchctl setenv SSH_AUTH_SOCK` with kpa's socket at login. It
   reaches the apps started after it.

The KeePass client's own agent is turned off by the user, as on Linux.

A request from an SSH login to the Mac is outside the desktop. It is
refused where it needs a prompt, kept pending for `kpa ssh approve`, and
a locked database is unlocked with `kpa unlock` on that terminal
([`ssh-agent.md`](./ssh-agent.md) § 6.8).

## 13. Browsers

The extension and `kpa-browser-host` are Linux's
([`browser.md`](./browser.md)), passkeys included (§ 6.5, § 7.5). The
cache of hashes a locked database's passkeys leave (§ 7.6) is under
`~/Library/Caches/kpa/passkeys/` (§ 4). What differs is where a browser
reads the host manifest:

| Browser | Manifest directory, under `~/Library/Application Support/` |
| --- | --- |
| Firefox | `Mozilla/NativeMessagingHosts/` |
| Chromium | `Chromium/NativeMessagingHosts/` |
| Google Chrome | `Google/Chrome/NativeMessagingHosts/` |
| Brave | `BraveSoftware/Brave-Browser/NativeMessagingHosts/` |
| Vivaldi | `Vivaldi/NativeMessagingHosts/` |

`kpa browser register` writes `kpa.json` for each of these whose own
directory exists, and the home-manager module links it for each browser
listed, as on Linux. The manifest is the same file, naming the host by
the absolute path it is found at on `PATH`.

A browser starts the host in the login session, so the host is on the
desktop and passes the browser socket's gate. It finds the socket from
the home directory (§ 4), which needs nothing from the browser's
environment.

With passkeys turned on in the extension, its page script takes a page's
request before the browser does, as on Linux. A request kpa hands back,
and every request while passkeys are off, is the browser's, which on a
Mac asks macOS: iCloud Keychain and the user's other authenticators,
nothing of kpa's.

## 14. Configuration

One setting is macOS's alone, and three have another default there:

| Setting | On Linux | On macOS |
| --- | --- | --- |
| `device_check` | A config error | `true`: an `Allow` or `Deny` is a device check where the Mac can make one (§ 7) |
| `password_prompt` | The built-in `fuzzel` command | The built-in `osascript` dialog (§ 7) |
| `ssh_agent.confirm_prompt` | Required once a database opts in | Optional: the device check answers |
| `ssh_agent.socket` | `$XDG_RUNTIME_DIR/kpa/ssh-agent` | `~/Library/Application Support/kpa/ssh-agent` |

The home-manager module has the same options on both OSes. On macOS it
writes a launch agent (`launchd.agents`) where it writes a systemd unit
on Linux, and the manifests and the SSH wiring of § 12 and § 13.

## 15. Claims

What this design claims and what it accepts, in the terms of
[`threat-model.md`](./threat-model.md), which doesn't carry them yet.

**The boundaries on a Mac.** The three sockets are TB-1, TB-8 and TB-9,
under a directory of the home that only the user enters. The pasteboard
is TB-4, and the pasteboard server and the window server stand where the
compositor does (ASM-4). The prompts are TB-5: the programs the config
names, and the system's sheet for a device check.

**What kpa assumes of macOS**

- **The home directory's `Library` is the user's alone** (ASM-2's place):
  owned by the user, mode 0700.
- **macOS reports a locked screen** in the session dictionary, and sends
  `com.apple.screenIsLocked`, and holds a sleep for a registered program
  up to 30 seconds (ASM-7's place). Apple documents the last and neither
  of the first two.
- **System Integrity Protection is on**, and the user hasn't opened
  their processes to a debugger (ASM-6). FileVault is the user's, as disk
  encryption is on Linux.

**Claims**

- **Read-only holds** (G-1). kpa writes its caches and the host manifests
  `kpa browser register` is asked for. Nothing next to a database.
- **No access across the uid boundary** (G-2). The sockets are 0600 under
  0700 directories, and each side checks the other's uid. A sandboxed app
  of the user's reaches none of them (ACT-6).
- **A secret leaves by `copy`, to the pasteboard, or by a `fill`, to the
  browser extension** (G-3), as on Linux.
- **No secret is persisted** (G-4), and nothing of a vault but public
  keys and hashes, as on Linux.
- **A lock happens** (G-5) on screen lock, on a switch to another user,
  before the Mac sleeps, after the idle timeout, on request and when the
  file changes. A missed notification is caught within a second.
- **A lock clears what kpa owns** (G-6): on a Mac also the pasteboard,
  if kpa's copy is still on it.
- **Clipboard hygiene** (G-7). Every copy carries the concealed and
  transient markers and stays on this Mac. Expiry clears only a
  pasteboard whose change count is kpa's.
- **No prompt where nobody can see it** (G-12). A prompt program or a
  device check is started only for a requester in the login session
  while the screen isn't locked, and macOS itself refuses a device check
  behind the lock screen.
- **An approval is a fingerprint** on a Mac that has a reader, for an
  SSH signature (G-13) and for a passkey sign-in that asks one
  ([`browser.md`](./browser.md) § 7.5).

**Accepted**

- **The pasteboard holds a copy** (§ 8). A paste made before the lock
  cleared it got the secret. A copy made by another program in the
  instant between kpa's check and its clear is lost (A-5, T-7). A daemon
  that dies leaves the secret until the next one starts.
- **Lock detection rests on behaviour Apple doesn't document.** A macOS
  that drops both the key and the notification locks nothing on a screen
  lock. Sleep, the idle timer and an explicit lock don't depend on them.
- **On a Mac without a reader, or with its lid closed, an approval is
  whatever the `confirm_prompt` program takes** (NG-8).
- **A multiplexer attached over SSH is on the desktop**, and so is every
  process of the user in the login session (T-19).
- **Each update is asked again** for a database in a folder macOS
  protects (§ 4).
- **A plain `cargo build` has no hardened runtime**, so a debugger the
  user has authorised attaches to it (§ 11).

## 16. Code

**Each seam is a module with one API and a file per OS**, picked at
compile time ([`portability.md`](./portability.md)). No trait stands
between them, and no macOS type is in a signature another module calls.

A seam that is one file today (`authn.rs`, `frontends/tray.rs`, …)
becomes a directory with a file per OS, named in the table below.

| Seam | Module | Linux | macOS |
| --- | --- | --- | --- |
| The peer and where it runs | `authn/` | `SO_PEERCRED`, `SO_PEERPIDFD`, the cgroup | `getpeereid`, the audit token, the audit session |
| The desktop test | `authz/` | The cgroup against logind's session | The audit session against the daemon's |
| Paths | `paths/` | XDG | § 4 |
| The display session, lock and sleep | `frontends/auto_lock/` | `logind.rs` | `macos.rs`: the session dictionary, the notifications, IOKit |
| The clipboard | `clipboard/` | `wayland/` | `pasteboard.rs` |
| The idle clock | `clock/` | `CLOCK_BOOTTIME` | `CLOCK_MONOTONIC_RAW`, which counts sleep on macOS. `Instant` doesn't |
| The tray | `frontends/tray/` | `sni.rs` | `status_item.rs` |
| Prompts | `prompt/` | Programs | Programs, and `device_check.rs` |
| A descriptor with a request | `socket/` | `MSG_CMSG_CLOEXEC` | The flag set after, under a lock every prompt spawn takes |
| The terminal a request passes | the CLI | `/dev/tty` | The controlling terminal's own node, found through `proc_pidinfo`, since `/dev/tty` fails with `EIO` in another session |
| The host's wait on its stdin | `frontends/browser/host.rs` | `poll`, no events asked | `kqueue`, `EV_EOF` |
| Host manifests | `frontends/browser/register.rs` | A table of directories | Another table |
| Hardening | `hardening/` | `PR_SET_DUMPABLE` | `RLIMIT_CORE`, `PT_DENY_ATTACH` |
| The main thread | `daemon/` | Waits | Runs AppKit |

What the seams hand each other is kpa's own, some of it added by the
port:

- **`Requester`** names the peer by its uid, an `Origin` and a command
  name. `Origin` is opaque: the cgroup's text on Linux, the audit
  session's id on macOS. `authz::on_desktop` is the one place it is
  judged, and tests build one with `Origin::desktop()` and
  `Origin::outside()`, never from an OS's text.
- **`DisplaySession`** carries a `SessionId`, opaque outside `authz` and
  the clipboard: logind's id, or the audit session's.
- **`clipboard::Offer`** is the clipboard's own handle, `is_live` and
  `end`, which each backend makes.
- **`auto_lock`** takes its events from its OS side and tells it when to
  hold sleep. Releasing the hold is closing logind's descriptor on Linux
  and acknowledging the power message on macOS.
- **`Question`** carries the action a device check shows, beside the
  message and the data.

Two parts of the transport read differently on macOS and are written
for both. A write that must end by a deadline puts its socket in
non-blocking mode, since macOS ignores `MSG_DONTWAIT` on a blocking Unix
socket. And a request's first read leaves room for several descriptors,
so that a second one is counted and refused, where macOS cuts short a
control message that doesn't fit.

A requester that leaves is seen as on Linux. The daemon's watch
(`transport/departure.rs`) reads only once `poll` says the connection is
readable, so its `MSG_DONTWAIT` never meets a read that would block. The
browser host waits for kpa's answer while watching its stdin for the
browser's hang-up, without reading the frames the browser sent ahead. On
macOS it waits with `kqueue`: the read filter, edge-triggered, marks the
browser's close of the pipe with `EV_EOF` and reads nothing, where
Linux's `poll` with no events asked reports a hang-up, which macOS's
doesn't, for an empty pipe or one with frames left unread. Only `poll`
asked for readability reports it there.

No subsystem is added, and none depends on another it didn't
([`module-structure.md`](./module-structure.md)).

**Build**

- **Dependencies.** The Linux-only crates (`zbus`, `ksni`, the Wayland
  client) are dependencies of the Linux target alone. The macOS target
  has the `objc2` bindings for the frameworks it calls: AppKit, IOKit,
  CoreGraphics and LocalAuthentication.
- **Nix.** The flake's package and dev shell build on `aarch64-darwin`,
  and the home-manager module runs there (§ 14).
- **CI** runs `cargo fmt`, `clippy` and the tests on a macOS runner
  beside the Linux one.
- **Releases** attach nothing for macOS, as they attach nothing for
  Linux but the extension's packages.

**Testing**

- **On a macOS runner**, the unit and integration tests that Linux runs,
  with the OS sides swapped: a peer's audit session read off a socket
  pair, the paths, the clock across no sleep, a descriptor's flag, the
  two transport cases above.
- **The pasteboard** against a pasteboard of the test's own name, never
  the general one: the markers, the change count, a clear that leaves a
  newer copy alone.
- **`auto_lock`** through `react`, with a fake OS side that sends
  events, as today. The session dictionary's reading is a pure function
  over a dictionary the test builds.
- **Prompts**: the device check behind `prompt::Backend`, with `Scripted`
  in every flow's tests. Which backend answers which question is a pure
  function of the config, the choices and whether a check can be made.
- **By hand**, on a Mac, before a release: what no runner can do. A
  screen lock, a user switch and a lid close each lock; Touch ID
  approves and a lock ends its sheet; a prompt program takes the
  keyboard; a copy is gone from the pasteboard after a lock.

## Sources

- [`LAContext`](https://developer.apple.com/documentation/localauthentication/lacontext)
- [QA1340: Registering and unregistering for sleep and wake notifications](https://developer.apple.com/library/archive/qa/qa1340/_index.html)
- [nspasteboard.org](https://nspasteboard.org/)
- [Native messaging (Chrome)](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)
- [Native manifests (MDN)](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_manifests)
- [`ASCredentialProviderViewController`](https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller), the route kpa doesn't take (§ 2)
