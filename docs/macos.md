# kpa — macOS

kpa runs on a Mac as it does on Linux: `kpa serve` holds the databases, and
the CLI, `kpa pick`, the SSH agent and the browser extension reach it over
its sockets. Each part that depends on the operating system
([`portability.md`](./portability.md)) has a macOS side. One front end is
macOS's alone: a credential provider extension, through which Safari and
native apps fill kpa's logins and one-time codes and sign in with its
passkeys. It is milestone 0.7.0 on the [roadmap](../ROADMAP.md), in two
steps: kpa on a Mac (§ 4), then AutoFill (§ 5).

**Not built yet.** This doc is the design the implementation follows.
Nothing in the repository implements it, and the other docs describe kpa
on Linux alone.

It keeps kpa's rules: kpa writes no database, a database opts in to
serving SSH keys and passkeys, private keys never leave, a prompt appears
only where someone can see it, a locked database is unlocked on demand,
and a lock ends everything. What differs is what macOS gives kpa to build
them on. § 9 says where a claim of
[`threat-model.md`](./threat-model.md) reads differently on a Mac.

## 1. Overview

- **One code base.** macOS is a second target of kpa's one Cargo package.
  Each OS seam is a module with one API and a file per OS, and nothing
  above the seams knows which OS it runs on (§ 10).
- **A launch agent in the login session.** `kpa serve` is a per-user
  launchd agent in the session the user logged in to at the Mac. Its main
  thread runs AppKit's loop, which the menu bar icon, the pasteboard and
  the screen-lock notifications need (§ 4.1).
- **The desktop is the login session.** A requester is on the desktop
  when it runs in the daemon's own audit session, the one macOS made at
  login. An SSH login has another (§ 4.3).
- **The screen's state is read.** macOS says whether the screen is locked
  when asked, so kpa reads it at start and once a second, and treats the
  lock notification as a shortcut. Sleep waits for kpa to lock (§ 4.4).
- **Prompts are the system's.** With no prompt program configured, the
  master password is asked in a dialog the system draws, and an approval
  is a fingerprint (§ 4.5).
- **The pasteboard holds a copy.** A paste doesn't ask kpa, so a lock and
  the timeout clear the pasteboard instead of refusing the paste (§ 4.6).
- **The SSH agent and the browser extension carry over** unchanged, with
  other paths (§ 4.9, § 4.10).
- **AutoFill through a credential provider extension**, in a signed app.
  Safari and native apps list kpa's logins, codes and passkeys in the
  system's own UI. Sign-in only: kpa saves and creates nothing (§ 5).
- **The system knows kpa's logins only while their database is
  unlocked.** macOS suggests a login from an index a provider gives it
  ahead of time. kpa fills that index at unlock and empties it at lock
  (§ 5.3).
- **Two builds.** kpa built from source does everything but AutoFill.
  `kpa.app`, signed and attached to each release, does all of it (§ 3).
- **macOS 15 or later, on Apple silicon.** macOS 15 is the first with
  one-time codes from a provider, and gives one code path for the rest.

## 2. Situations

Where a request comes from decides where it is asked and whether a copy
lands, by the rules of [`headless.md`](./headless.md) § 2. On a Mac:

| Requester | Counts as |
| --- | --- |
| A terminal, a launcher, a browser or an app started in the session the user logged in to at the Mac | On the desktop |
| The credential provider extension, which the system starts in that session | On the desktop |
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
- **Unlock on demand in Safari and native apps.** A locked database
  offers nothing through the system (§ 5.3). It is unlocked from the menu
  bar, with `kpa unlock`, or from the browser extension's popup.
- **Logins in Chromium-based browsers and Firefox through the system.**
  Those browsers fill passwords only from their own stores and from
  extensions. kpa's extension serves them (§ 4.10).
- **A Safari web extension.** Safari starts no native messaging host: its
  extensions talk only to an app extension in their own app. The
  credential provider covers Safari.
- **Creating a passkey, saving a login.** kpa is read-only
  ([`passkeys.md`](./passkeys.md) § 9). The system still lists kpa among
  the places to save a new passkey (§ 5.5).
- **Unlocking with Touch ID.** It would keep the master password, or a
  key that opens the database, on disk under a key the Mac's secure
  hardware releases to a fingerprint. kpa persists no credential
  (G-4), so every unlock is the master password. Touch ID approves
  (§ 4.5); it doesn't unlock.
- **Passkey extensions** (`prf`, `largeBlob`): no output, as on Linux.
- **Intel Macs, the Mac App Store, iOS.** The release is built for Apple
  silicon. A Mac App Store app must be sandboxed, which the daemon isn't.

## 3. Two builds

The same source makes both. They differ in who signs the result.

| | Built from source (`cargo`, Nix) | `kpa.app`, from a release |
| --- | --- | --- |
| Daemon, CLI, `kpa pick`, clipboard, menu bar, prompts, auto-lock | Yes | Yes |
| SSH agent, browser extension and host | Yes | Yes |
| AutoFill in Safari and native apps | No | Yes |
| Signature | Ad hoc | Developer ID, notarized |
| macOS's consent to read a database in a protected folder (§ 4.2) | Asked again after each update | Kept across updates |

AutoFill needs what only a signed app has. The credential provider
entitlement is one Apple grants through a provisioning profile, which a
bare executable can't carry, and the group container the extension reaches
the daemon through belongs to the team that signs the app (§ 5.2). A
source build has neither, so its `kpa serve` opens no provider socket and
writes no identity store, and says so in its opening lines.

One `kpa serve` runs per user: both builds bind the same control socket,
and the second to start fails there.

## 4. kpa on a Mac

### 4.1 The process

**A launch agent.** `kpa serve` stays a plain foreground process. A
launchd agent starts it at login and restarts it if it dies:

- `LimitLoadToSessionType` is `Aqua`, the login session, so the agent
  runs where the pasteboard, the menu bar and the dialogs are;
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

**The main thread is AppKit's.** A status item, a pasteboard write and a
distributed notification all need the process's main thread to run its
run loop. On macOS the main thread of `kpa serve` runs `NSApplication`,
with the accessory activation policy: no Dock icon, no menu of its own.
Every socket's accept loop, the control socket's included, runs on a
thread of its own, on both OSes. A daemon whose session has no graphic
access (§ 4.4) starts no AppKit: its main thread waits, as on Linux.

launchd ends the agent with `SIGTERM` at logout. kpa has no shutdown of
its own: the databases go with the process, and the sockets it leaves are
removed at the next start, as on Linux.

### 4.2 Files and sockets

| What | Linux | macOS |
| --- | --- | --- |
| Config | `$XDG_CONFIG_HOME/kpa/config.toml`, else `~/.config/kpa/config.toml` | The same |
| Sockets | `$XDG_RUNTIME_DIR/kpa/` | `~/Library/Application Support/kpa/` |
| Caches (SSH public keys, passkey hashes) | `$XDG_CACHE_HOME/kpa/`, else `~/.cache/kpa/` | `~/Library/Caches/kpa/` |
| Log | stderr, to the journal | stderr, to the file the agent names |
| Provider socket | None | `~/Library/Group Containers/<team>.kpa/provider` (§ 5.7) |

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
question once, in the name of kpa. macOS ties the answer to the program's
signature. The app's is the same from release to release. A source
build's is its own bytes, so each update is a new program to macOS and is
asked again. A database kpa is refused is `unlock_failed`, with a
`detail` that says so. A database under the home directory outside those
folders raises no question.

**Files that aren't on the Mac.** iCloud Drive and other file providers
replace a file they evict with a placeholder, and reading it downloads the
file, for as long as the network takes. kpa never starts a download: the
thread that reads a database or a keyfile asks macOS to fail the read of
a placeholder. An unlock of one is `unlock_failed`, with a `detail` that
says the file isn't downloaded. A database evicted while unlocked fails
its next freshness check, which locks it
([`design.md`](./design.md) § Files and freshness).

### 4.3 Who is asking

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
  session has graphic access (§ 4.4). The agent runs in the login session,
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
same call, so kpa sets the flag right after, holding the lock under which
it spawns prompt programs: none inherits a requester's terminal in
between. A request with more than one descriptor is counted and refused,
as on Linux. A terminal from an SSH login works in the daemon, which sits
in another session: it is read and written through the descriptor alone.

### 4.4 The display session

The display session ([`design.md`](./design.md) § Locking) is the
daemon's own login session.

- **It exists** when the daemon's audit session has graphic access. A
  `kpa serve` started from an SSH login has none: nothing is on the
  desktop, no prompt goes on screen and no copy lands, as on a Linux
  machine with no display session.
- **It is locked** when the session's dictionary
  (`CGSessionCopyCurrentDictionary`) carries the screen-locked key.
- **It is active** when that dictionary says the session is on the
  console. A user who switches to another account leaves theirs off the
  console.

| Trigger | Source on macOS |
| --- | --- |
| Screen lock | The `com.apple.screenIsLocked` notification, and the session dictionary read at start and on every tick of the idle clock, at most a second apart. Whichever shows the lock first locks every database |
| Switching to another user | The workspace's session-resigned notification, and the same read. It locks every database: the Mac is in someone else's hands |
| Sleep | IOKit's will-sleep message. kpa locks everything, then acknowledges it |
| Idle, explicit, file changed | As on Linux |

**The read is what kpa relies on.** A notification is sent once and
nothing says when one was missed, and Apple documents neither the lock
notification nor the key. So the state is read at start, since a daemon
restarted behind a locked screen must start marked locked, and again on
every tick, which bounds a missed notification to a second. The display
session is written before anything is locked, as on Linux, so no prompt
is raised behind the lock screen.

**Sleep waits for kpa.** macOS holds a sleep up to 30 seconds for each
program that registered for power messages, until it acknowledges. kpa
registers once, for its whole life, and acknowledges only after
`lock_all` has returned: the pasteboard is cleared, the agent's keys are
gone and the identity store is emptied before the Mac sleeps. Nothing is
taken per unlock, so `SleepHold` has nothing to take on macOS and its
release is the acknowledgement. A sleep that asks first whether it may
happen is always allowed: kpa never keeps a Mac awake. Every wake reads
the display session again.

**What macOS has no counterpart for.**

- The lost watch. There is no connection to lose: the read either answers
  or says there is no session, which locks every database and leaves no
  display session.
- A screen saver or a dark display that hasn't locked the screen is no
  lock, as a Linux locker that tells logind nothing isn't.

### 4.5 Prompts

`prompt` and the `confirm_prompt` settings keep their contract: a program,
its message and data in its environment
([`design.md`](./design.md) § Configuration and logging). On macOS each
is optional, and a setting left out is answered by the system.

| Question | With no program configured | With one |
| --- | --- | --- |
| The master password | The system dialog, with a hidden text field | `prompt` |
| `Allow` or `Deny` and nothing else: an SSH signature, a passkey sign-in whose account is already picked | The device check. On a Mac with no fingerprint reader or watch to ask, the system dialog, with two buttons | The `confirm_prompt` of `[ssh_agent]` or `[passkeys]` |
| Any other set of lines: the passkey prompts that offer accounts, databases or another authenticator ([`passkeys.md`](./passkeys.md) § 5.3) | The system dialog: buttons for up to three lines, a list for more | `passkeys.confirm_prompt` |

**The system dialog** is a `CFUserNotification`: the system draws it, in
a process of its own, in front of the other windows. kpa hands it the
message as text, and waits on a thread for the answer, with the prompt's
deadline. A lock or a requester that leaves cancels it.

- The password comes back as a string the system allocated. kpa copies it
  into its zeroizing buffer and releases the string, which it can't wipe
  (NG-4).
- The password is typed into a system process, which same-uid code can't
  attach to. A prompt program is an ordinary process (T-18).
- Nothing is spawned, so nothing of the question is on a command line
  (T-24).

**The device check** is LocalAuthentication's: a fingerprint on Touch ID,
or a tap on the user's watch. The system's sheet reads `kpa is trying to
use key "github" to log in to git@github.com`, so a question carries its
action in that form beside the message, made from the same pieces
(T-25).

- It answers allow or deny and nothing else. No program runs and no
  string comes back.
- Its sheet offers no password in place of the fingerprint: a failed or
  dismissed check is a deny.
- A lock, the prompt's timeout and a requester that leaves end it.
- macOS refuses it while the screen is locked, and outside a login
  session. Both are a deny.
- It takes the screen, so it waits its turn in the one prompt queue.

A click answers the two-button dialog and a fingerprint answers the
device check, so on a Mac that has a reader an approval is something a
program can't give by sending a click (NG-8).

**On a terminal**, a prompt is as on Linux: the daemon reads the password
from the terminal a request passed ([`headless.md`](./headless.md) § 4).

### 4.6 The clipboard

`copy` writes the general pasteboard, on the main thread:

1. It starts new contents marked for this Mac only, so Universal
   Clipboard doesn't carry the secret to the user's other devices.
2. It writes the text, with `org.nspasteboard.ConcealedType` and
   `org.nspasteboard.TransientType`, the markers clipboard managers skip
   a password by, and its own name under `org.nspasteboard.source`.
3. It keeps the pasteboard's change count.

At `clipboard_timeout`, or at a lock of the unlock the secret came from,
kpa clears the pasteboard if its change count is still the one it kept.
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

### 4.7 The menu bar

The tray is a status item in the menu bar: a template image, so it
follows the menu bar's colours, in three shapes (locked, unlocked, an
error), and the menu the Linux tray has: each database with `Lock` or
`Unlock`, `Lock all` and `Quit`. A change to the databases reaches it as
on Linux, through an observer that only sends on a channel, and the menu
is rebuilt on the main thread. An `Unlock` is asked on screen, behind the
tray's gate (G-12.3).

macOS lets the user hide a program's status item (System Settings, Menu
Bar). A hidden icon changes nothing else: locking and unlocking stay
with the CLI.

### 4.8 Hardening

Every kpa process starts by forbidding its own core file (both limits of
`RLIMIT_CORE` at zero) and a debugger's attach (`PT_DENY_ATTACH`).

What keeps same-uid code out of the daemon's memory on a Mac is the
system's rule for a process's task port, where on Linux it is the
dumpable flag (T-18):

- **Any build.** A program with no debugging entitlement gets no other
  process's task port, its own user's included. A debugger gets one for a
  process without the hardened runtime, once the user has authorised
  developer tools.
- **The app** is signed with the hardened runtime and without
  `get-task-allow`. No debugger attaches to it while System Integrity
  Protection is on, and `DYLD_*` variables don't load code into it.
- **The Nix package** signs its binaries ad hoc with the hardened runtime
  flag, which macOS honours on an ad hoc signature.

Swap is encrypted by macOS. kpa locks no memory, as on Linux (G-4.5).

### 4.9 The SSH agent

The agent is Linux's ([`ssh-agent.md`](./ssh-agent.md)), on
`~/Library/Application Support/kpa/ssh-agent`. Apple's `ssh` is OpenSSH
10, which binds sessions and marks forwarding as ASM-8 needs.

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

### 4.10 Browsers

The extension and `kpa-browser-host` are Linux's
([`browser.md`](./browser.md)), passkeys included
([`passkeys.md`](./passkeys.md)). What differs is where a browser reads
the host manifest:

| Browser | Manifest directory, under `~/Library/Application Support/` |
| --- | --- |
| Firefox | `Mozilla/NativeMessagingHosts/` |
| Chromium | `Chromium/NativeMessagingHosts/` |
| Google Chrome | `Google/Chrome/NativeMessagingHosts/` |
| Brave | `BraveSoftware/Brave-Browser/NativeMessagingHosts/` |
| Vivaldi | `Vivaldi/NativeMessagingHosts/` |

`kpa browser register` writes `kpa.json` for each of these whose own
directory exists, and the home-manager module links it for each browser
listed, as on Linux. The manifest is the same file. It names the host by
an absolute path: the one found on `PATH`, or, when `kpa` runs from the
app, the host beside it in the bundle.

A browser starts the host in the login session, so the host is on the
desktop and passes the browser socket's gate. It finds the socket from
the home directory (§ 4.2), which needs nothing from the browser's
environment.

**Passkeys reach kpa by two routes on a Mac.** Chromium-based browsers
and Firefox ask macOS for a passkey, and macOS asks the provider (§ 5.5).
With passkeys turned on in the extension, its page script takes the
request before the browser does, as on Linux. Either way kpa signs, under
the same `confirm`.

## 5. AutoFill: the credential provider

### 5.1 What it reaches

macOS lets an app provide logins, one-time codes and passkeys to every
program that asks the system for them, through an app extension the
system starts on demand (AuthenticationServices' credential provider).
The user turns a provider on in System Settings, under General, AutoFill
& Passwords.

| Client | Logins | One-time codes | Passkeys |
| --- | --- | --- | --- |
| Safari | Suggested under the login field | Suggested under a code field | In the system's sign-in sheet, and under a username field on a page that asks for passkey autofill |
| Native apps | Suggested in the fields of an app, for the domains the app is associated with | The same | In the system's sign-in sheet |
| Chromium-based browsers, Firefox | Not through the system: kpa's extension | The extension | The browser asks the system, which lists kpa's accounts |

A provider is the one route macOS has for the first two rows: Safari
takes no extension that can reach kpa (§ 2), and no browser extension
reaches a native app.

### 5.2 The app

```
kpa.app/Contents/
  Info.plist                        an agent app: no Dock icon
  embedded.provisionprofile
  MacOS/kpa                         the kpa binary: daemon and CLI
  MacOS/kpa-browser-host
  PlugIns/kpa-provider.appex        the credential provider extension
  Library/LaunchAgents/<label>.plist  runs `kpa serve` from this bundle
  Resources/browser-extension/      the unpacked Chromium extension
```

**The daemon is the app's own executable**, not a helper beside it, for
two reasons:

- **The identity store takes writes from the app and its extension
  only.** Both carry the credential provider entitlement, which a
  provisioning profile authorises, and macOS finds a profile only in an
  app bundle. kpa fills the store at unlock and empties it at lock
  (§ 5.3), and the daemon is the process that is there at both. The
  extension lives for one request.
- **The extension reaches the daemon through a group container.** An app
  extension is sandboxed. The one place it shares with other code is the
  container of an app group, `<team>.kpa`, which macOS keeps to code the
  same team signed. The daemon binds the provider socket there (§ 5.7).

The binary is the one a source build makes. It decides at start whether
it is the app, from its own signature: with the entitlement, it serves
the provider.

**Opened from the Finder**, with no arguments and no terminal, `kpa`
does the app's setup and exits:

1. It registers the bundle's launch agent with the system
   (`SMAppService`), which starts `kpa serve` now and at each login, and
   lists it under kpa's name in Login Items.
2. It asks the system to turn kpa on for AutoFill. The system shows its
   own question, and the user's answer is theirs to change in System
   Settings.

In a terminal `kpa` is the CLI, as on Linux.

### 5.3 The identity store

macOS doesn't ask a provider what it has for a page. It suggests from an
index the provider gave it earlier, the identity store, and calls the
provider only once the user has picked an identity. So what is in the
store decides what Safari can offer.

**While a database is unlocked, its identities are in the store.**

| Identity | For | Holds |
| --- | --- | --- |
| A login | Each `http` and `https` URL of an entry [`browser.md`](./browser.md) § 4.4 offers, when the entry has a username | The URL's scheme, host and port; the username; the database and the entry's uuid |
| A one-time code | Each such URL of an offered entry that has a TOTP seed | The URL's scheme, host and port; the username, else the title, as its label; the database and the uuid |
| A passkey | Each passkey a database with `serve_passkeys = true` serves ([`passkeys.md`](./passkeys.md) § 4.1) | The site's id, the account name, the credential id, the user handle; the database and the uuid |

- **No secret is in it**: no password, seed, code or private key.
- **Nothing the user protected**, but for a passkey's ids. A protected
  URL gives no identity, and neither does an entry whose username is
  protected, or a passkey whose site's id is. A protected title is never
  a label. A passkey's credential id and user handle go in protected or
  not: the system matches a site's request by them, and neither
  authenticates anyone.
- **Which databases**: those that serve logins, for logins and codes
  (`serve_logins`, [`browser.md`](./browser.md) § 8), and those that
  serve passkeys.
- **Written at unlock, removed at lock.** An observer of the provider
  front end hears both. A lock returns once the database's identities are
  out of the store. If the system hasn't answered in two seconds, the
  lock returns with a warning in the log, and kpa asks again on each tick
  of the idle clock until they are out.
- **Emptied at start.** A daemon that died unlocked left identities
  behind, and the next one starts locked.
- **Only while the user has kpa turned on.** macOS refuses writes to a
  provider's store until then, and empties it when the user turns the
  provider off.

**Why not keep them through a lock.** Other password managers do, so a
locked vault still shows its logins under a field and asks for its
password on a pick. That keeps every served site and username on disk, in
the clear, in a store other than the database, for as long as the app is
installed. kpa keeps nothing of a vault at rest but public keys and
hashes (G-4), and a locked database serves nothing (G-5.3). The store
can't hold a hash: the system matches a page against it by reading it.
The cost is § 2's: a locked database is unlocked before Safari offers
anything.

**Which page an identity is suggested on is the system's rule**, applied
to the host kpa gave it, not [`browser.md`](./browser.md) § 4.3's. kpa
never sees the page a suggestion was picked on (§ 9).

### 5.4 Logins and codes

1. The user clicks a login field. Safari lists the identities it matches
   to the page, kpa's among any other provider's.
2. The user picks one. The system starts the extension and hands it the
   identity: the service identifier kpa stored, and the database and
   uuid.
3. The extension asks kpa for a `fill` of that entry (§ 5.7). kpa checks
   the entry as the browser socket does: the database is unlocked and
   serves logins, the entry isn't in the recycle bin or hidden, and the
   service identifier is one of the entry's own URLs.
4. kpa answers the username and the password, and the system fills them.
   A code field works the same way, with the code made at that moment.

A fill raises no prompt, as in the browser
([`browser.md`](./browser.md) § 5.5). It is activity for its database,
and is logged as a fill is, without the site.

**The extension's list.** Where the system opens a provider's full list
instead of one identity, the extension shows what the browser popup
shows: the page's logins, a search over every login, and an `Unlock` line
per locked database, which asks on screen with the browser socket's
question. A pick fills.

### 5.5 Passkeys

A site asks for a passkey. The system's sheet lists the accounts it has
for the site, from every provider's identities, and the user picks one of
kpa's. The system hands the extension the identity, the hash of the
client data and the site's id.

- **Who checked the origin.** The browser, or the system for an app,
  checks that the page may use the site's id, and writes the client data.
  kpa gets the hash and signs over it. On the browser socket kpa makes
  that check itself ([`passkeys.md`](./passkeys.md) § 6.4).
- **Approval** is the site's `confirm`
  ([`passkeys.md`](./passkeys.md) § 5.3). The question is `Allow` or
  `Deny`, so it is the device check (§ 4.5): the user picks the account
  in the system's sheet, and a fingerprint approves it. The sheet has
  already offered the site's other authenticators and accounts, so kpa's
  prompt offers neither. A `"once"` approval is the passkey's, whichever
  route asked for it.
- **Asking takes two calls.** The system first asks the extension to
  answer with no UI, within a few seconds. kpa answers that call at once:
  the assertion, where `confirm` asks for nothing, or
  `approval_required`. The extension then tells the system it needs the
  user, the system brings up the extension's view, and the extension asks
  kpa again, to wait this time. kpa's prompt runs during the second call.
- **The assertion** is [`passkeys.md`](./passkeys.md) § 5.4's: the
  authenticator data kpa builds, the flags, a counter of 0, the signature
  and the user handle. kpa returns no client data, since it wrote none.
- **"User verified"** is set, as on Linux. It rests on the unlocked
  database, and on the device check where `confirm` asked for one.
- **A locked database** has no identity in the store. Where the system
  gives the extension its list for a passkey request, the list has an
  `Unlock` line for each locked database whose cache of hashes has the
  site ([`passkeys.md`](./passkeys.md) § 4.3).
- **Registration.** macOS offers every passkey provider as a place to
  save a new passkey, and a provider can't say it only signs in. Picked
  for one, kpa's extension shows a line saying that kpa creates no
  passkey and that a KeePass client does, and cancels the request.

### 5.6 The extension

A small Swift program: a subclass of the system's credential provider
view controller, which macOS starts for one request and ends after it.

- **It decides nothing.** Which entries match, what a fill answers,
  whether a sign-in needs an approval and what an assertion holds are
  kpa's. The extension turns the system's objects into a request on the
  provider socket and kpa's answer back into the system's objects.
- **It holds nothing.** No database, no key, no setting, no file. A
  password crosses it as a Swift string on the way to the system, which
  it can't wipe (NG-5).
- **It draws three things**: the list (§ 5.4), a waiting view with
  `Cancel` while kpa's prompt is up, and the line about registration.
  kpa's own prompts are the daemon's, on top of the system's sheet.
- **It is sandboxed**, with the credential provider entitlement and the
  app group, and no other: no network, no files outside its container.
  The provider socket is the one thing of kpa's it can open.
- **It declares** passwords, passkeys and one-time codes, and none of
  the capabilities that save, generate or update a credential.
- **Swift, with no Rust in it.** The system starts an extension by the
  name of an Objective-C class in its bundle. The client side of a
  one-line JSON protocol is a few dozen lines, so the extension links no
  kpa code and the build needs no bridge between the two languages.

### 5.7 The provider socket

`~/Library/Group Containers/<team>.kpa/provider`, bound and checked like
the browser socket ([`browser.md`](./browser.md) § 7.3): mode 0600, the
daemon's uid alone, one line of JSON in and one out per connection, the
same caps and deadlines, and the same gate, a requester on the desktop
while the display session is active and unlocked. It exists in the app,
while a database serves logins or passkeys.

| Request | Carries | Answer |
| --- | --- | --- |
| `logins` | `services`: the service identifiers the system named for the page or the app | As the browser socket's: the matches, and the locked databases |
| `search` | `query` | As the browser socket's |
| `fill` | `db`, `uuid`, `fields`, and `service`, the identity's own, or `from_search` | `values` |
| `passkey_accounts` | `site`, `allow` | `accounts`, and `unlock`: the locked databases on offer |
| `passkey_sign_in` | `db`, `uuid`, `site`, `client_data_hash`, and `ask`, whether kpa may prompt | `credential_id`, `authenticator_data`, `signature`, `user_handle` |
| `unlock` | `db`, and the `service` or `site` it is for | Once the database is unlocked |

- **A service identifier** is a URL or a bare domain. kpa reads a URL as
  an origin ([`browser.md`](./browser.md) § 4.1) and a domain as its
  `https` origin, and matches `logins` by that doc's § 4.3. An identifier
  that names an app matches nothing.
- **Errors** are the browser socket's codes, and
  [`passkeys.md`](./passkeys.md) § 6.7's `refused`, with one more:
  `approval_required`, a sign-in that needs a prompt and came with `ask`
  false.
- **A version of its own.** The app carries the daemon and the extension
  together, but a daemon restarted after an update can meet an extension
  the system still has loaded. A request of another version is answered
  `version_mismatch`.

It is a socket and a front end of its own for the browser socket's
reasons: it is all the extension can reach, and what it speaks bounds
what the extension can ask. And two of its requests take the system's
word where the browser socket takes none: a service identifier the system
matched, and a hash of client data kpa didn't write. A sign-in by hash on
the browser socket would let its requester skip kpa's origin check.

## 6. Configuration

No setting is macOS's alone. Three have another default there:

| Setting | On Linux | On macOS |
| --- | --- | --- |
| `prompt` | The built-in `fuzzel` command | None: the system dialog (§ 4.5) |
| `ssh_agent.confirm_prompt`, `passkeys.confirm_prompt` | Required once a database opts in | None: the device check and the system dialog |
| `ssh_agent.socket` | `$XDG_RUNTIME_DIR/kpa/ssh-agent` | `~/Library/Application Support/kpa/ssh-agent` |

The provider serves what the browser extension serves: a database's
logins unless `serve_logins = false`, and its passkeys with
`serve_passkeys = true`. Turning kpa on for AutoFill is a switch of the
system's, not of the config.

The home-manager module has the same options on both OSes. On macOS it
writes a launch agent (`launchd.agents`) where it writes a systemd unit
on Linux, the manifests and the SSH wiring of § 4.9 and § 4.10, and it
takes `services.kpa.app`, the path of an installed `kpa.app`. Given the
app, it installs no agent of its own, since the app registers its own
(§ 5.2), and links `kpa` from the bundle onto `PATH`.

## 7. Setting up

**From source or with Nix.** The flake's package and module build and
run kpa on a Mac. `services.kpa.enable` starts it at login. Without
home-manager, the README has the launch agent's property list.

**The app.**

1. Unzip `kpa.app` from a release into `/Applications`.
2. Open it once. macOS says a background item was added, and asks whether
   to turn kpa on for AutoFill (§ 5.2).
3. Link `/Applications/kpa.app/Contents/MacOS/kpa` into a directory on
   `PATH`, for the CLI.
4. `kpa browser register` writes the host manifests, for the browsers
   that use the extension.

An update is the new app in place of the old one, opened once, which
registers the agent again and restarts `kpa serve`. kpa doesn't update
itself, as its browser extension doesn't
([`browser.md`](./browser.md) § 9.2).

**Day to day**

| Action | What happens |
| --- | --- |
| `kpa unlock personal` in a terminal at the Mac | The system dialog asks for the master password |
| `git push`, vault locked | The dialog asks `Unlock database personal to use key "github" to log in to git@github.com?`, then Touch ID approves the key |
| `git push`, vault unlocked, key approved earlier in this unlock | Nothing asks |
| `kpa pick`, Enter | The password is on the pasteboard for `clipboard_timeout`, and not on the user's other devices |
| Clicking a login field in Safari, vault unlocked | Safari lists kpa's logins for the site. A pick fills the username and the password |
| The same, vault locked | Safari lists nothing of kpa's. `Unlock` in the menu bar, then the field again |
| A site's passkey button in Safari | The system's sheet lists kpa's account. Picking it asks for a fingerprint, then signs in |
| A site with `confirm = "once"`, used earlier in this unlock | Picking the account signs in |
| Registering a passkey | The system lists kpa among the places to save it. kpa says it creates none |
| Chrome, on a login page | The extension's popup, as on Linux |
| Closing the lid | kpa locks everything, clears the pasteboard and empties the identity store, then the Mac sleeps |
| Locking the screen | The same, without the sleep |
| An SSH login to the Mac, `kpa unlock personal` | The password is asked on that terminal |

## 8. Build and release

- **The Rust side** builds with `cargo build` on a Mac, and as the
  flake's package on `aarch64-darwin`. The Linux-only crates (`zbus`,
  `ksni`, the Wayland client) are dependencies of the Linux target alone,
  and the macOS target has the `objc2` bindings for the frameworks it
  calls: AppKit, IOKit, LocalAuthentication, AuthenticationServices and
  ServiceManagement among them.
- **The extension** is an Xcode project under `macos/`, generated from
  `macos/project.yml` by XcodeGen, so no project file is kept in the
  repository. `xcodebuild` builds it.
- **The app** is put together by a script: the two binaries from
  `cargo build --release`, the extension, the property lists and the two
  provisioning profiles, one for the app and one for the extension. It is
  signed from the inside out with the Developer ID certificate, with the
  hardened runtime and a timestamp, then notarized and stapled.
- **The release.** `.github/workflows/macos-release.yml` runs when a
  release is published, on a macOS runner, and attaches
  `kpa-<version>-macos-arm64.zip`. The version is kpa's, read from
  `Cargo.toml`, and the workflow checks it against the tag before it
  signs, as the extension's does. The certificate, the profiles and the
  notarization key are repository secrets that reach the signing step
  alone. Without them, as in a fork, the workflow builds and checks the
  bundle and attaches nothing: an unsigned app is never attached.
- **What Apple's side needs.** A paid Apple Developer Program
  membership, for the Developer ID certificate and the credential
  provider capability, which a free account can't have. Two App IDs and
  their Developer ID profiles. The app group is `<team>.kpa`, the form
  macOS takes without registering it.
- **CI** runs `cargo fmt`, `clippy` and the tests on a macOS runner
  beside the Linux one, and builds the extension without signing it.

## 9. Claims

What this design claims and what it accepts, in the terms of
[`threat-model.md`](./threat-model.md), which doesn't carry them yet.

**The boundaries on a Mac.** The three sockets are TB-1, TB-8 and TB-9,
under a directory of the home that only the user enters. The pasteboard
is TB-4, and the pasteboard server and the window server stand where the
compositor does (ASM-4). The prompts are TB-5, drawn by system processes.
The provider socket is a boundary like TB-9: its untrusted side is every
unsandboxed process of the user, and its bytes are untrusted. The system
that starts the extension and names a page's service identifier, a
site's id and a client-data hash is trusted as the browser is (ASM-9).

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
- **The release pipeline and Apple** (ASM-10): the app a user installs is
  what the workflow built, signed with kpa's Developer ID. For an app
  user that is the daemon itself, not only an extension.

**Claims**

- **Read-only holds** (G-1). kpa writes its caches, the host manifests
  `kpa browser register` is asked for, and, through the system, the
  identity store. Nothing next to a database.
- **No access across the uid boundary** (G-2). The sockets are 0600 under
  0700 directories, and each side checks the other's uid. A sandboxed app
  of the user's reaches none of them (ACT-6), kpa's own extension
  excepted, which reaches the provider socket alone.
- **A secret leaves by `copy`, to the pasteboard, or by a `fill`** (G-3):
  the browser socket's, and the provider socket's, which answers what the
  browser's does (G-3.7). A passkey's private key never leaves: only
  assertions do. The master password is typed into the system's dialog or
  a terminal the daemon reads, and into nothing else.
- **No secret is persisted** (G-4). The identity store holds entry
  metadata (A-3) and no secret: hosts, usernames, account names, and
  passkeys' credential ids and user handles, of unlocked databases alone.
- **A lock happens** (G-5) on screen lock, on a switch to another user,
  before the Mac sleeps, after the idle timeout, on request and when the
  file changes. A missed notification is caught within a second.
- **A lock clears what kpa owns** (G-6): on a Mac also the pasteboard,
  if kpa's copy is still on it, and the database's identities.
- **Clipboard hygiene** (G-7). Every copy carries the concealed and
  transient markers and stays on this Mac. Expiry clears only a
  pasteboard whose change count is kpa's.
- **No prompt where nobody can see it** (G-12). A dialog or a device
  check is raised only for a requester in the login session while the
  screen isn't locked, and macOS itself refuses a device check behind
  the lock screen.
- **An approval is a fingerprint** on a Mac that has a reader (G-13),
  for an SSH signature and for a passkey sign-in from the provider.
- **The extension reaches only the provider socket** (G-16.1's kind):
  the logins of a service, a search, a fill, a site's passkey accounts, a
  sign-in and an unlock. It can't `list`, `copy` or approve an SSH
  signature, and its sandbox gives it no other socket.

**Accepted**

- **The pasteboard holds a copy** (§ 4.6). A paste made before the lock
  cleared it got the secret. A copy made by another program in the
  instant between kpa's check and its clear is lost (A-5, T-7). A daemon
  that dies leaves the secret until the next one starts.
- **Lock detection rests on behaviour Apple doesn't document.** A macOS
  that drops both the key and the notification locks nothing on a screen
  lock. Sleep, the idle timer and an explicit lock don't depend on them.
- **The identity store puts A-3 on disk while a database is unlocked**,
  in a store of the system's, in the app's container. What macOS's own
  storage keeps of a removed row is macOS's. Whatever reads the store
  while a database is unlocked reads what `list` would tell it.
- **The system matches a suggestion to a page, not kpa.** Safari may
  suggest a login on another host of the entry's site than the one its
  URL names, where the extension's popup wouldn't
  ([`browser.md`](./browser.md) § 4.3). kpa learns only which identity
  was picked.
- **Any process of the user can speak the provider socket** (NG-1,
  T-18), as it can the browser socket. A fill there needs no prompt, and
  a sign-in for a hash of its choosing gets what the site's `confirm`
  allows.
- **A site can make the system offer kpa**, for sign-in and for
  registration. Nothing reaches kpa until the user picks it.
- **On a Mac without a reader, an approval is a click** on the system's
  dialog (NG-8).
- **The master password passes through a system process and a string kpa
  can't wipe** (NG-4), and a password filled through the provider through
  the extension's and the system's (NG-5).
- **A multiplexer attached over SSH is on the desktop**, and so is every
  process of the user in the login session (T-19).
- **A source build is asked again**, after each update, for a database
  in a folder macOS protects. One built with plain `cargo` has no
  hardened runtime, so a debugger the user has authorised attaches to it.
- **"User verified" is the unlocked database**, and a fingerprint only
  where `confirm` asks.

## 10. Code

**Each seam is a module with one API and a file per OS**, picked at
compile time ([`portability.md`](./portability.md)). No trait stands
between them, and no macOS type is in a signature another module calls.

| Seam | Module | Linux | macOS |
| --- | --- | --- | --- |
| The peer and where it runs | `authn/` | `SO_PEERCRED`, `SO_PEERPIDFD`, the cgroup | `getpeereid`, the audit token, the audit session |
| The desktop test | `authz/` | The cgroup against logind's session | The audit session against the daemon's |
| Paths | `paths/` | XDG | § 4.2 |
| The display session, lock and sleep | `frontends/auto_lock/` | `logind.rs` | `macos.rs`: the session dictionary, the notifications, IOKit |
| The clipboard | `clipboard/` | `wayland/` | `pasteboard.rs` |
| The idle clock | `clock/` | `CLOCK_BOOTTIME` | `CLOCK_MONOTONIC_RAW`, which counts sleep on macOS. `Instant` doesn't |
| The tray | `frontends/tray/` | `sni.rs` | `status_item.rs` |
| Prompts | `prompt/` | Programs | Programs, `dialog.rs`, `device_check.rs` |
| A descriptor with a request | `socket/` | `MSG_CMSG_CLOEXEC` | The flag set after, under the spawn lock |
| Host manifests | `frontends/browser/register.rs` | A table of directories | Another table |
| Hardening | `hardening/` | `PR_SET_DUMPABLE` | `RLIMIT_CORE`, `PT_DENY_ATTACH` |
| The main thread | `daemon/` | Waits | Runs AppKit |

What the seams hand each other is kpa's own:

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

**Subsystems** ([`module-structure.md`](./module-structure.md))

| Part | Is | Uses |
| --- | --- | --- |
| `logins` | what the browser and provider front ends share about logins: an origin, an entry's URLs, the matching rule, which entries are offered, the search, what a fill answers | `databases` (reads only), `otp` |
| `passkeys` | [`passkeys.md`](./passkeys.md) § 11's, with the `"once"` approvals, which both front ends ask | `databases` (reads only), `config`, `paths` |
| `frontends::provider` | the provider socket: its protocol, its handlers, and the identity store's observer. macOS only | `databases`, `logins`, `passkeys`, `otp`, `authz`, `authn`, `prompt`, `display_session`, `transport`, `config` |

```
src/
  logins/               origin.rs, matching.rs, offered.rs, search.rs, fill.rs
  frontends/provider/
    mod.rs              Api, the socket's path, whether this build is the app
    proto.rs            requests, answers and errors; the protocol's version
    logins.rs           logins, search, fill
    passkeys.rs         passkey_accounts, passkey_sign_in
    unlock.rs           the unlock op
    identities.rs       which identities a database gives
    store.rs            the observer, and the calls on the system's store
    setup.rs            the app opened from the Finder: the launch agent, the
                        request to turn AutoFill on
macos/
  project.yml           the Xcode project's description
  Provider/             the extension: the view controller, the client,
                        the three views
  App/                  Info.plist, the launch agent, the entitlements
  bundle.sh             puts kpa.app together, signs and notarizes it
```

The front ends don't use each other. The identity store is behind
`store.rs` alone, with a recording stand-in for tests, as the clipboard
has.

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
- **Prompts**: the device check and the dialog behind `prompt::Backend`,
  with `Scripted` in every flow's tests. Which backend answers which
  question is a pure function of the config and the choices.
- **The provider front end** through its socket (`tests/provider.rs`),
  against a real `Databases`, scripted prompts and the recording store:
  each request, the identities a database gives and what a protected
  value leaves out, the store emptied at a lock and at start, the two
  calls of a sign-in, a lock between them. Its decoder is fuzzed.
- **The extension**: XCTest for its client and its mapping of the
  system's objects, on the runner.
- **By hand**, on a Mac, before a release: what no runner can do. A
  screen lock, a user switch and a lid close each lock; Touch ID
  approves and a lock ends its sheet; Safari suggests, fills and signs
  in; the store is empty after a lock; the dialog takes the keyboard.

## Sources

- [`ASCredentialProviderViewController`](https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller)
- [`ASCredentialIdentityStore`](https://developer.apple.com/documentation/authenticationservices/ascredentialidentitystore)
- [AutoFill Credential Provider entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.authentication-services.autofill-credential-provider)
- [Supported capabilities (macOS)](https://developer.apple.com/help/account/reference/supported-capabilities-macos)
- [Accessing app group containers](https://developer.apple.com/documentation/xcode/accessing-app-group-containers)
- [TN3125: Inside code signing: provisioning profiles](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)
- [Signing a daemon with a restricted entitlement](https://developer.apple.com/documentation/xcode/signing-a-daemon-with-a-restricted-entitlement)
- [Credential provider extensions (Apple Platform Security)](https://support.apple.com/guide/security/sec6319ac7b9)
- [`SMAppService`](https://developer.apple.com/documentation/servicemanagement/smappservice)
- [`LAContext`](https://developer.apple.com/documentation/localauthentication/lacontext)
- [QA1340: Registering and unregistering for sleep and wake notifications](https://developer.apple.com/library/archive/qa/qa1340/_index.html)
- [nspasteboard.org](https://nspasteboard.org/)
- [Native messaging (Chrome)](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)
- [Native manifests (MDN)](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_manifests)
