# kpa — portability

kpa runs on Linux and on macOS. Each OS-specific part is one seam: a module
with one OS-neutral API and a file per OS, so nothing above it knows which OS
it runs on. A daemon outside a login session on a Mac has no display session,
as on a Linux machine with none (`docs/headless.md` § 7). Windows is out of
scope.

Android is a third target of the seams that the `kpa-core` crate holds, the
idle clock (`clock`) and logging (`log`), each with an Android file chosen
with `#[cfg(target_os = "android")]`. Android's other code is in the
`kpa-android` crate, and none of it is in the `kpa` crate. The workspace
(`kpa-core`, `kpa` and `kpa-android`, `docs/module-structure.md`) is built,
and CI checks `kpa-core` and `kpa-android` for Android's two targets. The
Android front ends are not built yet. The design is `docs/android.md` on
draft PR #139.

## The rule

- **Every interface added or changed must be OS-neutral.** Shape it around
  what kpa needs ("who is the peer", "is the display session locked", "serve this
  secret on the clipboard"), not around the Linux mechanism behind it
  (`SO_PEERCRED`, logind's `LockedHint`, a Wayland data source).
- **Linux types stay inside the module that uses them.** No pidfds, cgroup
  paths, D-Bus object paths, `zbus` or `wayland-client` types, or `XDG_*`
  lookups in a signature another module calls.
- **The rule applies to code a task already touches.** Don't rewrite
  existing code only to make it portable; the [known leaks](#known-linux-shaped-interfaces)
  below get fixed when work next passes through them.
- **macOS code sits behind the seams**: in a seam's `macos.rs`, picked by
  `#[cfg(target_os)]` at the module boundary only, with macOS-only
  dependencies as macOS-target dependencies. No stub modules, but for a
  [setting only one OS has](#structuring-os-specific-code).

## Unix assumed

kpa assumes a Unix (POSIX) system, not Linux alone. Unix sockets and their
permissions, file modes and umask, `SCM_RIGHTS`, `poll`, termios and
`geteuid` are used throughout, outside the seams too. What is Linux-only
(`/proc`, `SO_PEERPIDFD`, D-Bus, Wayland, `CLOCK_BOOTTIME` and the rest of
the seam table) is behind a seam, in its `linux.rs`. Windows is out of scope.

Two parts of the transport read differently on macOS and are written for
both. A write that must end by a deadline puts its socket in non-blocking
mode, since macOS ignores `MSG_DONTWAIT` on a blocking Unix socket. And a
request's first read leaves room for several descriptors, so that a second
one is counted and refused, where macOS cuts short a control message that
doesn't fit.

## Structuring OS-specific code

**A part with no side for an OS isn't built there.** The module, or its
OS-specific part, is compiled only on the OS that has it (`main_thread/` and
`clipboard::macos` on macOS, the logind side of `auto_lock` and
`clipboard::wayland` on Linux), with no stub in its place. The exception is a setting that only one OS has: the
device check (`prompt/device_check/`) and quick unlock (`password_cache/`) keep
a Linux file that says there is none (`SUPPORTED = false`), so that config
refuses the setting there. What the daemon
wires from them is the OS file's: `daemon/linux.rs` and `daemon/macos.rs` each
register the tray's observer and build the tray, and have `auto_lock` watch
their display session. An OS side is added by building it and wiring it in the
daemon's file for that OS.

**The OS switch is a compile-time module choice, not a trait.** Each seam is
one module with one OS-neutral API and an implementation file per OS, picked
with `#[cfg]` at the module boundary and nowhere else. `hardening/` is the
smallest:

```rust
// crates/kpa/src/hardening/mod.rs — the API every caller uses
pub fn forbid_core_dumps() -> std::io::Result<()> {
    imp::forbid_core_dumps()
}

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;   // PR_SET_DUMPABLE

#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod imp;   // RLIMIT_CORE, PT_DENY_ATTACH
```

A trait isn't the right tool for the switch itself. A given build has
exactly one implementation, so a trait adds generics or dynamic dispatch
with nothing to choose between. It also can't check that the two
implementations agree: neither compiles on the other OS, so only building
for both targets does that, which is why CI runs `cargo fmt`, `clippy` and the
tests on a Linux and a macOS runner (`.github/workflows/ci.yml`). A seam's Linux code stays in its `linux.rs`
(`frontends/auto_lock/logind.rs`, `clipboard/wayland/` and
`frontends/tray/sni.rs` are named for what they use) and its macOS code in
its `macos.rs`, beside it.

**The types the seams hand each other are kpa's own.** `authn::Origin` is
where a requester runs, opaque outside `authz::on_desktop`, which judges it;
tests build one with `Origin::desktop()` and `Origin::outside()`, and never
from an OS's text. `display_session::SessionId` names the display session,
opaque outside `authz`. `clipboard::Offer` is the clipboard's handle for one
secret, which each backend makes. `prompt::Confirmation` carries the action a
system dialog shows beside its question's message and data.

**Linux-only crates are Linux-target dependencies** in `Cargo.toml`
(`zbus`, the Wayland crates, `ksni` and `png`), each used by the Linux files
of the seams that need it. **macOS-only crates are macOS-target dependencies**: the `objc2`
bindings for the frameworks the macOS files call (AppKit, Foundation,
CoreGraphics, LocalAuthentication, Security, UserNotifications) and the
dispatch queue's, each used by the macOS files of the seams that need it
(LocalAuthentication by the device check's and by quick unlock's).

**Traits are for more than one implementation in the same build.** That
covers:

- a choice between backends at runtime, such as a password or confirm
  prompt run as an external program, or a native one where the OS has it
  (Touch ID answers allow or deny, with no string and no child process);
- a test double, such as `clipboard::Backend` (`RecordingBackend`) and
  `prompt::Program` (`Scripted`).

These traits often sit on an OS boundary already. Keep their method
signatures OS-neutral, like any other interface.

**Answers and events are kpa's own types.** `auto_lock::Event` (screen locked, sleeping, the display
session's state) and `prompt::PromptOutcome<T>` (generic over the answer, so a prompt
needn't return a string) are the pattern to follow.

## Seams

Every place kpa depends on the OS, what it uses on Linux, and what its macOS
file builds on.

| Seam | Code | Linux | macOS | Keep the interface to |
|---|---|---|---|---|
| Socket peer identity | `authn/` (`linux.rs`, `macos.rs`) | `SO_PEERCRED`, `SO_PEERPIDFD` | `getpeereid`, and the audit token (`LOCAL_PEERTOKEN`) for the peer's audit session and its executable's path, read once at accept | a uid, and at most a pid. No pidfd. |
| Request origin | `authn/` (`Origin`, `linux.rs`, `macos.rs`), `authz/` (`linux.rs`, `macos.rs`) | the peer's cgroup and command name (`comm`), from `/proc` | no cgroups or `/proc`: the origin is the peer's audit session id, and the desktop is the daemon's own audit session, while it has graphic access. The command name is the last component of the executable's path, from the audit token | `Requester`: the peer's uid, its opaque `Origin` and its command name, read once at connect. `authz::on_desktop(&Requester, &DisplaySession)` is the one place the cgroup is judged, where every failure is outside the desktop. The command name is `None` on failure and only ever shown to the user. |
| File locations | `paths/` (sockets, caches, `known_hosts`; `linux.rs`, `macos.rs`), `config.rs` (the config file), `cache_file.rs` (writing a cache file) | `$XDG_RUNTIME_DIR`, `$XDG_CONFIG_HOME`, `$XDG_CACHE_HOME`, `$HOME` | sockets in `~/Library/Application Support/kpa/`, caches in `~/Library/Caches/kpa/`, the config under `$XDG_CONFIG_HOME` or `~/.config`, all from `$HOME` alone | paths resolved in one helper per location, handed to callers as `Path`s. A socket path longer than the OS's `sun_path` (103 bytes on macOS) is refused at bind with an error that names it (`paths::check_socket_path`). A cache file is written by `cache_file::write(dir, name, bytes)`, which is std's `mode(0o600)` and `rename`, both of which macOS has. |
| Auto-lock | `frontends/auto_lock/` (`logind.rs`, `macos.rs`) | logind over D-Bus: `Lock`, `LockedHint`, `PrepareForSleep`, a sleep inhibitor | the display session is the daemon's audit session while it has graphic access, and is locked when the session dictionary (`CGSessionCopyCurrentDictionary`) says the screen is locked or the session is off the console. It is read at start, on every tick and on every wake. The `com.apple.screenIsLocked` distributed notification (delivered immediately) and the workspace's session-resigned event lock at once; IOKit's will-sleep message is acknowledged once everything is locked. A daemon without graphic access watches nothing | `auto_lock::Event`, and `AfterEvent` handed to the OS side after each event (whether to hold the sleep delay, and whether the event was the sleep itself): the module sends events, holds sleep when told and releases it after the lock, and knows nothing about databases. Linux holds an inhibitor per unlock and releases it on suspend; macOS holds nothing and answers the will-sleep message. |
| Clipboard | `clipboard/` (`Backend`, `Offer`), `clipboard/wayland/`, `clipboard/macos/` | kpa's own Wayland client: data-control, serving each paste | the general pasteboard (`NSPasteboard`), written and cleared on the main thread through `main_thread::run`. The write is for this Mac only (no Universal Clipboard) and carries the concealed and transient markers; a clear applies only while the pasteboard's change count is the one the write produced, and one the main thread couldn't take in time is tried again until it has run | "serve this secret, answer no paste asked after the unlock it came from is cancelled (a `CancelToken`), end it after the timeout, never clear anyone else's". |
| Notifications | `notify/` (`linux.rs`, `macos.rs`) | `org.freedesktop.Notifications` on the session bus, through `zbus`: `Notify`, sent with the flag that starts no server for it, with the app name `kpa`, no actions, the `transient` and `desktop-entry` (`fr.gnab.kpa`) hints and a ten second timeout, `&`, `<` and `>` escaped where the server advertises `body-markup` (`GetCapabilities`, at each post), and `CloseNotification` to withdraw each of the last 64 ids it returned (one pushed out of those is closed at once); the desktop entry and icon are the Nix package's and the home-manager module's | `UNUserNotificationCenter`, as kpa itself and only from a process whose main bundle has an identifier (an unbundled binary raises, so the identifier is checked first and a post without one fails with an error that says so): the alert permission is asked at the first post, and a withdrawal is `removeAllDeliveredNotifications` (the center keeps one until dismissed, so every one of kpa's goes, an earlier run's too, and kpa keeps no list) | `Notifier::notice(Notice)`, `user_away()` and `user_back()`. A `Backend` posts a headline and, once it has waited on the OS and asks for it, the detail of plain text (`Decide`: the worker's last word, a `Verdict` that can also say not to post at all), and withdraws all of kpa's that are shown (`withdraw_all`); nowhere to post is an `Err`, which the worker logs once. |
| Idle clock | `clock/` (`linux.rs`, `macos.rs`, `android.rs`) | `CLOCK_BOOTTIME`, through `rustix` (Android: the same clock, in its own file) | `CLOCK_MONOTONIC_RAW`, which counts sleep on macOS (`Instant` doesn't) | `clock::Moment`: a point on "time that counts sleep", with `now`, `+`, `-` a `Duration` and `saturating_duration_since`. The idle timer is its only user; an awake-time deadline stays an `Instant`. |
| Log | `log/` (`stderr.rs`, `android.rs`) | stderr: a local-time timestamp and the level, or under journald a `<N>` priority | stderr, as on Linux (Android: logcat, one entry per line, under the tag `kpa`) | `log::log` and `log::intro`: a line names the operation and the error kind, never what a database holds; control characters in it are escaped on every OS. |
| Tray | `frontends/tray/` (`sni.rs`, `macos/`) | StatusNotifierItem over D-Bus (`ksni`) | `frontends/tray/macos/`: an `NSStatusItem` in the menu bar, with a template image in the three shapes (the monochrome padlocks of `assets/icon/mono/`) and the same menu, which `frontends/tray/menu.rs` decides for both OSes as data. The item and the menu are built and redrawn on the main thread through `main_thread::run`, each time the observer's channel wakes the loop; a click is handled there too. The padlock animates between locked and unlocked (`frontends/tray/animation.rs` decides the frames, `main_thread::run_after` times them, and Reduce Motion skips them). The daemon starts it only where it has graphic access. A user can hide the item in System Settings (Menu Bar) and nothing else changes | `databases::Snapshot`s in, lock and unlock out, told of every change by an observer that only sends on a channel; the unlock asks through the shared screen prompt, gated on `authz::display_allows_prompt`. |
| Prompts | `prompt/` | an external program per kind of prompt (`prompt/program.rs`), no default: `password_prompt` is required (`prompt/default_password/linux.rs`), or the terminal a requester passed (`prompt/terminal.rs`: termios and `poll`, POSIX calls macOS has too), behind `prompt::Program`, ended through `cancel.rs`'s socket pair | the same program, with an `osascript` dialog with a hidden answer when `password_prompt` is unset (`prompt/default_password/macos.rs`); and the device check (`prompt/device_check/`, `macos.rs`), LocalAuthentication's Touch ID sheet for an approval: `device_check`, off unless the config sets it to `true`, makes an SSH signature's approval and a passkey sign-in with one account (whose `Use another authenticator` is the sheet's second button) a check, where `canEvaluatePolicy` says one can be made, and the program otherwise (no reader, the lid closed, a reader locked out by too many wrong fingers); an approval with no program and no check has no way to be asked (`PromptOutcome::Unavailable`), and `ssh_agent.confirm_prompt` is optional there with `device_check = true`. A lock, the timeout or a requester that leaves calls `invalidate()`, which closes the sheet. A quick unlock raises a Touch ID sheet of its own for the master password, through its own seam (Quick unlock, below), which takes its turn in the same `PromptQueue`. The terminal backend needs nothing else | an asker for each front end that asks (`PasswordAsker`, `ConfirmAsker`, `MenuAsker`), offering what it may ask (a password, a confirmation, a choice), sharing one `PromptQueue` that a prompt on screen waits in and one on a terminal doesn't; `PromptOutcome<T>`; no assumption of a child process or a string answer; a `CancelToken` ends one. An `Approval` carries the reason the sheet says; `device_check/route.rs` decides, from whether a check can be made and whether a program is set, who answers it. |
| Quick unlock | `password_cache/` (`macos.rs`; `linux.rs` says there is none) | none: `quick_unlock_ttl` is a config error | a Secure Enclave key with `BiometryCurrentSet`, not permanent, through Security, and its sheet through LocalAuthentication | seal a password for a database, and open it for Touch ID: `PasswordCache::remember` and `recall`, whose sheet takes its turn in the prompt queue. On Android the app passes its own `Enclave` to `PasswordCache::with_enclave`; `new` and `SUPPORTED` are built only on Linux and macOS. What each outcome does to the sealed password is `password_cache/policy.rs`'s, with no OS type in it. |
| Terminal passed with a request | `socket/` (`send_with_fd`, `recv_with_fd`; `linux.rs`, `macos.rs`), `prompt/` (`Terminal`, `terminal_id/`), `spawn_gate.rs` | `SCM_RIGHTS`, received with `MSG_CMSG_CLOEXEC`; the terminal's device from `TIOCGDEV` | `SCM_RIGHTS`; no `MSG_CMSG_CLOEXEC`, so `FD_CLOEXEC` is set on the descriptor after it arrives, under the gate the daemon's start of a prompt program takes too (`spawn_gate`). The device is the descriptor's `st_rdev`, which every `/dev/tty` shares | a request's bytes with at most one descriptor, close-on-exec once received; `Requester::terminal`, an `isatty` file descriptor and the connection it came on. |
| Requester leaving | `transport/departure/` (`mod.rs`, `linux.rs`, `macos.rs`), `frontends/ssh_agent/serve.rs`, `frontends/browser/host.rs`, `frontends/browser/input_wait/` (`linux.rs`, `macos.rs`) | `poll` and `recv(MSG_DONTWAIT)` on the connection, where end of file, a hang-up or an error is a departure (the SSH agent's, which carries many requests, reads nothing: `poll` asks for `POLLRDHUP` alone, which reports a close and a `shutdown(SHUT_WR)` whatever is unread, and never the bytes); the host's `poll` on its stdin with no events asked for, which reports a hang-up all the same | `recv(MSG_DONTWAIT)` on the connection, as on Linux. The agent's wait and the host's are `kqueue`, since `poll` has no event for a close behind unread bytes: asked for nothing it reports no hang-up (on a pipe, empty or holding data), asked for `POLLIN` it reports the bytes, at every wait. An `EVFILT_READ` filter with `EV_CLEAR` reports bytes once, without `EV_EOF`, which is ignored, and marks a close (a socket's `shutdown(SHUT_WR)` too) with `EV_EOF`, reading nothing; the host's repeats the EOF on its next wait | `transport::Departure::token` (`Departure::keeping_unread` for a connection that carries several requests, whose unread bytes stay unread), a `CancelToken` cancelled when the requester closes the connection or its end for writing, unread bytes or not; `host::run` takes any stdin that has a descriptor (`AsFd`). No poll flag or thread in either signature. |
| Browser host manifests | `frontends/browser/register/` (`linux.rs`, `macos.rs`) | `~/.mozilla/native-messaging-hosts/` and `$XDG_CONFIG_HOME/<browser>/NativeMessagingHosts/` for each browser whose own directory exists | `~/Library/Application Support/Mozilla/NativeMessagingHosts/` and `~/Library/Application Support/<browser>/NativeMessagingHosts/`, the same manifest, for each browser whose own directory there exists | `register::register(paths, host)`: what was done for each browser, as a `Registration`. `Browser` names a browser; its directories stay inside the OS's file. |
| Process hardening | `hardening/` (`linux.rs`, `macos.rs`) | `prctl(PR_SET_DUMPABLE)` | `setrlimit(RLIMIT_CORE)`, `ptrace(PT_DENY_ATTACH)` | one startup call, the first of both binaries. |
| Main thread | `daemon/` (`linux.rs`, `macos.rs`) | nothing to run on it, so it serves kpa's own socket | kpa's socket is served on a thread, and the main thread runs AppKit's run loop (`NSApplication`, as an accessory) where the daemon has graphic access, which delivers the notifications and power messages. Without it the main thread waits. `main_thread/` (macOS only) is how another subsystem runs work on that thread: `run` and `run_later` hand a closure to the main dispatch queue, which the loop drains. | `daemon::serve` hands the OS side what the main thread is to do for the daemon's life, and the OS side decides whether that is the work itself or a loop that runs beside it. |
| Service manager | `nix/hm-module.nix` | a systemd user unit | a launchd agent (`launchd.agents.kpa`: Aqua, Interactive, `RunAtLoad`, `KeepAlive`, the log in `~/Library/Logs/kpa.log`, a `PATH` for prompt programs), running `kpa` by its path inside the app bundle | `kpa serve` as a plain foreground process: no socket activation or `sd_notify`. |
| App bundle | `crates/kpa/build_support/make-bundle.sh`, `nix/package.nix`, `.github/workflows/release.yml` | none: `kpa` is the plain binary | `kpa.app` (`fr.gnab.kpa`, `LSUIElement`), the executable inside it signed ad hoc with the bundle; `bin/kpa` links to it, and `kpa-browser-host` stays a bare binary | no Rust code knows of it: the program is the same, and the CLI is `kpa` on both OSes. |

D-Bus itself is a Linux seam: macOS has no session or system bus by
default. Anything reached over it (logind, the tray, the compositor lookup
in `clipboard/wayland/compositor.rs`) stays inside its own module.

## Known Linux-shaped interfaces

These cross a module boundary with Linux details. Fix each one when work
next changes that code:

- `frontends/auto_lock/mod.rs` names the OS side's `Bus` and `Inhibitor`
  types, and `Source::at` takes a message bus address, which only tests
  give; `logind` is a public module for the integration tests of the
  logind watcher.
