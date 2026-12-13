# kpa — portability

kpa runs on Linux. macOS support is planned (`ROADMAP.md`); Windows is out of
scope. Until macOS lands, kpa is written so that a macOS implementation can
slot in behind each OS-specific part without its callers changing.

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
- **No macOS code yet**: no `#[cfg(target_os = "macos")]`, no macOS-only
  dependencies, no stub modules. Those come with the macOS work itself.

## Unix assumed

kpa assumes a Unix (POSIX) system, not Linux alone. Unix sockets and their
permissions, file modes and umask, `SCM_RIGHTS`, `poll`, termios and
`geteuid` are used throughout, outside the seams too. What is Linux-only
(`/proc`, `SO_PEERPIDFD`, D-Bus, Wayland, `CLOCK_BOOTTIME` and the rest of
the seam table) is behind a seam, in its `linux.rs`. Windows is out of scope.

## Structuring OS-specific code

**The OS switch is a compile-time module choice, not a trait.** Each seam is
one module with one OS-neutral API and an implementation file per OS, picked
with `#[cfg]` at the module boundary and nowhere else. `hardening/` is the
smallest:

```rust
// src/hardening/mod.rs — the API every caller uses
pub fn forbid_core_dumps() -> std::io::Result<()> {
    imp::forbid_core_dumps()
}

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod imp;   // PR_SET_DUMPABLE
// a macOS build adds its own `imp` (RLIMIT_CORE, PT_DENY_ATTACH)
```

A trait isn't the right tool for the switch itself. A given build has
exactly one implementation, so a trait adds generics or dynamic dispatch
with nothing to choose between. It also can't check that the two
implementations agree: neither compiles on the other OS, so only building
for both targets does that. A seam's Linux code stays in its `linux.rs`
(`frontends/auto_lock/logind.rs`, `clipboard/wayland/` and
`frontends/tray/sni.rs` are named for what they use), so a macOS side is a
file beside it.

**The types the seams hand each other are kpa's own.** `authn::Origin` is
where a requester runs, opaque outside `authz::on_desktop`, which judges it;
tests build one with `Origin::desktop()` and `Origin::outside()`, and never
from an OS's text. `display_session::SessionId` names the display session,
opaque outside `authz`. `clipboard::Offer` is the clipboard's handle for one
secret, which each backend makes. `prompt::Question` carries the action a
system dialog shows beside its message and data.

**Linux-only crates are Linux-target dependencies** in `Cargo.toml`
(`zbus`, the Wayland crates, `ksni` and `png`), each used by one seam's
Linux file.

**Traits are for more than one implementation in the same build.** That
covers:

- a choice between backends at runtime, such as an unlock or approval
  prompt run as an external program, or a native one where the OS has it
  (Touch ID answers allow or deny, with no string and no child process);
- a test double, such as `clipboard::Backend` (`RecordingBackend`) and
  `prompt::Backend` (`Scripted`).

These traits often sit on an OS boundary already. Keep their method
signatures OS-neutral, like any other interface.

**Answers and events are kpa's own types.** `auto_lock::Event` (screen locked, sleeping, the display
session's state) and `prompt::PromptOutcome<T>` (generic over the answer, so a prompt
needn't return a string) are the pattern to follow.

## Seams

Every place kpa depends on the OS, what it uses on Linux, and what a macOS
implementation would build on. The macOS column is there to check an
interface's shape against, not as a plan.

| Seam | Code | Linux | macOS counterpart | Keep the interface to |
|---|---|---|---|---|
| Socket peer identity | `authn/` (`linux.rs`) | `SO_PEERCRED`, `SO_PEERPIDFD` | `getpeereid`, and the audit token (`LOCAL_PEERTOKEN`) for the audit session and the executable | a uid, and at most a pid. No pidfd. |
| Request origin | `authn/` (`Origin`, `linux.rs`), `authz/` (`linux.rs`) | the peer's cgroup and command name (`comm`), from `/proc` | no cgroups or `/proc`: the peer's audit session, from its audit token, and its executable's name | `Requester`: the peer's uid, its opaque `Origin` and its command name, read once at connect. `authz::on_desktop(&Requester, &DisplaySession)` is the one place the cgroup is judged, where every failure is outside the desktop. The command name is `None` on failure and only ever shown to the user. |
| File locations | `paths/` (sockets, caches, `known_hosts`; `linux.rs`), `config.rs` (the config file), `cache_file.rs` (writing a cache file) | `$XDG_RUNTIME_DIR`, `$XDG_CONFIG_HOME`, `$XDG_CACHE_HOME`, `$HOME` | `~/Library/…` | paths resolved in one helper per location, handed to callers as `Path`s. Socket paths stay under 104 bytes, macOS's `sun_path` limit. A cache file is written by `cache_file::write(dir, name, bytes)`, which is std's `mode(0o600)` and `rename`, both of which macOS has. |
| Lock triggers | `frontends/auto_lock/` (`logind.rs`) | logind over D-Bus: `Lock`, `LockedHint`, `PrepareForSleep`, a sleep inhibitor | screen-lock and sleep notifications | `auto_lock::Event` and `logind::Inhibitor`: the module sends events and holds the inhibitor when told, and knows nothing about databases. |
| Clipboard | `clipboard/` (`Backend`, `Offer`), `clipboard/wayland/` | kpa's own Wayland client: data-control, serving each paste | `NSPasteboard` | "serve this secret, answer no paste asked after the unlock it came from is cancelled (a `CancelToken`), end it after the timeout, never clear anyone else's". |
| Idle clock | `clock/` (`linux.rs`) | `CLOCK_BOOTTIME`, through `rustix` | `mach_continuous_time` (counts sleep; `mach_absolute_time` doesn't) | `clock::Moment`: a point on "time that counts sleep", with `now`, `+`, `-` a `Duration` and `saturating_duration_since`. The idle timer is its only user; an awake-time deadline stays an `Instant`. |
| Tray | `frontends/tray/` (`sni.rs`) | StatusNotifierItem over D-Bus (`ksni`) | `NSStatusItem` | `databases::Snapshot`s in, lock and unlock out, told of every change by an observer that only sends on a channel; the unlock asks through the shared screen prompt, gated on `authz::display_allows_prompt`. |
| Prompts | `prompt/` | an external program per kind of prompt (`prompt/program.rs`), or the terminal a requester passed (`prompt/terminal.rs`: termios and `poll`, POSIX calls macOS has too), behind `prompt::Backend<T>`, ended through `cancel.rs`'s socket pair | another `Backend<T>` for a kind: the same program, or a native dialog, or Touch ID for an approval. The terminal backend needs nothing else | `Prompt<T>`, one per kind, sharing one `PromptQueue` that only a backend taking the screen (`Backend::is_queued`) waits in; `PromptOutcome<T>`; no assumption of a child process or a string answer; a `CancelToken` ends one. |
| Terminal passed with a request | `socket/` (`send_with_fd`, `recv_with_fd`; `linux.rs`), `prompt/` (`Terminal`) | `SCM_RIGHTS`, received with `MSG_CMSG_CLOEXEC` | `SCM_RIGHTS`; no `MSG_CMSG_CLOEXEC`, so `FD_CLOEXEC` is set on the descriptor after it arrives | a request's bytes with at most one descriptor, close-on-exec once received; `Requester::terminal`, an `isatty` file descriptor and the connection it came on. |
| Requester leaving | `transport/departure.rs`, `frontends/browser/host.rs` | `poll` and `recv(MSG_DONTWAIT)` on the connection, where end of file, a hang-up or an error is a departure; the host's `poll` on its stdin with no events asked for, which reports a hang-up all the same | the same POSIX calls. Not checked on macOS: that `poll` there reports a closed pipe's hang-up when no events are asked for | `transport::Departure::token`, a `CancelToken` cancelled when the requester closes the connection or its end for writing; `host::run` takes any stdin that has a descriptor (`AsFd`). No poll flag or thread in either signature. |
| Browser host manifests | `frontends/browser/register.rs` | `~/.mozilla/native-messaging-hosts/` and `$XDG_CONFIG_HOME/<browser>/NativeMessagingHosts/` for each browser whose own directory exists | other directories under `~/Library/Application Support/`, the same manifest | `register::register(paths, host)`: what was done for each browser, as a `Registration`. `Browser` names a browser; its directories stay inside `register.rs`. |
| Process hardening | `hardening/` (`linux.rs`) | `prctl(PR_SET_DUMPABLE)` | `setrlimit(RLIMIT_CORE)`, `ptrace(PT_DENY_ATTACH)` | one startup call, the first of both binaries. |
| Main thread | `daemon/` (`linux.rs`) | nothing to run on it, so it serves kpa's own socket | AppKit's run loop, with kpa's socket served on a thread | `daemon::serve` hands the OS side what the main thread is to do for the daemon's life, and the OS side decides whether that is the work itself or a loop that runs beside it. |
| Service manager | `nix/hm-module.nix` | a systemd user unit | a launchd agent | `kpa serve` as a plain foreground process: no socket activation or `sd_notify`. |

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
