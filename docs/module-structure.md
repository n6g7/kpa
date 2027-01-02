# kpa — module structure

kpa is a Cargo workspace of three crates, divided into **subsystems**. Rust
has no term for this, so this doc defines it: a subsystem is a top-level
module (one declared in a crate's `lib.rs`) together with everything below
it, such as `ssh/`, `clipboard/`, `databases/` or `prompt/`. Each module under
`crates/kpa/src/frontends/` (`control/`, `ssh_agent/`, `tray`, `auto_lock/`) is
a subsystem too: a front end is one way in to kpa. A subsystem is kpa's unit
of encapsulation, much like a Go package: its files work together freely,
and the rest of its crate sees only the API it exports.

## The crates

| Crate | Is | Uses |
|---|---|---|
| `kpa-core` | what the daemon and the Android app both serve from: the subsystems `databases`, `otp`, `passkeys`, `logins` and `password_cache`, and below them `web_origin`, `lock_cause`, `stack_wipe`, `host_name`, `clock`, `cache_file`, `cancel` and `log` | nothing in kpa |
| `kpa` | `kpa serve`, the CLI and `kpa-browser-host`, for Linux and macOS: every other subsystem in the table below | `kpa-core` |
| `kpa-android` | a `cdylib` (and an `rlib`, for the host's tests and fuzz targets) the Android app loads (`libkpa_android.so`): its subsystems are in the table below (`session`, `settings`, `source`, `enclave`, `unlock`, `requesters`, `frontends::app`, `frontends::fill`); the credential front end and `auto_lock` are not built yet | `kpa-core` |

Cargo enforces this graph between crates: `kpa-core` cannot reach up into
either app, and `kpa-android` cannot reach into the daemon. The rules of
[Between subsystems](#between-subsystems) hold within each crate and across
`kpa-core`'s boundary. The root `Cargo.toml` is the workspace alone: its
members, and the version, edition and dependencies they share, so the three
crates are released at one version. `kpa-core` builds for Linux, macOS and
Android, and what only one OS has sits behind a seam with a file per OS
([`portability.md`](./portability.md)).

## The subsystems

Each row lists what the subsystem uses from the rest of kpa, besides `log`,
`output`, `cancel`, `clock`, `cache_file` and `spawn_gate` (logging,
terminal-safe text, cancel tokens, time that counts sleep, writing a cache
file, the lock a child's start takes), which any
subsystem may use and which use nothing in kpa. The subsystems of `kpa-core`
are `databases`, `otp`, `passkeys`, `logins`, `password_cache`, `web_origin`,
`lock_cause`, `stack_wipe`, `host_name`, `clock`, `cache_file`, `cancel` and
`log`; the rest are `kpa`'s. Read together, the rows
are the dependency graph; there is no arrow between two front ends. A test may name `lock_cause::LockCause` wherever it locks a database; the
rows list the non-test uses.

| Subsystem | Is | Uses |
|---|---|---|
| `paths` | the per-user base directories (runtime, cache, config, home), read once | nothing |
| `config` | the config file's types and parser, and the settings `databases` is built from (`DatabaseConfig::settings`, `Config::database_settings`) | `paths`, `databases` (`Settings` and the file source, to build them), `host_name`, `prompt` (the built-in password prompt), `password_cache` (whether this OS has one, for `quick_unlock_ttl`), `notify` (`Settings`, the `[notifications]` table) |
| `hardening` | what every process does about its own memory first: no core dumps, and on a Mac no debugger's attach | nothing |
| `host_name` | what a host name is, in the one form two of them are compared in | nothing |
| `lock_cause` | `LockCause`: why a database was locked (an explicit request, a user switch, a screen lock, a sleep, the idle timeout, a lost watch, a changed file). A leaf below `databases`, which carries it to its observers, and `password_cache`, which decides on it: neither may use the other | nothing |
| `display_session` | `DisplaySession`, its opaque `SessionId`, its one writer (`DisplayWriter`) and read-only `DisplayHandle`s | nothing |
| `notify` | the notification of a use of a secret: `Notice` (a front end's finished words), `Notifier` (which kinds and uses it posts, the flood cap, the gate that says whether a detail may be shown, the worker thread, the withdrawal), and its OS backend inside (`linux.rs`, `macos.rs`) | `display_session` (read-only) |
| `prompt` | the askers (a password, a confirmation, a choice), the one prompt queue they share, the programs that answer a question, where a password is asked (`Surfaces`), outcomes, `PromptOn` | nothing |
| `password_cache` | the master password of a database that sets `quick_unlock_ttl`, sealed by the OS for the TTL and opened by Touch ID: `PasswordCache` (`remember`, `recall`, `forget`, `on_lock`, and for an enclave whose records outlast the process, `seed` and `set_ttl`), the TTL, cooldown and strike policy and the one table of which lock causes discard (`policy`, pure), and the OS's side, a seam another crate can implement (`Enclave`, `Sealed`, `Opened`, `Verdict`; `macos.rs`: a Secure Enclave key; `linux.rs` has none). The Touch ID sheet's turn among the prompts and the sanitizing of its reason are the caller's (`TouchIdSheetTurn`). It seals, recalls and forgets, and knows nothing of unlocking a database, of `databases` or of `prompt` | `clock`, `lock_cause` |
| `password_unlock` | the steps of unlocking a database with a password that the four unlocking front ends share: Touch ID or the prompt, the front end's own `finish`, and what the result means for the cache (`retrying`, `run`, `Unlock`), and the cache's `TouchIdSheetTurn` over the prompt queue (`password_cache()`, which the daemon builds the cache with). It drives no database: `finish` is the front end's closure | `password_cache`, `prompt` |
| `authn` | `Requester`: who is on the other end of a socket, where it runs (`Origin`, opaque) and where it asked to be prompted; `check_peer_uid`, a client's check that the socket it connected to is the daemon's user's | `prompt` |
| `authz` | the checks every front end shares: `may_connect`, `on_desktop`, `display_allows_prompt`, `may_prompt_on_screen`, `may_receive_secret` | `authn`, `display_session` |
| `socket` | the owner-only bind, the socket directory check, a request with a file descriptor attached | `authn`, `paths` (the socket path's length), `spawn_gate` (the lock a received descriptor takes on macOS) |
| `transport` | a Unix socket serving one line of JSON and one answer per connection, to the daemon's own uid only: the connection cap, the request-size cap, the I/O deadlines, the exact-size zeroizing response write; a front end gives it a `Handler`, which can ask a `Departure` whether its requester has closed the connection | `authn`, `authz`, `socket` |
| `main_thread` | macOS only: running a closure on the process's first thread, where AppKit's event loop runs, and waiting for its result | nothing |
| `clipboard` | the clipboard (`Backend`, `Offer`), with its OS backend inside (`wayland/` on Linux, `macos/` on macOS) | `authn`, `authz`, `display_session`, `main_thread` (macOS) |
| `databases` | the databases and their lifecycle (every lock names its `LockCause`), `Observer`; the entries an unlocked database hands out (`Entry`, `Field`, `Attachment`, and `Value` and `Opaque`, which say what may be done with one); `database` (reading a `.kdbx`) inside; the `Settings` it is built from (each database's name, `Source`, keyfile `Source` and what it serves, and the one idle timeout) and the file source that reads a path. It reads no config, and a path only through the file source it is handed | `lock_cause` |
| `stack_wipe` | clearing the stack a private key's decode or signature used; a leaf that uses no other subsystem | none |
| `otp` | the code of the moment, made from the seed an entry stores | `databases` (reads only) |
| `icons` | the icon an entry shows, for a front end to name and send: standard or custom, none for a protected title or URL, the format, size and dimension checks on a custom image, and the budget of image data an answer carries | `databases` (reads only) |
| `web_origin` | where a page is: `Origin` (an `http` or `https` scheme, a host in the one form two are compared in, a port), read from text | `host_name` |
| `logins` | login matching: an entry's URLs, the rule that says which entries are offered for a page origin and how closely each matches, the packages an entry names and which entries are offered to an Android app by its package, which entries a typed query finds, and the order they are shown in | `databases` (reads only, the entries it is handed), `otp` (whether an entry has a seed), `web_origin` |
| `passkeys` | the passkeys of an open database: finding them, the ones that answer a request for one site (the candidates, a credential id once), whether a page origin is served for a site's id, which locked databases to offer, why an entry is skipped, and the assertion a private key signs; and the cache of hashes, which says what a locked database holds, in the directory it is given | `databases` (reads only, and hears of an unlock), `host_name`, `stack_wipe`, `web_origin` |
| `ssh` | what `control` and `ssh_agent` share about SSH: `keys` (finding keys in a database, their config, the public-key cache) and `grants` (grants and pending requests, per database and per unlock) | `databases` (reads only), `config`, `paths`, `stack_wipe` |
| `frontends::control` | kpa's own socket: its handlers, `CopyState`, the wire types (`proto`) and the CLI's client | `databases`, `lock_cause`, `icons`, `otp`, `passkeys`, `ssh`, `authz`, `authn`, `prompt`, `password_cache`, `password_unlock`, `clipboard`, `display_session`, `notify`, `transport`, `config` |
| `frontends::browser` | the browser socket: its protocol, the listing of logins, the search, their icons and the budget of the images they carry, the fill, the unlock, the passkey sign-in and the grants it keeps under `confirm = "once"`; the native messaging host's relay (`host`), and the host manifests `kpa browser register` writes (`register`) | `databases`, `icons`, `otp`, `logins`, `web_origin`, `passkeys`, `authz`, `authn`, `prompt`, `password_cache`, `password_unlock`, `display_session`, `notify`, `transport` (its request cap, `Handler` and `Departure`), `config`, `host_name`, `paths` |
| `frontends::ssh_agent` | the SSH agent's socket: protocol, policy, the sign flow, `SshState` | `databases`, `ssh`, `authz`, `authn`, `prompt`, `password_cache`, `password_unlock`, `display_session`, `notify`, `transport` (`Departure`, to end a prompt when the requester leaves), `stack_wipe`, `config` |
| `frontends::tray` | the tray and its menu | `databases`, `lock_cause`, `authz`, `prompt`, `password_cache`, `password_unlock`, `display_session`, `main_thread` (macOS) |
| `frontends::auto_lock` | what locks without a request: the OS watcher (logind on Linux; the session dictionary, the lock and session events and the power messages on macOS), the sleep hold, the idle tick, `SleepHold`, and the cause of each lock it makes (`lock_cause`: a user switch, a screen lock, a sleep, a lost watch), and, wherever it locks everything, the notifier's `user_away` (details off, what is shown taken down), and its `user_back` when a screen lock ends | `databases`, `authn`, `display_session`, `lock_cause`, `notify` |
| `daemon` | wiring: builds the core, registers its observers in order (the first, `ForgetOnLock`, discards a quick unlock's sealed password for each lock whose cause says so), starts the threads | everything above it |
| `main` (the `kpa` binary) | arguments, hardening, dispatch | `daemon`, `config`, `hardening`, `paths`, `socket`, `frontends::control` (its client and wire types), `frontends::browser` (the socket's path, `cli`) |
| `kpa-browser-host` (the host binary) | hardening, then the relay between the browser's stdin and stdout and the browser socket | `hardening`, `paths`, `frontends::browser` (the socket's path and `host`) |
| `source` (`kpa-android`) | the document source: `Documents`, the callback into Kotlin that opens a picked document read-only and describes it, and `DocumentSource`, which implements `databases::Source` over it | `databases` (the `Source` trait) |
| `settings` (`kpa-android`) | the app's settings in its private storage: the databases, their document and keyfile URIs, what each serves, the idle timeout, the rules a change and a stored file are held to, and what `databases` is built from | `databases` (`Settings`), `source` |
| `enclave` (`kpa-android`) | quick unlock's Keystore enclave: `Keystore`, the callback into Kotlin that makes a key pair, wraps an AES key with its public half and unwraps it in the biometric dialog; the `Enclave` that seals a password under an AES key of its own, the reading of each way the dialog ends as a `Verdict`, and the records a sealed password leaves in the app's storage, with the boot they belong to | `password_cache`, `clock`, `cancel` |
| `session` (`kpa-android`) | the app process's `Databases` and the settings it was built from: a settings change builds a new `Databases` and locks the old one; the quick unlock (`PasswordCache`) that outlives them, seeded from the records at start, and the observer that discards its sealed passwords for the locks that say so; tells one listener of every unlock and lock | `databases` (`Observer`), `lock_cause`, `cancel`, `settings`, `source`, `enclave`, `password_cache` |
| `unlock` (`kpa-android`) | the steps of an unlock every Android front end that unlocks follows: claim, the biometric dialog if the database has a quick unlock, ask, finish, what the result means for the quick unlock, and the labels of how it ended (`Ask` is the caller's) | `databases`, `cancel`, `password_cache` |
| `frontends::app` (`kpa-android`) | the app's own screen: each database's state, adding, changing and removing one, turning quick unlock on and off, unlock on the secure password screen, lock one or all | `session`, `unlock`, `enclave`, `databases`, `lock_cause`, `cancel`, `settings` |

## Between subsystems

- **Dependencies form a DAG.** A subsystem never uses anything from a
  subsystem that, directly or through others, uses it. Cargo forbids
  cycles between crates, and within a crate only review enforces this.
- **Front ends don't use each other.** `control/`, `ssh_agent/`, `tray` and
  `auto_lock/` share what they need through the subsystems below them, such
  as `ssh/` for what `control/` and `ssh_agent/` both know about SSH keys
  and grants. Only `main` and the daemon's wiring import `frontends::`.
- **Two subsystems read a page origin, and neither reads the other.** `logins`
  matches an entry's URLs to a page origin and the passkey sign-in's origin
  check (in `frontends::browser`) compares a page origin with a site's id, and
  each needs the reading of a page origin: the scheme, the host in its one
  form, the port. It sits in `web_origin`, below both, so neither depends on
  the other's decisions: `logins` never on `passkeys`, and `passkeys` never on
  login matching, which it doesn't need.
- **Only front ends drive the core.** Only a front end unlocks or locks a
  `databases` database. `ssh/` may read it through a guard a front end hands
  it and hear of a lock, `passkeys` reads through a guard too and hears of an
  unlock, `otp` and `logins` read an entry a front end hands them, and the daemon's wiring
  builds it. `authz`, `clipboard`, `prompt`, `password_cache`, `password_unlock` and the
  rest never see it: a front end hands `password_unlock` its `finish` step,
  and takes the result back.
- **A type's behaviour stays in its subsystem.** No `impl` blocks for
  another subsystem's types. No blanket impl whose only real implementor
  is one concrete type from another subsystem; wrap that type in one of
  your own and implement the trait on the wrapper.
- **Export a small API.** A subsystem's `mod.rs` (or its single file)
  re-exports what other subsystems may use; everything else stays private.
  Making a field or method `pub(crate)` so another subsystem can reach
  into a type is a smell: that subsystem usually wants a method, a value
  passed in, or a trait.
- **Keep decisions pure; use a trait only for a real callback.** When a
  lower subsystem needs something from a higher one, first try to make it
  pure: data in, a decision out, and the caller does the I/O, as
  `frontends::ssh_agent::authz::authorize_sign` and
  `frontends::control::authz::authorize_copy` do.
  When a callback can't be avoided, or a test needs a fake, the lower
  subsystem defines a trait for exactly what it needs, and the higher one
  implements it (`databases::Observer`, `transport::Handler`). A value two
  subsystems that may not use each other must both name goes in a leaf below
  them, as `lock_cause::LockCause` does for `databases` and `password_cache`. Don't add a trait with one
  implementation and no test using a second.

## Within a subsystem

- **Files use each other and their parent freely.** Rust makes a private
  item visible to its module and all of that module's descendants, so a
  directory and its files share their internals and nothing else does.
  `mod.rs` can hold what its files share; `use super::*` in tests is fine.
- **A type's inherent `impl` blocks may span the subsystem's files**,
  splitting a large type by responsibility.
- **One responsibility per file, and a directory once a responsibility has
  parts.** Split by responsibility, not by line count.

Apply these to code a task already touches, like the
[portability rules](./portability.md). Don't restructure other code only
to follow them. The graph above has no cycles.

## Layout

The root `Cargo.toml` is the workspace; each crate is a directory under
`crates/`, named as the crate is.

`kpa` is a library (`crates/kpa/src/lib.rs`) that holds every module of its
own, and two binaries. `src/main.rs` is `kpa`: it parses arguments, hardens
the process and dispatches: `kpa serve` goes to `daemon::serve`, and every
client subcommand goes to `control`'s client. `src/bin/kpa-browser-host.rs` is
the native messaging host the browser starts (`docs/browser.md` § 7.1): it
hardens the process, then runs the relay. `build.rs` and `build_support/` embed
the version `kpa version` reports and build the Mac's app bundle.

```
Cargo.toml          the workspace: its members, their version and shared dependencies
crates/
  kpa-core/src/
    databases/      the core: databases, their lifecycle, entries, `database` (reading a .kdbx)
    passkeys/       finding and signing with passkeys; the candidates, the origin check, the locked databases on offer; the cache of hashes
    logins/         login matching: an entry's URLs, the rule, the packages an entry names, the search, the order
    password_cache/ the master password sealed by the OS for a TTL, and Touch ID that opens it
    otp.rs          the code of the moment from an entry's seed
    web_origin.rs   where a page is: the page origin and its reading
    lock_cause.rs   why a database was locked
    stack_wipe.rs   clears the stack after a private key's decode or signature
    host_name.rs  cache_file.rs  cancel.rs
    clock/          time that counts sleep: linux.rs, macos.rs, android.rs
    log/            the log: stderr on Linux and macOS, logcat on Android
  kpa/
    src/
      main.rs, bin/kpa-browser-host.rs   the two binaries
      daemon/        wiring: builds everything, starts the threads
      ssh/           what control and ssh_agent share about SSH: keys, grants
      icons/         the icon an entry shows, and the checks on a custom image
      frontends/
        control/     kpa's own socket, its handlers, wire types (`proto/`) and the CLI's client
        browser/     the browser socket, the native messaging host (`host.rs`) and its manifests (`register.rs`)
        ssh_agent/   the SSH agent's socket: wire, policy, the sign flow
        tray/        the tray and its menu
        auto_lock/   what locks without a request: the OS watcher, the sleep hold, the idle tick
      prompt/        the askers, the prompt queue, the programs and outcomes
      password_unlock/  the steps of unlocking with a password that the front ends share
      clipboard/     the clipboard: `Backend`, `Offer`
      notify/        the notification of a use of a secret: `Notice`, `Notifier`, `Backend`
      main_thread/   macOS only: work run on AppKit's thread
      transport/     one line in, one answer out, per connection
      authn/  authz/ who is on the other end of a socket, and what they may do
      display_session.rs   DisplaySession, its writer and read-only handles
      socket/  paths/  hardening/   OS seams
      config.rs  spawn_gate.rs  output/
    tests/           integration tests, each named for what it drives
    build.rs  build_support/   the version, and the Mac's app bundle
  kpa-android/src/   the Android app's library: lib.rs (the exported API), session.rs, settings.rs, enclave/,
                     source.rs, unlock.rs, requesters.rs (the list of browsers and what a request is for), frontends/app.rs, frontends/fill/ (fields of a form)
fuzz/                the fuzz targets, their own package
```

A seam (`authn/`, `authz/`, `socket/`, `paths/`, `clock/`, `log/`, `hardening/`,
`daemon/`, `clipboard/`, `notify/`, `frontends/tray/`, `frontends/auto_lock/`, `password_cache/`) is a
module with one OS-neutral API and a file per OS behind it
([`portability.md`](./portability.md)).

There is no `states/`, `util/` or `os/` directory. The crates split kpa where
Cargo can keep a rule: what the Android app may use, and what it may not. The
subsystems inside a crate keep to the dependency rules by review rather than
by crate boundaries. The test fakes (`prompt::Scripted`,
`clipboard::RecordingBackend`, `notify::Recorder`) stay usable from every
subsystem's unit tests in `kpa`. The test helpers of `kpa-core`
(`Databases::for_test`, `databases::testing`, `passkeys::testing`,
`password_cache::testing`) are behind its `testing` feature, which `kpa` turns
on for its tests and `kpa-core`'s own tests don't need.

## Testing

- **`databases` is tested alone**: the state machine (a lock beats an unlock, a
  token is cancelled when its unlock's lock happens, idle expiry per database,
  the freshness guard, `InProgress`), with in-memory databases installed through
  `install_for_test`, a real KDBX4 file written by `write_for_test` where a test
  unlocks, and observers that record what they are told and call back into the
  core.
- **No front end test uses a mock of `Databases`.** A mock needs a trait in
  front of the core and a second implementation of its lock and token
  semantics, which can drift from the real one. The stand-in sits at the
  lowest seam, the database's `Source`: the real core holding an in-memory
  database, or reading a real file the test wrote. The freshness guard's own
  tests read through a fake `Source`.
  Likewise the prompts are `prompt::Scripted`, the clipboard is
  `clipboard::RecordingBackend`, the notifications are `notify::Recorder`, and
  the display session is a writer the test sets.
- **`ssh::grants`, `ssh_agent`, `control` and `tray`** are tested against a
  real `Databases` with their own state registered as observers. The races each
  has to survive are tests: a lock while a prompt is up, a lock and a fresh
  unlock after the answer, a file that changes between two reads, two concurrent
  signers, two overlapping copies. The tray's menu callback is tested behind a
  mutex standing in for the service's lock, since a unit test has no session bus.
- **`browser` and `passkeys`** are tested against a real `Databases` too, the
  first through its socket with scripted prompts and the second alone, with
  the fixed throwaway keys of `crates/kpa-core/src/passkeys/testing.rs`. `crates/kpa/tests/fixture.sh`
  makes a passkey database and keys for each run, for `crates/kpa/tests/browser.rs`,
  `crates/kpa/tests/log.rs` and `crates/kpa/tests/control.rs` ([`browser.md`](./browser.md) § 11
  lists the tests).
- **`notify`** is tested with the `Recorder`: which kinds and uses post, the
  cap (its `Limiter` takes the time as an argument), the headline alone under a
  screen lock, a withdrawal, hostile text, and a backend that hangs or
  fails. Each front end tests its own words: the entry, key and requester a
  notice names, and that a refused or failed use posts nothing. The Linux
  escape of markup is a pure function; the macOS backend's refusal without a
  bundle is a test, and what appears on screen is checked by hand on a Mac
  and on a desktop before a release.
- **`auto_lock`** is tested by unit tests of `react`, `watch_idle` and
  `SleepHold` on a `Databases` with an `Event` channel the test reads; the logind
  watcher and `auto_lock::start` by `crates/kpa/tests/logind.rs` against a private bus,
  under the system bus's stock default policy. On macOS the dictionary's
  reading is a pure function (`session.rs`) tested over a dictionary the test
  builds, and the shared watch (`watch.rs`) over a fake read; the
  OS events and power messages are checked by hand.
- **`password_cache`** is tested by `policy.rs`'s pure table, and by
  `PasswordCache` against a fake `Enclave` (`password_cache/testing.rs`): a
  fresh process has nothing to recall, the TTL, the cooldown, the strikes, and
  a forget that a recall can't undo, and which lock causes discard, and by an `Enclave` and a `TouchIdSheetTurn` written outside the module (`crates/kpa/tests/password_cache_enclave.rs`). **`password_unlock`** is tested over the
  same fake: the fingerprint before the prompt, the empty answer, a rejected
  recalled password asking again, and a prompt that declines or fails. The
  front ends' tests fill the fake too: the first unlock asks the password, a
  later one the fingerprint, and a lock discards. The daemon's tests build
  it over the fake: each cause discards or keeps, per database and for all,
  also for a database that is locked already. The Secure Enclave and a
  finger can't run in CI: that is by hand before a release.
- **A macOS runner** runs the unit and integration tests Linux runs, with the
  OS sides swapped: a peer's audit session read off a socket pair, the paths,
  the clock across no sleep, a descriptor's flag, the two transport cases of
  [`portability.md`](./portability.md), and the pasteboard against a
  pasteboard of the test's own name, never the general one (the markers, the
  change count, a clear that leaves a newer copy alone). The device check
  is the `Checker` trait of `prompt/device_check/`, which tests fill with a
  fake beside `Scripted` for the program, and which of the two answers a
  question is a pure function of whether a check can be made and whether a
  program is set. What no runner can do
  is done by hand on a Mac before a release: a screen lock, a user switch and
  a lid close each lock; Touch ID approves and a lock ends its sheet; a prompt
  program takes the keyboard; a copy is gone from the pasteboard after a lock.
- **Integration tests** build the daemon with `daemon::build` and put the real
  CLI and the OpenSSH tools in front of it.
