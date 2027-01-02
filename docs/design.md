# kpa — design

A small, read-only KeePass agent: holds one or more `.kdbx` files unlocked
in memory, and serves lookups and secret-copy to a launcher and a CLI over a
Unix socket, SSH signatures to `ssh` and `git` over an agent socket, logins to
a browser extension over a socket of its own, and its lock state to a tray
icon (a menu bar item on a Mac).

This doc says how kpa is put together and why; the detail of each piece is in
the doc or the module that owns it:

| Doc | Owns |
|---|---|
| [`protocol.md`](./protocol.md) | the wire: requests, responses, errors |
| [`module-structure.md`](./module-structure.md) | the subsystems, who uses whom, the file layout, how tests are built |
| [`headless.md`](./headless.md) | where a request is asked and where a copy lands, for a requester outside the desktop |
| [`ssh-agent.md`](./ssh-agent.md) | the SSH agent: policy, grants, the sign flow |
| [`browser.md`](./browser.md) | the browser extension, its native messaging host and the browser socket: matching, filling, installing |
| [`passkeys.md`](./passkeys.md) | passkey sign-in as a whole: the path of a sign-in through the browser extension, how a passkey is read, cached and approved, why each rule is what it is, and where each part of the code lives. `browser.md` has the wire and the extension's rules |
| [`threat-model.md`](./threat-model.md) | what kpa claims to protect, against whom |
| [`portability.md`](./portability.md) | the OS seams, and the rules for keeping them replaceable |
| [`android.md`](./android.md) | the Android app: its fill and credential services, and unlocking and locking on a phone. Designed, not built yet: nothing else in this doc describes it |
| [`config.example.toml`](../config.example.toml) | every config key |

## Scope

**Is:** a read-only index and secret-copier for `.kdbx` files, an SSH agent
that signs with the keys stored in them, a source of logins for a browser
extension that fills them into a page's login form
([`browser.md`](./browser.md)), and a tray icon showing lock state.
It reads KDBX3 and KDBX4 files and no other format. `keepass` also parses
KeePass 1.x (KDB), but that format's header, with the counts of groups and
entries that decide how much of the file is read, is covered by no hash or
MAC, so a file whose header was edited without the key would open with
entries missing; kpa refuses it (`unlock` answers `corrupt`, with a `detail`
that says the format is not read) before the key is used.

**Is not:** a database editor, a Secret Service provider (an unlocked Secret
Service collection takes new items from any app, ungated), or a replacement for
a full-featured KeePass client, which also saves new logins from the browser
and keeps its own tray. kpa adds free-text search over all entries, a CLI
that reuses the daemon's unlock, an SSH agent that serves the keys
straight from the daemon instead of pushing them into a separate agent, and a
browser extension that fills a login from the toolbar and never saves one.

**Read-only is the defining property.** It is what makes this design safe to
run alongside any KeePass client that already has write access to the same
files. The guarantee is structural: the
protocol's op enum (`Op`, in `crates/kpa/src/frontends/control/proto/request.rs`) has no
write variants, the browser socket's request enum (`Request`, in
`crates/kpa/src/frontends/browser/proto.rs`) has none either, the agent's wire layer
answers every message that adds, removes, locks or unlocks keys with a failure,
and `keepass` is built without its `save_kdbx4` feature, so no code path can
modify a database.

## Where kpa runs

kpa runs on Linux, and on macOS 15 or later on Apple silicon. Both are built
from source with `cargo` or Nix, and each release attaches binaries for each
([`README.md`](../README.md)). Nothing needs Apple's signature or a developer
account. Each part that depends on the OS has one API and a file per OS
([`portability.md`](./portability.md)), and this doc says what each does on
both. [`threat-model.md`](./threat-model.md) says where a claim reads
differently on a Mac.

kpa's rules are the same on both: it writes no database, a database opts in
to serving SSH keys and passkeys, private keys never leave, a prompt appears
only where someone can see it, a locked database is unlocked on demand, and a
lock ends everything. What differs is what the OS gives kpa to build them on.

**Not served on a Mac**

- **A Mac nobody is logged in to.** The daemon is a launch agent in the login
  session, so kpa runs from login to logout. A `kpa serve` started by hand
  from an SSH session runs with no display session
  ([`headless.md`](./headless.md) § 7), and no launchd job starts it there.
- **Safari, and the password fields of native apps.** Safari starts no native
  messaging host: its extensions talk only to an app extension in their own
  app. And macOS's own AutoFill, which Safari and native apps use, takes
  credentials only from a credential provider extension. That is a plug-in in
  an app bundle, signed with an entitlement Apple grants to paid developer
  accounts, and it suggests logins from an index of sites and usernames the
  provider hands the system ahead of time, kept on disk outside the database.
  kpa has neither the app nor the index. Firefox and the Chromium-based
  browsers are served by the extension, and so is an app that signs in
  through a browser window with them.
- **Unlocking with Touch ID, except by quick unlock.** The master password is
  what unlocks a database for the first time in a process. Touch ID approves
  with `device_check = true` (§ Configuration and logging), and, for a
  database that sets `quick_unlock_ttl`, unlocks within that TTL of the last unlock with the password (§ Unlocking, Quick unlock). It
  never unlocks a database the password hasn't unlocked in the running
  process.
- **Intel Macs.** kpa is built and tested on Apple silicon.

## Settled decisions

| #   | Decision | Rationale |
| --- | --- | --- |
| 1   | **Rust** | `keepass` (the crate) covers KDBX3/4 + Argon2 + keyfile; `zeroize`; single binary. |
| 2   | **JSON over a Unix socket**, serde | Fewest moving parts; hand-debuggable with `socat`; self-describing. Protobuf was considered and is defensible, but costs `protoc`, a second type system, and ~150 LoC of conversion boilerplate for no benefit at this scale. |
| 3   | **Single binary, two roles** — `kpa serve` + client subcommands | No client/daemon version skew within a release; one build artifact. |
| 4   | **No `get`: `copy` to the clipboard, and `fill` to the browser extension** | The daemon owns the clipboard, so the secret never enters the CLI's address space. `get` would print secrets to stdout, into shell history and scrollback. The browser socket's `fill` is the one other answer that carries a secret: only the fields a pick asks for, of an entry that matches the page's origin or that the user found by a search, which the extension writes straight into the page's fields. A clipboard offer would reach every program that reads the clipboard and could be pasted anywhere ([`browser.md`](./browser.md) § 5.4). |
| 5   | **Keys: master password + keyfile only** | Challenge-response isn't supported. |
| 6   | **TOTP via `keepass`'s `totp` feature, read-only** | `copy` generates the current code from the `otp` field, or from one of KeePass 2.x's `TimeOtp-Secret*` fields and its `TimeOtp-Length`, `-Period` and `-Algorithm` settings, at copy time; the seed never leaves the process. HOTP is permanently out — counters need writes. |
| 7   | **Idle timeout 30 min per database**, config-overridable | The OS's screen lock already locks (logind's `Lock` signal, the Mac's lock event); this only catches walking away without locking. |
| 8   | **Daemon autostarts locked** | A tray should show state from login onward, and nothing prompts until something actually asks. |
| 9   | **The daemon asks for the password, never the client**: on screen through a configured `--dmenu`-style program (e.g. `fuzzel --password --dmenu`), or on the terminal the request passed | Trivial to wire up and fits most Wayland setups out of the box. The prompt is a command in config, so any program that prints the password works, `pinentry` included through a short wrapper that speaks its Assuan protocol. A request from outside the desktop is never asked on screen; the daemon asks on the terminal `kpa unlock` passed, so the password never crosses the socket (§ Unlocking). |
| 10  | **Multiple databases**, TOML array of tables | Per-database unlock, per-database tray state. |
| 11  | **Linux and macOS, with OS-neutral interfaces** | Each OS-specific part is one module with one API and a file per OS, picked at compile time, so nothing above a seam knows which OS it runs on. macOS is a second target of kpa's one Cargo package, not a port beside it, so the two can't drift. Windows is out of scope. Rules and the OS seams: [`portability.md`](./portability.md). |
| 12  | **Subsystem dependencies form a DAG** | Each top-level module exports a small API and depends on others in one direction, with decisions kept pure, so it reads and tests on its own. Rules: [`module-structure.md`](./module-structure.md). |
| 13  | **One stateful core, driven by front ends** | `databases` holds every database and what locks it. The front ends call it through a small Rust API and none uses another, so a new one is a new module that touches no other, and the core is tested alone. |
| 14  | **Observers, not events, tell what a lock must clear** | State that must die with a lock belongs to the module that made it, and the core tells it through an `Observer` before the lock call returns. A `kpa lock` is then answered with the clipboard offer already ended; an event on a channel would arrive after. |
| 15  | **The front end prompts; the core never does** | Where a prompt may appear is per requester, and its text and what its answer means differ per front end. The core hands out the token that ends the question. |
| 16  | **Threads, not async** | `std::thread`, a core behind one mutex, and `ksni`'s blocking API. Most requests are sub-millisecond and the slow ones wait on a human, so a runtime would buy nothing. |
| 17  | **`kpa pick` runs the user's `fzf`, found on `PATH`, with no preview pane** | `list` is an index and the matching is the picker's (`protocol.md` § What `list` returns), so kpa borrows one instead of writing a matcher. A package dependency would make every install carry a program only `pick` runs. Each line already shows the title, username and database, and a preview would add only the URL and field names, at the cost of a program run and a request per cursor move. |

## How it is put together

One long-lived daemon, `kpa serve`, and short-lived clients (every other
`kpa <subcommand>`, and whatever speaks the socket protocol). "Your launcher"
is deliberately generic: kpa doesn't ship or assume a particular launcher or
tray host. It ships one terminal picker, `kpa pick` (§ The picker), and the
home-manager module offers an optional shell key binding for it, off by default.

```mermaid
graph TD
    cli["kpa CLI, launchers"] -->|"kpa socket"| control
    client["ssh, git"] -->|"agent socket"| ssh_agent
    ext["browser extension,<br/>native messaging host"] -->|"browser socket"| browser
    bus["tray host, or the<br/>menu bar"] <-->|"D-Bus, or AppKit"| tray
    logind["logind, or the Mac's<br/>lock and power events"] -->|"events"| auto_lock
    subgraph frontends
        control
        ssh_agent
        browser
        tray
        auto_lock
    end
    frontends --> databases
    databases -. "tells observers" .-> frontends
    control --> ssh
    ssh_agent --> ssh
    ssh -->|"reads"| databases
    databases -. "tells observers" .-> ssh
    control --> passkeys
    browser --> passkeys
    passkeys -->|"reads"| databases
    databases -. "tells observers" .-> passkeys
    control --> clipboard
```

`ssh` is what the first two front ends share about SSH keys and grants, and
`passkeys` what `control` and `browser` share about passkeys. The
dotted edges are calls the core makes through `Observer`; they are not
dependencies. The front ends also use `prompt`, `authn` and `authz`, and read the
display session `auto_lock` writes; [`module-structure.md`](./module-structure.md)
has every subsystem and what it uses.

`databases` is the one stateful module: it holds every database and what makes
one lock, and knows nothing about a socket, a prompt, the clipboard, a display
session, the SSH agent or the tray (§ The core). The front ends drive it, and
only they unlock or lock; `ssh` and `passkeys` only read it, through a guard a
front end hands them. What must die with a lock is owned by whoever made it and
told through an observer (§ Locking), and a front end prompts, never the core
(§ Unlocking). `daemon` is the one place that wires it together and lists what
reacts to a lock.

`daemon::build` registers the observers in this order: the sealed password of a
quick unlock, which a lock whose cause says so discards before anything else is
told, then what
holds a secret or an approval (the clipboard offers, the SSH grants, the
passkey grants, the agent's keys), then the sleep hold, then the passkey cache's and the tray's,
which hold nothing. The order is the
point: when a suspend's `lock_all` has let the sleep delay go, every offer has
ended and every private key is gone. The
integration tests build the daemon with the same function; the threads `serve`
starts are listed in `daemon/mod.rs`.

**The process.** `kpa serve` is a plain foreground process, and the service
manager only starts it: a systemd user unit on Linux, a launchd agent on a Mac
(`nix/hm-module.nix`). The Mac agent is limited to the login session type
(`Aqua`), where the pasteboard, the menu bar and the prompts are. Its process
type is `Interactive`, since a person waits on its answers. `RunAtLoad` starts
it locked at login (decision 8) and `KeepAlive` restarts it. Its stderr goes
to `~/Library/Logs/kpa.log`, since launchd keeps no journal of an agent's
stderr, and kpa's log is one line per event with nothing of a database
(§ Secrets). launchd ends the agent with `SIGTERM` at logout. kpa has no
shutdown of its own on either OS: the databases go with the process, and the
sockets it leaves are removed at the next start. An agent's environment is
launchd's: `PATH` is `/usr/bin:/bin:/usr/sbin:/sbin` and no shell profile is
read, so a prompt program in the config is named by its full path, or found on
the `PATH` the module sets (`services.kpa.promptPath`).

**The app bundle.** On a Mac `kpa` is the executable of an app bundle,
`kpa.app`, with the bundle identifier `fr.gnab.kpa`, the name "kpa", the
padlock on an opaque dark navy rounded square for an icon
(`assets/icon/kpa.icns`) and `LSUIElement` set, so it has
no Dock icon. macOS gives some of its services (the notification centre) only
to a program in a bundle, and keys the user's allowance of notifications by
the bundle identifier, so it survives a rebuild and a new path. The answer to
a protected folder's question (§ Files and sockets) is tied to the build's
signature, which an ad hoc one makes the build's own hash.
`crates/kpa/build_support/make-bundle.sh` makes the bundle for the Nix package and for the
release archive. Nothing opens it as an app: the launch agent runs
`Contents/MacOS/kpa` by its path, and the CLI is `bin/kpa`, a link to that
file, so every `kpa` subcommand is as on Linux. A process started through the
link isn't the bundle's, since macOS finds a bundle from the path a process
was started by: `Bundle.main` has no identifier there, and so it has none under
`nix run`. Only the daemon needs to be the bundle's, so the launch agent names
the real path. `kpa-browser-host` stays a bare binary at a path of its own,
which the browsers' manifests name. The bundle isn't linked into
`~/Applications`, which Spotlight and Launch Services index, and Launch
Services never opens it (that fails, with error -10810).

**The first thread.** On Linux the first thread serves kpa's own socket. On a
Mac it belongs to AppKit, the framework for anything on screen: it hands a
program its events (a click on the tray, a lock event)
through an event loop that runs only on the process's first thread, the one
`main` starts on. So there that thread starts the loop (`NSApplication`'s
`run`, as an accessory: no Dock icon, no menu of its own) and stays in it for
the life of the process, and kpa's own socket is served on a thread of its
own, like every other socket. Work that has to run on the loop, such as
writing the pasteboard and drawing the menu bar item, is handed to it through
`main_thread::run`. A daemon whose session has no graphic access (§ Locking)
starts no loop: its first thread waits.

**A launcher is a client of the CLI**, on both OSes. kpa ships none and
assumes none. What a launcher's scripts are given:

| Need | Command |
| --- | --- |
| The entries to search | `kpa list --json`: the index, with each entry's database, uuid, title, username and the `fields` a copy can name ([`protocol.md`](./protocol.md) § What `list` returns) |
| Copying a field | `kpa copy <db> <uuid> <field>` |
| Which databases are locked, and whether a copy would land | `kpa status --json`, and its `can_copy` |
| Unlocking and locking | `kpa unlock <db>`, `kpa lock [<db>]` |

- **`--json` is the stable shape**: the daemon's own answer, with its `v`
  ([`protocol.md`](./protocol.md) § CLI output).
- **A launcher is on the desktop.** Its scripts run in the user's login
  session, so a copy lands and an unlock is asked on screen, by
  `password_prompt`. It passes no terminal.
- **No secret crosses it.** `list` is an index, and `copy` puts the secret on
  the clipboard from the daemon. What a launcher keeps of the index it was
  shown, in a history or a ranking of its own, is the launcher's (NG-5).
- **On a Mac its scripts name `kpa` by its full path**, since a launcher runs
  them with a short `PATH`, as launchd does.

## The core: `databases`

`Databases` is one mutex over a slot per configured database, `Send + Sync`,
shared as an `Arc`. An unlocked database is read through the `Open` guard,
which holds the core's lock and carries the reads the front ends need (every
entry, one entry by uuid, `touch` for activity) and never hands out the
`keepass` database. An entry hands out its string fields that have a value and
its attachments, borrowed from the open database while the guard lives, so
nothing is copied until a front end copies the one value it serves. No public
signature names a `keepass` type and no other subsystem imports the crate.

Each value comes out as `Shareable`, which may leave the process as it is, or
`DeriveOnly`, which may only be used to derive something new from it. The core
decides that by KeePass's convention alone: the fields keyed `otp` and
`TimeOtp-Secret*` (the TOTP seeds), the field keyed
`KPEX_PASSKEY_PRIVATE_KEY_PEM` (a passkey's private key) and every attachment
are `DeriveOnly`, and the rest are `Shareable`. A `DeriveOnly` value is a
`Opaque`, which is not a reference to its contents and has no `Debug`,
`Display`, `Serialize` or `Clone`: the contents come out through
`Opaque::reveal`, which `clippy.toml` disallows. Outside tests, three places
derive and carry an `#[allow]` with their reason: `otp` (making a code),
`ssh::keys` (parsing a key and signing, through one private helper that every
read of an attachment goes through) and `passkeys` (parsing a key, through one
private helper that every read of the private key goes through). Any other
reader fails `clippy -D warnings` in CI, so the audit of what reads a seed or a
key is those three allows and the callers of the helpers in `ssh::keys` and
`passkeys`. The core makes no code and applies no rule about what a front end
may show: which entries and fields `list` names, what `copy` offers, and that a
protected title is not shown are the control front end's, and the SSH agent's
title rule is `ssh`'s.

Per database it owns the `Database` while unlocked, the file's fingerprint
taken when it was read, the idle timer, an unlock-in-progress flag (which
`unlock_in_progress` reads, for a front end that offers a database's unlock and
leaves one that someone is already doing), and a
source of cancel tokens that every lock covering the database replaces,
cancelling every token taken from the one before. A token from the current
source is *the unlock's token*: it belongs to the unlock the database is in,
and the lock that ends that unlock cancels it for good.

It decides by itself that the freshness guard runs before any access (§ Files
and freshness); that a lock replaces the token source even for a database
already locked, which ends a prompt still waiting for it; that an unlock
installs only if its token is still live, so a lock beats an unlock; and that
idle expiry is per database. What counts as activity is the front end's: it
calls `touch`.

It never prompts, reads the display session, classifies a requester, writes a
file, spawns a thread or logs database content. Other subsystems' tests use its
in-memory stand-in; there is no mock of it (`module-structure.md` § Testing).

## Unlocking

The core owns the steps that have to be atomic; the front end owns every
decision about the prompt. `control`'s `unlock`:

```rust
let unlocking = match databases.begin_unlock(name) {
    Err(BeginError::UnknownDb) => return Err(UnknownDb),
    Err(BeginError::InProgress) => return Err(InProgress),
    Ok(Begin::AlreadyUnlocked) => return Ok(name),
    Ok(Begin::Started(unlocking)) => unlocking,
};
// Read the display session only now, after the unlock's token exists.
let on = Surfaces { screen: may_prompt_on_screen(requester, &display.get()),
                    terminal: requester.terminal.as_ref(), preferred: requester.preferred };
let password = unlock.password(&question, on, unlocking.unlock_token())?;   // screen, or the passed terminal
// An empty answer is "no password": the way to a keyfile-only database.
unlocking.finish(Some(&password).filter(|p| !p.is_empty()))?;  // key derivation, then install
```

`begin_unlock` runs the freshness guard and takes the database's one unlock
and its token; dropping the `Unlocking` gives the claim back, so every way out,
a panic included, ends the unlock. `finish` derives the key outside the core's
lock and installs only if no lock has ended the unlock meanwhile. The password
is borrowed for the call and the core keeps no copy.

The four front ends that unlock run the same four steps with their own gate:

| Front end | Gate | Asks |
|---|---|---|
| `control` | `may_prompt_on_screen`, with the place the request prefers and the terminal it passed: `prompt` asks where the request prefers, if a prompt may appear there; else on screen where one may; else on the terminal it passed; else `no_prompt` | the screen, or the terminal the request passed |
| `ssh_agent` | `may_prompt_on_screen`: the requester is on the desktop and the display session allows a prompt | the screen, with a message naming the key and destination |
| `tray` | `display_allows_prompt`: there is a display session and it isn't known to be locked (a click has no requester) | the screen |
| `browser` | `may_receive_secret`, the browser socket's gate: the requester is on the desktop and the display session is active and unlocked | the screen, with a message naming the page the unlock is for: the popup's `unlock`, and a passkey sign-in that offers a locked database ([`browser.md`](./browser.md) §§ 5.6, 7.5) |

How a requester is classified as on or outside the desktop, and how a terminal
is asked, are [`headless.md`](./headless.md) §§ 2–4.

Each of the four, where its gate allows a prompt on screen and the request
doesn't prefer the terminal, offers Touch ID before the password prompt
if the database has a quick unlock (§ Quick unlock, below), and seals the
password it gets from the prompt after the unlock it opened.

**Why this order.** A screen lock is "mark the display session locked, then
lock every database". An unlock that takes its token and then reads the
display session meets that in one of three ways: the lock came before the
token (the read sees the mark, so no prompt is raised on screen), between the
token and the read (the read sees the mark, and the token is already
cancelled), or after the read (it cancels the token, which kills the prompt).
No interleaving raises a prompt behind the locker; reading first and taking the
token second would (read "unlocked", the whole screen lock, then a token from
the next unlock). The order is a rule of the API, not of the types, and a test
walks the three cases.

**Refusals and bounds.** An unlock for a database whose unlock is already in
progress is `unlock_in_progress` even from a requester who couldn't be asked:
the claim is taken before authorization. A prompt is ended by `password_prompt_timeout`
(default 60 s) or by a lock of its database, and prompts share one queue, so a
prompt still waiting its turn is cancelled the moment its database locks.

### Quick unlock

On a Mac, a database that sets `quick_unlock_ttl` (off unless set, and a config
error on Linux) can be unlocked with Touch ID, for that long after the
master password last unlocked it. The store is `password_cache/`
(`threat-model.md` G-18, T-30), which seals, recalls and forgets a password
per database and knows nothing of unlocking one. The steps a front end takes
around it are `password_unlock::retrying` and `run`, below the front ends, which drives no
database: the front end hands in its own `finish`. `databases` knows nothing of
either, so a front end asks, then drives the core as it does for a typed
password.

- **What is kept.** After an unlock with a typed, non-empty password,
  `password_unlock::run` hands it to `PasswordCache::remember`, which seals it to a
  new Secure Enclave key (`BiometryCurrentSet`, not permanent, never added to a
  keychain) and keeps the ciphertext, the key and the time of the unlock in
  memory. Never the keyfile, never a derived key: `keepass`'s `DatabaseKey`
  takes a password and a keyfile and nothing precomputed, and a key derived
  with the file's KDF seed would go stale when a client saved the file. The
  keyfile is read from its path on every unlock already. Nothing is written
  anywhere and nothing seeds it at a start, so the first unlock of a database
  after a start asks the password.
- **The recall.** The front end, after its gate, calls `password_unlock::run`,
  which offers Touch ID (`PasswordCache::recall`) before it asks the
  password prompt, when the request is asked on
  screen: the same gate as the prompt (`may_prompt_on_screen`,
  `may_receive_secret` or `display_allows_prompt`), and not for a request that
  prefers the terminal. The sheet takes its turn in the prompt queue, which
  `password_unlock` hands the store as a `TouchIdSheetTurn` along with the sanitizing of
  the reason, so that the store knows nothing of `prompt`. It ends
  with the unlock's token, `password_prompt_timeout` and a lock of the database.
  It reads `"kpa" wants to unlock "personal"`, and for an on-demand unlock for
  a signature or a page the same pieces as the password prompt's message
  (`unlock "personal" to use key "github" to log in as git`). It shows the
  fingerprint and Cancel only.
- **What comes of it.** `recall` answers with the password, `Interrupted` or
  `TimedOut` (which end the unlock as a prompt a lock ended, or nobody
  answered, does), or `AskPassword`, where `run` asks the password prompt
  instead. Nothing offered (no material, the TTL out, a
  cooldown), Cancel (which starts a 30 s cooldown), a reader that can't be
  used, a finger that doesn't match and a key that no longer opens all give
  `AskPassword`. The password goes through the front end's `Unlocking::finish` as a
  typed one does, and an empty answer means no password. If the database rejects
  a recalled one, `run` forgets it and answers `TypeAgain`, and `retrying`
  runs the front end's attempt again without a fingerprint: a new claim on the
  database, since `finish` takes the old one. A front end calls `retrying` once
  with its attempt (its claim and gate, then `run`) and matches on its answer.
- **The policy** (`password_cache/policy.rs`, pure) is the TTL, absolute from the
  last typed unlock, which a recall does not move; the cooldown, which a typed
  password ends; and three sheets that end with a finger that doesn't match,
  which discard, where a match starts the count again and a Cancel or a
  lockout counts as none. `macos.rs` maps
  LocalAuthentication's and the Secure Enclave's errors to its verdicts. A
  sheet the system closes itself (`LAErrorSystemCancel`, -4) counts as a reader
  that can't be used: the password is kept and the password prompt asks. If
  that ended the key, the next recall fails with an invalid context (-10), which
  discards. Any error not named is a discard too. The TTL is at most 30 days,
  and `kpa serve` refuses a config that sets zero or more.
- **One Touch ID, one recall.** A context reuses an authentication it has,
  so a touched context shows no second sheet. After a match the context is
  invalidated and the password sealed again to a new key and a new context,
  which keeps the time of the unlock. A decrypt runs on a worker thread, never
  AppKit's, since it blocks until the user touches or cancels. A sheet ended
  from outside (a lock, the prompt timeout) is closed by invalidating its
  context, which ends its key too, so the password is gone and the next unlock
  asks for it.

## Locking

A lock drops the `Database`, cancels any unlock still in flight for it (which
ends its prompt), and ends what that unlock made. Each of these goes at once
([`threat-model.md`](./threat-model.md) G-5, G-6), and each belongs to the
module that made it:

| State | Owner |
|---|---|
| served keys, cached private keys | `ssh_agent::SshState` |
| grants and pending requests, entry titles included | `ssh::grants::Grants` |
| the passkeys a user approved under `confirm = "once"` | `browser::PasskeyGrants` |
| the clipboard offers a `copy` started (on a Mac, what it wrote to the pasteboard) | `control::CopyState` |
| the sleep inhibitor's hold (Linux) | `auto_lock::SleepHold` |
| the tray's display of what is unlocked | `tray::Changed` |
| an unlock's prompt and its answer | the unlock's token |
| the sealed password of a quick unlock | `password_cache::PasswordCache` |

The first six and the sealed password are observers; the unlock's prompt is not. What an unlock of a database that
serves passkeys leaves for it to be known by while it is locked, the cache of
hashes (§ Front ends), is not dropped by a lock: it is what the browser offers
the database's unlock by, and the next unlock replaces it.

**The sealed password goes with the lock that says so.** Every lock names its
`LockCause` (`lock_cause.rs`): the control socket's `lock` and the tray's Lock
are `UserRequest`, `auto_lock` says `UserSwitch` (the user left the display
session for another account's), `ScreenLock`, `Sleep` and `WatchLost`, the
idle tick `Idle`, and the freshness guard `FileChanged`. `PasswordCache::on_lock`
discards by one pure table (`password_cache/policy.rs`): `UserRequest` and
`UserSwitch` discard, the rest keep the password for the TTL. `daemon` wires it
as the first observer, through `Observer::during_lock`, which the core calls
with its lock held, right after the database's unlock token is cancelled and
before any other observer is told. No front end forgets for a lock, and a new
cause doesn't compile until the table decides it. An unlock begins under the
core's lock, so the discard is done before any later unlock can recall. A
typed unlock seals its password only if its token isn't cancelled yet, and a
recall that a discard came during puts nothing back, so a lock beats an
unlock here too.

| Event | Sealed password |
|---|---|
| TTL | no longer offered, dropped at the next recall or unlock of that database |
| enrolled fingers change | discarded: the key no longer opens |
| restart, reboot | gone, never persisted |
| screen lock, sleep, lost watch, idle timeout | kept |
| `kpa lock`, the tray's Lock and Lock all | discarded |
| switch to another user | discarded |
| the file changes | kept; discarded if the password no longer opens it |
| Cancel | kept, a 30 s cooldown that a typed password ends |
| three sheets that end with a finger that doesn't match | discarded; a match starts the count again, and a Cancel or a lockout keeps it and counts as none, so a lockout can come first |
| reader locked out or unavailable | kept |
| the sheet ended by a lock of its database, the prompt timeout or a requester that leaves | discarded |
| any other error from the sheet or the key | discarded |

```rust
pub trait Observer: Send + Sync {
    /// `db` was unlocked. The core's lock is not held, so it may take it.
    fn unlocked(&self, _databases: &Databases, _db: &str, _unlock: &CancelToken) {}
    /// A lock covered `db`, unlocked or not, for `cause`. The core's lock is
    /// held: it must not call the core or block, and an observer's own lock
    /// is taken after the core's, never before.
    fn during_lock(&self, _db: &str, _cause: LockCause) {}
    /// A lock covered `db`, unlocked or not. `unlock` is the token of the
    /// unlock it ended.
    fn locked(&self, _databases: &Databases, _db: &str, _unlock: &CancelToken) {}
}
```

`locked` and `unlocked` run after the core's mutex is released, in the thread
that caused the change, before the call returns: when `kpa lock` is answered, the clipboard
offer has ended. Each tags what it holds with the token of the unlock it was
made for and compares on every use, so a notice that arrives late for an old
unlock can't touch a new one's state; "a lock beats an unlock" holds because
the core's mutex orders the token check and the lock. The order they are told
in, and the lock order between the core, the agent's state and grants, are
`databases/observer.rs`'s.

Triggers:

| Trigger | Linux | macOS |
|---|---|---|
| Screen lock | logind session `Lock` signal, or `LockedHint` becoming true, on the user's display session (`User.Display` of `Manager.GetUser(uid)`). Covers `loginctl lock-session` and `IdleAction=lock`; a locker that calls neither is invisible (threat model ASM-7) | The `com.apple.screenIsLocked` event, and the session dictionary (`CGSessionCopyCurrentDictionary`) read at start and once a second. Whichever shows the lock first locks every database |
| Switching to another user | A switch to another VT locks nothing | The workspace's session-resigned event, and the same read, lock every database: the Mac is in someone else's hands. The lock event comes first, then `com.apple.screenIsUnlocked` as the other user takes over, with the session already off the console, then the resignation |
| Suspend | logind `PrepareForSleep(true)`: lock everything, then release the `delay` sleep inhibitor, which kpa holds while anything is unlocked. Logind allows `InhibitDelayMaxUSec` (5 s default) before sleeping regardless | IOKit's will-sleep message: lock everything, then acknowledge it. A lid close sends the will-sleep message first, and the lock event about 170 ms later |
| Lost watch | the connection to the bus drops, or logind's name changes owner (a restart): every database locks, and the subscription is re-established with backoff, resolving the new owner | No connection to lose: the read either answers or says there is no session, which locks every database and leaves no display session |
| Idle | per database: no successful `list` or `icons` of it (a `list` or `icons` of all counts for each database it reads), and no `copy`, `fill`, `ssh keys`, local signature, passkey sign-in the user approved on screen or unlock that installed it, for `idle_timeout` (default 30m); `status`, `lock` and `passkeys` don't count. The timer runs on a clock that counts the time the machine sleeps (`CLOCK_BOOTTIME`; on a Mac `CLOCK_MONOTONIC_RAW`, since `Instant` doesn't count it there), so a suspend kpa wasn't told of still counts toward it | The same |
| Explicit | `kpa lock`, or the tray menu | The same |
| File changed | the freshness guard, at the next request that reads the database, `status` included (§ Files and freshness) | The same |

The display session (`display_session.rs`) has one writer, `auto_lock`, and
read-only handles for everyone else. `auto_lock` writes it *before* it locks,
so a locked display session is marked before anything is locked and the core
never sees a display session. On Linux only `LockedHint` locks anything;
`Active` (a VT switch away) never does, and only `copy`'s gate reads it.

**The display session on a Mac** is the daemon's own login session.

- **It exists** when the daemon's audit session has graphic access. A
  `kpa serve` started from an SSH session has none: nothing is on the desktop,
  no prompt goes on screen and no copy lands, as on a Linux machine with no
  display session. It watches nothing, so only the idle timer, an explicit
  lock and a changed file lock.
- **It is locked** when the session dictionary carries the screen-locked key,
  `CGSSessionScreenIsLocked`, with the value 1, or when the session is not
  the one on the console (`kCGSSessionOnConsoleKey` is not 1). An unlocked
  screen has no locked key at all, and a user who switches to another account
  leaves theirs off the console with no locked key either, so the lack of the
  key alone never makes a session one a prompt can go to: it has to be on the
  console and unlocked.
- **It is active** when it is on the console.

**The OS event, and a read behind it.** The OS event locks at once,
as logind's signal does on Linux. kpa asks for it to be delivered
immediately, since AppKit holds distributed notifications back from a program
that isn't the active one, and an accessory program rarely is. But a
notification is sent once, nothing says when one was missed, and Apple
documents neither the lock event nor the key, where on Linux a lost
bus connection is seen and locks everything. So kpa also reads the state at
start, since a daemon restarted behind a screen lock must start marked
locked, and once a second, which bounds a missed event to a second.
A `com.apple.screenIsUnlocked` event doesn't reopen a session: kpa
reads the dictionary, which says whether the session is on the console. Any
process of the user can post a distributed notification, so one that says
"unlocked" is never believed on its own, and a forged lock only locks (NG-7).
The display session is written before anything is locked, as on Linux, so no
prompt is raised behind the screen lock.

**Sleep waits for kpa.** macOS holds a sleep up to 30 seconds for each program
that registered for power messages, until it acknowledges. kpa registers once,
for its whole life, and acknowledges only after `lock_all` has returned: the
pasteboard is cleared and the agent's keys are gone before the Mac sleeps.
Nothing is held per unlock, so the sleep inhibitor `auto_lock` holds on Linux
while a database is unlocked has no counterpart, and where Linux releases it
on suspend, a Mac is sent the acknowledgement. A sleep that asks first whether
it may happen is always allowed: kpa never keeps a Mac awake. A will-sleep
message left unacknowledged held the sleep for as long as it was left. Every
wake reads the display session again.

**What macOS has no counterpart for.** A screen saver or a dark display that
hasn't locked the screen is no lock, as a Linux locker that tells logind
nothing isn't.

## Front ends

Each front end owns its listener (or equivalent), its handlers, and how it
learns who is asking (`authn`) and what that requester may do (`authz`: pure
functions of a `Requester` and the display session, judged each time they are
asked). They are different protocols with different refusals.

- **`control`** is kpa's own socket: bounded transport, an `Api` with a plain
  method per op, and `CopyState`, which keeps a record per clipboard offer and
  ends every offer of an unlock when it is locked (a `copy` a lock overtakes
  ends its own).
- **`ssh_agent`** is the agent socket and its own policy. It reads a database
  through a `Hold` (the core's guard, then its own state, then grants); a
  locked database lists from the public-key cache. Its unlock on demand is its
  own four steps with its own refusals. The sign flow, turns, backoff and hints
  are [`ssh-agent.md`](./ssh-agent.md)'s.
- **`browser`** is the browser socket: what the browser extension's native
  messaging host relays. It lists the logins that match a page's origin,
  searches them by what the user types, answers a `fill` with only the fields
  it names, unlocks a database from the extension's popup, and signs a page in
  to a site with a passkey after the user approves it on screen, unless the
  site's `confirm` says otherwise, unlocking the database first if it is locked
  and holds one; a page that waits for a passkey is answered the same way for a
  site whose `autofill` is on. A protocol of
  its own, with a version of its own, and its own matching rule and gate:
  [`browser.md`](./browser.md). It and `control` share `transport`, the
  one-request socket, and `authz`'s gate for a secret.
- **`tray`** is a StatusNotifierItem over D-Bus (`ksni`) on Linux and an
  `NSStatusItem` in the menu bar on macOS: an icon that shows the lock state
  and a menu with one item per database, "Unlock X" while it is locked and
  "Lock X" while it is unlocked, marked "(unlock failed)" after a failed
  unlock, each with an icon of its state (a theme icon on Linux, an SF Symbol
  on macOS), then "Lock all" and "Quit". No tray host, or one that disappears
  and returns, is a normal state on Linux. It has no requester, so its one
  gate is `display_allows_prompt`, and it learns of every lock through an
  observer that only sends on a channel, since a menu "Lock" runs inside the
  service's lock. On a Mac the tray icon is a template image, so it
  follows the menu bar's colours, and the tray and its menu are built and
  redrawn on the main thread. The padlock's shackle rises when kpa unlocks
  and drops when it locks, over ten frames 30 ms apart, each a template
  image shown by a timer on the main thread; a state that arrives mid-way
  turns the shackle round from where it is, an error shows at once, and with
  Reduce Motion on every change does. On Linux the host fetches the icon
  over D-Bus, so it does not animate. macOS lets the user hide a program's tray
  (System Settings, Menu Bar), listed in the name of the process macOS holds
  responsible for the program: for the launch agent, `kpa` with the padlock
  (the app bundle); for a `kpa serve` started from a terminal, the terminal and
  its icon. The entry stays listed after the program quits. The item shows and
  its menu works with or without a bundle, and a hidden icon changes nothing
  else: locking and unlocking stay with the CLI.
- **`auto_lock`** is the OS side of auto-lock: `logind.rs` on Linux
  watches the display session, a lock request, suspend and the watch itself,
  and holds the sleep inhibitor; `macos/` reads the session dictionary, hears
  the lock and session events and answers the power messages;
  `mod.rs` is OS-neutral and turns each event into locks. On Linux the
  inhibitor is held exactly while something is unlocked and the machine is
  awake, and released on suspend only after everything is locked. A lost watch
  counts as the end of a suspend whose resume it missed, so the next unlock
  takes the inhibitor again. On a Mac the OS side is told, after each event,
  whether the event was the sleep itself, and acknowledges it once everything
  is locked.
- **`ssh`** is what `control` and `ssh_agent` share: `ssh::keys` finds the keys
  in an open database and keeps the public-key cache; `ssh::grants` holds
  grants and pending requests per database and unlock, behind its own lock,
  with calls that take the core's guard. It reads the core and never locks it.
- **`passkeys`** is what `control` and `browser` share about passkeys: it finds
  them in an open database, signs with one, and keeps the cache of hashes. At
  each unlock of a database that serves passkeys, whichever front end unlocked
  it, the cache holds two SHA-256 hashes for each passkey (the site's id and the
  credential id), in `$XDG_CACHE_HOME/kpa/passkeys/<database>`, mode 0600, and
  nothing else of it. It is what lets the browser offer to unlock a locked
  database that holds a passkey for a site, and `kpa passkeys` say how many a
  locked database held. It reads the core and never locks it
  ([`browser.md`](./browser.md) § 7.6).

## Notifications

Each time kpa uses a secret on someone's behalf, it tells the user with a
desktop notification, so a use they didn't make gets noticed (threat model
G-19, T-16). Four places use one: an SSH signature (`ssh_agent`), a passkey
sign-in and a `fill` (`browser`), and a `copy` (`control`, which `kpa copy` and
`kpa pick` send). Each front end hands the `notify` subsystem a finished
`Notice` in its own words, beside its log line, once it has let go of the
database. `notify` decides whether it is shown and posts it, and knows
nothing of keys, passkeys or entries.

- **What is shown.** `[notifications] kinds` lists the kinds that notify, from
  `ssh`, `passkey`, `fill` and `copy`: all four by default, `[]` turns them
  off, and any other name is a config error. A use the user was just asked
  about, on screen or with Touch ID, doesn't notify under `when = "unasked"`,
  the default, and does under `when = "always"`. Only a signature and a
  sign-in are ever asked about; a fill and a copy never are.
- **What it says.** A headline with no database fact (`SSH key used`,
  `SSH key used on a forwarded connection`, `Passkey used`,
  `Login filled`, `Secret copied`), and under it the facts. An
  SSH signature's are the confirm prompt's own words about what was done
  (`Signed with key "github" to log in to git@github.com`) and the
  requesting program's command name. A passkey's are the site and the
  database, and how it was approved, and never the account. A fill's and a
  copy's are the field names, the entry's title and the database; a copy's
  also the requesting program. Every piece from outside is escaped as the
  prompts' are, and `notify` escapes the text once more, to one line, with a
  cap. On Linux, if the server advertises `body-markup` (asked at each post), `&`, `<` and `>` are escaped too; a server that doesn't gets plain
  text, so "AT&T" reads as written.
- **When the detail is shown.** Whether a notification carries its facts is
  decided by one gate (`notify/gate.rs`), asked at the last moment before
  the backend hands the notification to the OS, after any wait on the
  notification server or on the Mac's permission question, and not when the
  use is noticed. The detail is shown only while the display session is known
  to be unlocked and the user is not known to have gone away; otherwise the
  notification is its headline alone. A lock that comes while the post waits
  leaves the detail out.
- **Away, and back.** Whatever makes `auto_lock` lock every database because
  the user may be away (a screen lock, logind's `Lock` with no `LockedHint`, a
  suspend, a switch of user, a lost watch) tells the notifier, before it
  locks, that the user is away. That stops the details whatever the display
  session says, and takes down every notification shown. Only three things
  bring them back: a screen lock that is reported ended with the user in front (the
  display session going from locked to unlocked), a password typed into the
  password prompt on screen, and Touch ID that opens the quick unlock's
  sheet. The last two count only if no lock ended the unlock first. A resume,
  a watch that is back, an unlock on a terminal and any other event don't:
  behind a locker that never marks the session locked (ASM-7), or on a Mac
  that sleeps and wakes with its screen never locking, the first unlock on
  screen after the lock is what shows the user back. The prompts don't read
  this state; they follow the display session alone (`authz`), so a user whose
  locker never marks the session can still unlock kpa on screen. A password
  answered in the instant after a lock can clear the away state the lock just
  set; the databases are locked by then, so a use needs a new unlock first.
- **One per use, with a cap.** Every use is posted on its own, up to about six
  a minute. The cap is applied as the post is handed to the OS, so it holds
  for what reaches the screen even after a server that was slow answers
  again; a notice that has waited a minute for that is dropped, so an old use
  isn't shown as new. Past the cap a use isn't posted, and one warning a
  minute goes to the log. A worker thread owns the OS side, so a notification
  server that hangs, or a Mac asking for its permission, delays no request;
  sixteen posts at most wait for it.
- **Nowhere to post.** With no notification server on the bus, no session bus,
  no app bundle on a Mac, or the permission refused, kpa keeps serving, warns
  once in the log, and says no more of it.
- **Linux.** A `Notify` call to `org.freedesktop.Notifications` on the session
  bus: app name `kpa`, no actions, the `transient` hint, a ten second timeout,
  and the `desktop-entry` hint `fr.gnab.kpa`, which is
  `assets/fr.gnab.kpa.desktop` (`NoDisplay=true`). The Nix package installs
  that file and kpa's padlock icon (`assets/icon/colour/locked.svg`, as the
  icon `fr.gnab.kpa`), and the home-manager module links both into the user's
  data directory, so GNOME and KDE list kpa among the apps whose notifications
  can be set. `Notify` goes out with the flag that has the bus start no server
  for it: a server is started, if at all, by the `GetCapabilities` call before
  it, so no start can wait between the decision about the detail and the call.
  The backend keeps the ids of the last 64 posted: one pushed out of those is
  closed at once, and a withdrawal is a `CloseNotification` for each one kept.
- **macOS.** `UNUserNotificationCenter`, posting as kpa itself. It works only
  for a process in an app bundle with a bundle identifier, and raises for a
  bare binary, so kpa checks the main bundle's identifier first and without
  one posts nothing. The permission (alerts) is asked for at the first post,
  not at start, and belongs to the bundle identifier; the detail is decided
  after that question is answered. A withdrawal is
  `removeAllDeliveredNotifications`: the center keeps a notification until
  dismissed, so it takes every one of kpa's, an earlier run's too, and kpa
  keeps no list of them.

## Protocol

kpa's own socket speaks line-delimited JSON, **exactly one request and one
response per connection**: "which response is this?" is answered by which
socket it arrived on, and a client that wants several ops opens several
connections. `v` is checked on every request and a mismatch is rejected, not
negotiated. The ops are `status`, `unlock`, `lock`, `list`, `copy`,
`ssh_keys`, `ssh_pending`, `ssh_approve`, `ssh_grants`, `passkeys` and `icons`
(the custom icons the entries `list` names, which `list` itself names by a
standard number or a uuid). No request carries the master password.

**`list` never returns secrets** — it is an index. A field the user marked
protected is omitted, not de-protected, and `fields` names what `copy` can be
asked for, never a value.

A `list`, `ssh keys` or `passkeys` for every database reads each one under its
own guard of the core, one after another, so a lock can land between two of
them.

Requests, responses, errors, the names `copy` takes and version skew are in
[`protocol.md`](./protocol.md). The browser socket speaks `logins`, `search`, `fill`,
`unlock` and `passkey_sign_in` with a protocol version of its own
([`browser.md`](./browser.md) § 7.4).

## Files and freshness

A KeePass client and kpa can both have the file open at once. Clients write
through a temp file and a rename, and there is no per-database lock file. So:

1. **Never create a lock file. Never hold an fd.** `databases` reads a
   database, and its keyfile, through a `Source` (`crates/kpa-core/src/databases/source.rs`):
   the whole content under a ceiling, 128 MiB for a database and 16 MiB for a
   keyfile, and the content's current metadata, a value two of which compare.
   The trait names bytes and that value, never a path or a descriptor type;
   the digest is the core's, made from the bytes a read returns. The file
   source (`file_source.rs`) opens without blocking, refuses anything but a regular
   file, reads it whole and closes it, and its metadata is the file's `stat`.
   Then parse. A FIFO at the path is refused at once instead
   of holding the database's unlock until someone opens its other end. The
   key derivation a header asks for is checked first and refused above
   ceilings (threat model T-11): a thread stuck in a KDF can't be cancelled
   and keeps the database's unlock claim as long as it runs, and an Argon2
   memory the machine can't give aborts the daemon with every database it
   holds.
2. **Never write.** Guaranteed by the shape of `Op` and the agent's wire layer.
3. **Freshness guard** (threat model T-12, G-8). The core records the source's
   metadata (a file's `(dev, ino, size, mtime, ctime)`) and a SHA-256 of the
   bytes when it reads it. Before each use of an unlocked database it asks the
   source for its metadata again and, if it matches, reads the content again
   and compares the digest (a store through a shared writable mapping moves no
   timestamp). A source that reports no modification time is compared on its
   size, its identity bytes and the digest. Any difference locks the database and answers
   `stale`. Another client saving, or a sync tool landing a
   new copy, both cause this, and serving stale entries silently is the worse
   failure. The check happens at the next request that reads the database
   (`status` included), not when the file changes. It runs without the core's
   lock, on a thread per source, under a 2 s deadline, and a source that hasn't
   answered counts as changed: a mount that stops answering must not hold up a
   lock. What the guard misses is T-12's and T-17's.
4. **Concurrency.** `unlock` is the slow request, waiting on a human and the
   KDF, and releases the core's mutex for that part: the unlock's token guards it.

## Clipboard

kpa's own Wayland client (`crates/kpa/src/clipboard/wayland/`), in-process — **not** by
spawning `wl-copy`. The Wayland clipboard is pull-based: the owning client must
stay alive to serve bytes on paste, and kpa is already long-lived, so it owns the
offer. It speaks `ext-data-control`, falling back to `wlr-data-control`, so it
needs no keyboard focus, which a daemon never has.

**Which compositor.** The daemon usually starts before the compositor, so each
`copy` reads `WAYLAND_DISPLAY` from the service manager's environment, where the
compositor exports it, and checks the socket it names before any secret is sent.
A compositor that doesn't export it to the service manager can't be copied to.

Two MIME types are offered: `text/plain;charset=utf-8` and
`x-kde-passwordManagerHint` with value `secret`, which clipboard-history
managers check to skip passwords. **`copy` needs a desktop requester on an
active, unlocked display session** ([`headless.md`](./headless.md) § 5);
anything else fails with `no_display` and the clipboard is never touched.

**Expiry is correct by construction because we own the source.** After
`clipboard_timeout`, an expiry thread ends the offer. If the user copied
something else meanwhile, the compositor already replaced our source and ending
it does nothing: no content comparison, no race, no risk of wiping someone
else's clipboard. A lock of the unlock the offer came from ends it earlier.

**A lock is authoritative where the secret is served.** Every offer is started
with the `CancelToken` of the unlock its secret was read from, and the thread
that answers pastes checks it before each answer: a lock cancels the token
before it returns, so no paste asked after that is answered with the secret,
whether or not the offer has been recorded and ended yet. That covers a `copy`
still being handed to the compositor, where the selection is set before the
offer is returned. A lock doesn't wait for that thread, so a paste whose answer
had already begun when the lock landed may finish.

**On macOS** the clipboard is the general pasteboard (`crates/kpa/src/clipboard/macos/`),
and `copy`'s gate is the same: a requester on the desktop, and a display
session that is active and unlocked. A `copy` is written on the main thread,
which the daemon's event loop runs, in three steps:

1. It starts new contents marked for this Mac only, so Universal Clipboard
   doesn't carry the secret to the user's other devices.
2. It writes the text with `org.nspasteboard.ConcealedType` and
   `org.nspasteboard.TransientType`, the markers clipboard managers skip a
   password by, `org.nspasteboard.source` naming kpa, and a marker type of
   kpa's own.
3. It keeps the pasteboard's change count, a number macOS raises each time any
   program writes the pasteboard.

At `clipboard_timeout`, or at a lock of the unlock the secret came from, kpa
clears the pasteboard only while the count is still the one it kept: nothing
has been copied since, so what the pasteboard holds is kpa's secret. A copy
made since, by any program, raised the count and stays.

A clear is handed to the main thread and waits for it up to ten seconds. When
the thread doesn't take it in time, the offer stays live, and kpa tries again,
each attempt waiting its ten seconds, until the clear has run; the copy is then cleared late, but
not forgotten. A lock ends the offers of its unlock only after releasing the mutex that
holds the list of offers, so a lock of another database, run from the menu on
the main thread, never waits behind it. The tray reads its snapshot of the databases on
a thread of its own and hands only the result to the main thread.

What differs from Wayland, where kpa answers each paste itself:

- **The pasteboard holds the bytes.** A paste is answered by the pasteboard
  server, without asking kpa. A lock ends an offer by clearing it, before the
  lock call returns, and a paste made before that got the secret. macOS can
  hand a value over at the first paste instead, but it keeps the value from
  then on, so that buys nothing after the first paste.
- **Clearing is check, then clear.** macOS has no call that clears only if the
  content is unchanged, so a copy another program makes between kpa's check
  and its clear is lost (threat model A-5).
- **A daemon that dies leaves the secret there**, where on Wayland its offer
  dies with it. At start, kpa clears a pasteboard that carries its marker type
  with the two hiding ones, reading the pasteboard's types and never its
  content.

## The picker: `kpa pick`

`kpa pick [QUERY...]` picks an entry in a terminal and copies one of its
fields. It is a client subcommand of the `control` front end
(`crates/kpa/src/frontends/control/client/`) and adds no op: it asks `status`, `list`
and `copy`. `QUERY` is fzf's initial query.

1. It reads `status`. If a `copy` from this requester couldn't land (its
   `can_copy` is false: [`protocol.md`](./protocol.md) § Responses,
   [`headless.md`](./headless.md) § 5), it stops with `no_display` before it
   lists anything or opens fzf, since a pick that can't copy is wasted. The
   field is advisory: `copy` decides again, and a daemon that doesn't report
   it is taken to allow the copy.
2. If every database is locked, it fails with an error that tells the user to
   unlock one (`kpa unlock <name>`). If some are unlocked, it lists those and
   names the locked ones on a line of fzf's header. It never unlocks anything.
3. It reads `list`, builds one line per entry in memory (the entry's title,
   its username when it has one, and its database) and pipes the lines to
   `fzf`. Each line carries a hidden index into that in-memory list, and the
   answer is read back through the index, never parsed out of the displayed
   text.
4. The key fzf exits with names the field to `copy`. fzf opens below the
   prompt (`--height=60% --layout=reverse`), and its header lists these keys:

| Key | Copies |
|---|---|
| Enter | `Password` |
| Ctrl+U | `UserName` |
| Ctrl+L | `URL` |
| Ctrl+T | `totp` |
| Ctrl+O | a field chosen in a second fzf over the entry's own `fields`, custom ones included, headed by the entry's title: the first line of the list on the pipe, which fzf shows and can't choose (`--header-lines=1`), cut to 64 bytes. No text of an entry is ever on fzf's command line |

`fzf` is looked up on `PATH` when `pick` runs. It is not a dependency of the
package, and there is no setting to point at another binary. Without it `pick`
fails with an error naming fzf.

**Nothing from a database is written to disk.** The list lives in `pick`'s
memory and reaches fzf through a pipe, and `pick` creates no temporary file.
It passes `--no-history` and `--no-preview`, which win over the user's
`FZF_DEFAULT_OPTS` and `FZF_DEFAULT_OPTS_FILE`: a `--history` file named there
is never written to (fzf may still create it, empty) and a `--preview` named
there never runs. The rest of those defaults, colours and key bindings
included, apply, and a binding that runs a program is the user's own (threat
model T-5, T-24). Every string `pick` shows is database text, so each goes
through kpa's own escaping (`crates/kpa/src/output/escape.rs`, the one the other
subcommands use, [`protocol.md`](./protocol.md) § CLI output) before it
reaches fzf (T-13). The line `pick` prints once it has copied, which names
the field, the entry's title and the database, writes each of them quoted with
tab, newline and quote escaped, so the line is one line and none of the three
can carry on the sentence. There is no preview pane.

## Secrets

**Boundary: the user account.** Inside it, optimise for blast radius and time,
not caller identity: anything running as the user can already read the `.kdbx`
or log keystrokes, so checking which program asks stops nothing that targets
the user. Held while unlocked:
the decrypted database, the real exposure, same as any KeePass client. Not held:
the master password and the keyfile's contents, whose copies kpa makes are
zeroized after key derivation. The one exception is on a Mac, for a database
that sets `quick_unlock_ttl`: the daemon keeps the password, as ciphertext
sealed to a Secure Enclave key that opens for Touch ID, for the TTL and
across locks that aren't explicit (§ Unlocking, Quick unlock). Its plaintext
exists only inside the call that recalls it, in a zeroizing buffer. The password arrives from the prompt command or a
terminal the daemon reads, into a fixed-size `Zeroizing` buffer that never grows,
and the CLI never holds it.

**What a lock clears.** Every copy kpa itself makes (protected field values,
`DatabaseKey`'s copies of the password and keyfile, the prompt's output buffer,
`list` entries, the serialized response buffer, the agent's private keys) is
zeroized on drop, and the unlock's clipboard offers are ended. The database
itself is owned by a type that overwrites every unprotected field value and
attachment in place when it is dropped, as a lock, an unlock thrown away and a
reload all do; a protected value is wiped by its own `SecretBox`. Not cleared,
upstream: the unprotected values of an entry's old versions, which `keepass`
gives no mutable access to, `keepass`'s decrypted payload buffers, its
key-derivation intermediates and its XML keyfile parser's working copies persist
in freed heap pages until the allocator reuses them. Decoding a private key and
signing with it leave the key on the thread's stack, which kpa clears after each
(`stack_wipe`), so that no later call moves it into a heap block. Lock stops serving the
database and clears what kpa owns; it does not promise that no trace of the
plaintext remains in the process's memory.

**The core has no output channel**: it writes no file and no socket. So the
places a secret can reach disk, a log or another process are the front ends and
the clipboard, and the audit of "nothing persisted" (G-4) is a search for the
call sites of `Open`'s and `Entry`'s read methods, and for `keepass::` outside
`databases` (there are none). [`threat-model.md`](./threat-model.md) has the
goals.

**Hardening.** Every kpa process sets `PR_SET_DUMPABLE=0` at startup, before
dispatching to any subcommand and before `kpa serve` reads its config: a crash
writes no user-readable core dump, and `/proc/<pid>/mem` is root-owned, which
blocks same-uid ptrace regardless of Yama. Whether swap or hibernation can page
key material to disk, and `fs.suid_dumpable`, are properties of the machine, not
of kpa.

On a Mac every process starts by forbidding its own core file (both limits of
`RLIMIT_CORE` at zero) and a debugger's attach (`PT_DENY_ATTACH`). What keeps
same-uid code out of the daemon's memory there is the system's rule for a
process's task port, where on Linux it is the dumpable flag:

- **Any build.** A program with no debugging entitlement gets no other
  process's task port, its own user's included. A debugger gets one for a
  process without the hardened runtime, once the user has authorised developer
  tools.
- **The Nix package and the release binaries** are signed ad hoc with the
  hardened runtime flag, which macOS honours on an ad hoc signature: `kpa.app`
  as a bundle, whose signature seals its `Info.plist` and icon, and
  `kpa-browser-host` as a file. No debugger attaches to them while System
  Integrity Protection is on, and `DYLD_*` variables don't load code into
  them. A plain `cargo build` has no
  such flag.

macOS encrypts swap, and kpa locks no memory, as on Linux (threat model G-4.5).

**What a notification may contain** is nothing from a database that the log line
of the same use lacks, but an SSH key's name as the confirm prompt shows it
and the requester's command name (threat model G-4.8).

**What a log line may contain.** The operation, the database name, the error
kind, and for a copy or a fill the field names and the entry's title (so the
log says which secret left; never the site a fill was for, whose host is in the
entry's URL). For a passkey sign-in that was signed, or refused: the site's
id, which is the host the request asked to
sign in to and not an entry's URL, the databases, the outcome and whether the
user was asked (or the `confirm` that said not to), never the
account's name, the entry's title or the credential id; a request handed back
to the browser is logged at `debug` and without the site. For an unlock of a
database that serves passkeys: at `debug`, each entry the scan skipped, by its
uuid, the database and the reason in kpa's own words, never its title or its
site's id; and at `warn`, each of its `[[database.passkey]]` overrides that
found no passkey, by the site's id the config names and the database. For an
unlock of a database that serves SSH keys, at `warn`, each of its
`[[database.ssh_key]]` overrides that found no key, by the fingerprint the
config names and the database. For a signature: the
key's fingerprint and the `name` its `[[database.ssh_key]]` override gives it,
never the entry's title; its purpose, connection class, destination and, on a
forwarded connection, forwarding host (each by fingerprint, led by the name the
daemon's `known_hosts` gives it, if it gives one); and the outcome. Never
passwords, protected fields (a protected title is replaced by the entry's
uuid), usernames, URLs or any other database content, at any level: a log outlives
the unlock and ends up somewhere far less guarded than the socket
(threat model TB-7). Reads (`status`, `list`, the browser socket's `logins`,
the agent's `REQUEST_IDENTITIES`) are not logged, and control characters are
escaped, so a crafted name can't forge a second line.
Every line goes through `log::log`, the one function to audit.

**Non-goals:** kpa does not defend against an attacker who already has code
execution as the user running it (threat model NG-1). It reduces casual exposure
— clipboard leakage into history managers, an unlocked database overnight, secrets
in shell scrollback — and that is the whole claim.

## Files and sockets

| What | Linux | macOS |
| --- | --- | --- |
| Config | `$XDG_CONFIG_HOME/kpa/config.toml`, else `~/.config/kpa/config.toml` | The same |
| Sockets (`sock`, `ssh-agent`, `browser`) | `$XDG_RUNTIME_DIR/kpa/` | `~/Library/Application Support/kpa/` |
| Caches (SSH public keys, passkey hashes) | `$XDG_CACHE_HOME/kpa/`, else `~/.cache/kpa/` | `~/Library/Caches/kpa/` |
| Log | stderr, to the journal | stderr, to the file the launch agent names |

- **The config stays under `~/.config` on a Mac.** It is a file the user
  writes or generates, like other command-line tools' there, and the same path
  on both OSes lets one set of dotfiles serve both.
- **The sockets are under the home directory on a Mac**, not the per-user
  temporary directory, for three reasons. macOS deletes files there that go
  unused for some days, a socket included. Its path (`/var/folders/…/T/`)
  can't be written in an `ssh_config` that is the same on every Mac. And
  `$TMPDIR` differs between a shell and a Nix shell, so a client would have to
  ask the system for the real one. `~/Library/Application Support` is the
  user's alone, mode 0700, and kpa makes `kpa/` in it 0700 and checks it as it
  checks its Linux directory.
- **No environment variable names a socket's directory on a Mac.** The daemon
  runs with launchd's environment, a browser's host with the browser's and the
  CLI with a shell's, and all three have to compute the same path. They
  compute it from the home directory alone.
- **A socket path over macOS's 103 bytes is refused at start**, with an error
  that names the path. The default leaves about 50 bytes for the user's name.
- **The directory is persistent.** A socket a dead daemon left behind is
  removed at the next start if nothing answers on it, the check kpa makes on
  Linux too.

**Folders macOS protects.** macOS asks the user before a program first reads
`~/Documents`, `~/Desktop`, `~/Downloads`, iCloud Drive, a cloud provider's
folder or an external volume. A database kept there raises that question, in
the name of the program that reads it: the launch agent's `kpa` (the app
bundle, `fr.gnab.kpa`), and a
`kpa serve` started from a terminal borrows the terminal's answer and asks
nothing of its own. The read waits for the answer, and nothing bounds the wait,
not the prompt timeout either: an unlock of such a database stays pending until
the user answers. macOS ties the answer to the program's signature, and a
build from source is signed with nothing but its own bytes, so each update of
kpa is a new program to macOS and is asked again. A database under the home
directory outside those folders raises no question.

## Configuration and logging

`$XDG_CONFIG_HOME/kpa/config.toml`, or `$HOME/.config/kpa/config.toml` where
that is unset, on both OSes. An empty or relative `$XDG_CONFIG_HOME` or `$HOME` counts as
unset. Every setting is a plain TOML value, so the file can be generated rather
than hand-edited; [`config.example.toml`](../config.example.toml) documents every
key.

```toml
idle_timeout = "30m"
password_prompt = ["sh", "-c", "exec fuzzel --dmenu --password --prompt \"$KPA_PROMPT_MESSAGE\""]
password_prompt_timeout = "60s" # an unanswered prompt is ended after this
clipboard_timeout = "30s"
log_level = "info"             # error | warn | info | debug

[[database]]
name    = "personal"           # stable id used in requests and the tray
path    = "~/database/personal.kdbx"
keyfile = "~/.keys/personal.key"   # optional

[[database]]
name = "work"
path = "~/database/work.kdbx"

[notifications]
kinds = ["ssh", "passkey", "fill", "copy"]   # the default; [] turns them off
when  = "unasked"                            # or "always"
```

`password_prompt` runs exactly as configured; what the unlock is about reaches
it through `KPA_PROMPT_MESSAGE` in its environment, not its argv. Each kind of
prompt has a setting named for it (`password_prompt`, `ssh_agent.confirm_prompt`,
`passkeys.confirm_prompt`), and a timeout beside it (`password_prompt_timeout`,
`confirm_prompt_timeout`); the confirm prompts' timeouts are
`password_prompt_timeout` unless set. A key kpa doesn't read, at the top level
or in a table, is an error naming the keys there are, so a setting under a
wrong name can't stay at its default. A leading `~/` in `path` or `keyfile`
expands to `$HOME`; `~user/` is refused, and other relative paths resolve
against the daemon's working directory. A site's passkeys are approved, and a
page that waits for one is answered, as a `[[database.passkey]]` says
([`browser.md`](./browser.md) § 8).

**What a prompt program is given.** Every prompt kpa runs as a program
(`password_prompt`, for `kpa unlock`, the tray, an unlock the SSH agent raises
and one the browser extension's popup or a passkey sign-in raises,
`ssh_agent.confirm_prompt` and `passkeys.confirm_prompt`) runs with two environment variables, and never with
anything in its argv:

- `KPA_PROMPT_MESSAGE`: the question as one line of text.
- `KPA_PROMPT_DATA`: the pieces the message is made of, as one line of JSON, for
  a program that renders more than a line. kpa builds the message from the same
  pieces, so the two agree. A prompt on a terminal runs no program and gets
  neither.

The data is an object. `v` is always there; the other members are what kpa's
prompts are about, each absent when it doesn't apply:

| Member | What it is |
| --- | --- |
| `v` | Always `1`. A change a consumer can't ignore bumps it; a new member doesn't. |
| `database` | The database the prompt is about. A passkey sign-in has it in the password prompt, and in the approval of one passkey, the database that holds it; a choice among several accounts has none, each account in `accounts` naming its own. |
| `site` | The host of the page an unlock from the browser extension's popup is for, as a URL writes it (an IPv6 address in brackets), without scheme, port or path. For a passkey sign-in, the site's id the page asked to sign in to, which is the page's host or one of its parent domains: in the approval and in the unlock it may lead to. |
| `accounts` | The passkeys a sign-in can use, as a list of `{"name", "database"}` in the order of the prompt's lines (one element for a prompt that asks to approve one, none when only locked databases are on offer). |
| `unlock` | The locked databases a passkey sign-in offers to unlock, as a list of names in the order of their lines, which come after the accounts'. Left out when none is offered. |
| `key` | The key a signature asks to use: `name`, `fingerprint` and `type` (its algorithm, `ssh-ed25519` for one). |
| `purpose` | What the key is for: `"login"`, `"sshsig"` or `"other"`. |
| `user` | The remote user of a login. |
| `namespace` | The namespace of an `SSHSIG` request. |
| `destination`, `forwarding_host` | Where the signature is accepted, and the host a forwarded connection comes through: each `{"name"?, "fingerprint"}`, `name` being the name the daemon gives the host (`docs/ssh-agent.md` § 6.2, "Naming a host"), when it finds one. |
| `forwarding_chain` | Every host a forwarded connection comes through, in order, as a list of the same `{"name"?, "fingerprint"}`: `forwarding_host` first, then the hosts it relayed on. The hosts after the first are reported by the first (`docs/ssh-agent.md` § 6.7). Present on a forwarded connection only. |

A plain `kpa unlock personal` is `{"v":1,"database":"personal"}`.
A confirm prompt for a forwarded login is
`{"v":1,"database":"personal","key":{"name":"github","fingerprint":"SHA256:…","type":"ssh-ed25519"},"purpose":"login","user":"git","destination":{"name":"github.com","fingerprint":"SHA256:…"},"forwarding_host":{"name":"build-box","fingerprint":"SHA256:…"},"forwarding_chain":[{"name":"build-box","fingerprint":"SHA256:…"}]}`.

Some of the text isn't kpa's own (a key's name, a login user, a host name), so
each string, nested ones too, is made display-safe the way the message is:
control, bidi and zero-width characters are written as `\uXXXX`. The prompts
that ask about a key also cut each piece to the same length budget as its piece
in the message; the message leaves a host after the first in `forwarding_chain`
out when it has no room for it, and the data never does. Strings are not quoted
for the sentence: a `"` or a `\` in a key's name or a namespace is itself, as a
JSON string holds it, where the message writes it `\"` or `\\` so neither can
end its own quotation. Nor is a login's user escaped further: the message
writes each of its characters that isn't an ASCII letter, digit, `.`, `_` or
`-` as an escape, and the data holds the user as the other strings are.

A program knows how it is asked from the setting it is configured in
(`password_prompt` asks for a value it prints, `ssh_agent.confirm_prompt` for one of the lines on
its stdin, `passkeys.confirm_prompt` for one of the lines on its stdin too,
which are the choices of the question: `Allow`, `Use another authenticator` and
`Deny`, or an account's line, an `Unlock <database>` line for each locked
database on offer, and the last two), so one program used for several
takes an argument to tell them apart. The SSH agent reads any output but
`Allow` as `Deny`; a passkey sign-in reads any output that isn't one of the
lines it wrote as a refusal.

In the code each front end that asks is given an asker of its own
(`PasswordAsker`, `ConfirmAsker`, `MenuAsker`), built from the setting for it,
that offers what the front end may ask: a password, a confirmation (allowed or
denied) or a choice between lines. Every asker shares one queue, so one prompt
is on screen at a time, and a lock ends a prompt that is on screen or still
waiting. The program that answers is the one trait the askers hold
(`prompt::Program`), which tests fill with a script. A password is asked on the
screen or on a terminal the requester passed, as the front end's gate and the
request's preference say, and the terminal prompt doesn't wait in the queue.

**Prompts on a Mac** are programs too, and kpa draws no window of its own
there. Two things differ: where the master password's program comes from, and
who answers an approval.

| Question | Asked by |
| --- | --- |
| The master password | `password_prompt`, or the `osascript` dialog when it is unset |
| An approval of one thing: an SSH signature (`Allow`, `Deny`), a passkey sign-in with one account (`Allow`, `Use another authenticator`, `Deny`, or no middle line for a page that waits, [`browser.md`](./browser.md) § 7.5) | With `device_check = true`, the device check; where the Mac can't make one, or with `device_check` unset or `false`, the `confirm_prompt` of `[ssh_agent]` or `[passkeys]` |
| A choice: the passkey prompt that lists accounts and locked databases ([`browser.md`](./browser.md) § 7.5) | `passkeys.confirm_prompt` |

`device_check` and a database's `quick_unlock_ttl` are the settings that are
macOS's alone: `device_check` is `false` unless the config sets it to
`true`, `quick_unlock_ttl` is off unless a database sets it (§ Unlocking,
Quick unlock), and each is a config error on Linux. Two settings have
another default there: `password_prompt` is the built-in `osascript` dialog,
where Linux has none, and `ssh_agent.socket` is
`~/Library/Application Support/kpa/ssh-agent`. `ssh_agent.confirm_prompt`
is required once a database opts in on both OSes, except on a Mac with
`device_check = true`, where it is optional.

**With no `password_prompt` configured**, kpa asks with `osascript`'s
`display dialog`, with a hidden answer: the one prompt program every Mac has.
No program that asks for a password is on every Linux desktop, so there the
setting is required. The dialog's script reads the message from the
environment, so nothing of the question is on its command line. Started from a
detached process with no window in front, the dialog and a launcher's dmenu
mode that prints the typed text both come to the front and take the keystrokes
without a click, whether started from a shell or by a launch agent.

**The device check**, on with `device_check = true`, is
LocalAuthentication's (`crates/kpa/src/prompt/device_check/`): Touch ID,
or a tap on the user's watch. The system draws its
sheet, which names the program (`kpa`) and goes on with kpa's reason, so it
reads as `"kpa" wants to use key "github" to log in to git@github.com`. The
reason is the verb phrase that follows the name, and a question carries its
action in that form beside the message and the data, made from the same
pieces (`prompt::Confirmation`). The sheet's fixed second line tells the user to
use Touch ID or to enter a password, and the sheet has no password field.

- A fingerprint is `Allow`. No program runs and no string comes back.
- A passkey approval's `Use another authenticator` is the sheet's second
  button, LocalAuthentication's fallback button under that title. It shows from
  the start, beside `Cancel`, and clicking it ends the check with
  `LAError.userFallback`; `Cancel` ends it with `userCancel`. A wrong finger
  adds no button. The question kpa asks with no such line sets the fallback
  title to the empty string, which shows `Cancel` alone: kpa always sets the
  title, since leaving it unset makes macOS add its own password button.
- The sheet offers no password in place of Touch ID: a failed or
  dismissed check is a `Deny`.
- A lock, the prompt's timeout and a requester that leaves end it, kpa calling
  `invalidate()` from another thread, which closes the sheet and fails the
  check with `LAError.appCancel`.
- macOS refuses it while the screen is locked, and outside a login session.
  Both are a deny.
- It takes the screen, so it waits its turn in the one prompt queue.
- Touch ID answers it where a click answers a dialog: an approval is
  something a program can't give by sending a click (threat model NG-8).

**Where no check can be made**, on a Mac with no reader, with its lid
closed or with a reader locked out by too many wrong fingers (`LAError`
`biometryLockout`, mid-sheet or from `canEvaluatePolicy`), an approval goes
to the `confirm_prompt` program, with the same lines as on Linux. A lockout
doesn't refuse: that would stop every approval until the user types their
login password, and a configured program is the user's own other way to
approve. With none configured an SSH signature's approval is refused, and
`kpa serve` says at start that SSH signatures rest on Touch ID alone.
`passkeys.confirm_prompt` is required, as on Linux, since a choice needs it.
`device_check/route.rs` decides who answers, from whether a check can be made
and whether a program is set.

**A program that lingers.** A prompt program that has printed its answer and
closed its output is still bound by the prompt's deadline and by what cancels
the prompt until it exits. If either comes first, the program is ended, the
prompt gives up its turn and the answer is dropped.

**What a prompt program has to do on a Mac** is what it does on Linux: print
the password, or the chosen line, on its stdout, and exit non-zero when the
user dismisses it. Two things are macOS's. A launch agent starts it with
launchd's `PATH` and no window in front, so it has to bring its own window
forward and take the keyboard, which macOS lets a program started in the
background do only if it asks. And the message is in the program's
environment, which other users can't read there either, while a wrapper that
copies it onto a command line shows it to every user (threat model T-24).

**Where a request asks on a terminal**, a prompt is as on Linux: the daemon
reads the password from the terminal the request passed
([`headless.md`](./headless.md) § 4).

Both variables are in the program's environment, readable by processes of the
same user; a wrapper that puts a piece into its own argv makes it visible to
every user through `/proc/<pid>/cmdline` (threat model T-24).

`serve` writes one line per event to stderr at `error`, `warn`, `info` (the
default) or `debug`; `log_level` sets it and `serve --log-level` overrides it.
`info` carries every unlock, lock, copy and signature, and the tray starting
and its host coming and going; `warn` failed or refused requests; `debug` why. Under systemd
each line carries a `<N>` syslog priority prefix, so `journalctl -p warning`
filters by level; anywhere else a line starts with a timestamp, and a Mac's
launch agent writes them to `~/Library/Logs/kpa.log`. At `info` and `debug`, `serve` opens its log with `kpa starting up` and
one line for each of its version, each socket's path or why it is off, the configured
databases and the log level, with their labels right-aligned; on a terminal that shows
colour, a socket that is served is green and one that is off is yellow. What a line may contain is under § Secrets.
