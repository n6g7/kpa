# kpa — threat model

What kpa defends, against whom, and what it deliberately doesn't. Written
to be the reference for triaging security findings: a finding is assessed
by which goal it breaks, via which actor, across which boundary.

Structure follows the four threat-modeling questions (what are we building,
what can go wrong, what do we do about it, did we do a good job); threats
were enumerated per trust boundary with STRIDE. The ID prefixes (`A-`,
`ACT-`, `TB-`, `ASM-`, `G-`, `T-`, `NG-`) are local to this document — cite
them in findings. IDs are stable: retire an entry rather than renumber.

Mechanisms and their rationale live in [`design.md`](./design.md),
[`headless.md`](./headless.md), [`ssh-agent.md`](./ssh-agent.md),
[`browser.md`](./browser.md) and [`passkeys.md`](./passkeys.md). This
file states *claims*, not implementation status — whether the code meets a
claim is exactly what a review checks. Every claim holds on Linux and on
macOS: where an entry names a Linux mechanism, a Mac's counterpart follows it,
and a claim only one OS makes says so.

## 1. System

kpa is a long-lived daemon (`kpa serve`) that holds one or more `.kdbx`
files decrypted in memory. It has five front ends:

| Front end | What it carries |
| --- | --- |
| Control socket | One JSON request per connection, from the CLI (`kpa <subcommand>`) or anything else speaking the protocol: `status`, `unlock`, `lock`, an entry index (`list`), one field of one entry to the clipboard (`copy`), the SSH keys a database holds (`ssh_keys`), the passkeys it holds (`passkeys`), the custom images its entries use (`icons`), the signatures waiting for an approval (`ssh_pending`, `ssh_approve`), and the approvals in force (`ssh_grants`). A request can pass a terminal along with it, for the daemon to ask for the master password on, instead of prompting on screen |
| SSH agent socket | The SSH agent protocol, from `ssh`, `git` and whatever else is pointed at it: list the SSH keys stored in databases that opt in, sign with them, bind a connection to an SSH session. It exists only while a database opts in. A remote host reaches it when the user forwards the agent |
| Browser socket | One JSON request per connection, from the native messaging host a browser starts for kpa's extension, or from anything else of the user's speaking the protocol: the logins that match a page's origin (`logins`), the entries a typed query finds (`search`), the username, password or current TOTP code of one of them (`fill`), an unlock of a database that serves logins, asked on screen (`unlock`), and a sign-in with a passkey, signed only once the user has approved it on screen, unless its site's `confirm` says otherwise (`passkey_sign_in`). It exists when a database serves logins or passkeys |
| Tray | A status icon on the session bus on Linux, or in the menu bar on a Mac: lock state, and a menu to lock and unlock |
| Lock triggers | logind on the system bus (screen lock, suspend), or on a Mac the screen's lock notification and session state, a switch to another user and the power messages; an idle timer per database; and a database file that changed on disk |

kpa also tells the user of each secret it uses on someone's behalf, with a
desktop notification (`docs/design.md` § Notifications): on the session bus's
notification server on Linux, and through the user notification center on a
Mac. It is on for every kind of use unless the config turns it off, and it is
not a front end: nothing reaches kpa through it.

The CLI's subcommands send a request and print the answer. `kpa pick` is
the one that also runs a program: it hands the index to the user's `fzf`,
found on `PATH`, through a pipe, and sends a `copy` for the entry and field
chosen there.

The browser extension is the one client that writes a secret into a page.
Opened from the browser's toolbar on a tab, it asks for the logins of the
tab's origin or searches every entry by what the user types, highlights the
fields a pick would fill, and on a pick writes
the values kpa answers into those fields. A user who turns on its badge, or
who allows it to look at every page in the browser's own settings, also has
it read every page for a login form, and show on the toolbar icon how many
logins kpa has for the origin of those that have one (G-16.2). It reaches
kpa through `kpa-browser-host`, a program the browser starts for it, which relays each
request line to the browser socket without reading it.

A user who turns on passkeys has the extension also put two scripts in
every `https` page, and every `http` page of a `localhost` name: a page
script in the page's own world, which replaces the page's call for a
passkey, and a relay beside it. A page's passkey request goes through the
relay, the extension's background and the host to the browser socket, and
the page gets the assertion kpa signs, or the browser's own answer where
kpa has none. A page that asks for a passkey as it loads, and waits, is
answered the same way for a site whose `autofill` is on. kpa writes
nothing into the page but that answer.

The daemon asks the user two things: the master password, on screen through
a configured prompt program or on the terminal a request passed, and whether
a signature may be made, on screen through a second program (the SSH
agent's `confirm_prompt`, or `passkeys.confirm_prompt` for a passkey
sign-in). A prompt
program is handed the question as a line of text, and the pieces it is made
of as data.

On a Mac, a database that sets `quick_unlock_ttl` can be unlocked with a
fingerprint, for that long after the master password last unlocked it. The
daemon keeps the password beyond that unlock only as a ciphertext sealed to
a Secure Enclave key that opens for a fingerprint alone, and an unlock asks
for the fingerprint, on the system's sheet, where it would otherwise run the
password prompt (G-18). Nothing is sealed until a typed password has
unlocked a database in the running process.

No operation on the control socket or the agent socket returns a secret to
the caller (a signature is not the key), and none on any socket writes a
database. `fill` on the browser socket returns the username, password or
current code of one entry, to the extension's host (G-3.7), and
`passkey_sign_in` the assertion of one passkey (G-3.8). Besides its three
sockets, the files the daemon creates are two caches: one of the SSH keys'
public halves, so they are listed while their database is locked, and one of
two hashes of each passkey, so a sign-in can offer to unlock a locked database
that holds one. `kpa browser
register`, which the user runs, writes the host manifest a browser reads, in
the browser's own directory. Besides its config, the databases
and their keyfiles, the files it reads are the `known_hosts` files config
lists, to show the host a signature is for by its name; its own two caches (a
locked database's public keys and passkey hashes); and, for each requester, its
`/proc/<pid>/cgroup` (`docs/headless.md` § 3) and `comm`, its command name (on a
Mac, its audit token, which gives its audit session and its executable's path). The
system's time zone file and the C library are read as for any process.

```mermaid
graph LR
    client["client<br/>(CLI, your launcher)"] -->|"TB-1 control socket,<br/>a terminal fd"| serve["kpa serve"]
    ssh["ssh, git"] -->|"TB-8 agent socket"| serve
    remote["forwarded host,<br/>SSH server"] -.->|"through the user's ssh"| ssh
    file[".kdbx / keyfile"] -->|"TB-2 read once per unlock"| serve
    hosts["known_hosts"] -->|"host names"| serve
    serve <-->|"TB-5 message and data in,<br/>answer out"| prompt["prompt programs"]
    serve -->|"TB-4 data-control, or the pasteboard"| clip["clipboard"]
    serve <-->|"TB-6 D-Bus, or the OS's notifications"| bus["tray host, logind,<br/>service manager,<br/>notification server"]
    serve -.->|"TB-7 must not cross"| disk["disk: swap, cores, logs"]
    serve -->|"public keys only"| cache["key cache"]
    serve -->|"two hashes of each passkey"| pcache["passkey cache"]
    host["kpa-browser-host"] -->|"TB-9 browser socket"| serve
    ext["browser extension"] -->|"native messaging"| host
    ext <-->|"TB-10 fields read, values filled,<br/>passkey requests and their answers"| page["web page"]
    serve -->|"TB-3 entry content"| client
    client -->|"kpa pick: the index,<br/>on a pipe"| picker["fzf"]
```

## 2. Assets

| ID  | Asset                                                                           | Sensitivity |
| --- | ------------------------------------------------------------------------------- | ----------- |
| A-1 | Credentials: master password, keyfile contents, anything password-equivalent (e.g. derived keys) | Highest |
| A-2 | Secret entry content. Every field value except an unprotected title, username or URL (and a passkey's unprotected site id and account name, A-3): passwords, Notes, custom fields, TOTP seeds and the codes made from them, and any field whose value carries `Protected="True"` or `ProtectInMemory="True"` (KeePass clients honour both). Every attachment, the SSH private keys the agent signs with among them. A passkey's private key, credential id and user handle. Old versions of entries. What a request carries is not A-2, even where it equals one of these, such as a credential id on a passkey request's allow list (§ 9) | High |
| A-3 | Entry metadata: titles, usernames, URLs, groups, custom field *names* (`list`'s `fields` array — never a custom field's *value*, which is A-2 like any other field value), attachment names, and the database's own name and description stored in the `.kdbx`. A passkey's site id and account name, which `passkeys` lists and a prompt names. They are custom field values, so A-2 by the rule above, but they name a site and an account as a URL and a username do, so kpa treats them the same and leaves out one the user marked protected. The exception is a sign-in's prompts and log line, which name the request's site, the page's host and not the entry's field, whether or not the passkey's site id is protected. An entry's icon, which `list` names and `icons` serves, and the browser socket's `logins` and `search` name and carry: it is metadata like a title, and a favicon names its site. kpa's config `name` labels are not A-3 | Medium |
| A-4 | Integrity of the `.kdbx` and keyfile on disk, and of their directories          | High        |
| A-5 | The user's clipboard contents that kpa didn't put there                         | Low         |
| A-6 | Signing capability: a signature the user didn't intend. It authenticates as the user elsewhere (an SSH signature, or a passkey assertion for a site), or signs commits and files | High |

The daemon's availability is deliberately not an asset: when kpa is down
it releases nothing, and the user falls back to their main client.
Denial-of-service findings are triaged against G-9 and G-11.

The keyfile is plaintext at rest: its protection is the filesystem's
(ASM-1, ASM-6), not kpa's.

Public keys are not assets. They are public by design, which is what lets
the key cache hold them. Lock state, entry counts, entry UUIDs, and whether a
quick unlock is on offer and for how long, are not assets either: the tray
shows the first two, `status` answers the last to any requester, and the log
names an entry by its UUID, as the browser extension does, for five minutes,
for the entry picked on a sign-in's first page (G-4.6). Nor are the hosts a
key is used for: a host key is public, and
the name shown for it is one a `known_hosts` file gives in the clear.
Prompts, listings and the log name them.

## 3. Actors

| ID     | Actor                                                                                                                 | In scope? |
| ------ | --------------------------------------------------------------------------------------------------------------------- | --------- |
| ACT-1  | Another local uid (other user, system service account)                                                                | Yes       |
| ACT-2  | Network attacker                                                                                                      | Yes — kpa has no network surface of its own, and must not gain one. What a remote party sends reaches kpa only inside the agent protocol, through the user's own `ssh` (ACT-11, ACT-12), and, for a page the user visits, as the origin the browser reports for the tab (ACT-13) |
| ACT-3  | Whoever can write the `.kdbx` or keyfile but doesn't know the key: a sync service or sync peer, a backup restore, a shared drive | Yes |
| ACT-4  | Author of entry content in a database the user can open — titles, fields, attachments: a colleague in a shared database, an imported file | Yes |
| ACT-5  | Careless same-uid software: clipboard-history managers, shell history, terminal scrollback, log collectors, crash reporters, backup/indexing tools — records what passes by, doesn't target kpa | Yes |
| ACT-6  | Same-uid code running in a sandbox (Flatpak-style, container, browser renderer) that has been granted neither the control socket nor the browser socket, or the agent socket alone | Yes |
| ACT-7  | Someone with physical access: to a locked session, an unattended unlocked session (without the master password), a suspended machine, or a powered-off disk | Yes |
| ACT-8  | Malicious code running unsandboxed as the user, persistently: it can wait for an unlock, log keystrokes, replace binaries | **No** — NG-1 |
| ACT-9  | root, the kernel, firmware, hardware                                                                                  | **No** — NG-2 |
| ACT-10 | Short-lived malicious code running unsandboxed as the user: a package install script, a one-off exploited process. It runs once, briefly, and doesn't persist | Partly — T-18 |
| ACT-11 | A host the user forwards the agent to: its root, or anything there that can reach the forwarded socket. It sends what it likes on the forwarded connection, session-binds for further hosts included | Yes, for keys allowed on forwarded connections |
| ACT-12 | An SSH server the user's `ssh` connects to, from this machine or from a forwarded host. It chooses the host key or host certificate, the session identifier and the signature that reach kpa in a session-bind, and which of the offered keys it asks a signature from | Yes |
| ACT-13 | A web page the user visits, and whoever writes it or can put content on its site: its scripts, its frames, the fields and attributes the extension reads, and the fields it fills. It decides what a form looks like and what happens to a value once it is in a field, and, with passkeys on, whether and when it asks for a passkey, for which site, with which challenge and allow list | Yes, for what the extension reads and writes (T-26, T-27) and for the passkey requests it can make (T-23, T-28, T-29) |

## 4. Trust boundaries

| ID   | Boundary                                                                                       | Untrusted side |
| ---- | ---------------------------------------------------------------------------------------------- | -------------- |
| TB-1 | The control socket under `$XDG_RUNTIME_DIR` (on a Mac `~/Library/Application Support/kpa/`): uid separation via filesystem permissions. It accepts one inbound file descriptor with a request, a terminal, which the daemon writes a prompt to and reads A-1 from | Request bytes and the descriptor (ACT-1, ACT-6 must not reach it; ACT-5 clients may be buggy, and a same-uid client can pass any terminal it can open); for a client, whoever answers at the path (ACT-1 must not) |
| TB-2 | Reading `.kdbx` and keyfile: header and KDF parameters before authentication, payload after     | File bytes (ACT-3) |
| TB-3 | Decrypted entry content flowing out: to control clients and what they print, from `kpa pick` to `fzf`, to agent clients as identity comments, to the browser extension's popup as the title and username of a login, into prompt messages and their data, into the log | Entry content (ACT-4) |
| TB-4 | The clipboard: on Linux Wayland's data-control, visible to every client of the compositor; on a Mac the general pasteboard, which every program of the session reads and which the pasteboard server answers a paste from without asking kpa | Readers (ACT-5) |
| TB-5 | The prompt subprocesses: each is handed a message and the data behind it, in its environment; the password prompt's stdout carries the password, the confirm prompt's an `Allow` or a `Deny`, and a passkey confirm prompt's the line chosen of those kpa wrote | The user's view of a prompt: anything that can draw on screen (ACT-6) can imitate it (NG-8). The programs themselves are trusted (ASM-3). On a Mac an approval can be the system's own Touch ID sheet instead, with `device_check = true`, which runs no program and returns no string (ASM-11), and so can an unlock within a database's `quick_unlock_ttl`, whose sheet opens the sealed password inside the daemon (ASM-12, G-18) |
| TB-6 | D-Bus: session bus (the tray menu, the service manager's environment naming the compositor, the notification server that shows a notification and takes it down), system bus (logind `Lock`, `LockedHint`, `PrepareForSleep`) | Callers and signal senders: a sandboxed peer on either bus (ACT-6), and on the system bus any local uid, which the stock bus policy lets send a signal to any connection (ACT-1). On a Mac there is no bus: the lock and session notifications are distributed notifications, which any process of the user can post (T-10). A notification on a Mac goes to the user notification center, as kpa itself, and the server or center is trusted with A-3 (ASM-13, T-31) |
| TB-7 | Process memory → anything persistent: files, logs (including kpa's own operation log, which a supervisor may persist), stderr, swap, core dumps, child argv/env | Everything persistent (ACT-5, ACT-7) |
| TB-8 | The agent socket under `$XDG_RUNTIME_DIR/kpa/` (on a Mac `~/Library/Application Support/kpa/`), bound and checked like TB-1. Same-uid clients reach it directly; remote hosts reach it through a forwarding channel the user opened | Request bytes, session-bind contents (a host key or host certificate, a session identifier, a signature), and the data to be signed (ACT-5, ACT-6, ACT-10, ACT-11; inside a session-bind, ACT-12) |
| TB-9 | The browser socket under `$XDG_RUNTIME_DIR/kpa/` (on a Mac `~/Library/Application Support/kpa/`), bound and checked like TB-1. The native messaging host a browser starts reaches it, and so does any other process of the user. A `fill` answer on it carries a secret out, and a `passkey_sign_in` answer a signature | Request bytes (ACT-1 and ACT-6 must not reach it; any process of the user can: NG-1, T-18); for the host, whoever answers at the path (ACT-1 must not) |
| TB-10 | The page and the extension: what the extension reads of a page (the tab's frames, fields and their attributes, and, with the badge on, every page's, for a login form) and writes into it (the values of a fill), and what the page can observe or do in return. With passkeys on, also the call the page script replaces in the page's own world, the events it and the relay exchange, which the page can see and send, and the credential it hands the page | The page: its scripts, frames and markup (ACT-13) |

## 5. Assumptions

Findings that only work by breaking one of these are not vulnerabilities in
kpa (see §9).

- **ASM-1** — The kernel enforces uid separation, file permissions, and
  process isolation between uids.
- **ASM-2** — `$XDG_RUNTIME_DIR` is per-user, owned by the user, mode
  `0700`, and on a non-persistent filesystem. On a Mac the socket directory is
  `kpa/` under `~/Library/Application Support`, and the home directory's
  `Library` is the user's alone: owned by the user, mode `0700`. That
  directory is persistent, so kpa removes a socket a dead daemon left once
  nothing answers on it.
- **ASM-3** — The config file, the prompt programs it names (`password_prompt`, or,
  on a Mac with it unset, the built-in `osascript` dialog, `ssh_agent.confirm_prompt` and
  `passkeys.confirm_prompt`), the `fzf` that `kpa pick` runs, the
  `kpa-browser-host` a host manifest names, every `$PATH` directory searched to
  find them, the paths the config points to, the `known_hosts` files it lists
  (by default the user's and the system's), kpa's cache directory and the native
  messaging host manifests under the user's home are chosen by the user and
  writable only by them, or by root. The prompt programs are trusted:
  the password prompt with the master password, which it doesn't store or
  send, and the confirm prompt to report the answer the user gave. Where
  their output channels lead is kpa's responsibility, not theirs (T-4).
  What they do with the message and the data kpa hands them is theirs
  (T-24). `fzf` is trusted with the index: to show it, and to report the
  line the user chose. Its options are the user's, read from the
  environment `kpa pick` runs in, except its history and its preview,
  which kpa turns off (T-5, T-24). kpa trusts a `known_hosts` file as `ssh`
  does: an entry to name its key, and a certificate authority to name
  hosts under the patterns of its line.
- **ASM-4** — The compositor is trusted. Clipboard contents are visible to
  the session by design; kpa can only tag and expire them. The compositor
  is the one named by `WAYLAND_DISPLAY` in the service manager's
  environment, read on each `copy`. kpa hands it a secret only if that
  name is a bare socket name in the daemon's `$XDG_RUNTIME_DIR` and the
  socket's listener is the daemon's uid and on the desktop, judged like a
  requester (`docs/headless.md` § 3). That tells the desktop's compositor
  from a stale or foreign socket, not from a same-uid process serving one
  of its own (T-6). On a Mac the pasteboard server and the window server stand
  where the compositor does, and the pasteboard server answers a paste without
  asking kpa (T-6).
- **ASM-5** — Dependencies are part of kpa: a bug in one that is reachable
  through kpa is a bug in kpa. Only their memory-hygiene limits are
  accepted (NG-4). `keepass` documents no security properties and fixes
  only its current major version, so tracking it is part of keeping these
  claims. The agent's key parsing and signatures are RustCrypto's
  (`ssh-key` and the crates behind it), and so are a passkey's (`p256`,
  `ed25519-dalek` and `rsa`): kpa implements no cryptographic
  primitive, and releases the agent only on a stable `ssh-key`
  (`docs/ssh-agent.md` § 6.5). A dependency or toolchain that is itself
  malicious is out of scope.
- **ASM-6** — Host hardening is the user's: swap, hibernation, zram
  writeback, `kernel.yama.ptrace_scope`, `fs.suid_dumpable`, full-disk
  encryption, and what `/proc` shows one user of another's processes. On a Mac:
  System Integrity Protection is on, the user hasn't opened their processes to
  a debugger (T-18), and FileVault is the user's, as disk encryption is on
  Linux.
- **ASM-7** — logind sees the user's screen lock in one of two ways, and
  kpa relies on both properties:
  (a) the locker asks logind to lock, through `Manager.LockSession`,
  `Manager.LockSessions` or `Session.Lock` (what `loginctl lock-session`
  and `loginctl lock-sessions` call, and what logind's own
  `IdleAction=lock` does). logind then emits the session's `Lock` signal;
  or (b) the desktop environment sets the session's `LockedHint` property
  through `Session.SetLockedHint`, which logind emits as a
  `PropertiesChanged` change. logind never sets `LockedHint` itself. A
  locker that does neither, including one started directly without calling
  logind, is invisible to kpa, and so is the screen lock it draws. kpa
  also relies on logind's `PrepareForSleep(true)` being emitted before the
  machine sleeps, and on logind's delay inhibitors holding sleep for at most
  `InhibitDelayMaxUSec` (5 s by default). Without logind, no screen lock or
  suspend reaches kpa; without a display session, no screen lock does. The
  idle timer, an explicit lock and the freshness guard depend on neither
  (`docs/headless.md` § 7). On a Mac kpa relies on three behaviours of macOS:
  the session dictionary (`CGSessionCopyCurrentDictionary`) carries the
  screen-locked key while the screen is locked, and its on-console key says
  whether the session is the one on the console; the
  `com.apple.screenIsLocked` notification is sent when the screen locks; and
  IOKit holds a sleep for a registered program, up to 30 seconds, until it
  acknowledges. Apple documents the last, and neither of the first two. A
  macOS that dropped both the key and the notification would lock nothing on a
  screen lock; sleep, the idle timer and an explicit lock depend on neither. A
  screen saver or a dark display that hasn't locked the screen is no lock, as
  a Linux locker that tells logind nothing isn't.
- **ASM-8** — The user's `ssh` is OpenSSH 8.9 or later (Apple's is) and says
  what it is doing with the agent: it binds a connection it opens for a forwarded
  channel with `is_forwarding` before a byte from the remote side crosses
  it, and binds a connection it authenticates on to that session. kpa tells
  forwarded use from local use by those bindings alone (NG-9).
- **ASM-9** — The browser is trusted with the extension and the tab. It
  keeps a page's scripts apart from the extension's, in a world of their
  own that they can't see into or call (the page script passkeys run in
  the page's own world is the one exception, and holds nothing the page
  doesn't have); it starts `kpa-browser-host` only for the extension the
  host manifest names, and runs only extensions the user installed; and it
  tells the extension the tab's real URL and the real URL of the frame that
  sent it a message. kpa trusts
  it as it trusts the compositor (ASM-4). A compromised browser is code
  running as the user (NG-1, T-18). A compromised extension gets what the
  browser socket serves (G-16.1): through `search` and `fill`, the logins
  of the unlocked databases that serve them.
- **ASM-10** — The release pipeline is trusted for what it publishes:
  GitHub Actions, the actions the workflows name, and the signing
  credentials. kpa does not verify the binaries or packages a user installs
  from a release; the Firefox package is signed by Mozilla for kpa's id,
  and the Chromium package is unsigned, its id fixed by its public key. The
  macOS app bundle and browser host a release attaches are signed ad hoc and not
  notarized: the signature names no one, so it vouches for who built them no
  more than the pipeline does.
- **ASM-11** — On a Mac, the system's device check is the user's.
  LocalAuthentication passes a check only on the user's fingerprint, or the tap
  of their watch, on a sheet macOS draws; no program can answer one by sending
  a click; and macOS refuses a check while the screen is locked and outside a
  login session. kpa trusts it as it trusts the compositor (ASM-4).
- **ASM-12** — On a Mac, the Secure Enclave and LocalAuthentication enforce
  a key's `BiometryCurrentSet` access control. A key made with it opens only
  after the user's fingerprint, on a sheet macOS draws, and is invalidated
  once the enrolled fingers change; the key never leaves the Secure Enclave,
  and a process cannot open it by any other means. kpa trusts it as it trusts
  ASM-11. It needs no entitlement and no keychain item.

- **ASM-13** — The notification server is the user's. On Linux it is whatever
  owns `org.freedesktop.Notifications` on the session bus, and on a Mac the
  user notification center. kpa hands it A-3 (§ 6, G-4.8) unless the config
  turns the kinds off, as it trusts the compositor with the clipboard (ASM-4):
  it and its history see every notification kpa posts, a headline alone
  while the screen is locked (G-4.8).
  So does any process of the user on a session bus that doesn't filter, as a
  stock bus doesn't: it can monitor every message, and one that owns the name
  first, which the bus allows to anyone of the user's, gets them in the
  server's place (ACT-6, NG-1). On a Mac the center knows kpa by its bundle
  identifier, which an ad hoc signature doesn't protect: another bundle of the
  user's that claims it can post and remove as kpa. On the default setting
  this trust is given without the user having asked for it.

Not assumed: the sandbox of the systemd unit the home-manager module
installs (no network address families, no new privileges, a read-only
system, no core file). No goal rests on it: every claim is about
`kpa serve` however it is started, and a weakness in the sandbox alone is
hardening.

## 6. Security goals

What kpa claims. A finding is a vulnerability when it shows one of these
failing for an in-scope actor. A goal that makes several claims lists them
as numbered clauses, cited as `G-5.3`. A new clause goes at the end of its
list, so the numbers stay put.

Where each asset may go. An asset anywhere else is a finding, against G-3
for a channel and G-4 for anything persistent:

| Asset | May reach |
| --- | --- |
| A-1 | The daemon and nothing else, for one unlock: the password from the user's own typing, the keyfile from its configured path. For a database that sets `quick_unlock_ttl`, the password also stays in the daemon's memory, sealed to a Secure Enclave key, and can be opened for the TTL (G-18, G-5.12) |
| A-2 field values other than a TOTP seed, and TOTP codes | The clipboard offer, after a `copy` naming that entry and field. A username, a password or a current TOTP code also reaches the browser extension, in the answer to a `fill` naming that entry and field (G-3.7), and from it the fields of the page the user picked it on (G-16.3). A passkey's credential id and user handle also reach the extension, in the assertion of a sign-in (G-3.8), and from it the page that asked (G-16.5) |
| A-2 TOTP seeds, attachments, SSH private keys, passkey private keys, old versions of entries | Nothing outside the process |
| A-3 | The answers to `list`, `icons`, `ssh_keys`, `passkeys`, `ssh_pending` and `ssh_grants`, and what the CLI prints of them (`passkeys` answers titles, site ids and account names); the answers to `logins` and `search`, and what the extension's popup shows of them; the lists `kpa pick` pipes to its `fzf`s, and the line it prints of the entry it copied from; an SSH key's name, in identity comments and in a prompt's message and data; a passkey's site id and account name, in a prompt's message and data, a sign-in's site id even if it is protected (A-3); a copied or filled entry's title, in the log, and the site id of a passkey sign-in, as G-4.1 says; in a notification, what G-4.8 says |
| A-6 | Signatures on the agent socket, under G-13 and G-14, and passkey assertions on the browser socket, under G-17 |

- **G-1 Read-only.** kpa never writes, creates, renames, truncates, or locks
  any file next to a database or keyfile, and never holds their fds beyond
  the read. No request on any socket, no tray action and no lock trigger
  can cause such a write, and the agent takes no key (G-15). Besides its
  sockets, the files the daemon creates are its own: the key cache and the
  passkey cache, in its cache directory (G-4). The one other file kpa writes
  is a host manifest, which `kpa browser register` writes in a browser's own
  directory when the user runs it, and nowhere else.
- **G-2 No access across the uid boundary.** No other uid and no network
  peer can issue requests on any socket, read responses, receive a
  client's requests in kpa's place, or obtain A-1–A-3 or a signature from
  kpa by any channel. Two things qualify that. A host the user forwards the
  agent to reaches the agent socket through the user's own `ssh`, and gets
  what G-14 allows it. And what a prompt says is out of kpa's hands once a
  prompt program puts it on its command line (T-24).
- **G-3 Secrets leave only by an explicit `copy`, to the clipboard, an
  explicit `fill`, to the browser extension, or, for a passkey, the
  assertion of a sign-in.**
  1. A-1 never leaves the process, and only the user's own typing enters
     it: on screen, into the prompt program, or on a terminal the daemon
     itself reads from. It is never in a request, never in a response, and
     never passes through a client: `kpa unlock` passes its terminal and
     sees no more than the answer. The daemon holds A-1 in a zeroizing
     buffer for that one unlock. For a database that sets
     `quick_unlock_ttl` it holds the password beyond it only as ciphertext
     sealed to a Secure Enclave key, which opens for a fingerprint alone
     (G-18).
  2. A-2 is never in a response on the control socket or the agent
     socket, or on the browser socket except a `fill`'s (clause 7) and a
     passkey sign-in's (clause 8), and never in stdout, stderr, a log, an
     error string, an identity comment, a prompt's message or data, the
     tray, a notification, a child's argv or environment — only in the clipboard offer,
     after a `copy` naming that exact field, in the answer to a `fill`
     (clause 7), and, for a passkey's credential id and user handle, in the
     assertion of a sign-in (clause 8).
  3. `copy` itself offers only for a requester on the desktop, while the
     display session is active and unlocked (`docs/headless.md` § 5);
     anything else fails with `no_display` before the clipboard is touched.
     `status` tells a requester whether its own `copy` would pass that
     check (`can_copy`). That is a hint for clients: `copy` runs the check
     again, and nothing rests on the hint.
  4. `list` omits every protected field and Notes rather than de-protecting
     them. `list`'s `fields` array is the one exception: it names which
     fields exist and are copyable, never a value, so a protected field's
     or a protected Notes' *name* still appears there — a name alone
     carries none of A-2, the same way a title's existence isn't A-2
     either.
     An entry's icon is A-3, and it follows the title and URL: an entry
     whose title or URL is protected has no `icon` in `list` and its custom
     icon is not served by `icons`, since a favicon would name the hidden
     site. Entries can be written by other people, so a custom icon is named
     and sent only if it is a PNG, JPEG or GIF by its magic bytes, at most
     64 KiB and 256 by 256 pixels (`src/icons/`): SVG, which is markup, and
     anything else never reaches a client. The checks read headers and bound
     their own walk (a JPEG's in 256 steps, so the check costs a small
     time whatever the image holds, and a lock never waits long behind a
     listing), and nothing is decoded. An `icons` answer holds at most
     4 MiB of base64 in all (a shared icon costs it once per database), so a
     database of many distinct 64 KiB icons, which its file stores compressed,
     can't make the answer many times the file's size; an icon past the
     budget is named in `left_out` instead. The browser socket's `logins`
     and `search` go through the same decision, and the extension's popup
     draws a custom image only from a `data:` URI of one of those three
     types and a strict base64 text, as an `<img>` and never as markup;
     it fetches no favicon of a page.
  5. A TOTP seed never leaves the process: what `copy` offers and `fill`
     answers for `totp` is the code of the moment. "TOTP seed" means the entry's `otp` field or one
     of its `TimeOtp-Secret`, `-Hex`, `-Base32` and `-Base64` fields (KeePass
     2.x's built-in TOTP), the ones kpa generates codes from: `list` never
     names them and `copy` answers `field_empty` for each. A seed stored
     under another name (such as `TOTP Seed`) is an ordinary custom field,
     which `copy` may offer. `databases` hands the seed out only as a
     derive-only value, and the code that makes the code from it (`otp`) is
     the only reader outside tests that the build allows (below).
  6. SSH private keys never leave the process: only signatures do, only on
     the agent socket, only for keys in databases that opt in. `databases`
     hands every attachment out only as a derive-only value, and the code
     that parses a key from one and signs with it (`ssh`) is the only reader
     outside tests that the build allows (below).
  7. `fill`, on the browser socket, answers only the fields its request
     names — the username, the password and the current TOTP code, never
     Notes, another field, an attachment or the TOTP seed — of one entry
     that is offered for the origin the request claims (`docs/browser.md`
     § 4.4): its database is unlocked and serves logins (`serve_logins`
     isn't `false`), and the entry is neither in the recycle bin nor marked
     `BrowserHideEntry`. A fill the request says a search found
     (`from_search`) skips the URL rule and nothing else. A field the entry
     lacks fails the whole fill. It
     answers only a requester on the desktop while the display session is
     active and unlocked, as clause 3 says of `copy`: anything else is
     `no_display`, before anything is listed, a `logins` request included.
     `logins` and `search` answer titles and usernames, each left out when
     protected (A-3), and `has`, which of the three fields an entry has; a
     search also answers the host of one of an entry's URLs, the one that
     matches the page or else the first that isn't protected, and at most
     20 results for a typed query. No other
     response on any socket carries a secret but an assertion's (clause
     8). A `fill`'s answer reaches the extension through the host, which
     writes it to its stdout, the pipe the browser reads, and nowhere else.
  8. A passkey's private key never leaves the process: only an assertion
     does, only on the browser socket, only for a database that opts in
     (G-17). The answer also carries the passkey's credential id and user
     handle, custom field values (A-2) like any other, which go out because
     the site that made the passkey already holds both and expects them
     back in its sign-in, and the page that asked gets them as it would
     from any authenticator. `passkeys` answers neither them nor the key.
     `databases` hands the private key's attribute
     (`KPEX_PASSKEY_PRIVATE_KEY_PEM`) out only as a derive-only value, in
     every database whether it opts in or not, so `list` leaves it out of
     an entry's `fields` and `copy` answers `field_empty`, and the code
     that parses a key and signs with it (`passkeys`) is the only reader
     outside tests that the build allows (below).

  What makes clauses 5, 6 and 8 a rule of the build and not of review: a
  derive-only value is a `Secret`, which is not a reference to its contents
  and has no `Debug`, `Display`, `Serialize` or `Clone`. Its contents come
  out through `Secret::reveal` alone, which `clippy.toml` disallows, so
  `clippy -D warnings`, which CI runs, fails on any call that does not carry
  an `#[allow(clippy::disallowed_methods)]` with a comment saying what it
  derives. Outside tests, those allows are `otp`'s, in `ssh` the one on
  the helper in `ssh::keys` that every read of an attachment goes through, and
  in `passkeys` the one on the helper in `passkeys::find` that every read of a
  passkey's private key goes through.
  `databases` decides only what KeePass's own convention decides
  (the fields keyed `otp`, `TimeOtp-Secret*` and `KPEX_PASSKEY_PRIVATE_KEY_PEM`
  and every attachment are derive-only), and applies
  no rule about what a front end may show.

  **Known gap (keepass 0.18.9).** The `ProtectInMemory="True"` marker is
  part of A-2, but the pinned `keepass` crate cannot see it. Its XML
  string-value deserializer (`src/format/xml_db/entry.rs`, `StringValue`)
  reads only `@Protected`, so a value marked only with `ProtectInMemory`
  becomes an unprotected `Value`, `Value::is_protected()` is false, and
  `list` returns it. The crate's `format` module is `pub(crate)`, so kpa
  cannot reach the decrypted XML to check the attribute itself, and no
  in-repo change can make `list` honour the marker without reimplementing
  the KDBX decryption. The full fix is upstream: `StringValue` must
  deserialize `@ProtectInMemory` into `Value::protected`. Until then, every
  answer that leaves out a protected title, username, URL or site id shows
  such a value instead: `list`, the browser socket's `logins` and `search`
  and the popup that shows them, `kpa pick`'s lines, an SSH key's name
  (identity comments, prompts, `ssh_keys`), the sites, accounts and titles
  `passkeys` answers, a copied or filled entry's title in the log and in its
  notification, an SSH key's name in its notification, and the icon of an entry
  whose title or URL is marked, in `list`, `icons`, `logins` and `search`. Each
  violates G-3 and T-4 as written.
- **G-4 No secret persisted.** kpa itself — the daemon, every CLI process
  and the browser host — never writes A-1 or A-2 to disk or to its own
  stdout/stderr, and prevents its own core dumps (on a Mac, also a debugger's
  attach). The host's stdout is the
  one exception: a `fill`'s answer and a passkey sign-in's assertion cross it
  to the browser (G-3.7, G-3.8).
  1. A-3 reaches stdout only as the answer the CLI was asked for: a
     listing, or the line `kpa pick` prints of the entry it copied from. The
     operation log names the operation, the database and how it ended. Of a
     database it carries an entry's UUID and, for a `copy` or a `fill`, the
     names of the fields and the entry's unprotected title, never the site
     a fill was for. A passkey sign-in that was signed, or was refused,
     is the exception: its line carries the site's id, never the account,
     the entry's title or the credential id. The id is the host the request
     asked to sign in to, not an entry's URL, so the line carries it whether
     or not the passkey's site id is protected: the host is the page's and
     not the entry's. A request kpa hands back to the browser is logged at
     `debug` only, and without the site: the extension sends kpa the passkey
     requests of every site, and the log is no record of them. Of an SSH key, its
     fingerprint and the name config gives it. Nothing else from a database is
     logged, at any level (`docs/design.md` § Secrets), but an entry the
     passkey scan skipped, at `debug`, by its uuid, its database and the
     reason (`docs/browser.md` § 7.6). A signature's line
     also says what it was for and names the hosts its connection is bound
     to, which are not assets (§ 2).
  2. The key cache holds public keys under config database names, none of
     A-1–A-3: no title, no comment, no attachment name. The passkey cache
     (`docs/browser.md` § 7.6) holds, for each passkey kpa can sign with,
     two SHA-256 hashes, of the site's id and of the credential id, under
     the config database name, and nothing else: no site, account, title,
     entry or key. The two caches are the two files kpa creates besides its
     sockets, mode `0600`. What the passkey cache gives a reader of the
     user's uid is a test of a guessed site against a hash, and the number
     of passkeys (T-5).
  3. `kpa pick` writes nothing from a database to a file. Its list reaches
     `fzf` through a pipe, and `fzf` keeps no history of what is typed into
     it, whatever the user's `fzf` options say.
  4. A-1 typed on a terminal is not echoed: the daemon turns echo off for
     the read, and puts it back once the last prompt on that terminal has
     ended (`docs/headless.md` § 4).
  5. Keeping memory out of swap is the host's (ASM-6): kpa does not lock
     its memory.
  6. The browser extension stores no cache and no logins. Its two
     settings, `badge` (whether the user turned the badge on) and
     `passkeys` (whether they turned passkeys on), are booleans in the
     browser's local storage, on disk in the profile. The one other thing
     it keeps, for five minutes and in the browser's session memory, is
     the database name and uuid of an entry picked for a username, none of
     A-1–A-3 (§ 2). The host keeps no file, and the buffer it reads an
     answer into is zeroized after each frame (G-6). While the badge is on,
     and while passkeys are, the browser keeps the registration of the
     scripts in the profile; it names the extension's own files and the
     pages they run on, none of A-1–A-3.
  7. The password a quick unlock keeps (G-18) is never written: the Secure
     Enclave key that seals it is not permanent and is never added to a
     keychain, and the ciphertext is kept in memory only. Nothing of it
     survives a restart of the daemon or a reboot, and nothing seeds it at
     a start: the first unlock of a database after a start asks for the
     password.
  8. A notification carries no database fact that the log line of the same use
     lacks, but the key's name as the confirm prompt shows it, and the
     requester's command name: an SSH signature's key, what it was for and
     the hosts it went to (the prompt's words), a passkey's site id and
     database and never the account, a fill's or a copy's field names, the
     entry's title and the database. Every piece is escaped to one line, and
     on Linux, for a server that reads markup, for markup too. While the
     display session is locked, or kpa can't tell that it isn't, or kpa locks
     because the user may be away (a screen lock, a lock logind is only asked
     for, a suspend, a switch of user, a lost watch), a notification is its
     headline alone: no key, host, title or site. Whether it is is decided as
     the notification is handed to the OS, after any wait on the server or on
     a Mac's permission question. Until the user is known to be back (a locked
     screen that unlocks, a password typed into a prompt on screen, or a
     fingerprint on the quick unlock's sheet), no detail is shown, and when
     kpa locks for one of those causes it takes down every notification it
     posted that is still shown. A notification is never A-1 or A-2.
- **G-5 Bounded exposure time.**
  1. A database locks on screen lock; on suspend, before the machine
     sleeps; when the watch on the display session is lost; after
     `idle_timeout` without activity on it; on explicit request, from the
     control socket or the tray; and when its file is found changed (G-8). On a
     Mac it also locks on a switch to another user, and a screen lock whose
     notification was missed is caught within a second, by the read of the
     session dictionary.
  2. Activity is a successful `list`, `icons` or `ssh_keys` of that database, a
     successful `copy` or `fill` from it, a successful local signature with
     one of its keys, a passkey sign-in with one of its passkeys that the
     user approved on screen and that was signed, and the unlock that
     installed it. Each database has its
     own idle timer, so using one does not keep another unlocked. `status`,
     `lock`, `ssh_pending`, `ssh_approve`, `ssh_grants`, `passkeys`, `logins`,
     `search`, listing identities, a forwarded signature, a passkey
     sign-in that asked nothing, and refused or malformed requests are not
     activity.
  3. Locked means kpa has dropped that database and serves nothing from it
     but its public keys, which the agent lists from the key cache, and
     whether it holds a passkey for a site, which the browser socket reads
     from the passkey cache to offer its unlock. A sealed password may stay,
     and be opened for the TTL (clause 12).
  4. A lock that races an unlock wins.
  5. A lock ends any prompt in flight for its database, on screen or on a
     terminal, and everything its unlock made: clipboard offers, SSH
     approvals and pending requests, the agent's private keys, the
     approvals kept for passkeys under `confirm = "once"`.
  6. A prompt ends `password_prompt_timeout` after it takes the screen (a prompt
     waiting for the screen waits first for those ahead of it, each bounded
     the same way; a confirm prompt, `ssh_agent.confirm_prompt_timeout`, or
     `passkeys.confirm_prompt_timeout` for a passkey's, if that is set), and a
     terminal prompt ends when its requester leaves or the terminal hangs up.
     A screen prompt's program that has printed its answer and closed its
     output but not exited is bound the same way: at the deadline, or on what
     cancels the prompt (a lock, or a requester that leaves where clause 10
     says so), it is ended and its answer is dropped, however late it was
     read, and the next prompt takes its turn.
     On a Mac one wait has no bound: macOS's own question before a program's
     first read of a database in a folder it protects (Documents, Desktop,
     Downloads, iCloud Drive, a cloud provider's folder, an external volume).
     The unlock stays pending until the user answers it, and since macOS ties
     the answer to the program's signature, each update of a build from source
     is asked again.
  7. A copied secret expires after `clipboard_timeout`, and sooner if a
     lock ends the unlock it was read from, even a lock that lands while
     the `copy` is in flight (the copy answers `locked`). On Linux no paste
     asked after the lock is answered with the secret; one whose answer had already begun
     when the lock landed may finish. On a Mac the pasteboard holds the bytes
     and answers a paste itself, so a lock clears it, if kpa's copy is still on
     it, before the lock call returns; a paste made before that got the secret.
     If the main thread can't take the clear within ten seconds, the lock call
     returns with the copy still there, and pastes are answered with it until
     kpa's retries, which go on until the clear has run, succeed.
  8. A pending request expires five minutes after it was last refused, and
     an approval for one signature after `ssh_agent.retry_window`.
  9. A `fill` leaves nothing in kpa to expire: the values are in the answer
     and then in the page's fields, not in kpa. A lock ends the prompt of an
     unlock asked from the extension's popup as it ends any (clause 5).
  10. A confirm prompt, the SSH agent's or a passkey sign-in's, ends when
     its requester leaves, and nothing is signed or remembered for it. A
     password prompt doesn't: it ends only on its database's lock and its
     timeout, because what the user is typing into it is the master password,
     and a requester that could end it would choose where the rest of the
     typing goes. A password typed after the requester left unlocks the
     database, and approves and signs nothing. A requester that left before
     its password prompt was raised raises none. A quick unlock's sheet takes no
     typing, and ends with its requester, and no password prompt follows it.
     A sign-in that asks nothing has no prompt to end, and kpa watches no
     requester for it.
  11. On a Mac a sleep waits for the lock: kpa acknowledges the will-sleep
     message only after every database is locked, so the pasteboard is cleared
     and the agent's keys are gone before the Mac sleeps. macOS holds the sleep
     for up to 30 seconds meanwhile, and kpa never keeps a Mac awake.
  12. The password a quick unlock keeps (G-18) lasts `quick_unlock_ttl`
     from the last unlock with the master password, which a fingerprint does
     not extend. A password typed seals it anew, with no cooldown and no miss
     counted. It is discarded when:

     | Event | Sealed password |
     | --- | --- |
     | The TTL runs out | no longer offered, and dropped at the next recall or unlock of that database |
     | The enrolled fingers change | discarded: the key no longer opens |
     | A restart of the daemon, a reboot | gone: never persisted |
     | A screen lock, a sleep, a lost watch, the idle timeout | kept |
     | `kpa lock`, a tray "Lock" or "Lock all" | discarded |
     | A switch to another user | discarded |
     | The database file changes | kept; discarded if the password no longer opens it |
     | The user cancels the sheet | kept; no sheet for 30 seconds, or until the password is typed |
     | Three sheets that end with a finger that doesn't match | discarded; a match starts the count again, and a Cancel or a lockout keeps it and counts as none, so a lockout can come first |
     | The reader is locked out, absent or unready, or the system closes the sheet | kept; if the system's close ended the key, the next recall finds it invalid and discards |
     | The sheet is ended from outside, by a lock of its database, the prompt timeout or a requester that leaves | discarded: ending the sheet ends its key |
     | Any other error from the sheet or the key | discarded |

     A lock that races a recall or a typed unlock wins: a password sealed by
     an unlock a lock has ended is not kept.
- **G-6 Lock clears what kpa owns.** On lock, every copy of A-2 that kpa
  itself made or controls is zeroized, the agent's private keys and the
  host's buffer for an answer included, and
  so is every field value and attachment of the open database: a protected
  one by its `SecretBox` when it drops, an unprotected one overwritten in
  place before the database is dropped, which every lock, every unlock thrown
  away and every reload does. Old versions of entries are the exception: the
  `keepass` crate gives no mutable access to an entry's history. A-1 is not
  held that long: kpa's copies go once the key is derived or the unlock ends,
  which a lock makes it do. A password a prompt program was handed back and
  whose output it closed is wiped at the deadline or the lock even if the
  program has not exited: the program is ended and its answer dropped. What a request
  carries is request content, not a copy kpa made, even where it equals a
  database value: a passkey request's allow list holds the credential ids the
  site sent, and kpa does not wipe a request's buffers. (Copies inside
  dependencies: NG-4.) The exception is a quick unlock's sealed password
  (G-18), which a lock leaves, and which an explicit lock, a user switch and
  the other events of G-5.12 discard; past the TTL, or once the enrolled
  fingers have changed, it can't be opened and is dropped at the next recall
  or unlock of its database. It is ciphertext, and its plaintext exists only inside a recall, in a zeroizing
  buffer, until the database has been opened with it. On a Mac it also clears the pasteboard, if kpa's copy is
  still on it (G-5.7).
- **G-7 Clipboard hygiene.** Every copy carries the
  `x-kde-passwordManagerHint: secret` tag (on a Mac the concealed and transient
  markers, written for this Mac only, so Universal Clipboard doesn't carry it
  away); expiry never clears a clipboard kpa no longer owns (on a Mac, only a
  pasteboard whose change count is the one kpa's write produced).
- **G-8 Freshness.** kpa never serves data from, or signs with a key of, a
  database whose file has changed since unlock. The file is checked before
  each use, by every request on any socket that reads or asks after the
  database, `status` included, and one that doesn't answer the check in
  time counts as changed.
- **G-9 Untrusted file input is only data.** A crafted `.kdbx` or keyfile
  (ACT-3) cannot corrupt memory, execute code, or affect other databases.
  It may fail to open, but what a file that opens serves is authentic: kpa
  never serves content that was altered without the key. Bytes the format
  authenticates nowhere and kpa serves nothing from, the block that ends
  the payload and whatever follows it, are no part of that.
- **G-10 Entry content is only data.** Entry fields and attachments (ACT-4)
  cannot alter protocol framing on any socket, inject into the CLI's
  terminal output, the extension's popup, an identity comment or a log
  line, reshape the question a prompt asks, or change which entry or field
  a `copy` or a `fill` resolves to. They
  decide which SSH keys exist and what they are called, never their policy
  (G-13), and which passkeys exist and what their accounts are called,
  never their policy (G-17). In `kpa pick`, an entry's text stays inside its own
  line of the list, and the entry and field copied are those of the line the user
  chose. Nor can entry content crash or hang a request or an unlock, or
  make an unlock take memory out of proportion to its file, a compressed
  payload's inflated size, and in a KDBX4 file that of a compressed
  attachment inside it, excepted (T-13). The same holds
  for the text a request carries (a database name, a login's user, a
  signature's namespace, a command name, a page's host, a passkey
  request's site and origin) and for the name a
  host goes by, from a `known_hosts` file or a host certificate. In the
  extension's popup an entry's text is shown as text, never as markup. An
  entry's URLs decide which pages it is offered for (G-16.4) and what
  a search finds, and nothing else: they are parsed, never fetched, and a
  pattern or a value that isn't a URL with a host matches nothing. A search
  shows the host of one, as text, and never finds an entry by what is
  protected.
- **G-11 Robust sockets.** Malformed, oversized, slow, or flooding clients,
  on the control socket, the agent socket or the browser socket, are
  refused without crashing the daemon or starving other clients, except
  that a same-uid client that holds its socket's connection cap holds up that
  socket (NG-7, T-21); and forwarded connections cannot take every slot on the
  agent socket. The native messaging host is bounded the same way: a frame over
  the socket's cap, a frame cut short, no daemon to ask and an answer over what
  a browser takes end in an answer or a clean exit, never a crash or a hang.
  A flood of uses posts at most six notifications a minute to the screen, as
  they are handed to the OS, with one warning a minute in the log for the
  rest, and a notification server that hangs or an absent one delays no
  request: posting runs on a thread of its own.
- **G-12 No prompt where nobody can see it.**
  1. A request from outside the desktop, or one that arrives while the
     screen is known to be locked, never raises a prompt on screen.
  2. `unlock` asks such a request on the terminal it passed instead, and
     answers `no_prompt` if it passed none. A request that asks for the
     terminal gets only the terminal, however the screen stands.
  3. The tray has no requester to place, so a click on its "Unlock" is
     asked on screen only while there is a display session that isn't known
     to be locked, and answers `no_prompt` otherwise.
  4. The same holds for the agent's prompts: a signature that would need
     one for such a request is refused. If what it lacks is an approval, it
     is kept pending for `kpa ssh approve`. The agent socket takes no
     terminal, so a locked database is unlocked with `kpa unlock`.
  5. Prompts take the screen one at a time.
  6. An unlock from the browser extension's popup is asked on screen only,
     for a requester on the desktop while the display session is active
     and unlocked; anything else is `no_display`, and no prompt is raised.
     The gate is read once the unlock has its token, so a screen lock
     between the two either refuses the unlock or cancels its prompt. An
     unknown database, one that opts out of serving logins, one that is
     unlocked already and one whose unlock is under way are answered before
     the gate, as `kpa unlock`'s
     are.
  7. A passkey sign-in asks on screen only, and only for a requester on the
     desktop while the display session is active and unlocked. Anything else
     is `no_display`, answered before anything of any database is read and
     before any prompt, and the extension leaves the request to the
     browser. The unlock a sign-in raises reads the gate once it has its
     token, as clause 6 says of the popup's, so a screen lock between the
     two either refuses the unlock or cancels its prompt. A sign-in that
     asks nothing under the site's `confirm` signs only for such a requester
     too. A request that no passkey answers raises no prompt.
  8. On a Mac, a prompt program or a device check is started only for a
     requester in the login session, the daemon's own audit session, while the
     screen isn't locked and the session is on the console. A session off the
     console counts as locked. macOS itself refuses a device check behind the
     lock screen and outside a login session. A quick unlock's fingerprint
     sheet (G-18) starts only where a prompt program or a device check does.
- **G-13 Signatures need an unlocked database that opts in, and an
  approval when the key's policy asks for one.** An on-demand unlock is a
  prompt the user answers. Database content cannot change a key's policy.
  1. Only keys in a database with `serve_ssh_keys = true` sign, and never
     one that `serve = false` names in the database that would serve it: the
     same key in another database that opts in is that database's to serve.
     RSA keys sign with SHA-2 only.
  2. Nothing signs while its database is locked, and answering the password
     prompt approves nothing.
  3. An approval is the user's `Allow` to the confirm prompt, or an
     `ssh_approve` on the control socket for a request kept pending. It
     covers one key for one destination — the host key the connection is
     bound to, or unbound use — until lock (`confirm = "once"`) or for one
     signature (`"always"`). A host that presents a certificate is the key
     the certificate certifies. The name a host is shown by is no part of
     an approval.
  4. A login signed on a bound connection is for the session that
     connection is bound to, and a hostbound login on it must name that
     connection's destination host key.
  5. On a Mac an approval is the `Allow` of the `confirm_prompt` program, as
     clause 3 says, unless the config sets `device_check = true`, which is off
     by default. With it on, on a Mac with a reader, an approval is a
     fingerprint (or the tap of the user's watch) on the system's sheet, which
     a program can't answer by sending a click (NG-8) and which offers no
     password in its place. A failed or dismissed check, a lock, the prompt's
     timeout and a requester that leaves all end without an approval. Where no
     check can be made (no reader, the lid closed, a reader locked out by too
     many wrong fingers), an approval is whatever the `confirm_prompt` program
     takes (NG-8), and with no program a signature that needs one is refused.
     So someone at an unlocked Mac who fails the sensor until it locks out
     turns the approval into whatever the program takes. kpa doesn't refuse on
     a lockout: that would stop every approval until the user types their login
     password, and a configured program is the user's own choice of another way
     to approve.
- **G-14 Forwarded signatures are confined.**
  1. A connection whose first session-bind claims forwarding is forwarded,
     whether or not that bind verifies or its host key decodes, and no later
     bind makes it local. A claim is a message that decodes as a session-bind
     with `is_forwarding` set, whatever its host key blob holds. A
     forwarded connection whose claim's host key does not decode has no
     forwarding host, and signs nothing.
  2. A key with `forwarded = false` is never listed or used over a
     forwarded connection. The others are listed, by public key and name.
  3. They sign SSH logins only, for a session the destination has bound,
     after an approval for that (key, forwarding session, forwarding host,
     destination), which `confirm = "never"` does not waive. The approval
     lasts until lock, or for one signature under `confirm = "always"`. No
     other forwarding session can use it, and a local approval never covers
     forwarded use.
  4. Nothing sent on the agent socket approves. An approval is the user's
     answer on this machine's screen, or an `ssh_approve` on the control
     socket, which forwarding never reaches.
  5. A forwarded request gets a locked database unlocked only by the user
     answering the password prompt (G-13). Nothing on a forwarded connection
     locks a database or counts as activity (G-5).
- **G-15 The agent never accepts a key or a secret.** Add, remove, `LOCK`
  and `UNLOCK` all fail, and so does every extension but session-bind and
  `query`. No password crosses the agent socket.
- **G-16 The browser extension reaches only the browser socket, and a page
  gets only what the user fills into it and the answer to its own passkey
  request** (`docs/browser.md` § 4, § 5, § 6.5, § 7.3).
  1. What the extension can ask of kpa is what the browser socket speaks:
     the logins that match an origin, a search of the logins by a typed
     query, a fill of one of them, an unlock of a database that serves
     logins and a passkey sign-in, which kpa signs only after the user
     approves it on screen, unless its site's `confirm` says otherwise. A `logins` or `search` answer names an entry's icon
     as `list` does (A-3) and carries the custom images those name, at most
     256 KiB of base64 in all, whatever the entries: an entry whose title or URL
     is protected has no icon there, and an image over the budget is left out,
     never the list. A search answers at most 20 entries, with no title or
     username that is protected, and none of a database that opts out. It can't `list`
     every entry, `copy`, approve an SSH signature, list the passkeys a
     database holds, or reach a database that opts out (or, for a passkey
     sign-in, one that doesn't opt in), even once a page has taken it
     over. It can't open a socket itself, so the socket bounds it.
  2. Nothing of the extension runs in a page until the user opens its popup
     on that tab: it declares no content script, no web-accessible resource
     and no host permission, only `activeTab` for the tab the popup was
     opened on. A page can't start a fill or list logins, and can't tell the
     extension is installed before then. There are two exceptions, each a
     switch the user turns on by allowing the extension to look at every
     `http` and `https` page, which its settings page asks the browser for.
     The badge: the background then registers a content script that reads the
     page for a login form, changes nothing in it, and sends the background
     only that its answer changed. It runs in the top frame, in the
     extension's isolated world, and the background accepts its message from
     that frame alone. A page still can't start a fill or read a login, and
     the count goes to the toolbar icon, never to the page. A badge setting
     that was never stored counts as on, so a user who allows the extension to
     look at every page in the browser's own settings, without opening its
     settings page, has the badge too; the settings page stores both settings
     with each click. Passkeys: the background then registers a page script,
     which runs in the page's own world and replaces the page's call for a
     passkey, and a relay beside it, in the extension's isolated world, in
     every frame of every `https` page and of every `http` page of
     `localhost` and the names under it. The page script holds nothing the
     page doesn't have: the options of the page's own call, and the answer it
     gets. A page can then tell the extension is
     installed, since the call it makes isn't the browser's own, and can
     start a passkey request (clause 5); it still can't start a fill or read
     a login.
  3. A page gets only the values a pick on its own tab fills into it. A
     value goes only into a field the popup showed before the pick, in a
     frame of the origin kpa matched, that passes kpa's visibility check and
     that the user can type into, and the form is never submitted: the
     field written last keeps the focus, for the user's Enter. The check is
     there for an honest page's hidden fields; against a page that hides a
     field on purpose it is a best effort (T-26). The origin is the browser's report of
     the tab's URL, never the page's word. Where the browser names
     documents (Chromium 106 and later, Firefox 153 and later), a tab that
     has moved on to another origin since the logins were listed gets
     nothing written into it (T-26).
  4. An entry is offered, and filled from the page's list, only for the
     pages its URLs name: the
     page's host is the URL's host or a subdomain of it on a label
     boundary, over the same scheme or an upgrade from `http` to `https`,
     on the port the URL names if it names one. A look-alike domain, a
     parent domain and an `http` page of an `https` site get nothing. There
     is no public suffix list: an entry is the user's own statement of
     where it belongs. A fill of an entry the user found by a search
     (`from_search`) is the one exception: it skips this rule and nothing
     else.
  5. With passkeys on, a page gets from kpa only the answer to its own
     passkey request, for its own origin: an assertion (G-17), or the
     browser's own answer. The origin is the browser's report of the
     frame's and the tab's URL, never the page's word. The events between
     the page script and the relay, which the page can see and send, carry
     only what the page has (its challenge, its site's id, the credential
     ids it allows, and the answer), never the origin or an account name. A
     refusal reaches the page as the error WebAuthn gives when the user
     declines. A request kpa hands back (a site it has no passkey for,
     `Use another authenticator`, a dismissed password prompt, a busy tab, a
     kpa that can't be reached) is the browser's own `get`, so the page sees
     what it would without kpa. A page that waits is told nothing unless it
     is signed in to.
  6. A request that says it waits (a conditional `get`) is offered to kpa by
     the relay only once its document is visible and has the focus, and for
     each document only until kpa has answered one, a request that ended
     before an answer leaving the turn to the next. These are a
     convenience, not a boundary: they bind a request that says it waits,
     and a page's own script can ask the button's way at any time, from a
     document nobody sees. What bounds that is G-17.3's approval rule, G-16.7's
     bound and the user's answer (T-23, T-28). Each frame has its own relay and
     so its own turn.
  7. The background takes a passkey request only from this extension's
     relay, in a frame of a tab showing an `http` or `https` page, and only
     while passkeys run. A frame of another origin than the tab's gets
     `site_mismatch`, without kpa being asked. It has one request of a tab
     at kpa at a time, and starts the next no sooner than 500 ms after the
     one before it, so a page can make the extension ask kpa about its own
     origin about twice a second at most.
- **G-17 A passkey signs only for the origin the browser reported, from an
  unlocked database that opts in, under the approval its site's `confirm`
  asks for** (`docs/passkeys.md`, `docs/browser.md` § 7.5, § 8).
  1. Only passkeys in a database with `serve_passkeys = true` sign, and only
     on the browser socket, for a requester on the desktop while the display
     session is active and unlocked (G-12.7). Nothing signs while the
     passkey's database is locked: an on-demand unlock is a prompt the user
     answers, and answering it approves nothing.
  2. A signature is for a passkey whose site id equals, byte for byte, the
     site the request names, and that site is the origin's host or a parent
     domain of it, on a label boundary. The origin is an `https` one, or an
     `http` one on `localhost` or a name under it, of a host that isn't an
     IP address, and a frame's origin is the tab's. It is the browser's report as
     the extension relays it, and kpa checks it again. Anything else is
     `site_mismatch`, and kpa signs nothing. kpa writes the client data it
     signs, and it names the origin it checked, so a site rejects an
     assertion relayed from a page of another origin. There is no public
     suffix list (T-29).
  3. A sign-in is approved as its site's `confirm` says, which config sets
     and database content cannot change. `"always"`, the default, asks on screen
     for each sign-in. `"once"` asks for the first sign-in with a passkey
     after each unlock and not again until the database locks, the approval
     being for that passkey. `"never"` asks nothing. Where there is a
     choice to make, between several accounts or beside a locked database
     that could answer, kpa asks whatever `confirm` says. An approval is the
     user's `Allow`, or an account picked from the choice. A `Deny`, a
     failure to ask, a timeout, any answer but a line kpa offered, and an
     approval that comes after its requester left, sign nothing. On a Mac with
     `device_check = true` a fingerprint on the system's sheet is an `Allow`
     (G-13.5), its `Use another
     authenticator` button is the line of that name, and a choice between
     accounts or locked databases is always the prompt program's.
  4. A sign-in is signed only in the unlock its passkey was found in: a lock
     between the approval, or the decision to ask nothing, and the signature
     refuses it, and a lock ends the database's `"once"` approvals.
  5. A request that says it waits is answered only by the databases that
     have `autofill` on for its site, from the site's own setting or its
     database's, under the same approval rule as clause 3: the page's choice
     of how it asks doesn't weaken it. For a site without `autofill`, kpa
     answers `not_found`.
- **G-18 A quick unlock never skips a fingerprint, and what it unlocks is
  what a password unlocks.** On a Mac, a database that sets
  `quick_unlock_ttl` can be unlocked with a fingerprint instead of the master
  password, for that long after the password last unlocked it.
  1. It is off unless a database sets it, and a config error elsewhere, or
     when the TTL is zero or longer than 30 days. What
     is kept is the master password, never the keyfile and never a derived
     key, sealed to a Secure Enclave key that opens only for a fingerprint
     of the fingers enrolled when it was made (ASM-12). A recall opens the
     database as the typed password would, with the keyfile read from its
     configured path, and so unlocks what the password unlocks and nothing
     more. It is never in a request or a response (G-3.1).
  2. Material comes only from a successful unlock with a typed master
     password in the running process, and none survives a restart or a
     reboot (G-4.7). The first unlock of a database after a start asks for
     the password.
  3. The sheet is offered only where a screen prompt for the unlock would be
     (G-12): for a requester on the desktop, while the display session is
     active and unlocked, and not when the request asks for the terminal. It
     is read once the unlock has its token, takes its turn in the prompt
     queue, and ends with the unlock's token, with `password_prompt_timeout`
     and with a lock of its database. It shows only the fingerprint, with
     Cancel as the one other way out: no password is typed into it.
  4. Cancel, a lockout, an absent reader, a finger that doesn't match, a key
     that no longer opens and any other error of the sheet or the key all fall
     to the password prompt of the same request, so a quick unlock never makes
     an unlock impossible. A cancel starts a 30 second cooldown with no sheet,
     until the password is typed. Three sheets that end with a finger that
     doesn't match discard the password, and so do a key that no longer opens
     and any other error; a match starts the count again, and a Cancel or a
     lockout counts as none.
  5. A password a recall brings out that the database rejects is discarded and
     the password prompt asks.
  6. The TTL is absolute, from the last unlock with the password; a recall
     seals the password to a new key and doesn't move it. Each fingerprint
     opens one recall, since the system's authentication of a key's context is
     reused once given. G-5.12 lists what discards the password.
- **G-19 A use of a secret is noticed.** Each SSH signature, passkey sign-in,
  `fill` and `copy` that succeeds posts one desktop notification, if
  `[notifications] kinds` names its kind, whatever client asked for it. Three
  don't: one the user was just asked about, under `when = "unasked"`; one past
  the cap of G-11 or the queue behind a slow server, or that waited a minute
  to be posted; and one made where
  there is nowhere to post, which logs one warning (T-16).

## 7. Threats

Format: **ID · title** (STRIDE) — actor · boundary · asset → goal.
"Residual" is what remains after the design's response, and points to the
non-goal that accepts it.

**T-1 · Other uid reaches a socket, or answers in its place** (S, I, E) — ACT-1 · TB-1, TB-8, TB-9 · A-1–A-3, A-6 → G-2  
Response: the three sockets live in `$XDG_RUNTIME_DIR/kpa/`, each created under
umask `0177` so it is never connectable by others, mode `0600`; an empty or
relative `$XDG_RUNTIME_DIR` is treated as unset; an existing parent
directory must be owned by the user and not group- or world-writable;
the daemon drops peers whose `SO_PEERCRED` uid differs, and kpa's own
clients check the daemon's uid the same way before sending. On a Mac the
directory is `~/Library/Application Support/kpa/`, made 0700 and checked as
the Linux one is, the uid is `getpeereid`'s, a socket path over the 103 bytes
`bind` takes is refused at start with an error that names it, and no
environment variable names the directory: the daemon runs with launchd's
environment, a browser's host with the browser's and the CLI with a shell's,
and all three have to compute the same path, which they do from `$HOME`
alone. It is not under `$TMPDIR`, where macOS deletes files that go unused
for some days, a socket included; no TCP, no
abstract-namespace socket (those ignore filesystem permissions and mount
namespaces). In scope: a fallback path when `$XDG_RUNTIME_DIR` (on a Mac `$HOME`) is unset,
a pre-existing socket path or directory planted by someone else, a
permission window between bind and chmod, each of these for a
user-supplied `--socket` or `ssh_agent.socket`, and a kpa client talking
to a socket another uid placed on its path. Residual: `ssh` does not check
who answers on the agent socket's path, so there the directory's
permissions are the whole defence (ASM-2).

**T-2 · Network exposure** (I, E) — ACT-2 · TB-8 · all → G-2, G-14  
Response: no listening network socket, and no outbound connection but to the
D-Bus bus addresses in the daemon's environment, which may name a `tcp:`
address. Agent
forwarding is the one path from the network: it is reached only through
the user's own `ssh` client, and G-14 confines it (T-20). The servers that
`ssh` talks to reach kpa the same way, in what a session-bind carries
(T-21). A web page doesn't reach kpa: the extension asks for the tab's
origin as the browser reports it, through native messaging, which the
browser starts and the host relays to a Unix socket, not through a port on
`localhost` (T-26). That is the extension's one connection: it fetches
nothing, and loads nothing from outside its own package. Any other
network-reachable surface is a vulnerability.

**T-3 · kpa modifies the database** (T) — any · TB-1, TB-2, TB-8, TB-9 · A-4 → G-1  
Response: the control protocol and the browser protocol have no write op; the agent answers every
message that adds, removes, locks or unlocks with a failure; the KDBX
library is built without save support; files are opened, read whole, and
closed before the KDF runs. In scope: any write, temp file, lock file,
permission or timestamp change, or long-held fd, next to a database or
keyfile; the key cache or the passkey cache written anywhere but kpa's
own cache directory; a
host manifest written by anything but `kpa browser register`, or outside a
browser's own directory.

**T-4 · Secret leaks through an output channel** (I) — ACT-5 · TB-1, TB-3, TB-5, TB-7, TB-8, TB-9 · A-1, A-2 → G-3  
Response: no `get` op; `list` is an index with protected fields and Notes
omitted, `logins` and `search` indexes of the same kind, and `fill` answers only the
fields its request names (G-3.7); the agent returns signatures, never a key; errors carry codes,
not database content; a prompt's message and data are made of config, entry
metadata, what the request says and the names of its hosts; the prompt
gets its own stderr, never the daemon's; requests are never logged, except
that a database name config doesn't know is logged, escaped, with its
failure; decode errors carry no request content. No request or response
carries
the master password, and the CLI never holds it: the daemon reads it from
the terminal with echo off, into a zeroizing buffer capped at
`MAX_ANSWER_LEN` that never grows. In scope: a protected field, a TOTP
seed or key material in any response (a `fill` answer with a field it
wasn't asked for, a `logins` or `search` answer with a protected title or
username, a `passkeys` answer with a credential id, a user handle or a key),
identity comment, error message,
`Debug`/`Display` output, panic message, log line, prompt message or
data, tray tooltip, notification, line `kpa pick` hands `fzf`, or a child process's
argv/env; the prompt's stdout, stderr, or exit status reaching a response,
an error string, or kpa's own stdout/stderr/log; the master password
echoed to the terminal it is typed on, or reaching a client in any form; a
terminal a request passed reaching a child process.

**T-5 · Secret persisted to disk** (I) — ACT-5, ACT-7 · TB-7 · A-1–A-3 → G-4  
Response: `PR_SET_DUMPABLE=0` before config or unlock, in the daemon and in
every CLI process (on a Mac, a zero `RLIMIT_CORE` and `PT_DENY_ATTACH`); no logging of secrets (T-4); the key cache is written
from public keys alone, and the passkey cache from two hashes of each
passkey; `kpa pick` holds its list in memory and pipes it
to `fzf`, with `fzf`'s history turned off on its command line, which wins
over the user's `fzf` options. Residual: swap and hibernation, which kpa
leaves to the host, and `fs.suid_dumpable=2` root-owned dumps (NG-3). The
rest of the user's `fzf` options apply to `kpa pick`, a key they bind to a
program included (NG-5), and `fzf` may still create the history file they
name, empty. A prompt program is a process of its own, which `exec` makes
dumpable again and which inherits the daemon's core-file limit: one that
crashes while it holds the typed password can leave a core where that
limit allows one (the home-manager unit sets it to zero). The passkey
cache gives a reader of the user's uid a way to test a guessed site against
its hashes, and the number of passkeys: the hash of a site's id is no
secret, since every assertion the site receives carries it, and the
credential id is hashed because clients keep it protected. The same reader
can edit it (T-18). In scope: a core
file of the daemon, a CLI process or the host; any file kpa creates other
than its sockets, the key cache, the passkey cache and the host manifests
`kpa browser register` writes; anything in the key cache beyond public keys, or
in the passkey cache beyond two hashes for each passkey kpa can sign with; a
`kpa pick` whose `fzf` writes a history.

**T-6 · Clipboard read by history managers** (I) — ACT-5 · TB-4 · A-2 → G-7, G-5  
Response: sensitivity tag; kpa owns the offer and drops it at expiry. On a Mac
the copy carries the concealed and transient markers, stays on this Mac, and is
cleared at expiry or lock, and a clear the main thread couldn't take in time
is tried again until it has run.
Residual: any data-control client can read the offer while it lives (on a Mac,
any program of the session can read the pasteboard while kpa's copy is on
it); managers that ignore the tag (NG-5). On a Mac a paste made before a lock
cleared the pasteboard, or before a late clear ran, got the secret, and a daemon that dies leaves its copy
there until the next one starts, which clears a pasteboard that carries its own
marker with the two hiding ones, reading the pasteboard's types and never its
content. A same-uid process that serves a
socket from inside the desktop and names it in the service manager's
environment receives the secret directly, no more than `copy` followed by
`wl-paste` gives it (T-18, NG-1). In scope: a copy without the tag (on a Mac, the markers), an
offer outliving its expiry or the database's lock, the secret lingering
after the offer is dropped, a secret sent to a socket outside the
daemon's runtime directory or served by another uid or from outside the
desktop.

**T-7 · Expiry clobbers the user's own clipboard** (T) — — · TB-4 · A-5 → G-7  
Response: expiry and lock destroy kpa's own source and nothing else; the
compositor clears the selection only if that source still holds it, so a
replaced offer's drop is a no-op. A Mac's pasteboard has no source to destroy:
expiry and lock clear it only while its change count is the one kpa's write
produced, and a copy any program made since raised the count and stays. macOS
has no clear that checks the count itself, so a copy another program makes
between kpa's check and its clear is lost: the one instant of this threat that
remains (A-5).

**T-8 · Lock doesn't happen, or doesn't hold** (E, I) — ACT-7, ACT-5 · TB-6 · A-2, A-3, A-6 → G-5  
Response: logind's session `Lock` signal, and `LockedHint` becoming true
(ASM-7), on the user's graphical session. That session is `User.Display`
on the user object `Manager.GetUser(uid)`, re-read when its
`PropertiesChanged` says it changed. The daemon never resolves its own
session by PID, which fails for a daemon that is in no session. Whenever
the session's `LockedHint` is already true at subscription time, lock
at once. `PrepareForSleep(true)` locks every database, then releases a
`delay` sleep inhibitor. kpa holds that inhibitor while any database is
unlocked, takes it again on each successful unlock and after
`PrepareForSleep(false)`, and does not hold it while sleeping; a lost
subscription ends a sleep whose `PrepareForSleep(false)` it missed. If the
signal subscription drops, every database locks, and the subscription is
retried every 5 s until it is back. A per-database idle timer, reset only by the
activity G-5 names; a per-database lock signal, so a lock beats an
in-flight unlock and ends what that unlock made: its prompt, its
clipboard offers, its approvals and pending requests, the agent's private
keys. Residual: a screen lock is an event, not a state, so a database
unlocked on a terminal while the screen is already locked stays unlocked
until the next trigger; behind a locker that sets `LockedHint` the locked
desk gets nothing from it, neither a `copy` nor a prompt
(`docs/headless.md` § 7), and behind one that only signals `Lock` a `fill`
from the desktop is answered. A local signature is
activity, so automation that keeps signing keeps its database unlocked:
the idle timer catches walking away, not a machine left working
(`docs/ssh-agent.md` § 6.9). A suspend locks what is unlocked when
`PrepareForSleep(true)` arrives. An unlock that completes after it and
before the sleep (within logind's inhibitor delay) is not locked by that
suspend, and the inhibitor is not taken again until
`PrepareForSleep(false)`: such a database stays unlocked through the
sleep, until its idle timer or the next trigger, as one unlocked on a
terminal while the screen is locked does. A quick unlock's sealed password
outlives a screen lock, a sleep and an idle lock on purpose, and goes with an
explicit lock and a user switch (T-30). In scope: a missed or dropped signal
subscription (including after a D-Bus reconnect), and a database unlocked
while there is none that the screen lock still misses once there is one;
subscribing to a session other than the user's graphical one; suspending
before the lock completes, or while a clipboard offer or a private key it
should have ended is still there; an idle timer reset by `status`, `lock`,
a forwarded signature, a refused or malformed request, or anything other
than the activity G-5 names; a database's idle timer reset by activity on
a different database; a request served or a signature made after lock; an
unlock that installs after a lock; a prompt outliving a lock or its
timeout; a clipboard offer, an approval (a passkey's `"once"` included), a
pending request or a private key outliving its database's lock (an offer
outlives it if a paste asked after the lock gets the secret).

On a Mac the triggers are others. The `com.apple.screenIsLocked` notification
locks at once, and the session dictionary, read at start and once a second,
locks too, so a screen lock whose notification was missed is caught within a
second and a daemon restarted behind a locked screen starts marked locked. A
session off the console counts as locked, and the workspace's session-resigned
notification locks every database when the user switches to another account.
IOKit's will-sleep message locks everything and is acknowledged only after
that. Residual: lock detection rests on behaviour Apple doesn't document
(ASM-7). In scope: a screen lock, a user switch or a sleep that locks nothing,
and a will-sleep message acknowledged before the lock completes.

**T-9 · Plaintext survives a lock in kpa-owned memory** (I) — ACT-7 · TB-7 · A-1, A-2 → G-6  
Response: protected values and every kpa-made copy (prompt buffer,
`list` entries, serialized responses, the clipboard's copy, the agent's
private keys) are zeroized on drop, and so is the host's buffer for an
answer, which never grows; the prompt buffer never reallocates;
an attachment is read where it lies, never copied; every field value and
attachment of an open database is wiped in place when the database is
dropped, old versions of entries excepted. In scope: clones,
reallocating buffers, serde or formatting intermediates, convenience
getters that copy a protected value into an unprotected type, kpa's own
use of `keepass` types whose `Clone`, `Debug` or `Serialize` expose
protected values, and a private key or the attachment it came from copied
into a buffer nobody wipes. Residual: the values of old versions of
entries, which stay as they were until the allocator reuses them; what a
request carries, which is request content and not a copy kpa made, even where
it equals a database value (a passkey request's allow list holds the credential
ids the site sent), and whose buffers kpa does not wipe; copies inside
`keepass` and `ssh-key`, and what `keepass` leaves on a thread's stack (NG-4).

**T-10 · Spoofed D-Bus input** (S, D) — ACT-1, ACT-6 · TB-6 · A-2, A-3 → G-5, G-12  
Response: logind's signals are accepted only from the unique name that owns
`org.freedesktop.login1`, resolved when the watch subscribes and re-resolved
on `NameOwnerChanged` (a change is a lost watch, which locks every
database). A signal from any other peer is ignored, so a peer can't unmark a
locked screen, move the watch to another session or stop a later unlock
taking the sleep inhibitor. A flood of signals addressed to kpa's
connection, more than its message queue holds, doesn't suppress a lock
either: a thread that does nothing else reads the connection, so the
watcher's calls to the bus and to logind get their replies however many
signals queue behind them. On the session bus, the tray exports its state
and its menu and nothing else (T-15), and the service manager's answer about
the compositor is a hint, checked before a secret follows it (T-6). In
scope: anything on either bus that can *unlock*, read entry data, or
suppress a lock, including a signal sent directly to kpa's connection by
another peer (match rules don't filter those), and a flood of them, sent
while the watch subscribes or the display session changes; a bus peer
steering a `copy` to a socket T-6's checks should refuse. Out of scope: a
spoofed or bus-reachable lock (NG-7). On a Mac there is no bus, and any process
of the user can post a distributed notification, so `com.apple.screenIsUnlocked`
never reopens a session: kpa reads the session dictionary, which says whether
the session is on the console and unlocked. A forged lock notification only
locks (NG-7). In scope: a notification that stops a lock or marks a locked
screen unlocked.

**T-11 · Crafted `.kdbx` or keyfile** (T, D, E) — ACT-3 · TB-2 · all → G-9  
Response: memory-safe language; parsing in the `keepass` crate; only
KDBX3 and KDBX4 files are read, and every other format `keepass` parses
(KeePass 1.x, whose header authenticates nothing) is refused before the key
is used; a database file is read only if it is a regular file of at most
128 MiB, and a keyfile only if it is one of at most 16 MiB, so a FIFO or a
device can't hold an unlock; a header that asks for more than 2^30 AES
rounds, 1 GiB of Argon2 memory, 256 Argon2 lanes, 32 GiB of Argon2 memory
passes (memory times iterations) or 2^18 Argon2 lane passes (iterations
times lanes) is refused before any key derivation. The last bounds the
threads `keepass` spawns, one per lane for each slice of each iteration,
which cost time however little memory a lane has: its worst case measures
about 40 s of wall time on a 12-core machine, and the memory-pass
ceiling's about 30 s. The settings clients write are far below it: KeePass
defaults to 2 iterations on 2 lanes, another common client to 10 on up to 4,
and a one-second benchmark of 64 MiB on 32 lanes measures about 2000
lane passes. A KDBX 3.1 file whose compressed attachments inflate to more
than 128 MiB in all is refused as too large before `keepass` inflates them
(T-13). In
scope, by severity: memory corruption or code execution; one database's
file affecting another database's state; a tampered file that opens with
altered content (KDBX3's header is authenticated only by `Meta/HeaderHash`,
which `keepass` does not check); a file nobody altered that opens with
other content than it holds; unbounded memory or time from header or
KDF parameters (these are read before any keyed check, so ACT-3 controls
them); hangs or panics.


**T-12 · Stale data after the file changes** (T) — ACT-3 · TB-2 · A-2, A-3, A-6 → G-8  
Response: `(dev, ino, size, mtime, ctime)`, with nanoseconds, recorded by
`fstat` on the fd that was read, before and after the read (a difference
fails the unlock), together with the SHA-256 of the bytes read. Before
serving or signing, the file is checked by `stat` on the path, and if the
tuple matches, read again, the way unlock reads it, and its digest
compared: any difference drops the database and answers `stale`. The
tuple is compared first, so an obvious change costs no read; the digest
exists because ctime does not move on every write: a store through a
shared writable mapping to a page that is already dirty moves neither
mtime nor ctime. The check runs without the core's lock, on a thread per
file, under a 2 s deadline, and a file that has not answered by then
counts as changed: a mount that stops answering cannot hold up a lock. A
check that finds the tuple unchanged costs a read of the whole file
(a few milliseconds for a database of a few MiB and tens of milliseconds at
the 128 MiB limit, from a warm page cache), and a file whose read takes
longer than the deadline is locked on every check. Residual: the check
runs when something asks after the database, not when the file changes,
so a database nobody asks after stays unlocked until another trigger
locks it (G-5). ctime is only as
good as the filesystem's; on coarse-timestamp, FUSE or network mounts the
tuple is best effort, and the digest then carries the check. A chmod, a
link change, or a backup tool that hard-links the file also moves ctime
and causes a spurious `stale`, which fails safe. Not caught: a change
made after the check and before the data is used. A file replaced while
the database is locked is T-17.

**T-13 · Hostile entry content** (T, S, D) — ACT-4 · TB-2, TB-3 · A-2, A-3, A-6 → G-10  
Response: line-delimited JSON is serialized, never concatenated; `copy`
addresses entries by `(db, uuid, field)`; the CLI escapes DEL, C1 controls
and Unicode bidi/format characters before writing to a terminal (JSON
escaping covers only C0). `kpa pick` gives `fzf` one line per entry,
escaped the same way with tab and newline escaped too, and reads the
answer back through an index it put in front of the line, never out of
the text shown. A field's key is entry content too: `copy` offers an entry's
fields under their exact keys, from one list that `list` prints and `copy`
matches a name against exactly (`docs/protocol.md`), so a key crafted to
spell `Password`, `totp` or `title` in another case or another way is a
field of its own and cannot stand in for the real field or intercept a
`copy` meant for it; `totp` is reserved for the code, `Title`, `otp` and
the `TimeOtp-Secret*` seeds are never offered. A
title that names an SSH key is escaped the same way wherever it is shown
(an identity comment, a prompt's message and data, a notification, a listing), with tab
and newline escaped too and a length cap of its own (T-25). An attachment
is entry content too: one that starts like an OpenSSH private key is
parsed, by `ssh-key`, when a database that serves SSH keys unlocks and on
`ssh_keys`; other formats, passphrase-protected keys, old versions of
entries and the recycle bin are left alone. Per-entry agent settings a
KeePass client stores in the database are ignored: policy is config's
(G-13). An entry's seed is entry content too: a code is made from
it only if its period is 1 to 86400 seconds and its number of digits 1 to
10 (1 to 8 for `TimeOtp-Length`, which KeePass 2.x limits to that), and a
field outside those, or a `TimeOtp-*` setting or seed KeePass 2.x would
refuse, answers as one with nothing to copy
(`field_empty`), so the code library is never run on a period of 0 or on a
digit count that overflows it. A passkey is entry content too: its account
name reaches the confirm prompt and `kpa passkeys`, and its site id
reaches `kpa passkeys` and the sign-in's log line (G-4.1). The account's name
and the databases' are escaped and cut to a budget of their own, as an SSH key's
name is, the account's name also quoted in the approval's message with the
`"` and the `\` inside it escaped. A site id is shown whole, since the site
check has proved it is the end of a page's host. The lines of an account
prompt are distinct, so none can equal `Deny`, and the answer is matched
against the lines kpa wrote, never parsed. Each passkey's key is parsed when its
database unlocks, and a crafted one is skipped (G-9). In scope:
terminal escape or control sequences reaching the CLI's terminal output,
an identity comment, a prompt or a notification unescaped, or a title or key
name reaching a notification as markup (`<a href=…>` shown as a link: kpa
escapes `&`, `<` and `>` where the server advertises `body-markup`, and sends
plain text to one that doesn't); a field breaking framing; a
title or UUID collision across databases that makes a `copy` resolve to a
different entry than the one listed; a field's key reaching another
field's `copy` target, or a name `list` shows copying another field; entry
text that adds a line to `kpa pick`'s list, or makes it copy from an entry or field other than
those of the line chosen; entry text that reaches the extension's popup as
markup, or an entry URL that makes a `fill` resolve to another entry than
the one picked; a passkey's account name reaching a prompt or a
listing unescaped, or its site id reaching a listing unescaped, an account
name in the log, or an account line equal to another or to `Deny`; entry content
that panics or hangs a request, an unlock or the key scan, or makes an unlock
take memory out of proportion to its file (an attachment the scan parses, a
passkey's key, a field `copy` computes from); database
content that makes a key forwardable, exempt from approval, or served from a
database that doesn't opt in, and one that exempts a passkey from approval or has
it served from a database that doesn't opt in (G-17). Residual: whoever writes a
shared database's entries decides which keys a database that opts in serves, and
what they are called, so a title can imitate another key's. Config's `name` and
`serve = false` are the user's answer. Likewise they decide which entries the
browser socket offers for a page: an entry planted with a site's URL, or with a
public suffix as its URL, is listed under the title its author chose, and filling
it gives the page its author's values, nothing of the user's (T-27).
Whoever writes the entries of a database that serves passkeys decides in
the same way which accounts a site has in a prompt and what they are
called: an entry planted with a site's id shows up as one more account for
it, under the name its author chose, and the key it holds is its author's.
One planted with the credential id of a passkey in another database can
take that passkey's place in a sign-in, and the site then rejects the
assertion, made with its author's key (T-29). An entry's title can imitate
an entry of another database the same way: in `kpa pick` the database's
name ends each line, and a long enough title pushes it out of view. Another
residual: `keepass` decompresses without a limit, so a compressed database's
inflated size is bounded only by the file ceiling (T-11) times its
compression ratio, about 1000:1 for gzip: a file of a few megabytes can ask
for gigabytes, and an allocation that fails aborts the daemon, which takes
every unlocked database with it. A KDBX 3.1 file's attachments are the
exception to that, which kpa bounds: they sit in the XML, each in a gzip
stream of its own under the payload's, so their ratios would multiply. kpa
reads that XML once before `keepass` parses the file (`verify_kdbx3_header`)
and refuses, as too large, a file whose compressed attachments inflate to more
than 128 MiB in all, counting them as they inflate and holding none of it but
the 32 KiB window of the inflater, which isn't wiped (NG-4). It reads the
`<Binary>` elements the way `keepass` does, so it counts the same ones. An
attachment with `Protected="True"` can't be inflated there, its stream being
enciphered, and is counted at the greatest ratio gzip has (1100 to 1), so a
protected one of more than about 120 KB of gzip is refused though it may
inflate to less. The payload's own layer stays unbounded, and so does a second
one in a KDBX4 file, whose format has no `<Binaries>` in its XML but whose
`keepass` reads one: a file of some tens of kilobytes can ask for gigabytes
there. Bounding it means decrypting the file a second time, a second key
derivation of up to a minute, which kpa doesn't pay.

**T-14 · Socket abuse** (D) — ACT-5 · TB-1, TB-9 · — → G-11  
Response: 64 KiB line cap, 5 s total deadline per request and per
response, bounded concurrent connections, failed spawns drop one
connection. These guard against clients that are slow, stuck or broken. A
same-uid process that means to stop the daemon can kill it outright
(NG-7), so a finding here is Low. The browser socket is served by the same
transport, so the same limits apply to it. The host refuses a frame over
the cap itself, without a connection, and ends when the browser closes its
stdin, in the middle of a frame or not; the socket's decoder and the host's
relay are fuzzed, as `decode_request` is. The agent socket's traffic is
T-21.

**T-15 · Sandboxed process reaches kpa** (E, I) — ACT-6 · TB-1, TB-6, TB-8, TB-9 · A-1–A-3, A-6 → G-2, G-13  
Response: the sockets are filesystem paths, absent from a sandbox unless
granted. The three share `$XDG_RUNTIME_DIR/kpa/` (on a Mac `~/Library/Application Support/kpa/`) unless `ssh_agent.socket`
moves the agent's. A sandbox gets the agent socket alone only through a grant
of that one file, or of a directory that holds only it; a grant of the shared
directory is a grant of the control and browser sockets too, and such a
sandbox is a same-uid client (NG-1). A sandbox granted the agent socket alone
is a local agent client (NG-9): it lists the keys and their names, and gets
signatures under each key's approval policy. There the approval is a gate it
cannot open by itself: it has no control socket, and no way to answer a prompt
unless the compositor gives it one (NG-8). It cannot unlock, list entries, copy
or fill a login. Residual: an approval is per key and destination, not per
client, so what the user approved for themselves serves the sandbox too until
lock. A sandbox with session-bus access can read the tray's state
(config names, lock state, entry counts, the code of the last failed
unlock) and activate tray menu items — lock, quit, or raise a password
prompt (only while a display session exists and isn't known to be locked,
G-12). Of entry content it reads what kpa's notifications say (G-4.8), unless
`[notifications] kinds` is empty (ASM-13). On a Mac the tray is in the daemon's own
process, with no bus to reach it by.

**T-16 · No trace of reads** (R) — ACT-10 · TB-1, TB-6, TB-8, TB-9 · A-2, A-6 → G-19, G-4.8  
Response: each use of a secret on someone's behalf (an SSH signature, a
passkey sign-in, a `fill`, a `copy`) posts a desktop notification, on by
default for all four kinds, so a read the user didn't make is noticed.
A use the user was just asked about, on screen or with Touch ID, doesn't
notify unless `[notifications] when = "always"`: they have noticed it. The
operation log records each after the fact too, and `kpa ssh grants` says how
often each approval was used and when last. Residual: a kind the user turned
off; a use they were asked about, under `when = "unasked"`; a paste of what
`copy` put on the clipboard, which neither the compositor nor the pasteboard
reports to kpa (T-6); a notification the server doesn't show, drops or shows
on a lock screen; one that ACT-10 takes down itself, as any process on the
session bus can (T-31); and a notification that goes unread, which ACT-10 can't
prevent and can use: the cap of six a minute (T-31) means a burst of uses past
it posts nothing. Without a notification server, a bundle on a Mac or a
permission, kpa posts nothing, logs one warning and keeps serving. In scope: a
use of the four kinds that posts nothing though its kind is on and the
cap isn't reached, a notification that names more than G-4.8 allows.

**T-17 · Substituted or rolled-back file** (S, T) — ACT-3 · TB-2 · A-2, A-3, A-6 → —  
Unaddressed: whoever can write the path can replace it, while it is
locked, with any file that opens under the same credentials — an older
copy of the same database, or another database sharing the password — and kpa
serves it under the configured name, its SSH keys included. The format
binds neither version nor identity, so kpa cannot detect it in general;
G-8 covers only a change after unlock. Residual: NG-6.

**T-18 · Short-lived code harvests an unlocked database** (I, E) — ACT-10 · TB-1, TB-8, TB-9 · A-2, A-3, A-6 → G-5  
Accepted risk. Response: time only — a locked database yields nothing but
its public keys and the passkey cache's hashes, and unlocking takes its
credentials: a password only the user can type, a keyfile, or both. Within
`quick_unlock_ttl` of the last unlock with the password, a database that sets
it takes a fingerprint instead (G-18): ACT-10 can raise that sheet as it can
raise the password prompt, and a user who touches the reader for a request they
didn't make opens the database to it. The sheet names the database and what the
unlock is for, and not the program that asked. The daemon
is non-dumpable, so same-uid code cannot attach to it or read its memory: what
ACT-10 gets is what the sockets serve. On a Mac that holds through the
system's rule for a process's task port: a program with no debugging
entitlement gets no other process's task port, its own user's included, and a
debugger gets one only for a process without the hardened runtime, once the user
has authorised developer tools. The Nix package and the release binaries carry
the hardened runtime and no entitlement that loosens it, and a plain `cargo build` doesn't, so a debugger the user
has authorised attaches to that one. Residual: while a database is unlocked,
ACT-10 can `list` and `copy` everything those two serve, and on the browser
socket list the logins of any origin it names, search them and `fill` them (the
username, password and current code of any entry of a database that serves
logins), as it could `copy` them; list the passkeys of an unlocked database
through the control socket's `passkeys`, as it can list every entry's username;
and ask for a passkey sign-in for any origin it claims, which gets what the site's
`confirm` allows: a prompt the user sees by default, and a silent
signature for a `"never"` passkey and for a `"once"` one already approved
(T-29); per-caller authorization is ruled
out for the reasons in NG-1, and a read is a notification only for what T-16
says. It can also sign with any key already approved and any passkey whose
site's `confirm` asks for nothing, and get its
own local requests approved: on screen its request looks like the user's
own, and from outside the desktop it can send `ssh_approve` itself. That
is accepted on the same terms as `copy`, and is less severe, because the
key itself doesn't leave: ACT-10 gets no A-1, TOTP seed, attachment or
private key. A database whose only credential is a keyfile is no harder
for ACT-10 to unlock than to read: it passes a terminal of its own with
the request and answers the prompt with an empty line (T-19), and kpa
reads the keyfile, which ACT-10 could have read too (ASM-1). And the
daemon's protection stops at its own process: a prompt program is
dumpable, so while a prompt is up the password typed into it sits in a
process that same-uid code can read where the host lets it attach (ASM-6,
NG-5). In scope: anything that lets ACT-10 reach data or a signature
while every database is locked, unlock a database that has a password
without the user typing it, or without a fingerprint where G-18 lets one stand
for it, read secrets out of the daemon's memory, or
leave something behind in kpa that outlives it. The key cache is the
user's own file, so ACT-10 can add a key to it: that key is listed while
its database is locked and can raise a password prompt, signs nothing, and
goes when the next unlock rewrites the cache. The passkey cache is the
same: a hash added to it offers the unlock of a database that holds no such
passkey, which is refused once the database is unlocked, and goes the same
way.

**T-19 · Misrouted prompt** (S) — ACT-5, ACT-10 · TB-1, TB-8, TB-9 · A-1, A-6 → G-12  
A prompt raised where nobody can answer it, or answer it unnoticed: on an
unattended desk screen, or on a terminal somewhere other than where the user
expects it. Response: classification errs toward the terminal rather than
the screen (`docs/headless.md` § 3) — the worst a misclassification does is
ask on a terminal instead of on screen, or refuse a signature a prompt
would have allowed, never the other way; an unlock from the extension's
popup, and a passkey sign-in with the unlock it raises, have no terminal to
fall back to, so outside the desktop they are refused with `no_display`
and the browser handles the sign-in; an unanswered prompt times out
(G-5); a lock ends any prompt still open; a terminal prompt ends when its
requester leaves or the terminal hangs up, and `kpa unlock` waits for the
daemon after `^C`, so the terminal is back before the shell has it, unless
another prompt is still up on a terminal of the same device number: the
last one to end puts it back (`docs/headless.md` § 4). On a Mac a received
descriptor is marked close-on-exec right after it arrives, under the lock every
spawn of a prompt program takes too, so no program kpa starts inherits a
requester's terminal in between. A prompt that has
to change a terminal while 64 descriptors are held to put terminals back is
refused as `io`, and the terminal is left as found. For a
forwarded request the requester is the local `ssh`, so what counts is
where that `ssh` runs. Residual: a multiplexer attached over SSH runs in
the desktop's cgroup (on a Mac, the login's audit session), so an unlock or a signature from it still raises a
prompt on the desk's screen, which the remote user can't see, and a `copy`
from it lands on the desk's clipboard — bounded by the timeouts
(`docs/headless.md` § 3). A locker that asks logind to lock but never sets
`LockedHint` locks the databases without marking the screen (ASM-7), so a
later prompt can appear behind it, until its timeout. The classification
says where to ask, not who may ask: same-uid code can move itself into
the desktop's cgroup (on a Mac every process of the user in the login session
is on the desktop already), and gets a prompt on screen for it (NG-7). And a
same-uid client can aim a prompt at any terminal it can open, including
one the user is typing in: the daemon switches its echo off, takes one
line and puts it back once the last prompt on that terminal has ended.
The client learns only whether that line unlocked
the database, never what it was, unless it opened the terminal itself:
then it holds the other end and can type the line too (T-18). That is no
more than a same-uid process can already do to a terminal it can open
(NG-1), and the prompts it can raise are NG-7's. A prompt also goes up on
a display session that is unlocked but not in front, after a switch to
another virtual terminal: to place a prompt kpa reads whether the session
is locked, not whether it is active, and nobody sees that prompt until
the user is back or its timeout ends it. On a Mac a session off the console
counts as locked, so no prompt goes up after a switch to another user. And being on the desktop does
not mean a person asked: a timer unit under the user's service manager is
on the desktop, and its request raises a prompt on screen. In scope: a
prompt on screen for a requester outside the desktop, or while the screen
is known to be locked; a prompt written to a passed descriptor that isn't
a terminal; a terminal left with its echo off once the last prompt on it
has ended.

**T-20 · Forwarded-agent abuse** (S, E) — ACT-11 · TB-8 · A-6, A-3 → G-14  
Response: logins only; an approval scoped to the forwarding session, the
forwarding host and the destination, asked on this machine's screen;
`forwarded = false` per key; no approval path over the agent socket. All
of it rests on the user's `ssh` marking a connection it opens for a
forwarded channel before the remote side can send on it (ASM-8); a first
bind that claims forwarding marks the connection even if it fails to
verify or its host key can't be decoded, and a connection whose forwarding
host's key kpa cannot read signs nothing and lists no key with
`forwarded = false`. The forwarding session is that first bind's session identifier,
so a remote host cannot put its requests under another session's
approval. In scope: signing over a forwarded connection without a
matching approval; forwarded signing of non-login data, of a login for a
session other than the bound one, or with no destination bound; a
session-bind accepted without verification, or a later one that makes a
forwarded connection local; an approval reused across forwarding
sessions, forwarding hosts or destinations, or a local approval covering
forwarded use; a denied key listed or used over a forwarded connection; a
forwarded signature resetting the idle timer; a forwarded host reaching
the control socket, submitting a password, learning whether one is right,
or being typed one. Residual: a forwarded host sees the public keys and names of the
keys allowed on forwarded connections, and a name is its entry's title
unless config gives one. During an approved forwarding session, the remote
host can use the key for that destination, which is inherent to
forwarding. Nothing tells kpa that a forwarding session has ended, so its
approval stays until the database locks, of use to that session's
connections only; `kpa ssh grants` lists it and when it last covered a
signature, and locking the database is the one way to take it back. A
forwarded signature is not activity, so the idle timer runs on under it.
Forwarding that bypasses the OpenSSH client (an `ssh` older than 8.9, a
tool that relays `SSH_AUTH_SOCK` itself) looks local (NG-9).

**T-21 · Malformed agent traffic** (D, T) — ACT-5, ACT-11, ACT-12 · TB-8 · — → G-11  
Response: frames over 256 KiB close the connection, the rest of a frame
must arrive within 5 s, a connection cap of its own with a smaller one
for forwarded connections, at most 16 bindings per connection, at most
4 KiB of a host certificate kept, and fuzzing like `decode_request`. What
requests leave behind is bounded too: 16 pending requests, and 64
forwarded approvals per unlock, the oldest going first. A connection on
the agent socket has no idle or write deadline, by design: a client that
holds a connection, or never reads its answers, keeps a slot until it
leaves (one of the 16 forwarded slots, if it is forwarded). One that leaves
while its request waits behind another prompt for the same database keeps its
slot until that prompt ends. The
connection caps on every socket are global, which NG-7 accepts for
same-uid clients. Parsing and
signature verification are `ssh-key`'s (ASM-5). A session-bind carries
what an SSH server chose (ACT-12), or on a forwarded connection whatever
the forwarding host sends (ACT-11): verifying it runs public-key code on
a key and a signature that peer picked, and naming a host that presented
a certificate verifies the CA's signature on it. In scope: frames,
lengths, key blobs, certificates, session-bind contents and the data to
be signed that crash, hang or grow memory without bound; verification
whose cost the peer's key controls; bindings, approvals or pending
requests a peer can pile up without bound; forwarded connections taking
every slot; one connection starving the others; the `known_hosts` read a
signature on a bound connection causes holding up other clients or a
lock.

**T-22 · Key material in memory** (I) — ACT-7, ACT-11, ACT-12 · TB-7, TB-8 · A-2 → G-6, G-3  
Response: private keys are cached only while their database is unlocked,
and zeroized on lock; the scan at unlock keeps only their public halves. A
passkey's key is parsed for each signature, and for the scan that says
which passkeys kpa can sign with, and zeroized when it is dropped: none is
kept. Private-key operations are constant-time, so a forwarded host, a
server or a site cannot recover a key from signatures or their timing; this
is why kpa needs `rsa` 0.10 or later (`docs/ssh-agent.md` § 6.5). In
scope: a private key, a passkey's included, that outlives its database's
lock; a key recoverable from
signatures, failures or the time either takes. Residual: decoding a key
and signing with it leave bytes of it on the stack of the thread that did
so, which kpa clears after each to a fixed depth (`stack_wipe`: 64 KiB, a
chosen bound, below the caller's frame), so that nothing later run on the
thread moves them into a block it frees; and an RSA key's signature leaves the primes in
`rsa`'s temporaries (NG-4).

**T-23 · Prompts on demand** (S, D) — ACT-6, ACT-10, ACT-11, ACT-12, ACT-13 · TB-5, TB-8, TB-9, TB-10 · A-1, A-6 → G-12, G-13, G-17  
Anything that can reach the agent can raise a password or confirm prompt,
a forwarded host on the desk's screen included, and a server that accepts
every key it is offered makes `ssh` ask for a signature from each. A
request on the browser socket for a site that a database, or the passkey
cache of a locked one, holds a passkey for raises a password or a confirm prompt too: from any process of the user, and from a page of that site
through the extension, a hostile script on it included (T-28).
Response: the prompt names its reason (T-25), and answering the password
prompt approves nothing; backoff after a cancel of an agent prompt (per
database, ended by an unlock); a 30 second cooldown with no fingerprint
sheet after a cancel of one, which leaves the password prompt (G-18.4); one prompt at a time, and one signature at a
time asking about a database, the rest finding what it got; timeouts; no
prompt while the screen is known to be locked or for a requester outside the
desktop. For a passkey sign-in also: a request that no passkey answers raises
no prompt, a passkey whose site's `confirm` asks nothing raises none, a prompt
ends when the page or the browser ends its request, and a password prompt stays
up (G-5.10), and the extension has one request of a tab at kpa at a time, at least 500 ms apart. In scope: a prompt
that approves more than it says; an agent prompt raised during backoff; a second prompt on
screen; a confirm prompt that approves by failing, being killed, timing
out or printing anything but `Allow` (a passkey's: anything but a line kpa
offered); a passkey prompt for a request the gate turned away, or for a
site that no passkey of a database that opts in answers; a passkey prompt
that outlives its requester, or an answer to one that is kept after it left; a
password prompt that its requester can take away. Residual: a `Deny` starts no
backoff, so an agent requester can ask again at once, and a passkey sign-in has
none at all: after a `Deny`, a cancelled or timed-out prompt or a dismissed
password prompt, its next request raises its prompt at once, and neither kind's
cancel holds the other's prompts back. What bounds the asking is the prompt
queue, the socket's connection cap, the prompt's timeout and, through the
extension, one request of a tab at a time, 500 ms apart (T-28). The user is
asked until they stop it. That is a nuisance: NG-7 for same-uid code, and for a
forwarded host it ends with the `ssh -A` session the user gave it. A page of a
site the database has a passkey for can do the same through the extension, until
the user closes the tab or turns passkeys off (NG-10). Passkey autofill makes
it the site's usual behaviour, and is accepted on the same terms (NG-10):
where a site's `autofill` is on, or its database's `autofill_passkeys` is and
the site says nothing, its login page raises the prompt as it loads, unasked,
when the page is in front or when a tab it loaded in the background is
brought to the front, and again at each load after a `Deny`. With
`confirm = "never"`, or `"once"` after an approval in this unlock, opening
the page signs in with no prompt: an assertion for its own site, which its
own script could have asked for the button's way. What bounds a page's
asking is `confirm`, the per-tab bound and the user's answer; the relay's
hold and its turn for each document are conveniences, not boundaries
(G-16.6). Look-alike prompts and answers the user didn't give are NG-8's. Residual: a password prompt that
its requester can't end is still ended by `password_prompt_timeout`, a moment
the requester can work out from when the prompt came up, so the rest of a
password typed that slowly can still go to the window behind (A-1, ACT-11,
ACT-13). Nothing but a longer timeout narrows it.

**T-24 · Prompt message read by another uid** (I) — ACT-1 · TB-3, TB-5 · A-3 → G-2  
A prompt's message names the database and, for the agent's prompts, the
key, the remote user, the destination and the hosts a forwarded request
came through, and, for an unlock from the browser extension, the host of the
page, and, for a passkey sign-in, the site's id and the account's name. The data
handed with it holds the same pieces, with the fingerprints of the key and the
hosts. The key's name is its entry's title unless config gives it one. Response:
kpa hands both to the prompt program in its environment (`KPA_PROMPT_MESSAGE`,
`KPA_PROMPT_DATA`), which other uids cannot read, and never touches its argv.
`kpa pick` hands each of its two `fzf`s their list on a pipe, the entry's title
for the field chooser included, as the first line of its list, and turns
off the preview a user's `fzf` options may name, which would put each line
on a program's command line.
Residual: a prompt program that only takes its text as an argument needs
a wrapper that copies it onto a command line (the commented examples in
`config.example.toml` are such wrappers; the built-in `osascript` dialog on a
Mac isn't, since its script reads the variable), and for as long as such a prompt is up, other uids can
read what the wrapper copied in the process list (NG-5, ASM-6). A `name`
in config keeps the entry's title out of it. In scope: kpa itself putting
a message, its data, or anything from a database, in a child's argv, the
`fzf` of `kpa pick` included; that `fzf` running a preview.

**T-25 · A prompt that misleads** (S) — ACT-4, ACT-10, ACT-11, ACT-12 · TB-3, TB-5, TB-8, TB-9 · A-6 → G-10, G-13, G-17  
An approval is worth what the user was shown: which key, for what, going
where, and for forwarded use through which host. That is the confirm
prompt's message and data, or, for a request kept pending, what
`kpa ssh pending` lists. Response:
- The destination is the host key the connection is bound to. A bind
  proves that its sender saw the signature that key's holder made over the
  session identifier, not that the sender holds the key nor that the session
  is with its holder, so on a forwarded connection a login is signed only as a
  `publickey-hostbound-v00@openssh.com` request whose host key is the
  destination, and on a bound connection a hostbound login must name the
  destination's host key too: a server accepts it only if that is its own
  host key. The forwarding host is the first
  bind's, sent by the local `ssh`. Neither is taken from what the request
  says.
- A host is shown by a name only where the `known_hosts` files vouch for
  one (ASM-3): a plain, unhashed entry for its key, or, for a host that
  presented a certificate, a principal of that certificate, when a CA the
  files trust for that name signed it and it is a host certificate, valid
  now, with no critical options. A key the files revoke has no name. Any
  other host is shown by its fingerprint.
- A host's name is shown in the message the way a user is: only the
  characters of a host name or address as they are, every other one escaped,
  cut to a budget. A hostile name needs a CA the user trusts to have signed
  the principal (ASM-3 trusts a CA line to name hosts under its patterns,
  not the text of the name), or a `known_hosts` entry the user wrote, which
  can't hold whitespace, `*`, `?` or `,`. The data, the tables and the log
  keep the name escaped for a terminal.
- The purpose is read from the data to be signed: a login and its user,
  an `SSHSIG` namespace, or neither.
- Every piece that isn't kpa's own text, a host's name included, is
  escaped and cut to a budget of its own. The key's name and a signature's
  namespace, which a database author or a requester writes freely, are also
  quoted, with the `"` and the `\` inside the quotes escaped, so neither can
  end its quotation or make its closing quote look escaped. A login's user,
  which a requester writes too, is shown bare only if it is made of ASCII
  letters, digits, `.`, `_` and `-`, and every other character of it is
  escaped, so no word break, `@` or punctuation of its own survives. So no
  piece can hide the destination or carry on the sentence (T-13). The
  message and the data are made from the same pieces. `kpa ssh pending`
  shows a request's user and namespace the same way, by the same two
  functions, so a listing can't word a request as the prompt would not.
- A passkey sign-in's prompt shows the site's id, which kpa has checked
  against the origin the browser reported, so it is the host the page is on
  or a parent domain of it, a name of at most 253 bytes made of letters,
  digits, `-`, `_` and `.`, shown whole; and the account's name and the
  databases' names, which a database author and a config write, escaped and cut
  to a budget of their own, the account's name also quoted in the approval's
  message with the `"` and `\` inside it escaped. The lines of an account
  prompt are distinct, so none can equal `Deny`, and the answer is matched
  against the lines kpa wrote, never parsed (T-13).
- On a Mac with a reader and `device_check = true`, the sheet of a device
  check names the program and goes on with the reason, a verb phrase made from
  the same pieces as the message (`"kpa" wants to use key "github" to log in
  to git@github.com`), so what it shows is what the confirm prompt would. Its
  fixed second line tells the user to use Touch ID or to enter a password, and
  the sheet has no password field.

In scope: a prompt or a pending request naming a destination or a
forwarding host the connection isn't bound to; a name the files don't
vouch for (a revoked key; a hashed, wildcard or negated pattern; a
certificate that is expired, isn't a host certificate, wasn't signed by
its CA, or whose CA is revoked or isn't trusted for that name); a purpose
or user other than the one signed; text from a database, a request,
`known_hosts` or a certificate that hides, displaces or continues the
question; data that says something the message doesn't; a signature made
for something other than what the prompt asked about; a passkey prompt
that names a site other than the one signed for, or an account other than
the passkey signed with, or whose account text ends its quotation or
continues the sentence. Residual:
- An unbound connection names no destination, and data that is neither a
  login nor an `SSHSIG` names no purpose, so the prompt can only say that
  much. A host the files don't name in the clear is shown by fingerprint.
- A name is one the files give the key, not the one the user typed: hosts
  that share a key share its first name, and a certificate with several
  principals shows the first one its CA's line matches.
- On a forwarded connection, the hosts after the forwarding host are as
  that host reports them. It can leave a hop out, or add any host it can
  open a session with. The message drops the middle of a long chain,
  which the data keeps. The approval is for the forwarding host and the
  destination, not the path between.
- An approval covers a key and a destination, not a purpose, a user or a
  client: approving one unbound use approves every unbound use of that
  key until lock.
- An account's name is the database author's word (T-13): it can imitate
  another account's, and the prompt shows a passkey's name, not which of
  two entries it is.
- A bind proves that its sender saw the signature the host made over the
  session identifier, not that the sender holds the host key nor that the
  session is with that key's holder, and a plain
  `publickey` login names no host. So same-uid code that binds a key of its
  own to the session of a real connection to another server can have that
  login signed under a prompt, and an approval, that name its own key. That is
  accepted on T-18's terms.

**T-26 · A page reads or steers what the extension fills or sends** (I, S, E) — ACT-13 · TB-10 · A-2, A-3 → G-16
Response: nothing of the extension is in a page until the popup is opened
on its tab: no content script, no web-accessible resource, no host
permission. The exceptions are the badge and passkeys, which the user may
turn on (G-16.2). The badge is a content script that the background
registers then, which reads each page for a login form and changes nothing
in it. A badge setting that was never stored counts as on, so allowing the
extension to look at every page in the browser's own settings turns the badge
on too (G-16.2). Passkeys are a page script in the page's own world, which
replaces the page's call for a passkey, and a relay beside it in the isolated world.
The relay takes a request only from a document the browser's own `get`
would serve (a secure context with an origin of its own, and no window of
another origin above it), passes on the challenge, the credential ids and
the site's id, and takes from kpa's answer the assertion's five values or a
refusal, and nothing else. The extension's other scripts run in an isolated
world, so the page's scripts can't see or call them, or read the values the fill
script is handed before it writes them; setting a field's value there reaches the
browser's own setter, below the one a framework puts on it. What the
extension keeps between popups, an entry's database and uuid for five
minutes, is in the browser's session storage, which no page or content
script reaches. The tab's
origin is read from the browser, never from the page. The fields are
found and shown before the pick, by kind, and a fill writes only into a
field that is still in the page, still passes the visibility check and is
in a document of the matched origin, and never submits (the field written
last keeps the focus, for the user's Enter). Only the top frame
and the frames of its own origin are read. The values go to the document
the logins were listed for: both injections name its `documentId`. Firefox
refuses an injection pinned to a replaced document. Chromium refuses one after
a reload and delivers it to the replacing document after a navigation to
another origin or another page, or after history back and forward. The
extension checks the document the first injection, which carries no values,
landed in, and sends no values unless it is the listed one. Residual: the page can see
the highlight, so it can tell the popup is open on its tab, and it can
remove it; a page can hide a field in ways the check can't tell from an
honest page's styling (a `filter`, a `mask`, a label drawn over it), and
gets the value the user picked for its own origin; with the badge on, it can make the extension ask kpa about its
own origin, at most about twice a second, by adding and removing a login
form, and the answer goes to the icon, never to the page; with passkeys
on, it can tell the extension is installed, since the `get` it calls isn't
the browser's own, it can see the events the page script and the relay
exchange and send its own, which carry only what the page has (its
challenge, its site's id, its credential ids and its answer), never the
origin or an account name, and the relay checks what comes as it checks what
the page script sends, and it can start a passkey request, at most about
twice a second (T-28). What a page does to the built-ins after the page
script ran can break its own sign-in and nothing more: the origin never
travels through the page's world, and what keeps a request from signing
for another document is decided by the relay, the background and kpa. It can
read every field it is given, whichever kpa chose; on Firefox 140 to 152, which
name no document, a check of the page's origin before the write narrows the
window in which a tab moves to another origin without closing it, and what
reaches the other origin is in the extension's isolated world, where the fill
script finds none of its fields and writes nothing. On Chromium, a page that
navigates between the two injections, and can lengthen that time, gets the
values into its document's isolated world, where nothing is written and the
page's scripts cannot read them. What a page does with a value once it is
filled in is NG-5. In scope: a page, frame or script that
learns the extension is installed before the popup is opened, with neither the
badge nor passkeys on, or, with the badge on, from the content script; that
starts a fill or reads a login before a pick; that, with passkeys on, reaches
kpa by anything but a passkey request its own origin could make, makes the
extension send kpa an origin that isn't the browser's report, or reads the
origin or an account name out of the events it can see; that reads values out of
the fill script's world; a value written into a field the popup didn't show, or into
one that `docs/browser.md` § 5.2 says the check refuses, or into a frame of
another origin; a value written into
a document of another origin than the one listed, or, on Firefox 153 and
later, that reaches one; a form that is submitted.

**T-27 · A login is offered to the wrong site** (S, I) — ACT-4, ACT-13 · TB-9, TB-10 · A-2 → G-16, G-3
Response: one matching rule, in kpa and nowhere else. An entry's URLs, from
its `URL` field and the `KP2A_URL*` fields, are parsed (a scheme other
than `http` and `https`, a pattern and a value without a host match
nothing) and compared with the origin the browser reports: the host on a
label boundary, the scheme (an `http` page never takes an `https` URL's
login) and the port. `fill` checks the rule again for the entry it names, unless the request
says a search found it, which skips the URL rule and nothing else.
The popup lists what kpa matched, and kpa's answer names the entry, not the
page. Residual: the origin is the requester's word, so any process of the
user can ask for any (NG-1, T-18); an entry whose URL is a public suffix
matches every site under it, there being no suffix list, and whoever
writes the database can plant one (T-13); content of someone else's on a
subdomain an entry's URL covers gets its values when the user picks it
there (NG-5). In scope: an entry offered for a page its URLs don't name: a
look-alike host, a match across part of a label, an `http` page for an
`https` URL, another port, an IP address matched as a name; an entry in
the recycle bin, marked `BrowserHideEntry` (on it or on a group above it),
or in a database that opts out, offered or filled; a fill that answers for
another entry than the one named, or that skips the check `logins` makes without saying a search found its
entry, or that says so and skips more than the URL rule.

**T-28 · The extension's route to kpa is turned to another use** (E, T) — ACT-5, ACT-6, ACT-10, ACT-13 · TB-9, TB-10 · A-2, A-3, A-6 → G-16, G-2
Response: the extension's only way to kpa is native messaging to
`kpa-browser-host`, which the browser starts only for the extension the
host manifest names and which relays to the browser socket alone, without
reading what it relays. The socket speaks five ops and nothing of
`control`'s. The host takes no arguments and ignores the browser's, since
any process of the user could start it with any. The background answers
the popup only: a message from a tab, or from a page of the extension
other than the popup, is ignored. With the badge on, it also takes the
content script's `refresh-badge`, from the top frame of a tab showing an
`http` or `https` page and while the permissions are held, which carries
nothing the background trusts: the origin comes from the browser. With
passkeys on, it also takes a relay's connection, named for it, from a frame
of a tab showing an `http` or `https` page: the origin comes from the
browser, a frame of another origin than the tab's is answered
`site_mismatch` without kpa being asked, one request of a tab is at kpa at
a time and the next starts no sooner than 500 ms after the last, the
badge's bound, and a request that comes while another is held or at kpa is
the browser's. Residual: a page can call `get` as fast as it likes, and the
extension asks kpa about its own origin at most about twice a second of a
tab, each request answered `not_found` with no prompt unless kpa holds a
passkey for the site, which raises kpa's prompt as T-23 says. The answer for
a site kpa has no passkey for is the browser's own dialog. That is accepted,
as the badge's rate is (T-26). Any process of the user can
speak the socket directly (NG-1, T-18); one that edits the host manifest or
the extension's files is ACT-8 (NG-1). A release package that carried other
code would run with the extension's permissions and reach what the browser
socket serves; that is ASM-10's. In scope: a request the extension
can send, through the host or the background, that reaches `list`, `copy`,
`ssh_approve` or a database that opts out, or a search that answers more
than 20 results, a protected title or username, or the host of a protected
URL that doesn't match the page; the host acting on its
arguments or on what it relays; a web page, a sub-frame or another extension
that makes the background send a request, and a `refresh-badge` that is
accepted while the permissions aren't held; a passkey request taken from a
page, another extension, a page of the extension's own, a tab that doesn't
show an `http` or `https` page, or while passkeys are off; an origin taken
from the page; more than one request of a tab at kpa at once, or two
started within 500 ms; a request from a frame of another origin than the
tab's that reaches kpa.

**T-29 · A passkey signs for the wrong site, or without the approval it needs** (S, E) — ACT-4, ACT-10, ACT-13 · TB-9, TB-10 · A-6 → G-17  
Response: the gate comes first, then the origin, before any passkey is looked
at (G-12.7). The extension takes the frame's origin from the URL the
browser gives for the sender of the relay's connection, and the tab's from
the tab, never from the page, and kpa checks both and the site's id against
each other: the site's id must equal the origin's host or be a parent domain
of it on a label boundary, byte for byte, over `https` or over `http` on a
`localhost` name, not an IP address, in a frame of the tab's own origin.
Anything else is `site_mismatch`, and kpa signs nothing. kpa writes the
client data, which names the origin it checked, so a site rejects an
assertion relayed from a page of another origin. A passkey is a candidate
only if its site id equals the request's, with no subdomain or suffix
matching, in an unlocked database that opts in. How it is approved is
config's: `confirm` per site, a choice always asked, an unlock approving
nothing, database content with no say. The signature is made in the unlock the
passkey was found in, and a request that waits is answered only where
`autofill` is on, under the same `confirm`. There is no public suffix list: a
browser doesn't let a page use a public suffix as its site's id, so no
passkey a browser made has one, and an entry planted with one holds a key
its author made, so signing with it gives nothing away (T-13). In scope: a
signature for a site that isn't the origin's host or a parent domain of it on
a label boundary, for an IP host, for an `http` origin other than a
`localhost` name, for an opaque origin or a frame of another origin than the
tab's; client data that names another origin than the one checked, or another
challenge than the request's; a candidate found by subdomain or suffix
matching, or in a database that doesn't opt in or is locked; a signature
without the approval `confirm` asks for, an approval that outlives its unlock
or covers another passkey than the one it was given for, a signature after a
lock, or one for a request that waits where `autofill` is off; database content
that changes a passkey's policy; an origin taken from the page. Residual: the
origin is the browser's word (ASM-9), and any process of the user can claim
any origin (NG-1, T-18). What a site's setting allows is NG-10's: an override
for a site's id covers a page on any host under it, which may name that id as
its site, so `confirm = "never"` for `github.com` covers a request from
`gist.github.com`; the same credential in two databases is one candidate, from
the first, whose `confirm` decides, and from the other copy while the first is
locked, whose own applies, which can be `"never"` where the first said
`"always"`; and "user verified" is set on every sign-in on the basis of the
unlocked database and the user's approval where `confirm` asks for one, not a
check for each sign-in. A credential id is no secret, since every site that
issued it returns it, so whoever writes a database that serves passkeys can
plant an entry that carries another database's credential id: while the
entry's database is unlocked and earlier in config it replaces that passkey in
a sign-in, and it hides the other database's unlock from the prompt. The
assertion is made with the planted key, which the site rejects, so its author
can make a sign-in fail, and nothing more (T-13).

**T-30 · Quick unlock within the TTL** (E, I) — ACT-7, ACT-10 · TB-1, TB-5, TB-7, TB-8, TB-9 · A-1, A-2, A-6 → G-18, G-4, G-5, G-6  
Someone with the user's Mac in their hands, for the TTL after the user last
typed the master password, can unlock a database that opted in with a finger:
a coerced one, or one lifted from a sleeping or lost-and-found user, which
the idle lock, the screen lock and a sleep don't prevent, since they leave the
sealed password on purpose. Response: it is opt-in for each database and
bounded by `quick_unlock_ttl`; the password is sealed to a Secure Enclave key
that opens only for an enrolled finger, and is invalidated when the enrolled
fingers change (ASM-12); the sheet is raised only where a screen prompt would
be (G-12.8) and shows no password field; an explicit lock, the tray's lock and
a switch to another user discard it; a cancel starts a cooldown, until
the password is typed, and three sheets that end with a finger that doesn't
match discard it; nothing is written to disk
or a keychain, so it does not survive a restart or a reboot, and nothing
seeds it at a start (G-4.7). Residual: within the TTL the finger is the only
barrier to the databases that opted in, and the Secure Enclave and
LocalAuthentication decide whose finger is enough (ASM-12); the master
password that opens the database exists in the daemon's memory as plaintext for
the length of a recall, as it does for a typed unlock. The sheet's text names
the database and what for (T-25), from the same pieces as the password
prompt's question, escaped and cut as it is. What a lock means with a sealed
password still held is stated in G-5.3 and G-5.12 (T-8). In scope: a sealed
password that survives an explicit lock or a user switch, or that opens after
its TTL or for a finger enrolled since it was sealed; one written anywhere; a sheet raised for a requester G-12 turns away;
a recall that doesn't ask for a fingerprint; a sealed password a lock raced
into being; and the TTL moving with a recall. Same-uid code that asks for
unlocks repeatedly is T-23's and NG-1's: one unlock per database, one sheet at
a time, the prompt timeout and the cooldown bound it.

**T-31 · The notification channel is flooded or read** (D, I) — ACT-5, ACT-6, ACT-7, ACT-10 · TB-6 · A-3 → G-4.8, G-11, G-19  
Response: at most six notifications a minute, whatever the uses are; a
notification is plain text, escaped to one line and for markup, with no action
and no image, so it can't carry markup or a button, though a server that makes a bare address
clickable does so with a title that is one; posting runs on a thread
of its own, so a server that hangs delays no request, and a queue of sixteen
posts bounds what waits for one; the cap is applied as a post is handed to the
OS, and a notice that has waited a minute is dropped; the detail is decided at
that moment, and is left out on a locked screen and while the user may be away
(a screen lock, a lock logind is only asked for, a suspend, a user switch, a
lost watch), and those causes take down what is shown. Residual: a same-uid
process that monitors the session bus, or owns `org.freedesktop.Notifications`
before the real server, reads every notification and can close one or post one
in kpa's name (ASM-13, NG-1), as it can watch the clipboard (T-6); a
notification posted just before a lock shows its detail until the take-down
reaches the server; a locker that tells logind nothing (ASM-7) marks nothing,
so a use behind it posts its detail until a lock that kpa sees or an unlock on
screen; on a Mac a forged lock notification (T-10), followed by the read that
finds the screen unlocked, shows the user back; a `Notify` that finds the
server gone between `GetCapabilities` and the call posts nothing, as the call
starts no server; what a server keeps in its history is its own,
though kpa marks each notification `transient` so servers that honour it keep
none. On a Mac the notification center keeps a delivered notification until
the user dismisses it or kpa takes it down at a screen lock, which removes every
notification of kpa's, those of an earlier run too, so what kpa posted
outlives an idle lock, an explicit lock and the daemon until then. A take-down waits behind a
post that the server or center is slow to answer, so a notification shows
until that post returns. In scope: a
notification that reaches the screen past the cap, one that posts the detail
on a locked screen, one that survives the lock that should have taken it
down, a request that waits for a notification to be posted.

## 8. Non-goals

Explicitly not defended. A finding that reduces to one of these is out of
scope, or at most hardening.

- **NG-1 Persistent malicious same-uid code (ACT-8).** It can wait for an
  unlock, connect to any socket, copy or fill any secret, sign with any served
  key and approve its own requests, read the clipboard, read the `.kdbx`,
  log keystrokes, raise a quick unlock's sheet until the user touches it,
  replace a prompt program, `fzf` or the `kpa` binary, and
  edit the config. There is deliberately no per-caller authorization:
  inside the uid boundary it would be theater. This includes "a same-uid
  process can list/copy/fill/sign/lock/unlock", "the sockets have no
  authentication" and "a same-uid process can approve a signature".
  Short-lived code (ACT-10) gets the same access but only while a database
  is unlocked (T-18).
- **NG-2 root, kernel, firmware, hardware (ACT-9)**, including cold-boot and
  DMA attacks on RAM.
- **NG-3 Host configuration (ASM-6).** Swap, hibernation, zram writeback,
  ptrace scope, `suid_dumpable`, unencrypted disks, a process list that
  shows other users' command lines; on a Mac, System Integrity Protection
  turned off, a debugger authorised for the user's processes, FileVault off.
- **NG-4 Plaintext inside dependencies' memory.** `keepass` does not
  zeroize its decrypted payload buffers, KDF intermediates, keyfile
  parser copies, or the buffers in which it decodes a protected value (the
  value as plain bytes, and since 0.18 as base64 too), and keeps the
  unprotected values of an entry's old versions as plain strings, out of
  reach of kpa's wipe; these can survive a lock. So can
  whatever `ssh-key` allocates while it decodes a private
  key or signs with it, whatever `rsa`, `p256` and `ed25519-dalek` allocate
  while they decode a passkey's or sign with it (`rsa` leaves copies of the
  primes it precomputes with, for an SSH key's signatures too), and
  what the `url` crate allocates while it parses an entry's URL for the
  browser socket. A block that the standard library allocates for kpa is
  kpa's (G-6), whatever stack bytes its padding carried: what `keepass` leaves
  on a thread's stack is not wiped, and what the key crates leave on a thread's stack while they decode a key or sign with it is
  cleared by kpa after each (T-22). This covers
  memory hygiene only: parser bugs are in scope (G-9, G-11, ASM-5). A
  finding that kpa could avoid such a copy (a different API, not cloning) is
  hardening.
- **NG-5 What other programs do with data kpa handed them**: the prompt
  programs' memory and command lines, the compositor, clipboard managers
  ignoring the tag, a launcher's display or storage of the `list` index,
  what `fzf` does with `kpa pick`'s list under the user's own options,
  what an SSH client shows of a key's name, what a server does with a
  signature, what a page does with a value filled into it (its scripts read
  every field they are given, and a host an entry's URL covers gets that
  entry's values when the user picks it there, through a flaw in the site or
  content of someone else's on a subdomain), and what the browser keeps of
  what passes through it: the values cross the extension's JavaScript,
  which can't zeroize them, and once a value is in a field the browser may
  offer to save it or keep it in its form history. What the extension
  itself does with a value is kpa's (G-16).
- **NG-6 Offline attacks on the `.kdbx`.** KDF strength, password quality,
  and the format's cryptography are the KeePass ecosystem's concern; kpa
  reads files with whatever parameters the user's client wrote, and cannot
  tell a validly encrypted older or substituted copy from the current one
  (T-17). kpa doesn't slow password guesses down either: whoever can ask
  it can read the file and guess offline.
- **NG-7 Denial of service by anything already at the same uid** — killing
  the daemon, quitting it from the tray, flooding it, holding its
  connections, locking databases, opening prompts.
- **NG-8 Trusted path for the prompts.** kpa cannot prove to the user that
  a prompt is its own, nor to itself that the user gave the answer: a
  compositor client can draw a look-alike, and one the compositor lets
  synthesize input can answer the real one. Prompt authenticity is the
  prompt programs' and the compositor's concern (ASM-3, ASM-4). On a Mac with a
  reader and `device_check = true` an approval is a fingerprint, which a
  program can't give by sending a click, so a look-alike there can mislead but
  never answer; with `device_check` off, the default, and where no check can
  be made (no reader, the lid closed, a reader locked out by too many wrong
  fingers) an approval is whatever the confirm prompt program takes, and the
  rest of this entry applies in full. A quick unlock's sheet (G-18) is the
  system's too: a look-alike can mislead, and no program can answer the real
  one.
- **NG-9 Forwarding kpa cannot see.** kpa knows a connection is forwarded
  only because the user's `ssh` says so (ASM-8). Anything else that relays
  the agent socket — an OpenSSH older than 8.9, another SSH
  implementation, a container or tool handed the socket — is a local
  client: it gets what local use gets, under local approvals, for as long
  as it holds the connection. Deciding what to hand the socket to is the
  user's (`docs/ssh-agent.md` § 8).
- **NG-10 What the user's own passkey settings allow.** `confirm` and
  `autofill` are the user's to set, and kpa does what they say.
  `confirm = "never"` signs with no prompt for whatever asks, and `"once"`
  does after its first approval in an unlock. A site's override covers the
  pages under it, since a page on a subdomain may name its parent domain as
  its site: `confirm = "never"` for `github.com` also covers `gist.github.com`.
  The same credential in two databases is governed by the first database's
  settings, and by the other's while the first is locked. `autofill`, and a
  database's `autofill_passkeys`, make a login page ask or sign in as it
  opens. And "user verified" is set on every sign-in on the basis of the
  unlocked database, with no check of the user for each one (G-17, T-23,
  T-29).

## 9. Triage

Classify each finding into exactly one bucket, citing IDs:

| Bucket | Test | Example |
| --- | --- | --- |
| **Vulnerability** | Breaks a `G-n` via an in-scope `ACT-n` | "Other uid can connect when `$XDG_RUNTIME_DIR` is unset (G-2, ACT-1, T-1)" |
| **Assumption violation** | Only works if an `ASM-n` is false | "If `$XDG_RUNTIME_DIR` is world-writable…" (ASM-2) |
| **Out of scope** | Reduces to an `NG-n` | "Any local process can copy passwords" (NG-1) |
| **Hardening** | No goal broken, but cheaper/safer to change | "kpa clones a value that `keepass` also leaks" (NG-4) |
| **Model gap** | Doesn't fit any entry, or shows an entry is wrong | Propose the new or corrected entry |

A goal can be broken with no attacker, by the user's own use (two prompts
on one terminal). That is a Vulnerability when a threat's In-scope list
names the symptom, triaged by the channel's reader (ACT-5). A finding that
both breaks a goal and shows a model sentence wrong goes in the goal's
bucket, not Model gap: the model correction rides with the fix.

Severity follows the asset and the actor's reach, not CVSS:

- **Critical** — A-1/A-2 to ACT-1/ACT-2, A-1 to a forwarded host or a page
  (ACT-11, ACT-13), or A-2 to a page the user made no
  pick on (ACT-13); a signature for ACT-1 or ACT-2; any write to the database
  (G-1); code execution from a crafted file or from agent traffic (G-9,
  G-11).
- **High** — A-1/A-2 to a passive channel or disk (G-3, G-4); a login
  filled into a page its entry doesn't name other than by the user's pick
  from a search, or a value written into a field of a kind the popup didn't show, or that
  the visibility check should have refused (G-16); a lock that
  doesn't happen, doesn't hold, or comes after the machine sleeps (G-5), a
  signature from a locked database included; a quick unlock that takes no
  fingerprint, opens after its TTL, or opens a password that an event of G-5.12
  discards, or keeps more than the password (G-18); a signature without the approval its key's policy asks for
  (G-13, G-14), or a passkey assertion made without the approval its site's
  `confirm` asks for, or for a site the browser's origin doesn't name
  (G-17): the signature is the harm, as an SSH signature's is, and not the
  credential id and user handle that go out with it; memory corruption from file
  or socket input.
- **Medium** — A-3 across the uid boundary, to a page (ACT-13) or to disk;
  kpa-owned secret copies surviving lock (G-6);
  stale or tampered data served (G-8, G-9);
  entry content breaking out of its field (G-10), a prompt that misstates
  what is being approved included; clipboard missing its tag (G-7).
- **Low** — crash, hang, or resource exhaustion from file or socket input;
  a prompt raised where G-12 forbids one; a prompt that outlives a lock, its
  timeout or its requester (G-5.5, G-5.6), where no secret does; a quick
  unlock that leaves no way to the password prompt (G-18.4); a notification
  that names more of the database than G-4.8 allows (A-2 in one is High, G-3;
  markup unescaped is G-10's), shows its detail on a locked screen or is left
  there by a lock (G-4.8); a use that should have notified and didn't
  (G-19), or a notification past the cap (G-11); anything reachable only by
  ACT-6 that can neither read data nor sign; anything a page (ACT-13) can do to
  the extension that gets it neither data nor a fill (G-16.2, G-16.3), and
  a page learning or asking more than G-16.5 to G-16.7 allow, which is never
  an assertion: one made wrongly is G-17's, at High.

Request content that is no asset (a page's origin, a passkey request's
site and the credential ids on its allow list, a typed search query, a uuid)
gives a finding no severity above Low.

How likely the conditions are does not move the level: a finding that
needs rare ones says so and keeps its severity.

Model gaps are the most useful findings: update this file alongside the fix.
