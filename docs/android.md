# kpa — Android

kpa for Android is an app that reads the same KeePass databases as `kpa serve`,
read-only, and serves them to other apps through Android's own services:
logins through the Autofill service and Credential Manager, and passkey
sign-in through Credential Manager. It is milestone 0.8.0 on the
[roadmap](../ROADMAP.md). It serves what the browser extension serves on
Linux and macOS, by the same rules: logins match as
[`browser.md`](./browser.md) § 4 says, and passkeys are found, chosen and
signed with as [`passkeys.md`](./passkeys.md) says.

**Not built yet.** This doc is the design the implementation follows.
Nothing in the repository implements it, and the other docs don't describe
it. The steps are in [`TODO.md`](../TODO.md).

It keeps the rules kpa keeps on Linux and macOS ([`design.md`](./design.md)
§ Where kpa runs): it writes no database, a database opts in to serving
passkeys, private keys never leave, a question appears only where someone
can see it, a locked database is unlocked on demand, and a lock ends
everything. What changes is the platform. There is no daemon, no socket and
no prompt program, and the system names the app a request is for.

## 1. Overview

One app, one process: a Kotlin layer over kpa's Rust core, which the app
loads as a native library. It has four parts:

| Part | Android component | Does |
| --- | --- | --- |
| The app | an activity | lists the databases, picks their files, unlocks and locks them, turns quick unlock on and off and sets how long it lasts, and lists what each database serves and what it skipped, as `kpa passkeys` does |
| The fill service | an `AutofillService` | offers logins and one-time codes in the forms of other apps and of browsers |
| The credential service | a `CredentialProviderService` | offers passkeys and logins to apps and browsers that ask Credential Manager |
| The request screen | an activity no other app can start | unlocks, lets the user search for an entry, runs the device check (§ 6.3), and returns what a fill or a sign-in needs |

kpa runs on Android 17 (API 37) and later. Android 14 is the first version
that lets an app other than Google's provide passkeys; kpa asks for the
version it is built and tested on, so it carries no code for older ones.

The Android app has no SSH agent (unscheduled on the roadmap), no search
and copy (not planned on the roadmap), no way to create or save anything
(§ 9), and no network access (§ 7).

**Words.** This doc uses [`GLOSSARY.md`](../GLOSSARY.md)'s words, and
Android's for what only a phone has: the **fill service** and the
**credential service** (the parts above), the **request screen**, the
**sign-in sheet** (Credential Manager's list of accounts, which the system
draws), and the **biometric dialog** (Android's `BiometricPrompt`, a
phone's counterpart of the Touch ID sheet, for a finger or a face). On
Android the **requester** is the app a request names (§ 6.1): there is no
connection to it, only the system's request.

## 2. Situations

| # | Situation | Database unlocked | Database locked |
| --- | --- | --- | --- |
| F1 | A login form in an app that an entry names (§ 6.2) | The system's suggestions list the entry; picking one fills the form | One suggestion per locked database, `Unlock personal`; picking it unlocks, then lists |
| F2 | A login form on a page, in a browser on kpa's list (§ 6.1) | The entries that match the page (§ 6.2) | As F1 |
| F3 | A login form nothing matches | One suggestion, `Search kpa`, which opens the request screen on every entry of the unlocked databases that serve logins; the one picked fills the form | As F1 |
| F4 | A one-time code field | The matching entries that hold a TOTP seed; the code is made when the user picks one | As F1 |
| F5 | A form with no login or code field | Nothing | Nothing |
| C1 | A passkey sign-in in a browser on kpa's list | The system's sign-in sheet lists kpa's accounts for the site, beside the phone's other providers. Picking one runs the device check, then signs | The sign-in sheet has `Unlock personal` for a database whose cache of hashes has the site (§ 6.3) |
| C2 | A page that waits for a passkey, in a browser on kpa's list | As C1, for what the browser asks of Credential Manager: nothing is signed before the user picks an account | As C1 |
| C3 | A passkey sign-in in an app that the passkey's entry names (§ 6.3) | As C1 | As C1, for a database whose cache has the site and the app |
| C4 | A passkey sign-in in any other app | kpa offers nothing (§ 6.3) | The same |
| C5 | A sign-in to a site kpa holds no passkey for | kpa offers nothing, and the sign-in sheet lists the other providers | The same: the cache has no hash for it |
| C6 | A password request through Credential Manager | As F1 and F2 | As F1 |
| C7 | A registration, or a save | kpa offers nothing (§ 9) | The same |
| X1 | Android stops kpa's process | Every database is locked; a quick unlock outlasts it (§ 5.2) | — |

## 3. The app and the core

### 3.1 One process, no daemon

The core, `Databases`, lives in the app's process and is created the
first time the process needs it. The services and screens call it
directly: there is no socket and no protocol between them. Four front
ends drive it, each in `kpa-android`'s `src/frontends/`, as the desktop's
are in `kpa`'s:

| Front end | Counterpart on Linux and macOS | Does |
| --- | --- | --- |
| `fill` | `browser`: its logins | the fill service's decisions: the form's fields, the matches, the suggestions, the values of a pick |
| `credentials` | `browser`: its passkeys | the credential service's: the options, the entries, the assertion or password a pick answers with |
| `app` | `tray` | the app's own screen: each database's state, unlock, lock, and turning quick unlock on and off |
| `auto_lock` | `auto_lock` | what locks without a request: the screen turning off, which Kotlin passes on from the system's broadcast, and the idle tick |

Like the desktop's, they don't use each other. `fill`, `credentials` and
`app` each unlock: the four steps of an unlock, the biometric dialog of a
quick unlock and the request screen's question are in `unlock.rs`, below them, as
what the desktop's front ends share is in `ssh/` and `password_unlock/`.

No kpa window needs to be open for a fill or a sign-in. The system binds
the services when a request comes, starting kpa's process if it isn't
running, and draws the suggestions and the sign-in sheet itself. kpa
draws a screen only at the user's pick, and only where the request needs a
question (§ 6.4).

Android stops a background process whenever it needs the memory. For kpa
that is a lock of every database (§ 5.3). No foreground service keeps the
process alive. One would, at the cost of a notification that never goes
away, but the screen turning off locks every database anyway, and quick
unlock makes the next unlock cheap (§ 5.2).

### 3.2 What runs in Rust, and what in Kotlin

Rust holds the databases and makes every decision: which fields a form
has, which entries match, which passkeys answer, whether a requester's page origin
holds, and what a request screen shows. Kotlin turns Android's objects into
plain data for those decisions, turns their answers back into Android's
objects (`FillResponse`, `Dataset`, `CredentialEntry`, the WebAuthn
response), and draws the screens.

The Kotlin layer can't be avoided. Android starts a service or an activity
by its class name, and each part of kpa that serves other apps subclasses a
framework class: `AutofillService`, `CredentialProviderService`, and
`BiometricPrompt.AuthenticationCallback`. JNI lets Rust call Java but not
define a class, so an app written only in Rust could draw its own screens
but could serve nothing to another app.

UniFFI generates the Kotlin side of the Rust API, so the boundary is
written once, as Rust types.

### 3.3 Crates

kpa becomes a Cargo workspace of three crates:

| Crate | Is | Uses |
| --- | --- | --- |
| `kpa-core` | what both apps serve from: `databases`, `otp`, `passkeys`, `logins` and `password_cache` (§ 3.4), and below them `web_origin`, `lock_cause`, `stack_wipe`, `host_name`, `clock`, `cache_file`, `cancel` and `log` | — |
| `kpa` | `kpa serve`, the CLI and `kpa-browser-host`, for Linux and macOS: every other subsystem | `kpa-core` |
| `kpa-android` | a `cdylib`: the Android front ends (§ 3.1), the document source (§ 4.2), and the API UniFFI exports | `kpa-core` |

Each crate is a directory under `crates/`, named as the crate is. The root
`Cargo.toml` is the workspace alone: its members, and the version, edition
and dependencies they share, so the three are released at one version. The
`kpa` prefix keeps each name apart from other crates, Rust's own `core`
among them, and names the library Android loads (`libkpa_android.so`).

The Linux-only and macOS-only crates are target dependencies already
([`portability.md`](./portability.md)), so a build for Android leaves them
out. What one package can't do is keep the daemon out of the app. Its
library holds the sockets, the prompts, the clipboard and the front ends,
most of them seams with no Android side, and an Android build of it would
leave each out with a `#[cfg]` of its own. A crate boundary is the one
dependency rule Cargo enforces, so `kpa-android` can't reach into the
daemon by accident, and `kpa-core` can't reach up into either app. The
subsystem rules of [`module-structure.md`](./module-structure.md) hold
within each crate. The test helpers other subsystems use
(`Databases::for_test`, `databases::testing`, `passkeys::testing`) move
behind a `testing` feature of `kpa-core`, which the other two crates turn
on for their tests. `stack_wipe` moves with `passkeys`, which clears with
it the stack a passkey's key was parsed or signed on (T-22). It clears
64 KiB below the frame that calls it, a small part of the stack of the threads Kotlin
calls the core from, as it is of a desktop thread's.

**Settings, not `config`.** Two subsystems of `kpa-core` read `config`'s
types: `databases` holds each database's `DatabaseConfig` and hands it to
the front ends (`Databases::configs`), and `passkeys` reads a site's
settings and takes its cache's directory from `paths`. `config` and
`paths` stay in `kpa`: they read a TOML file and environment variables the
app doesn't have. `databases` takes a description of its own instead (a
database's name, its source, its keyfile and what it serves, and the one
idle timeout every database's timer runs to), `passkeys` the directory
its cache goes in, and `password_cache` each database's quick-unlock time
(`quick_unlock_ttl`). `kpa` builds
them from the config file, and keeps what only it reads, the SSH key and
passkey site overrides and the notifications, in `config`. The app builds
them from its settings.

**Seams.** `clock` is an OS seam, and Rust names Android an OS of its own
(`target_os = "android"`), not Linux. So `clock` gains an Android side,
`CLOCK_BOOTTIME` as on Linux. `log` becomes a seam: a side for Linux and
macOS that writes to stderr, as it does now, and an Android side that
writes to logcat. Both are picked at compile time, as `portability.md`
picks every OS's code. `password_cache` seals through an `Enclave`: the
Secure Enclave on a Mac (its `macos.rs`), none on Linux, and on Android the
Keystore, which `kpa-android` implements over a callback into Kotlin, as it
does the document source (§ 4.2). The prompt queue, which a Mac's
Touch ID sheet waits its turn in, is `prompt`'s and stays in `kpa`,
handed in by the code that calls `password_cache`.

### 3.4 What the front ends share

The Android front ends serve what the browser front end serves, by the
same rules, and front ends don't use each other. So what they share sits
below them, and goes into `kpa-core`:

- **Login matching**, the `logins` subsystem: the page's origin, an
  entry's URLs, the rule, which entries are offered and their order
  ([`browser.md`](./browser.md) §§ 4.1 to 4.5). It takes an origin, and on
  Android an app's package (§ 6.2), and an open database's entries, and
  returns the matches. It knows nothing of the browser socket's wire types.
  The reading of an origin is `web_origin`, below both `logins` and the
  passkey origin check, so neither of those uses the other.
- **The parts of a passkey sign-in that aren't the browser's**, in
  `passkeys`: the origin against the site's id (`site.rs`), the candidates
  without the `confirm` rule (`candidates.rs`), and the locked databases on
  offer (`locked.rs`).
- **Quick unlock's store**, `password_cache`, with `lock_cause` below it:
  sealing, recalling and forgetting a database's password, its policy (the
  time, the cooldown, the strikes) and the one table of which lock causes
  discard it ([`design.md`](./design.md) § Unlocking, Quick unlock). The
  steps around it stay with each app: on the desktop `password_unlock`,
  which asks through `prompt`; on Android `unlock.rs`, around kpa's own
  screens (§ 5.2).

What stays in `frontends::browser` is the browser's own: its gate, its
prompts and their lines, `confirm` and the grants `"once"` leaves, the
client data kpa writes, and the flow. `passkeys` already knows nothing of
browsers ([`passkeys.md`](./passkeys.md) § 11): it takes a site's id, a
hash and an allow list, and returns an assertion. Notifications stay in
`kpa`: the app posts none (§ 10).

## 4. Database files

### 4.1 Choosing a file

The app adds a database through the system file picker, and keeps a
persistable, read-only grant to the document the user picks. kpa never asks
for write access, so the grant itself can't write the file: read-only
holds below kpa's own code (G-1). Any document provider works, such as the
phone's storage, a sync app's folder, or a cloud drive. The picker returns
its grant to a screen of kpa's, so adding a database is done in the app.

A keyfile is chosen the same way, with a grant of its own. kpa keeps no
copy of it: a keyfile's content is A-1, which kpa never persists (G-4). It
reads the keyfile through its grant at each unlock, quick unlock included
(§ 5.2), so the keyfile must stay where the user picked it.

A grant the provider revokes, or a document it no longer has, fails the
unlock, and the app says which file it can't read and asks for it to be
picked again.

A read waits on the provider, which may fetch the document from the
network: kpa has no network access, but the provider does. An unlock
waits on the request screen, where backing out ends it.

Settings live in the app, not in a TOML file: each database's name,
document, keyfile, and whether it serves logins and passkeys, and the idle
timeout, from 1 second to 7 days. They are kept in the app's private
storage and left out of backups (§ 7). A change to them locks every
database, because the core builds its set of databases from them whole.

### 4.2 Reading, and the freshness guard

The core reads a database through a source. On Linux and macOS the source
is a path. On Android it is a document: `kpa-android` opens it read-only
through the content resolver, and the core reads it whole and closes it
before key derivation, as it does a file. The size ceilings (128 MiB for a
database, 16 MiB for a keyfile) and the key derivation ceilings are the
core's, and hold as they are ([`design.md`](./design.md) § Files and
freshness).

The freshness guard is the desktop's (G-8), with the document's metadata in
place of `stat`. At unlock the core records the size and last-modified time
the provider reports, and a SHA-256 of the bytes. Before each use of an
unlocked database (a listing of suggestions, a fill, a search, a sign-in),
it asks the provider for the two again and, if they match, reads the
document again and compares the digest. Any difference locks the database.
A provider that reports no last-modified time is compared on the size and
the digest. The check runs on a thread, under the desktop's 2 s deadline,
and a provider that doesn't answer in time counts as changed.

So each check reads the document again. For a document on the phone that is
a read of local storage. A provider that fetches the document from the
network for each read makes each check wait on it, and one slower than the
deadline locks the database at every check: such a database is kept in a
sync app's local folder instead.

**The seam.** `databases` defines a `Source` trait with two methods: read
the whole content, under a ceiling, and the current metadata, a value two
of which compare. The core makes the digest from what the first returns.
The file source is in `kpa-core`, over today's reads, with the file's
fingerprint as its metadata. The document source is in `kpa-android`, over
a callback into Kotlin, because the content resolver is reachable only
through the JVM. That makes it a callback that can't be avoided, which is
when a subsystem defines a trait, rather than an OS switch inside
`kpa-core`. The trait names bytes and a value to compare, never a URI or a
descriptor type.

## 5. Unlocking and locking

### 5.1 The unlock

The app or the request screen asks for the master password on a screen of
kpa's own, after the biometric dialog where the database has a quick unlock
(§ 5.2). The window is secure, so it can't be captured and shows blank
among recent apps. The field uses the password keyboard, with the
keyboard's personalized learning off, and is excluded from autofill, so no
other autofill service sees it. The keyfile is read through its grant.

The password goes to Rust a byte at a time, into a zeroizing buffer Rust
holds for the unlock (G-3.1), so no buffer of the bridge between Kotlin
and Rust keeps a copy; kpa wipes its own Kotlin arrays once they are
handed over. On the way it passes through the UI toolkit's own strings,
the field's text among them, which kpa can't zeroize (§ 10).

**Unlock on demand** is a fill or a sign-in whose user picked `Unlock
<database>`. It follows the four steps every front end follows
([`design.md`](./design.md) § Unlocking): take the database's unlock and
its token, read the gate, ask, finish, then go on with the request. The
browser socket's gate, a requester on the desktop while the display
session is active and unlocked, has a phone's counterpart: the request
screen opens only from the user's pick on an unlocked phone (§ 6.4), and
the screen turning off locks every database, which cancels the unlock's
token and closes the screen. It says what the unlock is for, as the
desktop's question does: `Unlock database personal to sign in to
github.com?`.

### 5.2 Quick unlock

Quick unlock is the desktop's ([`design.md`](./design.md) § Unlocking,
Quick unlock), with the phone's secure hardware in place of a Mac's Secure
Enclave. In the app, the user turns it on for a database and picks how long
it lasts: 3 days unless they pick another time, and at most 30 days, the
desktop's limit on `quick_unlock_ttl`. Within that time of the last unlock
with the master password, a strong biometric unlocks the database.

- **What is kept.** After each unlock with a typed password, kpa seals the
  password: a new AES-GCM key encrypts it, and the public half of the
  database's key pair in Android Keystore, made when quick unlock is turned
  on, wraps that key (RSA-OAEP).
  Sealing asks nothing, as a Mac's doesn't. The private half is in
  StrongBox where the phone has it, and in its trusted execution
  environment otherwise. It never leaves that hardware, opens only after a
  strong biometric check, once per use, and is invalidated when a
  finger or face is enrolled or the screen lock is removed. kpa keeps
  the master password, never the keyfile or a key derived from it, as the
  desktop does: the unlock still runs the database's KDF and reads the
  keyfile through its grant, and a password, keyfile or KDF changed in
  another client makes the recall fail.
- **Where it is kept.** The sealed password, the time of the unlock that
  sealed it and the boot it was sealed in (the boot count Android reports)
  go to the app's private storage, out of backups. Unlike the desktop's,
  which is in memory only (G-4.7), it outlasts the process: Android ends
  kpa's process whenever it is out of sight, and a sealed password held in
  memory alone would rarely be there for the next unlock. It doesn't
  outlast a reboot. kpa deletes a record from an earlier boot unread, so
  the first unlock after a reboot asks for the password, as the first after
  a restart of `kpa serve` does.
- **The recall.** The app and the request screen show the biometric
  dialog before the password field, as the desktop's `password_unlock`
  shows its Touch ID sheet before the password prompt. The dialog is bound
  to the private key, with Cancel the one other way out. The password it
  opens goes to Rust as a typed one does. The dialog doesn't end on a
  finger or face that doesn't match: it asks again, until Android locks
  the sensor out.
- **The policy** is the desktop's, in `kpa-core`'s `password_cache`, and
  `enclave.rs` maps each way the dialog ends onto it. The time runs from
  the last unlock with the password, which seals the password anew, and a
  recall doesn't move it. Cancel falls to the password field and starts a
  30 second cooldown with no biometric dialog, which a typed password
  ends. A lockout, no strong biometric enrolled, or the system ending the
  dialog falls to the password field too, and keeps the password. A key
  Android invalidated, a password the database rejects, and any other
  error of the dialog or the key discard it, after which the password field
  asks. A lock of the database while the dialog is up discards it too, and
  ends the request, as the desktop's policy rules, although here the key
  outlasts the dialog. The desktop's count of Touch ID sheets that end with
  a finger that doesn't match, three of which discard, never moves:
  Android's dialog doesn't end that way, and its lockout, which counts as none, bounds the
  tries in its place.

What happens to the sealed password is G-5.12's table, with the phone's
events, decided by the cause each lock names (§ 5.3):

| Event | Sealed password |
| --- | --- |
| The time runs out | no longer offered, and deleted at the next unlock of that database |
| A finger or face enrolled, the screen lock removed | discarded: Android invalidates the key |
| The process ending | kept |
| A reboot | discarded |
| The screen turning off, the idle timeout, with no biometric dialog up | kept |
| A lock of the database while its biometric dialog is up | discarded |
| The app's Lock, for one database or all | discarded |
| The database file changes | kept; discarded if the password no longer opens it |
| The user cancels the biometric dialog | kept; no dialog for 30 seconds, or until the password is typed |
| A finger or face that doesn't match | kept: the dialog asks again |
| A lockout, no strong biometric enrolled, the system ending the dialog | kept |
| Any other error of the dialog or the key | discarded |
| Quick unlock turned off for the database | discarded |

This is the one way A-1 is persisted on Android (G-4): sealed to a key
that never leaves the phone's secure hardware, opened only with a strong
biometric each time, and only until the time runs out or the phone
restarts.

### 5.3 What locks a database

Every lock names its cause (`lock_cause`), as on the desktop, and the
cause decides what becomes of a quick unlock's sealed password (§ 5.2).

- **The screen turning off** locks every database (`auto_lock`,
  `ScreenLock`). It is the phone's counterpart of the desktop's screen lock
  (G-5.1).
- **Idle**: each database after the idle timeout, 30 minutes by default,
  without activity on it. A fill counts as activity once answered, and a
  passkey sign-in once signed, since every one is the user's pick. So does
  an unlock. A listing of suggestions doesn't, as a `logins` request
  doesn't on the desktop ([`browser.md`](./browser.md) § 5.7). `auto_lock`
  runs the desktop's idle tick on a thread (`Idle`). Android freezes a process it
  has cached, and the tick with it, so each front end also has the core
  lock the databases past their timeout before it reads one, on the clock
  that counts sleep.
- **The file changing** (§ 4.2, `FileChanged`).
- **The app's Lock button**, for one database or all (`app`,
  `UserRequest`).
- **The process ending.** Android stops it at will. It names no cause, since
  nothing runs to name one: the memory goes back to the kernel without kpa
  zeroizing it (§ 10), and a quick unlock's sealed password stays in
  storage (§ 5.2).

A lock closes a request screen open for that database, and a fill or a
sign-in picked before the lock fails.

## 6. Requests

### 6.1 Who is asking

The system names the app each request is for. For a fill, it is the
package of the activity whose form is being filled. For Credential
Manager, it is the requester's package and signing certificates.

**Browsers.** kpa ships the list of browsers Google publishes for
credential providers: each browser's package and its signing certificates.
A browser on that list is trusted for the web origin it names, as the
desktop trusts the browser with the tab's URL (ASM-9). That is Credential
Manager's origin, and in a fill request the page's scheme and domain
(`webScheme`, `webDomain`), with no port. Any other app is only its package
name, and for Credential Manager its signing certificates, and a web
domain in its form is ignored. An app writes its own view structure, so
any app can put any domain in a fill request; only a listed browser's word
for it means anything.

**Apps.** The system reports the package of the app that asks; the app
doesn't write it. Android lets only one installed app hold a package name,
and installs an update to it only if it is signed with the same
certificate, so no app can pass for another app that is installed. But a
package name belongs to no one: anyone can build an app under any name,
signed with a key of their own, and Android installs it wherever no app
holds that name yet. A signing certificate can't be copied that way: it
takes the author's private key. The list is updated with each kpa
release, and a browser missing from it is treated as an app.

kpa declares the listed browsers in its manifest's `<queries>`, so it can
read their signing certificates. It never asks to see every installed app.

### 6.2 Logins: the fill service

On a fill request, Kotlin flattens the form into plain data: each fillable
field's autofill id, autofill hints, input type and HTML attributes, plus
the page's scheme and domain and the app's package. Rust decides which
fields hold the username, the password and a one-time code, trying hints
first, then the input type, then the HTML attributes. A form with none of
them gets no answer, and the system shows nothing.

**Which entries match** depends on the requester:

- **A listed browser**: the entries [`browser.md`](./browser.md) § 4.3's
  rule matches to the page's scheme and host. Android reports no port, so
  an entry URL that names one matches no page here; `Search kpa` finds it.
- **Any other app**: the entries that name its package, through an
  `androidapp://<package>` URL among the entry's URLs (`URL` and the
  `KP2A_URL` fields, [`browser.md`](./browser.md) § 4.2), the form
  Keepass2Android writes, or an `AndroidApp` or `AndroidApp_<n>` field, the
  form KeePassDX writes. The browser extension ignores both.

Which entries are offered, and in what order, is
[`browser.md`](./browser.md) §§ 4.4 and 4.5's: from a database that serves
logins (on unless its settings turn it off), not in the recycle bin, not
hidden from browsers (`BrowserHideEntry`), and with a username, a password
or a TOTP seed. Only passkeys need a database to opt in.

**What the response holds.** Each matching entry is one suggestion, in the
system's dropdown and among the keyboard's inline suggestions. It shows
the entry's title and username, escaped and length-capped like any entry
content (G-10). A suggestion holds no secret. It carries an authentication
intent: picking it opens the request screen, which answers with the values
at once and shows nothing. So the password, and a TOTP code made at that
moment, reach the system only for the entry the user picked.

After the matches come one `Unlock <database>` suggestion per locked
database that serves logins, and last, `Search kpa`, which opens the
request screen on every entry of the unlocked databases that serve logins.
The entry the user picks there fills the form, skipping the match rule and
nothing else, as a pick from the popup's search does on the desktop
([`browser.md`](./browser.md) § 5.5).

A fill is logged as on the desktop ([`browser.md`](./browser.md) § 5.7):
the fields, the entry's title and the database, never the page or the app,
which would put the entry's URL in the log.

The fill service never asks to save a login (§ 9).

### 6.3 Passkeys and logins: the credential service

Credential Manager asks in two phases. kpa answers the first without any
screen, and the user's pick starts the second.

**First phase.** For each option in the request:

- **A passkey**: the request's JSON names the site's id and may list the
  credential ids the site accepts. The candidates and the locked databases
  on offer are [`passkeys.md`](./passkeys.md) § 5.2's, from the code § 3.4
  moves into `passkeys`: one entry per candidate account, at most 20, named
  by the account and its database, and one `Unlock <database>` action per
  locked database whose cache of hashes has the site. Which passkeys count
  depends on the requester:
  - **A listed browser**: its origin is checked against the site's id by
    [`passkeys.md`](./passkeys.md) § 6.4's rules, and one that fails gets
    nothing.
  - **Any other app**: only the passkeys whose entry names the app's
    package, in the forms § 6.2 reads for logins: an
    `androidapp://<package>` URL, or an `AndroidApp` field. The entry is
    the user's word that the app belongs to the site, where other
    providers read the site's `/.well-known/assetlinks.json`, which kpa
    has no network access for (§ 7). For a locked database, the cache of
    hashes holds, beside each passkey's two hashes, a hash of each package
    its entry names, so its `Unlock <database>` is offered only to an app
    one of them names.
- **A password**: the entries that match the requester by § 6.2's rules, and
  one `Unlock <database>` action per locked database that serves logins.

A request kpa has nothing for gets an empty answer, and the sign-in sheet
lists the phone's other providers alone. As on the desktop, a site kpa
holds no passkey for sees no kpa.

**Second phase.** The pick opens the request screen with what was picked.
It reads the request again, checks the requester and the origin again, and
checks that the database is still in the unlock the entry came from. Then:

- **A passkey sign-in** runs the device check, then answers with the
  assertion the `passkeys` subsystem makes ([`passkeys.md`](./passkeys.md)
  § 5.4). A listed browser sends the hash of the client data it wrote, with
  the page's origin in it, and kpa signs over that hash: the browser
  writes the client data, for every provider. For any other app kpa writes
  it, as on the desktop, and its origin is the app's:
  `android:apk-key-hash:` and the SHA-256 of the signing certificate the
  system reports, in base64url. A site that serves an Android app accepts
  the hashes of its own app's certificates and no other, so an app of
  another author under the same package name gets an assertion its site
  rejects.
- **A password** answers with the username and password, with no check.

**The device check** is a `BiometricPrompt` that takes a strong biometric
or the phone's screen lock, the counterpart of a Mac's Touch ID approval
with `device_check = true` ([`portability.md`](./portability.md) § Seams,
Prompts). Unlike a Mac's, it
takes the screen lock in place of a biometric, which the system draws as it
draws the biometric dialog, so a phone without a biometric still signs in.
Every passkey sign-in asks it, after the pick, unless the same request's
unlock has just asked (a quick unlock, or the master password). So the
"user verified" flag rests on a check made for that sign-in, not only on
the unlocked database as on the desktop.

On a Mac the check is opt-in, and an approval is otherwise the
`confirm_prompt` program's `Allow`, a question of its own. Android has no
prompt program: without the check, a sign-in would ask nothing beyond the
pick in the sign-in sheet. Google Password Manager checks the screen lock
for each passkey sign-in, and kpa checks as much, so the check has no
setting.

There is no `confirm` setting on Android, and no `autofill` one. The pick
in the sign-in sheet is the approval, and nothing can skip the check. A
page that waits for a passkey gets kpa's accounts only where the system
shows them, and nothing is signed until the user picks one, which is what
the desktop's `autofill` guards. Nor is there a `Use another
authenticator`: the sign-in sheet lists the phone's other providers
beside kpa.

**Apps get only the passkeys that name them.** Android leaves it to the
provider to check that an app may use a site's passkeys. Without that
check, any app could ask for a sign-in to any site, and the user's pick of
an account in the sign-in sheet would sign it in to that account. An app that no
entry names gets nothing from kpa, and the phone's other providers answer
it.

### 6.4 The request screen

The request screen is an activity that isn't exported. Only the pending
intents kpa hands the system can start it, so no app can open it directly.
Its window is secure.

It shows only what a request needs: an unlock (a quick unlock's
biometric dialog, or the password), the search list, or the device check. A pick that needs no question is answered without drawing
anything. It ends when its database locks or when the user backs out, and
the request then fails. kpa ends it for nothing else: it has no connection
to the app that asked, only the system's request, and watches no
requester. So kpa never takes a password field from the user as they type,
as on the desktop, where a password prompt outlives a requester that leaves
(G-5.10).

It opens only from the user's pick in the system's own UI, on an unlocked
phone. Nothing in kpa opens a screen by itself (G-12).

## 7. Permissions, backups and the network

- **Permissions.** Each service requires its binding permission
  (`BIND_AUTOFILL_SERVICE`, `BIND_CREDENTIAL_PROVIDER_SERVICE`), which only
  the system holds, so only the system can bind them. The app asks for
  `USE_BIOMETRIC` and nothing else: no `INTERNET`, no storage permission,
  and no permission to see every installed app.
- **Backups.** Backup is off, and the data extraction rules exclude
  everything: the settings, the quick-unlock ciphertext and the cache of
  hashes, which is in the app's no-backup directory.
- **No network.** kpa has no network surface on Android either (ACT-2). It
  costs two things: an app gets a passkey only where its entry names it,
  in place of the site's own list of its apps (§ 6.3), and the list of
  browsers is updated only by updating kpa.

## 8. Build and release

- **The app** is a Gradle project under `android/`: Kotlin, Jetpack
  Compose, `androidx.credentials` and `androidx.biometric`.
- **The library.** `cargo-ndk` builds `kpa-android` for `arm64-v8a`, which
  phones and the emulator on Apple silicon run, and for `x86_64`, which the
  emulator on CI's Linux runners runs. Gradle packs the libraries, and the
  UniFFI bindings are generated during the build.
- **Three builds**, each its own Gradle variant:

  | Build | For | Debuggable | Application id | Signed with |
  | --- | --- | --- | --- | --- |
  | debug | the emulator, with the test databases | yes | the release's, with `.debug` | the SDK's debug key |
  | dev | a developer's own phone, with their own databases | no | the release's, with `.dev`, shown as `kpa dev` | a dev key made once on the developer's machine and kept outside the repository |
  | release | everyone | no | `fr.gnab.kpa`, the identifier of the Mac's app bundle and of the Linux desktop entry | kpa's release key, in CI |

  Only the debug build accepts a test list of browsers (§ 11). The dev
  build is the release's code and rules under its own id, so it sits beside
  a released kpa with its own settings, grants and quick unlock, and each
  install of it updates the last one. It isn't debuggable, so neither
  `adb` nor another app can read its memory or its storage.
- **No network, checked.** CI fails the build if the merged manifest of any
  build asks for a permission beyond `USE_BIOMETRIC`, `INTERNET` above all
  (§ 7).
- **CI.** A job builds the three and runs the emulator tests (§ 11) on the
  oldest Android kpa supports and on the one it targets: API 37 for both,
  so one run. Like the other slow jobs, it runs only for a change to what
  it builds from.
  Like every job, it can only read the repository, keeps no token after
  the checkout, and uses actions pinned to a commit.
- **The release.** A job of the release workflow builds the APK and signs
  it with kpa's release key, the one repository secret it is given, and hands it over
  as a workflow artifact. It can only read the repository, as the jobs
  that build the Linux and macOS binaries and the extension's packages
  can. The `publish` job, which builds nothing, attaches it to the GitHub
  release beside them, so the app's version is kpa's. It is not in Google
  Play.
- **The dev shell.** `nix develop .#android`, kept apart from the default
  shell as `.#fuzz` is: Rust with the Android targets and `cargo-ndk`,
  JDK 17 and Gradle, and from nixpkgs' `androidenv` the SDK, the NDK, the
  platform tools, the emulator, and a Google Play image (so Chrome is on
  it) for each API level CI tests. The flake accepts the SDK's licence for
  that shell only.
- **`android/dev`**, the script a developer runs in that shell:
  - `emulator` starts the emulator, with a window or headless;
  - `install` builds the debug app and the test apps, installs them,
    copies the test databases onto the emulator, and makes kpa its
    autofill service and a credential provider;
  - `test` runs the instrumented tests (§ 11);
  - `phone` builds the dev app of the checked-out branch and installs it
    on the phone `adb` reaches, over USB or wireless debugging. It builds
    nothing else, so a debuggable build never reaches a phone that holds
    real databases.

## 9. Creating and saving

kpa never creates a passkey or saves a login on Android either. The reason
is the desktop's ([`passkeys.md`](./passkeys.md) § 9): writing a database
safely next to another client is out of reach of a read-only design. And
here the read-only grant couldn't write the file anyway. Credential
Manager's create requests get nothing from kpa, and the fill service never
asks to save. Passkeys and logins come from KeePassXC, KeePassDX or another
client writing the same file.

## 10. Claims

What this design claims and what it accepts, in the terms of
[`threat-model.md`](./threat-model.md), which doesn't carry them yet.

**The boundaries.** The system services that bind kpa's services and
start its screens are part of the platform, and trusted. The apps they ask
for are not: a form, a request's JSON, and any origin or domain that isn't
a listed browser's are untrusted data. So are the bytes of a document
(ACT-3). There is no socket (TB-1, TB-8, TB-9) and no page kpa writes
into (TB-10): a request reaches kpa only through the system, and the
system fills the form.

**The actors on Android.** Other apps each run as their own uid, which is
ACT-1's place. A listed browser is trusted for the origin it names, as
ASM-9 trusts the desktop browser with the tab's URL. The keyboard and
accessibility services are trusted with the screen, as the compositor is
(ASM-4). Someone holding the phone is ACT-7. Root, an unlocked bootloader
and a compromised secure element are NG-2.

**Claims**

- **Read-only holds** (G-1). The grants are read-only, and kpa has no
  create or save path.
- **No network, and no way in but the system** (G-2). Only the system binds
  the services, and the request screen isn't exported.
- **A secret leaves only for the user's pick** (G-3.7, G-3.8). A login's
  username, password and TOTP code go only into the answer for the entry
  picked, as a `fill`'s do. A passkey's private key never leaves: only
  assertions do, for databases that opt in, to listed browsers and to the
  apps their entries name.
- **What is persisted** (G-4): the settings, the cache of hashes (as G-4.2
  says of the desktop's, with a hash of each package an entry names), and
  a quick unlock's sealed password (§ 5.2), which, unlike G-4.7's,
  outlasts the process but not a reboot. No keyfile. None of it is in a
  backup.
- **Bounded exposure** (G-5, G-6): § 5.3. The stack a passkey's key was
  parsed or signed on is cleared after, as on the desktop (`stack_wipe`,
  T-22, § 3.3).
- **Freshness, file input and entry content** hold as on the desktop (G-8,
  G-9, G-10), with the document's metadata in place of `stat`.
- **No screen where nobody can see it** (G-12), **and no password field
  taken from the user as they type** (G-5.10): § 6.4.
- **A quick unlock never skips the biometric check, and unlocks only what
  the master password does** (G-18). It holds as on a Mac, with a Keystore key that
  opens once per strong biometric in place of the Secure Enclave's
  (ASM-12), the same limit of 30 days and the same policy. Two parts
  differ: the sealed password outlasts the process ending, but not a reboot
  (G-18.2), and the biometric dialog is shown only on kpa's own screens, which
  open from the user's pick on an unlocked phone (G-18.3, § 6.4). What
  discards it is § 5.2's table, G-5.12's with the phone's events. A
  cancel, a lockout and every error fall to the password field of the same
  request (G-18.4), and Android's lockout bounds the tries in place of
  G-18.4's count of three.
- **No notifications** (G-19). The desktop posts one for each use of a
  secret, so that a use the user didn't make gets noticed (T-16). On
  Android every fill and sign-in follows the user's own pick, in
  suggestions or the sign-in sheet the system draws, so kpa posts none. The log has
  a line for each use, as on the desktop.
- **A passkey signs only for the origin a listed browser reported, or for
  an app its entry names, from an unlocked database that opts in, after
  the user's pick and the device check** (G-17). For a browser, G-17.2's
  rules for the origin and the site's id hold, but the browser writes the
  client data, not kpa. For an app, kpa writes it, naming the app's
  signing certificate. G-17.3's `confirm` and G-17.5's `autofill` have no
  counterpart: every sign-in is picked and checked.

**Accepted**

- **An app installed under the package an entry names is offered that
  entry**, where the app the entry meant isn't installed (§ 6.1). The
  suggestion shows the entry's title, and picking it is the user's call. A
  login's password goes to that app. A passkey's assertion names the
  app's own certificate, which a site that checks the origin rejects; a
  site that doesn't check it accepts the assertion.
- **Whoever writes entries in a database can name any package** (ACT-4),
  and so add a suggestion to that app's forms, or offer that app a
  passkey from the same entry.
- **A listed browser writes the client data kpa signs.** One that names
  another origin in it than the one it reported gets a signature for that
  origin. kpa trusts it as ASM-9 trusts the desktop browser.
- **The master password passes through the UI toolkit's strings**, the
  password field's text among them, which kpa can't zeroize (NG-4). kpa
  empties the field once it has the password, which doesn't wipe the
  memory the text was in.
- **A stopped process isn't zeroized by kpa**: its memory goes back to the
  kernel as it was.
- **The system's autofill and credential services see what kpa answers**,
  as the compositor sees the clipboard.
- **The keyboard sees the master password typed**, and accessibility
  services see the screen and can tap it.
- **Quick unlock trusts the phone's biometrics and secure hardware**, as
  ASM-12 trusts a Mac's Secure Enclave. Whoever passes the strong biometric
  within the time unlocks the database, and a compromised secure element
  gives up the master password.
- **Passkeys only for the apps an entry names** (§ 6.3).

## 11. Code

`kpa-core` holds what both apps serve from (§ 3.3, § 3.4). `kpa-android`
holds the Android front ends, the document source and the exported API.

```
Cargo.toml              the workspace: its members, their version and shared dependencies
crates/
  kpa-core/src/
    databases/          as now, reading through a Source (§ 4.2)
    logins/             login matching (§ 3.4): to an origin, or to an app's package,
                        and reading the packages an entry names
    passkeys/           as now, with the origin check, the candidates and the locked
                        databases; its cache also hashes the packages an entry names
    password_cache/     quick unlock's store and policy, over an Enclave; macos.rs, linux.rs
    web_origin.rs  lock_cause.rs  stack_wipe.rs  otp.rs  host_name.rs
    cache_file.rs  cancel.rs
    clock/              linux.rs, macos.rs, android.rs
    log/                stderr on Linux and macOS, logcat on Android
  kpa/                  kpa serve, the CLI and kpa-browser-host: the root's src/, tests/
                        and build.rs, less what moved to kpa-core
  kpa-android/src/
    lib.rs              the exported API: the core, a handle per front end, their
                        records and callbacks
    source.rs           the document source, over the Kotlin callback
    enclave.rs          quick unlock's Keystore seal, over the Kotlin callback, and its
                        record in the app's storage
    requesters.rs       the list of browsers, checking a requester against it, and the
                        origin of an app's certificate
    unlock.rs           the four steps of an unlock, around the biometric dialog and
                        the request screen's question
    frontends/
      fill/             the fill service's decisions: fields, matches, the response
      credentials/      the credential service's: options, entries, answers
      app.rs            the app's screen: state, unlock, lock, quick unlock
      auto_lock.rs      screen off and the idle tick
android/app/src/main/
  AndroidManifest.xml
  res/xml/              the autofill service and credential provider metadata
  kotlin/.../
    KpaApplication.kt   loads the library and creates the core
    MainActivity.kt     the app
    FillService.kt      AutofillService: the form in, a FillResponse out
    CredentialService.kt  CredentialProviderService: the first phase
    RequestActivity.kt  the request screen: the second phase, and fills
    QuickUnlock.kt      Keystore and BiometricPrompt
    Documents.kt        the Kotlin side of the document source
fuzz/                   its own package, as now
```

The four front ends don't use each other. What they share is in
`requesters.rs`, `unlock.rs` and `kpa-core`: `logins`, `passkeys` and
`password_cache`.

**Testing**

- **`kpa-core`** as now, plus the source's rules against a fake source: a
  changed size, time or digest, a provider with no time, and one past the
  deadline. `password_cache` as now, over its fake `Enclave`, plus a record
  a process leaves for the next: recalled within its boot and its time,
  dropped after a reboot.
- **`kpa`** as now: the browser front end's tests pin that the move of
  matching and of the sign-in's parts changes nothing it answers.
- **`kpa-android`'s decisions** on the host, with no device: forms as
  Kotlin flattens them, recorded from real apps and browsers; Credential
  Manager requests as JSON; the requester and origin rules, an app's passkey
  offered only to the package its entry names, and the client data naming
  that app's certificate; assertions checked against the public key, with
  the throwaway keys of `passkeys::testing`; a request past the idle
  timeout that no tick has seen, as after a frozen process, finding its
  database locked; `enclave.rs`'s reading of each way the biometric
  dialog ends (a cancel, a lockout, the system's close, an invalidated key,
  an error it doesn't know) as the policy's outcome;
  and the races: a lock between the pick and the answer, and a file that
  changes between two reads.
- **The Kotlin side on the JVM**: Gradle's unit tests load the host's
  build of `kpa-android` through the UniFFI bindings, with no device, for
  the glue between Kotlin's objects and Rust's records.
- **On an emulator**, headless, on a developer's Mac and in CI:
  instrumented tests with a test app that has a login form and one that
  calls Credential Manager. `android/dev install` sets the emulator up
  through `adb`: kpa as the autofill service and a credential provider, a
  PIN and a simulated finger for the device check and quick unlock,
  and the databases `tests/fixture.sh` makes. A passkey sign-in in Chrome
  runs against a test site on the host, which the emulator reaches as
  `localhost` (`adb reverse`), a secure origin without TLS. Debug builds
  accept a test list of browsers, so the test app can stand in for one.
  A failure leaves a screenshot and the log.
- **By hand**: the same emulator with a window, and a phone with the dev
  build (§ 8) and the developer's own databases. The grant is read-only
  and the app has no network, so a build under review can neither change a
  database nor send anything off the phone.
- **Fuzzing**: flattened forms and request JSON, as targets beside
  `browser_request.rs`.

## Sources

- [`AutofillService`](https://developer.android.com/reference/android/service/autofill/AutofillService)
- [`ViewStructure.setWebDomain`](https://developer.android.com/reference/android/view/ViewStructure#setWebDomain(java.lang.String))
- [`CredentialProviderService` (Jetpack)](https://developer.android.com/reference/androidx/credentials/provider/CredentialProviderService)
- [Credential Manager calls from privileged apps](https://developer.android.com/identity/sign-in/privileged-apps)
- [`KeyGenParameterSpec.Builder`](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder)
- [Passkeys on Android (passkeys.dev)](https://passkeys.dev/docs/reference/android/)
- [Passkey support on Android and Chrome](https://developers.google.com/identity/passkeys/supported-environments)
- [KeePassDX: AutoFill](https://github.com/Kunzisoft/KeePassDX/wiki/AutoFill)
